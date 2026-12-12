use aos_memory::MemoryScopes;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub session_id: String,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub task_id: Option<String>,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub requested_scopes: MemoryScopes,
    pub granted_scopes: Option<MemoryScopes>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRequest {
    pub request_id: String,
    pub session_id: String,
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub task_id: Option<String>,
    pub requested_scopes: MemoryScopes,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    pub approved_at: Option<String>,
    pub granted_scopes: Option<MemoryScopes>,
    pub profile: String,
    pub audience: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ActiveSessionInfo {
    pub agent_id: String,
    pub scopes: MemoryScopes,
    pub profile: String,
    pub audience: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ConsentExchangeMeta {
    pub session_id: String,
    pub agent_id: String,
    pub expires_at: String,
    pub granted_scopes: MemoryScopes,
    pub profile: String,
    pub audience: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveConsentOutcome {
    Approved,
    ConsentNotPending,
    SessionConflict,
}

struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> anyhow::Result<Self> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> anyhow::Result<()> {
        self.conn.execute_batch("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

pub struct AuthStore {
    conn: Connection,
}

impl AuthStore {
    pub fn open(path: impl AsRef<std::path::Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        ensure_private_db_parent(path)?;
        reject_symlink(path)?;
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        enforce_db_permissions(path)?;
        Ok(store)
    }

    fn init_schema(&self) -> anyhow::Result<()> {
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                agent_name TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                requested_scopes TEXT NOT NULL,
                granted_scopes TEXT,
                token_hash TEXT,
                task_id TEXT,
                profile TEXT NOT NULL DEFAULT 'local',
                audience TEXT
            );
            CREATE TABLE IF NOT EXISTS consent_requests (
                request_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                agent_name TEXT,
                requested_scopes TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                approved_at TEXT,
                granted_scopes TEXT,
                token TEXT,
                token_delivered INTEGER NOT NULL DEFAULT 0,
                task_id TEXT,
                profile TEXT NOT NULL DEFAULT 'local',
                audience TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_consent_status ON consent_requests(status);
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                task_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
            "#,
        )?;
        self.ensure_column("sessions", "task_id", "TEXT")?;
        self.ensure_column("sessions", "profile", "TEXT NOT NULL DEFAULT 'local'")?;
        self.ensure_column("sessions", "audience", "TEXT")?;
        self.ensure_column("consent_requests", "task_id", "TEXT")?;
        self.ensure_column("consent_requests", "profile", "TEXT NOT NULL DEFAULT 'local'")?;
        self.ensure_column("consent_requests", "audience", "TEXT")?;
        self.ensure_column("audit_logs", "task_id", "TEXT")?;
        Ok(())
    }

    fn ensure_column(&self, table: &str, column: &str, decl: &str) -> anyhow::Result<()> {
        let mut stmt = self.conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let exists = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .any(|name| name == column);
        if !exists {
            self.conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
                [],
            )?;
        }
        Ok(())
    }

    pub fn expire_pending_consents(&self) -> anyhow::Result<()> {
        let now = Utc::now();
        let mut stmt = self
            .conn
            .prepare("SELECT request_id, expires_at FROM consent_requests WHERE status = 'pending'")?;
        let rows: Vec<(String, String)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .filter_map(Result::ok)
            .collect();
        for (request_id, expires_at) in rows {
            if chrono::DateTime::parse_from_rfc3339(&expires_at)
                .map(|value| value.with_timezone(&Utc) <= now)
                .unwrap_or(false)
            {
                self.conn.execute(
                    "UPDATE consent_requests SET status = 'expired' WHERE request_id = ? AND status = 'pending'",
                    params![request_id],
                )?;
            }
        }
        Ok(())
    }

    pub fn create_session(
        &self,
        agent_id: &str,
        agent_name: Option<&str>,
        requested_scopes: &MemoryScopes,
        duration_minutes: i64,
        task_id: Option<&str>,
    ) -> anyhow::Result<Session> {
        let now = Utc::now();
        let session = Session {
            session_id: format!("sess-{}", Uuid::new_v4()),
            agent_id: agent_id.to_string(),
            agent_name: agent_name.map(str::to_string),
            task_id: task_id.map(str::to_string),
            status: "created".to_string(),
            created_at: now.to_rfc3339(),
            expires_at: (now + Duration::minutes(duration_minutes)).to_rfc3339(),
            requested_scopes: requested_scopes.clone(),
            granted_scopes: None,
        };
        self.conn.execute(
            "INSERT INTO sessions
             (session_id, agent_id, agent_name, status, created_at, expires_at, requested_scopes, task_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                session.session_id,
                session.agent_id,
                session.agent_name,
                session.status,
                session.created_at,
                session.expires_at,
                serde_json::to_string(&session.requested_scopes)?,
                session.task_id,
            ],
        )?;
        Ok(session)
    }

    pub fn set_session_profile(
        &self,
        session_id: &str,
        profile: &str,
        audience: Option<&str>,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE sessions SET profile = ?, audience = ? WHERE session_id = ?",
            params![profile, audience, session_id],
        )?;
        Ok(())
    }

    pub fn get_session_profile(&self, session_id: &str) -> anyhow::Result<(String, Option<String>)> {
        let row = self
            .conn
            .query_row(
                "SELECT profile, audience FROM sessions WHERE session_id = ?",
                params![session_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        Ok(row.unwrap_or_else(|| ("local".to_string(), None)))
    }

    pub fn set_consent_profile(
        &self,
        request_id: &str,
        profile: &str,
        audience: Option<&str>,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "UPDATE consent_requests SET profile = ?, audience = ? WHERE request_id = ?",
            params![profile, audience, request_id],
        )?;
        Ok(())
    }

    pub fn get_consent_profile(&self, request_id: &str) -> anyhow::Result<(String, Option<String>)> {
        let row = self
            .conn
            .query_row(
                "SELECT profile, audience FROM consent_requests WHERE request_id = ?",
                params![request_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        Ok(row.unwrap_or_else(|| ("local".to_string(), None)))
    }

    pub fn approve_consent_and_grant_session(
        &self,
        request_id: &str,
        session_id: &str,
        granted_scopes: &MemoryScopes,
    ) -> anyhow::Result<ApproveConsentOutcome> {
        self.approve_consent_and_grant_session_tx(
            request_id,
            session_id,
            granted_scopes,
            None,
            None,
            None,
        )
    }

    pub fn approve_consent_and_grant_session_tx(
        &self,
        request_id: &str,
        session_id: &str,
        granted_scopes: &MemoryScopes,
        profile: Option<&str>,
        audience: Option<&str>,
        expires_at: Option<&str>,
    ) -> anyhow::Result<ApproveConsentOutcome> {
        let scopes_json = serde_json::to_string(granted_scopes)?;
        let tx = ImmediateTx::begin(&self.conn)?;
        let session_updated = self.conn.execute(
            "UPDATE sessions
             SET status = 'active',
                 granted_scopes = ?,
                 token_hash = NULL,
                 profile = COALESCE(?, profile),
                 audience = COALESCE(?, audience),
                 expires_at = COALESCE(?, expires_at)
             WHERE session_id = ? AND status = 'created'",
            params![scopes_json, profile, audience, expires_at, session_id],
        )?;
        if session_updated == 0 {
            return Ok(ApproveConsentOutcome::SessionConflict);
        }
        let consent_updated = self.conn.execute(
            "UPDATE consent_requests
             SET status = 'approved',
                 approved_at = ?,
                 granted_scopes = ?,
                 profile = COALESCE(?, profile),
                 audience = COALESCE(?, audience),
                 expires_at = COALESCE(?, expires_at),
                 token = NULL,
                 token_delivered = 0
             WHERE request_id = ? AND status = 'pending'",
            params![
                Utc::now().to_rfc3339(),
                scopes_json,
                profile,
                audience,
                expires_at,
                request_id
            ],
        )?;
        if consent_updated == 0 {
            return Ok(ApproveConsentOutcome::ConsentNotPending);
        }
        tx.commit()?;
        Ok(ApproveConsentOutcome::Approved)
    }

    pub fn grant_session(
        &self,
        session_id: &str,
        granted_scopes: &MemoryScopes,
        token_hash: &str,
    ) -> anyhow::Result<bool> {
        self.grant_session_tx(session_id, granted_scopes, token_hash, None, None, None)
    }

    pub fn grant_session_tx(
        &self,
        session_id: &str,
        granted_scopes: &MemoryScopes,
        token_hash: &str,
        profile: Option<&str>,
        audience: Option<&str>,
        expires_at: Option<&str>,
    ) -> anyhow::Result<bool> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let updated = self.conn.execute(
            "UPDATE sessions
             SET status = 'active',
                 granted_scopes = ?,
                 token_hash = ?,
                 profile = COALESCE(?, profile),
                 audience = COALESCE(?, audience),
                 expires_at = COALESCE(?, expires_at)
             WHERE session_id = ? AND status = 'created'",
            params![
                serde_json::to_string(granted_scopes)?,
                token_hash,
                profile,
                audience,
                expires_at,
                session_id
            ],
        )?;
        if updated > 0 {
            tx.commit()?;
        }
        Ok(updated > 0)
    }

    pub fn revoke_session(&self, session_id: &str) -> anyhow::Result<bool> {
        let updated = self.conn.execute(
            "UPDATE sessions SET status = 'revoked' WHERE session_id = ? AND status != 'revoked'",
            params![session_id],
        )?;
        Ok(updated > 0)
    }

    pub fn revoke_sessions_for_task(&self, task_id: &str) -> anyhow::Result<Vec<Session>> {
        let sessions: Vec<Session> = self
            .list_sessions(false)?
            .into_iter()
            .filter(|session| session.task_id.as_deref() == Some(task_id))
            .filter(|session| session.status != "revoked")
            .collect();
        for session in &sessions {
            self.conn.execute(
                "UPDATE sessions SET status = 'revoked' WHERE session_id = ?",
                params![session.session_id],
            )?;
        }
        Ok(sessions)
    }

    pub fn get_session(&self, session_id: &str) -> anyhow::Result<Option<Session>> {
        let row = self
            .conn
            .query_row(
                "SELECT session_id, agent_id, agent_name, status, created_at, expires_at,
                        requested_scopes, granted_scopes, task_id
                 FROM sessions WHERE session_id = ?",
                params![session_id],
                row_to_session,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_sessions(&self, active_only: bool) -> anyhow::Result<Vec<Session>> {
        let sql = if active_only {
            "SELECT session_id, agent_id, agent_name, status, created_at, expires_at,
                    requested_scopes, granted_scopes, task_id
             FROM sessions WHERE status = 'active' ORDER BY created_at DESC"
        } else {
            "SELECT session_id, agent_id, agent_name, status, created_at, expires_at,
                    requested_scopes, granted_scopes, task_id
             FROM sessions ORDER BY created_at DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_session)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn is_active(&self, session_id: &str) -> anyhow::Result<bool> {
        let row = self
            .conn
            .query_row(
                "SELECT status, expires_at FROM sessions WHERE session_id = ?",
                params![session_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((status, expires_at)) => {
                status == "active"
                    && chrono::DateTime::parse_from_rfc3339(&expires_at)
                        .map(|value| value > Utc::now())
                        .unwrap_or(false)
            }
            None => false,
        })
    }

    /// Atomically verifies that `session_id` is `'active'`, unexpired, and matches `token_hash`,
    /// returning the persisted `ActiveSessionInfo` from the database so tokens cannot outlive
    /// revokes or broaden claims beyond DB truth.
    pub fn verify_active_session_info(
        &self,
        session_id: &str,
        token_hash: &str,
    ) -> anyhow::Result<Option<ActiveSessionInfo>> {
        let row = self
            .conn
            .query_row(
                "SELECT agent_id, status, expires_at, granted_scopes, token_hash, profile, audience
                 FROM sessions WHERE session_id = ?",
                params![session_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((agent_id, status, expires_at, granted_raw, stored_hash, profile, audience)) =
            row
        else {
            return Ok(None);
        };
        if status != "active" {
            return Ok(None);
        }
        let unexpired = chrono::DateTime::parse_from_rfc3339(&expires_at)
            .map(|value| value > Utc::now())
            .unwrap_or(false);
        if !unexpired {
            return Ok(None);
        }
        let Some(expected_hash) = stored_hash.filter(|h| !h.is_empty()) else {
            return Ok(None);
        };
        if expected_hash.len() != token_hash.len()
            || expected_hash
                .as_bytes()
                .iter()
                .zip(token_hash.as_bytes().iter())
                .fold(0u8, |acc, (&a, &b)| acc | (a ^ b))
                != 0
        {
            return Ok(None);
        }
        let Some(scopes_json) = granted_raw else {
            return Ok(None);
        };
        let scopes: MemoryScopes = serde_json::from_str(&scopes_json)?;
        Ok(Some(ActiveSessionInfo {
            agent_id,
            scopes,
            profile,
            audience,
        }))
    }

    pub fn verify_active_session(
        &self,
        session_id: &str,
        token_hash: &str,
    ) -> anyhow::Result<Option<MemoryScopes>> {
        Ok(self
            .verify_active_session_info(session_id, token_hash)?
            .map(|info| info.scopes))
    }

    pub fn create_consent(
        &self,
        session: &Session,
        requested_scopes: &MemoryScopes,
    ) -> anyhow::Result<ConsentRequest> {
        let request = ConsentRequest {
            request_id: format!("consent-{}", Uuid::new_v4()),
            session_id: session.session_id.clone(),
            agent_id: session.agent_id.clone(),
            agent_name: session.agent_name.clone(),
            task_id: session.task_id.clone(),
            requested_scopes: requested_scopes.clone(),
            status: "pending".to_string(),
            created_at: Utc::now().to_rfc3339(),
            expires_at: session.expires_at.clone(),
            approved_at: None,
            granted_scopes: None,
            profile: "local".to_string(),
            audience: None,
        };
        self.conn.execute(
            "INSERT INTO consent_requests
             (request_id, session_id, agent_id, agent_name, requested_scopes, status,
              created_at, expires_at, task_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                request.request_id,
                request.session_id,
                request.agent_id,
                request.agent_name,
                serde_json::to_string(&request.requested_scopes)?,
                request.status,
                request.created_at,
                request.expires_at,
                request.task_id,
            ],
        )?;
        Ok(request)
    }

    pub fn get_consent(&self, request_id: &str) -> anyhow::Result<Option<ConsentRequest>> {
        self.expire_pending_consents()?;
        let row = self
            .conn
            .query_row(
                "SELECT request_id, session_id, agent_id, agent_name, requested_scopes,
                        status, created_at, expires_at, approved_at, granted_scopes, task_id,
                        profile, audience
                 FROM consent_requests WHERE request_id = ?",
                params![request_id],
                row_to_consent,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_consent(&self, status: Option<&str>) -> anyhow::Result<Vec<ConsentRequest>> {
        self.expire_pending_consents()?;
        let mut stmt = self.conn.prepare(
            "SELECT request_id, session_id, agent_id, agent_name, requested_scopes,
                    status, created_at, expires_at, approved_at, granted_scopes, task_id,
                    profile, audience
             FROM consent_requests
             WHERE (?1 IS NULL OR status = ?1)
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![status], row_to_consent)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn approve_consent(
        &self,
        request_id: &str,
        granted_scopes: &MemoryScopes,
    ) -> anyhow::Result<bool> {
        let updated = self.conn.execute(
            "UPDATE consent_requests
             SET status = 'approved', approved_at = ?, granted_scopes = ?, token = NULL, token_delivered = 0
             WHERE request_id = ? AND status = 'pending'",
            params![
                Utc::now().to_rfc3339(),
                serde_json::to_string(granted_scopes)?,
                request_id
            ],
        )?;
        Ok(updated > 0)
    }

    pub fn deny_consent(&self, request_id: &str) -> anyhow::Result<bool> {
        let updated = self.conn.execute(
            "UPDATE consent_requests SET status = 'denied' WHERE request_id = ? AND status = 'pending'",
            params![request_id],
        )?;
        Ok(updated > 0)
    }

    pub fn log_audit(
        &self,
        session_id: &str,
        agent_id: &str,
        action: &str,
        resource: &str,
        decision: &str,
        reason: &str,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO audit_logs
             (id, timestamp, session_id, agent_id, action, resource, decision, reason, task_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, (SELECT task_id FROM sessions WHERE session_id = ?))",
            params![
                format!("evt-{}", Uuid::new_v4()),
                Utc::now().to_rfc3339(),
                session_id,
                agent_id,
                action,
                resource,
                decision,
                reason,
                session_id
            ],
        )?;
        Ok(())
    }

    pub fn count_audit_for_session(&self, session_id: &str) -> anyhow::Result<usize> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM audit_logs WHERE session_id = ?",
            params![session_id],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn list_audit(&self, limit: usize) -> anyhow::Result<Vec<Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, session_id, agent_id, action, resource, decision, reason, task_id
             FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?,
                "timestamp": row.get::<_, String>(1)?,
                "session_id": row.get::<_, String>(2)?,
                "agent_id": row.get::<_, String>(3)?,
                "action": row.get::<_, String>(4)?,
                "resource": row.get::<_, String>(5)?,
                "decision": row.get::<_, String>(6)?,
                "reason": row.get::<_, String>(7)?,
                "task_id": row.get::<_, Option<String>>(8)?,
            }))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Atomically consume an approved consent request and mint/bind its one-time JWT without ever
    /// persisting a plaintext JWT in `consent_requests.token`.
    pub fn exchange_consent_token<F>(
        &self,
        request_id: &str,
        mint: F,
    ) -> anyhow::Result<Option<String>>
    where
        F: FnOnce(&ConsentExchangeMeta) -> anyhow::Result<(String, String)>,
    {
        let tx = ImmediateTx::begin(&self.conn)?;
        let row = self
            .conn
            .query_row(
                "SELECT session_id, agent_id, status, expires_at, granted_scopes, token_delivered, profile, audience
                 FROM consent_requests WHERE request_id = ?",
                params![request_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            session_id,
            agent_id,
            status,
            expires_at,
            granted_raw,
            delivered,
            profile,
            audience,
        )) = row
        else {
            return Ok(None);
        };
        if status != "approved" || delivered != 0 {
            return Ok(None);
        }
        let session_row = self
            .conn
            .query_row(
                "SELECT status, expires_at FROM sessions WHERE session_id = ?",
                params![session_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((session_status, session_expires_at)) = session_row else {
            return Ok(None);
        };
        let unexpired = chrono::DateTime::parse_from_rfc3339(&session_expires_at)
            .map(|value| value > Utc::now())
            .unwrap_or(false);
        if session_status != "active" || !unexpired {
            return Ok(None);
        }
        let Some(scopes_json) = granted_raw else {
            return Ok(None);
        };
        let granted_scopes: MemoryScopes = serde_json::from_str(&scopes_json)?;
        let updated = self.conn.execute(
            "UPDATE consent_requests SET token_delivered = 1, token = NULL
             WHERE request_id = ? AND status = 'approved' AND token_delivered = 0",
            params![request_id],
        )?;
        if updated != 1 {
            return Ok(None);
        }
        let meta = ConsentExchangeMeta {
            session_id: session_id.clone(),
            agent_id,
            expires_at: if session_expires_at.is_empty() {
                expires_at
            } else {
                session_expires_at
            },
            granted_scopes,
            profile,
            audience,
        };
        let (token, token_hash) = mint(&meta)?;
        let session_updated = self.conn.execute(
            "UPDATE sessions SET token_hash = ? WHERE session_id = ? AND status = 'active'",
            params![token_hash, session_id],
        )?;
        if session_updated != 1 {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(token))
    }
}

fn reject_symlink(path: &std::path::Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink at '{}'", path.display());
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn ensure_private_db_parent(db_path: &std::path::Path) -> anyhow::Result<()> {
    let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    reject_symlink(parent)?;
    if !parent.exists()
        || parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".uomp" || n == ".secrets")
    {
        aos_core::security::create_private_dir_0700(parent)?;
    }
    Ok(())
}

fn enforce_db_permissions(db_path: &std::path::Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let base = db_path.as_os_str().to_string_lossy();
        for candidate in [
            db_path.to_path_buf(),
            std::path::PathBuf::from(format!("{base}-wal")),
            std::path::PathBuf::from(format!("{base}-shm")),
        ] {
            if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                if meta.file_type().is_symlink() {
                    anyhow::bail!("refusing symlink at '{}'", candidate.display());
                }
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

fn row_to_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    let requested: String = row.get(6)?;
    let granted: Option<String> = row.get(7)?;
    Ok(Session {
        session_id: row.get(0)?,
        agent_id: row.get(1)?,
        agent_name: row.get(2)?,
        task_id: row.get(8)?,
        status: row.get(3)?,
        created_at: row.get(4)?,
        expires_at: row.get(5)?,
        requested_scopes: serde_json::from_str(&requested).unwrap_or_default(),
        granted_scopes: granted.and_then(|value| serde_json::from_str(&value).ok()),
    })
}

fn row_to_consent(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConsentRequest> {
    let requested: String = row.get(4)?;
    let granted: Option<String> = row.get(9)?;
    Ok(ConsentRequest {
        request_id: row.get(0)?,
        session_id: row.get(1)?,
        agent_id: row.get(2)?,
        agent_name: row.get(3)?,
        task_id: row.get(10)?,
        requested_scopes: serde_json::from_str(&requested).unwrap_or_default(),
        status: row.get(5)?,
        created_at: row.get(6)?,
        expires_at: row.get(7)?,
        approved_at: row.get(8)?,
        granted_scopes: granted.and_then(|value| serde_json::from_str(&value).ok()),
        profile: row.get(11)?,
        audience: row.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_consent_is_marked_expired_and_not_approvable() {
        let temp = tempfile::tempdir().unwrap();
        let store = AuthStore::open(temp.path().join("auth.db")).unwrap();
        let scopes = MemoryScopes::default();
        let session = store
            .create_session("agent", None, &scopes, 1, Some("task-1"))
            .unwrap();
        let consent = store.create_consent(&session, &scopes).unwrap();
        store
            .conn
            .execute(
                "UPDATE consent_requests SET expires_at = ? WHERE request_id = ?",
                params!["2000-01-01T00:00:00+00:00", consent.request_id],
            )
            .unwrap();
        store.expire_pending_consents().unwrap();
        let loaded = store.get_consent(&consent.request_id).unwrap().unwrap();
        assert_eq!(loaded.status, "expired");
        assert_eq!(loaded.task_id.as_deref(), Some("task-1"));
        assert!(!store
            .approve_consent(&consent.request_id, &scopes)
            .unwrap());
    }

    #[test]
    fn exchange_consent_token_mints_once_never_stores_jwt_and_rolls_back_on_conflict() {
        let temp = tempfile::tempdir().unwrap();
        let auth_db_path = temp.path().join("auth.db");
        let store = AuthStore::open(&auth_db_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&auth_db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let scopes = MemoryScopes::default();
        let session = store
            .create_session("agent", None, &scopes, 5, Some("task-2"))
            .unwrap();
        let consent = store.create_consent(&session, &scopes).unwrap();

        // Atomic approval succeeds without storing any plaintext JWT in consent_requests.token.
        let outcome = store
            .approve_consent_and_grant_session(
                &consent.request_id,
                &session.session_id,
                &scopes,
            )
            .unwrap();
        assert_eq!(outcome, ApproveConsentOutcome::Approved);
        let pre_exchange_token: Option<String> = store
            .conn
            .query_row(
                "SELECT token FROM consent_requests WHERE request_id = ?",
                params![consent.request_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(pre_exchange_token.is_none());

        // One-time exchange mints token once and consumes the request.
        let minted = store
            .exchange_consent_token(&consent.request_id, |meta| {
                assert_eq!(meta.session_id, session.session_id);
                Ok(("secret-jwt".to_string(), "hash-1".to_string()))
            })
            .unwrap();
        assert_eq!(minted.as_deref(), Some("secret-jwt"));
        assert!(store
            .exchange_consent_token(&consent.request_id, |_| {
                panic!("mint closure must not run after consumption");
            })
            .unwrap()
            .is_none());
        let stored_token: Option<String> = store
            .conn
            .query_row(
                "SELECT token FROM consent_requests WHERE request_id = ?",
                params![consent.request_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stored_token.is_none());
        assert!(store
            .verify_active_session(&session.session_id, "hash-1")
            .unwrap()
            .is_some());

        // Atomic rollback if consent is not pending even if session is created.
        let s2 = store
            .create_session("agent", None, &scopes, 5, None)
            .unwrap();
        let c2 = store.create_consent(&s2, &scopes).unwrap();
        store.deny_consent(&c2.request_id).unwrap();
        let outcome2 = store
            .approve_consent_and_grant_session(&c2.request_id, &s2.session_id, &scopes)
            .unwrap();
        assert_eq!(outcome2, ApproveConsentOutcome::ConsentNotPending);
        assert_eq!(
            store.get_session(&s2.session_id).unwrap().unwrap().status,
            "created"
        );
    }
}
