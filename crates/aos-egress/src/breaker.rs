//! Session-level and shared-pool budget & loop circuit breakers for L7 model proxies.
//!
//! Enforces:
//! - Lock-free `SharedBudgetPool` (`AtomicU64` CAS) preventing overspend across concurrent agents.
//! - Per-session `BudgetPolicy` (max USD cost in integer `micro_usd`, max tokens, max requests).
//! - Consecutive identical/failing tool-turn `LoopDetected` circuit tripping.
//! - Multi-provider token usage extraction (Anthropic, OpenAI Chat/Responses, Gemini) across both
//!   SSE streams and non-streaming JSON responses.

use crate::pricing::ModelPricingTable;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Budget & loop protection thresholds attached to a session or `SharedBudgetPool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u32>,
    /// Number of consecutive identical or failing identical tool calls before tripping.
    /// Set to `0` to disable loop detection while keeping token/USD caps active.
    #[serde(default = "default_loop_streak")]
    pub max_identical_loop_streak: u32,
}

fn default_loop_streak() -> u32 {
    4
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self {
            max_tokens: None,
            max_cost_micro_usd: None,
            max_requests: None,
            max_identical_loop_streak: default_loop_streak(),
        }
    }
}

/// Structured reason explaining why a session or shared pool tripped its circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CircuitTripReason {
    SessionBudgetExceeded {
        spent_micro_usd: u64,
        limit_micro_usd: u64,
    },
    PoolBudgetExceeded {
        pool_id: String,
        spent_micro_usd: u64,
        limit_micro_usd: u64,
    },
    TokenLimitExceeded {
        used_tokens: u64,
        limit_tokens: u64,
    },
    RequestLimitExceeded {
        requests: u32,
        limit_requests: u32,
    },
    LoopDetected {
        streak: u32,
        threshold: u32,
        tool_signature: String,
    },
}

/// Point-in-time usage & protection telemetry for an agent session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSnapshot {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub requests: u32,
    pub cost_micro_usd: u64,
    pub pseudonyms_active: usize,
    pub pseudonym_replacements: u64,
    pub dlp_blocks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripped: Option<CircuitTripReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<crate::registry::RegistryUsageSnapshot>,
}

/// Structured event emitted to host runtime/audit sinks when the gateway intervenes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EgressGuardEvent {
    CircuitTripped {
        org_id: String,
        agent_id: String,
        reason: CircuitTripReason,
        usage: UsageSnapshot,
    },
    BudgetExtended {
        org_id: String,
        agent_id: String,
        add_micro_usd: u64,
        add_tokens: u64,
        add_requests: u32,
    },
    DlpBlocked {
        org_id: String,
        agent_id: String,
        domain: String,
        placeholder: String,
    },
    DlpRedacted {
        org_id: String,
        agent_id: String,
        domain: String,
        path: String,
        labels: Vec<String>,
        redacted_fields: usize,
    },
    RegistryBlocked {
        org_id: String,
        agent_id: String,
        route: String,
        method: String,
        path: String,
        reason: String,
    },
    RegistryAnomaly {
        org_id: String,
        agent_id: String,
        route: String,
        reason: String,
    },
}

/// Token consumption extracted from a single upstream model API response (streaming or JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageReport {
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
}

impl UsageReport {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cached_input_tokens)
    }
}

/// Reservation ticket returned by `SharedBudgetPool::try_reserve`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolReservation {
    pub reserved_cost_micro_usd: u64,
    pub reserved_tokens: u64,
}

/// Lock-free atomic budget pool shared across concurrent sessions / exploration paths.
pub struct SharedBudgetPool {
    pool_id: String,
    max_cost_micro_usd: AtomicU64,
    max_tokens: AtomicU64,
    spent_cost_micro_usd: AtomicU64,
    used_tokens: AtomicU64,
}

impl SharedBudgetPool {
    pub fn new(
        pool_id: impl Into<String>,
        max_cost_micro_usd: Option<u64>,
        max_tokens: Option<u64>,
    ) -> Self {
        Self {
            pool_id: pool_id.into(),
            max_cost_micro_usd: AtomicU64::new(max_cost_micro_usd.unwrap_or(u64::MAX)),
            max_tokens: AtomicU64::new(max_tokens.unwrap_or(u64::MAX)),
            spent_cost_micro_usd: AtomicU64::new(0),
            used_tokens: AtomicU64::new(0),
        }
    }

    pub fn pool_id(&self) -> &str {
        &self.pool_id
    }

    pub fn spent_cost_micro_usd(&self) -> u64 {
        self.spent_cost_micro_usd.load(Ordering::Acquire)
    }

    pub fn used_tokens(&self) -> u64 {
        self.used_tokens.load(Ordering::Acquire)
    }

    pub fn extend(&self, add_cost_micro_usd: u64, add_tokens: u64) {
        if add_cost_micro_usd > 0 {
            let mut cur = self.max_cost_micro_usd.load(Ordering::Acquire);
            while cur != u64::MAX {
                let next = cur.saturating_add(add_cost_micro_usd);
                match self.max_cost_micro_usd.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
        if add_tokens > 0 {
            let mut cur = self.max_tokens.load(Ordering::Acquire);
            while cur != u64::MAX {
                let next = cur.saturating_add(add_tokens);
                match self.max_tokens.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    /// Atomically reserves `min_cost` micro-USD and `min_tokens` tokens using CAS loops so
    /// concurrent callers cannot overshoot pool caps. Also checks an optional per-lane `soft_cap_bps`
    /// (`6000` = 60%) against `lane_spent_after`.
    pub fn try_reserve(
        &self,
        min_cost_micro_usd: u64,
        min_tokens: u64,
        soft_cap_bps: Option<u16>,
        lane_spent_after: u64,
    ) -> Result<PoolReservation, CircuitTripReason> {
        let max_cost = self.max_cost_micro_usd.load(Ordering::Acquire);
        if let Some(bps) = soft_cap_bps {
            if max_cost != u64::MAX {
                let soft_limit =
                    u64::try_from(u128::from(max_cost) * u128::from(bps) / 10_000)
                        .unwrap_or(max_cost);
                if lane_spent_after > soft_limit {
                    return Err(CircuitTripReason::PoolBudgetExceeded {
                        pool_id: self.pool_id.clone(),
                        spent_micro_usd: lane_spent_after,
                        limit_micro_usd: soft_limit,
                    });
                }
            }
        }

        // 1. Reserve cost atomically.
        let mut cur_cost = self.spent_cost_micro_usd.load(Ordering::Acquire);
        loop {
            let next_cost = cur_cost.saturating_add(min_cost_micro_usd);
            if max_cost != u64::MAX && next_cost > max_cost {
                return Err(CircuitTripReason::PoolBudgetExceeded {
                    pool_id: self.pool_id.clone(),
                    spent_micro_usd: cur_cost,
                    limit_micro_usd: max_cost,
                });
            }
            match self.spent_cost_micro_usd.compare_exchange_weak(
                cur_cost,
                next_cost,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_cost = actual,
            }
        }

        // 2. Reserve tokens atomically; roll back cost if tokens exceed cap.
        let max_tok = self.max_tokens.load(Ordering::Acquire);
        let mut cur_tok = self.used_tokens.load(Ordering::Acquire);
        loop {
            let next_tok = cur_tok.saturating_add(min_tokens);
            if max_tok != u64::MAX && next_tok > max_tok {
                Self::saturating_sub_atomic(&self.spent_cost_micro_usd, min_cost_micro_usd);
                return Err(CircuitTripReason::TokenLimitExceeded {
                    used_tokens: cur_tok,
                    limit_tokens: max_tok,
                });
            }
            match self.used_tokens.compare_exchange_weak(
                cur_tok,
                next_tok,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_tok = actual,
            }
        }

        Ok(PoolReservation {
            reserved_cost_micro_usd: min_cost_micro_usd,
            reserved_tokens: min_tokens,
        })
    }

    /// Reconciles pre-flight reservations with actual upstream usage.
    pub fn settle(
        &self,
        reservation: PoolReservation,
        actual_cost_micro_usd: u64,
        actual_tokens: u64,
    ) {
        if actual_cost_micro_usd >= reservation.reserved_cost_micro_usd {
            Self::saturating_add_atomic(
                &self.spent_cost_micro_usd,
                actual_cost_micro_usd - reservation.reserved_cost_micro_usd,
            );
        } else {
            Self::saturating_sub_atomic(
                &self.spent_cost_micro_usd,
                reservation.reserved_cost_micro_usd - actual_cost_micro_usd,
            );
        }

        if actual_tokens >= reservation.reserved_tokens {
            Self::saturating_add_atomic(
                &self.used_tokens,
                actual_tokens - reservation.reserved_tokens,
            );
        } else {
            Self::saturating_sub_atomic(
                &self.used_tokens,
                reservation.reserved_tokens - actual_tokens,
            );
        }
    }

    pub fn release(&self, reservation: PoolReservation) {
        Self::saturating_sub_atomic(&self.spent_cost_micro_usd, reservation.reserved_cost_micro_usd);
        Self::saturating_sub_atomic(&self.used_tokens, reservation.reserved_tokens);
    }

    fn saturating_add_atomic(target: &AtomicU64, delta: u64) {
        if delta == 0 {
            return;
        }
        let mut cur = target.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(delta);
            match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn saturating_sub_atomic(target: &AtomicU64, delta: u64) {
        if delta == 0 {
            return;
        }
        let mut cur = target.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(delta);
            match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Active pre-flight reservation for a single HTTP request in `SessionBreakerState`.
/// Acts as an RAII guard: if dropped without being settled or explicitly cancelled, the
/// reservation is automatically released from both the session breaker and any linked pool.
pub struct PreFlightReservation {
    pub model: String,
    pub reserved_cost_micro_usd: u64,
    pub reserved_tokens: u64,
    pub pool_reservation: Option<PoolReservation>,
    est_input_tokens: u64,
    had_loop_update: bool,
    prev_last_tool_turn: Option<String>,
    prev_loop_streak: u32,
    breaker: Option<Arc<SessionBreakerState>>,
    shared_pool: Option<Arc<SharedBudgetPool>>,
    settled: bool,
}

impl std::fmt::Debug for PreFlightReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreFlightReservation")
            .field("model", &self.model)
            .field("reserved_cost_micro_usd", &self.reserved_cost_micro_usd)
            .field("reserved_tokens", &self.reserved_tokens)
            .field("pool_reservation", &self.pool_reservation)
            .field("settled", &self.settled)
            .finish()
    }
}

impl Drop for PreFlightReservation {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        let pool_res = self.pool_reservation.take();
        let pool = self.shared_pool.take();
        if let Some(breaker) = self.breaker.take() {
            breaker.release_unsettled_fields(
                self.reserved_cost_micro_usd,
                self.reserved_tokens,
                self.had_loop_update,
                self.prev_last_tool_turn.take(),
                self.prev_loop_streak,
                pool_res,
                pool,
            );
        } else if let (Some(pool), Some(pr)) = (pool, pool_res) {
            pool.release(pr);
        }
    }
}

struct SessionBreakerInner {
    policy: BudgetPolicy,
    shared_pool: Option<Arc<SharedBudgetPool>>,
    soft_cap_bps: Option<u16>,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    requests: u32,
    spent_cost_micro_usd: u64,
    inflight_cost_micro_usd: u64,
    inflight_tokens: u64,
    last_tool_turn: Option<String>,
    loop_streak: u32,
    tripped: Option<CircuitTripReason>,
}

/// Maximum per-turn output tokens reserved during pre-flight checks so large client
/// `max_tokens` defaults (e.g. Claude Code's 32000/64000) do not brick Turn 1.
const PREFLIGHT_MAX_OUTPUT_RESERVE: u64 = 2048;

/// Detailed pre-flight rejection returned to the HTTP proxy layer so error responses can
/// display `spent + projected vs limit` without altering `CircuitTripReason` telemetry.
#[derive(Debug, Clone)]
pub(crate) struct PreFlightRejection {
    pub reason: CircuitTripReason,
    pub event: Option<EgressGuardEvent>,
    pub projected_cost_micro_usd: Option<u64>,
    pub projected_tokens: Option<u64>,
}

/// Per-agent session breaker state managing request caps, cost caps, loop streaks, and pool linkage.
pub struct SessionBreakerState {
    org_id: String,
    agent_id: String,
    dlp_blocks: AtomicU32,
    inner: Mutex<SessionBreakerInner>,
}

impl SessionBreakerState {
    pub fn new(
        org_id: impl Into<String>,
        agent_id: impl Into<String>,
        policy: BudgetPolicy,
        shared_pool: Option<Arc<SharedBudgetPool>>,
        soft_cap_bps: Option<u16>,
    ) -> Self {
        Self {
            org_id: org_id.into(),
            agent_id: agent_id.into(),
            dlp_blocks: AtomicU32::new(0),
            inner: Mutex::new(SessionBreakerInner {
                policy,
                shared_pool,
                soft_cap_bps,
                input_tokens: 0,
                output_tokens: 0,
                cached_input_tokens: 0,
                requests: 0,
                spent_cost_micro_usd: 0,
                inflight_cost_micro_usd: 0,
                inflight_tokens: 0,
                last_tool_turn: None,
                loop_streak: 0,
                tripped: None,
            }),
        }
    }

    pub fn update_policy(
        &self,
        policy: BudgetPolicy,
        shared_pool: Option<Arc<SharedBudgetPool>>,
        soft_cap_bps: Option<u16>,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.policy = policy;
        g.shared_pool = shared_pool;
        g.soft_cap_bps = soft_cap_bps;
    }

    pub(crate) fn shared_pool_and_cap(&self) -> (Option<Arc<SharedBudgetPool>>, Option<u16>) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (g.shared_pool.clone(), g.soft_cap_bps)
    }

    pub fn record_dlp_block(&self) {
        self.dlp_blocks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, pseudonyms_active: usize, pseudonym_replacements: u64) -> UsageSnapshot {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        UsageSnapshot {
            input_tokens: g.input_tokens,
            output_tokens: g.output_tokens,
            cached_input_tokens: g.cached_input_tokens,
            requests: g.requests,
            cost_micro_usd: g.spent_cost_micro_usd,
            pseudonyms_active,
            pseudonym_replacements,
            dlp_blocks: self.dlp_blocks.load(Ordering::Relaxed),
            tripped: g.tripped.clone(),
            registry: None,
        }
    }

    /// Extends session (and linked pool) budgets and resets any active tripwire.
    pub fn extend_budget(
        &self,
        add_micro_usd: u64,
        add_tokens: u64,
        add_requests: u32,
    ) -> EgressGuardEvent {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if add_micro_usd > 0 {
            g.policy.max_cost_micro_usd = Some(
                g.policy
                    .max_cost_micro_usd
                    .unwrap_or(g.spent_cost_micro_usd)
                    .saturating_add(add_micro_usd),
            );
        }
        if add_tokens > 0 {
            let current = g
                .input_tokens
                .saturating_add(g.output_tokens)
                .saturating_add(g.cached_input_tokens);
            g.policy.max_tokens = Some(
                g.policy
                    .max_tokens
                    .unwrap_or(current)
                    .saturating_add(add_tokens),
            );
        }
        if add_requests > 0 {
            g.policy.max_requests = Some(
                g.policy
                    .max_requests
                    .unwrap_or(g.requests)
                    .saturating_add(add_requests),
            );
        }
        g.tripped = None;
        g.loop_streak = 0;
        g.last_tool_turn = None;
        let pool = g.shared_pool.clone();
        drop(g);

        if let Some(ref pool) = pool {
            pool.extend(add_micro_usd, add_tokens);
        }
        EgressGuardEvent::BudgetExtended {
            org_id: self.org_id.clone(),
            agent_id: self.agent_id.clone(),
            add_micro_usd,
            add_tokens,
            add_requests,
        }
    }

    /// Pre-flight checks loop streaks, request counts, session caps, and shared pool caps.
    /// Emits `Some(EgressGuardEvent::CircuitTripped)` ONLY on the initial trip transition.
    pub fn pre_flight_check_and_reserve(
        self: &Arc<Self>,
        req_body: &[u8],
        pricing: &ModelPricingTable,
    ) -> Result<PreFlightReservation, Box<(CircuitTripReason, Option<EgressGuardEvent>)>> {
        self.pre_flight_check_and_reserve_with_detail(req_body, pricing)
            .map_err(|rej| Box::new((rej.reason, rej.event)))
    }

    /// Detailed variant of [`Self::pre_flight_check_and_reserve`] carrying projected request
    /// cost/tokens for clear pre-flight error messages.
    pub(crate) fn pre_flight_check_and_reserve_with_detail(
        self: &Arc<Self>,
        req_body: &[u8],
        pricing: &ModelPricingTable,
    ) -> Result<PreFlightReservation, Box<PreFlightRejection>> {
        self.pre_flight_check_and_reserve_with_detail_and_model(req_body, pricing, None)
    }

    /// Detailed pre-flight reservation using an explicit post-`model_override` model name
    /// when configured (e.g., `claude-bridge` routing Claude Code requests to Ollama/OpenAI).
    pub(crate) fn pre_flight_check_and_reserve_with_detail_and_model(
        self: &Arc<Self>,
        req_body: &[u8],
        pricing: &ModelPricingTable,
        model_override: Option<&str>,
    ) -> Result<PreFlightReservation, Box<PreFlightRejection>> {
        let parsed = serde_json::from_slice::<Value>(req_body).ok();
        let model = model_override
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                parsed
                    .as_ref()
                    .and_then(|v| v.get("model").and_then(|m| m.as_str()))
                    .unwrap_or("default")
                    .to_string()
            });
        let tool_turn = parsed
            .as_ref()
            .and_then(extract_latest_tool_turn_fingerprint);

        let est_in = parsed
            .as_ref()
            .map(crate::dlp::estimate_json_tokens_excluding_images)
            .unwrap_or_else(|| ((req_body.len() / 4) as u64).max(1));
        let requested_max_output = parsed.as_ref().and_then(|v| {
            v.get("max_completion_tokens")
                .or_else(|| v.get("max_output_tokens"))
                .or_else(|| v.get("max_tokens"))
                .or_else(|| v.pointer("/generationConfig/maxOutputTokens"))
                .and_then(|n| n.as_u64())
                .filter(|&n| n > 0)
        });
        let est_out_for_cost = requested_max_output
            .map(|n| n.min(PREFLIGHT_MAX_OUTPUT_RESERVE))
            .unwrap_or(512);
        let est_out_for_tokens = requested_max_output
            .map(|n| n.min(PREFLIGHT_MAX_OUTPUT_RESERVE))
            .unwrap_or_else(|| est_in.clamp(64, 512));
        let est_tokens = est_in.saturating_add(est_out_for_tokens);
        let est_cost = pricing.estimate_preflight_cost_with_output_micro_usd(
            &model,
            est_in,
            est_out_for_cost,
        );

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(g.tripped, Some(CircuitTripReason::LoopDetected { .. }))
            && parsed.as_ref().is_some_and(is_fresh_non_tool_human_turn)
        {
            g.tripped = None;
            g.loop_streak = 0;
            g.last_tool_turn = None;
        }
        if let Some(ref existing) = g.tripped {
            return Err(Box::new(PreFlightRejection {
                reason: existing.clone(),
                event: None,
                projected_cost_micro_usd: None,
                projected_tokens: None,
            }));
        }

        let make_trip_err =
            |g: &mut SessionBreakerInner,
             reason: CircuitTripReason,
             latch: bool,
             proj_cost: Option<u64>,
             proj_tokens: Option<u64>| {
                let event = if latch {
                    g.tripped = Some(reason.clone());
                    let snap = self.snapshot_locked(g);
                    Some(EgressGuardEvent::CircuitTripped {
                        org_id: self.org_id.clone(),
                        agent_id: self.agent_id.clone(),
                        reason: reason.clone(),
                        usage: snap,
                    })
                } else {
                    None
                };
                Box::new(PreFlightRejection {
                    reason,
                    event,
                    projected_cost_micro_usd: proj_cost,
                    projected_tokens: proj_tokens,
                })
            };

        if let Some(max_req) = g.policy.max_requests {
            if g.requests >= max_req {
                let reason = CircuitTripReason::RequestLimitExceeded {
                    requests: g.requests,
                    limit_requests: max_req,
                };
                return Err(make_trip_err(&mut g, reason, true, None, None));
            }
        }

        let pending_loop_update: Option<(Option<String>, u32)> = if g.policy.max_identical_loop_streak > 0 {
            if let Some(ref turn) = tool_turn {
                let next_streak = if g.last_tool_turn.as_ref() == Some(&turn.signature) {
                    g.loop_streak.saturating_add(1)
                } else {
                    1
                };
                if next_streak >= g.policy.max_identical_loop_streak {
                    g.last_tool_turn = Some(turn.signature.clone());
                    g.loop_streak = next_streak;
                    let reason = CircuitTripReason::LoopDetected {
                        streak: next_streak,
                        threshold: g.policy.max_identical_loop_streak,
                        tool_signature: turn.display_name.clone(),
                    };
                    return Err(make_trip_err(&mut g, reason, true, None, None));
                }
                Some((Some(turn.signature.clone()), next_streak))
            } else {
                Some((None, 0))
            }
        } else {
            None
        };

        let cur_tokens = g
            .input_tokens
            .saturating_add(g.output_tokens)
            .saturating_add(g.cached_input_tokens)
            .saturating_add(g.inflight_tokens);
        if let Some(max_tok) = g.policy.max_tokens {
            if cur_tokens.saturating_add(est_tokens) > max_tok {
                let latch = cur_tokens >= max_tok;
                let reason = CircuitTripReason::TokenLimitExceeded {
                    used_tokens: cur_tokens,
                    limit_tokens: max_tok,
                };
                return Err(make_trip_err(
                    &mut g,
                    reason,
                    latch,
                    Some(est_cost),
                    Some(est_tokens),
                ));
            }
        }

        let cur_cost = g
            .spent_cost_micro_usd
            .saturating_add(g.inflight_cost_micro_usd);
        if let Some(max_cost) = g.policy.max_cost_micro_usd {
            if cur_cost.saturating_add(est_cost) > max_cost {
                let latch = cur_cost >= max_cost;
                let reason = CircuitTripReason::SessionBudgetExceeded {
                    spent_micro_usd: cur_cost,
                    limit_micro_usd: max_cost,
                };
                return Err(make_trip_err(
                    &mut g,
                    reason,
                    latch,
                    Some(est_cost),
                    Some(est_tokens),
                ));
            }
        }

        let pool_reservation = if let Some(ref pool) = g.shared_pool {
            let lane_after = cur_cost.saturating_add(est_cost);
            match pool.try_reserve(est_cost, est_tokens, g.soft_cap_bps, lane_after) {
                Ok(res) => Some(res),
                Err(reason) => {
                    let latch = match &reason {
                        CircuitTripReason::PoolBudgetExceeded {
                            spent_micro_usd,
                            limit_micro_usd,
                            ..
                        } => *spent_micro_usd >= *limit_micro_usd && cur_cost >= *limit_micro_usd,
                        CircuitTripReason::TokenLimitExceeded {
                            used_tokens,
                            limit_tokens,
                        } => *used_tokens >= *limit_tokens,
                        _ => true,
                    };
                    return Err(make_trip_err(
                        &mut g,
                        reason,
                        latch,
                        Some(est_cost),
                        Some(est_tokens),
                    ));
                }
            }
        } else {
            None
        };

        let (had_loop_update, prev_last_tool_turn, prev_loop_streak) =
            if let Some((next_turn, next_streak)) = pending_loop_update {
                let prev_turn = std::mem::replace(&mut g.last_tool_turn, next_turn);
                let prev_streak = std::mem::replace(&mut g.loop_streak, next_streak);
                (true, prev_turn, prev_streak)
            } else {
                (false, None, 0)
            };

        g.requests = g.requests.saturating_add(1);
        g.inflight_tokens = g.inflight_tokens.saturating_add(est_tokens);
        g.inflight_cost_micro_usd = g.inflight_cost_micro_usd.saturating_add(est_cost);
        let shared_pool = g.shared_pool.clone();

        Ok(PreFlightReservation {
            model,
            reserved_cost_micro_usd: est_cost,
            reserved_tokens: est_tokens,
            pool_reservation,
            est_input_tokens: est_in,
            had_loop_update,
            prev_last_tool_turn,
            prev_loop_streak,
            breaker: Some(Arc::clone(self)),
            shared_pool,
            settled: false,
        })
    }

    pub fn settle_reservation(
        &self,
        res: PreFlightReservation,
        usage: &UsageReport,
        pricing: &ModelPricingTable,
    ) -> Option<EgressGuardEvent> {
        self.settle_reservation_with_floor(res, usage, pricing, false)
    }

    /// Settles a pre-flight reservation, optionally charging at least the conservative
    /// pre-flight estimate when upstream returned `200 OK` streaming and the client
    /// disconnected early before any usage tokens were reported.
    pub fn settle_reservation_with_floor(
        &self,
        res: PreFlightReservation,
        usage: &UsageReport,
        pricing: &ModelPricingTable,
        charge_preflight_on_zero: bool,
    ) -> Option<EgressGuardEvent> {
        self.settle_reservation_with_stream_bytes(res, usage, pricing, charge_preflight_on_zero, 0)
    }

    pub(crate) fn settle_reservation_with_stream_bytes(
        &self,
        mut res: PreFlightReservation,
        usage: &UsageReport,
        pricing: &ModelPricingTable,
        charge_preflight_on_zero: bool,
        observed_stream_bytes: u64,
    ) -> Option<EgressGuardEvent> {
        res.settled = true;
        res.breaker = None;
        let res_pool = res.shared_pool.take();
        let pool_res = res.pool_reservation.take();

        let model_name = if usage.model.is_empty() {
            res.model.as_str()
        } else {
            usage.model.as_str()
        };
        let reported_tokens = usage.total_tokens();
        let use_preflight_floor = charge_preflight_on_zero && reported_tokens == 0;
        let (actual_tokens, actual_cost, add_input, add_output, add_cached) = if use_preflight_floor
        {
            if observed_stream_bytes > 0 {
                let est_out = (observed_stream_bytes / 4).max(1);
                let byte_cost =
                    pricing.compute_cost_micro_usd(model_name, res.est_input_tokens, est_out, 0);
                let byte_tokens = res.est_input_tokens.saturating_add(est_out);
                let actual_tokens = res.reserved_tokens.max(byte_tokens);
                let actual_cost = res.reserved_cost_micro_usd.max(byte_cost);
                let add_in = res.est_input_tokens.min(actual_tokens);
                let add_out = actual_tokens.saturating_sub(add_in);
                (actual_tokens, actual_cost, add_in, add_out, 0)
            } else {
                (
                    res.reserved_tokens,
                    res.reserved_cost_micro_usd,
                    res.reserved_tokens,
                    0,
                    0,
                )
            }
        } else if reported_tokens > 0 {
            let cost = pricing.compute_cost_micro_usd(
                model_name,
                usage.input_tokens,
                usage.output_tokens,
                usage.cached_input_tokens,
            );
            (
                reported_tokens,
                cost,
                usage.input_tokens,
                usage.output_tokens,
                usage.cached_input_tokens,
            )
        } else {
            (0, 0, 0, 0, 0)
        };

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pool = res_pool.or_else(|| g.shared_pool.clone());
        g.inflight_tokens = g.inflight_tokens.saturating_sub(res.reserved_tokens);
        g.inflight_cost_micro_usd = g
            .inflight_cost_micro_usd
            .saturating_sub(res.reserved_cost_micro_usd);
        g.input_tokens = g.input_tokens.saturating_add(add_input);
        g.output_tokens = g.output_tokens.saturating_add(add_output);
        g.cached_input_tokens = g.cached_input_tokens.saturating_add(add_cached);
        g.spent_cost_micro_usd = g.spent_cost_micro_usd.saturating_add(actual_cost);
        let trip_event = if g.tripped.is_none() {
            let total_tokens = g
                .input_tokens
                .saturating_add(g.output_tokens)
                .saturating_add(g.cached_input_tokens);
            if let Some(max_tok) = g.policy.max_tokens {
                if total_tokens > max_tok {
                    let reason = CircuitTripReason::TokenLimitExceeded {
                        used_tokens: total_tokens,
                        limit_tokens: max_tok,
                    };
                    g.tripped = Some(reason.clone());
                    let snap = self.snapshot_locked(&g);
                    Some(EgressGuardEvent::CircuitTripped {
                        org_id: self.org_id.clone(),
                        agent_id: self.agent_id.clone(),
                        reason,
                        usage: snap,
                    })
                } else {
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                if let Some(max_cost) = g.policy.max_cost_micro_usd {
                    if g.spent_cost_micro_usd > max_cost {
                        let reason = CircuitTripReason::SessionBudgetExceeded {
                            spent_micro_usd: g.spent_cost_micro_usd,
                            limit_micro_usd: max_cost,
                        };
                        g.tripped = Some(reason.clone());
                        let snap = self.snapshot_locked(&g);
                        return Some(EgressGuardEvent::CircuitTripped {
                            org_id: self.org_id.clone(),
                            agent_id: self.agent_id.clone(),
                            reason,
                            usage: snap,
                        });
                    }
                }
                None
            })
        } else {
            None
        };
        drop(g);

        if let (Some(ref pool), Some(pr)) = (pool, pool_res) {
            pool.settle(pr, actual_cost, actual_tokens);
        }
        trip_event
    }

    pub fn cancel_reservation(&self, mut res: PreFlightReservation) {
        res.settled = true;
        res.breaker = None;
        let pool_res = res.pool_reservation.take();
        let pool = res.shared_pool.take();
        self.release_unsettled_fields(
            res.reserved_cost_micro_usd,
            res.reserved_tokens,
            res.had_loop_update,
            res.prev_last_tool_turn.take(),
            res.prev_loop_streak,
            pool_res,
            pool,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn release_unsettled_fields(
        &self,
        reserved_cost_micro_usd: u64,
        reserved_tokens: u64,
        had_loop_update: bool,
        prev_last_tool_turn: Option<String>,
        prev_loop_streak: u32,
        pool_reservation: Option<PoolReservation>,
        shared_pool: Option<Arc<SharedBudgetPool>>,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pool = shared_pool.or_else(|| g.shared_pool.clone());
        g.requests = g.requests.saturating_sub(1);
        g.inflight_tokens = g.inflight_tokens.saturating_sub(reserved_tokens);
        g.inflight_cost_micro_usd = g
            .inflight_cost_micro_usd
            .saturating_sub(reserved_cost_micro_usd);
        if had_loop_update && g.tripped.is_none() {
            g.last_tool_turn = prev_last_tool_turn;
            g.loop_streak = prev_loop_streak;
        }
        drop(g);

        if let (Some(ref pool), Some(pool_res)) = (pool, pool_reservation) {
            pool.release(pool_res);
        }
    }

    fn snapshot_locked(&self, g: &SessionBreakerInner) -> UsageSnapshot {
        UsageSnapshot {
            input_tokens: g.input_tokens,
            output_tokens: g.output_tokens,
            cached_input_tokens: g.cached_input_tokens,
            requests: g.requests,
            cost_micro_usd: g.spent_cost_micro_usd,
            pseudonyms_active: 0,
            pseudonym_replacements: 0,
            dlp_blocks: self.dlp_blocks.load(Ordering::Relaxed),
            tripped: g.tripped.clone(),
            registry: None,
        }
    }
}

/// Automatically injects `stream_options.include_usage = true` for streaming OpenAI Chat
/// Completions calls when budget accounting is enabled so upstream reports final token usage.
pub fn maybe_inject_openai_include_usage(domain: &str, path: &str, body: &[u8]) -> Option<Vec<u8>> {
    let lower_domain = domain.trim().to_ascii_lowercase();
    if lower_domain == "api.mistral.ai" || lower_domain.ends_with(".mistral.ai") {
        return None;
    }
    let clean_path = path.split(['?', '#']).next().unwrap_or(path).trim_end_matches('/');
    let is_openai_chat = (domain.eq_ignore_ascii_case("api.openai.com")
        && clean_path.contains("/chat/completions"))
        || clean_path.ends_with("/v1/chat/completions");
    if !is_openai_chat || body.is_empty() {
        return None;
    }
    let mut val: Value = serde_json::from_slice(body).ok()?;
    let obj = val.as_object_mut()?;
    if obj.get("stream").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    match obj.get_mut("stream_options") {
        Some(Value::Object(so)) => {
            if so.get("include_usage").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            so.insert("include_usage".to_string(), Value::Bool(true));
        }
        Some(Value::Null) | None => {
            obj.insert("stream_options".to_string(), json!({ "include_usage": true }));
        }
        Some(_) => return None,
    }
    serde_json::to_vec(&val).ok()
}

/// Formats a non-retryable SDK-compatible HTTP JSON error response (`402 Payment Required` for
/// budget/token/request caps, `400 Bad Request` for loop detection) with NO `Retry-After` header
/// so upstream SDKs fail fast with actionable operator recovery guidance instead of hanging.
pub(crate) fn format_tripwire_http_response(
    reason: &CircuitTripReason,
    projected_cost_micro_usd: Option<u64>,
    projected_tokens: Option<u64>,
) -> String {
    let (status_line, err_type, msg) = match reason {
        CircuitTripReason::SessionBudgetExceeded {
            spent_micro_usd,
            limit_micro_usd,
        } => {
            let spent = *spent_micro_usd as f64 / 1_000_000.0;
            let limit = *limit_micro_usd as f64 / 1_000_000.0;
            let message = match projected_cost_micro_usd {
                Some(proj) if proj > 0 && *spent_micro_usd < *limit_micro_usd => {
                    let proj_usd = proj as f64 / 1_000_000.0;
                    let total_usd = spent_micro_usd.saturating_add(proj) as f64 / 1_000_000.0;
                    format!(
                        "Aegis OS budget circuit breaker blocked request: spent ${spent:.4} + projected ${proj_usd:.4} = ${total_usd:.4} > limit ${limit:.4}. Raise --max-cost, switch to a lower-cost model, or shorten the prompt/max_tokens."
                    )
                }
                _ => format!(
                    "Aegis OS budget circuit breaker tripped: spent ${spent:.4} / limit ${limit:.4}. Raise --max-cost or extend the session budget before retrying."
                ),
            };
            ("HTTP/1.1 402 Payment Required", "billing_error", message)
        }
        CircuitTripReason::PoolBudgetExceeded {
            pool_id,
            spent_micro_usd,
            limit_micro_usd,
        } => {
            let spent = *spent_micro_usd as f64 / 1_000_000.0;
            let limit = *limit_micro_usd as f64 / 1_000_000.0;
            let message = match projected_cost_micro_usd {
                Some(proj) if proj > 0 && *spent_micro_usd < *limit_micro_usd => {
                    let proj_usd = proj as f64 / 1_000_000.0;
                    let total_usd = spent_micro_usd.saturating_add(proj) as f64 / 1_000_000.0;
                    format!(
                        "Aegis OS shared pool '{pool_id}' budget blocked request: spent ${spent:.4} + projected ${proj_usd:.4} = ${total_usd:.4} > limit ${limit:.4}. Raise the pool --max-cost budget or reduce request size."
                    )
                }
                _ => format!(
                    "Aegis OS shared pool '{pool_id}' budget tripped (${spent:.4} / limit ${limit:.4}). Raise the pool --max-cost budget or extend the pool budget before retrying."
                ),
            };
            ("HTTP/1.1 402 Payment Required", "billing_error", message)
        }
        CircuitTripReason::TokenLimitExceeded {
            used_tokens,
            limit_tokens,
        } => {
            let message = match projected_tokens {
                Some(proj) if proj > 0 && *used_tokens < *limit_tokens => {
                    let total = used_tokens.saturating_add(proj);
                    format!(
                        "Aegis OS token circuit breaker blocked request: used {used_tokens} + projected {proj} = {total} tokens > limit {limit_tokens}. Raise --max-tokens, reduce max_tokens, or shorten the conversation."
                    )
                }
                _ => format!(
                    "Aegis OS token circuit breaker tripped ({used_tokens} / {limit_tokens} tokens). Raise --max-tokens or extend the session token budget before retrying."
                ),
            };
            ("HTTP/1.1 402 Payment Required", "billing_error", message)
        }
        CircuitTripReason::RequestLimitExceeded {
            requests,
            limit_requests,
        } => (
            "HTTP/1.1 402 Payment Required",
            "billing_error",
            format!(
                "Aegis OS request circuit breaker tripped ({requests} / {limit_requests} requests). Raise --max-requests or extend the session request budget before retrying."
            ),
        ),
        CircuitTripReason::LoopDetected {
            streak,
            threshold,
            tool_signature,
        } => (
            "HTTP/1.1 400 Bad Request",
            "invalid_request_error",
            format!(
                "Aegis OS loop detector tripped: repeated tool call '{tool_signature}' {streak} times (threshold {threshold}). Send a fresh non-tool user prompt to auto-reset, change approach, or raise --max-loop-streak."
            ),
        ),
    };
    let body = json!({
        "type": "error",
        "error": {
            "type": err_type,
            "code": "aegis_circuit_tripped",
            "message": msg,
        },
        "aegis_trip_reason": reason,
    })
    .to_string();
    format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

/// Legacy wrapper kept for API compatibility; emits non-retryable `402`/`400` responses
/// without `Retry-After`.
pub fn format_tripwire_http_429(reason: &CircuitTripReason) -> String {
    format_tripwire_http_response(reason, None, None)
}

struct ToolTurnFingerprint {
    signature: String,
    display_name: String,
}

fn sha256_short(input: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    hex::encode(&h.finalize()[..12])
}

fn make_tool_fingerprint(
    provider: &str,
    name: &str,
    failing: bool,
    input_str: &str,
    output_str: &str,
) -> ToolTurnFingerprint {
    let state = if failing { "fail" } else { "same" };
    let key = format!(
        "{provider}:{name}:{state}:{}:{}",
        sha256_short(input_str),
        sha256_short(output_str)
    );
    ToolTurnFingerprint {
        signature: sha256_short(&key),
        display_name: name.to_string(),
    }
}

fn is_fresh_non_tool_human_turn(req: &Value) -> bool {
    if let Some(messages) = req.get("messages").and_then(|v| v.as_array()) {
        if let Some(last) = messages.last() {
            if last.get("role").and_then(|v| v.as_str()) == Some("user") {
                return match last.get("content") {
                    Some(Value::String(_)) => true,
                    Some(Value::Array(blocks)) => {
                        !blocks.is_empty()
                            && !blocks
                                .iter()
                                .any(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
                    }
                    _ => false,
                };
            }
            return false;
        }
    }
    if let Some(input_val) = req.get("input") {
        if input_val.is_string() {
            return true;
        }
        if let Some(items) = input_val.as_array() {
            if let Some(last) = items.last() {
                return last.get("type").and_then(|v| v.as_str()) != Some("function_call_output")
                    && last.get("role").and_then(|v| v.as_str()) == Some("user");
            }
            return false;
        }
    }
    if let Some(contents) = req.get("contents").and_then(|v| v.as_array()) {
        if let Some(last) = contents.last() {
            let role = last.get("role").and_then(|v| v.as_str()).unwrap_or("user");
            if role == "user" {
                return last
                    .get("parts")
                    .and_then(|v| v.as_array())
                    .is_some_and(|parts| {
                        !parts.is_empty()
                            && !parts.iter().any(|p| p.get("functionResponse").is_some())
                    });
            }
        }
    }
    false
}

fn result_looks_like_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("\"is_error\":true")
        || lower.contains("\"is_error\": true")
        || lower.contains("error:")
        || lower.contains("failed")
        || lower.contains("denied")
        || lower.contains("forbidden")
        || lower.contains("timed out")
        || lower.contains("traceback")
        || lower.contains("exception")
        || (lower.contains("exit code") && !lower.contains("exit code 0") && !lower.contains("exit code: 0"))
}

fn extract_latest_tool_turn_fingerprint(req: &Value) -> Option<ToolTurnFingerprint> {
    // 1. Anthropic Messages API (`messages[]` with assistant `tool_use` + user `tool_result`).
    if let Some(messages) = req.get("messages").and_then(|v| v.as_array()) {
        if let Some(last) = messages.last() {
            let role = last.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if role == "user" {
                if let Some(blocks) = last.get("content").and_then(|v| v.as_array()) {
                    if let Some(tr) = blocks
                        .iter()
                        .rev()
                        .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_result"))
                    {
                        let tool_use_id = tr.get("tool_use_id").and_then(|v| v.as_str()).unwrap_or("");
                        let is_err = tr.get("is_error").and_then(|v| v.as_bool()) == Some(true);
                        let res_text = tr
                            .get("content")
                            .map(|c| c.to_string())
                            .unwrap_or_default();
                        let failing = is_err || result_looks_like_failure(&res_text);
                        for prev in messages.iter().rev().skip(1) {
                            if prev.get("role").and_then(|v| v.as_str()) != Some("assistant") {
                                continue;
                            }
                            if let Some(pblocks) = prev.get("content").and_then(|v| v.as_array()) {
                                if let Some(tu) = pblocks.iter().find(|b| {
                                    b.get("type").and_then(|t| t.as_str()) == Some("tool_use")
                                        && (tool_use_id.is_empty()
                                            || b.get("id").and_then(|i| i.as_str()) == Some(tool_use_id))
                                }) {
                                    let name = tu.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                                    let input_str = tu.get("input").map(|v| v.to_string()).unwrap_or_default();
                                    return Some(make_tool_fingerprint(
                                        "anthropic",
                                        name,
                                        failing,
                                        &input_str,
                                        &res_text,
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            // 2. OpenAI Chat Completions (`role: "tool"` + matching `assistant.tool_calls`).
            if role == "tool" {
                let call_id = last.get("tool_call_id").and_then(|v| v.as_str()).unwrap_or("");
                let res_text = last
                    .get("content")
                    .map(|c| c.to_string())
                    .unwrap_or_default();
                let failing = result_looks_like_failure(&res_text);
                for prev in messages.iter().rev().skip(1) {
                    if prev.get("role").and_then(|v| v.as_str()) != Some("assistant") {
                        continue;
                    }
                    if let Some(tcs) = prev.get("tool_calls").and_then(|v| v.as_array()) {
                        if let Some(tc) = tcs.iter().find(|tc| {
                            call_id.is_empty() || tc.get("id").and_then(|i| i.as_str()) == Some(call_id)
                        }) {
                            let name = tc
                                .pointer("/function/name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("tool");
                            let args_str = tc
                                .pointer("/function/arguments")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            return Some(make_tool_fingerprint(
                                "openai",
                                name,
                                failing,
                                args_str,
                                &res_text,
                            ));
                        }
                    }
                }
            }
        }
    }

    // 3. OpenAI Responses API (`input[]` trailing `function_call_output`).
    if let Some(input_items) = req.get("input").and_then(|v| v.as_array()) {
        if let Some(last) = input_items.last() {
            if last.get("type").and_then(|v| v.as_str()) == Some("function_call_output") {
                let call_id = last.get("call_id").and_then(|v| v.as_str()).unwrap_or("");
                let out_str = last.get("output").map(|v| v.to_string()).unwrap_or_default();
                let failing = result_looks_like_failure(&out_str);
                for prev in input_items.iter().rev().skip(1) {
                    if prev.get("type").and_then(|v| v.as_str()) == Some("function_call")
                        && (call_id.is_empty()
                            || prev.get("call_id").and_then(|v| v.as_str()) == Some(call_id))
                    {
                        let name = prev.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                        let args_str = prev.get("arguments").and_then(|v| v.as_str()).unwrap_or("");
                        return Some(make_tool_fingerprint(
                            "responses",
                            name,
                            failing,
                            args_str,
                            &out_str,
                        ));
                    }
                }
            }
        }
    }

    // 4. Gemini (`contents[]` trailing `functionResponse` + prior `functionCall`).
    if let Some(contents) = req.get("contents").and_then(|v| v.as_array()) {
        if let Some(last) = contents.last() {
            if let Some(parts) = last.get("parts").and_then(|v| v.as_array()) {
                if let Some(fr) = parts.iter().rev().find_map(|p| p.get("functionResponse")) {
                    let name = fr.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
                    let resp_str = fr.get("response").map(|v| v.to_string()).unwrap_or_default();
                    let failing = result_looks_like_failure(&resp_str);
                    for prev in contents.iter().rev().skip(1) {
                        if let Some(pparts) = prev.get("parts").and_then(|v| v.as_array()) {
                            if let Some(fc) = pparts.iter().rev().find_map(|p| p.get("functionCall")) {
                                if fc.get("name").and_then(|v| v.as_str()) == Some(name) {
                                    let args_str = fc.get("args").map(|v| v.to_string()).unwrap_or_default();
                                    return Some(make_tool_fingerprint(
                                        "gemini",
                                        name,
                                        failing,
                                        &args_str,
                                        &resp_str,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

/// Accumulates token usage metrics across SSE frames or non-streaming JSON responses.
#[derive(Debug, Default)]
pub struct UsageAccumulator {
    report: UsageReport,
    observed_bytes: u64,
    inclusive_input_max: u64,
    inclusive_cached_max: u64,
    anthropic_input_max: u64,
    anthropic_cache_creation_max: u64,
    anthropic_cache_read_max: u64,
    saw_inclusive: bool,
    saw_anthropic: bool,
}

impl UsageAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_report(self) -> UsageReport {
        self.report
    }

    pub(crate) fn into_report_with_bytes(self) -> (UsageReport, u64) {
        (self.report, self.observed_bytes)
    }

    fn refresh_input_totals(&mut self) {
        let mut input = 0u64;
        let mut cached = 0u64;
        if self.saw_inclusive {
            input = input.saturating_add(
                self.inclusive_input_max
                    .saturating_sub(self.inclusive_cached_max),
            );
            cached = cached.saturating_add(self.inclusive_cached_max);
        }
        if self.saw_anthropic {
            // Anthropic `cache_creation_input_tokens` are billed at cache-write (>=1x input)
            // rather than discounted cache-read rate (`cached_input_tokens`).
            input = input
                .saturating_add(self.anthropic_input_max)
                .saturating_add(self.anthropic_cache_creation_max);
            cached = cached.saturating_add(self.anthropic_cache_read_max);
        }
        self.report.input_tokens = input;
        self.report.cached_input_tokens = cached;
    }

    pub fn observe_json(&mut self, val: &Value) {
        if let Some(m) = val
            .get("model")
            .or_else(|| val.pointer("/message/model"))
            .or_else(|| val.get("modelVersion"))
            .and_then(|v| v.as_str())
        {
            if !m.trim().is_empty() {
                self.report.model = m.to_string();
            }
        }

        // Anthropic `message_start` wraps usage under `/message/usage`; `message_delta` and
        // non-streaming JSON place it under `/usage`.
        for u in [val.pointer("/message/usage"), val.get("usage")]
            .into_iter()
            .flatten()
        {
            if let Some(out) = u
                .get("output_tokens")
                .or_else(|| u.get("completion_tokens"))
                .and_then(|v| v.as_u64())
            {
                self.report.output_tokens = self.report.output_tokens.max(out);
            }

            let is_openai_chat =
                u.get("prompt_tokens").is_some() || u.get("prompt_tokens_details").is_some();
            let is_openai_responses_usage = u.get("input_tokens_details").is_some();

            if is_openai_chat || is_openai_responses_usage {
                self.saw_inclusive = true;
                if let Some(inp) = u
                    .get("prompt_tokens")
                    .or_else(|| u.get("input_tokens"))
                    .and_then(|v| v.as_u64())
                {
                    self.inclusive_input_max = self.inclusive_input_max.max(inp);
                }
                if let Some(cached) = u
                    .pointer("/prompt_tokens_details/cached_tokens")
                    .or_else(|| u.pointer("/input_tokens_details/cached_tokens"))
                    .and_then(|v| v.as_u64())
                {
                    self.inclusive_cached_max = self.inclusive_cached_max.max(cached);
                }
            } else {
                let has_anthropic_fields = u.get("input_tokens").is_some()
                    || u.get("cache_read_input_tokens").is_some()
                    || u.get("cache_creation_input_tokens").is_some();
                if has_anthropic_fields {
                    self.saw_anthropic = true;
                    if let Some(inp) = u.get("input_tokens").and_then(|v| v.as_u64()) {
                        self.anthropic_input_max = self.anthropic_input_max.max(inp);
                    }
                    if let Some(cache_read) =
                        u.get("cache_read_input_tokens").and_then(|v| v.as_u64())
                    {
                        self.anthropic_cache_read_max =
                            self.anthropic_cache_read_max.max(cache_read);
                    }
                    if let Some(cache_create) =
                        u.get("cache_creation_input_tokens").and_then(|v| v.as_u64())
                    {
                        self.anthropic_cache_creation_max =
                            self.anthropic_cache_creation_max.max(cache_create);
                    }
                }
            }
        }

        // OpenAI Responses API `response.completed` wraps usage at `/response/usage`.
        if let Some(ru) = val.pointer("/response/usage") {
            if let Some(m) = val.pointer("/response/model").and_then(|v| v.as_str()) {
                if !m.trim().is_empty() {
                    self.report.model = m.to_string();
                }
            }
            self.saw_inclusive = true;
            if let Some(inp) = ru.get("input_tokens").and_then(|v| v.as_u64()) {
                self.inclusive_input_max = self.inclusive_input_max.max(inp);
            }
            if let Some(out) = ru.get("output_tokens").and_then(|v| v.as_u64()) {
                self.report.output_tokens = self.report.output_tokens.max(out);
            }
            if let Some(cached) = ru
                .pointer("/input_tokens_details/cached_tokens")
                .and_then(|v| v.as_u64())
            {
                self.inclusive_cached_max = self.inclusive_cached_max.max(cached);
            }
        }

        // Gemini `usageMetadata` (promptTokenCount includes cachedContentTokenCount).
        if let Some(gm) = val.get("usageMetadata") {
            self.saw_inclusive = true;
            if let Some(inp) = gm.get("promptTokenCount").and_then(|v| v.as_u64()) {
                self.inclusive_input_max = self.inclusive_input_max.max(inp);
            }
            if let Some(out) = gm.get("candidatesTokenCount").and_then(|v| v.as_u64()) {
                self.report.output_tokens = self.report.output_tokens.max(out);
            }
            if let Some(cached) = gm.get("cachedContentTokenCount").and_then(|v| v.as_u64()) {
                self.inclusive_cached_max = self.inclusive_cached_max.max(cached);
            }
        }

        self.refresh_input_totals();
    }

    pub fn observe_body_bytes(&mut self, body: &[u8]) {
        if body.is_empty() {
            return;
        }
        self.observed_bytes = self.observed_bytes.saturating_add(body.len() as u64);
        if let Ok(val) = serde_json::from_slice::<Value>(body) {
            self.observe_json(&val);
            return;
        }
        let text = String::from_utf8_lossy(body);
        for line in text.lines() {
            if let Some(rest) = line.trim_end_matches('\r').strip_prefix("data:") {
                let payload = rest.trim();
                if payload != "[DONE]" {
                    if let Ok(val) = serde_json::from_str::<Value>(payload) {
                        self.observe_json(&val);
                    }
                }
            }
        }
    }
}

const MAX_CHUNK_SIZE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 64 * 1024;
const MAX_CHUNK_TRAILERS: usize = 32;

/// Incremental HTTP `Transfer-Encoding: chunked` decoder yielding exact de-chunked body slices.
#[derive(Debug, Default)]
pub struct HttpChunkedDecoder {
    buf: Vec<u8>,
    state: ChunkDecodeState,
    trailer_lines: usize,
}

#[derive(Debug, Default)]
enum ChunkDecodeState {
    #[default]
    SizeLine,
    Data {
        remaining: usize,
    },
    Trailer,
    Done,
}

impl HttpChunkedDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, ChunkDecodeState::Done)
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            match self.state {
                ChunkDecodeState::Done => break,
                ChunkDecodeState::SizeLine => {
                    let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        if self.buf.len() > MAX_CHUNK_LINE_BYTES {
                            return Err(format!(
                                "chunk size line exceeds {} byte limit",
                                MAX_CHUNK_LINE_BYTES
                            ));
                        }
                        break;
                    };
                    if pos > MAX_CHUNK_LINE_BYTES {
                        return Err(format!(
                            "chunk size line exceeds {} byte limit",
                            MAX_CHUNK_LINE_BYTES
                        ));
                    }
                    let line = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                    self.buf.drain(..pos + 2);
                    let hex_part = line.split(';').next().unwrap_or("").trim();
                    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("invalid chunked size line: '{line}'"));
                    }
                    let size = usize::from_str_radix(hex_part, 16)
                        .map_err(|_| format!("invalid chunked size line: '{line}'"))?;
                    if size > MAX_CHUNK_SIZE_BYTES {
                        return Err(format!(
                            "chunk size {size} exceeds {} byte limit",
                            MAX_CHUNK_SIZE_BYTES
                        ));
                    }
                    if size == 0 {
                        self.state = ChunkDecodeState::Trailer;
                    } else {
                        self.state = ChunkDecodeState::Data { remaining: size };
                    }
                }
                ChunkDecodeState::Data { remaining } => {
                    let need = remaining
                        .checked_add(2)
                        .ok_or_else(|| "chunk size overflow".to_string())?;
                    if self.buf.len() < need {
                        let take = self.buf.len().min(remaining);
                        if take > 0 {
                            out.extend_from_slice(&self.buf[..take]);
                            self.buf.drain(..take);
                            let new_remaining = remaining.saturating_sub(take);
                            self.state = ChunkDecodeState::Data {
                                remaining: new_remaining,
                            };
                            if new_remaining == 0 {
                                continue;
                            }
                        }
                        if remaining == 0
                            && self.buf.len() == 1
                            && self.buf[0] != b'\r'
                            && self.buf[0] != b'\n'
                        {
                            return Err("invalid chunk terminator".to_string());
                        }
                        break;
                    }
                    if remaining > 0 {
                        out.extend_from_slice(&self.buf[..remaining]);
                        self.buf.drain(..remaining);
                    }
                    if self.buf.len() >= 2 && &self.buf[..2] == b"\r\n" {
                        self.buf.drain(..2);
                        self.state = ChunkDecodeState::SizeLine;
                    } else {
                        return Err("invalid chunk terminator".to_string());
                    }
                }
                ChunkDecodeState::Trailer => {
                    if self.buf.starts_with(b"\r\n") {
                        self.buf.drain(..2);
                        self.state = ChunkDecodeState::Done;
                        break;
                    }
                    if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                        if pos > MAX_CHUNK_LINE_BYTES {
                            return Err(format!(
                                "chunk trailer line exceeds {} byte limit",
                                MAX_CHUNK_LINE_BYTES
                            ));
                        }
                        self.trailer_lines += 1;
                        if self.trailer_lines > MAX_CHUNK_TRAILERS {
                            return Err("too many chunk trailer lines".to_string());
                        }
                        self.buf.drain(..pos + 2);
                    } else {
                        if self.buf.len() > MAX_CHUNK_LINE_BYTES {
                            return Err(format!(
                                "chunk trailer line exceeds {} byte limit",
                                MAX_CHUNK_LINE_BYTES
                            ));
                        }
                        break;
                    }
                }
            }
        }
        Ok(out)
    }
}

const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Zero-latency passthrough usage extractor used when budget tracking is active without body rewriting.
pub struct StreamingUsageTap {
    chunked: Option<HttpChunkedDecoder>,
    is_sse: bool,
    line_buf: Vec<u8>,
    discard_until_newline: bool,
    json_buf: Vec<u8>,
    observed_bytes: u64,
    accumulator: UsageAccumulator,
}

impl StreamingUsageTap {
    pub fn new(is_chunked: bool, is_sse: bool) -> Self {
        Self {
            chunked: if is_chunked {
                Some(HttpChunkedDecoder::new())
            } else {
                None
            },
            is_sse,
            line_buf: Vec::new(),
            discard_until_newline: false,
            json_buf: Vec::new(),
            observed_bytes: 0,
            accumulator: UsageAccumulator::new(),
        }
    }

    pub fn push_wire_bytes(&mut self, bytes: &[u8]) {
        let decoded = if let Some(ref mut dec) = self.chunked {
            match dec.push(bytes) {
                Ok(v) => v,
                Err(_) => return,
            }
        } else {
            bytes.to_vec()
        };
        if decoded.is_empty() {
            return;
        }
        self.observed_bytes = self.observed_bytes.saturating_add(decoded.len() as u64);
        if self.is_sse {
            let mut slice = decoded.as_slice();
            if self.discard_until_newline {
                if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    self.discard_until_newline = false;
                    slice = &slice[pos + 1..];
                } else {
                    return;
                }
            }
            self.line_buf.extend_from_slice(slice);
            while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.line_buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&line);
                if let Some(rest) = s.trim_end_matches(['\r', '\n']).strip_prefix("data:") {
                    let payload = rest.trim();
                    if payload != "[DONE]" {
                        if let Ok(val) = serde_json::from_str::<Value>(payload) {
                            self.accumulator.observe_json(&val);
                        }
                    }
                }
            }
            if self.line_buf.len() > MAX_SSE_LINE_BYTES {
                self.line_buf.clear();
                self.discard_until_newline = true;
            }
        } else if self.json_buf.len() < 2usize * 1024 * 1024 {
            let avail = (2usize * 1024 * 1024).saturating_sub(self.json_buf.len());
            let take = avail.min(decoded.len());
            self.json_buf.extend_from_slice(&decoded[..take]);
        }
    }

    pub fn finish(self) -> UsageReport {
        self.finish_with_bytes().0
    }

    pub(crate) fn finish_with_bytes(mut self) -> (UsageReport, u64) {
        if self.is_sse && !self.line_buf.is_empty() {
            let s = String::from_utf8_lossy(&self.line_buf);
            if let Some(rest) = s.trim_end_matches(['\r', '\n']).strip_prefix("data:") {
                let payload = rest.trim();
                if payload != "[DONE]" {
                    if let Ok(val) = serde_json::from_str::<Value>(payload) {
                        self.accumulator.observe_json(&val);
                    }
                }
            }
        } else if !self.is_sse && !self.json_buf.is_empty() {
            self.accumulator.observe_body_bytes(&self.json_buf);
        }
        (self.accumulator.into_report(), self.observed_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_budget_pool_100_concurrent_requests_never_overshoots() {
        let pool = Arc::new(SharedBudgetPool::new(
            "pool-race",
            Some(1_000), // 1,000 micro-USD ($0.001)
            Some(5_000), // 5,000 tokens
        ));
        let pricing = Arc::new(ModelPricingTable::new());
        let mut handles = Vec::new();
        let granted_count = Arc::new(AtomicU32::new(0));

        // 100 concurrent lanes each requesting 100 micro-USD + 400 tokens => at most 10 succeed!
        for _ in 0..100 {
            let p = pool.clone();
            let cnt = granted_count.clone();
            let _pr = pricing.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(res) = p.try_reserve(100, 400, None, 0) {
                    cnt.fetch_add(1, Ordering::AcqRel);
                    // Simulate settlement equal to reservation.
                    p.settle(res, 100, 400);
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(granted_count.load(Ordering::Acquire), 10);
        assert_eq!(pool.spent_cost_micro_usd(), 1_000);
        assert_eq!(pool.used_tokens(), 4_000);
    }

    #[test]
    fn loop_detector_trips_on_4_identical_failing_tool_turns_and_extend_unblocks() {
        let pricing = ModelPricingTable::new();
        let breaker = Arc::new(SessionBreakerState::new(
            "acme",
            "coder-1",
            BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: Some(500_000),
                max_requests: None,
                max_identical_loop_streak: 4,
            },
            None,
            None,
        ));
        let req_body = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": "tu_1",
                        "name": "proc_exec",
                        "input": { "command": "cargo test --locked" }
                    }]
                },
                {
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": "tu_1",
                        "is_error": true,
                        "content": "error: linker cc failed"
                    }]
                }
            ]
        }))
        .unwrap();

        for i in 1..=3 {
            let res = breaker
                .pre_flight_check_and_reserve(&req_body, &pricing)
                .unwrap_or_else(|e| panic!("turn {i} should pass: {e:?}"));
            breaker.settle_reservation(
                res,
                &UsageReport {
                    model: "claude-sonnet-4-5".to_string(),
                    input_tokens: 100,
                    output_tokens: 20,
                    cached_input_tokens: 0,
                },
                &pricing,
            );
        }

        // Turn 4 trips LoopDetected!
        let err = breaker
            .pre_flight_check_and_reserve(&req_body, &pricing)
            .unwrap_err();
        assert!(matches!(
            err.0,
            CircuitTripReason::LoopDetected {
                streak: 4,
                threshold: 4,
                ..
            }
        ));
        assert!(err.1.is_some(), "initial trip must emit CircuitTripped event");

        // Subsequent call while tripped remains blocked and avoids duplicate initial event.
        let err2 = breaker
            .pre_flight_check_and_reserve(&req_body, &pricing)
            .unwrap_err();
        assert!(err2.1.is_none());

        // Human extends budget & resets tripwire.
        let ev = breaker.extend_budget(100_000, 0, 0);
        assert!(matches!(ev, EgressGuardEvent::BudgetExtended { .. }));
        let res_after = breaker
            .pre_flight_check_and_reserve(&req_body, &pricing)
            .expect("extend_budget resets tripped state");
        breaker.cancel_reservation(res_after);
    }

    #[test]
    fn openai_streaming_auto_injects_include_usage_and_accounts_tokens() {
        let req = serde_json::to_vec(&json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .unwrap();
        let injected =
            maybe_inject_openai_include_usage("api.openai.com", "/v1/chat/completions", &req)
                .unwrap();
        let v: Value = serde_json::from_slice(&injected).unwrap();
        assert_eq!(v["stream_options"]["include_usage"], true);

        let mut tap = StreamingUsageTap::new(false, true);
        tap.push_wire_bytes(
            b"data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n",
        );
        tap.push_wire_bytes(
            b"data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":300,\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\n",
        );
        tap.push_wire_bytes(b"data: [DONE]\n\n");
        let report = tap.finish();
        assert_eq!(report.model, "gpt-4o");
        // OpenAI `prompt_tokens` (1200) includes `cached_tokens` (200); normalized to 1000 uncached + 200 cached.
        assert_eq!(report.input_tokens, 1000);
        assert_eq!(report.output_tokens, 300);
        assert_eq!(report.cached_input_tokens, 200);
        assert_eq!(report.total_tokens(), 1500);
    }

    #[test]
    fn preflight_reserves_requested_max_output_tokens_and_anthropic_cache_creation_not_discounted() {
        let pricing = ModelPricingTable::new();
        // Budget = $0.02 (20_000 micro-USD); claude-sonnet-4-5 output = $15/MTok.
        // Requesting max_tokens=4000 caps preflight output reserve at 2048 -> 2048 * 15 = 30_720 micro-USD > 20_000 -> blocked preflight.
        // Unexecuted oversize preflight rejection must NOT permanently latch `tripped`, so a smaller request succeeds!
        let breaker = Arc::new(SessionBreakerState::new(
            "acme",
            "coder-1",
            BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: Some(20_000),
                max_requests: None,
                max_identical_loop_streak: 0,
            },
            None,
            None,
        ));
        let req_body = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 4000,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .unwrap();
        let rej = breaker
            .pre_flight_check_and_reserve_with_detail(&req_body, &pricing)
            .unwrap_err();
        assert!(matches!(
            rej.reason,
            CircuitTripReason::SessionBudgetExceeded {
                spent_micro_usd: 0,
                limit_micro_usd: 20_000
            }
        ));
        assert!(rej.event.is_none(), "single oversize preflight must not latch CircuitTripped");
        assert!(breaker.snapshot(0, 0).tripped.is_none());
        let http_err = format_tripwire_http_response(
            &rej.reason,
            rej.projected_cost_micro_usd,
            rej.projected_tokens,
        );
        assert!(http_err.starts_with("HTTP/1.1 402 Payment Required"), "{http_err}");
        assert!(!http_err.contains("Retry-After"), "{http_err}");
        assert!(http_err.contains("spent $0.0000 + projected $"), "{http_err}");
        assert!(!http_err.contains("$0.0000 >="), "{http_err}");

        // A smaller request on the same un-tripped session succeeds.
        let small_body = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .unwrap();
        let ok_res = breaker
            .pre_flight_check_and_reserve(&small_body, &pricing)
            .expect("unlatched session must accept smaller follow-up request");
        breaker.cancel_reservation(ok_res);

        // Anthropic cache_creation_input_tokens is not discounted to 0.1x cached rate.
        let mut acc = UsageAccumulator::new();
        acc.observe_json(&json!({
            "model": "claude-sonnet-4-5",
            "usage": {
                "input_tokens": 100,
                "cache_creation_input_tokens": 1000,
                "cache_read_input_tokens": 2000,
                "output_tokens": 50
            }
        }));
        let report = acc.into_report();
        assert_eq!(report.input_tokens, 1100);
        assert_eq!(report.cached_input_tokens, 2000);
        assert_eq!(report.output_tokens, 50);
    }

    #[test]
    fn turn1_with_64k_max_tokens_does_not_brick_2_dollar_budget() {
        let pricing = ModelPricingTable::new();
        let breaker = Arc::new(SessionBreakerState::new(
            "acme",
            "claude-code",
            BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: Some(2_000_000), // $2.00
                max_requests: None,
                max_identical_loop_streak: 4,
            },
            None,
            None,
        ));
        let turn1 = serde_json::to_vec(&json!({
            "model": "claude-opus-4-6",
            "max_tokens": 64000,
            "messages": [{"role": "user", "content": "Hello"}]
        }))
        .unwrap();
        let res = breaker
            .pre_flight_check_and_reserve(&turn1, &pricing)
            .expect("64k max_tokens must not brick Turn 1 on $2.00 budget");
        assert!(res.reserved_cost_micro_usd < 200_000);
        breaker.cancel_reservation(res);
    }

    #[test]
    fn loop_detector_allows_changing_failing_outputs_and_autoclears_on_human_turn() {
        let pricing = ModelPricingTable::new();
        let breaker = Arc::new(SessionBreakerState::new(
            "acme",
            "coder-loop",
            BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: Some(5_000_000),
                max_requests: None,
                max_identical_loop_streak: 3,
            },
            None,
            None,
        ));

        // 1. Failing tool turns with CHANGING outputs (iterative debugging / polling) do not trip.
        for i in 1..=5 {
            let body = serde_json::to_vec(&json!({
                "model": "claude-sonnet-4-5",
                "messages": [
                    {
                        "role": "assistant",
                        "content": [{
                            "type": "tool_use",
                            "id": format!("tu_{i}"),
                            "name": "proc_exec",
                            "input": { "command": "cargo test" }
                        }]
                    },
                    {
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": format!("tu_{i}"),
                            "is_error": true,
                            "content": format!("error: test_{i} failed on line {i}")
                        }]
                    }
                ]
            }))
            .unwrap();
            let res = breaker
                .pre_flight_check_and_reserve(&body, &pricing)
                .unwrap_or_else(|e| panic!("changing output turn {i} should not trip: {e:?}"));
            breaker.cancel_reservation(res);
        }

        // 2. Identical failing outputs DO trip on streak 3 -> formatted as 400 invalid_request_error.
        let same_body = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{
                        "type": "tool_use",
                        "id": "tu_same",
                        "name": "proc_exec",
                        "input": { "command": "cargo test" }
                    }]
                },
                {
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": "tu_same",
                        "is_error": true,
                        "content": "error: identical failure"
                    }]
                }
            ]
        }))
        .unwrap();
        for _ in 0..2 {
            let res = breaker.pre_flight_check_and_reserve(&same_body, &pricing).unwrap();
            breaker.settle_reservation(
                res,
                &UsageReport {
                    model: "claude-sonnet-4-5".to_string(),
                    input_tokens: 100,
                    output_tokens: 20,
                    cached_input_tokens: 0,
                },
                &pricing,
            );
        }
        let err = breaker
            .pre_flight_check_and_reserve(&same_body, &pricing)
            .unwrap_err();
        assert!(matches!(err.0, CircuitTripReason::LoopDetected { .. }));
        let http_err = format_tripwire_http_response(&err.0, None, None);
        assert!(http_err.starts_with("HTTP/1.1 400 Bad Request"), "{http_err}");
        assert!(http_err.contains("invalid_request_error"), "{http_err}");
        assert!(!http_err.contains("Retry-After"), "{http_err}");

        // Retrying the same tool turn remains blocked.
        assert!(breaker.pre_flight_check_and_reserve(&same_body, &pricing).is_err());

        // 3. A fresh non-tool_result human turn auto-clears LoopDetected.
        let human_turn = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                { "role": "user", "content": "Stop running cargo test and read src/lib.rs instead." }
            ]
        }))
        .unwrap();
        let ok = breaker
            .pre_flight_check_and_reserve(&human_turn, &pricing)
            .expect("fresh human turn must auto-clear LoopDetected");
        breaker.cancel_reservation(ok);
        assert!(breaker.snapshot(0, 0).tripped.is_none());
    }

    #[test]
    fn chunked_decoder_rejects_usize_max_and_invalid_sizes_without_panic() {
        let mut dec = HttpChunkedDecoder::new();
        assert!(dec.push(b"ffffffffffffffff\r\n").is_err());

        let mut dec_plus = HttpChunkedDecoder::new();
        assert!(dec_plus.push(b"+10\r\n").is_err());

        let mut dec_huge = HttpChunkedDecoder::new();
        assert!(dec_huge.push(b"4000001\r\n").is_err());

        let mut dec_long_line = HttpChunkedDecoder::new();
        let long_line = vec![b'1'; MAX_CHUNK_LINE_BYTES + 1];
        assert!(dec_long_line.push(&long_line).is_err());
    }

    #[test]
    fn chunked_decoder_rejects_invalid_terminator_and_excess_trailers() {
        let mut dec = HttpChunkedDecoder::new();
        assert!(dec.push(b"5\r\nhelloXY").is_err());

        let mut dec_split = HttpChunkedDecoder::new();
        assert_eq!(dec_split.push(b"5\r\nhello").unwrap(), b"hello");
        assert!(dec_split.push(b"X").is_err());

        let mut dec_lf = HttpChunkedDecoder::new();
        assert!(dec_lf.push(b"5\r\nhello\n0\r\n\r\n").is_err());

        let mut dec_trailers = HttpChunkedDecoder::new();
        let mut wire = b"0\r\n".to_vec();
        for i in 0..=MAX_CHUNK_TRAILERS {
            wire.extend_from_slice(format!("X-T{i}: v\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        assert!(dec_trailers.push(&wire).is_err());

        let mut dec_ok = HttpChunkedDecoder::new();
        let out = dec_ok.push(b"5\r\nhello\r\n0\r\nX-Ok: 1\r\n\r\n").unwrap();
        assert_eq!(out, b"hello");
        assert!(dec_ok.is_done());
    }

    #[test]
    fn p1_17_cancel_reservation_restores_loop_streak_skips_mistral_and_image_tokens() {
        let pricing = ModelPricingTable::new();
        let breaker = Arc::new(SessionBreakerState::new(
            "org_502",
            "agent_502",
            BudgetPolicy {
                max_tokens: None,
                max_cost_micro_usd: None,
                max_requests: None,
                max_identical_loop_streak: 4,
            },
            None,
            None,
        ));
        let failing_turn = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [
                {
                    "role": "assistant",
                    "content": [{ "type": "tool_use", "id": "tu_1", "name": "bash", "input": {"cmd":"x"} }]
                },
                {
                    "role": "user",
                    "content": [{ "type": "tool_result", "tool_use_id": "tu_1", "is_error": true, "content": "error: timeout" }]
                }
            ]
        }))
        .unwrap();

        // 5 transient 502 cancellations must NOT trip LoopDetected.
        for i in 0..5 {
            let res = breaker
                .pre_flight_check_and_reserve(&failing_turn, &pricing)
                .unwrap_or_else(|e| panic!("transient 502 retry {i} should not trip: {e:?}"));
            breaker.cancel_reservation(res);
        }
        assert!(breaker.snapshot(0, 0).tripped.is_none());

        // 3 settled turns + 4th attempt DO trip LoopDetected.
        for _ in 0..3 {
            let res = breaker
                .pre_flight_check_and_reserve(&failing_turn, &pricing)
                .unwrap();
            breaker.settle_reservation(res, &UsageReport::default(), &pricing);
        }
        let tripped = breaker
            .pre_flight_check_and_reserve(&failing_turn, &pricing)
            .unwrap_err();
        assert!(matches!(tripped.0, CircuitTripReason::LoopDetected { streak: 4, .. }));

        // Mistral endpoints must skip stream_options.include_usage injection.
        assert!(maybe_inject_openai_include_usage(
            "api.mistral.ai",
            "/v1/chat/completions",
            br#"{"model":"mistral-large-latest","stream":true}"#,
        )
        .is_none());

        // Pre-flight image token estimation must not charge raw base64 byte length / 4.
        let big_b64 = "A".repeat(400_000);
        let img_req = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-5",
            "messages": [{
                "role": "user",
                "content": [
                    { "type": "text", "text": "Describe" },
                    { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": big_b64 } }
                ]
            }]
        }))
        .unwrap();
        let img_breaker = Arc::new(SessionBreakerState::new(
            "org_img",
            "agent_img",
            BudgetPolicy::default(),
            None,
            None,
        ));
        let img_res = img_breaker
            .pre_flight_check_and_reserve(&img_req, &pricing)
            .unwrap();
        assert!(
            img_res.reserved_tokens < 5_000,
            "expected ~1500 image tokens, got {}",
            img_res.reserved_tokens
        );
        img_breaker.cancel_reservation(img_res);

        // Conservative byte-based fallback settles > $0 when 200 OK stream omits usage.
        let fb_breaker = Arc::new(SessionBreakerState::new(
            "org_fb",
            "agent_fb",
            BudgetPolicy::default(),
            None,
            None,
        ));
        let fb_res = fb_breaker
            .pre_flight_check_and_reserve(
                br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
                &pricing,
            )
            .unwrap();
        fb_breaker.settle_reservation_with_stream_bytes(
            fb_res,
            &UsageReport::default(),
            &pricing,
            true,
            20_000,
        );
        let snap = fb_breaker.snapshot(0, 0);
        assert!(
            snap.cost_micro_usd > 0 && snap.output_tokens >= 5_000,
            "{snap:?}"
        );
    }
}
