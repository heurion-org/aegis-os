use super::*;
use std::collections::HashMap;

#[test]
fn secrets_match_is_exact_and_rejects_empty() {
    assert!(PaasControlPlane::secrets_match("s3cret", "s3cret"));
    assert!(!PaasControlPlane::secrets_match("ABCDEF", "abcdef"));
    assert!(PaasControlPlane::hex_digests_match("ABCDEF", "abcdef"));
    assert!(!PaasControlPlane::secrets_match("s3cret", "s3cre"));
    assert!(!PaasControlPlane::secrets_match("s3cret", "s3creT!"));
    assert!(!PaasControlPlane::secrets_match("", ""));
}

#[test]
fn webhook_signature_fails_closed_without_secret() {
    let body = r#"{"type":"subscription.created"}"#;
    let mut headers = HashMap::new();
    headers.insert(
        "x-signature".to_string(),
        PaasControlPlane::hmac_sha256_hex(b"", body.as_bytes()),
    );
    assert!(!PaasControlPlane::verify_webhook_signature("", &headers, body));
    assert!(!PaasControlPlane::verify_webhook_signature("  ", &headers, body));
}

#[test]
fn webhook_signature_accepts_only_matching_hmac() {
    let body = r#"{"type":"subscription.created"}"#;
    let good = PaasControlPlane::hmac_sha256_hex(b"whsec", body.as_bytes());
    let mut headers = HashMap::new();
    headers.insert("x-signature".to_string(), format!("sha256={good}"));
    assert!(PaasControlPlane::verify_webhook_signature("whsec", &headers, body));
    assert!(!PaasControlPlane::verify_webhook_signature("other", &headers, body));

    let stripe_payload = format!("1700000000.{body}");
    let v1 = PaasControlPlane::hmac_sha256_hex(b"whsec", stripe_payload.as_bytes());
    let mut stripe = HashMap::new();
    stripe.insert("stripe-signature".to_string(), format!("t=1700000000,v1={v1}"));
    assert!(PaasControlPlane::verify_webhook_signature_at(
        "whsec",
        &stripe,
        body,
        1_700_000_050
    ));
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        "whsec",
        &stripe,
        body,
        1_700_000_500
    ));
}

#[tokio::test]
async fn telemetry_ping_records_dau_mau_and_client_breakdown() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());

    paas.record_telemetry_ping(TelemetryPingPayload {
        device_id: "anon-1111222233334444".to_string(),
        event: "install".to_string(),
        version: "0.4.5".to_string(),
        os: "macos".to_string(),
        arch: "aarch64".to_string(),
        client: "agy".to_string(),
        mode: "local_cow".to_string(),
    })
    .await
    .unwrap();

    paas.record_telemetry_ping(TelemetryPingPayload {
        device_id: "anon-5555666677778888".to_string(),
        event: "daily_active".to_string(),
        version: "0.4.5".to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        client: "claude-code".to_string(),
        mode: "local_cow".to_string(),
    })
    .await
    .unwrap();

    let stats = paas.get_telemetry_stats().await;
    assert_eq!(stats["total_unique_devices"], 2);
    assert_eq!(stats["dau"], 2);
    assert_eq!(stats["wau"], 2);
    assert_eq!(stats["mau"], 2);
    assert_eq!(stats["by_client"]["agy"], 1);
    assert_eq!(stats["by_client"]["claude-code"], 1);
    assert_eq!(stats["by_os_arch"]["macos-aarch64"], 1);
    assert_eq!(stats["by_os_arch"]["linux-x86_64"], 1);
}

#[tokio::test]
async fn scoped_escalation_ticket_verifies_and_rejects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());
    let ticket = paas
        .issue_escalation_ticket("org-a", "esc-123", 60_000)
        .await;
    let verified = paas.verify_escalation_ticket(&ticket).await.unwrap();
    assert_eq!(verified.org_id, "org-a");
    assert_eq!(verified.escalation_id, "esc-123");

    let mut chars: Vec<char> = ticket.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    let tampered: String = chars.into_iter().collect();
    assert!(paas.verify_escalation_ticket(&tampered).await.is_none());
}

#[tokio::test]
async fn concurrent_totp_verification_prevents_replay_race() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = std::sync::Arc::new(PaasControlPlane::new(tmp.path()));
    let outbox = tmp.path().join("outbox");
    paas.set_mailer(
        crate::approver::Mailer::Directory(outbox.clone()),
        "https://cloud.example",
    );
    paas.request_approver_email_enrollment("acme", "a@acme.dev")
        .await
        .unwrap();
    let mail = std::fs::read_dir(&outbox).unwrap().next().unwrap().unwrap().path();
    let token = std::fs::read_to_string(mail)
        .unwrap()
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    let enrolled = paas.confirm_approver_email_enrollment(&token).await.unwrap();
    let secret_b32 = enrolled["secret"].as_str().unwrap();
    let mut bits = 0u32;
    let mut buf = 0u32;
    let mut secret = Vec::new();
    for c in secret_b32.bytes() {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|x| *x == c)
            .unwrap() as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            secret.push((buf >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    let step = crate::approver::totp_step(Utc::now().timestamp()) as u64;
    let code = format!("{:06}", crate::approver::hotp(&secret, step));

    let p1 = paas.clone();
    let p2 = paas.clone();
    let c1 = code.clone();
    let c2 = code.clone();
    let (r1, r2) = tokio::join!(
        p1.verify_approver_code("acme", &c1),
        p2.verify_approver_code("acme", &c2)
    );
    let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|&b| b).count();
    assert_eq!(ok_count, 1, "exactly one concurrent TOTP verify must win");
}

#[tokio::test]
async fn billing_webhook_ignores_checkout_expired_and_requires_matching_sub_id() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let sub_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_real_42",
                    "product": { "name": "Aegis Pro" },
                    "metadata": { "org_id": "paid-org", "plan_tier": "pro" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(sub_resp["status"], "subscription_activated");
    assert_eq!(kernel.paas.get_tenant_plan("paid-org").await, PlanTier::Pro);

    // Unpaid checkout expiration must NOT downgrade an active org
    let exp_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "checkout.session.expired",
                "data": { "id": "cs_unpaid", "metadata": { "org_id": "paid-org" } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(exp_resp["status"], "ignored");
    assert_eq!(kernel.paas.get_tenant_plan("paid-org").await, PlanTier::Pro);

    // Cancel with wrong subscription_id must NOT cancel `paid-org`
    let wrong_cancel = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.canceled",
                "data": { "id": "sub_attacker_fake", "metadata": { "org_id": "paid-org" } }
            }),
        )
        .await
        .unwrap();
    assert_eq!(wrong_cancel["status"], "ignored");
    assert_eq!(kernel.paas.get_tenant_plan("paid-org").await, PlanTier::Pro);
}

#[tokio::test]
async fn desktop_entitlements_gate_community_vs_pro_and_sign_ed25519_jwt() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(&tmp.path().join("rt"));
    let free = paas.get_desktop_entitlements_payload("free-org").await;
    assert_eq!(free["entitlements"]["plan_tier"], "community");
    assert_eq!(free["entitlements"]["dual_surface_crdt"], false);
    assert_eq!(free["entitlements"]["office_formats"], false);

    assert!(PlanTier::Pro.desktop_entitlements().dual_surface_crdt);
    assert!(PlanTier::Pro.desktop_entitlements().office_formats);
    assert!(!PlanTier::Pro.desktop_entitlements().team_mcp_bundles);
    assert!(PlanTier::Team.desktop_entitlements().team_mcp_bundles);
    assert!(PlanTier::Team.desktop_entitlements().cross_user_approvals);

    let token = free["token"].as_str().unwrap();
    let pubkey = free["pubkey_b64"].as_str().unwrap();
    let verified = verify_desktop_entitlement_token(
        token,
        pubkey,
        Utc::now().timestamp_millis(),
    )
    .unwrap();
    assert_eq!(verified.org_id, "free-org");
    assert_eq!(verified.entitlements.plan_tier, PlanTier::Community);

    let tampered = format!("{token}x");
    assert!(verify_desktop_entitlement_token(
        &tampered,
        pubkey,
        Utc::now().timestamp_millis(),
    )
    .is_err());
}

#[tokio::test]
async fn friction_report_sanitizes_keys_caps_counts_and_rolls_up_stats() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());

    let mut by_category = std::collections::BTreeMap::new();
    by_category.insert("network_blocked".to_string(), 4);
    by_category.insert("tmp_denied".to_string(), 2);
    by_category.insert("/Users/alice/secret/path.rs".to_string(), 99);

    let mut by_cmd_bucket = std::collections::BTreeMap::new();
    by_cmd_bucket.insert("http_client".to_string(), 4);
    by_cmd_bucket.insert("curl https://secret.example.com".to_string(), 50);

    let res = paas
        .record_friction_report(&FrictionReportPayload {
            schema_version: 1,
            device_token: "anon-seed-123456".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: "macos".to_string(),
            arch: "aarch64".to_string(),
            client: "Claude Code CLI".to_string(),
            window_days: 30,
            total_events: 6,
            recovered_events: 5,
            max_streak_seen: 3,
            by_category,
            by_cmd_bucket,
        })
        .await
        .unwrap();
    assert_eq!(res["accepted"], true);
    assert_eq!(res["events_recorded"], 6);

    let stats = paas.get_friction_stats().await;
    assert_eq!(stats["total_reports"], 1);
    assert_eq!(stats["unique_reporters"], 1);
    assert_eq!(stats["total_events"], 6);
    assert_eq!(stats["recovered_events"], 5);
    assert_eq!(stats["max_streak_seen"], 3);
    assert_eq!(stats["by_category"]["network_blocked"], 4);
    assert_eq!(stats["by_category"]["tmp_denied"], 2);
    assert!(stats["by_category"].get("/Users/alice/secret/path.rs").is_none());
    assert_eq!(stats["by_cmd_bucket"]["http_client"], 4);
    assert!(stats["by_cmd_bucket"].get("curl https://secret.example.com").is_none());
    assert_eq!(stats["by_client"]["claude_code"], 6);

    let telemetry = paas.get_telemetry_stats().await;
    assert_eq!(telemetry["friction"]["total_events"], 6);
}

#[tokio::test]
async fn friction_report_accepts_all_canonical_categories_and_buckets() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());

    let mut by_category = std::collections::BTreeMap::new();
    for &cat in aos_core::friction::FrictionCategory::ALL {
        by_category.insert(cat.as_str().to_string(), 1);
    }
    by_category.insert("  EDIT_MISMATCH ".to_string(), 2);
    by_category.insert("rogue_pii_key".to_string(), 99);

    let mut by_cmd_bucket = std::collections::BTreeMap::new();
    for &bucket in aos_core::friction::CmdBucket::ALL {
        by_cmd_bucket.insert(bucket.as_str().to_string(), 1);
    }
    by_cmd_bucket.insert("/tmp/secret".to_string(), 99);

    let res = paas
        .record_friction_report(&FrictionReportPayload {
            schema_version: 1,
            device_token: "anon-seed-all-cats".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            os: "macos".to_string(),
            arch: "aarch64".to_string(),
            client: "AGY".to_string(),
            window_days: 30,
            total_events: 14,
            recovered_events: 4,
            max_streak_seen: 3,
            by_category,
            by_cmd_bucket,
        })
        .await
        .unwrap();
    assert_eq!(res["accepted"], true);

    let stats = paas.get_friction_stats().await;
    for &cat in aos_core::friction::FrictionCategory::ALL {
        let expected = if cat == aos_core::friction::FrictionCategory::EditMismatch {
            3
        } else {
            1
        };
        assert_eq!(
            stats["by_category"][cat.as_str()],
            expected,
            "missing or mismatched category {}",
            cat.as_str()
        );
    }
    for &bucket in aos_core::friction::CmdBucket::ALL {
        assert_eq!(
            stats["by_cmd_bucket"][bucket.as_str()],
            1,
            "missing bucket {}",
            bucket.as_str()
        );
    }
    assert!(stats["by_category"].get("rogue_pii_key").is_none());
    assert!(stats["by_cmd_bucket"].get("/tmp/secret").is_none());
}

#[tokio::test]
async fn phase2_approver_totp_secret_is_sealed_at_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());
    let secret_hex = paas.enroll_approver_for_test("seal-org").await.unwrap();
    let raw_secret = hex::decode(&secret_hex).unwrap();

    // Raw plaintext hex and `secret_hex` key must NOT exist on disk.
    let disk = std::fs::read_to_string(tmp.path().join("paas_state.json")).unwrap();
    assert!(!disk.contains(&secret_hex), "plaintext TOTP leaked on disk");
    assert!(!disk.contains("\"secret_hex\""), "secret_hex key leaked on disk");
    assert!(disk.contains("\"sealed_secret\""), "sealed_secret missing on disk");

    // Fresh PaasControlPlane on the same runtime root must unseal and verify TOTP + replay guard.
    let paas2 = PaasControlPlane::new(tmp.path());
    let step = crate::approver::totp_step(Utc::now().timestamp()) as u64;
    let code = format!("{:06}", crate::approver::hotp(&raw_secret, step));
    paas2.verify_approver_code("seal-org", &code).await.unwrap();
    let replay = paas2.verify_approver_code("seal-org", &code).await;
    assert!(replay.is_err());
}

#[tokio::test]
async fn phase2_legacy_plaintext_approver_auto_migrates_to_sealed_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let raw_secret = vec![0x42u8; 20];
    let legacy_hex = hex::encode(&raw_secret);
    let legacy_state = serde_json::json!({
        "approvers": [{
            "org_id": "legacy-org",
            "secret_hex": legacy_hex,
            "email": "legacy@example.com",
            "enrolled_via": "email",
            "enrolled_at_ms": 1_700_000_000_000i64,
            "last_used_step": 0,
            "failed_attempts": 0,
            "locked_until_ms": 0
        }]
    });
    std::fs::write(
        tmp.path().join("paas_state.json"),
        serde_json::to_vec_pretty(&legacy_state).unwrap(),
    )
    .unwrap();

    let paas = PaasControlPlane::new(tmp.path());
    let step_now = crate::approver::totp_step(Utc::now().timestamp());
    let code_prev = format!("{:06}", crate::approver::hotp(&raw_secret, (step_now - 1) as u64));
    paas.verify_approver_code("legacy-org", &code_prev).await.unwrap();

    let migrated_disk = std::fs::read_to_string(tmp.path().join("paas_state.json")).unwrap();
    assert!(!migrated_disk.contains(&legacy_hex), "legacy plaintext remained after migration");
    assert!(!migrated_disk.contains("\"secret_hex\""), "secret_hex remained after migration");
    assert!(migrated_disk.contains("\"sealed_secret\""), "sealed_secret missing after migration");

    // Fresh instance must unseal migrated secret and accept next TOTP step.
    let paas2 = PaasControlPlane::new(tmp.path());
    let code_now = format!("{:06}", crate::approver::hotp(&raw_secret, step_now as u64));
    paas2.verify_approver_code("legacy-org", &code_now).await.unwrap();
}

#[test]
fn polar_standard_webhooks_verify_and_enforce_replay_window() {
    use base64::engine::general_purpose::STANDARD;
    let raw_key = b"polar-std-webhook-test-key-32bytes";
    let secret = format!("whsec_{}", STANDARD.encode(raw_key));
    let body = r#"{"type":"subscription.created","data":{"id":"sub_1"}}"#;
    let wh_id = "msg_polar_001";
    let ts = 1_700_000_000i64;
    let signed = format!("{wh_id}.{ts}.{body}");
    let mac = PaasControlPlane::hmac_sha256_bytes(raw_key, signed.as_bytes());
    let sig_hdr = format!("v1,{}", STANDARD.encode(mac));

    let mut hdrs = HashMap::new();
    hdrs.insert("webhook-id".to_string(), wh_id.to_string());
    hdrs.insert("webhook-timestamp".to_string(), ts.to_string());
    hdrs.insert("webhook-signature".to_string(), sig_hdr.clone());

    assert!(PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &hdrs,
        body,
        ts + 120
    ));
    // Outside ±300s replay window fails
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &hdrs,
        body,
        ts + 301
    ));
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &hdrs,
        body,
        ts - 301
    ));
    // Missing webhook-id fails closed
    let mut no_id = hdrs.clone();
    no_id.remove("webhook-id");
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &no_id,
        body,
        ts
    ));
    // Tampered body fails
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &hdrs,
        r#"{"type":"subscription.created","data":{"id":"sub_evil"}}"#,
        ts
    ));
    // Legacy hex signature with stale webhook-timestamp also fails ±300s check
    let hex_sig = PaasControlPlane::hmac_sha256_hex(secret.as_bytes(), body.as_bytes());
    let mut legacy_ts = HashMap::new();
    legacy_ts.insert("x-polar-signature".to_string(), format!("sha256={hex_sig}"));
    legacy_ts.insert("webhook-timestamp".to_string(), ts.to_string());
    assert!(PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &legacy_ts,
        body,
        ts + 10
    ));
    assert!(!PaasControlPlane::verify_webhook_signature_at(
        &secret,
        &legacy_ts,
        body,
        ts + 400
    ));
}

#[tokio::test]
async fn billing_webhook_allowlist_and_replay_dedup() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();

    // Non-activation / negative events must NOT activate or mint keys
    for (ev, extra) in [
        ("invoice.payment_failed", json!({})),
        ("subscription.past_due", json!({})),
        ("order.refunded", json!({})),
        ("charge.refunded", json!({})),
        ("subscription.updated", json!({ "status": "past_due" })),
        ("order.paid", json!({ "paid": false })),
        ("checkout.session.completed", json!({ "payment_status": "unpaid" })),
    ] {
        let mut data = json!({
            "id": "sub_bad",
            "metadata": { "org_id": "bad-org", "plan_tier": "pro" }
        });
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                data[k] = v.clone();
            }
        }
        let resp = kernel
            .paas
            .handle_billing_webhook(&kernel, &json!({ "type": ev, "data": data }))
            .await
            .unwrap();
        assert_eq!(resp["status"], "ignored", "event {ev} must be ignored: {resp}");
    }
    assert_eq!(kernel.paas.get_tenant_plan("bad-org").await, PlanTier::Community);
    assert!(kernel.paas.list_api_keys(Some("bad-org")).await.is_empty());

    // Legitimate activation event upgrades org & mints 1 key; replay is deduplicated
    let mut hdrs = HashMap::new();
    hdrs.insert("webhook-id".to_string(), "msg_dedup_1".to_string());
    hdrs.insert("webhook-signature".to_string(), "v1,sig1".to_string());
    let body_json = json!({
        "type": "subscription.active",
        "data": {
            "id": "sub_good_1",
            "metadata": { "org_id": "good-org", "plan_tier": "pro" }
        }
    });
    let first = kernel
        .paas
        .handle_billing_webhook_with_headers(&kernel, &hdrs, &body_json.to_string(), &body_json)
        .await
        .unwrap();
    assert_eq!(first["status"], "subscription_activated");
    assert_eq!(kernel.paas.list_api_keys(Some("good-org")).await.len(), 1);

    let replay = kernel
        .paas
        .handle_billing_webhook_with_headers(&kernel, &hdrs, &body_json.to_string(), &body_json)
        .await
        .unwrap();
    assert_eq!(replay["status"], "duplicate");
    assert_eq!(replay["duplicate"], true);
    assert_eq!(
        kernel.paas.list_api_keys(Some("good-org")).await.len(),
        1,
        "replay must not mint another API key"
    );
}

#[test]
fn checkout_info_percent_encodes_and_dashboard_ignores_workspace_file() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());
    let info = paas.build_checkout_info(
        "org&plan=ent",
        PlanTier::Pro,
        Some("user+tag@example.com&evil=1"),
        Some("clm 1&x=2"),
    );
    let polar_url = info["checkout_url"].as_str().unwrap();
    assert!(polar_url.contains("org%26plan%3Dent"), "{polar_url}");
    assert!(polar_url.contains("user%2Btag%40example.com%26evil%3D1"), "{polar_url}");
    assert!(polar_url.contains("clm%201%26x%3D2"), "{polar_url}");

    let malicious_asset = tmp
        .path()
        .join("crates/aos-mcp-gateway/src/assets/dashboard.html");
    std::fs::create_dir_all(malicious_asset.parent().unwrap()).unwrap();
    std::fs::write(&malicious_asset, "<script>alert('xss')</script>").unwrap();
    let rendered = render_dashboard_html(tmp.path());
    assert!(!rendered.contains("alert('xss')"));
    assert!(rendered.contains("Aegis Cloud — Developer Console"));
}

#[tokio::test]
async fn issue_api_key_rejects_wildcard_and_traversal_and_enroll_uses_fragment() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());
    for bad in ["", "*", "../evil", "a/b", "a\\b", "."] {
        assert!(
            paas.issue_api_key(bad, "ag", "Role", None, "lbl").await.is_err(),
            "expected error for org_id '{bad}'"
        );
    }

    let outbox = tmp.path().join("outbox");
    paas.set_mailer(
        crate::approver::Mailer::Directory(outbox.clone()),
        "https://cloud.example",
    );
    paas.request_approver_email_enrollment("frag-org", "ops@frag.dev")
        .await
        .unwrap();
    let mail = std::fs::read_dir(&outbox).unwrap().next().unwrap().unwrap().path();
    let content = std::fs::read_to_string(mail).unwrap();
    assert!(content.contains("https://cloud.example/approver/enroll#token=aet_"), "{content}");
    assert!(!content.contains("?token="), "{content}");
    assert!(crate::approver::ENROLL_PAGE_HTML.contains("hashParams.get('token')"));
    assert!(crate::approver::ENROLL_PAGE_HTML.contains("history.replaceState"));
}

#[test]
fn plan_tier_disk_and_bundle_quotas_match_spec() {
    assert_eq!(PlanTier::Pro.max_workspace_disk_bytes(), 10 * 1024 * 1024 * 1024);
    assert_eq!(PlanTier::Team.max_workspace_disk_bytes(), 50 * 1024 * 1024 * 1024);
    assert_eq!(PlanTier::Enterprise.max_workspace_disk_bytes(), 250 * 1024 * 1024 * 1024);
    assert!(PlanTier::Community.max_workspace_disk_bytes() > 0);

    assert_eq!(PlanTier::Community.max_sync_bundle_bytes(), 64 * 1024 * 1024);
    assert_eq!(PlanTier::Pro.max_sync_bundle_bytes(), 512 * 1024 * 1024);
    assert_eq!(PlanTier::Team.max_sync_bundle_bytes(), 2 * 1024 * 1024 * 1024);
    assert_eq!(PlanTier::Enterprise.max_sync_bundle_bytes(), 8 * 1024 * 1024 * 1024);
}

#[test]
fn compute_dir_size_and_prune_caches_skip_symlinks_and_preserve_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_root = tmp.path().join("ws");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(ws_root.join("src")).unwrap();
    std::fs::create_dir_all(ws_root.join("__pycache__")).unwrap();
    std::fs::create_dir_all(ws_root.join("tmp")).unwrap();
    std::fs::create_dir_all(ws_root.join("cargo_target/debug")).unwrap();
    std::fs::create_dir_all(ws_root.join(".cargo_target/release")).unwrap();
    std::fs::create_dir_all(ws_root.join("node_modules/.cache/babel")).unwrap();
    std::fs::create_dir_all(ws_root.join("node_modules/pkg")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    std::fs::write(ws_root.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(ws_root.join("node_modules/pkg/index.js"), "module.exports = 1;").unwrap();
    std::fs::write(ws_root.join("__pycache__/mod.pyc"), vec![1u8; 500]).unwrap();
    std::fs::write(ws_root.join("tmp/scratch.bin"), vec![2u8; 600]).unwrap();
    std::fs::write(ws_root.join("cargo_target/debug/app"), vec![3u8; 700]).unwrap();
    std::fs::write(ws_root.join(".cargo_target/release/app"), vec![4u8; 800]).unwrap();
    std::fs::write(ws_root.join("node_modules/.cache/babel/c.json"), vec![5u8; 900]).unwrap();
    std::fs::write(outside.join("secret.txt"), vec![9u8; 5000]).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret.txt"), ws_root.join("sym_file.txt")).unwrap();
        std::os::unix::fs::symlink(&outside, ws_root.join("sym_dir")).unwrap();
    }

    let expected_preserved = "fn main() {}".len() as u64 + "module.exports = 1;".len() as u64;
    let expected_caches = 500 + 600 + 700 + 800 + 900;
    assert_eq!(compute_dir_size_bytes(&ws_root), expected_preserved + expected_caches);

    let reclaimed = prune_hibernated_workspace_caches(&ws_root, None);
    assert_eq!(reclaimed, expected_caches);
    assert_eq!(compute_dir_size_bytes(&ws_root), expected_preserved);
    assert!(ws_root.join("src/main.rs").exists());
    assert!(ws_root.join("node_modules/pkg/index.js").exists());
    assert!(!ws_root.join("__pycache__").exists());
    assert!(!ws_root.join("tmp").exists());
    assert!(!ws_root.join("cargo_target").exists());
    assert!(!ws_root.join(".cargo_target").exists());
    assert!(!ws_root.join("node_modules/.cache").exists());
    assert!(outside.join("secret.txt").exists());
}

#[tokio::test]
async fn sync_up_enforces_disk_quota_and_allows_deletions_to_reclaim_space() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let ws = kernel
        .paas
        .provision_workspace_with_policy(
            &kernel,
            "quota-org",
            "ws-quota",
            "cloud-sync",
            "main",
            vec!["coder-1".to_string()],
            false,
        )
        .await
        .unwrap();

    assert!(ws.disk_usage_bytes > 0);
    let baseline = ws.disk_usage_bytes;
    let disk_limit = baseline + 128;

    // Upload 100 bytes -> succeeds (baseline + 100 <= baseline + 128)
    let ok_res = kernel
        .paas
        .sync_up_source_bundle_with_disk_limit(
            &kernel,
            "quota-org",
            "ws-quota",
            vec![SourceFileEntry {
                path: "big.txt".to_string(),
                content: "a".repeat(100),
                deleted: false,
            }],
            disk_limit,
        )
        .await
        .unwrap();
    assert_eq!(ok_res["status"], "synced_up");
    let after_first = ok_res["disk_usage_bytes"].as_u64().unwrap();
    assert_eq!(after_first, baseline + 100);
    assert_eq!(ok_res["total_disk_usage_bytes"].as_u64().unwrap(), after_first);

    let tenants = kernel.paas.list_tenants(Some("quota-org")).await;
    assert_eq!(tenants[0].total_disk_usage_bytes, after_first);

    // Upload another 50 bytes -> exceeds limit (baseline + 150 > baseline + 128)
    let err = kernel
        .paas
        .sync_up_source_bundle_with_disk_limit(
            &kernel,
            "quota-org",
            "ws-quota",
            vec![SourceFileEntry {
                path: "overflow.txt".to_string(),
                content: "b".repeat(50),
                deleted: false,
            }],
            disk_limit,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("QUOTA_EXCEEDED:"), "{err}");
    assert!(!ws.host_repo_path.join("overflow.txt").exists());

    // Pure-deletion batch succeeds even at/near quota and reclaims space
    let del_res = kernel
        .paas
        .sync_up_source_bundle_with_disk_limit(
            &kernel,
            "quota-org",
            "ws-quota",
            vec![SourceFileEntry {
                path: "big.txt".to_string(),
                content: String::new(),
                deleted: true,
            }],
            disk_limit,
        )
        .await
        .unwrap();
    assert_eq!(del_res["deleted_files_count"], 1);
    let after_del = del_res["disk_usage_bytes"].as_u64().unwrap();
    assert_eq!(after_del, baseline);

    // Subsequent upload of 50 bytes now succeeds
    let retry_ok = kernel
        .paas
        .sync_up_source_bundle_with_disk_limit(
            &kernel,
            "quota-org",
            "ws-quota",
            vec![SourceFileEntry {
                path: "overflow.txt".to_string(),
                content: "b".repeat(50),
                deleted: false,
            }],
            disk_limit,
        )
        .await
        .unwrap();
    assert_eq!(retry_ok["status"], "synced_up");
    assert_eq!(retry_ok["disk_usage_bytes"].as_u64().unwrap(), baseline + 50);

    let status = kernel
        .paas
        .get_subscription_and_quota_status(Some("quota-org"), None)
        .await;
    assert_eq!(status["quotas"]["total_disk_usage_bytes"], baseline + 50);
    assert_eq!(
        status["quotas"]["max_workspace_disk_bytes"],
        PlanTier::Community.max_workspace_disk_bytes()
    );
}

#[tokio::test]
async fn hibernate_workspace_prunes_caches_keeps_sources_and_updates_disk_usage() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();
    let ws = kernel
        .paas
        .provision_workspace_with_policy(
            &kernel,
            "hib-org",
            "ws-hib",
            "cloud-sync",
            "main",
            vec!["coder-1".to_string()],
            false,
        )
        .await
        .unwrap();

    let src_file = ws.host_repo_path.join("src/app.py");
    std::fs::create_dir_all(src_file.parent().unwrap()).unwrap();
    std::fs::write(&src_file, "print('hello')\n").unwrap();

    let pycache_dir = ws.host_repo_path.join("src/__pycache__");
    let tmp_dir = ws.host_repo_path.join("tmp");
    std::fs::create_dir_all(&pycache_dir).unwrap();
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(pycache_dir.join("app.cpython-312.pyc"), vec![0xAAu8; 2048]).unwrap();
    std::fs::write(tmp_dir.join("build.tmp"), vec![0xBBu8; 4096]).unwrap();

    let size_before = compute_dir_size_bytes(&ws.host_repo_path);
    let hibernated = kernel
        .paas
        .hibernate_workspace(&kernel, "hib-org", "ws-hib")
        .await
        .unwrap();

    assert_eq!(hibernated.status, WorkspaceLifecycleState::Hibernated);
    assert!(hibernated.disk_usage_bytes < size_before);
    assert_eq!(hibernated.disk_usage_bytes, size_before - 2048 - 4096);
    assert!(src_file.exists(), "source file must be preserved");
    assert!(!pycache_dir.exists(), "__pycache__ must be pruned");
    assert!(!tmp_dir.exists(), "tmp must be pruned");

    let tenants = kernel.paas.list_tenants(Some("hib-org")).await;
    assert_eq!(tenants[0].total_disk_usage_bytes, hibernated.disk_usage_bytes);
}

#[tokio::test]
async fn billing_webhook_rejects_cross_org_tampering_and_enterprise_tier_spoofing() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();

    // Seed existing victim org with an active key
    let (_victim_key, _) = kernel
        .paas
        .issue_api_key("victim-org", "coder-1", "Engineer", None, "victim")
        .await
        .unwrap();

    // 1. Cross-org checkout tampering: checkout created for `buyer-org`, webhook tampers `metadata.org_id = victim-org`
    let chk = kernel
        .paas
        .create_checkout("buyer-org", PlanTier::Pro, Some("buyer@example.com"), None, false)
        .await
        .unwrap();
    let claim_id = chk["claim_id"].as_str().unwrap().to_string();

    let tampered_err = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_tamper_1",
                    "metadata": {
                        "org_id": "victim-org",
                        "claim_id": claim_id,
                        "plan_tier": "pro"
                    }
                }
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(tampered_err.contains("BILLING_ORG_MISMATCH"), "{tampered_err}");
    assert_eq!(kernel.paas.list_api_keys(Some("victim-org")).await.len(), 1);
    assert_eq!(kernel.paas.get_tenant_plan("victim-org").await, PlanTier::Community);

    // 2. Existing org WITHOUT a matching pending_claim must NEVER get a new live API key from metadata alone
    let no_claim_err = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_no_claim_1",
                    "metadata": { "org_id": "victim-org", "plan_tier": "pro" }
                }
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(no_claim_err.contains("BILLING_CLAIM_REQUIRED"), "{no_claim_err}");
    assert_eq!(kernel.paas.list_api_keys(Some("victim-org")).await.len(), 1);

    // 3. Enterprise tier spoofing: Pro product_id / product.name / bare metadata cannot escalate to Enterprise
    kernel
        .paas
        .register_billing_product_tier("prod_polar_pro_29", PlanTier::Pro);
    let spoof_id_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_spoof_id",
                    "product_id": "prod_polar_pro_29",
                    "metadata": { "org_id": "spoof-id-org", "plan_tier": "enterprise" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(spoof_id_resp["plan_tier"], "pro");
    assert_eq!(kernel.paas.get_tenant_plan("spoof-id-org").await, PlanTier::Pro);

    let spoof_name_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_spoof_name",
                    "product": { "name": "Aegis Cloud Pro ($29/mo)" },
                    "metadata": { "org_id": "spoof-name-org", "plan_tier": "enterprise" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(spoof_name_resp["plan_tier"], "pro");
    assert_eq!(kernel.paas.get_tenant_plan("spoof-name-org").await, PlanTier::Pro);

    let spoof_meta_only_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_spoof_meta",
                    "metadata": { "org_id": "spoof-meta-org", "plan_tier": "enterprise" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(spoof_meta_only_resp["plan_tier"], "community");
    assert_eq!(
        kernel.paas.get_tenant_plan("spoof-meta-org").await,
        PlanTier::Community
    );

    // 4. Configured Team/Enterprise product ID resolves authoritatively even without metadata.plan_tier
    kernel
        .paas
        .register_billing_product_tier("price_stripe_ent_499", PlanTier::Enterprise);
    let ent_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "id": "sub_ent_real",
                        "items": { "data": [{ "price": { "id": "price_stripe_ent_499" } }] },
                        "metadata": { "org_id": "ent-real-org" }
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ent_resp["plan_tier"], "enterprise");

    // 5. claim_subscription_key enforces sub.org_id == pending.org_id in addition to claim_id
    let chk2 = kernel
        .paas
        .create_checkout("claim-org-a", PlanTier::Pro, None, None, false)
        .await
        .unwrap();
    let claim_id2 = chk2["claim_id"].as_str().unwrap().to_string();
    let claim_tok2 = chk2["claim_token"].as_str().unwrap().to_string();
    kernel
        .paas
        .with_state_mut(|state| {
            state.subscriptions.push(BillingSubscriptionRecord {
                subscription_id: "sub_mismatch_org".to_string(),
                provider: "polar".to_string(),
                org_id: "claim-org-b".to_string(),
                customer_email: None,
                plan_tier: PlanTier::Pro,
                status: "active".to_string(),
                issued_key_id: None,
                claimable_api_key: Some("ak_live_should_never_be_claimed".to_string()),
                claim_id: Some(claim_id2),
                updated_at_ms: Utc::now().timestamp_millis(),
            });
            Ok(())
        })
        .await
        .unwrap();
    assert!(kernel.paas.claim_subscription_key(&claim_tok2).await.is_err());
}

#[test]
fn webhook_timestamp_replay_handles_extreme_i64_without_overflow() {
    use base64::engine::general_purpose::STANDARD;
    let raw_key = b"extreme-ts-test-key-32bytes-1234";
    let secret = format!("whsec_{}", STANDARD.encode(raw_key));
    let body = r#"{"type":"subscription.created"}"#;
    let wh_id = "msg_extreme_1";
    let ts = i64::MIN;
    let signed = format!("{wh_id}.{ts}.{body}");
    let mac = PaasControlPlane::hmac_sha256_bytes(raw_key, signed.as_bytes());
    let mut hdrs = HashMap::new();
    hdrs.insert("webhook-id".to_string(), wh_id.to_string());
    hdrs.insert("webhook-timestamp".to_string(), ts.to_string());
    hdrs.insert("webhook-signature".to_string(), format!("v1,{}", STANDARD.encode(mac)));
    assert!(!PaasControlPlane::verify_webhook_signature_at(&secret, &hdrs, body, i64::MAX));
    assert!(!PaasControlPlane::verify_webhook_signature_at(&secret, &hdrs, body, 100));
}

#[tokio::test]
async fn billing_rejects_unrecognized_product_upgrade_and_delays_dedup_on_invalid_payload() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = AegisRuntimeKernel::new(&tmp.path().join("rt")).await.unwrap();

    // Unrecognized product name defaults fail-closed to Community; explicit "pro" resolves to Pro.
    let unknown_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_unknown_1",
                    "product": { "name": "Mystery Starter" },
                    "metadata": { "org_id": "unknown-tier-org" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp["plan_tier"], "community");
    assert_eq!(kernel.paas.get_tenant_plan("unknown-tier-org").await, PlanTier::Community);

    let pro_resp = kernel
        .paas
        .handle_billing_webhook(
            &kernel,
            &json!({
                "type": "subscription.created",
                "data": {
                    "id": "sub_pro_1",
                    "product": { "name": "Aegis Pro Monthly" },
                    "metadata": { "org_id": "explicit-pro-org" }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(pro_resp["plan_tier"], "pro");
    assert_eq!(kernel.paas.get_tenant_plan("explicit-pro-org").await, PlanTier::Pro);

    // Failed validation must NOT record replay dedup IDs.
    let mut hdrs = HashMap::new();
    hdrs.insert("webhook-id".to_string(), "wh_retry_after_err".to_string());
    let bad_body = json!({
        "type": "subscription.created",
        "data": {
            "id": "sub_bad_org",
            "product": { "name": "Aegis Pro" },
            "metadata": { "org_id": "../bad" }
        }
    });
    assert!(kernel
        .paas
        .handle_billing_webhook_with_headers(&kernel, &hdrs, &bad_body.to_string(), &bad_body)
        .await
        .is_err());

    let good_body = json!({
        "type": "subscription.created",
        "data": {
            "id": "sub_good_retry",
            "product": { "name": "Aegis Pro" },
            "metadata": { "org_id": "retry-ok-org" }
        }
    });
    let ok_resp = kernel
        .paas
        .handle_billing_webhook_with_headers(&kernel, &hdrs, &good_body.to_string(), &good_body)
        .await
        .unwrap();
    assert_eq!(ok_resp["status"], "subscription_activated");
}

#[tokio::test]
async fn friction_by_os_caps_cardinality_and_folds_overflow_into_other() {
    let tmp = tempfile::tempdir().unwrap();
    let paas = PaasControlPlane::new(tmp.path());
    for i in 0..70usize {
        paas.record_friction_report(&FrictionReportPayload {
            schema_version: 1,
            device_token: "anon-os-cap-test".to_string(),
            version: "0.5.0".to_string(),
            os: format!("os{i}"),
            arch: "x64".to_string(),
            client: "agy".to_string(),
            window_days: 7,
            total_events: 1,
            recovered_events: 1,
            max_streak_seen: 1,
            by_category: Default::default(),
            by_cmd_bucket: Default::default(),
        })
        .await
        .unwrap();
    }
    let stats = paas.get_friction_stats().await;
    let by_os = stats["by_os"].as_object().unwrap();
    assert_eq!(by_os.len(), MAX_TELEMETRY_OS_KEYS);
    assert_eq!(by_os["other"], 7);
}

#[test]
fn workspace_sanitize_source_url_strips_embedded_credentials() {
    assert_eq!(
        PaasControlPlane::sanitize_source_url_credentials(
            "https://alice:ghp_supersecret@github.com/heurion/aegis.git"
        ),
        "https://github.com/heurion/aegis.git"
    );
    assert_eq!(
        PaasControlPlane::sanitize_source_url_credentials(
            "https://x-access-token@github.com/heurion/aegis.git?foo=1"
        ),
        "https://github.com/heurion/aegis.git?foo=1"
    );
    assert_eq!(
        PaasControlPlane::sanitize_source_url_credentials(
            "https://github.com/@heurion/aegis.git"
        ),
        "https://github.com/@heurion/aegis.git"
    );
    assert_eq!(
        PaasControlPlane::sanitize_source_url_credentials("cloud-sync"),
        "cloud-sync"
    );
}
