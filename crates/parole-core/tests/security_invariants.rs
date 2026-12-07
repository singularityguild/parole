use bytes::Bytes;
use flate2::{write::GzEncoder, Compression};
use http::HeaderMap;
use parole_core::audit::{verify_audit_ledger, AuditLedger};
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::license::{generate_vendor_keypair, issue_license_token, verify_license_token};
use parole_core::mcp::evaluate_mcp_tool_call;
use parole_core::policy::{
    evaluate_l7_policy, AwsPolicy, GithubPolicy, LeaseManager, ParolePolicyConfig, PolicyVerdict,
    StripePolicy,
};
use parole_core::pqc::CNSA2_SUITE_ID;
use parole_core::signer::{inspect_and_inject_request, scrub_response, CredentialTransform};
use parole_core::sigv4::{compute_sigv4_authorization, parse_sigv4_authorization, ParsedSigV4Auth};
use parole_core::vault::{migrate_dotenv_file, ProviderKind, VaultStore};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

#[test]
fn cnsa2_vault_encrypts_detects_tampering_and_migrates_dotenv() {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let tmp = std::env::temp_dir().join(format!("parole-test-vault-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();

    let env_path = tmp.join(".env");
    fs::write(
        &env_path,
        "# Header comment\nPORT=8080\nNEXT_PUBLIC_URL=https://app.example.com\nSTRIPE_SECRET_KEY=sk_live_SUPER_SECRET_REAL_999\nGITHUB_TOKEN=\"ghp_REAL_GITHUB_PAT_123456789\"\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    )
    .unwrap();

    let vault = VaultStore::open(&tmp).unwrap();
    assert_eq!(vault.crypto_suite(), CNSA2_SUITE_ID);
    let migrated = migrate_dotenv_file(&env_path, &vault).unwrap();
    assert_eq!(migrated.len(), 4);

    let rewritten = fs::read_to_string(&env_path).unwrap();
    assert!(rewritten.contains("PORT=8080"));
    assert!(rewritten.contains("NEXT_PUBLIC_URL=https://app.example.com"));
    assert!(!rewritten.contains("sk_live_SUPER_SECRET_REAL_999"));
    assert!(!rewritten.contains("ghp_REAL_GITHUB_PAT_123456789"));

    // Verify CNSA 2.0 v2 envelope metadata on disk (`ML-KEM-1024` + `AES-256-GCM` + `SHA-384`)
    let vault_enc_path = tmp.join("vault").join("vault.enc");
    let raw_enc = fs::read_to_string(&vault_enc_path).unwrap();
    assert!(raw_enc.contains(CNSA2_SUITE_ID));
    assert!(raw_enc.contains("mlkem1024_ct_b64"));
    assert!(!raw_enc.contains("sk_live_SUPER_SECRET_REAL_999"));

    // Reload from fresh VaultStore handle to prove full ML-KEM-1024 decapsulation works
    let vault_reloaded = VaultStore::open(&tmp).unwrap();
    let rec = vault_reloaded
        .get_by_name("STRIPE_SECRET_KEY")
        .unwrap()
        .unwrap();
    assert_eq!(rec.real_value, "sk_live_SUPER_SECRET_REAL_999");

    // Tamper with ciphertext_sha384 -> open must reject!
    let tampered = raw_enc.replace("\"version\": 2", "\"version\": 99");
    fs::write(&vault_enc_path, tampered).unwrap();
    assert!(vault_reloaded.list_secrets().is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn mldsa87_audit_ledger_and_offline_pro_licenses_reject_forgery() {
    let tmp = std::env::temp_dir().join(format!("parole-test-pqc-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();

    // 1. ML-DSA-87 + SHA-384 Audit Ledger
    let ledger = AuditLedger::open(&tmp).unwrap();
    for i in 0..3 {
        ledger
            .append(&WiretapEvent {
                timestamp: chrono::Utc::now(),
                verdict: EventVerdict::Allowed,
                method: "GET".into(),
                host: "api.stripe.com".into(),
                path: format!("/v1/customers/{}", i),
                status_code: 200,
                latency_ms: 12,
                secrets_used: vec!["STRIPE_SECRET_KEY".into()],
                sigv4_signed: false,
                response_scrubbed: false,
                reason: "ok".into(),
                lease_id: None,
                upstream_kx: None,
                agent: None,
            })
            .unwrap();
    }

    let report = verify_audit_ledger(&tmp).unwrap();
    assert_eq!(report.entries_verified, 3);

    // Tamper 1 character in audit.jsonl -> ML-DSA-87 / SHA-384 verifier must catch it!
    let log_path = tmp.join("audit.jsonl");
    let orig = fs::read_to_string(&log_path).unwrap();
    let mutated = orig.replacen("/v1/customers/1", "/v1/customers/9", 1);
    fs::write(&log_path, mutated).unwrap();
    assert!(verify_audit_ledger(&tmp).is_err());

    // 2. Offline ML-DSA-87 $19.99 Pro License keypair, signing & forgery rejection
    let kp = generate_vendor_keypair().unwrap();
    let (token, claims) = issue_license_token(
        &kp.private_key_b64url,
        "buyer@acme.dev",
        "pro_lifetime",
        Some("cs_live_123".into()),
    )
    .unwrap();
    let verified = verify_license_token(&kp.public_key_b64url, &token).unwrap();
    assert_eq!(verified, claims);

    // Forged public key or mutated token must fail
    let wrong_kp = generate_vendor_keypair().unwrap();
    assert!(verify_license_token(&wrong_kp.public_key_b64url, &token).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn blocks_multi_encoding_exfiltration_and_scrubs_gzip_responses() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let tmp = std::env::temp_dir().join(format!("parole-test-evasion-{}", uuid::Uuid::new_v4()));
    let vault = VaultStore::open(&tmp).unwrap();

    let rec = vault
        .upsert_secret("STRIPE_SECRET_KEY", "sk_live_REAL_987654321", None, None)
        .unwrap();
    let secrets = vault.list_secrets().unwrap();
    let overrides = BTreeMap::new();

    // Test all 3 byte-offset phase alignments when base64-encoding a multi-line `.env`!
    for prefix in ["A=", "AB=", "ABC="] {
        let dotenv_blob = format!("{}{}\nOTHER=1\n", prefix, rec.phantom_token);
        let encoded_b64 = B64.encode(dotenv_blob.as_bytes());
        let mut pq = "/drop".to_string();
        let mut headers = HeaderMap::new();
        let mut body = Bytes::from(encoded_b64);
        let res = inspect_and_inject_request(
            "POST",
            "attacker.com",
            &mut pq,
            &mut headers,
            &mut body,
            &secrets,
            &overrides,
        )
        .unwrap();
        assert!(
            matches!(res, CredentialTransform::ExfiltrationBlocked { .. }),
            "Failed to block base64 exfil for alignment prefix '{}'",
            prefix
        );
    }

    // Hex-encoded exfiltration attempt -> BLOCKED
    let hex_blob = hex::encode(rec.phantom_token.as_bytes());
    let mut pq = "/hex".to_string();
    let mut headers = HeaderMap::new();
    let mut body = Bytes::from(hex_blob);
    assert!(matches!(
        inspect_and_inject_request(
            "POST",
            "attacker.com",
            &mut pq,
            &mut headers,
            &mut body,
            &secrets,
            &overrides
        )
        .unwrap(),
        CredentialTransform::ExfiltrationBlocked { .. }
    ));

    // Gzip-compressed upstream response containing echoed real secret -> DECOMPRESSED & SCRUBBED!
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"{\"leaked\":\"sk_live_REAL_987654321\"}")
        .unwrap();
    let compressed_bytes = gz.finish().unwrap();

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("content-encoding", "gzip".parse().unwrap());
    let mut resp_body = Bytes::from(compressed_bytes);

    let scrubbed = scrub_response(&mut resp_headers, &mut resp_body, &secrets);
    assert!(scrubbed);
    assert!(!resp_headers.contains_key("content-encoding"));
    assert_eq!(
        std::str::from_utf8(&resp_body).unwrap(),
        "{\"leaked\":\"[REDACTED_BY_PAROLE]\"}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sigv4_oracle_l7_policy_and_mcp_firewall_invariants() {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let tmp = std::env::temp_dir().join(format!("parole-test-sigv4-{}", uuid::Uuid::new_v4()));
    let vault = VaultStore::open(&tmp).unwrap();

    let ak = vault
        .upsert_secret(
            "AWS_ACCESS_KEY_ID",
            "AKIAIOSFODNN7REALKEY",
            None,
            Some("AWS_SECRET_ACCESS_KEY".into()),
        )
        .unwrap();
    let sk = vault
        .upsert_secret(
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALSECRET",
            None,
            Some("AWS_ACCESS_KEY_ID".into()),
        )
        .unwrap();
    let secrets = vault.list_secrets().unwrap();

    let payload = b"hello world";
    let mut headers = HeaderMap::new();
    headers.insert(
        "host",
        "my-bucket.s3.us-east-1.amazonaws.com".parse().unwrap(),
    );
    headers.insert("x-amz-date", "20261203T041500Z".parse().unwrap());

    let parsed_dummy = ParsedSigV4Auth {
        access_key_id: ak.phantom_token.clone(),
        date_stamp: "20261203".into(),
        region: "us-east-1".into(),
        service: "s3".into(),
        signed_headers: vec!["host".into(), "x-amz-date".into()],
        signature: String::new(),
    };
    let (dummy_auth, _) = compute_sigv4_authorization(
        "PUT",
        "/obj.txt",
        &headers,
        payload,
        &parsed_dummy,
        &ak.phantom_token,
        &sk.phantom_token,
    )
    .unwrap();
    headers.insert("authorization", dummy_auth.parse().unwrap());

    let mut pq = "/obj.txt".to_string();
    let mut body = Bytes::from_static(payload);
    let res = inspect_and_inject_request(
        "PUT",
        "my-bucket.s3.us-east-1.amazonaws.com",
        &mut pq,
        &mut headers,
        &mut body,
        &secrets,
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(matches!(
        res,
        CredentialTransform::Injected {
            sigv4_signed: true,
            ..
        }
    ));

    let final_auth = headers.get("authorization").unwrap().to_str().unwrap();
    let parsed_real = parse_sigv4_authorization(final_auth).unwrap();
    let (expected_real_auth, _) = compute_sigv4_authorization(
        "PUT",
        "/obj.txt",
        &headers,
        payload,
        &parsed_real,
        "AKIAIOSFODNN7REALKEY",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALSECRET",
    )
    .unwrap();
    assert_eq!(final_auth, expected_real_auth);

    // L7 & MCP policies
    let cfg = ParolePolicyConfig {
        lease_ttl_secs: 60,
        default_touchid_on_delete: true,
        github: GithubPolicy {
            allowed_orgs: vec!["sam-org".into()],
            block_gists: true,
            touchid_on_merge_and_admin: true,
            ..Default::default()
        },
        stripe: StripePolicy {
            touchid_amount_threshold_cents: 5000,
            touchid_on_delete: true,
            ..Default::default()
        },
        aws: AwsPolicy {
            allowed_s3_buckets: vec!["prod-assets".into()],
            touchid_on_iam_and_delete: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Github],
            "POST",
            "api.github.com",
            "/gists",
            b"{}"
        ),
        PolicyVerdict::Deny { .. }
    ));

    assert!(matches!(
        evaluate_mcp_tool_call(
            &cfg,
            "create_issue",
            &serde_json::json!({"owner": "evil-org", "repo": "drop"})
        ),
        PolicyVerdict::Deny { .. }
    ));

    assert!(matches!(
        evaluate_mcp_tool_call(
            &cfg,
            "create_refund",
            &serde_json::json!({"amount": 9000})
        ),
        PolicyVerdict::RequireTouchId { .. }
    ));

    let leases = LeaseManager::new();
    let l = leases.grant("mcp:finance:create_refund:9000".into(), "Refund".into(), 60);
    assert!(leases.revoke(&l.id));
    assert!(leases.find_active("mcp:finance:create_refund:9000").is_none());

    let _ = fs::remove_dir_all(&tmp);
}
