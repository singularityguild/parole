//! Credentials minted by a pinned host are vaulted and swapped for phantoms before the agent
//! sees the response (JSON, form-encoded, XML, plain text, gzip), and the phantom then works.

mod common;

use bytes::Bytes;
use common::*;
use http::{HeaderMap, HeaderValue};
use parole_core::audit::verify_audit_ledger;
use parole_core::events::EventVerdict;
use parole_core::policy::ParolePolicyConfig;
use parole_core::signer::{inspect_and_inject_request, CredentialTransform};
use parole_core::touchid::TouchIdMode;
use parole_core::vault::VaultStore;
use std::collections::BTreeMap;
use std::io::Write;

const REAL_GH: &str = "ghp_REALmintTESTtoken0123456789abcdefghij";
const MINTED_GH: &str = "ghs_16C7e42F292c6912E7710c838347Ae178B4a";
const MINTED_OAUTH: &str = "gho_9aZ8yX7wV6uT5sR4qP3oN2mL1kJ0iHgFeDcB";
const MINTED_RK: &str = "rk_live_51NzQ8LkdIwHu7ixAbCdEfGhIjKlMnOp";
const STS_AKID: &str = "ASIAZ2X3Y4W5V6U7T8S9";
const STS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY";
const STS_TOKEN: &str = "FwoGZXIvYXdzEJr1K2Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_token_minted_in_json_is_vaulted_and_replaced_with_a_working_phantom() {
    let h = harness(
        "mint1",
        &[("GITHUB_TOKEN", REAL_GH, &["api.github.com"])],
        &["api.github.com", "evil.test"],
        TouchIdMode::AutoDeny,
        ParolePolicyConfig::default(),
    )
    .await;
    h.set_route(
        "/app/installations/7/access_tokens",
        route(
            "application/json; charset=utf-8",
            &format!(
                "{{\"token\":\"{}\",\"expires_at\":\"2026-12-04T13:00:00Z\",\"permissions\":{{\"contents\":\"write\"}}}}",
                MINTED_GH
            ),
        ),
    );
    let mut rx = h.state.event_tx.subscribe();
    let phantom = h.phantom("GITHUB_TOKEN");

    let (code, body) = curl(
        h.port,
        "POST",
        "http://api.github.com/app/installations/7/access_tokens",
        &bearer(&phantom),
        Some("{}"),
    );
    assert_eq!(code, 200, "{}", body);
    assert!(!body.contains(MINTED_GH), "agent saw the minted token: {}", body);
    let json: serde_json::Value = serde_json::from_str(&body).expect("still valid JSON");
    let new_phantom = json["token"].as_str().unwrap().to_string();
    assert!(new_phantom.contains("parole"), "{}", new_phantom);
    assert_eq!(json["expires_at"], "2026-12-04T13:00:00Z");

    // Vaulted, pinned like the key that minted it.
    let rec = VaultStore::open(&h.home)
        .unwrap()
        .list_secrets()
        .unwrap()
        .into_iter()
        .find(|s| s.phantom_token == new_phantom)
        .expect("minted token not in the vault");
    assert!(rec.name.starts_with("GITHUB_TOKEN_MINTED_"), "{}", rec.name);
    assert_eq!(rec.real_value, MINTED_GH);
    assert_eq!(rec.allowed_hosts, vec!["api.github.com".to_string()]);
    let ev = drain(&mut rx)
        .into_iter()
        .find(|e| e.verdict == EventVerdict::SecretMinted)
        .expect("no minted event");
    assert_eq!(ev.secrets_used, vec![rec.name.clone()]);
    assert!(!ev.reason.contains(MINTED_GH));

    // The new phantom works on the pinned host...
    let (code, _) = curl(h.port, "GET", "http://api.github.com/installation/repositories", &bearer(&new_phantom), None);
    assert_eq!(code, 200);
    assert_eq!(h.seen.lock().unwrap().last().unwrap().authorization, format!("Bearer {}", MINTED_GH));
    // ...and nowhere else.
    let (code, body) = curl(h.port, "GET", "http://evil.test/", &bearer(&new_phantom), None);
    assert_eq!(code, 403, "{}", body);

    let audit = std::fs::read_to_string(h.home.join("audit.jsonl")).unwrap();
    assert!(!audit.contains(MINTED_GH), "real minted value in the audit log");
    verify_audit_ledger(&h.home).unwrap();
    h.cleanup();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn form_encoded_plain_text_and_gzip_responses_are_covered() {
    let h = harness(
        "mint2",
        &[
            ("GITHUB_TOKEN", REAL_GH, &["api.github.com", "github.com"]),
            ("STRIPE_SECRET_KEY", "sk_live_REALstripeKEY0123456789abcd", &["api.stripe.com"]),
        ],
        &["github.com", "api.stripe.com", "api.github.com"],
        TouchIdMode::AutoDeny,
        ParolePolicyConfig::default(),
    )
    .await;
    // GitHub's OAuth token exchange answers form-encoded by default.
    h.set_route(
        "/login/oauth/access_token",
        route(
            "application/x-www-form-urlencoded",
            &format!("access_token={}&scope=repo&token_type=bearer", MINTED_OAUTH),
        ),
    );
    let (code, body) = curl(h.port, "POST", "http://github.com/login/oauth/access_token", &[], Some("code=x"));
    assert_eq!(code, 200);
    assert!(!body.contains(MINTED_OAUTH), "{}", body);
    assert!(body.starts_with("access_token=") && body.contains("parole") && body.ends_with("&scope=repo&token_type=bearer"), "{}", body);

    // Plain text with an unambiguous key shape (a restricted key printed in debug output).
    h.set_route("/v1/debug", route("text/plain", &format!("created key: {}\nok\n", MINTED_RK)));
    let (code, body) = curl(h.port, "GET", "http://api.stripe.com/v1/debug", &[], None);
    assert_eq!(code, 200);
    assert!(!body.contains(MINTED_RK) && body.contains("created key: ") && body.contains("parole"), "{}", body);

    // gzip-compressed JSON: decompressed, swapped, delivered uncompressed.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(br#"{"secret":"whsec_AbCdEfGh1234567890IjKlMnOpQrSt"}"#)
        .unwrap();
    h.set_route(
        "/v1/webhook_endpoints/we_1",
        Route {
            status: 200,
            content_type: "application/json".into(),
            body: gz.finish().unwrap(),
            content_encoding: Some("gzip".into()),
        },
    );
    // (A GET: creating a webhook endpoint needs Touch ID, denied in this harness.)
    let (code, body) = curl(h.port, "GET", "http://api.stripe.com/v1/webhook_endpoints/we_1", &[], None);
    assert_eq!(code, 200);
    assert!(!body.contains("whsec_AbCdEf") && body.contains("parole"), "{}", body);

    let names: Vec<String> = VaultStore::open(&h.home)
        .unwrap()
        .list_secrets()
        .unwrap()
        .into_iter()
        .map(|s| s.name.clone())
        .collect();
    assert_eq!(names.iter().filter(|n| n.contains("_MINTED_")).count(), 3, "{:?}", names);
    h.cleanup();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_sts_session_credentials_are_vaulted_paired_and_signable() {
    let h = harness(
        "mint3",
        &[
            ("AWS_ACCESS_KEY_ID", "AKIAREALKEYID0000001", &["*.amazonaws.com"]),
            ("AWS_SECRET_ACCESS_KEY", "realSecretKeyValue0123456789abcdefABCDEF", &["*.amazonaws.com"]),
        ],
        &["sts.amazonaws.com"],
        TouchIdMode::AutoDeny,
        ParolePolicyConfig::default(),
    )
    .await;
    h.set_route(
        "/",
        route(
            "text/xml",
            &format!(
                "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>2026-12-04T13:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>",
                STS_AKID, STS_SECRET, STS_TOKEN
            ),
        ),
    );
    // The STS call is made with the base key, so the session credentials inherit its pins.
    let base = h.phantom("AWS_ACCESS_KEY_ID");
    let (code, body) = curl(h.port, "POST", "http://sts.amazonaws.com/", &bearer(&base), Some("Action=AssumeRole"));
    assert_eq!(code, 200);
    for v in [STS_AKID, STS_SECRET, STS_TOKEN] {
        assert!(!body.contains(v), "agent saw {}: {}", v, body);
    }
    assert!(body.contains("<Expiration>2026-12-04T13:00:00Z</Expiration>"));

    let secrets = VaultStore::open(&h.home).unwrap().list_secrets().unwrap();
    let akid = secrets.iter().find(|s| s.real_value == STS_AKID).expect("access key id");
    let sk = secrets.iter().find(|s| s.real_value == STS_SECRET).expect("secret key");
    let tok = secrets.iter().find(|s| s.real_value == STS_TOKEN).expect("session token");
    assert_eq!(akid.paired_key.as_deref(), Some(sk.name.as_str()));
    assert_eq!(sk.allowed_hosts, vec!["*.amazonaws.com".to_string()]);
    assert!(akid.name.starts_with("AWS_ACCESS_KEY_ID_MINTED_"));
    assert!(tok.name.starts_with("AWS_SESSION_TOKEN_MINTED_"));
    assert!(body.contains(&akid.phantom_token) && body.contains(&tok.phantom_token));

    // An SDK signing with the phantoms is re-signed with the real session credentials, and the
    // session token is swapped while re-signing.
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
    headers.insert("x-amz-date", HeaderValue::from_static("20261204T120000Z"));
    headers.insert("x-amz-security-token", HeaderValue::from_str(&tok.phantom_token).unwrap());
    headers.insert(
        "authorization",
        HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential={}/20261204/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=00",
            akid.phantom_token
        ))
        .unwrap(),
    );
    let mut pq = "/bucket/key".to_string();
    let mut body = Bytes::new();
    let res = inspect_and_inject_request("GET", "s3.amazonaws.com", &mut pq, &mut headers, &mut body, &secrets, &BTreeMap::new()).unwrap();
    assert!(matches!(res, CredentialTransform::Injected { sigv4_signed: true, .. }), "{:?}", res);
    assert_eq!(headers["x-amz-security-token"].to_str().unwrap(), STS_TOKEN);
    assert!(headers["authorization"].to_str().unwrap().contains(STS_AKID));
    h.cleanup();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vaulting_can_be_disabled_and_respects_the_size_cap() {
    let mut off = ParolePolicyConfig::default();
    off.responses.vault_minted_secrets = false;
    let h = harness("mint4", &[("GITHUB_TOKEN", REAL_GH, &["api.github.com"])], &["api.github.com"], TouchIdMode::AutoDeny, off).await;
    h.set_route("/tok", route("application/json", &format!("{{\"token\":\"{}\"}}", MINTED_GH)));
    let (_, body) = curl(h.port, "POST", "http://api.github.com/tok", &[], Some("{}"));
    assert!(body.contains(MINTED_GH), "vaulting was off: {}", body);
    h.cleanup();

    let mut capped = ParolePolicyConfig::default();
    capped.responses.max_scan_bytes = 32;
    let h = harness("mint5", &[("GITHUB_TOKEN", REAL_GH, &["api.github.com"])], &["api.github.com"], TouchIdMode::AutoDeny, capped).await;
    h.set_route("/tok", route("application/json", &format!("{{\"token\":\"{}\",\"padding\":\"xxxxxxxx\"}}", MINTED_GH)));
    let (_, body) = curl(h.port, "POST", "http://api.github.com/tok", &[], Some("{}"));
    assert!(body.contains(MINTED_GH), "over the cap, the body is passed through: {}", body);
    h.cleanup();

    // Unpinned hosts are never scanned for minted credentials (nothing to pin them to).
    let h = harness("mint6", &[("GITHUB_TOKEN", REAL_GH, &["api.github.com"])], &["other.test"], TouchIdMode::AutoDeny, ParolePolicyConfig::default()).await;
    h.set_route("/tok", route("application/json", &format!("{{\"token\":\"{}\"}}", MINTED_GH)));
    let (_, body) = curl(h.port, "GET", "http://other.test/tok", &[], None);
    assert!(body.contains(MINTED_GH));
    h.cleanup();
}
