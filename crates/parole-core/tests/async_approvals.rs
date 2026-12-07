//! Async approvals end to end: a risky call nobody answers gets HTTP 423 with an approval id, the
//! agent can read its status through the proxy, and once the user approves, the agent's retry goes
//! through without a second prompt.

mod common;

use common::*;
use parole_core::approval::{self, CodeAsker, Factor, FactorStore, Requirement, TotpRecord};
use parole_core::policy::ParolePolicyConfig;
use parole_core::touchid::{FactorBackends, TouchIdGate, TouchIdMode};
use std::sync::Arc;
use std::time::Duration;

/// The user is away for `delay`, then types a valid code (or cancels: `None`).
struct AwayUser {
    secret: Vec<u8>,
    delay: Duration,
    answer: bool,
}

impl CodeAsker for AwayUser {
    fn ask(&self, _prompt: &str) -> anyhow::Result<Option<String>> {
        std::thread::sleep(self.delay);
        if !self.answer {
            return Ok(None);
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        Ok(Some(approval::totp_code(&self.secret, now / 30, 6)))
    }
}

async fn away_harness(tag: &str, delay_ms: u64, answer: bool) -> Harness {
    let mut policy = ParolePolicyConfig::default();
    policy.approval.high = Requirement::new(vec![Factor::Totp]);
    policy.approval.wait_secs = 1;
    let secret = approval::new_totp_secret();
    harness_with_gate(
        tag,
        &[("STRIPE_SECRET_KEY", "sk_live_realrealrealrealreal123", &["api.stripe.com"])],
        &["api.stripe.com"],
        move |home| {
            let mut store = FactorStore::default();
            store.totp = Some(TotpRecord {
                secret: approval::base32_encode(&secret),
                digits: 6,
                period: 30,
                last_step: 0,
                added_at: chrono::Utc::now(),
            });
            store.save(home).unwrap();
            TouchIdGate::new(TouchIdMode::Native).with_backends(FactorBackends {
                home: Some(home.to_path_buf()),
                key: Arc::new(approval::HidKeyDevice),
                code: Arc::new(AwayUser { secret, delay: Duration::from_millis(delay_ms), answer }),
            })
        },
        policy,
    )
    .await
}

fn approval_id(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).expect("json body");
    v["error"]["approval_id"].as_str().expect("approval id").to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn unanswered_refund_gets_423_then_goes_through_once_approved() {
    let h = away_harness("async-ok", 2500, true).await;
    h.set_route("/v1/refunds", route("application/json", r#"{"id":"re_1"}"#));

    let (code, body) = tokio::task::spawn_blocking({
        let (port, ph) = (h.port, h.phantom("STRIPE_SECRET_KEY"));
        move || curl(port, "POST", "http://api.stripe.com/v1/refunds", &bearer(&ph), Some("amount=420000&charge=ch_1"))
    })
    .await
    .unwrap();
    assert_eq!(code, 423, "{}", body);
    assert!(body.contains("parole_approval_pending"));
    assert!(body.contains("retry this exact request later"));
    assert!(h.seen.lock().unwrap().is_empty(), "nothing reached Stripe");
    let id = approval_id(&body);

    // The agent can see it waiting, then long-poll until the user answers.
    let port = h.port;
    let (code, list) = tokio::task::spawn_blocking(move || curl(port, "GET", "http://approvals.parole.invalid/", &[], None))
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert!(list.contains(&id) && list.contains("\"waiting\""), "{}", list);
    let url = format!("http://approvals.parole.invalid/{}?wait=10", id);
    let (code, status) = tokio::task::spawn_blocking(move || curl(port, "GET", &url, &[], None)).await.unwrap();
    assert_eq!(code, 200);
    assert!(status.contains("\"approved\""), "{}", status);

    // The retry goes through with the real key, and the held approval is used up.
    let (code, body) = tokio::task::spawn_blocking({
        let h_port = h.port;
        let ph = h.phantom("STRIPE_SECRET_KEY");
        move || curl(h_port, "POST", "http://api.stripe.com/v1/refunds", &bearer(&ph), Some("amount=420000&charge=ch_1"))
    })
    .await
    .unwrap();
    assert_eq!(code, 200, "{}", body);
    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].authorization.contains("sk_live_realrealrealrealreal123"));
    assert_eq!(h.state.touchid.prompts_shown(), 1, "one prompt for the call and its retry");
    assert!(h.state.touchid.pending(None).is_empty());
    h.cleanup();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_while_the_agent_was_away_is_reported_on_retry() {
    let h = away_harness("async-no", 1500, false).await;
    h.set_route("/v1/refunds", route("application/json", r#"{"id":"re_1"}"#));
    let (code, _) = tokio::task::spawn_blocking({
        let (port, ph) = (h.port, h.phantom("STRIPE_SECRET_KEY"));
        move || curl(port, "POST", "http://api.stripe.com/v1/refunds", &bearer(&ph), Some("amount=420000"))
    })
    .await
    .unwrap();
    assert_eq!(code, 423);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (code, body) = tokio::task::spawn_blocking({
        let (port, ph) = (h.port, h.phantom("STRIPE_SECRET_KEY"));
        move || curl(port, "POST", "http://api.stripe.com/v1/refunds", &bearer(&ph), Some("amount=420000"))
    })
    .await
    .unwrap();
    assert_eq!(code, 403, "{}", body);
    assert!(h.seen.lock().unwrap().is_empty());
    assert_eq!(h.state.touchid.prompts_shown(), 1);
    h.cleanup();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_endpoint_is_read_only_and_unknown_ids_are_404() {
    let h = away_harness("async-ro", 10, true).await;
    let port = h.port;
    let (code, _) = tokio::task::spawn_blocking(move || {
        curl(port, "POST", "http://approvals.parole.invalid/abc", &[], Some("approve"))
    })
    .await
    .unwrap();
    assert_eq!(code, 405);
    let (code, _) =
        tokio::task::spawn_blocking(move || curl(port, "GET", "http://approvals.parole.invalid/nope", &[], None))
            .await
            .unwrap();
    assert_eq!(code, 404);
    h.cleanup();
}
