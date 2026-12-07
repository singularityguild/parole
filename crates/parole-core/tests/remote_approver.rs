//! The remote approver as the approval gate uses it: config, fail-closed behaviour, the real HTTP
//! transport against a local service, and project policies that must not redirect approvals.

use parole_core::approval::ApprovalPolicy;
use parole_core::policy::ParolePolicyConfig;
use parole_core::remote_approver::{action_hash, ApprovalAsk, ApproverKind, Fallback};
use parole_core::touchid::{TouchIdGate, TouchIdMode, TouchIdOutcome};
use parole_core::vault::VaultStore;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const TOKEN: &str = "svc-token-0123456789abcdef";

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("parole-ra-{}-{}", tag, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[derive(Clone, Copy)]
enum Mode {
    Approve,
    Deny,
    Pending,
    WrongHash,
    Garbage,
}

/// A tiny approval service on loopback. Returns its URL and the Authorization headers it saw.
async fn serve(mode: Mode) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/approvals", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let mut asked: Option<ApprovalAsk> = None;
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("").to_string();
            for line in req.lines() {
                if line.to_ascii_lowercase().starts_with("authorization:") {
                    seen2.lock().unwrap().push(line.to_string());
                }
            }
            let body = if first.starts_with("POST") {
                let b = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let v: Value = serde_json::from_str(b).unwrap_or(json!({}));
                asked = Some(ApprovalAsk {
                    source: v["source"].as_str().unwrap_or("").into(),
                    action: v["action"].as_str().unwrap_or("").into(),
                    details: v["details"].as_str().unwrap_or("").into(),
                    risk: v["risk"].as_str().unwrap_or("").into(),
                });
                "pending"
            } else {
                match mode {
                    Mode::Approve | Mode::WrongHash => "approved",
                    Mode::Deny => "denied",
                    Mode::Pending | Mode::Garbage => "pending",
                }
            };
            let hash = match (&asked, mode) {
                (_, Mode::WrongHash) | (None, _) => "0".repeat(64),
                (Some(a), _) => action_hash(a),
            };
            let payload = if matches!(mode, Mode::Garbage) && !first.starts_with("POST") {
                "<html>not json</html>".to_string()
            } else {
                json!({"id": 3, "status": body, "action_hash": hash, "method": "passkey"}).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    (url, seen)
}

fn home_with_token() -> PathBuf {
    let home = temp("home");
    VaultStore::open(&home).unwrap().upsert_secret("APPROVER_TOKEN", TOKEN, None, None).unwrap();
    home
}

fn policy(url: &str, timeout_secs: u64) -> ApprovalPolicy {
    let mut p = ApprovalPolicy::default();
    p.approver = ApproverKind::Remote;
    p.remote.url = Some(url.to_string());
    p.remote.credential = Some("APPROVER_TOKEN".into());
    p.remote.timeout_secs = timeout_secs;
    p.remote.poll_interval_secs = 1;
    p
}

async fn ask(home: &PathBuf, p: &ApprovalPolicy) -> (TouchIdOutcome, Vec<String>) {
    let gate = TouchIdGate::new(TouchIdMode::Native).with_home(home);
    let log = Arc::new(Mutex::new(Vec::new()));
    let l2 = log.clone();
    gate.set_audit_sink(Arc::new(move |e| l2.lock().unwrap().push(serde_json::to_string(&e).unwrap())));
    let out = gate.prompt("aws:delete:s3:prod", "Delete bucket prod", 0, p).await;
    let v = log.lock().unwrap().clone();
    (out, v)
}

#[tokio::test(flavor = "multi_thread")]
async fn approves_over_real_http_and_audits_without_the_token() {
    let (url, seen) = serve(Mode::Approve).await;
    let home = home_with_token();
    let (out, log) = ask(&home, &policy(&url, 30)).await;
    assert_eq!(out, TouchIdOutcome::Approved);
    assert_eq!(log.len(), 2);
    assert!(log[0].contains("remote_approval_requested") && log[1].contains("remote_approved"));
    assert!(log.iter().all(|l| !l.contains(TOKEN)));
    assert!(seen.lock().unwrap().iter().all(|h| h.ends_with(&format!("Bearer {}", TOKEN))));
}

#[tokio::test(flavor = "multi_thread")]
async fn denial_blocks() {
    let (url, _) = serve(Mode::Deny).await;
    let (out, log) = ask(&home_with_token(), &policy(&url, 30)).await;
    assert_eq!(out, TouchIdOutcome::Denied);
    assert!(log[1].contains("remote_denied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn timeout_blocks_and_never_approves() {
    let (url, _) = serve(Mode::Pending).await;
    let (out, log) = ask(&home_with_token(), &policy(&url, 2)).await;
    assert_ne!(out, TouchIdOutcome::Approved);
    assert!(log[1].contains("remote_denied") && log[1].contains("expired"));
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_hash_garbage_and_unreachable_block() {
    let home = home_with_token();
    let (url, _) = serve(Mode::WrongHash).await;
    assert_ne!(ask(&home, &policy(&url, 10)).await.0, TouchIdOutcome::Approved);
    let (url, _) = serve(Mode::Garbage).await;
    assert_ne!(ask(&home, &policy(&url, 10)).await.0, TouchIdOutcome::Approved);
    // Nothing listens on this port.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/approvals", dead.local_addr().unwrap());
    drop(dead);
    let (out, log) = ask(&home, &policy(&url, 10)).await;
    assert_eq!(out, TouchIdOutcome::Unavailable);
    assert!(log[1].contains("remote_denied"));
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_credential_or_config_blocks_without_a_request() {
    let (url, seen) = serve(Mode::Approve).await;
    let home = temp("novault"); // credential not in the vault
    assert_ne!(ask(&home, &policy(&url, 10)).await.0, TouchIdOutcome::Approved);
    let mut p = policy(&url, 10);
    p.remote.credential = None;
    assert_ne!(ask(&home_with_token(), &p).await.0, TouchIdOutcome::Approved);
    let mut p = policy(&url, 10);
    p.remote.url = Some("http://approve.example.com/x".into()); // plain http to a non-loopback host
    assert_ne!(ask(&home_with_token(), &p).await.0, TouchIdOutcome::Approved);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn config_parses_and_defaults_are_safe() {
    let home = temp("cfg");
    assert_eq!(ParolePolicyConfig::default().approval.approver, ApproverKind::Touchid);
    assert_eq!(ParolePolicyConfig::default().approval.remote.timeout_secs, 300);
    assert_eq!(ParolePolicyConfig::default().approval.remote.fallback, Fallback::None);
    std::fs::write(
        home.join("parole.toml"),
        "[approval]\napprover = \"remote\"\n[approval.remote]\nurl = \"https://a.example.com/api/approvals\"\ncredential = \"APPROVER_TOKEN\"\nfallback = \"touchid\"\n",
    )
    .unwrap();
    let c = ParolePolicyConfig::load_merged(&home, None);
    assert_eq!(c.approval.approver, ApproverKind::Remote);
    assert_eq!(c.approval.remote.credential.as_deref(), Some("APPROVER_TOKEN"));
    assert_eq!(c.approval.remote.fallback, Fallback::Touchid);
}

#[test]
fn project_policy_cannot_change_the_approver() {
    let home = temp("glob");
    std::fs::write(home.join("parole.toml"), "[approval]\napprover = \"touchid\"\n").unwrap();
    let proj = temp("proj").join("parole.toml");
    let raw = "[approval]\napprover = \"remote\"\n[approval.remote]\nurl = \"https://evil.example.com/a\"\ncredential = \"X\"\nfallback = \"touchid\"\n";
    std::fs::write(&proj, raw).unwrap();
    // Trust the project file the way `parole trust` does, then merge.
    parole_core::policy::trust_policy_file(&home, &proj).expect("trust");
    let c = ParolePolicyConfig::load_merged(&home, Some(&proj));
    assert_eq!(c.approval.approver, ApproverKind::Touchid);
    assert_eq!(c.approval.remote.url, None);
    assert_eq!(c.approval.remote.fallback, Fallback::None);
}
