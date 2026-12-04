//! Post-quantum exposure tracking and hybrid audit signatures.

use parole_core::audit::{verify_audit_ledger, AuditLedger, SignedAuditEntry};
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::pq::{
    classify_kx, exposure_report, is_post_quantum_group, probe_host, probe_roots, KxClass,
    KxProbe, PqHostCache, ProbeChange,
};
use parole_core::tls::MitmCertificateAuthority;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn tmp_dir(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pq-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p
}

/// Accepts TLS connections forever with `cfg` and completes the handshake.
async fn serve_tls(cfg: Arc<rustls::ServerConfig>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(cfg);
    tokio::spawn(async move {
        loop {
            if let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_reports_post_quantum_and_classical_servers() {
    let home = tmp_dir("probe");
    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let roots = probe_roots(&[ca.ca_cert_der()]);

    // Parole's own server config offers X25519MLKEM768: the probe must negotiate it.
    let pq_addr = serve_tls(ca.server_config_for_host("pq.test").unwrap()).await;
    let p = probe_host("pq.test", Some(pq_addr), roots.clone()).await;
    assert_eq!(p.error, None);
    assert_eq!(p.group.as_deref(), Some("X25519MLKEM768"));
    assert!(p.post_quantum);

    // A server offering only classical X25519: reuse the CA-issued certificate, swap the provider.
    let resolver = ca
        .server_config_for_host("classical.test")
        .unwrap()
        .cert_resolver
        .clone();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let classical = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let c_addr = serve_tls(Arc::new(classical)).await;
    let c = probe_host("classical.test", Some(c_addr), roots.clone()).await;
    assert_eq!(c.error, None, "{:?}", c.error);
    assert_eq!(c.group.as_deref(), Some("X25519"));
    assert!(!c.post_quantum);

    // Nothing listening: reported as an error, not as classical.
    let dead = probe_host("dead.test", Some("127.0.0.1:1".parse().unwrap()), roots).await;
    assert!(dead.group.is_none() && dead.error.is_some());
    let _ = fs::remove_dir_all(&home);
}

fn probe(host: &str, group: Option<&str>) -> KxProbe {
    KxProbe {
        host: host.into(),
        group: group.map(|g| g.into()),
        post_quantum: group.map(is_post_quantum_group).unwrap_or(false),
        tls_version: None,
        error: if group.is_none() { Some("timeout".into()) } else { None },
        checked_at: chrono::Utc::now(),
    }
}

#[test]
fn host_cache_flags_downgrades_but_not_failed_probes() {
    let cache = PqHostCache::new();
    assert!(cache.claim_probe("api.example.com"));
    assert!(!cache.claim_probe("api.example.com"), "second claim while in flight");
    assert_eq!(cache.record(probe("api.example.com", Some("X25519MLKEM768"))), ProbeChange::Unchanged);
    assert!(!cache.claim_probe("api.example.com"), "fresh result is reused");

    // A failed probe neither overwrites the good result nor counts as a downgrade.
    assert_eq!(cache.record(probe("api.example.com", None)), ProbeChange::Unchanged);
    assert_eq!(cache.get("api.example.com").unwrap().group.as_deref(), Some("X25519MLKEM768"));

    assert_eq!(
        cache.record(probe("api.example.com", Some("X25519"))),
        ProbeChange::Downgraded { from: "X25519MLKEM768".into(), to: "X25519".into() }
    );
    assert_eq!(
        cache.record(probe("api.example.com", Some("X25519MLKEM768"))),
        ProbeChange::Upgraded { from: "X25519".into(), to: "X25519MLKEM768".into() }
    );
}

#[test]
fn group_classification() {
    assert!(is_post_quantum_group("X25519MLKEM768"));
    assert!(is_post_quantum_group("MLKEM1024"));
    assert!(!is_post_quantum_group("X25519"));
    assert!(!is_post_quantum_group("secp384r1"));
    assert_eq!(classify_kx(Some("PLAINTEXT")), KxClass::Classical);
    assert_eq!(classify_kx(None), KxClass::Unknown);
}

fn ev(host: &str, keys: &[&str], kx: Option<&str>, verdict: EventVerdict) -> WiretapEvent {
    WiretapEvent {
        timestamp: chrono::Utc::now(),
        verdict,
        method: "GET".into(),
        host: host.into(),
        path: "/".into(),
        status_code: 200,
        latency_ms: 1,
        secrets_used: keys.iter().map(|k| k.to_string()).collect(),
        sigv4_signed: false,
        response_scrubbed: false,
        reason: "ok".into(),
        lease_id: None,
        upstream_kx: kx.map(|k| k.into()),
        agent: None,
    }
}

fn entries(events: Vec<WiretapEvent>) -> Vec<SignedAuditEntry> {
    events
        .into_iter()
        .enumerate()
        .map(|(i, event)| SignedAuditEntry {
            seq: i as u64 + 1,
            prev_hash_sha384: String::new(),
            entry_hash_sha384: String::new(),
            signature_alg: String::new(),
            mldsa87_sig_b64: String::new(),
            ed25519_sig_b64: None,
            event,
        })
        .collect()
}

#[test]
fn exposure_report_counts_keys_by_key_exchange() {
    let rep = exposure_report(&entries(vec![
        ev("api.github.com:443", &["GITHUB_TOKEN"], Some("X25519"), EventVerdict::Allowed),
        ev("api.github.com:443", &["GITHUB_TOKEN"], Some("X25519"), EventVerdict::Allowed),
        ev("api.anthropic.com:443", &["ANTHROPIC_API_KEY"], Some("X25519MLKEM768"), EventVerdict::Allowed),
        ev("api.anthropic.com:443", &["ANTHROPIC_API_KEY"], None, EventVerdict::Allowed),
        // Blocked requests never left the machine: not counted.
        ev("api.github.com:443", &["GITHUB_TOKEN"], None, EventVerdict::BlockedPolicy),
        // Unkeyed traffic counts per host only.
        ev("pypi.org:443", &[], Some("X25519MLKEM768"), EventVerdict::AllowedPassthrough),
        ev("api.slack.com", &[], Some("X25519"), EventVerdict::PqDowngrade),
    ]));

    assert_eq!(rep.keyed_requests, 4);
    assert_eq!(rep.keyed_post_quantum, 1);
    assert_eq!(rep.keyed_classical, 2);
    let gh = rep.keys.iter().find(|k| k.name == "GITHUB_TOKEN").unwrap();
    assert_eq!((gh.requests, gh.classical, gh.post_quantum), (2, 2, 0));
    assert_eq!(gh.hosts.get("api.github.com").map(|s| s.as_str()), Some("X25519"));
    let an = rep.keys.iter().find(|k| k.name == "ANTHROPIC_API_KEY").unwrap();
    assert_eq!((an.requests, an.post_quantum, an.unknown), (2, 1, 1));
    assert_eq!(an.hosts.get("api.anthropic.com").map(|s| s.as_str()), Some("X25519MLKEM768"));
    assert!(rep.hosts.iter().any(|h| h.host == "pypi.org" && h.keyed_requests == 0));
    assert_eq!(rep.downgrades.len(), 1);
}

fn audit_event(i: u32) -> WiretapEvent {
    ev(&format!("h{}.example.com", i), &[], Some("X25519MLKEM768"), EventVerdict::Allowed)
}

fn rewrite_line(path: &PathBuf, idx: usize, f: impl Fn(&mut serde_json::Value)) {
    let raw = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
    let mut v: serde_json::Value = serde_json::from_str(&lines[idx]).unwrap();
    f(&mut v);
    lines[idx] = serde_json::to_string(&v).unwrap();
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn audit_entries_carry_hybrid_signatures() {
    let home = tmp_dir("hyb");
    {
        let ledger = AuditLedger::open(&home).unwrap();
        for i in 0..3 {
            ledger.append(&audit_event(i)).unwrap();
        }
    }
    let rep = verify_audit_ledger(&home).unwrap();
    assert_eq!((rep.entries_verified, rep.hybrid_entries, rep.mldsa_only_entries), (3, 3, 0));
    assert!(rep.ed25519_fingerprint_sha384.is_some());

    let log = home.join("audit.jsonl");
    let original = fs::read_to_string(&log).unwrap();

    // A forged Ed25519 signature fails even though ML-DSA-87 still verifies.
    rewrite_line(&log, 1, |v| {
        let sig = v["ed25519_sig_b64"].as_str().unwrap().to_string();
        let mut b = sig.into_bytes();
        b[5] = if b[5] == b'A' { b'B' } else { b'A' };
        v["ed25519_sig_b64"] = serde_json::Value::String(String::from_utf8(b).unwrap());
    });
    let err = verify_audit_ledger(&home).unwrap_err().to_string();
    assert!(err.contains("Ed25519"), "{}", err);

    // Stripping the Ed25519 signature from a later entry is caught too.
    fs::write(&log, &original).unwrap();
    rewrite_line(&log, 2, |v| {
        v.as_object_mut().unwrap().remove("ed25519_sig_b64");
    });
    let err = verify_audit_ledger(&home).unwrap_err().to_string();
    assert!(err.contains("missing its Ed25519"), "{}", err);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn older_mldsa_only_entries_still_verify() {
    let home = tmp_dir("legacy");
    {
        let ledger = AuditLedger::open(&home).unwrap();
        for i in 0..2 {
            ledger.append(&audit_event(i)).unwrap();
        }
    }
    // Simulate a log written before hybrid signing: drop Ed25519 from every entry.
    let log = home.join("audit.jsonl");
    for i in 0..2 {
        rewrite_line(&log, i, |v| {
            v.as_object_mut().unwrap().remove("ed25519_sig_b64");
        });
    }
    {
        let ledger = AuditLedger::open(&home).unwrap();
        ledger.append(&audit_event(9)).unwrap();
    }
    let rep = verify_audit_ledger(&home).unwrap();
    assert_eq!((rep.entries_verified, rep.mldsa_only_entries, rep.hybrid_entries), (3, 2, 1));
    let _ = fs::remove_dir_all(&home);
}
