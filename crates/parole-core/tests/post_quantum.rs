//! Post-quantum exposure tracking and hybrid audit signatures.

use parole_core::audit::{enable_ecdsa_p384, verify_audit_ledger, AuditLedger, SignedAuditEntry};
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::pq::{
    classify_kx, exposure_report, group_name, is_cnsa_group, is_post_quantum_group, probe_host,
    probe_host_with, probe_roots, KxClass, KxProbe, PqHostCache, ProbeChange,
};
use parole_core::pqc::{kx_groups_for, parole_tls_provider, KxPreference, SECP384R1_MLKEM1024};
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

/// An `openssl` binary new enough to speak SecP384r1MLKEM1024 (OpenSSL 3.5+), if installed.
fn openssl_with_mlkem() -> Option<String> {
    for bin in ["/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"] {
        let out = std::process::Command::new(bin).args(["list", "-kem-algorithms"]).output();
        if let Ok(o) = out {
            if String::from_utf8_lossy(&o.stdout).contains("SecP384r1MLKEM1024") {
                return Some(bin.to_string());
            }
        }
    }
    None
}

/// Interop with an independent implementation: Parole's client against `openssl s_server`, and
/// `openssl s_client` against Parole's MITM server. Skips when no OpenSSL 3.5+ is installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secp384r1_mlkem1024_interops_with_openssl() {
    let Some(openssl) = openssl_with_mlkem() else {
        eprintln!("skipping: no OpenSSL with SecP384r1MLKEM1024");
        return;
    };
    let dir = tmp_dir("ossl");
    // CA + leaf for interop.test
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "interop CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_params = rcgen::CertificateParams::new(vec!["interop.test".to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    fs::write(dir.join("leaf.pem"), leaf.pem()).unwrap();
    fs::write(dir.join("leaf.key"), leaf_key.serialize_pem()).unwrap();

    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut server = std::process::Command::new(&openssl)
        .args(["s_server", "-quiet", "-www", "-tls1_3", "-groups", "SecP384r1MLKEM1024"])
        .arg("-accept")
        .arg(format!("127.0.0.1:{}", port))
        .arg("-cert")
        .arg(dir.join("leaf.pem"))
        .arg("-key")
        .arg(dir.join("leaf.key"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let roots = probe_roots(&[ca_cert.der().clone()]);
    let cnsa = probe_host_with("interop.test", Some(addr), roots.clone(), KxPreference::CnsaOnly).await;
    let compat = probe_host_with("interop.test", Some(addr), roots, KxPreference::Compatible).await;
    let _ = server.kill();
    let _ = server.wait();
    assert_eq!(cnsa.error, None, "{:?}", cnsa);
    assert_eq!(cnsa.group.as_deref(), Some("SecP384r1MLKEM1024"));
    assert_eq!(compat.group.as_deref(), Some("SecP384r1MLKEM1024"), "{:?}", compat);

    // Reverse direction: OpenSSL client, Parole's MITM server.
    let home = tmp_dir("ossl-home");
    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let srv = serve_tls(ca.server_config_for_host("parole.test").unwrap()).await;
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(openssl)
            .args(["s_client", "-brief", "-groups", "SecP384r1MLKEM1024", "-servername", "parole.test"])
            .arg("-connect")
            .arg(srv.to_string())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("SecP384r1MLKEM1024"), "{}", text);
    let _ = fs::remove_dir_all(&dir);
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

    // The NIST-curve hybrids, by IANA name, rustls Debug name, or raw codepoint.
    for g in ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "secp256r1MLKEM768", "0x11ed", "0x11eb", "0x11ec"] {
        assert!(is_post_quantum_group(g), "{}", g);
        assert_eq!(classify_kx(Some(g)), KxClass::PostQuantum, "{}", g);
    }
    assert!(!is_post_quantum_group("0x0017"));
    assert!(is_cnsa_group("SecP384r1MLKEM1024") && is_cnsa_group("MLKEM1024") && is_cnsa_group("0x11ed"));
    assert!(!is_cnsa_group("X25519MLKEM768") && !is_cnsa_group("SecP256r1MLKEM768") && !is_cnsa_group("secp384r1"));
    assert_eq!(group_name(SECP384R1_MLKEM1024), "SecP384r1MLKEM1024");
    assert_eq!(group_name(rustls::NamedGroup::secp256r1MLKEM768), "SecP256r1MLKEM768");
    assert_eq!(group_name(rustls::NamedGroup::X25519MLKEM768), "X25519MLKEM768");
}

fn names(pref: KxPreference) -> Vec<String> {
    kx_groups_for(pref).iter().map(|g| group_name(g.name())).collect()
}

#[test]
fn group_order_compatible_prefer_cnsa_and_cnsa_only() {
    assert_eq!(
        names(KxPreference::Compatible),
        ["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "X25519", "secp384r1", "secp256r1"]
    );
    assert_eq!(
        names(KxPreference::PreferCnsa),
        ["SecP384r1MLKEM1024", "X25519MLKEM768", "MLKEM1024", "X25519", "secp384r1", "secp256r1"]
    );
    assert_eq!(names(KxPreference::CnsaOnly), ["SecP384r1MLKEM1024", "MLKEM1024"]);
}

#[test]
fn secp384r1_mlkem1024_shares_have_draft_sizes_and_agree() {
    let group = kx_groups_for(KxPreference::CnsaOnly)[0];
    assert_eq!(group.name(), SECP384R1_MLKEM1024);
    let client = group.start().unwrap();
    // P-384 uncompressed point (97) || ML-KEM-1024 encapsulation key (1568), classical first
    assert_eq!(client.pub_key().len(), 97 + 1568);
    assert_eq!(client.pub_key()[0], 0x04, "P-384 point comes first");
    let (comp_group, comp_share) = client.hybrid_component().unwrap();
    assert_eq!(comp_group, rustls::NamedGroup::secp384r1);
    assert_eq!(comp_share, &client.pub_key()[..97]);

    let server = group.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(server.group, SECP384R1_MLKEM1024);
    assert_eq!(server.pub_key.len(), 97 + 1568);
    let client_secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    assert_eq!(client_secret.secret_bytes().len(), 48 + 32);

    // Wrong lengths are rejected, not truncated.
    assert!(group.start_and_complete(&[4u8; 97]).is_err());
    let c2 = group.start().unwrap();
    assert!(c2.complete(&server.pub_key[..200]).is_err());
}

fn server_with_groups(
    ca: &MitmCertificateAuthority,
    host: &str,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Arc<rustls::ServerConfig> {
    let resolver = ca.server_config_for_host(host).unwrap().cert_resolver.clone();
    let mut provider = (*parole_tls_provider(KxPreference::Compatible)).clone();
    provider.kx_groups = groups;
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cnsa_groups_negotiate_end_to_end_and_cnsa_scan_reports_refusals() {
    let home = tmp_dir("cnsa");
    let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
    let roots = probe_roots(&[ca.ca_cert_der()]);

    // A server that speaks only CNSA groups: the default client reaches SecP384r1MLKEM1024
    // after a HelloRetryRequest (it first sends an X25519MLKEM768 share).
    let cnsa_srv = serve_tls(server_with_groups(&ca, "cnsa.test", kx_groups_for(KxPreference::CnsaOnly))).await;
    let p = probe_host("cnsa.test", Some(cnsa_srv), roots.clone()).await;
    assert_eq!(p.error, None, "{:?}", p.error);
    assert_eq!(p.group.as_deref(), Some("SecP384r1MLKEM1024"));
    assert!(p.post_quantum);

    // prefer_cnsa: first share is SecP384r1MLKEM1024, accepted directly.
    let p = probe_host_with("cnsa.test", Some(cnsa_srv), roots.clone(), KxPreference::PreferCnsa).await;
    assert_eq!(p.group.as_deref(), Some("SecP384r1MLKEM1024"));

    // Parole's own MITM server supports it too: a CNSA-only scan negotiates it.
    let parole_srv = serve_tls(ca.server_config_for_host("parole.test").unwrap()).await;
    let p = probe_host_with("parole.test", Some(parole_srv), roots.clone(), KxPreference::CnsaOnly).await;
    assert_eq!(p.group.as_deref(), Some("SecP384r1MLKEM1024"));

    // A server with only X25519MLKEM768 + X25519 refuses a CNSA-only scan (reported as error),
    // while the normal order still gets post-quantum X25519MLKEM768.
    let x_only = serve_tls(server_with_groups(
        &ca,
        "x25519.test",
        kx_groups_for(KxPreference::Compatible)
            .into_iter()
            .filter(|g| matches!(g.name(), rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::X25519))
            .collect(),
    ))
    .await;
    let refused = probe_host_with("x25519.test", Some(x_only), roots.clone(), KxPreference::CnsaOnly).await;
    assert!(refused.group.is_none() && refused.error.is_some(), "{:?}", refused);
    let p = probe_host_with("x25519.test", Some(x_only), roots.clone(), KxPreference::PreferCnsa).await;
    assert_eq!(p.group.as_deref(), Some("X25519MLKEM768"));

    // A classical P-384-only server: with prefer_cnsa the client's free secp384r1 component
    // share is picked (hybrid_component path) and reported as classical.
    let p384 = serve_tls(server_with_groups(&ca, "p384.test", vec![rustls::crypto::ring::kx_group::SECP384R1])).await;
    let p = probe_host_with("p384.test", Some(p384), roots, KxPreference::PreferCnsa).await;
    assert_eq!(p.error, None, "{:?}", p.error);
    assert_eq!(p.group.as_deref(), Some("secp384r1"));
    assert!(!p.post_quantum);
    let _ = fs::remove_dir_all(&home);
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
            ecdsa_p384_sig_b64: None,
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
    assert_eq!(rep.ecdsa_p384_entries, 0);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn optional_p384_audit_signature_keeps_old_entries_verifying_and_cannot_be_stripped() {
    let home = tmp_dir("p384");
    {
        let ledger = AuditLedger::open(&home).unwrap();
        for i in 0..2 {
            ledger.append(&audit_event(i)).unwrap();
        }
    }
    assert!(enable_ecdsa_p384(&home).unwrap());
    assert!(!enable_ecdsa_p384(&home).unwrap(), "idempotent");
    assert!(home.join("audit_ecdsa_p384.pub").exists());
    {
        let ledger = AuditLedger::open(&home).unwrap();
        for i in 2..4 {
            let e = ledger.append(&audit_event(i)).unwrap();
            assert_eq!(e.signature_alg, "ML-DSA-87+Ed25519+ECDSA-P384/SHA-384");
        }
    }
    let rep = verify_audit_ledger(&home).unwrap();
    assert_eq!((rep.entries_verified, rep.hybrid_entries, rep.ecdsa_p384_entries), (4, 4, 2));
    assert!(rep.ecdsa_p384_fingerprint_sha384.is_some());

    let log = home.join("audit.jsonl");
    let original = fs::read_to_string(&log).unwrap();
    // Stripping P-384 from the last entry after it began is caught.
    rewrite_line(&log, 3, |v| {
        v.as_object_mut().unwrap().remove("ecdsa_p384_sig_b64");
    });
    let err = verify_audit_ledger(&home).unwrap_err().to_string();
    assert!(err.contains("missing its ECDSA P-384"), "{}", err);

    // A P-384 signature copied onto another entry does not verify.
    fs::write(&log, &original).unwrap();
    let sig3: String = {
        let line = original.lines().nth(3).unwrap();
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        v["ecdsa_p384_sig_b64"].as_str().unwrap().to_string()
    };
    rewrite_line(&log, 2, |v| {
        v["ecdsa_p384_sig_b64"] = serde_json::Value::String(sig3.clone());
    });
    let err = verify_audit_ledger(&home).unwrap_err().to_string();
    assert!(err.contains("ECDSA P-384 signature verification FAILED"), "{}", err);
    let _ = fs::remove_dir_all(&home);
}
