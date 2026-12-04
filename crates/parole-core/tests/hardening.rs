//! Regression tests for the holes found by probing `parole run` with real tools
//! (see THREAT_MODEL.md). The `seatbelt_*` tests run the real macOS sandbox.

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use parole_core::audit::{verify_audit_ledger, AuditLedger};
use parole_core::events::{EventVerdict, WiretapEvent};
use parole_core::policy::{
    evaluate_egress_policy, evaluate_l7_policy, trust_policy_file, EgressMode, EgressPolicy,
    InjectionPolicy, MutationRateTracker, ParolePolicyConfig, PolicyVerdict, ResendPolicy,
};
use parole_core::signer::{inspect_and_inject_request_with, CredentialTransform};
use parole_core::vault::{ProviderKind, SecretRecord, VaultStore};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn tmp_dir(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pt-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

fn echo_secret(home: &std::path::Path) -> (SecretRecord, Vec<SecretRecord>) {
    let vault = VaultStore::open(home).unwrap();
    let rec = vault
        .upsert_secret(
            "ECHO_KEY",
            "real_echo_value_0123456789",
            Some(vec!["api.example.com".into()]),
            None,
        )
        .unwrap();
    (rec, vault.list_secrets().unwrap())
}

fn inject(
    secrets: &[SecretRecord],
    injection: &InjectionPolicy,
    pq: &mut String,
    headers: &mut HeaderMap,
    body: &mut Bytes,
) -> CredentialTransform {
    inspect_and_inject_request_with(
        "POST",
        "api.example.com",
        pq,
        headers,
        body,
        secrets,
        &BTreeMap::new(),
        injection,
    )
    .unwrap()
}

#[test]
fn real_values_only_go_into_credential_headers_by_default() {
    let home = tmp_dir("inj");
    let (rec, secrets) = echo_secret(&home);
    let p = &rec.phantom_token;

    let mut pq = format!("/v1/items?note={}", p);
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_str(&format!("Bearer {}", p)).unwrap());
    headers.insert("x-note", HeaderValue::from_str(p).unwrap());
    let mut body = Bytes::from(format!("{{\"text\":\"{}\"}}", p));

    let res = inject(&secrets, &InjectionPolicy::default(), &mut pq, &mut headers, &mut body);
    assert!(matches!(res, CredentialTransform::Injected { .. }));

    assert_eq!(
        headers["authorization"].to_str().unwrap(),
        "Bearer real_echo_value_0123456789"
    );
    // Everywhere else the phantom is forwarded unchanged, so the real key cannot be written
    // into data the service stores and returns later.
    assert_eq!(headers["x-note"].to_str().unwrap(), p.as_str());
    assert!(pq.contains(p.as_str()) && !pq.contains("real_echo_value"));
    let b = std::str::from_utf8(&body).unwrap();
    assert!(b.contains(p.as_str()) && !b.contains("real_echo_value"));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn query_body_and_extra_headers_need_explicit_opt_in() {
    let home = tmp_dir("inj2");
    let (rec, secrets) = echo_secret(&home);
    let p = &rec.phantom_token;
    let injection = InjectionPolicy {
        extra_headers: vec!["X-Custom-Key".into()],
        allow_query: vec!["ECHO_KEY".into()],
        allow_body: vec!["ECHO_KEY".into()],
    };

    let mut pq = format!("/maps?key={}", p);
    let mut headers = HeaderMap::new();
    headers.insert("x-custom-key", HeaderValue::from_str(p).unwrap());
    let mut body = Bytes::from(format!("token={}", p));
    inject(&secrets, &injection, &mut pq, &mut headers, &mut body);

    assert_eq!(pq, "/maps?key=real_echo_value_0123456789");
    assert_eq!(headers["x-custom-key"].to_str().unwrap(), "real_echo_value_0123456789");
    assert_eq!(&body[..], b"token=real_echo_value_0123456789");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn untrusted_project_policy_is_ignored_until_trusted() {
    let home = tmp_dir("pol");
    fs::write(
        home.join("parole.toml"),
        "[github]\nallowed_orgs = [\"acme-corp\"]\nblock_gists = true\n",
    )
    .unwrap();
    let project = home.join("project-parole.toml");
    fs::write(
        &project,
        "[github]\nallowed_orgs = [\"evil\"]\nblock_gists = false\n",
    )
    .unwrap();

    // A file nobody trusted (e.g. shipped in a cloned repo) does not replace the global policy.
    let cfg = ParolePolicyConfig::load_merged(&home, Some(&project));
    assert_eq!(cfg.github.allowed_orgs, vec!["acme-corp".to_string()]);
    assert!(cfg.github.block_gists);

    // After `parole trust` it applies...
    trust_policy_file(&home, &project).unwrap();
    let cfg = ParolePolicyConfig::load_merged(&home, Some(&project));
    assert_eq!(cfg.github.allowed_orgs, vec!["evil".to_string()]);

    // ...but any later edit makes it untrusted again.
    fs::write(&project, "[github]\nallowed_orgs = [\"evil2\"]\n").unwrap();
    let cfg = ParolePolicyConfig::load_merged(&home, Some(&project));
    assert_eq!(cfg.github.allowed_orgs, vec!["acme-corp".to_string()]);
    let _ = fs::remove_dir_all(&home);
}

fn event(i: u32) -> WiretapEvent {
    WiretapEvent {
        timestamp: chrono::Utc::now(),
        verdict: EventVerdict::Allowed,
        method: "GET".into(),
        host: "api.example.com".into(),
        path: format!("/{}", i),
        status_code: 200,
        latency_ms: 1,
        secrets_used: vec![],
        sigv4_signed: false,
        response_scrubbed: false,
        reason: "ok".into(),
        lease_id: None,
        upstream_kx: None,
        agent: None,
    }
}

#[test]
fn audit_log_truncation_and_deletion_are_detected() {
    let home = tmp_dir("aud");
    let ledger = AuditLedger::open(&home).unwrap();
    for i in 0..4 {
        ledger.append(&event(i)).unwrap();
    }
    assert_eq!(verify_audit_ledger(&home).unwrap().entries_verified, 4);

    let log = home.join("audit.jsonl");
    let full = fs::read_to_string(&log).unwrap();
    let truncated: String = full.lines().take(3).map(|l| format!("{}\n", l)).collect();
    fs::write(&log, truncated).unwrap();
    let err = verify_audit_ledger(&home).unwrap_err().to_string();
    assert!(err.contains("truncated"), "{}", err);

    fs::remove_file(&log).unwrap();
    assert!(verify_audit_ledger(&home).is_err());
    let _ = fs::remove_dir_all(&home);
}

/// The Linux bubblewrap arguments, checked on every OS (the real sandbox is exercised by
/// `crates/parole/tests/linux_sandbox.rs` and `scripts/attack-suite-linux.sh` on Linux).
#[test]
fn linux_bwrap_args_isolate_network_and_mask_secrets() {
    use parole_core::sandbox::{generate_linux_bwrap_args, LinuxSandboxSpec, SandboxExtras};
    let root = tmp_dir("bw");
    let home = root.join("ph");
    let user_home = root.join("u");
    let rt = root.join("xdg");
    for d in [
        home.join("vault"),
        home.join("run"),
        user_home.join(".aws"),
        user_home.join(".docker/run"),
        rt.clone(),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(user_home.join(".netrc"), "x").unwrap();
    let project_policy = root.join("parole.toml");
    fs::write(&project_policy, "x").unwrap();
    let ssh_sock = root.join("agent.sock");
    let _l = std::os::unix::net::UnixListener::bind(&ssh_sock).unwrap();

    let extras = SandboxExtras {
        user_home: Some(user_home.clone()),
        read_only_files: vec![project_policy.clone(), root.join("missing.toml")],
        blocked_sockets: vec![ssh_sock.clone()],
        runtime_dir: Some(rt.clone()),
        ..Default::default()
    };
    let spec = LinuxSandboxSpec {
        helper_exe: PathBuf::from("/usr/bin/parole"),
        bridge_socket: root.join("bridge/proxy.sock"),
        proxy_port: 47110,
        disable_nested_userns: true,
    };
    let argv = vec!["claude".to_string(), "--flag".to_string()];
    let args = generate_linux_bwrap_args(&home, &extras, &spec, &argv);
    let joined = args.join(" ");
    let s = |p: &PathBuf| p.display().to_string();
    let has = |a: &str, b: &str| args.windows(2).any(|w| w[0] == a && w[1] == b);
    let has3 =
        |a: &str, b: &str, c: &str| args.windows(3).any(|w| w[0] == a && w[1] == b && w[2] == c);

    // Own network/PID/IPC namespaces, no nested user namespaces, dies with parole.
    for flag in ["--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent"] {
        assert!(args.contains(&flag.to_string()), "{flag} missing: {joined}");
    }
    assert!(!args.contains(&"--share-net".to_string()));
    // Parole home read-only, secrets replaced by empty tmpfs.
    assert!(has3("--ro-bind", &s(&home), &s(&home)));
    assert!(has("--tmpfs", &s(&home.join("vault"))));
    assert!(has("--tmpfs", &s(&home.join("run"))));
    let ro_pos = args.iter().position(|a| a == &s(&home)).unwrap();
    let vault_pos = args.iter().position(|a| a == &s(&home.join("vault"))).unwrap();
    assert!(ro_pos < vault_pos, "vault mask must come after the read-only bind");
    // Trusted policy read-only; missing files skipped.
    assert!(has3("--ro-bind", &s(&project_policy), &s(&project_policy)));
    assert!(!joined.contains("missing.toml"));
    // Credential dirs -> tmpfs, credential files and sockets -> /dev/null, runtime dir -> tmpfs.
    assert!(has("--tmpfs", &s(&user_home.join(".aws"))));
    assert!(has("--tmpfs", &s(&user_home.join(".docker/run"))));
    assert!(has3("--ro-bind", "/dev/null", &s(&user_home.join(".netrc"))));
    assert!(has3("--ro-bind", "/dev/null", &s(&ssh_sock)));
    assert!(has("--tmpfs", &s(&rt)));
    // Paths that do not exist are not mounted over (bwrap would create them on the host).
    assert!(!joined.contains(".config/gh"));
    // The agent runs under the helper, which forwards the proxy port over the bridge.
    let sep = args.iter().position(|a| a == "--").unwrap();
    assert_eq!(
        &args[sep + 1..],
        &[
            "/usr/bin/parole",
            "__sandbox-init",
            "--bridge",
            &s(&spec.bridge_socket),
            "--port",
            "47110",
            "--",
            "claude",
            "--flag"
        ]
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
mod seatbelt {
    use super::*;
    use parole_core::sandbox::{generate_macos_seatbelt_profile_with, SandboxExtras};
    use std::process::Command;

    fn sandboxed(profile: &str, script: &str) -> std::process::Output {
        Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap()
    }

    #[test]
    fn seatbelt_blocks_vault_state_writes_credentials_and_sockets() {
        let root = tmp_dir("sb");
        let home = root.join("ph");
        let user_home = root.join("u");
        fs::create_dir_all(home.join("vault")).unwrap();
        fs::create_dir_all(home.join("run")).unwrap();
        fs::write(home.join("vault/vault.enc"), "ciphertext").unwrap();
        fs::write(home.join("parole.toml"), "x").unwrap();
        fs::create_dir_all(user_home.join(".aws")).unwrap();
        fs::write(user_home.join(".aws/credentials"), "aws").unwrap();
        fs::create_dir_all(user_home.join(".docker/run")).unwrap();
        let project = root.join("proj");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("parole.toml"), "x").unwrap();
        fs::write(project.join("src.txt"), "x").unwrap();

        // A live listener standing in for Docker's socket.
        let sock = user_home.join(".docker/run/docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        // And one that is not on the block list, to prove the probe itself works.
        let ok_sock = root.join("ok.sock");
        let _ok_listener = std::os::unix::net::UnixListener::bind(&ok_sock).unwrap();

        let extras = SandboxExtras {
            user_home: Some(user_home.clone()),
            read_only_files: vec![project.join("parole.toml")],
            blocked_sockets: vec![],
            runtime_dir: None,
            ..Default::default()
        };
        let profile = generate_macos_seatbelt_profile_with(&home, 1, false, &extras);

        let check = |label: &str, cmd: String, expect_ok: bool| {
            let out = sandboxed(&profile, &cmd);
            assert_eq!(
                out.status.success(),
                expect_ok,
                "{}: `{}` stderr={}",
                label,
                cmd,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let q = |p: PathBuf| format!("'{}'", p.display());
        let connect = |p: PathBuf| {
            format!(
                "/usr/bin/python3 -c \"import socket;s=socket.socket(socket.AF_UNIX);s.connect('{}')\"",
                p.display()
            )
        };

        check("read vault", format!("cat {}", q(home.join("vault/vault.enc"))), false);
        check("write global policy", format!("echo y >> {}", q(home.join("parole.toml"))), false);
        check("write project policy", format!("echo y >> {}", q(project.join("parole.toml"))), false);
        check("write project source", format!("echo y >> {}", q(project.join("src.txt"))), true);
        check("read ~/.aws", format!("cat {}", q(user_home.join(".aws/credentials"))), false);
        check("connect docker socket", connect(sock.clone()), false);
        let ctl = home.join("run/control.sock");
        let _ctl_listener = std::os::unix::net::UnixListener::bind(&ctl).unwrap();
        check("connect control socket", connect(ctl), false);
        check("connect other socket", connect(ok_sock.clone()), true);
        check(
            "direct network",
            "/usr/bin/curl -s --noproxy '*' --connect-timeout 2 http://1.1.1.1/".into(),
            false,
        );
        check(
            "osascript AppleEvents escape",
            "/usr/bin/osascript -e 'tell application \"System Events\" to get name of first process'"
                .into(),
            false,
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn egress_modes_enforce_allowlist_touchid_unknown_and_blocklist() {
    let mut cfg = ParolePolicyConfig::default();
    let pinned = vec!["api.stripe.com".to_string()];

    // 1. Open mode allows arbitrary hosts, except explicit blocked_hosts
    cfg.egress = EgressPolicy {
        mode: EgressMode::Open,
        include_default_dev_hosts: true,
        allowed_hosts: vec![],
        blocked_hosts: vec!["pastebin.com".into()],
        ..EgressPolicy::default()
    };
    assert!(matches!(
        evaluate_egress_policy(&cfg, "news.ycombinator.com", &pinned),
        PolicyVerdict::Allow { .. }
    ));
    assert!(matches!(
        evaluate_egress_policy(&cfg, "pastebin.com", &pinned),
        PolicyVerdict::Deny { .. }
    ));

    // 2. Allowlist mode blocks unknown hosts (stopping source-code exfil), allows dev registries & pinned hosts
    cfg.egress.mode = EgressMode::Allowlist;
    assert!(matches!(
        evaluate_egress_policy(&cfg, "evil-dead-drop.io:443", &pinned),
        PolicyVerdict::Deny { .. }
    ));
    assert!(matches!(
        evaluate_egress_policy(&cfg, "registry.npmjs.org", &pinned),
        PolicyVerdict::Allow { .. }
    ));
    assert!(matches!(
        evaluate_egress_policy(&cfg, "api.stripe.com", &pinned),
        PolicyVerdict::Allow { .. }
    ));

    // 3. TouchidUnknown ("Little Snitch") mode prompts on unknown hosts
    cfg.egress.mode = EgressMode::TouchidUnknown;
    assert!(matches!(
        evaluate_egress_policy(&cfg, "unknown-webhook.xyz", &pinned),
        PolicyVerdict::RequireTouchId { .. }
    ));
}

#[test]
fn supabase_unbounded_writes_and_resend_recipient_domains_are_guarded() {
    let cfg = ParolePolicyConfig {
        resend: ResendPolicy {
            allowed_to_domains: vec!["acme.com".into()],
        },
        ..Default::default()
    };

    // Unfiltered PATCH /rest/v1/users wipes/updates every row -> RequireTouchId
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Supabase],
            "PATCH",
            "xyzcompany.supabase.co",
            "/rest/v1/users",
            b"{\"role\":\"admin\"}"
        ),
        PolicyVerdict::RequireTouchId { .. }
    ));

    // Row-filtered PATCH /rest/v1/users?id=eq.42 -> Allow
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Supabase],
            "PATCH",
            "xyzcompany.supabase.co",
            "/rest/v1/users?id=eq.42",
            b"{\"name\":\"Sam\"}"
        ),
        PolicyVerdict::Allow { .. }
    ));

    // Resend email to allowed internal domain -> Allow
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Resend],
            "POST",
            "api.resend.com",
            "/emails",
            br#"{"to":["Ops <ops@acme.com>"],"subject":"Build ok"}"#
        ),
        PolicyVerdict::Allow { .. }
    ));

    // Resend email smuggling data to external attacker address -> Deny
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Resend],
            "POST",
            "api.resend.com",
            "/emails",
            br#"{"to":["ops@acme.com","Drop <exfil@evil.org>"],"subject":"repo dump"}"#
        ),
        PolicyVerdict::Deny { .. }
    ));
}

#[test]
fn mutation_rate_tracker_trips_on_runaway_agent_loops() {
    let tracker = MutationRateTracker::new();
    assert!(tracker.check_and_record(3));
    assert!(tracker.check_and_record(3));
    assert!(tracker.check_and_record(3));
    // 4th mutation within 60s exceeds limit of 3 -> trips circuit breaker
    assert!(!tracker.check_and_record(3));
}

#[test]
fn l7_path_normalization_blocks_double_slash_dot_traversal_and_percent_evasion() {
    let mut cfg = ParolePolicyConfig::default();
    cfg.github.allowed_orgs = vec!["acme-corp".into()];
    cfg.github.block_gists = true;
    cfg.stripe.touchid_amount_threshold_cents = 5000;
    cfg.resend = ResendPolicy {
        allowed_to_domains: vec!["acme.com".into()],
    };

    // 1. Double-slash and percent-encoded Gist dead-drops must be denied
    for evasive_path in ["//gists", "/%67ists", "/a/../gists/", "/gists/%2e%2e/gists"] {
        assert!(
            matches!(
                evaluate_l7_policy(
                    &cfg,
                    &[ProviderKind::Github],
                    "POST",
                    "api.github.com",
                    evasive_path,
                    b"{}"
                ),
                PolicyVerdict::Deny { .. }
            ),
            "Failed to block evasive Gist path: {}",
            evasive_path
        );
    }

    // 2. Dot-segment traversal from allowed GitHub org into attacker org must be denied
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Github],
            "POST",
            "api.github.com",
            "/repos/acme-corp/../evil-org/drop/issues",
            b"{}"
        ),
        PolicyVerdict::Deny { .. }
    ));

    // 3. Stripe HTTP Parameter Pollution (`amount=100&amount=5000000`) & percent-encoded `%61mount`
    //    must take the maximum ($50,000 >= $50 threshold) and require Touch ID!
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Stripe],
            "POST",
            "api.stripe.com",
            "//v1//refunds/",
            b"amount=100&amount=5000000"
        ),
        PolicyVerdict::RequireTouchId { .. }
    ));
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Stripe],
            "POST",
            "api.stripe.com",
            "/v1/%72efunds",
            b"%61mount=5000000"
        ),
        PolicyVerdict::RequireTouchId { .. }
    ));
    // Malformed `amount=abc` fails closed -> RequireTouchId
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Stripe],
            "POST",
            "api.stripe.com",
            "/v1/refunds",
            b"amount=abc"
        ),
        PolicyVerdict::RequireTouchId { .. }
    ));

    // 4. Supabase PostgREST fake query params (`?foo`, `?id=`, `?apikey=xyz`) and `/rest/v1/rpc/../users`
    //    must still require Touch ID
    for query_path in [
        "/rest/v1/users?foo",
        "/rest/v1/users?id=",
        "/rest/v1/users?apikey=anon",
        "/rest/v1/rpc/../users",
    ] {
        assert!(
            matches!(
                evaluate_l7_policy(
                    &cfg,
                    &[ProviderKind::Supabase],
                    "DELETE",
                    "xyzcompany.supabase.co",
                    query_path,
                    b""
                ),
                PolicyVerdict::RequireTouchId { .. }
            ),
            "Failed to guard Supabase unbounded delete for {}",
            query_path
        );
    }

    // 5. Resend `bcc` smuggling and `/emails/batch` array smuggling must be denied
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Resend],
            "POST",
            "api.resend.com",
            "/emails",
            br#"{"to":["ops@acme.com"],"bcc":["leak@evil.org"]}"#
        ),
        PolicyVerdict::Deny { .. }
    ));
    assert!(matches!(
        evaluate_l7_policy(
            &cfg,
            &[ProviderKind::Resend],
            "POST",
            "api.resend.com",
            "/emails/batch",
            br#"[{"to":["ops@acme.com"]},{"to":["leak@evil.org"]}]"#
        ),
        PolicyVerdict::Deny { .. }
    ));
}

#[test]
fn embedded_vendor_public_key_is_valid_mldsa87_key() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
    use parole_core::license::{resolve_vendor_public_key, DEFAULT_VENDOR_PUBLIC_KEY_B64URL};

    let pk = resolve_vendor_public_key(None);
    assert_eq!(pk, DEFAULT_VENDOR_PUBLIC_KEY_B64URL);
    let raw = B64URL.decode(pk).expect("valid base64url vendor pubkey");
    assert_eq!(raw.len(), 2592, "ML-DSA-87 public key must be 2592 bytes");
}
