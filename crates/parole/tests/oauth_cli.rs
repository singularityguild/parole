//! `parole oauth` end to end through the real binary: login (headless "browser" via
//! `$PAROLE_OAUTH_BROWSER`), list, policy, refresh, revoke. Checks that no token value ever
//! reaches stdout/stderr, the vault file or the audit log.

#[path = "../../parole-core/tests/support/fake_as.rs"]
mod fake_as;

use fake_as::{FakeAs, FakeAsConfig};
use parole_core::audit::verify_audit_ledger;
use parole_core::vault::VaultStore;
use std::fs;
use std::path::{Path, PathBuf};

fn tmp_dir(tag: &str) -> PathBuf {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let p = std::env::temp_dir().join(format!("pc-{}-{}", tag, short));
    fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

/// Executable that "opens" the authorization URL by following the AS redirect with curl.
fn browser_script(dir: &Path) -> PathBuf {
    let p = dir.join("fake-browser.sh");
    fs::write(
        &p,
        "#!/bin/sh\nexec curl -s -L --noproxy '*' -o /dev/null \"$1\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

async fn parole(home: &Path, browser: &Path, args: &[&str]) -> (bool, String) {
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_parole"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env("PAROLE_OAUTH_BROWSER", browser)
        .env("PAROLE_DISABLE_KEYCHAIN", "1")
        .env_remove("PAROLE_MASTER_KEY")
        .env_remove("PAROLE_HOME")
        .env_remove("HTTPS_PROXY")
        .env_remove("HTTP_PROXY")
        .output()
        .await
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn assert_no_tokens(fake: &FakeAs, text: &str, what: &str) {
    for t in fake.log.lock().unwrap().issued.iter() {
        assert!(!text.contains(t.as_str()), "token value leaked into {}", what);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_cli_login_list_policy_refresh_revoke_never_prints_tokens() {
    let fake = fake_as::start(FakeAsConfig::default()).await;
    let home = tmp_dir("home");
    let tools = tmp_dir("tools");
    let browser = browser_script(&tools);

    let (ok, out) = parole(&home, &browser, &["oauth", "login", "linear", "--resource", &fake.resource]).await;
    assert!(ok, "login failed: {}", out);
    assert!(out.contains("Stored OAuth grant linear"), "{}", out);
    assert!(out.contains("oauth_parole_"), "phantom is shown: {}", out);
    assert_no_tokens(&fake, &out, "login output");

    let (access, refresh) = {
        let l = fake.log.lock().unwrap();
        (l.current_access.clone(), l.current_refresh.clone())
    };
    let raw = fs::read_to_string(home.join("vault/vault.enc")).unwrap();
    assert!(!raw.contains(&access) && !raw.contains(&refresh), "vault file holds plaintext tokens");
    let rec = VaultStore::open(&home).unwrap().get_by_name("linear").unwrap().unwrap();
    assert_eq!(rec.real_value, access);
    assert_eq!(rec.allowed_hosts, vec!["127.0.0.1".to_string()]);
    let meta = rec.oauth.as_ref().unwrap();
    assert_eq!(meta.refresh_token.as_deref(), Some(refresh.as_str()));
    assert_eq!(meta.issuer, fake.issuer);

    for args in [&["oauth", "list"][..], &["oauth", "list", "--json"][..], &["list", "--json"][..]] {
        let (ok, out) = parole(&home, &browser, args).await;
        assert!(ok, "{}", out);
        assert!(out.contains("linear"), "{}", out);
        assert_no_tokens(&fake, &out, "list output");
    }

    let (ok, out) = parole(&home, &browser, &["oauth", "policy", "linear", "--max-scope", "read"]).await;
    assert!(ok, "{}", out);
    assert!(out.contains("does not support token exchange"), "{}", out);

    let (ok, out) = parole(&home, &browser, &["oauth", "refresh", "linear"]).await;
    assert!(ok, "{}", out);
    assert_no_tokens(&fake, &out, "refresh output");
    assert_eq!(fake.log.lock().unwrap().refresh_count, 1);
    let rec = VaultStore::open(&home).unwrap().get_by_name("linear").unwrap().unwrap();
    assert_eq!(rec.real_value, fake.log.lock().unwrap().current_access);
    assert_eq!(rec.oauth.as_ref().unwrap().max_scope, Some(vec!["read".to_string()]));

    let (ok, out) = parole(&home, &browser, &["oauth", "revoke", "linear"]).await;
    assert!(ok, "{}", out);
    assert_no_tokens(&fake, &out, "revoke output");
    {
        let l = fake.log.lock().unwrap();
        let hints: Vec<&str> = l.revoked.iter().map(|(_, h)| h.as_str()).collect();
        assert_eq!(hints, vec!["refresh_token", "access_token"]);
        assert_eq!(l.revoked[0].0, l.current_refresh);
    }
    assert!(VaultStore::open(&home).unwrap().get_by_name("linear").unwrap().is_none());

    let audit = fs::read_to_string(home.join("audit.jsonl")).unwrap();
    for v in ["\"oauth_issued\"", "\"oauth_refreshed\"", "\"oauth_revoked\""] {
        assert!(audit.contains(v), "missing {} in audit log", v);
    }
    assert_no_tokens(&fake, &audit, "audit log");
    verify_audit_ledger(&home).unwrap();

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&tools);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_cli_refuses_to_overwrite_an_ordinary_secret() {
    let fake = fake_as::start(FakeAsConfig::default()).await;
    let home = tmp_dir("plain");
    let tools = tmp_dir("tools2");
    let browser = browser_script(&tools);
    VaultStore::open(&home)
        .unwrap()
        .upsert_secret("linear", "lin_api_realvalue_0123456789", None, None)
        .unwrap();
    let (ok, out) = parole(&home, &browser, &["oauth", "login", "linear", "--resource", &fake.resource]).await;
    assert!(!ok);
    assert!(out.contains("ordinary secret"), "{}", out);
    assert!(fake.log.lock().unwrap().authorize.is_empty());
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&tools);
}
