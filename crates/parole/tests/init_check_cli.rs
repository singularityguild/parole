//! The real `parole` binary: `init` (all `.env` variants, database passwords, the proposed
//! allowlist), `check --git-history/--staged/--history --json`, `hook install/uninstall`,
//! `list --stale` and `setup ci --print`. Every test uses a temporary Parole home, a fake
//! `$HOME` and its own git repository; nothing touches ~/.parole, the real shell history or the
//! user's git config.
#![cfg(unix)]

use parole_core::vault::VaultStore;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const PAROLE: &str = env!("CARGO_BIN_EXE_parole");

struct Env {
    root: PathBuf,
    home: PathBuf,
    user: PathBuf,
    proj: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "parole-icc-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let (home, user, proj) = (root.join("ph"), root.join("user"), root.join("proj"));
        for d in [&home, &user, &proj] {
            fs::create_dir_all(d).unwrap();
        }
        let root = root.canonicalize().unwrap();
        Env {
            home: root.join("ph"),
            user: root.join("user"),
            proj: root.join("proj"),
            root,
        }
    }

    fn base(&self, c: &mut Command) {
        c.current_dir(&self.proj)
            .env("HOME", &self.user)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.test")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.test")
            .env_remove("HISTFILE")
            .env_remove("PAROLE_ACTIVE")
            .env_remove("PAROLE_MASTER_KEY");
    }

    fn parole(&self, args: &[&str]) -> Output {
        let mut c = Command::new(PAROLE);
        c.arg("--home").arg(&self.home).args(args);
        self.base(&mut c);
        c.output().unwrap()
    }

    fn git(&self, args: &[&str]) -> Output {
        let mut c = Command::new("git");
        c.args(args);
        self.base(&mut c);
        let o = c.output().unwrap();
        assert!(o.status.success(), "git {:?}: {}", args, text(&o));
        o
    }

    fn vault(&self) -> VaultStore {
        VaultStore::open(&self.home).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(o)))
}

const GH: &str = "ghp_aB3dEfGh1jKlMn0pQrStUvWxYz1234567890";
const STRIPE_DEV: &str = "sk_test_51DevDevDevDevDevDevDevDevDev";
const STRIPE_PROD: &str = "sk_live_51ProdProdProdProdProdProdProd";

#[test]
fn init_migrates_variants_db_passwords_and_proposes_the_origin_org() {
    let e = Env::new("init");
    e.git(&["init", "-q", "-b", "main"]);
    e.git(&["remote", "add", "origin", "https://github.com/acme-corp/app.git"]);
    fs::write(
        e.proj.join(".env"),
        format!(
            "GITHUB_TOKEN={GH}\nSTRIPE_SECRET_KEY={STRIPE_DEV}\n\
             DATABASE_URL=postgres://app:pgRemotePw1@db.internal:5432/app\nS3_BUCKET=acme-uploads\n"
        ),
    )
    .unwrap();
    fs::write(e.proj.join(".env.production"), format!("STRIPE_SECRET_KEY={STRIPE_PROD}\n")).unwrap();
    fs::write(e.proj.join(".env.local"), "SLACK_CHANNEL_ID=C0ACME\nOPENAI_API_KEY=sk-proj-localLocalLocalLocalLocal12\n").unwrap();
    let example = format!("STRIPE_SECRET_KEY={STRIPE_PROD}\n");
    fs::write(e.proj.join(".env.example"), &example).unwrap();

    let o = e.parole(&["init"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    for secret in [GH, STRIPE_DEV, STRIPE_PROD, "pgRemotePw1", "sk-proj-localLocal"] {
        assert!(!out.contains(secret), "init printed a secret: {out}");
    }
    assert!(out.contains("Database passwords moved to the vault") && out.contains("DATABASE_URL"), "{out}");
    assert!(out.contains("acme-corp") && out.contains("git remote origin"), "{out}");

    // Every variant is migrated, the template is not.
    let env = fs::read_to_string(e.proj.join(".env")).unwrap();
    let prod = fs::read_to_string(e.proj.join(".env.production")).unwrap();
    let local = fs::read_to_string(e.proj.join(".env.local")).unwrap();
    assert!(!env.contains(GH) && !env.contains("pgRemotePw1") && env.contains("@db.internal:5432/app"));
    assert!(!prod.contains(STRIPE_PROD) && prod.contains("sk_live_parole_"));
    assert!(!local.contains("sk-proj-local") && local.contains("SLACK_CHANNEL_ID=C0ACME"));
    assert_eq!(fs::read_to_string(e.proj.join(".env.example")).unwrap(), example);
    let v = e.vault();
    assert_eq!(v.get_by_name("STRIPE_SECRET_KEY").unwrap().unwrap().real_value, STRIPE_DEV);
    assert_eq!(
        v.get_by_name("STRIPE_SECRET_KEY__PRODUCTION").unwrap().unwrap().real_value,
        STRIPE_PROD
    );
    let db = v.get_by_name("DATABASE_URL_PASSWORD").unwrap().unwrap();
    assert_eq!((db.real_value.as_str(), db.connection.as_deref()), ("pgRemotePw1", Some("postgres")));

    // The trusted project policy carries the detected allowlist; the global one does not.
    let pol = fs::read_to_string(e.proj.join("parole.toml")).unwrap();
    assert!(pol.contains("allowed_orgs = [\"acme-corp\"]"), "{pol}");
    assert!(pol.contains("allowed_s3_buckets = [\"acme-uploads\"]"), "{pol}");
    assert!(pol.contains("allowed_channels = [\"C0ACME\"]"), "{pol}");
    assert!(parole_core::policy::is_trusted_policy(&e.home, pol.as_bytes()));
    let global = fs::read_to_string(e.home.join("parole.toml")).unwrap();
    assert!(global.contains("allowed_orgs = []"), "{global}");

    // `list --json` shows ages and the connection marker, never a value.
    let l = e.parole(&["list", "--json"]);
    let items = json(&l);
    let dbi = items.as_array().unwrap().iter().find(|i| i["name"] == "DATABASE_URL_PASSWORD").unwrap();
    assert_eq!(dbi["connection"], "postgres");
    assert_eq!(dbi["age_days"], 0);
    assert_eq!(dbi["stale"], false);
    assert!(!text(&l).contains("pgRemotePw1"));
    let st = e.parole(&["list", "--stale"]);
    assert!(text(&st).contains("No stale keys"), "{}", text(&st));
}

#[test]
fn init_options_keep_db_passwords_and_skip_detection() {
    let e = Env::new("initopt");
    e.git(&["init", "-q", "-b", "main"]);
    e.git(&["remote", "add", "origin", "git@github.com:acme-corp/app.git"]);
    fs::write(e.proj.join(".env"), "DATABASE_URL=postgres://app:keepMe123@db.example.com/app\n").unwrap();
    let o = e.parole(&["init", "--keep-db-passwords", "--no-detect"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(fs::read_to_string(e.proj.join(".env")).unwrap().contains("keepMe123"));
    let pol = fs::read_to_string(e.proj.join("parole.toml")).unwrap();
    assert!(pol.contains("allowed_orgs = []"), "{pol}");
}

#[test]
fn check_git_history_staged_and_shell_history_report_masked_fingerprints() {
    let e = Env::new("check");
    e.git(&["init", "-q", "-b", "main"]);
    fs::write(e.proj.join("a.txt"), "hello\n").unwrap();
    e.git(&["add", "-A"]);
    e.git(&["commit", "-q", "-m", "one"]);
    fs::write(e.proj.join("cfg.js"), format!("const t = \"{GH}\";\n")).unwrap();
    e.git(&["add", "-A"]);
    e.git(&["commit", "-q", "-m", "two"]);
    fs::remove_file(e.proj.join("cfg.js")).unwrap();
    e.git(&["commit", "-q", "-am", "three"]);

    let o = e.parole(&["check", "--git-history", "--json"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let r = json(&o);
    assert_eq!(r["commits_scanned"], 3);
    let f = &r["findings"][0];
    assert_eq!((f["file"].as_str(), f["line"].as_u64()), (Some("cfg.js"), Some(1)));
    assert_eq!(f["commit"].as_str().unwrap().len(), 40);
    let fp = f["fingerprint"].as_str().unwrap();
    assert!(fp.starts_with("ghp_…(40 chars) sha256:") && fp.len() == "ghp_…(40 chars) sha256:".len() + 8, "{fp}");
    assert_eq!(f["rotate_url"], "https://github.com/settings/tokens");
    assert!(r["rotation_rule"].as_str().unwrap().starts_with("Create the new key"));
    assert!(r["next"].as_str().unwrap().starts_with("rotate"));
    assert_eq!(r["run"], "open https://github.com/settings/tokens".replace("open", if cfg!(target_os = "macos") { "open" } else { "xdg-open" }));
    assert!(r["say"].as_str().unwrap().contains("revoke the old one"));
    assert!(!text(&o).contains(&GH[4..]), "value leaked");

    // Human output names the commit and how to rotate.
    let o = e.parole(&["check", "--git-history"]);
    let t = text(&o);
    assert!(t.contains("cfg.js:1") && t.contains("How to rotate") && t.contains("revoke the old one"), "{t}");

    // --staged: clean index passes, a staged key fails.
    let o = e.parole(&["check", "--staged", "--json"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(json(&o)["next"], "none");
    fs::write(e.proj.join("new.env.txt"), format!("x\nTOKEN={GH}\n")).unwrap();
    e.git(&["add", "new.env.txt"]);
    let o = e.parole(&["check", "--staged", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(json(&o)["findings"][0]["line"], 2);

    // --history reads the fake $HOME's shell history only.
    fs::write(e.user.join(".zsh_history"), format!(": 1:0;export GITHUB_TOKEN={GH}\n")).unwrap();
    let o = e.parole(&["check", "--history", "--json"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let r = json(&o);
    assert!(r["findings"][0]["file"].as_str().unwrap().ends_with(".zsh_history"));

    // Mutually exclusive sources and stray --since are refused.
    assert!(!e.parole(&["check", "--history", "--staged"]).status.success());
    assert!(!e.parole(&["check", "--since", "HEAD"]).status.success());
}

#[test]
fn hook_install_is_idempotent_blocks_staged_keys_and_uninstalls_cleanly() {
    let e = Env::new("hook");
    e.git(&["init", "-q", "-b", "main"]);
    let hooks = e.proj.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    let ran = e.root.join("theirs-ran");
    fs::write(hooks.join("pre-commit"), format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(hooks.join("pre-commit"), fs::Permissions::from_mode(0o755)).unwrap();

    for _ in 0..2 {
        let o = e.parole(&["hook", "install", "--pre-commit", "--pre-push"]);
        assert!(o.status.success(), "{}", text(&o));
    }
    assert!(hooks.join("pre-commit.parole-chained").exists());
    assert!(hooks.join("pre-push").exists());
    let st = text(&e.parole(&["hook", "status"]));
    assert!(st.contains("pre-commit  installed (chains") && st.contains("pre-push    installed"), "{st}");

    let commit = |file: &str, body: &str| -> Output {
        fs::write(e.proj.join(file), body).unwrap();
        e.git(&["add", file]);
        let mut c = Command::new("git");
        c.args(["commit", "-q", "-m", file]);
        e.base(&mut c);
        // The hook finds the binary under test, and the test's temporary Parole home.
        c.env("PAROLE_BIN", PAROLE).env("PAROLE_HOME", &e.home);
        c.output().unwrap()
    };
    let ok = commit("ok.txt", "fine\n");
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(ran.exists(), "the original hook must still run");
    let bad = commit("bad.txt", &format!("token: {GH}\n"));
    assert!(!bad.status.success(), "a staged key must block the commit");
    let bt = text(&bad);
    assert!(bt.contains("commit blocked") && bt.contains("ghp_…(40 chars) sha256:"), "{bt}");
    assert!(!bt.contains(&GH[4..]));

    let o = e.parole(&["hook", "uninstall"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!hooks.join("pre-push").exists());
    assert!(!hooks.join("pre-commit.parole-chained").exists());
    assert_eq!(
        fs::read_to_string(hooks.join("pre-commit")).unwrap(),
        format!("#!/bin/sh\ntouch '{}'\n", ran.display())
    );
}

#[test]
fn setup_ci_prints_a_github_actions_job() {
    let e = Env::new("ci");
    let o = e.parole(&["setup", "ci", "--print"]);
    assert!(o.status.success(), "{}", text(&o));
    let y = String::from_utf8_lossy(&o.stdout);
    assert!(y.contains("fetch-depth: 0") && y.contains("parole check --git-history --since"), "{y}");
    assert!(!e.proj.join(".github").exists(), "--print must not write files");
}

