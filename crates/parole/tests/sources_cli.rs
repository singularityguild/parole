//! `parole set --from`, `parole import`, `parole refresh` and `parole init --from op` against
//! fake `op` / `infisical` / `doppler` / `bws` scripts put first on PATH. Every test uses its own
//! temporary Parole home; nothing touches ~/.parole.
#![cfg(unix)]

use parole_core::vault::VaultStore;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Instant;

const PAROLE: &str = env!("CARGO_BIN_EXE_parole");

struct Env {
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "parole-src-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let bin = root.join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();
        Env { root, home, bin }
    }

    /// Writes an executable `/bin/sh` script named `name` into the fake bin dir.
    fn tool(&self, name: &str, body: &str) {
        let p = self.bin.join(name);
        fs::write(&p, format!("#!/bin/sh\n{}\n", body)).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(PAROLE);
        c.arg("--home")
            .arg(&self.home)
            .args(args)
            .current_dir(&self.root)
            // Fake tools first; no Homebrew dir, so real CLIs are never picked up.
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .env("PAROLE_HOME", &self.home)
            .env_remove("PAROLE_MASTER_KEY")
            .env_remove("PAROLE_SOURCE_TIMEOUT_SECS");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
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

fn assert_no_leak(o: &Output, secret: &str) {
    let t = text(o);
    assert!(!t.contains(secret), "secret value leaked into parole output:\n{}", t);
}

#[test]
fn set_from_1password_stores_value_and_source_without_printing_it() {
    let e = Env::new("op");
    let secret = "sk-proj-REALopenaiVALUE1234567890";
    // Only answers the exact argv parole should use.
    e.tool(
        "op",
        &format!(
            r#"if [ "$1 $2 $3" = "read --no-newline op://Private/OpenAI/credential" ]; then printf '%s' '{}'; else echo "bad args: $*" >&2; exit 3; fi"#,
            secret
        ),
    );
    let o = e.run(&["set", "OPENAI_API_KEY", "--from", "op://Private/OpenAI/credential"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, secret);
    assert!(text(&o).contains("OPENAI_API_KEY=sk-parole-"));

    let rec = e.vault().get_by_name("OPENAI_API_KEY").unwrap().unwrap();
    assert_eq!(rec.real_value, secret);
    assert_eq!(rec.source.as_deref(), Some("op://Private/OpenAI/credential"));
    assert_eq!(rec.allowed_hosts, vec!["api.openai.com".to_string()]);

    // list --json shows the kind of source, never the value.
    let o = e.run(&["list", "--json"]);
    assert_no_leak(&o, secret);
    assert!(text(&o).contains("\"source_kind\": \"1password\""));
}

#[test]
fn set_from_infisical_doppler_bws_env_cmd() {
    let e = Env::new("many");
    e.tool(
        "infisical",
        r#"[ "$*" = "secrets get STRIPE_KEY --plain --env=prod --path=/api" ] || { echo "bad args: $*" >&2; exit 2; }
echo 'sk_live_infisicalREAL'"#,
    );
    e.tool(
        "doppler",
        r#"[ "$*" = "secrets get RESEND_API_KEY --plain --project=web --config=prd" ] || { echo "bad args: $*" >&2; exit 2; }
echo 're_dopplerREAL'"#,
    );
    e.tool(
        "bws",
        r#"[ "$*" = "secret get 11111111-2222 --output json" ] || { echo "bad args: $*" >&2; exit 2; }
echo '{"id":"11111111-2222","key":"LINEAR_API_KEY","value":"lin_api_bwsREAL"}'"#,
    );

    let o = e.run(&["set", "STRIPE_SECRET_KEY", "--from", "infisical:STRIPE_KEY@prod/api"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "sk_live_infisicalREAL");
    let o = e.run(&["set", "RESEND_API_KEY", "--from", "doppler:RESEND_API_KEY@web/prd"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "re_dopplerREAL");
    let o = e.run(&["set", "LINEAR_API_KEY", "--from", "bws:11111111-2222"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "lin_api_bwsREAL");
    let o = e
        .cmd(&["set", "API_TOKEN", "--from", "env:MY_SOURCE_TOKEN", "--host", "api.example.com"])
        .env("MY_SOURCE_TOKEN", "envREALtoken")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "envREALtoken");
    let o = e.run(&["set", "CMD_TOKEN", "--from", "cmd:printf 'cmd%s\\n' REALvalue", "--host", "x.example.com"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "cmdREALvalue");

    let v = e.vault();
    let get = |n: &str| v.get_by_name(n).unwrap().unwrap();
    assert_eq!(get("STRIPE_SECRET_KEY").real_value, "sk_live_infisicalREAL"); // one newline trimmed
    assert_eq!(get("RESEND_API_KEY").real_value, "re_dopplerREAL");
    assert_eq!(get("LINEAR_API_KEY").real_value, "lin_api_bwsREAL");
    assert_eq!(get("API_TOKEN").real_value, "envREALtoken");
    assert_eq!(get("API_TOKEN").source.as_deref(), Some("env:MY_SOURCE_TOKEN"));
    assert_eq!(get("CMD_TOKEN").real_value, "cmdREALvalue");
}

#[test]
fn missing_cli_gives_install_hint_and_writes_nothing() {
    let e = Env::new("missing");
    let o = e.run(&["set", "X_API_KEY", "--from", "vault:secret/app#api_key"]);
    assert!(!o.status.success());
    let t = text(&o);
    assert!(t.contains("`vault` not found on PATH"), "{}", t);
    assert!(t.contains("brew install hashicorp/tap/vault"), "{}", t);
    assert!(!e.home.join("vault/vault.enc").exists());
}

#[test]
fn failing_cli_shows_its_stderr() {
    let e = Env::new("fail");
    e.tool("op", r#"echo "[ERROR] 2026/12/04 You are not currently signed in." >&2; exit 1"#);
    let o = e.run(&["set", "OPENAI_API_KEY", "--from", "op://V/I/F"]);
    assert!(!o.status.success());
    let t = text(&o);
    assert!(t.contains("`op` exited with status 1"), "{}", t);
    assert!(t.contains("not currently signed in"), "{}", t);
    assert!(!e.home.join("vault/vault.enc").exists());
}

#[test]
fn slow_source_times_out() {
    let e = Env::new("timeout");
    let start = Instant::now();
    let o = e
        .cmd(&["set", "SLOW_TOKEN", "--from", "cmd:sleep 30; echo never"])
        .env("PAROLE_SOURCE_TIMEOUT_SECS", "1")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(start.elapsed().as_secs() < 10, "timeout not enforced");
    assert!(text(&o).contains("did not finish within 1s"), "{}", text(&o));
}

#[test]
fn oversized_output_is_refused() {
    let e = Env::new("big");
    // 70 KB of output, over the 64 KB cap for one value.
    let o = e.run(&["set", "BIG_TOKEN", "--from", "cmd:head -c 71680 /dev/zero | tr '\\0' a"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("more than 64 KB"), "{}", text(&o));
}

#[test]
fn refresh_detects_rotation_and_reports_names_only() {
    let e = Env::new("refresh");
    let store = e.root.join("op-value");
    fs::write(&store, "ghp_FIRSTrealGithubToken000000000000").unwrap();
    e.tool("op", &format!("cat '{}'", store.display()));
    e.tool("doppler", "printf 'stable-doppler-value'");

    assert!(e.run(&["set", "GITHUB_TOKEN", "--from", "op://Dev/GitHub/token"]).status.success());
    assert!(e
        .run(&["set", "WEBHOOK_SECRET", "--from", "doppler:WEBHOOK_SECRET", "--host", "hooks.example.com"])
        .status
        .success());
    assert!(e.run(&["set", "MANUAL_TOKEN", "--value", "manualREAL", "--host", "m.example.com"]).status.success());
    let phantom_before = e.vault().get_by_name("GITHUB_TOKEN").unwrap().unwrap().phantom_token.clone();

    fs::write(&store, "ghp_SECONDrealGithubToken00000000000").unwrap();
    let o = e.run(&["refresh"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert_no_leak(&o, "ghp_SECONDrealGithubToken00000000000");
    assert_no_leak(&o, "ghp_FIRSTrealGithubToken000000000000");
    assert_no_leak(&o, "stable-doppler-value");
    assert!(t.contains("GITHUB_TOKEN\x1b[0m changed"), "{}", t);
    assert!(t.contains("WEBHOOK_SECRET unchanged"), "{}", t);
    assert!(!t.contains("MANUAL_TOKEN"), "secrets without a source are left alone: {}", t);
    assert!(t.contains("1 changed, 1 unchanged, 0 failed"), "{}", t);

    let v = e.vault();
    let gh = v.get_by_name("GITHUB_TOKEN").unwrap().unwrap();
    assert_eq!(gh.real_value, "ghp_SECONDrealGithubToken00000000000");
    assert_eq!(gh.phantom_token, phantom_before, "phantom must stay stable across refresh");
    assert_eq!(
        v.get_by_name("WEBHOOK_SECRET").unwrap().unwrap().allowed_hosts,
        vec!["hooks.example.com".to_string()]
    );

    // Named refresh of a secret without a source is an error, not a silent no-op.
    let o = e.run(&["refresh", "MANUAL_TOKEN"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("no recorded source"));
}

#[test]
fn import_dry_run_writes_nothing_then_import_writes_phantoms() {
    let e = Env::new("import");
    e.tool(
        "doppler",
        r#"[ "$*" = "secrets download --no-file --format=json --project=web --config=prd" ] || { echo "bad args: $*" >&2; exit 2; }
echo '{"DOPPLER_PROJECT":"web","DOPPLER_CONFIG":"prd","DOPPLER_ENVIRONMENT":"prd","STRIPE_SECRET_KEY":"sk_live_importREAL","SENTRY_TOKEN":"sentryREALtoken","OLD_KEY":"sk_live_parole_alreadyphantom"}'"#,
    );
    let args = [
        "import", "--from", "doppler", "--project", "web", "--env", "prd", "--host-map",
        "SENTRY_TOKEN=sentry.io",
    ];
    let mut dry: Vec<&str> = args.to_vec();
    dry.push("--dry-run");
    let o = e.run(&dry);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("STRIPE_SECRET_KEY") && t.contains("SENTRY_TOKEN"), "{}", t);
    assert!(t.contains("Skipping 1") && t.contains("OLD_KEY"), "{}", t);
    assert!(!t.contains("DOPPLER_PROJECT"), "{}", t);
    assert!(t.contains("Dry run: nothing written"), "{}", t);
    assert_no_leak(&o, "sk_live_importREAL");
    assert_no_leak(&o, "sentryREALtoken");
    assert!(!e.home.join("vault/vault.enc").exists(), "dry run wrote the vault");

    // Without --yes, a "no" (here: EOF on stdin) cancels.
    let o = e.cmd(&args).stdin(std::process::Stdio::null()).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("Cancelled"));
    assert!(!e.home.join("vault/vault.enc").exists());

    let mut yes: Vec<&str> = args.to_vec();
    yes.push("--yes");
    let o = e.run(&yes);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "sk_live_importREAL");
    assert_no_leak(&o, "sentryREALtoken");
    let t = text(&o);
    assert!(t.contains("STRIPE_SECRET_KEY=sk_live_parole_"), "{}", t);
    assert!(t.contains("SENTRY_TOKEN=parole_phantom_"), "{}", t);

    let v = e.vault();
    let stripe = v.get_by_name("STRIPE_SECRET_KEY").unwrap().unwrap();
    assert_eq!(stripe.real_value, "sk_live_importREAL");
    assert_eq!(stripe.source.as_deref(), Some("doppler:STRIPE_SECRET_KEY@web/prd"));
    let sentry = v.get_by_name("SENTRY_TOKEN").unwrap().unwrap();
    assert_eq!(sentry.allowed_hosts, vec!["sentry.io".to_string()]);
    assert!(v.get_by_name("OLD_KEY").unwrap().is_none());
    assert!(v.get_by_name("DOPPLER_PROJECT").unwrap().is_none());
}

#[test]
fn import_from_1password_item_and_infisical_and_dotenv() {
    let e = Env::new("import2");
    e.tool(
        "op",
        r#"[ "$*" = "item get Stripe --vault=Dev --format=json" ] || { echo "bad args: $*" >&2; exit 2; }
cat <<'JSON'
{"id":"x","title":"Stripe","fields":[
 {"id":"username","type":"STRING","label":"username","value":"sam"},
 {"id":"a","type":"CONCEALED","label":"secret key","value":"sk_live_opItemREAL","reference":"op://Dev/Stripe/secret key"},
 {"id":"b","type":"STRING","label":"webhook secret","value":"whsec_opREAL"}]}
JSON"#,
    );
    e.tool(
        "infisical",
        r#"[ "$*" = "export --format=json --env=staging" ] || { echo "bad args: $*" >&2; exit 2; }
echo '[{"key":"OPENAI_API_KEY","value":"sk-infisicalREAL"}]'"#,
    );
    let o = e.run(&["import", "--from", "op", "--item", "op://Dev/Stripe", "--prefix", "STRIPE_", "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "sk_live_opItemREAL");
    assert_no_leak(&o, "whsec_opREAL");
    let o = e.run(&["import", "--from", "infisical", "--env", "staging", "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "sk-infisicalREAL");

    let other = e.root.join("other.env");
    fs::write(&other, "PORT=3000\nRESEND_API_KEY=re_dotenvREAL\nOLD=sk-parole-xyz\n").unwrap();
    let o = e.run(&["import", "--from", &format!("dotenv:{}", other.display()), "--yes"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "re_dotenvREAL");

    let v = e.vault();
    let sk = v.get_by_name("STRIPE_SECRET_KEY").unwrap().unwrap();
    assert_eq!(sk.real_value, "sk_live_opItemREAL");
    assert_eq!(sk.source.as_deref(), Some("op://Dev/Stripe/secret key"));
    assert_eq!(
        v.get_by_name("STRIPE_WEBHOOK_SECRET").unwrap().unwrap().source.as_deref(),
        Some("op://Dev/Stripe/webhook secret")
    );
    assert!(v.get_by_name("STRIPE_USERNAME").unwrap().is_none());
    assert_eq!(
        v.get_by_name("OPENAI_API_KEY").unwrap().unwrap().source.as_deref(),
        Some("infisical:OPENAI_API_KEY@staging")
    );
    assert_eq!(v.get_by_name("RESEND_API_KEY").unwrap().unwrap().real_value, "re_dotenvREAL");
    assert!(v.get_by_name("PORT").unwrap().is_none());
    assert!(v.get_by_name("OLD").unwrap().is_none());
}

#[test]
fn init_from_op_resolves_references_instead_of_vaulting_them() {
    let e = Env::new("init");
    e.tool(
        "op",
        r#"case "$3" in
  op://Dev/OpenAI/credential) printf 'sk-proj-initREAL' ;;
  op://Dev/Postgres/url) printf 'postgres://u:pw-initREAL@db/x' ;;
  *) echo "unknown ref $3" >&2; exit 1 ;;
esac"#,
    );
    let dotenv = e.root.join(".env");
    let original = "PORT=3000\nOPENAI_API_KEY=op://Dev/OpenAI/credential\nDATABASE_URL=op://Dev/Postgres/url\n";
    fs::write(&dotenv, original).unwrap();

    // Without --from op, parole refuses rather than vault the reference text.
    let o = e.run(&["init", "--env", dotenv.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(text(&o).contains("--from op"), "{}", text(&o));
    assert_eq!(fs::read_to_string(&dotenv).unwrap(), original);

    let o = e.run(&["init", "--env", dotenv.to_str().unwrap(), "--from", "op"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_no_leak(&o, "initREAL");
    let rewritten = fs::read_to_string(&dotenv).unwrap();
    assert!(!rewritten.contains("op://"), "{}", rewritten);
    assert!(rewritten.contains("PORT=3000"));
    assert!(rewritten.contains("OPENAI_API_KEY=sk-parole-"));

    let v = e.vault();
    let oa = v.get_by_name("OPENAI_API_KEY").unwrap().unwrap();
    assert_eq!(oa.real_value, "sk-proj-initREAL");
    assert_eq!(oa.source.as_deref(), Some("op://Dev/OpenAI/credential"));
    // DATABASE_URL is not secret-looking by name, but an op:// reference is vaulted anyway.
    let db = v.get_by_name("DATABASE_URL").unwrap().unwrap();
    assert_eq!(db.real_value, "postgres://u:pw-initREAL@db/x");
}

#[test]
fn vault_file_is_owner_only() {
    let e = Env::new("perm");
    e.tool("op", "printf 'abcREALdef'");
    assert!(e.run(&["set", "SOME_TOKEN", "--from", "op://a/b/c"]).status.success());
    let mode = fs::metadata(e.home.join("vault/vault.enc")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let raw = fs::read(e.home.join("vault/vault.enc")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("abcREALdef"));
    assert!(!String::from_utf8_lossy(&raw).contains("op://a/b/c"), "source must be inside the encrypted payload");
}
