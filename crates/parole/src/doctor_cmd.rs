//! `parole doctor`: rate how well this machine and project keep keys away from agents.
//!
//! Every check is read-only and value-free: it reports counts and variable names, never values.
//! Each failing or warning check carries the exact command that fixes it.

use crate::check_cmd::{self, inside_parole_run, try_load_vault, VaultAccess};
use crate::daemon_server::send_control_request;
use anyhow::Result;
use parole_core::events::{ControlRequest, ControlResponse};
use parole_core::policy::{is_trusted_policy, EgressMode, ParolePolicyConfig};
use parole_core::vault::{is_likely_secret_var, parse_dotenv_assignment};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// `.env` variants frameworks load; each is checked for real (unvaulted) keys.
pub const DOTENV_FILES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.test",
    ".env.test.local",
];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    /// Informational; does not affect the grade.
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    Unsafe,
    Basic,
    Protected,
    Hardened,
}

impl Grade {
    pub fn as_str(&self) -> &'static str {
        match self {
            Grade::Unsafe => "unsafe",
            Grade::Basic => "basic",
            Grade::Protected => "protected",
            Grade::Hardened => "hardened",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub grade: Grade,
    pub grade_reason: String,
    pub inside_parole_run: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub cwd: PathBuf,
    /// Skip the agent transcript scan.
    pub fast: bool,
    /// Home directory used to find agent transcripts (None = the real one).
    pub user_home: Option<PathBuf>,
}

fn check(id: &'static str, status: CheckStatus, summary: String, fix: Option<&str>) -> DoctorCheck {
    DoctorCheck {
        id,
        status,
        summary,
        fix: fix.map(str::to_string),
    }
}

/// `claude_mask`: is Claude Code's `sandbox.credentials` mask mode on? Never affects the grade.
pub fn claude_mask_check(st: &crate::claude_mask::MaskStatus) -> DoctorCheck {
    use CheckStatus::*;
    let mut summary = if st.is_on() {
        format!(
            "Claude Code mask mode is on in {} ({} masked: {})",
            st.settings_path.display(),
            st.masked.len(),
            st.masked.join(", ")
        )
    } else if !st.masked.is_empty() {
        let missing: Vec<&str> = [
            (!st.sandbox_enabled).then_some("sandbox.enabled"),
            (!st.tls_terminate).then_some("sandbox.network.tlsTerminate"),
        ]
        .into_iter()
        .flatten()
        .collect();
        format!(
            "Claude Code has mask entries in {} but they cannot work without {}",
            st.settings_path.display(),
            missing.join(" and ")
        )
    } else {
        "Claude Code mask mode is off (optional second layer for Claude's sandboxed shell commands)".into()
    };
    for f in &st.ignored_project_files {
        summary.push_str(&format!(
            "; {} has mask entries that Claude Code ignores (project settings)",
            f.display()
        ));
    }
    check(
        "claude_mask",
        Info,
        summary,
        (!st.is_on()).then_some("parole setup claude --native-mask"),
    )
}

/// Names (never values) of real-looking keys in a `.env` file.
pub fn unvaulted_keys_in(path: &Path) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let content = zeroize::Zeroizing::new(content);
    content
        .lines()
        .filter_map(parse_dotenv_assignment)
        .filter(|(k, v)| is_likely_secret_var(k, v) && !v.to_ascii_lowercase().contains("parole"))
        .map(|(k, _)| k)
        .collect()
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
}

pub fn sandbox_available() -> (bool, String) {
    if cfg!(target_os = "macos") {
        let p = Path::new("/usr/bin/sandbox-exec");
        if p.exists() {
            (true, "macOS Seatbelt (/usr/bin/sandbox-exec)".into())
        } else {
            (false, "/usr/bin/sandbox-exec not found".into())
        }
    } else if cfg!(target_os = "linux") {
        match which("bwrap") {
            Some(p) => (true, format!("Bubblewrap ({})", p.display())),
            None => (false, "bwrap not found on PATH".into()),
        }
    } else {
        (false, "no supported sandbox on this OS".into())
    }
}

async fn ca_trusted_by_system(ca: &Path) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let fut = tokio::process::Command::new("/usr/bin/security")
        .args(["verify-cert", "-l", "-L", "-q", "-c"])
        .arg(ca)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match tokio::time::timeout(std::time::Duration::from_secs(5), fut).await {
        Ok(Ok(st)) => Some(st.success()),
        _ => None,
    }
}

pub async fn run_doctor(home: &Path, opts: &DoctorOptions) -> DoctorReport {
    use CheckStatus::*;
    let mut checks = Vec::new();
    let in_run = inside_parole_run();

    // 1. Vault
    let (access, secrets) = try_load_vault(home);
    drop(secrets);
    let vault_ok = match &access {
        VaultAccess::Loaded(0) => {
            checks.push(check(
                "vault",
                Warn,
                format!("vault at {} is empty", home.display()),
                Some("parole init        # or: parole set <NAME>"),
            ));
            false
        }
        VaultAccess::Loaded(n) => {
            checks.push(check(
                "vault",
                Pass,
                format!("{} secret(s) vaulted in {}", n, home.display()),
                None,
            ));
            true
        }
        VaultAccess::NotInitialised => {
            checks.push(check(
                "vault",
                Fail,
                format!("no Parole vault at {}", home.display()),
                Some("parole init"),
            ));
            false
        }
        VaultAccess::Hidden(why) => {
            // Inside the sandbox this is the expected, protective outcome.
            checks.push(check(
                "vault",
                if in_run { Pass } else { Warn },
                format!("vault not readable here ({})", why),
                if in_run { None } else { Some("parole status") },
            ));
            in_run
        }
    };

    // 2. .env files with real keys
    let mut dirty = Vec::new();
    for f in DOTENV_FILES {
        let p = opts.cwd.join(f);
        if p.is_file() {
            let names = unvaulted_keys_in(&p);
            if !names.is_empty() {
                dirty.push((f.to_string(), names));
            }
        }
    }
    let env_clean = dirty.is_empty();
    if env_clean {
        checks.push(check(
            "dotenv",
            Pass,
            "no real-looking keys in ./.env* files".into(),
            None,
        ));
    } else {
        for (f, names) in &dirty {
            let fix = if f == ".env" {
                "parole init".to_string()
            } else {
                format!("parole init --env {}", f)
            };
            checks.push(DoctorCheck {
                id: "dotenv",
                status: Fail,
                summary: format!(
                    "{} holds {} unvaulted key(s): {}",
                    f,
                    names.len(),
                    names.join(", ")
                ),
                fix: Some(fix),
            });
        }
    }

    // 3. Project policy
    let policy_path = opts.cwd.join("parole.toml");
    let mut policy_trusted = false;
    if policy_path.is_file() {
        let raw = fs::read(&policy_path).unwrap_or_default();
        if is_trusted_policy(home, &raw) {
            policy_trusted = true;
            checks.push(check("policy", Pass, "./parole.toml is trusted".into(), None));
        } else if in_run {
            checks.push(check(
                "policy",
                Info,
                "./parole.toml trust cannot be checked inside the sandbox".into(),
                None,
            ));
        } else {
            checks.push(check(
                "policy",
                Warn,
                "./parole.toml is NOT trusted, so Parole ignores it (edited since you trusted it, or never trusted)".into(),
                Some("parole trust parole.toml    # review the file first"),
            ));
        }
    } else {
        checks.push(check(
            "policy",
            Warn,
            "no ./parole.toml project policy (global ~/.parole/parole.toml applies)".into(),
            Some("parole init    # writes and trusts a starter parole.toml"),
        ));
    }

    // 4. Daemon + egress mode
    let mut egress: Option<EgressMode> = None;
    match send_control_request(home, &ControlRequest::Ping).await {
        Ok(ControlResponse::Pong {
            pid,
            proxy_addr,
            egress_mode,
            secrets_loaded,
            ..
        }) => {
            egress = Some(egress_mode);
            checks.push(check(
                "daemon",
                Pass,
                format!(
                    "paroled running (pid {}, proxy {}, {} secret(s) loaded)",
                    pid, proxy_addr, secrets_loaded
                ),
                None,
            ));
        }
        _ if in_run => checks.push(check(
            "daemon",
            Info,
            "control socket unreachable from inside the sandbox (expected)".into(),
            None,
        )),
        _ => checks.push(check(
            "daemon",
            Info,
            "paroled not running (starts automatically with `parole run`)".into(),
            None,
        )),
    }
    let egress = egress.unwrap_or_else(|| {
        let proj = opts.cwd.join("parole.toml");
        ParolePolicyConfig::load_merged(home, proj.exists().then_some(proj.as_path()))
            .egress
            .mode
    });
    let egress_hardened = egress != EgressMode::Open;
    checks.push(check(
        "egress",
        if egress_hardened { Pass } else { Warn },
        match egress {
            EgressMode::Open => "egress mode is open: keys are protected, but an agent can still send source code or data to any host".into(),
            m => format!("egress mode is {}", m.as_str()),
        },
        (!egress_hardened).then_some("parole egress mode touchid    # or: parole egress mode allowlist"),
    ));

    // 5. Sandbox
    let (sb_ok, sb_desc) = sandbox_available();
    checks.push(check(
        "sandbox",
        if sb_ok { Pass } else { Fail },
        sb_desc,
        (!sb_ok).then_some(if cfg!(target_os = "linux") {
            "sudo apt install bubblewrap    # or your distribution's bubblewrap package"
        } else {
            "parole run needs macOS Seatbelt or Linux bwrap"
        }),
    ));

    // 6. MITM CA
    let ca = home.join("ca.crt.pem");
    let ca_ok = ca.is_file();
    if ca_ok {
        checks.push(check(
            "ca",
            Pass,
            format!("MITM CA present ({})", ca.display()),
            None,
        ));
        match ca_trusted_by_system(&ca).await {
            Some(true) => checks.push(check(
                "ca_trust",
                Info,
                "CA is trusted by the macOS keychain (GUI apps that ignore SSL_CERT_FILE will work)".into(),
                None,
            )),
            Some(false) => checks.push(check(
                "ca_trust",
                Info,
                "CA is not in the macOS trust store. CLI agents don't need it (parole run sets SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, ...); only GUI apps launched with --no-sandbox may".into(),
                Some(&format!(
                    "security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db {}    # optional",
                    ca.display()
                )),
            )),
            None => {}
        }
    } else {
        checks.push(check(
            "ca",
            Warn,
            "MITM CA not created yet".into(),
            Some("parole init    # or any `parole run` creates it"),
        ));
    }

    // 6b. Claude Code's native credential mask mode (informational: an extra layer, not required)
    if let Some(user_home) = opts.user_home.clone().or_else(dirs::home_dir) {
        checks.push(claude_mask_check(&crate::claude_mask::mask_status(&user_home, &opts.cwd)));
    }

    // 7. Current shell
    checks.push(check(
        "session",
        Info,
        if in_run {
            "this shell is inside `parole run` (PAROLE_ACTIVE=1)".into()
        } else {
            "this shell is not inside `parole run`; agents started from it see whatever keys it has".into()
        },
        (!in_run).then_some("parole setup claude --shell    # makes `claude` always start under parole"),
    ));

    // 8. Audit ledger
    let mut audit_ok = false;
    if home.join("audit.jsonl").exists() || home.join("audit_mldsa87.pub").exists() {
        match parole_core::audit::verify_audit_ledger(home) {
            Ok(r) => {
                audit_ok = true;
                checks.push(check(
                    "audit",
                    Pass,
                    format!("audit ledger verifies ({} signed entries)", r.entries_verified),
                    None,
                ));
            }
            Err(e) if in_run => checks.push(check(
                "audit",
                Info,
                format!("audit ledger cannot be fully verified inside the sandbox ({})", e),
                None,
            )),
            Err(e) => checks.push(check(
                "audit",
                Fail,
                format!("audit ledger does NOT verify: {}", e),
                Some("parole audit verify    # investigate: the log may have been tampered with or truncated"),
            )),
        }
    } else {
        checks.push(check(
            "audit",
            Info,
            "no audit entries yet".into(),
            None,
        ));
        audit_ok = true;
    }

    // 9. Agent transcripts
    if opts.fast {
        checks.push(check(
            "agent_logs",
            Info,
            "agent transcript scan skipped (--fast)".into(),
            Some("parole check --agents"),
        ));
    } else {
        let r = check_cmd::run_scan(home, &[], true, opts.user_home.as_deref());
        if r.findings.is_empty() {
            checks.push(check(
                "agent_logs",
                Pass,
                format!("no keys found in {} agent transcript/log file(s)", r.files_scanned),
                None,
            ));
        } else {
            checks.push(check(
                "agent_logs",
                Fail,
                format!(
                    "{} leaked key(s) in {} agent transcript/log file(s) ({} vaulted, {} key-shaped)",
                    r.findings.len(),
                    r.files_with_findings(),
                    r.vaulted_count(),
                    r.shape_count()
                ),
                Some("parole check --agents    # then rotate each listed key"),
            ));
        }
    }

    let any_fail = checks.iter().any(|c| c.status == Fail);
    let (grade, reason) = if any_fail {
        (Grade::Unsafe, "a failing check means real keys are exposed or exposable to agents".to_string())
    } else if !(vault_ok && env_clean && sb_ok) {
        (Grade::Basic, "keys are not yet fully vaulted, or the sandbox is unavailable".to_string())
    } else if egress_hardened && policy_trusted && audit_ok && (ca_ok || in_run) {
        (Grade::Hardened, "vaulted keys, sandbox, restricted egress, trusted policy and a verified audit log".to_string())
    } else {
        (Grade::Protected, "keys are vaulted and agents can run sandboxed; restrict egress and trust a project policy to reach hardened".to_string())
    };

    DoctorReport {
        grade,
        grade_reason: reason,
        inside_parole_run: in_run,
        checks,
    }
}

pub fn print_report(r: &DoctorReport) {
    for c in &r.checks {
        let badge = match c.status {
            CheckStatus::Pass => "\x1b[1;32m pass \x1b[0m",
            CheckStatus::Warn => "\x1b[1;33m warn \x1b[0m",
            CheckStatus::Fail => "\x1b[1;31m FAIL \x1b[0m",
            CheckStatus::Info => "\x1b[90m info \x1b[0m",
        };
        println!("[{}] {:<11} {}", badge, c.id, c.summary);
        if c.status != CheckStatus::Pass {
            if let Some(fix) = &c.fix {
                println!("               \x1b[36mfix:\x1b[0m {}", fix);
            }
        }
    }
    let color = match r.grade {
        Grade::Unsafe => "\x1b[1;41;97m",
        Grade::Basic => "\x1b[1;43;30m",
        Grade::Protected => "\x1b[1;42;30m",
        Grade::Hardened => "\x1b[1;46;30m",
    };
    println!(
        "\nGrade: {} {} \x1b[0m  ({})",
        color,
        r.grade.as_str().to_uppercase(),
        r.grade_reason
    );
}

pub async fn cmd_doctor(home: &Path, json: bool, fast: bool) -> Result<i32> {
    let opts = DoctorOptions {
        cwd: std::env::current_dir()?,
        fast,
        user_home: None,
    };
    let r = run_doctor(home, &opts).await;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        print_report(&r);
    }
    Ok(if r.grade == Grade::Unsafe { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_cmd::tests::{home_with_secret, temp_dir, REAL};

    #[tokio::test]
    async fn doctor_flags_unvaulted_env_keys_by_name_only() {
        let home = home_with_secret();
        let cwd = temp_dir("doc");
        let real_stripe = "sk_live_51HxYzAbCdEfGh1jKlMn0pQrStUv";
        fs::write(
            cwd.join(".env.local"),
            format!(
                "PORT=3000\nSTRIPE_SECRET_KEY={}\nANTHROPIC_API_KEY=sk-ant-parole-abcdefabcdefabcdef\n",
                real_stripe
            ),
        )
        .unwrap();
        let user = temp_dir("docuser");
        let r = run_doctor(
            &home,
            &DoctorOptions {
                cwd: cwd.clone(),
                fast: false,
                user_home: Some(user),
            },
        )
        .await;
        assert_eq!(r.grade, Grade::Unsafe);
        let d = r
            .checks
            .iter()
            .find(|c| c.id == "dotenv" && c.status == CheckStatus::Fail)
            .expect("dotenv failure");
        assert!(d.summary.contains("STRIPE_SECRET_KEY"));
        assert!(!d.summary.contains("ANTHROPIC_API_KEY"), "phantom counted as real");
        assert_eq!(d.fix.as_deref(), Some("parole init --env .env.local"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(real_stripe) && !json.contains(REAL));
        assert!(!json.contains(&real_stripe[..12]));
    }

    #[tokio::test]
    async fn doctor_without_vault_fails_with_init_fix() {
        let home = temp_dir("novault");
        let r = run_doctor(
            &home,
            &DoctorOptions {
                cwd: temp_dir("nocwd"),
                fast: true,
                user_home: Some(temp_dir("nouser")),
            },
        )
        .await;
        let m = r.checks.iter().find(|c| c.id == "claude_mask").unwrap();
        assert_eq!(m.status, CheckStatus::Info);
        assert!(m.summary.contains("off"), "{}", m.summary);
        assert_eq!(m.fix.as_deref(), Some("parole setup claude --native-mask"));
        if !inside_parole_run() {
            let v = r.checks.iter().find(|c| c.id == "vault").unwrap();
            assert_eq!(v.status, CheckStatus::Fail);
            assert_eq!(v.fix.as_deref(), Some("parole init"));
            assert_eq!(r.grade, Grade::Unsafe);
        }
        assert!(!home.join("vault").exists(), "doctor must not create a vault");
    }

    #[tokio::test]
    async fn doctor_reports_claude_mask_mode_on() {
        let home = temp_dir("maskdoc");
        let user = temp_dir("maskdocuser");
        fs::create_dir_all(user.join(".claude")).unwrap();
        fs::write(
            user.join(".claude/settings.json"),
            r#"{"sandbox":{"enabled":true,"network":{"tlsTerminate":{},"allowedDomains":["api.openai.com"]},
               "credentials":{"envVars":[{"name":"OPENAI_API_KEY","mode":"mask","injectHosts":["api.openai.com"]}]}}}"#,
        )
        .unwrap();
        let r = run_doctor(
            &home,
            &DoctorOptions { cwd: temp_dir("maskdoccwd"), fast: true, user_home: Some(user) },
        )
        .await;
        let m = r.checks.iter().find(|c| c.id == "claude_mask").unwrap();
        assert!(m.summary.contains("mask mode is on") && m.summary.contains("OPENAI_API_KEY"), "{}", m.summary);
        assert!(m.fix.is_none());
    }
}
