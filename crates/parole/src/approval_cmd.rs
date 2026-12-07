//! `parole approval`: what each severity level needs, and enrolling security keys and an
//! authenticator app. See `parole_core::approval`.

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use parole_core::approval::{
    self, ApprovalPolicy, Factor, FactorStore, HidKeyDevice, KeyDevice, Requirement, Severity,
    TotpRecord,
};
use parole_core::policy::ParolePolicyConfig;
use parole_core::touchid::{ApprovalMethod, TouchIdGate, TouchIdMode, TouchIdOutcome};
use std::io::{self, Write};
use std::path::Path;

#[derive(Subcommand, Debug)]
pub enum ApprovalAction {
    /// What each severity needs, which factors are enrolled, and what is missing
    Status {
        /// Also show the severity of this scope key (e.g. `github:push:acme`)
        #[arg(long)]
        scope: Option<String>,
    },
    /// Enrol a FIDO2 security key (YubiKey, SoloKey, Titan…). Touch it when it blinks.
    AddKey {
        /// A name for the key
        #[arg(long, default_value = "security key")]
        name: String,
    },
    /// Remove an enrolled security key (needs approval)
    RemoveKey { name: String },
    /// Set up an authenticator app (1Password, Google Authenticator, Authy…) for approval codes
    TotpSetup,
    /// Remove the authenticator app (needs approval)
    TotpRemove,
    /// Run the prompts a level needs, to check they work
    Test {
        /// low, medium, high or critical
        #[arg(long, default_value = "high")]
        level: String,
    },
    /// Approvals an agent is waiting on, or that were answered after its request gave up
    Pending,
    /// Show the prompt of a refused or timed-out approval again, so the agent's retry can pass
    Retry { id: String },
    /// For agents and hooks (works inside the sandbox): the calling agent's pending approvals,
    /// read through the proxy. `--hook stop` prints a Claude Code Stop-hook decision.
    AgentCheck {
        /// `stop`: block a Claude Code agent from stopping while approvals wait or were just granted
        #[arg(long)]
        hook: Option<String>,
    },
}

pub async fn cmd_approval(home: &Path, action: ApprovalAction) -> Result<()> {
    match action {
        ApprovalAction::Status { scope } => status(home, scope.as_deref()),
        ApprovalAction::AddKey { name } => add_key(home, &name).await,
        ApprovalAction::RemoveKey { name } => remove_key(home, &name).await,
        ApprovalAction::TotpSetup => totp_setup(home).await,
        ApprovalAction::TotpRemove => totp_remove(home).await,
        ApprovalAction::Test { level } => test_level(home, &level).await,
        ApprovalAction::Pending => pending(home).await,
        ApprovalAction::Retry { id } => retry(home, &id).await,
        ApprovalAction::AgentCheck { hook } => agent_check(hook.as_deref()).await,
    }
}

async fn pending(home: &Path) -> Result<()> {
    use parole_core::events::{ControlRequest, ControlResponse};
    let resp = crate::daemon_server::send_control_request(home, &ControlRequest::ListApprovals)
        .await
        .context("paroled is not running (pending approvals live in the daemon)")?;
    let ControlResponse::Approvals { approvals } = resp else {
        bail!("unexpected reply from paroled: {:?}", resp);
    };
    if approvals.is_empty() {
        println!("No approvals are waiting on you.");
        return Ok(());
    }
    for p in approvals {
        println!(
            "{}  {:<11} {:<8} {}",
            p.id,
            format!("{:?}", p.status).to_lowercase(),
            p.severity,
            p.summary
        );
    }
    println!("\nWaiting ones are on screen; `parole approval retry <id>` shows a refused or timed-out one again.");
    Ok(())
}

async fn retry(home: &Path, id: &str) -> Result<()> {
    use parole_core::events::{ControlRequest, ControlResponse};
    if std::env::var("PAROLE_ACTIVE").as_deref() == Ok("1") {
        bail!("run `parole approval retry` from your own terminal, not from inside a Parole session");
    }
    match crate::daemon_server::send_control_request(home, &ControlRequest::RetryApproval { id: id.into() })
        .await
        .context("paroled is not running")?
    {
        ControlResponse::Approvals { approvals } if !approvals.is_empty() => {
            println!("Prompt shown again for: {}. Once you approve it, the agent's next retry goes through.", approvals[0].summary);
            Ok(())
        }
        ControlResponse::Error { message } => bail!(message),
        other => bail!("unexpected reply from paroled: {:?}", other),
    }
}

/// GET `http://approvals.parole.invalid/` through `HTTP_PROXY` (the only way out of the sandbox).
async fn fetch_agent_approvals() -> Result<serde_json::Value> {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let proxy = std::env::var("HTTP_PROXY")
        .or_else(|_| std::env::var("http_proxy"))
        .or_else(|_| std::env::var("HTTPS_PROXY"))
        .context("no HTTP_PROXY: not running under Parole")?;
    let url = reqwest_free_parse(&proxy)?;
    let mut sock = tokio::net::TcpStream::connect(&url.addr).await.context("cannot reach paroled")?;
    let mut req = format!(
        "GET http://{h}/ HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n",
        h = parole_core::touchid::APPROVALS_HOST
    );
    if let Some(cred) = url.userinfo {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(cred)
        ));
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), sock.read_to_end(&mut buf))
        .await
        .context("paroled did not answer")??;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").context("bad reply from paroled")?;
    if !head.starts_with("HTTP/1.1 200") {
        bail!("paroled answered: {}", head.lines().next().unwrap_or(""));
    }
    // The reply is small and sent with a length; tolerate chunked framing just in case.
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_string()
    };
    Ok(serde_json::from_str(&body)?)
}

struct ProxyUrl {
    addr: String,
    userinfo: Option<String>,
}

fn reqwest_free_parse(url: &str) -> Result<ProxyUrl> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let rest = rest.trim_end_matches('/');
    let (userinfo, addr) = match rest.rsplit_once('@') {
        Some((u, a)) => (Some(u.to_string()), a.to_string()),
        None => (None, rest.to_string()),
    };
    Ok(ProxyUrl { addr, userinfo })
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].trim_start_matches("\r\n");
    }
    out
}

async fn agent_check(hook: Option<&str>) -> Result<()> {
    use parole_core::touchid::PendingApproval;
    let v = match fetch_agent_approvals().await {
        Ok(v) => v,
        // A hook must never wedge the agent: with no proxy there is nothing to report.
        Err(e) if hook.is_some() => {
            tracing::debug!("agent-check: {:#}", e);
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let list: Vec<PendingApproval> = v["pending"]
        .as_array()
        .map(|a| a.iter().filter_map(|i| serde_json::from_value(i["approval"].clone()).ok()).collect())
        .unwrap_or_default();
    match hook {
        None => {
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Some("stop") => {
            let mut input = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut input);
            let already = serde_json::from_str::<serde_json::Value>(&input)
                .ok()
                .and_then(|j| j["stop_hook_active"].as_bool())
                .unwrap_or(false);
            let reason = stop_decision(&list, already);
            if let Some(reason) = reason {
                println!("{}", serde_json::json!({"decision": "block", "reason": reason}));
            }
            Ok(())
        }
        Some(other) => bail!("unknown hook {:?} (use stop)", other),
    }
}

fn effective_policy(home: &Path) -> ApprovalPolicy {
    let project = Path::new("parole.toml");
    ParolePolicyConfig::load_merged(home, project.exists().then_some(project)).approval
}

fn load_store(home: &Path) -> Result<FactorStore> {
    FactorStore::load(home).with_context(|| {
        if std::env::var("PAROLE_ACTIVE").as_deref() == Ok("1") {
            "this shell is inside `parole run`, which cannot read the vault: run this in your own terminal".to_string()
        } else {
            "reading enrolled approval factors".to_string()
        }
    })
}

/// Enrolment prints or creates secrets: never from inside an agent session.
fn refuse_inside_sandbox() -> Result<()> {
    if std::env::var("PAROLE_ACTIVE").as_deref() == Ok("1") {
        bail!("run this in your own terminal, not inside `parole run` (an agent could read the output)");
    }
    Ok(())
}

fn status(home: &Path, scope: Option<&str>) -> Result<()> {
    let p = effective_policy(home);
    let store = load_store(home)?;
    println!("\x1b[1mApproval levels\x1b[0m");
    for sev in Severity::ALL {
        println!("  {:<9} {}", sev.as_str(), p.requirement(sev).describe());
    }
    if !p.scopes.is_empty() {
        println!("\n\x1b[1mRaised scopes\x1b[0m");
        for (k, v) in &p.scopes {
            println!("  {:<28} {}", k, v.as_str());
        }
    }
    println!("\n\x1b[1mFactors\x1b[0m");
    let local = match ApprovalMethod::detect() {
        ApprovalMethod::TouchId => "Touch ID",
        ApprovalMethod::AppleWatch => "Apple Watch",
        ApprovalMethod::Password => "login password (no Touch ID sensor or paired Apple Watch)",
        ApprovalMethod::Unavailable => "unavailable (no desktop session)",
    };
    println!("  local         {}", local);
    if store.security_keys.is_empty() {
        println!("  security key  none (`parole approval add-key`)");
    }
    for k in &store.security_keys {
        println!(
            "  security key  {} ({}, added {})",
            k.name,
            match k.alg {
                approval::KeyAlg::Es256 => "ES256",
                approval::KeyAlg::Ed25519 => "Ed25519",
            },
            k.added_at.format("%Y-%m-%d")
        );
    }
    match &store.totp {
        Some(t) => println!("  authenticator set up {}", t.added_at.format("%Y-%m-%d")),
        None => println!("  authenticator none (`parole approval totp-setup`)"),
    }
    let missing = p.missing_factors(&store);
    if !missing.is_empty() {
        println!();
        for (sev, f) in missing {
            println!(
                "\x1b[1;33m!\x1b[0m {} approvals need a {} but none is enrolled: they are refused until you add one",
                sev.as_str(),
                f.describe()
            );
        }
    }
    if let Some(s) = scope {
        let (sev, req) = p.requirement_for_scope(s);
        println!("\n{} → {} ({})", s, sev.as_str(), req.describe());
    }
    println!(
        "\nSet levels in ~/.parole/parole.toml under [approval]; restart paroled (`parole stop`) to apply."
    );
    Ok(())
}

/// Changing factors needs Touch ID/password plus every factor the critical level needs that is
/// enrolled now (so removing a key needs that key, or another one).
async fn approve_change(home: &Path, what: &str) -> Result<()> {
    let p = effective_policy(home);
    let store = load_store(home)?;
    let mut factors = vec![Factor::Local];
    for f in p.critical.factors() {
        let enrolled = match f {
            Factor::SecurityKey => !store.security_keys.is_empty(),
            Factor::Totp => store.totp.is_some(),
            _ => false,
        };
        if enrolled {
            factors.push(*f);
        }
    }
    let req = Requirement::new(factors);
    let policy = ApprovalPolicy {
        low: req.clone(),
        medium: req.clone(),
        high: req.clone(),
        critical: req,
        ..ApprovalPolicy::default()
    };
    let gate = TouchIdGate::new(TouchIdMode::from_env()).with_home(home);
    match gate.prompt("approval:change", what, 0, &policy).await {
        TouchIdOutcome::Approved => Ok(()),
        TouchIdOutcome::Denied => Err(anyhow!("not approved")),
        TouchIdOutcome::Unavailable => Err(anyhow!(
            "could not show the approval prompt (run this from a logged-in desktop session)"
        )),
    }
}

async fn add_key(home: &Path, name: &str) -> Result<()> {
    refuse_inside_sandbox()?;
    let mut store = load_store(home)?;
    if store.security_keys.iter().any(|k| k.name == name) {
        bail!("a key named '{}' is already enrolled: pick another --name", name);
    }
    if !store.security_keys.is_empty() || store.totp.is_some() {
        approve_change(home, &format!("enrol security key '{}'", name)).await?;
    }
    println!("Touch your security key when it blinks…");
    let ch = approval::challenge();
    let dev = HidKeyDevice;
    let cred = match tokio::task::spawn_blocking(move || dev.register(approval::RP_ID, &ch, None)).await? {
        Ok(c) => c,
        Err(e) if format!("{:#}", e).to_ascii_uppercase().contains("PIN") => {
            let pin = zeroize::Zeroizing::new(crate::read_hidden_line("Security key PIN: ")?);
            println!("Touch your security key when it blinks…");
            let ch = approval::challenge();
            tokio::task::spawn_blocking(move || HidKeyDevice.register(approval::RP_ID, &ch, Some(pin.as_str())))
                .await??
        }
        Err(e) => return Err(e),
    };
    // Prove the new credential signs before relying on it.
    println!("Touch it once more to check it…");
    let mut probe = vec![approval::record_from_credential(name, &cred)];
    let ch = approval::challenge();
    let ids = vec![cred.credential_id.clone()];
    let a = tokio::task::spawn_blocking(move || HidKeyDevice.assert(approval::RP_ID, &ch, &ids).map(|a| (a, ch)))
        .await??;
    approval::verify_assertion(&mut probe, &a.1, &a.0).map_err(|e| anyhow!(e))?;
    store.security_keys.push(probe.remove(0));
    store.save(home)?;
    println!("\x1b[1;32m✓\x1b[0m enrolled security key '{}'", name);
    hint_levels(home, Factor::SecurityKey);
    Ok(())
}

async fn remove_key(home: &Path, name: &str) -> Result<()> {
    refuse_inside_sandbox()?;
    let store = load_store(home)?;
    if !store.security_keys.iter().any(|k| k.name == name) {
        bail!("no enrolled key named '{}' (see `parole approval status`)", name);
    }
    approve_change(home, &format!("remove security key '{}'", name)).await?;
    let mut store = load_store(home)?;
    store.security_keys.retain(|k| k.name != name);
    store.save(home)?;
    println!("\x1b[1;32m✓\x1b[0m removed security key '{}'", name);
    warn_missing(home, &store);
    Ok(())
}

async fn totp_setup(home: &Path) -> Result<()> {
    refuse_inside_sandbox()?;
    let store = load_store(home)?;
    if store.totp.is_some() {
        approve_change(home, "replace the authenticator app").await?;
    } else if !store.security_keys.is_empty() {
        approve_change(home, "add an authenticator app").await?;
    }
    let secret = approval::new_totp_secret();
    let b32 = approval::base32_encode(&secret);
    let account = whoami();
    let uri = approval::totp_uri(&b32, &account);
    println!("Scan this with your authenticator app:\n");
    match qrcode::QrCode::new(uri.as_bytes()) {
        Ok(qr) => println!(
            "{}",
            qr.render::<qrcode::render::unicode::Dense1x2>()
                .dark_color(qrcode::render::unicode::Dense1x2::Light)
                .light_color(qrcode::render::unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build()
        ),
        Err(_) => {}
    }
    let grouped: Vec<String> = b32
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect();
    println!("Or enter this key by hand: {}\n", grouped.join(" "));
    let mut rec = TotpRecord {
        secret: b32,
        digits: 6,
        period: 30,
        last_step: 0,
        added_at: chrono::Utc::now(),
    };
    for attempt in 0..3 {
        print!("Code shown in the app: ");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        if approval::verify_totp(&mut rec, line.trim(), now) {
            let mut store = load_store(home)?;
            store.totp = Some(rec);
            store.save(home)?;
            // Clear the QR code and key from the screen.
            print!("\x1b[2J\x1b[H");
            println!("\x1b[1;32m✓\x1b[0m authenticator app set up");
            hint_levels(home, Factor::Totp);
            return Ok(());
        }
        if attempt < 2 {
            println!("That code did not match; try the next one.");
        }
    }
    bail!("no matching code: nothing saved")
}

async fn totp_remove(home: &Path) -> Result<()> {
    refuse_inside_sandbox()?;
    if load_store(home)?.totp.is_none() {
        println!("No authenticator app is set up.");
        return Ok(());
    }
    approve_change(home, "remove the authenticator app").await?;
    let mut store = load_store(home)?;
    store.totp = None;
    store.save(home)?;
    println!("\x1b[1;32m✓\x1b[0m authenticator app removed");
    warn_missing(home, &store);
    Ok(())
}

async fn test_level(home: &Path, level: &str) -> Result<()> {
    let sev = Severity::parse(level).ok_or_else(|| anyhow!("level must be low, medium, high or critical"))?;
    let p = effective_policy(home);
    let req = p.requirement(sev).clone();
    println!("{} approvals need: {}", sev.as_str(), req.describe());
    let one = ApprovalPolicy {
        low: req.clone(),
        medium: req.clone(),
        high: req.clone(),
        critical: req,
        ..ApprovalPolicy::default()
    };
    let gate = TouchIdGate::new(TouchIdMode::from_env()).with_home(home);
    match gate
        .prompt("approval:test", &format!("test a {} approval", sev.as_str()), 60, &one)
        .await
    {
        TouchIdOutcome::Approved => println!("\x1b[1;32m✓ approved\x1b[0m"),
        TouchIdOutcome::Denied => println!("\x1b[1;31m✗ denied\x1b[0m"),
        TouchIdOutcome::Unavailable => println!(
            "\x1b[1;33m! unavailable\x1b[0m: a factor is not enrolled, no key is plugged in, or there is no desktop session"
        ),
    }
    Ok(())
}

fn hint_levels(home: &Path, f: Factor) {
    let p = effective_policy(home);
    if Severity::ALL.iter().any(|s| p.requirement(*s).needs(f)) {
        return;
    }
    println!(
        "\nNo level uses it yet. For example, in ~/.parole/parole.toml:\n\n  [approval]\n  high = \"{}\"\n  critical = [\"{}\", \"local\"]\n\nthen `parole stop` so paroled restarts with it.",
        f.as_str(),
        f.as_str()
    );
}

fn warn_missing(home: &Path, store: &FactorStore) {
    for (sev, f) in effective_policy(home).missing_factors(store) {
        println!(
            "\x1b[1;33m!\x1b[0m {} approvals need a {}: they are refused until you add one",
            sev.as_str(),
            f.describe()
        );
    }
}

fn whoami() -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "me".into());
    let host = std::process::Command::new("/bin/hostname")
        .arg("-s")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "mac".into());
    format!("{}@{}", user, host)
}

/// What the Claude Code Stop hook says, if anything. Approved-while-busy always asks for the retry;
/// still-waiting asks once (not again while `stop_hook_active`, so the agent can always stop).
fn stop_decision(list: &[parole_core::touchid::PendingApproval], stop_hook_active: bool) -> Option<String> {
    use parole_core::touchid::PendingStatus;
    let approved: Vec<_> = list.iter().filter(|p| p.status == PendingStatus::Approved).collect();
    let waiting: Vec<_> = list.iter().filter(|p| p.status == PendingStatus::Waiting).collect();
    if !approved.is_empty() {
        Some(format!(
            "The user approved while you were working: {}. Retry those exact requests now, then finish.",
            approved.iter().map(|p| p.summary.as_str()).collect::<Vec<_>>().join("; ")
        ))
    } else if !waiting.is_empty() && !stop_hook_active {
        Some(format!(
            "{} call(s) are still waiting for the user's approval: {}. Do not report the task as done. \
             Finish any other work first. Then either wait with `curl -s 'http://{}/<id>?wait=110'` \
             (repeat until it is no longer \"waiting\") and retry, or, if you stop, start your final \
             message by saying exactly which steps are waiting for approval.",
            waiting.len(),
            waiting.iter().map(|p| format!("{} ({})", p.summary, p.id)).collect::<Vec<_>>().join("; "),
            parole_core::touchid::APPROVALS_HOST
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod stop_hook_tests {
    use super::stop_decision;
    use parole_core::touchid::{PendingApproval, PendingStatus};

    fn p(id: &str, status: PendingStatus) -> PendingApproval {
        PendingApproval {
            id: id.into(),
            scope_key: "stripe:/v1/refunds:420000".into(),
            summary: format!("refund {}", id),
            severity: "high".into(),
            status,
            created_at: chrono::Utc::now(),
            decided_at: None,
            retry_until: None,
        }
    }

    #[test]
    fn nothing_pending_lets_claude_stop() {
        assert!(stop_decision(&[], false).is_none());
        assert!(stop_decision(&[p("a", PendingStatus::Denied)], false).is_none());
    }

    #[test]
    fn waiting_blocks_once_then_lets_it_stop() {
        let r = stop_decision(&[p("a", PendingStatus::Waiting)], false).unwrap();
        assert!(r.contains("Do not report the task as done") && r.contains("(a)"));
        assert!(stop_decision(&[p("a", PendingStatus::Waiting)], true).is_none(), "no loop");
    }

    #[test]
    fn approved_while_busy_always_asks_for_the_retry() {
        for active in [false, true] {
            let r = stop_decision(&[p("a", PendingStatus::Approved), p("b", PendingStatus::Waiting)], active).unwrap();
            assert!(r.contains("Retry those exact requests now") && r.contains("refund a"));
        }
    }
}
