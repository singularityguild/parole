//! `parole approver …`: pair a phone that approves through the parole.sh relay
//! (`parole_core::phone_approver`).

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use parole_core::approval::{ApprovalPolicy, Requirement};
use parole_core::phone_approver::{self as pa, PairingStart};
use parole_core::policy::ParolePolicyConfig;
use parole_core::remote_approver::{ApproverKind, HttpTransport, RemoteOutcome};
use parole_core::touchid::{TouchIdGate, TouchIdMode, TouchIdOutcome};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Subcommand, Debug)]
pub enum ApproverAction {
    /// Pair your phone: approvals then go to it (passkey with Face ID or fingerprint) instead of
    /// the macOS prompt. parole.sh only relays sealed messages.
    Pair {
        /// Do not switch `[approval] approver` to "phone" in ~/.parole/parole.toml
        #[arg(long)]
        no_config: bool,
        /// Relay base URL (testing and self-hosting only)
        #[arg(long, default_value = pa::DEFAULT_RELAY, hide = true)]
        relay: String,
    },
    /// Which phone is paired and whether approvals go to it
    Status,
    /// Send a test approval to the paired phone
    Test,
    /// Forget the phone (here and at the relay) and go back to the macOS prompt
    Unpair,
}

pub async fn cmd_approver(home: &Path, action: ApproverAction) -> Result<()> {
    match action {
        ApproverAction::Pair { no_config, relay } => pair(home, no_config, &relay).await,
        ApproverAction::Status => status(home),
        ApproverAction::Test => test(home).await,
        ApproverAction::Unpair => unpair(home).await,
    }
}

fn refuse_inside_sandbox() -> Result<()> {
    if std::env::var("PAROLE_ACTIVE").as_deref() == Ok("1") {
        bail!("run this in your own terminal, not inside `parole run`");
    }
    Ok(())
}

/// The macOS prompt, whatever the approver is: changing who approves is approved at this Mac.
async fn approve_here(home: &Path, what: &str) -> Result<()> {
    let policy = ApprovalPolicy {
        low: Requirement::local(),
        medium: Requirement::local(),
        high: Requirement::local(),
        critical: Requirement::local(),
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

fn global_approver(home: &Path) -> ApproverKind {
    ParolePolicyConfig::load_merged(home, None).approval.approver
}

/// Sets `[approval] approver` in the global parole.toml, keeping everything else as written.
fn set_global_approver(home: &Path, kind: &str) -> Result<()> {
    let path = home.join("parole.toml");
    let raw = std::fs::read_to_string(&path).unwrap_or_default();
    let mut doc: toml_edit::DocumentMut =
        raw.parse().with_context(|| format!("{} is not valid TOML; not touching it", path.display()))?;
    let approval = doc
        .entry("approval")
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()))
        .as_table_mut()
        .ok_or_else(|| anyhow!("{}: approval is not a table", path.display()))?;
    approval["approver"] = toml_edit::value(kind);
    std::fs::write(&path, doc.to_string()).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

async fn reload_daemon(home: &Path) {
    let _ = crate::daemon_server::send_control_request(home, &parole_core::events::ControlRequest::ReloadVault).await;
}

fn print_qr(url: &str) {
    if let Ok(qr) = qrcode::QrCode::new(url.as_bytes()) {
        println!(
            "{}",
            qr.render::<qrcode::render::unicode::Dense1x2>()
                .dark_color(qrcode::render::unicode::Dense1x2::Light)
                .light_color(qrcode::render::unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build()
        );
    }
}

async fn pair(home: &Path, no_config: bool, relay: &str) -> Result<()> {
    refuse_inside_sandbox()?;
    let existing = pa::load_pairing(home).map_err(|e| anyhow!(e))?;
    approve_here(
        home,
        if existing.is_some() { "replace the paired phone" } else { "pair a phone to approve actions" },
    )
    .await?;
    let t = HttpTransport;
    let start = PairingStart::new(relay).map_err(|e| anyhow!(e))?;
    start.register(&t).await.map_err(|e| anyhow!("could not register with {}: {}", relay, e))?;
    let url = start.url();
    println!("Open this on your phone (scan it with the camera):\n");
    print_qr(&url);
    println!("{}\n", url);
    println!("Keep it private: it holds the key your approvals are sealed with. It expires in 10 minutes.");
    println!("On iPhone, add the page to your Home Screen when it asks (needed for notifications).\n");
    println!("Waiting for your phone…");
    let started = Instant::now();
    let mut errors = 0;
    let pairing = loop {
        if started.elapsed() > Duration::from_secs(pa::PAIRING_WAIT_SECS) {
            bail!("no answer from the phone in 10 minutes; run `parole approver pair` again");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        match start.poll(&t).await {
            Ok(Some(p)) => break p,
            Ok(None) => errors = 0,
            // A reply that does not open under K is never accepted; a few in a row end the pairing.
            Err(e) => {
                errors += 1;
                if errors >= 5 {
                    bail!("pairing failed: {}", e);
                }
            }
        }
    };
    if let Some(old) = &existing {
        if old.relay == pairing.relay {
            let _ = pa::unpair(old, &t).await;
        }
    }
    pa::save_pairing(home, &pairing).map_err(|e| anyhow!(e))?;
    println!("\x1b[1;32m✓ Phone paired.\x1b[0m Its passkey is stored in Parole's vault.");
    if no_config {
        println!("Set `[approval] approver = \"phone\"` in {} to use it.", home.join("parole.toml").display());
    } else {
        set_global_approver(home, "phone")?;
        reload_daemon(home).await;
        println!("Approvals now go to your phone. `parole approver test` sends a test one.");
    }
    Ok(())
}

fn status(home: &Path) -> Result<()> {
    let approver = global_approver(home);
    match pa::load_pairing(home).map_err(|e| anyhow!(e))? {
        None => println!("No phone is paired. `parole approver pair` pairs one."),
        Some(p) => {
            println!("Paired phone: pairing {} via {}", p.pairing_id, p.relay);
            println!("Paired at:    {}", p.paired_at.format("%Y-%m-%d %H:%M UTC"));
            println!("Passkey:      {}… (counter {})", &p.credential_id[..p.credential_id.len().min(12)], p.sign_count);
        }
    }
    println!(
        "Approver:     {}",
        match approver {
            ApproverKind::Touchid => "touchid (the macOS prompt)",
            ApproverKind::Remote => "remote (an HTTPS approval service)",
            ApproverKind::Phone => "phone",
        }
    );
    Ok(())
}

async fn test(home: &Path) -> Result<()> {
    refuse_inside_sandbox()?;
    let pairing = pa::load_pairing(home).map_err(|e| anyhow!(e))?.context("no phone is paired")?;
    let cfg = ParolePolicyConfig::load_merged(home, None).approval.phone;
    let ask = pa::ask_for_scope("Test approval from `parole approver test`", "approval:test", "low", &[]);
    println!("Sent. Open the notification on your phone and approve or deny (waiting {} s)…", cfg.timeout_secs);
    let res = pa::request_approval(&pairing, &HttpTransport, &ask, cfg.timing(), &|_| {}).await;
    if let Some(n) = res.sign_count {
        let mut p = pairing.clone();
        p.sign_count = n;
        pa::save_pairing(home, &p).map_err(|e| anyhow!(e))?;
    }
    match res.outcome {
        RemoteOutcome::Approved { .. } => println!("\x1b[1;32m✓ Approved\x1b[0m, and the passkey signature checked out on this Mac."),
        RemoteOutcome::Denied => println!("Denied on the phone."),
        RemoteOutcome::Expired => println!("No answer in time."),
        RemoteOutcome::Failed(e) => bail!("failed: {}", e),
    }
    Ok(())
}

async fn unpair(home: &Path) -> Result<()> {
    refuse_inside_sandbox()?;
    let Some(p) = pa::load_pairing(home).map_err(|e| anyhow!(e))? else {
        println!("No phone is paired.");
        return Ok(());
    };
    approve_here(home, "unpair the phone").await?;
    if let Err(e) = pa::unpair(&p, &HttpTransport).await {
        println!("(The relay could not be told: {}. It deletes idle pairings on its own.)", e);
    }
    pa::remove_pairing(home).map_err(|e| anyhow!(e))?;
    if global_approver(home) == ApproverKind::Phone {
        set_global_approver(home, "touchid")?;
        reload_daemon(home).await;
    }
    println!("Phone unpaired. Approvals use the macOS prompt again. Delete the Parole web app on the phone too.");
    Ok(())
}
