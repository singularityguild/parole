mod daemon_server;
mod demo;
mod launch;
mod mcp_runner;
mod pq_cmd;
mod remote_cmd;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use daemon_server::{
    control_sock_path, ensure_daemon_running_locked, run_daemon, send_control_request,
};
use parole_core::audit::{verify_audit_ledger, SignedAuditEntry};
use parole_core::events::{ControlRequest, ControlResponse, EventVerdict, WiretapEvent};
use parole_core::license::{
    generate_vendor_keypair, issue_license_token, resolve_vendor_public_key, verify_license_token,
};
use parole_core::policy::{EgressMode, ParolePolicyConfig};
use parole_core::sandbox::generate_launchd_plist;
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::TouchIdMode;
use parole_core::vault::{migrate_dotenv_file, VaultStore};
use parole_core::{resolve_parole_home, DEFAULT_PROXY_PORT};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser, Debug)]
#[command(
    name = "parole",
    version,
    about = "Stop handing agents your .env. Put them on parole.",
    long_about = "Local capability broker, same-site misuse firewall, AWS SigV4 signing oracle, MCP guardrail, and macOS Touch ID gate for AI coding agents."
)]
struct Cli {
    /// Override Parole state directory (default: ~/.parole)
    #[arg(long, global = true)]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a .env file, move real secrets into the CNSA 2.0 encrypted vault, and write phantom tokens
    Init {
        #[arg(long, default_value = ".env")]
        env: PathBuf,

        #[arg(long = "github-org")]
        github_orgs: Vec<String>,

        #[arg(long = "s3-bucket")]
        s3_buckets: Vec<String>,
    },

    /// Store or update a secret directly in the CNSA 2.0 vault without touching .env history
    Set {
        name: String,

        #[arg(long)]
        value: Option<String>,

        #[arg(long = "host")]
        hosts: Vec<String>,

        #[arg(long)]
        paired_key: Option<String>,
    },

    /// List vaulted secrets, phantom tokens, and pinned hosts (`--json` supported for UI apps)
    List {
        #[arg(long)]
        json: bool,
    },

    /// Remove a secret from the vault
    Rm { name: String },

    /// Accept a project policy file (default ./parole.toml). Untrusted project policies are
    /// ignored, so a cloned repo or the agent cannot loosen your rules by editing the file.
    Trust {
        #[arg(default_value = "parole.toml")]
        file: PathBuf,
    },

    /// Run an agent or command inside Parole's kernel sandbox & capability proxy
    Run {
        #[arg(long)]
        no_sandbox: bool,

        #[arg(long)]
        allow_localhost: bool,

        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },

    /// Wrap a Model Context Protocol (MCP) `stdio` server with L7 tool gating & TouchID leases
    Mcp {
        #[arg(long)]
        no_sandbox: bool,

        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },

    /// Live Little-Snitch-style wiretap of every HTTP & MCP call, block, and TouchID lease
    Watch,

    /// Verify or inspect the tamper-evident `SHA-384` + `ML-DSA-87` post-quantum audit ledger
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },

    /// Manage or verify offline `ML-DSA-87` post-quantum Pro licenses (`Parole.app`)
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },

    /// Configure host egress mode (`open`, `touchid`, `allowlist`) or allow/block specific hosts
    Egress {
        #[command(subcommand)]
        action: EgressAction,
    },

    /// List active TouchID capability leases
    Leases,

    /// Instantly revoke an active lease (or `--all`)
    Revoke {
        id: Option<String>,

        #[arg(long)]
        all: bool,
    },

    /// Run the `paroled` broker daemon in the foreground
    Daemon {
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        port: u16,

        #[arg(long)]
        config: Option<PathBuf>,

        /// Also accept remote agents (containers, VMs, other machines) on this `ip:port`.
        /// Every request there needs an agent token (`parole agents add`). Default: the
        /// `[remote] listen` key in <home>/parole.toml, if set.
        #[arg(long)]
        listen: Option<String>,
    },

    /// Remote agents: tokens for clients that use Parole over the network (`--listen`)
    Agents {
        #[command(subcommand)]
        action: AgentsAction,
    },

    /// Run a Docker container whose only keys are phantoms and whose HTTP(S) goes through
    /// Parole's authenticated listener (on Linux, on an --internal network with no other way out)
    Docker {
        /// Use an existing agent (its token in $PAROLE_AGENT_TOKEN). Default: a temporary agent
        /// removed when the container exits.
        #[arg(long)]
        agent: Option<String>,

        /// Image to run; the trailing arguments become its command. Without it, the trailing
        /// arguments are raw `docker run` arguments (image included).
        #[arg(long)]
        image: Option<String>,

        /// Secrets the temporary agent may use (comma-separated; default all)
        #[arg(long, value_delimiter = ',')]
        secrets: Vec<String>,

        /// Egress mode for the temporary agent (open, touchid, allowlist; never looser than global)
        #[arg(long)]
        egress: Option<String>,

        /// Linux: use the default bridge instead of the --internal `parole-net` network.
        /// Direct egress is then NOT blocked.
        #[arg(long)]
        no_lockdown: bool,

        /// Port for the remote listener
        #[arg(long, default_value_t = parole_core::agents::DEFAULT_REMOTE_PORT)]
        port: u16,

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Check `paroled` broker & CNSA 2.0 cryptographic status
    Status,

    /// Stop the running `paroled` daemon
    Stop,

    /// Print macOS `launchd` plist for dedicated `_paroled` UID separation
    Service {
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        port: u16,
    },

    /// Post-quantum exposure: which servers negotiate post-quantum key exchange, and which
    /// of your vaulted keys still travel over classical key exchange
    Pq {
        #[command(subcommand)]
        action: PqAction,
    },

    /// Run the end-to-end 8-stage CNSA 2.0 Post-Quantum & Prompt-Injection live showcase
    Demo {
        #[arg(long)]
        headless: bool,
    },

    /// Internal: runs inside the Linux sandbox; forwards the proxy port to the bridge socket and
    /// starts the agent.
    #[command(name = "__sandbox-init", hide = true)]
    SandboxInit {
        #[arg(long)]
        bridge: PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
    },

    /// Shorthand: `parole claude` -> `parole run -- claude`
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand, Debug)]
enum AgentsAction {
    /// Create an agent and print its token once (only a SHA-384 hash is stored)
    Add {
        name: String,
        /// Secrets this agent may use (comma-separated). Default: all vaulted secrets
        #[arg(long, value_delimiter = ',')]
        secrets: Vec<String>,
        /// Egress mode for this agent: open, touchid, allowlist (never looser than global)
        #[arg(long)]
        egress: Option<String>,
    },
    /// List agents (name, created, last used, restrictions)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove an agent; its token stops working immediately
    Rm { name: String },
    /// Print the environment a remote agent needs (proxy with credentials, CA, phantoms)
    Env {
        name: String,
        /// Address (host or host:port) the agent uses to reach this machine
        #[arg(long)]
        host: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum EgressAction {
    /// Set outbound egress mode: `open`, `touchid` (Little Snitch prompt on unknown hosts), or `allowlist`
    Mode { mode: String },
    /// Permanently allow outbound connections to a host or `*.domain` pattern
    Allow { host: String },
    /// Permanently block outbound connections to a host or `*.domain` pattern
    Block { host: String },
}

#[derive(Subcommand, Debug)]
enum PqAction {
    /// Test which key exchange each host negotiates (default: common agent APIs plus every
    /// host your vaulted keys are pinned to)
    Scan {
        hosts: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Per-key report from the signed audit log: how many requests carrying each key crossed
    /// post-quantum vs. classical key exchange
    Report {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AuditAction {
    /// Cryptographically verify every SHA-384 link & ML-DSA-87 signature in audit.jsonl
    Verify,
    /// Show the most recent N signed audit entries
    Tail {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand, Debug)]
enum LicenseAction {
    /// Generate a fresh vendor `ML-DSA-87` keypair for signing $19.99 Parole Pro licenses
    Keygen,
    /// Issue a signed offline `PAROLE1....` license key (used by Stripe webhook or CLI)
    Issue {
        #[arg(long, env = "PAROLE_VENDOR_PRIVATE_KEY")]
        private_key: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value = "pro_lifetime")]
        tier: String,
        #[arg(long)]
        stripe_session: Option<String>,
    },
    /// Verify a `PAROLE1....` license token offline against an `ML-DSA-87` public key
    Verify {
        #[arg(long, env = "PAROLE_VENDOR_PUBLIC_KEY")]
        public_key: Option<String>,
        token: String,
    },
    /// Activate and persist a `PAROLE1....` license locally for `Parole.app`
    Activate {
        #[arg(long, env = "PAROLE_VENDOR_PUBLIC_KEY")]
        public_key: Option<String>,
        token: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "parole=warn,parole_core=warn".into()),
        )
        .init();

    let cli = Cli::parse();
    if let Commands::SandboxInit { bridge, port, argv } = &cli.command {
        #[cfg(target_os = "linux")]
        std::process::exit(parole_core::sandbox_linux::sandbox_init_main(
            bridge, *port, argv,
        ));
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bridge, port, argv);
            return Err(anyhow!("__sandbox-init is only used inside the Linux sandbox"));
        }
    }
    let home = resolve_parole_home(cli.home)?;

    match cli.command {
        Commands::Init {
            env,
            github_orgs,
            s3_buckets,
        } => cmd_init(&home, &env, github_orgs, s3_buckets).await,
        Commands::Set {
            name,
            value,
            hosts,
            paired_key,
        } => cmd_set(&home, &name, value, hosts, paired_key).await,
        Commands::List { json } => cmd_list(&home, json),
        Commands::Rm { name } => cmd_rm(&home, &name).await,
        Commands::Trust { file } => {
            let h = parole_core::policy::trust_policy_file(&home, &file)?;
            println!(
                "\x1b[1;32m✓ Trusted {}\x1b[0m (sha384 {}…). Edits to it must be trusted again.",
                file.display(),
                &h[..16]
            );
            let _ = send_control_request(&home, &ControlRequest::ReloadVault).await;
            Ok(())
        }
        Commands::Run {
            no_sandbox,
            allow_localhost,
            argv,
        } => cmd_run(&home, no_sandbox, allow_localhost, &argv).await,
        Commands::Mcp { no_sandbox, argv } => {
            mcp_runner::run_mcp_stdio_firewall(&home, no_sandbox, &argv).await
        }
        Commands::SandboxInit { .. } => unreachable!("handled before home resolution"),
        Commands::External(argv) => cmd_run(&home, false, true, &argv).await,
        Commands::Watch => cmd_watch(&home).await,
        Commands::Audit { action } => cmd_audit(&home, action),
        Commands::License { action } => cmd_license(&home, action),
        Commands::Egress { action } => cmd_egress(&home, action).await,
        Commands::Leases => cmd_leases(&home).await,
        Commands::Revoke { id, all } => cmd_revoke(&home, id, all).await,
        Commands::Daemon {
            port,
            config,
            listen,
        } => run_daemon(home, port, config, TouchIdMode::from_env(), listen).await,
        Commands::Agents { action } => match action {
            AgentsAction::Add {
                name,
                secrets,
                egress,
            } => remote_cmd::cmd_agents_add(&home, &name, secrets, egress).await,
            AgentsAction::List { json } => remote_cmd::cmd_agents_list(&home, json),
            AgentsAction::Rm { name } => remote_cmd::cmd_agents_rm(&home, &name).await,
            AgentsAction::Env { name, host } => remote_cmd::cmd_agents_env(&home, &name, host),
        },
        Commands::Docker {
            agent,
            image,
            secrets,
            egress,
            no_lockdown,
            port,
            args,
        } => {
            remote_cmd::cmd_docker(
                &home,
                remote_cmd::DockerOpts {
                    agent,
                    image,
                    secrets,
                    egress,
                    no_lockdown,
                    port,
                    args,
                },
            )
            .await
        }
        Commands::Status => cmd_status(&home).await,
        Commands::Stop => cmd_stop(&home).await,
        Commands::Service { port } => cmd_service(&home, port),
        Commands::Pq { action } => match action {
            PqAction::Scan { hosts, json } => pq_cmd::cmd_pq_scan(&home, hosts, json).await,
            PqAction::Report { json } => pq_cmd::cmd_pq_report(&home, json),
        },
        Commands::Demo { headless } => demo::run_live_demo(headless).await,
    }
}

async fn cmd_init(
    home: &Path,
    dotenv_path: &Path,
    github_orgs: Vec<String>,
    s3_buckets: Vec<String>,
) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let _ca = MitmCertificateAuthority::load_or_init(home)?;

    if dotenv_path.exists() {
        let migrated = migrate_dotenv_file(dotenv_path, &vault)?;
        if migrated.is_empty() {
            println!(
                "\x1b[33m!\x1b[0m No unmigrated secrets found in {} (already phantomized or empty).",
                dotenv_path.display()
            );
        } else {
            println!(
                "\x1b[1;32m✓ Vaulted {} secret(s) from {}\x1b[0m [{}]:",
                migrated.len(),
                dotenv_path.display(),
                vault.crypto_suite()
            );
            for m in &migrated {
                println!(
                    "  • \x1b[1m{:<24}\x1b[0m -> \x1b[36m{}\x1b[0m  \x1b[90m(pinned: {:?})\x1b[0m",
                    m.name, m.phantom_token, m.allowed_hosts
                );
            }
        }
    } else {
        println!(
            "\x1b[33m!\x1b[0m No {} found in current directory; initialized CNSA 2.0 vault at {}.",
            dotenv_path.display(),
            home.display()
        );
    }

    let policy_path = PathBuf::from("parole.toml");
    if !policy_path.exists() || !github_orgs.is_empty() || !s3_buckets.is_empty() {
        let mut cfg = ParolePolicyConfig::load_merged(home, Some(&policy_path));
        if !github_orgs.is_empty() {
            cfg.github.allowed_orgs = github_orgs;
        }
        if !s3_buckets.is_empty() {
            cfg.aws.allowed_s3_buckets = s3_buckets;
        }
        // The remote listener is a global-only setting; never copy it into a project file.
        cfg.remote = Default::default();
        let toml_str = toml::to_string_pretty(&cfg)?;
        fs::write(&policy_path, toml_str)?;
        let global_cfg = home.join("parole.toml");
        if !global_cfg.exists() {
            let _ = fs::copy(&policy_path, &global_cfg);
        }
        parole_core::policy::trust_policy_file(home, &policy_path)?;
        println!("\x1b[1;32m✓ Wrote L7 capability policy to parole.toml\x1b[0m");
    }

    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    println!("\nNext: run your agent on parole:\n  \x1b[1;97mparole claude\x1b[0m   or   \x1b[1;97mparole run -- <cmd>\x1b[0m");
    Ok(())
}

async fn cmd_set(
    home: &Path,
    name: &str,
    value: Option<String>,
    hosts: Vec<String>,
    paired_key: Option<String>,
) -> Result<()> {
    let secret_val = match value {
        Some(v) => v,
        None => {
            eprint!("Enter secret value for {}: ", name);
            io::stderr().flush()?;
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            line.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };
    if secret_val.is_empty() {
        return Err(anyhow!("secret value cannot be empty"));
    }

    let vault = VaultStore::open(home)?;
    let explicit_hosts = if hosts.is_empty() { None } else { Some(hosts) };
    let rec = vault.upsert_secret(name, &secret_val, explicit_hosts, paired_key)?;
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    println!(
        "\x1b[1;32m✓ Stored {}\x1b[0m [{} | {}]",
        rec.name,
        rec.provider.as_str(),
        vault.crypto_suite()
    );
    println!(
        "  Phantom token for .env: \x1b[36m{}={}\x1b[0m",
        rec.name, rec.phantom_token
    );
    println!("  Pinned hosts:           {:?}", rec.allowed_hosts);
    Ok(())
}

fn cmd_list(home: &Path, json_out: bool) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let secrets = vault.list_secrets()?;
    if json_out {
        let safe_items: Vec<serde_json::Value> = secrets
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "provider": s.provider.as_str(),
                    "phantom_token": s.phantom_token,
                    "allowed_hosts": s.allowed_hosts,
                    "created_at": s.created_at,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&safe_items)?);
        return Ok(());
    }
    if secrets.is_empty() {
        println!(
            "No secrets stored in {}. Run `parole init` or `parole set <NAME>`.",
            home.display()
        );
        return Ok(());
    }
    println!(
        "\x1b[1m{:<26} {:<15} {:<38} PINNED HOSTS\x1b[0m",
        "NAME", "PROVIDER", "PHANTOM TOKEN"
    );
    for s in secrets {
        println!(
            "{:<26} {:<15} \x1b[36m{:<38}\x1b[0m {:?}",
            s.name,
            s.provider.as_str(),
            s.phantom_token,
            s.allowed_hosts
        );
    }
    Ok(())
}

async fn cmd_rm(home: &Path, name: &str) -> Result<()> {
    let vault = VaultStore::open(home)?;
    if vault.remove_secret(name)? {
        let _ = send_control_request(home, &ControlRequest::ReloadVault).await;
        println!("\x1b[1;32m✓ Removed {}\x1b[0m", name);
    } else {
        println!("Secret '{}' not found.", name);
    }
    Ok(())
}

async fn cmd_run(
    home: &Path,
    no_sandbox: bool,
    allow_localhost: bool,
    argv: &[String],
) -> Result<()> {
    if argv.is_empty() {
        return Err(anyhow!("missing command to run"));
    }

    let ca = MitmCertificateAuthority::load_or_init(home)?;
    let daemon_info = ensure_daemon_running_locked(home).await?;
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    let vault = VaultStore::open(home)?;
    let secrets = vault.list_secrets()?;
    let mut prepared = launch::prepare_child(
        home,
        daemon_info.proxy_port,
        &ca.ca_cert_path,
        &ca.ca_bundle_path,
        &secrets,
        no_sandbox,
        allow_localhost,
        argv,
    )?;

    // Linux: Ctrl-C goes to the whole foreground process group. Parole must outlive it, or the
    // sandbox (and the agent, which may handle Ctrl-C itself) would die with it. The sandbox
    // helper restores the default for the agent.
    #[cfg(target_os = "linux")]
    if !no_sandbox {
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        }
    }

    let status = prepared
        .cmd
        .status()
        .with_context(|| format!("failed to execute '{}'", argv[0]))?;
    drop(prepared.bridge.take());
    std::process::exit(status.code().unwrap_or(1));
}

async fn cmd_watch(home: &Path) -> Result<()> {
    let info = ensure_daemon_running_locked(home).await?;
    println!(
        "\x1b[1;36m● parole wiretap\x1b[0m connected to paroled (pid {}, proxy 127.0.0.1:{}) — Ctrl+C to exit\n",
        info.pid, info.proxy_port
    );

    let sock = control_sock_path(home);
    let stream = UnixStream::connect(&sock).await?;
    let (reader, mut writer) = stream.into_split();
    let sub = format!("{}\n", serde_json::to_string(&ControlRequest::SubscribeEvents)?);
    writer.write_all(sub.as_bytes()).await?;

    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if let Ok(ControlResponse::Event { event }) = serde_json::from_str::<ControlResponse>(&line)
        {
            print_wiretap_event(&event);
        }
    }
    Ok(())
}

fn print_wiretap_event(ev: &WiretapEvent) {
    let ts = ev.timestamp.format("%H:%M:%S");
    let (badge, color) = match ev.verdict {
        EventVerdict::Allowed => ("ALLOW  ", "\x1b[1;32m"),
        EventVerdict::AllowedPassthrough => ("PASS   ", "\x1b[90m"),
        EventVerdict::AllowedLease => ("LEASE  ", "\x1b[1;36m"),
        EventVerdict::ApprovedTouchId => ("TOUCHID", "\x1b[1;35m"),
        EventVerdict::DeniedTouchId => ("DENIED ", "\x1b[1;31m"),
        EventVerdict::BlockedPolicy => ("BLOCKED", "\x1b[1;31m"),
        EventVerdict::BlockedExfil => ("EXFIL! ", "\x1b[1;41;97m"),
        EventVerdict::PqDowngrade => ("PQ-DOWN", "\x1b[1;43;30m"),
    };

    let mut tags = Vec::new();
    if !ev.secrets_used.is_empty() {
        tags.push(format!("keys={}", ev.secrets_used.join(",")));
    }
    if ev.sigv4_signed {
        tags.push("sigv4".to_string());
    }
    if ev.response_scrubbed {
        tags.push("scrubbed".to_string());
    }
    if let Some(kx) = &ev.upstream_kx {
        let pq = parole_core::pq::is_post_quantum_group(kx);
        tags.push(if pq { format!("pq:{}", kx) } else { format!("classical:{}", kx) });
    }
    let tag_str = if tags.is_empty() {
        String::new()
    } else {
        format!(" \x1b[33m[{}]\x1b[0m", tags.join(" "))
    };

    println!(
        "\x1b[90m{}\x1b[0m {}{}\x1b[0m {:<6} {}{} \x1b[90m({} -> {}ms)\x1b[0m{} — {}",
        ts,
        color,
        badge,
        ev.method,
        ev.host,
        ev.path,
        ev.status_code,
        ev.latency_ms,
        tag_str,
        ev.reason
    );
}

fn cmd_audit(home: &Path, action: AuditAction) -> Result<()> {
    match action {
        AuditAction::Verify => {
            let report = verify_audit_ledger(home)?;
            println!("\x1b[1;32m✓ CNSA 2.0 Audit Ledger Verified\x1b[0m");
            println!("  Entries verified:       {}", report.entries_verified);
            println!(
                "  Signatures:             ML-DSA-87 (FIPS 204) + Ed25519, hybrid on {} entries{}",
                report.hybrid_entries,
                if report.mldsa_only_entries > 0 {
                    format!(" ({} older entries ML-DSA-87 only)", report.mldsa_only_entries)
                } else {
                    String::new()
                }
            );
            println!("  Hash chain algorithm:   SHA-384 (NIST FIPS 180-4)");
            println!("  ML-DSA-87 key:          {}", report.public_key_fingerprint_sha384);
            if let Some(fp) = &report.ed25519_fingerprint_sha384 {
                println!("  Ed25519 key:            {}", fp);
            }
            println!("  Tip hash (SHA-384):     {}", report.tip_hash_sha384);
        }
        AuditAction::Tail { limit } => {
            let log_path = home.join("audit.jsonl");
            if !log_path.exists() {
                println!("No audit entries recorded yet at {}.", log_path.display());
                return Ok(());
            }
            let file = fs::File::open(&log_path)?;
            let all_lines: Vec<String> = io::BufReader::new(file)
                .lines()
                .map_while(Result::ok)
                .filter(|l| !l.trim().is_empty())
                .collect();
            let start = all_lines.len().saturating_sub(limit);
            for l in &all_lines[start..] {
                if let Ok(entry) = serde_json::from_str::<SignedAuditEntry>(l) {
                    print!("#{:05} [sha384:{}..] ", entry.seq, &entry.entry_hash_sha384[..12]);
                    print_wiretap_event(&entry.event);
                }
            }
        }
    }
    Ok(())
}

fn cmd_license(home: &Path, action: LicenseAction) -> Result<()> {
    match action {
        LicenseAction::Keygen => {
            let kp = generate_vendor_keypair()?;
            println!("{}", serde_json::to_string_pretty(&kp)?);
        }
        LicenseAction::Issue {
            private_key,
            email,
            tier,
            stripe_session,
        } => {
            let (token, claims) =
                issue_license_token(&private_key, &email, &tier, stripe_session)?;
            let out = serde_json::json!({
                "token": token,
                "claims": claims,
                "algorithm": "ML-DSA-87"
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        LicenseAction::Verify { public_key, token } => {
            let pk = resolve_vendor_public_key(public_key.as_deref());
            let claims = verify_license_token(pk, &token)?;
            println!("\x1b[1;32m✓ Valid ML-DSA-87 Parole Pro License\x1b[0m");
            println!("{}", serde_json::to_string_pretty(&claims)?);
        }
        LicenseAction::Activate { public_key, token } => {
            let pk = resolve_vendor_public_key(public_key.as_deref());
            let claims = verify_license_token(pk, &token)?;
            fs::create_dir_all(home)?;
            let saved = serde_json::json!({
                "token": token.trim(),
                "public_key": pk,
                "claims": claims,
            });
            let path = home.join("pro_license.json");
            fs::write(&path, serde_json::to_string_pretty(&saved)?)?;
            println!(
                "\x1b[1;32m✓ Activated Parole Pro ({}) for {}\x1b[0m",
                claims.tier, claims.email
            );
        }
    }
    Ok(())
}

async fn cmd_leases(home: &Path) -> Result<()> {
    match send_control_request(home, &ControlRequest::ListLeases).await? {
        ControlResponse::Leases { leases } => {
            if leases.is_empty() {
                println!("No active capability leases.");
            } else {
                println!(
                    "\x1b[1m{:<10} {:<12} {:<36} SUMMARY\x1b[0m",
                    "ID", "EXPIRES IN", "SCOPE"
                );
                let now = chrono::Utc::now();
                for l in leases {
                    let rem = (l.expires_at - now).num_seconds().max(0);
                    println!(
                        "\x1b[36m{:<10}\x1b[0m {:<12} {:<36} {}",
                        l.id,
                        format!("{}s", rem),
                        l.scope_key,
                        l.summary
                    );
                }
            }
        }
        other => println!("{:?}", other),
    }
    Ok(())
}

async fn cmd_revoke(home: &Path, id: Option<String>, all: bool) -> Result<()> {
    let req = if all {
        ControlRequest::RevokeAllLeases
    } else if let Some(lease_id) = id {
        ControlRequest::RevokeLease { id: lease_id }
    } else {
        return Err(anyhow!("specify a lease ID or pass `--all`"));
    };

    match send_control_request(home, &req).await? {
        ControlResponse::Revoked { count } => {
            println!("\x1b[1;32m✓ Revoked {} lease(s)\x1b[0m", count);
        }
        other => println!("{:?}", other),
    }
    Ok(())
}

async fn cmd_egress(home: &Path, action: EgressAction) -> Result<()> {
    let _ = ensure_daemon_running_locked(home).await?;
    match action {
        EgressAction::Mode { mode } => {
            let parsed = match mode.to_ascii_lowercase().as_str() {
                "open" => EgressMode::Open,
                "touchid" | "touchid_unknown" | "ask" => EgressMode::TouchidUnknown,
                "allowlist" | "strict" => EgressMode::Allowlist,
                other => {
                    return Err(anyhow!(
                        "unknown egress mode '{}' (use: open, touchid, allowlist)",
                        other
                    ))
                }
            };
            send_control_request(home, &ControlRequest::SetEgressMode { mode: parsed }).await?;
            println!("\x1b[1;32m✓ Egress mode set to {}\x1b[0m", parsed.as_str());
        }
        EgressAction::Allow { host } => {
            send_control_request(home, &ControlRequest::AllowHost { host: host.clone() }).await?;
            println!("\x1b[1;32m✓ Added '{}' to egress.allowed_hosts\x1b[0m", host);
        }
        EgressAction::Block { host } => {
            send_control_request(home, &ControlRequest::BlockHost { host: host.clone() }).await?;
            println!("\x1b[1;31m✓ Added '{}' to egress.blocked_hosts\x1b[0m", host);
        }
    }
    Ok(())
}

async fn cmd_status(home: &Path) -> Result<()> {
    match send_control_request(home, &ControlRequest::Ping).await {
        Ok(ControlResponse::Pong {
            pid,
            proxy_addr,
            secrets_loaded,
            active_leases,
            crypto_suite,
            egress_mode,
            remote_listeners,
        }) => {
            println!("\x1b[1;32m● paroled is running\x1b[0m");
            println!("  PID:            {}", pid);
            println!("  Proxy:          http://{}", proxy_addr);
            println!("  Egress mode:    {}", egress_mode.as_str());
            println!("  Secrets loaded: {}", secrets_loaded);
            println!("  Active leases:  {}", active_leases);
            println!("  Vault crypto:   {}", crypto_suite);
            for r in remote_listeners {
                println!("  Remote agents:  http://{} (agent token required)", r);
            }
        }
        _ => {
            println!(
                "\x1b[90m○ paroled is stopped\x1b[0m (auto-starts on `parole run` or `parole watch`)"
            );
        }
    }
    Ok(())
}

async fn cmd_stop(home: &Path) -> Result<()> {
    match send_control_request(home, &ControlRequest::Shutdown).await {
        Ok(_) => println!("\x1b[1;32m✓ Stopped paroled\x1b[0m"),
        Err(_) => println!("paroled is not running."),
    }
    Ok(())
}

fn cmd_service(home: &Path, port: u16) -> Result<()> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/paroled"));
    let paroled_bin = exe.with_file_name("paroled");
    let plist = generate_launchd_plist(&paroled_bin, home, port);
    println!(
        "# Save to /Library/LaunchDaemons/sh.parole.paroled.plist for multi-UID separation:\n"
    );
    println!("{}", plist);
    Ok(())
}
