mod approval_cmd;
mod approver_cmd;
mod ca_cmd;
mod check_cmd;
mod claude_mask;
mod daemon_server;
mod demo;
mod doctor_cmd;
mod hook_cmd;
mod launch;
mod mcp_runner;
mod mcp_serve;
mod oauth_cmd;
mod pq_cmd;
mod sources;
mod setup_cmd;
mod remote_cmd;
mod rotation;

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
use parole_core::vault::VaultStore;
use sources::{CommandRunner, SourceRef, SystemRunner};
use zeroize::Zeroizing;
use parole_core::{resolve_parole_home, DEFAULT_PROXY_PORT};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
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
    /// Scan .env (and .env.local, .env.production, … but not .env.example), move real secrets
    /// into the CNSA 2.0 encrypted vault, write phantom tokens, and write a trusted parole.toml
    Init {
        /// Migrate only this file (default: .env and its variants in the current directory)
        #[arg(long)]
        env: Option<PathBuf>,

        /// Leave passwords inside database URLs (postgres://user:PASS@host) in place. By default
        /// they are vaulted and replaced by a phantom, which the database never accepts.
        #[arg(long)]
        keep_db_passwords: bool,

        /// Do not propose allowed GitHub orgs (from `git remote`), S3 buckets or Slack channels
        #[arg(long)]
        no_detect: bool,

        /// Accept the proposed allowlist without asking
        #[arg(long, short = 'y')]
        yes: bool,

        #[arg(long = "github-org")]
        github_orgs: Vec<String>,

        #[arg(long = "s3-bucket")]
        s3_buckets: Vec<String>,

        /// Resolve secret-store references in .env instead of vaulting the reference itself.
        /// `op`: values like `op://vault/item/field` are read with the 1Password CLI.
        #[arg(long = "from")]
        from: Option<String>,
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

        /// Read the value from a secret store and remember where it came from (for
        /// `parole refresh`): op://vault/item/field, infisical:NAME[@env][/path],
        /// doppler:NAME[@[project/]config], bws:<secret-id>, vault:<path>#<field>, env:VAR,
        /// cmd:<shell command>
        #[arg(long = "from", conflicts_with = "value")]
        from: Option<String>,
    },

    /// Bulk-import secrets from 1Password, Infisical, Doppler, Bitwarden Secrets Manager or
    /// another .env into the vault; prints the phantom lines to put in your .env
    Import {
        /// op | infisical | doppler | bws | dotenv:<path>
        #[arg(long = "from")]
        from: String,

        /// 1Password item to import every concealed / secret-like field of: op://vault/item
        #[arg(long)]
        item: Option<String>,

        /// Infisical environment slug, or Doppler config
        #[arg(long)]
        env: Option<String>,

        /// Infisical project id, Doppler project, or Bitwarden project id
        #[arg(long)]
        project: Option<String>,

        /// Infisical folder path (e.g. /backend)
        #[arg(long)]
        path: Option<String>,

        /// Prefix added to every imported name
        #[arg(long)]
        prefix: Option<String>,

        /// Pin hosts per secret: NAME=host[,NAME=host...] (repeatable)
        #[arg(long = "host-map")]
        host_map: Vec<String>,

        /// Show what would be imported (names only) and write nothing
        #[arg(long)]
        dry_run: bool,

        /// Do not ask for confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Re-read secrets that have a recorded source (after rotation) and reload the daemon.
    /// With no names, refreshes every secret that has a source.
    Refresh { names: Vec<String> },

    /// List vaulted secrets, phantom tokens, and pinned hosts (`--json` supported for UI apps)
    List {
        #[arg(long)]
        json: bool,
        /// Only keys older than `[rotation] max_age_days` (default 90; 30 for keys that crossed
        /// a classical key exchange, per `parole pq report`)
        #[arg(long)]
        stale: bool,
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

        /// Let the agent write the files tools outside the sandbox execute (git hooks and
        /// config, .claude/settings*, .vscode, .envrc, venv bin, shell rc files…). Changes are
        /// still reported when the session ends.
        #[arg(long)]
        allow_config_writes: bool,

        /// macOS: let the agent read your keychains (generic and internet passwords) for this
        /// session. Denied by default; `[sandbox] allow_keychain = true` in the global policy
        /// turns the block off permanently.
        #[arg(long)]
        allow_keychain: bool,

        /// macOS: let the agent use the clipboard (pbpaste/pbcopy, pasting images) for this
        /// session. Denied by default; `[sandbox] allow_clipboard = true` in the global policy
        /// turns the block off permanently.
        #[arg(long)]
        allow_clipboard: bool,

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

    /// OAuth for remote MCP servers and APIs: Parole holds the tokens, agents get a phantom
    Oauth {
        #[command(subcommand)]
        action: oauth_cmd::OauthAction,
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

    /// The local MITM CA: show its algorithm, or rotate it (explicit migration; paroled must
    /// be stopped)
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },

    /// Run the end-to-end 8-stage CNSA 2.0 Post-Quantum & Prompt-Injection live showcase
    Demo {
        #[arg(long)]
        headless: bool,
    },

    /// Find leaked keys in files or agent transcripts (vaulted values in any encoding, plus
    /// provider key shapes). Never prints a value. Exit code 1 if anything is found.
    Check {
        /// Files or directories to scan (default: current directory)
        paths: Vec<PathBuf>,
        /// Scan coding agents' transcripts and logs (~/.claude/projects, ~/.codex/sessions, ...)
        #[arg(long)]
        agents: bool,
        /// Scan shell and REPL history (~/.zsh_history, ~/.bash_history, fish, psql, ...)
        #[arg(long)]
        history: bool,
        /// Scan the added lines of every commit in this repository (streams `git log -p --all`)
        #[arg(long = "git-history")]
        git_history: bool,
        /// With --git-history: only commits after REF (`REF..HEAD`)
        #[arg(long, value_name = "REF")]
        since: Option<String>,
        /// `git log` revision arguments to scan, e.g. "<old>..<new>" (used by the pre-push hook)
        #[arg(long, value_name = "REVS", hide = true)]
        range: Option<String>,
        /// Scan the added lines of the staged changes (git index), for a pre-commit hook
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        json: bool,
    },

    /// Install or remove a git hook that runs `parole check` before each commit or push
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Rate this machine and project (unsafe / basic / protected / hardened), with a fix command
    /// for every problem
    Doctor {
        #[arg(long)]
        json: bool,
        /// Skip the agent transcript scan
        #[arg(long)]
        fast: bool,
    },

    /// Set up an AI client (claude, codex, gemini, opencode, cursor, windsurf) to run under
    /// Parole. Without flags, prints what to do. `parole setup ci --print` prints a GitHub
    /// Actions job that scans new commits for keys.
    Setup {
        client: String,
        /// Add a shell function so typing the client's name runs it under `parole run`
        #[arg(long)]
        shell: bool,
        /// Register `parole mcp-serve` in the client's MCP config (merged; backup kept)
        #[arg(long)]
        mcp: bool,
        /// Print the snippets instead of writing anything
        #[arg(long)]
        print: bool,
        /// Undo --shell and/or --mcp (both if neither is given), or --native-mask
        #[arg(long)]
        remove: bool,
        /// Claude Code: enable its native credential mask mode (`sandbox.credentials`) for
        /// Parole's phantoms, with injectHosts from each secret's pinned hosts. Writes
        /// ~/.claude/settings.json (merged; backup kept)
        #[arg(long = "native-mask")]
        native_mask: bool,
    },

    /// Stdio MCP server with value-free tools (status, secrets list, doctor, check, explain)
    #[command(name = "mcp-serve")]
    McpServe,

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

    /// Phantom keys as tripwires: alerts when a fake key turns up where it never should
    Tripwire {
        #[command(subcommand)]
        action: TripwireAction,
    },

    /// Taint mode: which agents have read untrusted content (risky calls then need Touch ID)
    Taint {
        #[command(subcommand)]
        action: TaintAction,
    },

    /// Approval levels (beta): what low/medium/high/critical actions need (Touch ID or password, a
    /// security key, an authenticator code), and enrolling keys and authenticator apps
    Approval {
        #[command(subcommand)]
        action: approval_cmd::ApprovalAction,
    },

    /// Approve from your phone: pair it (`parole approver pair`), test it, or unpair it. parole.sh
    /// relays sealed messages and cannot read or answer them
    Approver {
        #[command(subcommand)]
        action: approver_cmd::ApproverAction,
    },

    /// Shorthand: `parole claude` -> `parole run -- claude`
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand, Debug)]
enum HookAction {
    /// Install the hook (default --pre-commit). Idempotent; an existing hook is kept and run
    /// first.
    Install {
        /// Run `parole check --staged` before each commit
        #[arg(long)]
        pre_commit: bool,
        /// Run `parole check` on the commits being pushed
        #[arg(long)]
        pre_push: bool,
    },
    /// Remove Parole's hook and restore the hook it wrapped (default: both kinds)
    Uninstall {
        #[arg(long)]
        pre_commit: bool,
        #[arg(long)]
        pre_push: bool,
    },
    /// Show which Parole hooks are installed
    Status,
}

#[derive(Subcommand, Debug)]
enum TripwireAction {
    /// Fire a harmless test alert through the audit log, notification and `[alerts] webhook_url`
    Test,
}

#[derive(Subcommand, Debug)]
enum TaintAction {
    /// Show tainted agents and what tainted them
    Status,
    /// Clear taint (local agents by default)
    Clear {
        /// Clear a remote agent instead
        #[arg(long)]
        agent: Option<String>,
        /// Clear every agent
        #[arg(long)]
        all: bool,
    },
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
enum CaAction {
    /// Show the CA's algorithm, path and SHA-384 fingerprint
    Status,
    /// Replace the CA with a fresh ECDSA P-384 / SHA-384 root and print how to re-trust it.
    /// Refuses while paroled is running.
    Rotate {
        /// Do not ask for confirmation
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
enum PqAction {
    /// Test which key exchange each host negotiates (default: common agent APIs plus every
    /// host your vaulted keys are pinned to)
    Scan {
        hosts: Vec<String>,
        #[arg(long)]
        json: bool,
        /// Offer only CNSA-aligned groups (SecP384r1MLKEM1024, MLKEM1024) and report which
        /// servers accept them
        #[arg(long)]
        cnsa: bool,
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
    /// Also sign every new entry with ECDSA P-384 / SHA-384 (defence in depth; older entries
    /// keep verifying). Takes effect when paroled next starts.
    #[command(name = "enable-p384")]
    EnableP384,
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
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "parole=warn,parole_core=warn".into());
    if matches!(cli.command, Commands::McpServe) {
        // stdout carries JSON-RPC: log lines there would corrupt the protocol stream.
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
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
            keep_db_passwords,
            no_detect,
            yes,
            github_orgs,
            s3_buckets,
            from,
        } => {
            cmd_init(
                &home,
                env.as_deref(),
                github_orgs,
                s3_buckets,
                from,
                keep_db_passwords,
                no_detect,
                yes,
            )
            .await
        }
        Commands::Set {
            name,
            value,
            hosts,
            paired_key,
            from,
        } => cmd_set(&home, &name, value, hosts, paired_key, from).await,
        Commands::Import {
            from,
            item,
            env,
            project,
            path,
            prefix,
            host_map,
            dry_run,
            yes,
        } => {
            let opts = sources::ImportOptions {
                env,
                project,
                path,
                item,
            };
            cmd_import(&home, &from, &opts, prefix.as_deref(), &host_map, dry_run, yes).await
        }
        Commands::Refresh { names } => cmd_refresh(&home, &names).await,
        Commands::List { json, stale } => cmd_list(&home, json, stale),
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
            allow_config_writes,
            allow_keychain,
            allow_clipboard,
            argv,
        } => {
            cmd_run(
                &home,
                no_sandbox,
                allow_localhost,
                allow_config_writes,
                allow_keychain,
                allow_clipboard,
                &argv,
            )
            .await
        }
        Commands::Tripwire { action } => cmd_tripwire(&home, action).await,
        Commands::Taint { action } => cmd_taint(&home, action).await,
        Commands::Approval { action } => approval_cmd::cmd_approval(&home, action).await,
        Commands::Approver { action } => approver_cmd::cmd_approver(&home, action).await,
        Commands::Mcp { no_sandbox, argv } => {
            mcp_runner::run_mcp_stdio_firewall(&home, no_sandbox, &argv).await
        }
        Commands::SandboxInit { .. } => unreachable!("handled before home resolution"),
        Commands::External(argv) => cmd_run(&home, false, true, false, false, false, &argv).await,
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
        Commands::Oauth { action } => oauth_cmd::cmd_oauth(&home, action).await,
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
            PqAction::Scan { hosts, json, cnsa } => {
                pq_cmd::cmd_pq_scan(&home, hosts, json, cnsa).await
            }
            PqAction::Report { json } => pq_cmd::cmd_pq_report(&home, json),
        },
        Commands::Ca { action } => match action {
            CaAction::Status => ca_cmd::cmd_ca_status(&home),
            CaAction::Rotate { yes } => ca_cmd::cmd_ca_rotate(&home, yes).await,
        },
        Commands::Demo { headless } => demo::run_live_demo(headless).await,
        Commands::Check {
            paths,
            agents,
            history,
            git_history,
            since,
            range,
            staged,
            json,
        } => exit_with(check_cmd::cmd_check(
            &home,
            &check_cmd::CheckArgs {
                paths,
                agents,
                history,
                git_history,
                since,
                range,
                staged,
                json,
            },
        )?),
        Commands::Hook { action } => match action {
            HookAction::Install { pre_commit, pre_push } => {
                hook_cmd::cmd_hook_install(&hook_cmd::kinds(pre_commit, pre_push))
            }
            HookAction::Uninstall { pre_commit, pre_push } => {
                hook_cmd::cmd_hook_uninstall(&hook_cmd::kinds(pre_commit, pre_push))
            }
            HookAction::Status => hook_cmd::cmd_hook_status(),
        },
        Commands::Doctor { json, fast } => exit_with(doctor_cmd::cmd_doctor(&home, json, fast).await?),
        Commands::Setup { client, .. } if client.eq_ignore_ascii_case("ci") => {
            hook_cmd::cmd_setup_ci()
        }
        Commands::Setup {
            client,
            shell,
            mcp,
            print,
            remove,
            native_mask,
        } => setup_cmd::cmd_setup(
            &home,
            setup_cmd::SetupArgs {
                client: setup_cmd::Client::parse(&client)?,
                shell,
                mcp,
                print,
                remove,
                native_mask,
            },
        ),
        Commands::McpServe => mcp_serve::cmd_mcp_serve(&home).await,
    }
}

fn exit_with(code: i32) -> Result<()> {
    if code != 0 {
        let _ = io::stdout().flush();
        std::process::exit(code);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_init(
    home: &Path,
    dotenv_path: Option<&Path>,
    github_orgs: Vec<String>,
    s3_buckets: Vec<String>,
    from: Option<String>,
    keep_db_passwords: bool,
    no_detect: bool,
    yes: bool,
) -> Result<()> {
    match from.as_deref() {
        None | Some("op") | Some("1password") => {}
        Some(other) => {
            return Err(anyhow!(
                "`parole init --from` supports `op` (resolve op:// references in .env); for {} use `parole import --from {}`",
                other,
                other
            ))
        }
    }
    let resolve_op = from.is_some();
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    // `--env FILE` migrates that file only; otherwise `.env` and its variants (.env.local,
    // .env.production, …), never templates such as .env.example.
    let files: Vec<PathBuf> = match dotenv_path {
        Some(p) => {
            if p.exists() {
                vec![p.to_path_buf()]
            } else {
                Vec::new()
            }
        }
        None => parole_core::vault::discover_dotenv_files(&cwd),
    };
    // Read before migrating: the allowlist detection looks at bucket and channel names.
    let originals: Vec<(PathBuf, String)> = files
        .iter()
        .filter_map(|f| fs::read_to_string(f).ok().map(|c| (f.clone(), c)))
        .collect();
    if !resolve_op {
        // A 1Password reference is not the secret: vaulting it would inject the literal text.
        for (f, content) in &originals {
            let refs: Vec<String> = content
                .lines()
                .filter_map(parole_core::vault::parse_dotenv_assignment)
                .filter(|(_, v)| v.starts_with("op://"))
                .map(|(k, _)| k)
                .collect();
            if !refs.is_empty() {
                return Err(anyhow!(
                    "{} holds 1Password references ({}). Run `parole init --from op` to read the real values with `op read`.",
                    f.display(),
                    refs.join(", ")
                ));
            }
        }
    }

    let vault = VaultStore::open(home)?;
    let _ca = MitmCertificateAuthority::load_or_init(home)?;

    let mut db_passwords: Vec<(String, String, String)> = Vec::new();
    if files.is_empty() {
        println!(
            "\x1b[33m!\x1b[0m No {} found in current directory; initialized CNSA 2.0 vault at {}.",
            dotenv_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".env file".into()),
            home.display()
        );
    }
    for (i, f) in files.iter().enumerate() {
        let runner = SystemRunner::from_env();
        let mut resolver = |_key: &str, val: &str| -> Result<Option<(Zeroizing<String>, String)>> {
            if !val.starts_with("op://") {
                return Ok(None);
            }
            let src = SourceRef::parse(val)?;
            let real = src.resolve(&runner)?;
            Ok(Some((real, src.to_ref_string())))
        };
        let migrated = parole_core::vault::migrate_dotenv_file_opts(
            f,
            &vault,
            parole_core::vault::MigrateOptions {
                resolver: if resolve_op { Some(&mut resolver) } else { None },
                connection_passwords: !keep_db_passwords,
                // The first file (normally `.env`) owns the plain names; a variant whose value
                // differs from what is already vaulted gets NAME__<VARIANT>.
                variant_suffix: if i == 0 && dotenv_path.is_none() && f.ends_with(".env") {
                    None
                } else {
                    parole_core::vault::dotenv_variant_suffix(f)
                },
            },
        )?;
        let shown = f.strip_prefix(&cwd).unwrap_or(f).display().to_string();
        if migrated.is_empty() {
            println!(
                "\x1b[33m!\x1b[0m No unmigrated secrets found in {} (already phantomized or empty).",
                shown
            );
            continue;
        }
        println!(
            "\x1b[1;32m✓ Vaulted {} secret(s) from {}\x1b[0m [{}]:",
            migrated.len(),
            shown,
            vault.crypto_suite()
        );
        for m in &migrated {
            let label = if m.name == m.env_var {
                m.name.clone()
            } else {
                format!("{} (as {})", m.env_var, m.name)
            };
            if let Some(scheme) = &m.connection {
                println!(
                    "  • \x1b[1m{:<24}\x1b[0m -> password in {}:// URL replaced by \x1b[36m{}\x1b[0m",
                    label, scheme, m.phantom_token
                );
                db_passwords.push((shown.clone(), m.env_var.clone(), scheme.clone()));
            } else {
                println!(
                    "  • \x1b[1m{:<24}\x1b[0m -> \x1b[36m{}\x1b[0m  \x1b[90m(pinned: {:?})\x1b[0m",
                    label, m.phantom_token, m.allowed_hosts
                );
            }
        }
    }
    if !db_passwords.is_empty() {
        println!(
            "\n\x1b[1;33m! Database passwords moved to the vault: {}.\x1b[0m\n  \
             Database connections do not go through Parole's HTTP proxy, so the phantom in the URL \
             is never swapped back:\n  your app cannot log in to that database from inside \
             `parole run` (the agent cannot either, which is the point).\n  Run migrations and \
             the app outside `parole run`, with the real URL from your secret manager, or use \
             `parole init --keep-db-passwords`\n  to leave them in place (the agent can then read \
             them). A local database proxy for `parole run` is planned.",
            db_passwords
                .iter()
                .map(|(f, v, s)| format!("{v} ({s}, {f})"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let policy_path = PathBuf::from("parole.toml");
    let new_policy = !policy_path.exists();
    let detected = if no_detect || !new_policy {
        DetectedAllowlist::default()
    } else {
        detect_allowlist(&cwd, &originals)
    };
    if new_policy || !github_orgs.is_empty() || !s3_buckets.is_empty() {
        let mut cfg = ParolePolicyConfig::load_merged(home, Some(&policy_path));
        let mut orgs = github_orgs;
        let mut buckets = s3_buckets;
        let mut channels = Vec::new();
        if !detected.is_empty() {
            println!("\n\x1b[1mProposed allowlist for this project\x1b[0m (writes elsewhere are refused):");
            for (label, items, src) in [
                ("GitHub orgs", &detected.github_orgs, &detected.github_source),
                ("S3 buckets", &detected.s3_buckets, &detected.s3_source),
                ("Slack channels", &detected.slack_channels, &detected.slack_source),
            ] {
                if !items.is_empty() {
                    println!("  • {:<15} {:?}  \x1b[90m(from {})\x1b[0m", label, items, src);
                }
            }
            println!(
                "  \x1b[90mWith a list set, a hijacked agent cannot open issues, push or post to other orgs,\n  \
                 buckets or channels with your keys. Add more with --github-org / --s3-bucket, or edit\n  \
                 parole.toml and run `parole trust`. Skip detection with --no-detect.\x1b[0m"
            );
            let accept = if yes || !io::stdin().is_terminal() {
                true
            } else {
                confirm("Write this allowlist into parole.toml?")?
            };
            if accept {
                for o in &detected.github_orgs {
                    if !orgs.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                        orgs.push(o.clone());
                    }
                }
                for b in &detected.s3_buckets {
                    if !buckets.contains(b) {
                        buckets.push(b.clone());
                    }
                }
                channels = detected.slack_channels.clone();
            }
        }
        if !orgs.is_empty() {
            cfg.github.allowed_orgs = orgs;
        }
        if !buckets.is_empty() {
            cfg.aws.allowed_s3_buckets = buckets;
        }
        if !channels.is_empty() {
            cfg.slack.allowed_channels = channels;
        }
        // The remote listener is a global-only setting; never copy it into a project file.
        cfg.remote = Default::default();
        let toml_str = toml::to_string_pretty(&cfg)?;
        fs::write(&policy_path, toml_str)?;
        let global_cfg = home.join("parole.toml");
        if !global_cfg.exists() {
            // The global policy is shared by every project: keep the per-project allowlists out.
            let mut g = cfg.clone();
            g.github.allowed_orgs.clear();
            g.aws.allowed_s3_buckets.clear();
            g.slack.allowed_channels.clear();
            let _ = fs::write(&global_cfg, toml::to_string_pretty(&g)?);
        }
        parole_core::policy::trust_policy_file(home, &policy_path)?;
        println!("\x1b[1;32m✓ Wrote L7 capability policy to parole.toml\x1b[0m (trusted)");
    }

    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    println!("\nNext: run your agent on parole:\n  \x1b[1;97mparole claude\x1b[0m   or   \x1b[1;97mparole run -- <cmd>\x1b[0m");
    Ok(())
}

/// Allowlist entries `parole init` can infer from the project.
#[derive(Debug, Default, Clone, PartialEq)]
struct DetectedAllowlist {
    github_orgs: Vec<String>,
    github_source: String,
    s3_buckets: Vec<String>,
    s3_source: String,
    slack_channels: Vec<String>,
    slack_source: String,
}

impl DetectedAllowlist {
    fn is_empty(&self) -> bool {
        self.github_orgs.is_empty() && self.s3_buckets.is_empty() && self.slack_channels.is_empty()
    }
}

/// The owner in a GitHub remote URL (`https://github.com/OWNER/repo.git`,
/// `git@github.com:OWNER/repo.git`, `ssh://git@github.com/OWNER/repo`).
fn github_owner_from_remote(url: &str) -> Option<String> {
    let u = url.trim();
    let rest = if let Some(r) = u.strip_prefix("git@github.com:") {
        r
    } else {
        let (host, path) = if let Some((_, after_scheme)) = u.split_once("://") {
            let (authority, path) = after_scheme.split_once('/')?;
            let host = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
            (host.split(':').next().unwrap_or(host), path)
        } else {
            // scp-like: user@host:owner/repo
            let (userhost, path) = u.split_once(':')?;
            (userhost.rsplit_once('@').map(|(_, h)| h).unwrap_or(userhost), path)
        };
        if !host.eq_ignore_ascii_case("github.com") && !host.eq_ignore_ascii_case("www.github.com") {
            return None;
        }
        path
    };
    let owner = rest.trim_start_matches('/').split('/').next()?;
    if owner.is_empty()
        || !owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return None;
    }
    Some(owner.to_string())
}

/// S3 bucket names and Slack channels named in `.env*` contents: `*BUCKET*=name`,
/// `s3://name/...` anywhere in a value, and `*SLACK*CHANNEL*=C0123…`.
fn detect_from_dotenv(contents: &[(PathBuf, String)]) -> (Vec<String>, Vec<String>) {
    let valid_bucket = |b: &str| {
        (3..=63).contains(&b.len())
            && b.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
    };
    let (mut buckets, mut channels) = (Vec::new(), Vec::new());
    for (_, content) in contents {
        for (k, v) in content
            .lines()
            .filter_map(parole_core::vault::parse_dotenv_assignment)
        {
            let ku = k.to_ascii_uppercase();
            for part in v.split("s3://").skip(1) {
                let b = part.split(['/', ' ', '"', '\'']).next().unwrap_or("");
                if valid_bucket(b) && !buckets.iter().any(|x| x == b) {
                    buckets.push(b.to_string());
                }
            }
            let names_bucket = ku.ends_with("BUCKET")
                || ku.ends_with("BUCKET_NAME")
                || ku.ends_with("BUCKET_ID")
                || ku.ends_with("BUCKETS");
            if names_bucket && valid_bucket(&v) && !buckets.contains(&v) {
                buckets.push(v.clone());
            }
            if ku.contains("SLACK") && ku.contains("CHANNEL") {
                for ch in v.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                    let ok = ch.len() <= 80
                        && !ch.contains("parole")
                        && ch.chars().all(|c| c.is_ascii_alphanumeric() || "#-_.".contains(c));
                    if ok && !channels.iter().any(|x| x == ch) {
                        channels.push(ch.to_string());
                    }
                }
            }
        }
    }
    (buckets, channels)
}

fn detect_allowlist(cwd: &Path, dotenv_contents: &[(PathBuf, String)]) -> DetectedAllowlist {
    let mut d = DetectedAllowlist::default();
    let origin = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    if let Ok(o) = origin {
        if o.status.success() {
            if let Some(owner) = github_owner_from_remote(&String::from_utf8_lossy(&o.stdout)) {
                d.github_orgs.push(owner);
                d.github_source = "git remote origin".into();
            }
        }
    }
    let (buckets, channels) = detect_from_dotenv(dotenv_contents);
    if !buckets.is_empty() {
        d.s3_buckets = buckets;
        d.s3_source = ".env files".into();
    }
    if !channels.is_empty() {
        d.slack_channels = channels;
        d.slack_source = ".env files".into();
    }
    d
}

async fn cmd_set(
    home: &Path,
    name: &str,
    value: Option<String>,
    hosts: Vec<String>,
    paired_key: Option<String>,
    from: Option<String>,
) -> Result<()> {
    let mut source = None;
    let secret_val: Zeroizing<String> = match (value, from) {
        (_, Some(f)) => {
            let src = SourceRef::parse(&f)?;
            let v = src
                .resolve(&SystemRunner::from_env())
                .with_context(|| format!("could not read {} from {}", name, src.kind()))?;
            source = Some(src.to_ref_string());
            v
        }
        (Some(v), None) => Zeroizing::new(v),
        (None, None) => Zeroizing::new(read_hidden_line(&format!(
            "Enter secret value for {} (input hidden): ",
            name
        ))?),
    };
    if secret_val.is_empty() {
        return Err(anyhow!("secret value cannot be empty"));
    }

    let vault = VaultStore::open(home)?;
    let explicit_hosts = if hosts.is_empty() { None } else { Some(hosts) };
    let rec = vault.upsert_secret_with_source(
        name,
        &secret_val,
        explicit_hosts,
        paired_key,
        source.clone(),
    )?;
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    println!(
        "\x1b[1;32m✓ Stored {}\x1b[0m [{} | {}]",
        rec.name,
        rec.provider.as_str(),
        vault.crypto_suite()
    );
    if let Some(src) = &source {
        println!("  Source (for `parole refresh`): {}", display_source(src));
    }
    println!(
        "  Phantom token for .env: \x1b[36m{}={}\x1b[0m",
        rec.name, rec.phantom_token
    );
    println!("  Pinned hosts:           {:?}", rec.allowed_hosts);
    Ok(())
}

/// A source reference for display. `cmd:` sources are shown by kind only, since a command line
/// can embed credentials of its own.
fn display_source(src: &str) -> String {
    if src.starts_with("cmd:") {
        "cmd:<command>".to_string()
    } else {
        src.to_string()
    }
}

fn confirm(prompt: &str) -> Result<bool> {
    eprint!("{} [y/N] ", prompt);
    io::stderr().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok(false);
    }
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

async fn cmd_import(
    home: &Path,
    from: &str,
    opts: &sources::ImportOptions,
    prefix: Option<&str>,
    host_map: &[String],
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    let hosts = sources::parse_host_map(host_map)?;
    let runner = SystemRunner::from_env();
    let fetched = sources::fetch_import(from, opts, &runner as &dyn CommandRunner)
        .with_context(|| format!("import from {} failed", from))?;
    let res = sources::finish_import(fetched, prefix)?;

    for name in hosts.keys() {
        if !res.items.iter().any(|i| &i.name == name) {
            return Err(anyhow!("--host-map names {}, which is not among the imported secrets", name));
        }
    }
    if !res.skipped_phantoms.is_empty() {
        println!(
            "\x1b[90mSkipping {} value(s) that already look like Parole phantoms: {}\x1b[0m",
            res.skipped_phantoms.len(),
            res.skipped_phantoms.join(", ")
        );
    }
    if res.items.is_empty() {
        println!("Nothing to import from {}.", from);
        return Ok(());
    }

    println!("Found {} secret(s) in {}:", res.items.len(), from);
    for it in &res.items {
        let pin = hosts
            .get(&it.name)
            .map(|h| format!("  \x1b[90m(pinned: {:?})\x1b[0m", h))
            .unwrap_or_default();
        println!("  • {}{}", it.name, pin);
    }
    if dry_run {
        println!("\x1b[33mDry run: nothing written.\x1b[0m");
        return Ok(());
    }
    if !yes && !confirm(&format!("Import {} secret(s) into the vault?", res.items.len()))? {
        println!("Cancelled; nothing written.");
        return Ok(());
    }

    let vault = VaultStore::open(home)?;
    let mut lines = Vec::new();
    for it in &res.items {
        // Keep hosts and pairing already set on an existing secret unless --host-map says otherwise.
        let existing = vault.get_by_name(&it.name)?;
        let explicit = match hosts.get(&it.name) {
            Some(h) => Some(h.clone()),
            None => existing.as_ref().map(|r| r.allowed_hosts.clone()),
        };
        let paired = existing.as_ref().and_then(|r| r.paired_key.clone());
        drop(existing);
        let rec = vault.upsert_secret_with_source(&it.name, &it.value, explicit, paired, it.source.clone())?;
        lines.push(format!("{}={}", rec.name, rec.phantom_token));
    }
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    println!(
        "\x1b[1;32m✓ Vaulted {} secret(s)\x1b[0m [{}]. Put these phantoms in your .env:\n",
        lines.len(),
        vault.crypto_suite()
    );
    for l in &lines {
        println!("{}", l);
    }
    Ok(())
}

async fn cmd_refresh(home: &Path, names: &[String]) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let all = vault.list_secrets()?;
    let mut targets = Vec::new();
    if names.is_empty() {
        targets.extend(
            all.iter()
                .filter_map(|r| r.source.clone().map(|s| (r.name.clone(), s))),
        );
        if targets.is_empty() {
            println!("No secrets have a recorded source. Use `parole set NAME --from <source>` or `parole import`.");
            return Ok(());
        }
    } else {
        for n in names {
            let rec = all
                .iter()
                .find(|r| &r.name == n)
                .ok_or_else(|| anyhow!("secret '{}' not found", n))?;
            let src = rec.source.clone().ok_or_else(|| {
                anyhow!("{} has no recorded source (set it with `parole set {} --from <source>`)", n, n)
            })?;
            targets.push((n.clone(), src));
        }
    }
    drop(all);

    let runner = SystemRunner::from_env();
    let (mut changed, mut unchanged, mut failed) = (Vec::new(), 0usize, 0usize);
    for (name, src) in &targets {
        let result = SourceRef::parse(src).and_then(|r| r.resolve(&runner));
        match result {
            Ok(value) => {
                if vault.replace_value(name, &value)? {
                    println!("  \x1b[1;32m↻ {}\x1b[0m changed", name);
                    changed.push(name.clone());
                } else {
                    println!("  \x1b[90m· {} unchanged\x1b[0m", name);
                    unchanged += 1;
                }
            }
            Err(e) => {
                eprintln!("  \x1b[1;31m✗ {}\x1b[0m ({}): {:#}", name, display_source(src), e);
                failed += 1;
            }
        }
    }
    if !changed.is_empty() {
        let _ = send_control_request(home, &ControlRequest::ReloadVault).await;
    }
    println!(
        "Refreshed {} secret(s): {} changed, {} unchanged, {} failed.",
        targets.len(),
        changed.len(),
        unchanged,
        failed
    );
    if failed > 0 {
        return Err(anyhow!("{} source(s) could not be read", failed));
    }
    Ok(())
}

fn cmd_list(home: &Path, json_out: bool, stale_only: bool) -> Result<()> {
    let vault = VaultStore::open(home)?;
    let mut secrets = vault.list_secrets()?;
    let now = chrono::Utc::now();
    let rot = rotation::RotationPolicy::load(home);
    let classical = rotation::classical_kx_keys(home);
    let stale = rotation::stale_keys(&secrets, &rot, &classical, now);
    if stale_only {
        secrets.retain(|s| stale.iter().any(|k| k.name == s.name));
    }
    if json_out {
        let safe_items: Vec<serde_json::Value> = secrets
            .iter()
            .map(|s| {
                let st = stale.iter().find(|k| k.name == s.name);
                serde_json::json!({
                    "name": s.name,
                    "provider": s.provider.as_str(),
                    "phantom_token": s.phantom_token,
                    "allowed_hosts": s.allowed_hosts,
                    "created_at": s.created_at,
                    "rotated_at": s.rotated_at,
                    "age_days": s.age_days(now),
                    "stale": st.is_some(),
                    "stale_limit_days": st.map(|k| k.limit_days),
                    "classical_kx": classical.contains(&s.name),
                    "rotate_url": rotation::rotation_url(s.provider.as_str()),
                    "connection": s.connection,
                    "source_kind": s.source.as_deref().and_then(|src| SourceRef::parse(src).ok()).map(|r| r.kind()),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&safe_items)?);
        return Ok(());
    }
    if secrets.is_empty() {
        if stale_only {
            println!(
                "No stale keys (limit {} days; {} days for keys that crossed a classical key exchange).",
                rot.max_age_days, rot.classical_kx_max_age_days
            );
        } else {
            println!(
                "No secrets stored in {}. Run `parole init` or `parole set <NAME>`.",
                home.display()
            );
        }
        return Ok(());
    }
    println!(
        "\x1b[1m{:<26} {:<15} {:<38} {:>5}  PINNED HOSTS\x1b[0m",
        "NAME", "PROVIDER", "PHANTOM TOKEN", "AGE"
    );
    for s in &secrets {
        let age = format!("{}d", s.age_days(now));
        let flag = if stale.iter().any(|k| k.name == s.name) {
            " \x1b[1;33m(stale)\x1b[0m"
        } else {
            ""
        };
        let hosts = if s.connection.is_some() {
            format!("{} password (no proxy: DB connections bypass Parole)", s.connection.as_deref().unwrap_or(""))
        } else {
            format!("{:?}", s.allowed_hosts)
        };
        println!(
            "{:<26} {:<15} \x1b[36m{:<38}\x1b[0m {:>5}{}  {}",
            s.name,
            s.provider.as_str(),
            s.phantom_token,
            age,
            flag,
            hosts
        );
    }
    if !stale.is_empty() {
        println!(
            "\n\x1b[1;33m{} stale key(s)\x1b[0m (older than {} days, or {} days for keys sent over a \
             classical key exchange, which a future quantum computer could decrypt from recorded traffic).\n  \
             {}\n  Then: parole set <NAME>   (or `parole refresh` for keys with a source)",
            stale.len(),
            rot.max_age_days,
            rot.classical_kx_max_age_days,
            rotation::ROTATION_RULE
        );
        for k in &stale {
            println!(
                "    {:<26} {}d > {}d{}  {}",
                k.name,
                k.age_days,
                k.limit_days,
                if k.classical_kx { " (classical kx)" } else { "" },
                k.rotate_url.unwrap_or("")
            );
        }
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
    allow_config_writes: bool,
    allow_keychain: bool,
    allow_clipboard: bool,
    argv: &[String],
) -> Result<()> {
    if argv.is_empty() {
        return Err(anyhow!("missing command to run"));
    }

    let ca = MitmCertificateAuthority::load_or_init(home)?;
    let daemon_info = ensure_daemon_running_locked(home).await?;
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;

    // Files tools outside the sandbox execute: write-denied (unless --allow-config-writes) and
    // hashed before and after the session.
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let project_cfg = cwd.join("parole.toml");
    let policy = ParolePolicyConfig::load_merged(
        home,
        if project_cfg.exists() {
            Some(project_cfg.as_path())
        } else {
            None
        },
    );
    let protected = parole_core::guard::resolve_protected(
        &cwd,
        dirs::home_dir().as_deref(),
        &policy.sandbox,
    );
    let before = parole_core::guard::snapshot(&protected);
    if allow_config_writes && !no_sandbox {
        eprintln!(
            "\x1b[1;33mparole: --allow-config-writes: the agent may write git hooks/config, \
             editor and agent settings, .envrc, virtualenv scripts and shell rc files.\x1b[0m \
             Changes are reported when the session ends."
        );
    }

    let vault = VaultStore::open(home)?;
    let mut secrets = vault.list_secrets()?;
    let mut sandbox_policy = policy.sandbox.clone();
    sandbox_policy.allow_keychain |= allow_keychain;
    sandbox_policy.allow_clipboard |= allow_clipboard;
    if cfg!(target_os = "macos") && !no_sandbox && !sandbox_policy.allow_keychain {
        if let Some(hint) = keychain_login_hint(argv, &secrets) {
            if offer_keychain_login_setup(home, &vault, argv).await? {
                secrets = vault.list_secrets()?;
            } else {
                eprintln!("{hint}");
            }
        }
    }
    let mut prepared = launch::prepare_child(
        home,
        daemon_info.proxy_port,
        &ca.ca_cert_path,
        &ca.ca_bundle_path,
        &secrets,
        no_sandbox,
        allow_localhost,
        if allow_config_writes {
            None
        } else {
            Some(&protected)
        },
        &sandbox_policy,
        argv,
    )?;
    let pid = std::process::id();
    let _ = send_control_request(home, &ControlRequest::SessionStart { pid }).await;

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
        .with_context(|| format!("failed to execute '{}'", argv[0]));
    drop(prepared.bridge.take());
    let _ = send_control_request(home, &ControlRequest::SessionEnd { pid }).await;
    report_config_changes(home, &before, &protected, allow_config_writes).await;
    let status = status?;
    std::process::exit(status.code().unwrap_or(1));
}

/// Agents known to keep their own login in the macOS keychain, which the sandbox hides by
/// default, and the Parole secret that replaces it.
const KEYCHAIN_LOGIN_AGENTS: &[(&str, &[&str], &str)] = &[(
    "claude",
    &["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
    "claude setup-token   # outside the sandbox; prints a long-lived token\n    \
     parole set CLAUDE_CODE_OAUTH_TOKEN --host api.anthropic.com",
)];

/// A warning for agents that will not find their keychain login inside the sandbox, unless a
/// replacement credential is already vaulted.
fn keychain_login_hint(argv: &[String], secrets: &[parole_core::vault::SecretRecord]) -> Option<String> {
    let exe = Path::new(argv.first()?).file_name()?.to_string_lossy().to_string();
    let (_, names, fix) = KEYCHAIN_LOGIN_AGENTS.iter().find(|(n, _, _)| *n == exe)?;
    if secrets.iter().any(|s| names.contains(&s.name.as_str())) {
        return None;
    }
    Some(format!(
        "\x1b[1;33mparole: the sandbox hides your keychains, where {exe} keeps its login.\x1b[0m \
         If it asks you to log in, vault a token instead (the agent then only sees a phantom):\n    \
         {fix}\n  or allow keychain reads: `parole run --allow-keychain -- {exe}` \
         (or `[sandbox] allow_keychain = true` in ~/.parole/parole.toml), which also lets the \
         agent read every other keychain password."
    ))
}

/// On a terminal, offers to replace Claude Code's keychain login with a vaulted long-lived token
/// before the first sandboxed run: runs `claude setup-token` outside the sandbox, reads the token
/// without echo and stores it as `CLAUDE_CODE_OAUTH_TOKEN` pinned to `api.anthropic.com`.
/// Returns true when a token was vaulted.
async fn offer_keychain_login_setup(home: &Path, vault: &VaultStore, argv: &[String]) -> Result<bool> {
    use std::io::IsTerminal;
    let Some(exe) = argv.first() else { return Ok(false) };
    let name = Path::new(exe).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if name != "claude" || !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Ok(false);
    }
    eprintln!(
        "\x1b[1;33mparole: the sandbox hides your keychains, where Claude Code keeps its login.\x1b[0m\n  \
         Parole can vault a long-lived Claude token instead: it runs `claude setup-token` here \
         (outside the sandbox), you paste the token it prints, and Claude Code only ever sees a phantom."
    );
    if !confirm("Set that up now?")? {
        return Ok(false);
    }
    let status = std::process::Command::new(exe)
        .arg("setup-token")
        .status()
        .with_context(|| format!("failed to run '{} setup-token'", exe))?;
    if !status.success() {
        eprintln!("parole: `claude setup-token` did not finish; continuing without a vaulted login.");
        return Ok(false);
    }
    let token = read_hidden_line("Paste the token `claude setup-token` printed (input hidden): ")?;
    let token = Zeroizing::new(token.trim().to_string());
    if !token.starts_with("sk-ant-") {
        eprintln!("parole: that does not look like a Claude token (sk-ant-…); nothing stored.");
        return Ok(false);
    }
    let rec = vault.upsert_secret_with_source(
        "CLAUDE_CODE_OAUTH_TOKEN",
        &token,
        Some(vec!["api.anthropic.com".to_string()]),
        None,
        None,
    )?;
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;
    eprintln!(
        "\x1b[1;32m✓ Stored {}\x1b[0m, pinned to {:?}. Claude Code gets a phantom; Parole adds the real token for api.anthropic.com only.",
        rec.name, rec.allowed_hosts
    );
    Ok(true)
}

/// Reads one line from the terminal with echo turned off (falls back to a plain read when
/// stdin is not a terminal).
fn read_hidden_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let fd = libc::STDIN_FILENO;
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    let is_tty = unsafe { libc::tcgetattr(fd, &mut old) } == 0;
    if is_tty {
        let mut new = old;
        new.c_lflag &= !libc::ECHO;
        new.c_lflag |= libc::ECHONL;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &new) };
    }
    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);
    if is_tty {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
    }
    res?;
    let out = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    zeroize::Zeroize::zeroize(&mut line);
    Ok(out)
}

/// Compares the sandbox-escape files with their state before the session, prints a warning for
/// every change and records each one in the audit log (through the daemon).
async fn report_config_changes(
    home: &Path,
    before: &parole_core::guard::Snapshot,
    protected: &parole_core::guard::ProtectedSet,
    allow_config_writes: bool,
) {
    let after = parole_core::guard::snapshot(protected);
    let changes = parole_core::guard::diff_snapshots(before, &after);
    if changes.is_empty() {
        return;
    }
    eprintln!(
        "\n\x1b[1;41;97m CONFIG CHANGED \x1b[0m \x1b[1;31m{}\x1b[0m",
        parole_core::guard::format_changes(&changes).trim_end()
    );
    for c in changes.iter().take(100) {
        let ev = WiretapEvent {
            timestamp: chrono::Utc::now(),
            verdict: EventVerdict::ConfigChanged,
            method: "SESSION".into(),
            host: "localhost".into(),
            path: c.path.clone(),
            status_code: 0,
            latency_ms: 0,
            secrets_used: Vec::new(),
            sigv4_signed: false,
            response_scrubbed: false,
            reason: format!(
                "Sandbox-escape file {} during a `parole run` session{}; tools outside the sandbox may execute it",
                c.kind.as_str(),
                if allow_config_writes { " (--allow-config-writes)" } else { "" }
            ),
            lease_id: None,
            upstream_kx: None,
            agent: None,
        };
        if send_control_request(home, &ControlRequest::RecordExternalEvent { event: ev })
            .await
            .is_err()
        {
            eprintln!("parole: could not record the change in the audit log (daemon not reachable)");
            break;
        }
    }
}

async fn cmd_tripwire(home: &Path, action: TripwireAction) -> Result<()> {
    match action {
        TripwireAction::Test => {
            ensure_daemon_running_locked(home).await?;
            match send_control_request(home, &ControlRequest::TripwireTest).await? {
                ControlResponse::TripwireFired { webhook, notified } => {
                    println!("\x1b[1;41;97m TRIPWIRE \x1b[0m test alert recorded in the audit log");
                    println!(
                        "  notification: {}",
                        if notified { "shown" } else { "not shown (off, not macOS, or Touch ID test mode)" }
                    );
                    match webhook {
                        Some(u) => println!("  webhook:      POST sent to {}", u),
                        None => println!("  webhook:      none configured ([alerts] webhook_url in {})", home.join("parole.toml").display()),
                    }
                    Ok(())
                }
                ControlResponse::Error { message } => Err(anyhow!(message)),
                other => Err(anyhow!("unexpected response: {:?}", other)),
            }
        }
    }
}

async fn cmd_taint(home: &Path, action: TaintAction) -> Result<()> {
    ensure_daemon_running_locked(home).await?;
    let req = match action {
        TaintAction::Status => ControlRequest::TaintStatus,
        TaintAction::Clear { agent, all } => ControlRequest::TaintClear { agent, all },
    };
    let clearing = matches!(req, ControlRequest::TaintClear { .. });
    match send_control_request(home, &req).await? {
        ControlResponse::Taint { entries } => {
            if clearing {
                println!("\x1b[1;32m✓ taint cleared\x1b[0m");
            }
            if entries.is_empty() {
                println!("No agent is tainted.");
            }
            for e in entries {
                println!(
                    "\x1b[1;33mTAINTED\x1b[0m {} since {} — {}",
                    e.agent.as_deref().map(|a| format!("agent '{}'", a)).unwrap_or_else(|| "local agents".into()),
                    e.since.format("%H:%M:%S"),
                    e.source
                );
            }
            Ok(())
        }
        ControlResponse::Error { message } => Err(anyhow!(message)),
        other => Err(anyhow!("unexpected response: {:?}", other)),
    }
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
        EventVerdict::ApprovalPending => ("PENDING", "\x1b[1;33m"),
        EventVerdict::RemoteApprovalRequested => ("REMOTE?", "\x1b[1;33m"),
        EventVerdict::RemoteApproved => ("REMOTE+", "\x1b[1;35m"),
        EventVerdict::RemoteDenied => ("REMOTE-", "\x1b[1;31m"),
        EventVerdict::BlockedPolicy => ("BLOCKED", "\x1b[1;31m"),
        EventVerdict::BlockedExfil => ("EXFIL! ", "\x1b[1;41;97m"),
        EventVerdict::PqDowngrade => ("PQ-DOWN", "\x1b[1;43;30m"),
        EventVerdict::OauthIssued => ("OAUTH+ ", "\x1b[1;34m"),
        EventVerdict::OauthRefreshed => ("OAUTH~ ", "\x1b[34m"),
        EventVerdict::OauthRevoked => ("OAUTH- ", "\x1b[1;34m"),
        EventVerdict::OauthError => ("OAUTH! ", "\x1b[1;31m"),
        EventVerdict::Tripwire => ("TRIPWIRE", "\x1b[1;41;97m"),
        EventVerdict::ConfigChanged => ("CONFIG!", "\x1b[1;41;97m"),
        EventVerdict::SecretMinted => ("MINTED ", "\x1b[1;35m"),
        EventVerdict::Tainted => ("TAINTED", "\x1b[1;33m"),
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
            if let Some(fp) = &report.ecdsa_p384_fingerprint_sha384 {
                println!(
                    "  ECDSA P-384 key:        {} (on {} entries)",
                    fp, report.ecdsa_p384_entries
                );
            }
            println!("  Security rests on ML-DSA-87; Ed25519 (and P-384) are defence in depth.");
            println!("  Tip hash (SHA-384):     {}", report.tip_hash_sha384);
        }
        AuditAction::EnableP384 => {
            if parole_core::audit::enable_ecdsa_p384(home)? {
                println!(
                    "\x1b[1;32m✓ ECDSA P-384 audit signatures enabled\x1b[0m. New entries carry \
                     ML-DSA-87 + Ed25519 + ECDSA P-384. Restart paroled to start signing: `parole stop` \
                     (it restarts on the next `parole run`)."
                );
            } else {
                println!("ECDSA P-384 audit signatures are already enabled.");
            }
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

#[cfg(test)]
mod init_tests {
    use super::*;

    #[test]
    fn github_owner_is_read_from_https_ssh_and_scp_remotes() {
        for (url, owner) in [
            ("https://github.com/keyheist-victim/app.git\n", Some("keyheist-victim")),
            ("https://x-access-token:abc@github.com/Org-1/repo", Some("Org-1")),
            ("git@github.com:jane.doe/parole.git", Some("jane.doe")),
            ("ssh://git@github.com/acme/tools.git", Some("acme")),
            ("ssh://git@github.com:22/acme/tools.git", Some("acme")),
            ("https://gitlab.com/acme/tools.git", None),
            ("https://github.com.evil.example/acme/x", None),
            ("/srv/repos/x.git", None),
        ] {
            assert_eq!(github_owner_from_remote(url).as_deref(), owner, "{url}");
        }
    }

    #[test]
    fn buckets_and_slack_channels_are_read_from_dotenv_values() {
        let files = vec![(
            PathBuf::from(".env"),
            "S3_BUCKET=victim-bucket\nUPLOADS=s3://media.example-assets/path/x\n\
             AWS_SECRET_ACCESS_KEY=abc\nBUCKET_REGION=us-east-1\nNOT_A_BUCKET=Upper_Case\n\
             SLACK_CHANNEL_ID=C0VICTIM\nSLACK_ALERT_CHANNELS=C0AAA,#alerts\nSLACK_BOT_TOKEN=xoxb-1\n"
                .to_string(),
        )];
        let (b, c) = detect_from_dotenv(&files);
        assert_eq!(b, vec!["victim-bucket", "media.example-assets"]);
        assert_eq!(c, vec!["C0VICTIM", "C0AAA", "#alerts"]);
    }

    #[test]
    fn keychain_hint_only_for_claude_without_a_vaulted_login() {
        let argv = |s: &str| vec![s.to_string(), "-p".to_string()];
        assert!(keychain_login_hint(&argv("/usr/local/bin/claude"), &[]).is_some());
        assert!(keychain_login_hint(&argv("bash"), &[]).is_none());
        let home = check_cmd::tests::temp_dir("kchint");
        let v = VaultStore::open(&home).unwrap();
        v.upsert_secret("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-aaaaaaaaaaaaaaaaaaaa", None, None)
            .unwrap();
        assert!(keychain_login_hint(&argv("claude"), &v.list_secrets().unwrap()).is_none());
    }
}
