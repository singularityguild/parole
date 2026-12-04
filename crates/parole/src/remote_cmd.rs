//! `parole agents …` (remote agent tokens) and `parole docker …` (run a container whose only
//! credentials are phantoms and whose HTTP(S) goes through Parole's authenticated listener).

use crate::daemon_server::{
    ensure_daemon_running_locked, runtime_info_path, send_control_request, DaemonRuntimeInfo,
};
use anyhow::{anyhow, bail, Context, Result};
use parole_core::agents::{
    add_agent, load_agents, load_last_used, remove_agent, verify_agent_token, AgentRecord,
    DEFAULT_REMOTE_PORT,
};
use parole_core::events::{ControlRequest, ControlResponse};
use parole_core::policy::EgressMode;
use parole_core::tls::MitmCertificateAuthority;
use parole_core::vault::{SecretRecord, VaultStore};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where `parole docker` mounts the CA inside the container (and what `parole agents env`
/// tells you to use on a remote machine).
pub const AGENT_CA_DIR: &str = "/etc/parole";
pub const DOCKER_NETWORK: &str = "parole-net";
/// Env var carrying an existing agent's token into `parole agents env` / `parole docker`.
pub const AGENT_TOKEN_ENV: &str = "PAROLE_AGENT_TOKEN";

pub fn parse_egress_mode(mode: &str) -> Result<EgressMode> {
    Ok(match mode.to_ascii_lowercase().as_str() {
        "open" => EgressMode::Open,
        "touchid" | "touchid_unknown" | "ask" => EgressMode::TouchidUnknown,
        "allowlist" | "strict" => EgressMode::Allowlist,
        other => bail!("unknown egress mode '{}' (use: open, touchid, allowlist)", other),
    })
}

fn secrets_arg(secrets: Vec<String>) -> Option<Vec<String>> {
    let v: Vec<String> = secrets
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

async fn reload_daemon(home: &Path) {
    let _ = send_control_request(home, &ControlRequest::ReloadVault).await;
}

pub async fn cmd_agents_add(
    home: &Path,
    name: &str,
    secrets: Vec<String>,
    egress: Option<String>,
) -> Result<()> {
    let egress_mode = egress.as_deref().map(parse_egress_mode).transpose()?;
    let allowed = secrets_arg(secrets);
    if let Some(list) = &allowed {
        let vault = VaultStore::open(home)?;
        let known: Vec<String> = vault.list_secrets()?.into_iter().map(|s| s.name.clone()).collect();
        for s in list {
            if !known.contains(s) {
                eprintln!("\x1b[33m!\x1b[0m secret '{}' is not in the vault (yet)", s);
            }
        }
    }
    let (rec, token) = add_agent(home, name, allowed, egress_mode)?;
    reload_daemon(home).await;
    println!("\x1b[1;32m✓ Created remote agent '{}'\x1b[0m", rec.name);
    println!("  Secrets: {}", describe_secrets(&rec));
    if let Some(m) = rec.egress_mode {
        println!("  Egress:  {} (never looser than the global mode)", m.as_str());
    }
    println!("\n  Token (shown once; Parole stores only its SHA-384 hash):\n\n    {}\n", token);
    println!(
        "  Env block for the agent:\n    {}={} parole agents env {} --host <address the agent uses to reach this machine>",
        AGENT_TOKEN_ENV, "<token>", rec.name
    );
    println!(
        "  The daemon must also listen for it: parole daemon --listen <ip>:{}  (or [remote] listen in {})",
        DEFAULT_REMOTE_PORT,
        home.join("parole.toml").display()
    );
    Ok(())
}

fn describe_secrets(rec: &AgentRecord) -> String {
    match &rec.allowed_secrets {
        None => "all vaulted secrets".into(),
        Some(v) if v.is_empty() => "none".into(),
        Some(v) => v.join(", "),
    }
}

pub fn cmd_agents_list(home: &Path, json: bool) -> Result<()> {
    let agents = load_agents(home)?;
    let last_used = load_last_used(home);
    if json {
        let items: Vec<serde_json::Value> = agents
            .values()
            .map(|a| {
                serde_json::json!({
                    "name": a.name,
                    "created_at": a.created_at,
                    "last_used": last_used.get(&a.name),
                    "allowed_secrets": a.allowed_secrets,
                    "egress_mode": a.egress_mode.map(|m| m.as_str()),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }
    if agents.is_empty() {
        println!("No remote agents. Create one with `parole agents add <name>`.");
        return Ok(());
    }
    println!(
        "\x1b[1m{:<24} {:<20} {:<20} {:<10} SECRETS\x1b[0m",
        "NAME", "CREATED", "LAST USED", "EGRESS"
    );
    for a in agents.values() {
        println!(
            "{:<24} {:<20} {:<20} {:<10} {}",
            a.name,
            a.created_at.format("%Y-%m-%d %H:%M"),
            last_used
                .get(&a.name)
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "never".into()),
            a.egress_mode.map(|m| m.as_str()).unwrap_or("global"),
            describe_secrets(a)
        );
    }
    Ok(())
}

pub async fn cmd_agents_rm(home: &Path, name: &str) -> Result<()> {
    if remove_agent(home, name)? {
        reload_daemon(home).await;
        println!("\x1b[1;32m✓ Removed agent '{}'\x1b[0m (its token no longer works)", name);
    } else {
        println!("Agent '{}' not found.", name);
    }
    Ok(())
}

/// Formats `host` for a URL (brackets IPv6 literals).
fn url_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{}]", host),
        _ => host.to_string(),
    }
}

pub fn remote_proxy_url(agent: &str, token: &str, host: &str, port: u16) -> String {
    format!("http://{}:{}@{}:{}", agent, token, url_host(host), port)
}

/// Environment a remote agent needs: proxy with credentials, CA trust for the common
/// runtimes, and a marker. Phantom values are added separately.
pub fn remote_agent_env(agent: &str, proxy_url: &str, ca_dir: &str) -> Vec<(String, String)> {
    let cert = format!("{}/ca.crt.pem", ca_dir);
    let bundle = format!("{}/ca-bundle.pem", ca_dir);
    let no_proxy = "localhost,127.0.0.1,::1".to_string();
    vec![
        ("HTTPS_PROXY".into(), proxy_url.into()),
        ("HTTP_PROXY".into(), proxy_url.into()),
        ("ALL_PROXY".into(), proxy_url.into()),
        ("https_proxy".into(), proxy_url.into()),
        ("http_proxy".into(), proxy_url.into()),
        ("all_proxy".into(), proxy_url.into()),
        ("NO_PROXY".into(), no_proxy.clone()),
        ("no_proxy".into(), no_proxy),
        ("NODE_EXTRA_CA_CERTS".into(), cert.clone()),
        ("DENO_CERT".into(), cert),
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("AWS_CA_BUNDLE".into(), bundle.clone()),
        ("GIT_SSL_CAINFO".into(), bundle.clone()),
        ("CARGO_HTTP_CAINFO".into(), bundle),
        ("NODE_USE_ENV_PROXY".into(), "1".into()),
        ("PAROLE_ACTIVE".into(), "1".into()),
        ("PAROLE_AGENT".into(), agent.into()),
    ]
}

/// Phantom values for the secrets `rec` may use (never real values).
pub fn permitted_phantoms(rec: &AgentRecord, secrets: &[SecretRecord]) -> Vec<(String, String)> {
    secrets
        .iter()
        .filter(|s| match &rec.allowed_secrets {
            None => true,
            Some(list) => list.iter().any(|n| n == &s.name),
        })
        .map(|s| (s.name.clone(), s.phantom_token.clone()))
        .collect()
}

fn shell_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

fn split_host_port(host: &str) -> (String, Option<u16>) {
    if let Ok(sa) = host.parse::<std::net::SocketAddr>() {
        return (sa.ip().to_string(), Some(sa.port()));
    }
    if host.parse::<IpAddr>().is_ok() {
        return (host.to_string(), None);
    }
    match host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().ok()),
        _ => (host.to_string(), None),
    }
}

fn running_remote_listeners(home: &Path) -> Vec<String> {
    fs::read_to_string(runtime_info_path(home))
        .ok()
        .and_then(|raw| serde_json::from_str::<DaemonRuntimeInfo>(&raw).ok())
        .map(|i| i.remote_listeners)
        .unwrap_or_default()
}

pub fn cmd_agents_env(home: &Path, name: &str, host: Option<String>) -> Result<()> {
    let agents = load_agents(home)?;
    let rec = agents
        .get(name)
        .ok_or_else(|| anyhow!("no agent named '{}' (see `parole agents list`)", name))?;

    let listeners = running_remote_listeners(home);
    let (h, port) = match host {
        Some(h) => {
            let (h, p) = split_host_port(&h);
            let p = p
                .or_else(|| {
                    listeners
                        .first()
                        .and_then(|l| l.parse::<std::net::SocketAddr>().ok())
                        .map(|a| a.port())
                })
                .unwrap_or(DEFAULT_REMOTE_PORT);
            (h, p)
        }
        None => match listeners.first().and_then(|l| l.parse::<std::net::SocketAddr>().ok()) {
            Some(a) if !a.ip().is_unspecified() => (a.ip().to_string(), a.port()),
            _ => bail!(
                "pass --host <address the agent uses to reach this machine> (no specific remote listener is running)"
            ),
        },
    };

    let token = std::env::var(AGENT_TOKEN_ENV).ok().filter(|t| !t.trim().is_empty());
    let token_val = match &token {
        Some(t) => {
            if !verify_agent_token(home, name, t.trim())? {
                bail!("${} does not match agent '{}'", AGENT_TOKEN_ENV, name);
            }
            t.trim().to_string()
        }
        None => format!("${{{}}}", AGENT_TOKEN_ENV),
    };

    let ca = MitmCertificateAuthority::load_or_init(home)?;
    let proxy_url = remote_proxy_url(name, &token_val, &h, port);
    let vault = VaultStore::open(home)?;
    let secrets = vault.list_secrets()?;

    println!("# Parole remote agent '{}' -> proxy {}:{}", name, url_host(&h), port);
    if token.is_none() {
        println!(
            "# The token is not stored; set {} to the token `parole agents add` printed before",
            AGENT_TOKEN_ENV
        );
        println!("# sourcing this, or rerun with {}=<token> to inline it.", AGENT_TOKEN_ENV);
    }
    println!("# Treat these proxy URLs as secrets: they carry the agent token.");
    println!("#");
    println!("# CA: copy these two files from this machine to {} on the agent's machine:", AGENT_CA_DIR);
    println!("#   {}  ->  {}/ca.crt.pem", ca.ca_cert_path.display(), AGENT_CA_DIR);
    println!("#   {}  ->  {}/ca-bundle.pem", ca.ca_bundle_path.display(), AGENT_CA_DIR);
    println!("# (or install ca.crt.pem into the system trust store).");
    for (k, v) in remote_agent_env(name, &proxy_url, AGENT_CA_DIR) {
        if token.is_none() && v.contains(&token_val) {
            // Keep ${PAROLE_AGENT_TOKEN} expandable by the shell.
            println!("export {}=\"{}\"", k, v);
        } else {
            println!("export {}={}", k, shell_quote(&v));
        }
    }
    let phantoms = permitted_phantoms(rec, &secrets);
    if !phantoms.is_empty() {
        println!("# Phantom keys (useless without Parole; swapped for real values only on pinned hosts)");
    }
    for (k, v) in phantoms {
        println!("export {}={}", k, shell_quote(&v));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// parole docker

/// Everything `build_docker_run_args` needs. Pure data so the argv can be unit-tested
/// without a Docker daemon.
#[derive(Debug, Clone)]
pub struct DockerRunSpec {
    pub network: Option<String>,
    /// `--add-host` value, e.g. `host.docker.internal:host-gateway`
    pub add_host: Option<String>,
    pub ca_cert: PathBuf,
    pub ca_bundle: PathBuf,
    /// 0600 file with the proxy env and phantoms (keeps the token out of `ps` and out of the
    /// docker CLI's own environment)
    pub env_file: PathBuf,
    pub image: Option<String>,
    pub user_args: Vec<String>,
}

pub fn build_docker_run_args(spec: &DockerRunSpec) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "run".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
    ];
    if let Some(net) = &spec.network {
        a.push("--network".into());
        a.push(net.clone());
    }
    if let Some(h) = &spec.add_host {
        a.push(format!("--add-host={}", h));
    }
    a.push("-v".into());
    a.push(format!("{}:{}/ca.crt.pem:ro", spec.ca_cert.display(), AGENT_CA_DIR));
    a.push("-v".into());
    a.push(format!("{}:{}/ca-bundle.pem:ro", spec.ca_bundle.display(), AGENT_CA_DIR));
    a.push("--env-file".into());
    a.push(spec.env_file.display().to_string());
    if let Some(img) = &spec.image {
        a.push(img.clone());
    }
    a.extend(spec.user_args.iter().cloned());
    a
}

/// Raw `docker run` arguments (no `--image`) are scanned for flags that would undo the
/// container's restrictions. This guards against mistakes; the user typing the command can
/// always run `docker` directly.
pub fn check_user_docker_args(args: &[String], parole_home: &Path) -> Result<()> {
    const REFUSED: &[&str] = &[
        "--privileged",
        "--network",
        "--net",
        "--cap-add",
        "--security-opt",
        "--pid",
        "--ipc",
        "--userns",
        "--uts",
        "--device",
        "--env-file",
    ];
    let home = parole_home.to_string_lossy().to_string();
    for arg in args {
        let flag = arg.split('=').next().unwrap_or(arg);
        if REFUSED.contains(&flag) {
            bail!(
                "parole docker refuses '{}': it would loosen the container's isolation or replace Parole's settings. \
                 (If this is your container's command, not a docker flag, use --image IMAGE and put the command after it.)",
                flag
            );
        }
        if arg.contains("docker.sock") {
            bail!("parole docker refuses to mount the Docker socket into the container ('{}')", arg);
        }
        if !home.is_empty() && arg.contains(&home) {
            bail!("parole docker refuses to mount Parole's home ({}) into the container", home);
        }
    }
    Ok(())
}

/// How the container reaches the proxy, and how much egress is locked down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPlan {
    /// Address paroled binds the remote listener to (port 0 = pick)
    pub listen_ip: String,
    pub network: Option<String>,
    pub add_host: Option<String>,
    /// True only when the container's network has no route out except paroled
    pub egress_locked: bool,
}

/// `linux_gateway`: the host-side gateway IP of the network the container will join
/// (`parole-net` when locking down, `bridge` otherwise). Docker Desktop (macOS/Windows)
/// forwards `host.docker.internal` to the host's loopback instead.
pub fn plan_network(is_linux: bool, lockdown: bool, linux_gateway: Option<&str>) -> Result<NetworkPlan> {
    if is_linux {
        let gw = linux_gateway
            .ok_or_else(|| anyhow!("could not find the Docker network's gateway address"))?;
        if lockdown {
            Ok(NetworkPlan {
                listen_ip: gw.to_string(),
                network: Some(DOCKER_NETWORK.to_string()),
                add_host: Some(format!("host.docker.internal:{}", gw)),
                egress_locked: true,
            })
        } else {
            Ok(NetworkPlan {
                listen_ip: gw.to_string(),
                network: None,
                add_host: Some("host.docker.internal:host-gateway".into()),
                egress_locked: false,
            })
        }
    } else {
        Ok(NetworkPlan {
            listen_ip: "127.0.0.1".into(),
            network: None,
            add_host: None,
            egress_locked: false,
        })
    }
}

fn docker_output(args: &[&str]) -> Result<String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .context("cannot run `docker` (is Docker installed and on PATH?)")?;
    if !out.status.success() {
        bail!(
            "docker {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn network_gateway(name: &str) -> Result<String> {
    let raw = docker_output(&[
        "network",
        "inspect",
        "-f",
        "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
        name,
    ])?;
    raw.split_whitespace()
        .find(|g| g.parse::<std::net::Ipv4Addr>().is_ok())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow!("Docker network '{}' has no IPv4 gateway", name))
}

fn ensure_internal_network() -> Result<String> {
    match docker_output(&["network", "inspect", "-f", "{{.Internal}}", DOCKER_NETWORK]) {
        Ok(internal) => {
            if internal.trim() != "true" {
                bail!(
                    "Docker network '{}' exists but is not --internal, so it would not block direct egress. \
                     Remove it (docker network rm {}) and rerun.",
                    DOCKER_NETWORK,
                    DOCKER_NETWORK
                );
            }
        }
        Err(_) => {
            docker_output(&["network", "create", "--internal", DOCKER_NETWORK])?;
        }
    }
    network_gateway(DOCKER_NETWORK)
}

struct EphemeralAgent {
    home: PathBuf,
    name: String,
}

impl Drop for EphemeralAgent {
    fn drop(&mut self) {
        let _ = remove_agent(&self.home, &self.name);
        reload_daemon_blocking(&self.home);
    }
}

/// Synchronous reload, for drop paths (the token must stop working as soon as the agent is
/// removed, not at the daemon's next reload).
fn reload_daemon_blocking(home: &Path) {
    #[cfg(unix)]
    {
        use std::io::{BufRead, BufReader, Write};
        let sock = crate::daemon_server::control_sock_path(home);
        if let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) {
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            if let Ok(line) = serde_json::to_string(&ControlRequest::ReloadVault) {
                let _ = s.write_all(format!("{}\n", line).as_bytes());
                let mut resp = String::new();
                let _ = BufReader::new(&s).read_line(&mut resp);
            }
        }
    }
}

pub struct DockerOpts {
    pub agent: Option<String>,
    pub image: Option<String>,
    pub secrets: Vec<String>,
    pub egress: Option<String>,
    pub no_lockdown: bool,
    pub port: u16,
    pub args: Vec<String>,
}

pub async fn cmd_docker(home: &Path, opts: DockerOpts) -> Result<()> {
    if opts.image.is_none() {
        if opts.args.is_empty() {
            bail!("usage: parole docker [--image IMAGE] [--] <docker run args | command>");
        }
        check_user_docker_args(&opts.args, home)?;
    }
    if opts.agent.is_some() && (!opts.secrets.is_empty() || opts.egress.is_some()) {
        bail!("--secrets/--egress apply to the temporary agent; for --agent, set them with `parole agents add`");
    }

    let ca = MitmCertificateAuthority::load_or_init(home)?;
    let _daemon = ensure_daemon_running_locked(home).await?;
    reload_daemon(home).await;

    // Agent identity: an existing agent (token from $PAROLE_AGENT_TOKEN) or a temporary one
    // that lives as long as this command.
    let mut _ephemeral: Option<EphemeralAgent> = None;
    let (agent_name, token) = match &opts.agent {
        Some(name) => {
            let token = std::env::var(AGENT_TOKEN_ENV)
                .ok()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    anyhow!(
                        "--agent {} needs its token in ${} (it is only shown when the agent is created)",
                        name,
                        AGENT_TOKEN_ENV
                    )
                })?;
            if !verify_agent_token(home, name, &token)? {
                bail!("${} does not match agent '{}'", AGENT_TOKEN_ENV, name);
            }
            (name.clone(), token)
        }
        None => {
            let egress_mode = opts.egress.as_deref().map(parse_egress_mode).transpose()?;
            let name = format!("docker-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
            let (_, token) = add_agent(home, &name, secrets_arg(opts.secrets.clone()), egress_mode)?;
            _ephemeral = Some(EphemeralAgent {
                home: home.to_path_buf(),
                name: name.clone(),
            });
            reload_daemon(home).await;
            (name, token)
        }
    };
    let agents = load_agents(home)?;
    let rec = agents
        .get(&agent_name)
        .ok_or_else(|| anyhow!("agent '{}' vanished", agent_name))?
        .clone();

    let is_linux = cfg!(target_os = "linux");
    let lockdown = is_linux && !opts.no_lockdown;
    let gateway = if is_linux {
        Some(if lockdown {
            ensure_internal_network()?
        } else {
            network_gateway("bridge")?
        })
    } else {
        None
    };
    let plan = plan_network(is_linux, lockdown, gateway.as_deref())?;

    let listen = format!("{}:{}", plan.listen_ip, opts.port);
    let bound = match send_control_request(
        home,
        &ControlRequest::EnsureRemoteListener {
            listen: listen.clone(),
        },
    )
    .await?
    {
        ControlResponse::RemoteListener { addr } => addr,
        ControlResponse::Error { message } => {
            if lockdown {
                bail!(
                    "{}\nCould not bind Parole's listener on the '{}' gateway. Some Docker versions give internal \
                     networks no host-side address. Rerun with --no-lockdown to use the default bridge \
                     (direct egress is then NOT blocked).",
                    message,
                    DOCKER_NETWORK
                );
            }
            bail!("{}", message)
        }
        other => bail!("unexpected daemon response: {:?}", other),
    };
    let port = bound
        .parse::<std::net::SocketAddr>()
        .map(|a| a.port())
        .unwrap_or(opts.port);

    let proxy_url = remote_proxy_url(&agent_name, &token, "host.docker.internal", port);
    let vault = VaultStore::open(home)?;
    let mut env = remote_agent_env(&agent_name, &proxy_url, AGENT_CA_DIR);
    env.extend(permitted_phantoms(&rec, &vault.list_secrets()?));

    let run_dir = home.join("run");
    fs::create_dir_all(&run_dir)?;
    let env_file = run_dir.join(format!("docker-env-{}", uuid::Uuid::new_v4().simple()));
    write_env_file(&env_file, &env)?;
    let _env_guard = RemoveOnDrop(env_file.clone());

    let spec = DockerRunSpec {
        network: plan.network.clone(),
        add_host: plan.add_host.clone(),
        ca_cert: ca.ca_cert_path.clone(),
        ca_bundle: ca.ca_bundle_path.clone(),
        env_file,
        image: opts.image.clone(),
        user_args: opts.args.clone(),
    };
    let argv = build_docker_run_args(&spec);

    print_enforcement_summary(&agent_name, &bound, &plan, _ephemeral.is_some(), &opts.args);

    // Ctrl-C belongs to docker (which forwards it to the container); parole stays alive to
    // remove the temporary agent and env file afterwards.
    let mut cmd = Command::new("docker");
    cmd.args(&argv);
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let status = cmd.status().context("failed to run docker")?;
    drop(_env_guard);
    drop(_ephemeral);
    std::process::exit(status.code().unwrap_or(1));
}

struct RemoveOnDrop(PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn write_env_file(path: &Path, env: &[(String, String)]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    use std::io::Write;
    for (k, v) in env {
        if v.contains('\n') {
            bail!("environment value for {} contains a newline", k);
        }
        writeln!(f, "{}={}", k, v)?;
    }
    Ok(())
}

fn print_enforcement_summary(
    agent: &str,
    listener: &str,
    plan: &NetworkPlan,
    ephemeral: bool,
    user_args: &[String],
) {
    eprintln!(
        "\x1b[1;36mparole docker\x1b[0m agent '{}'{} via authenticated listener {}",
        agent,
        if ephemeral { " (temporary, removed on exit)" } else { "" },
        listener
    );
    eprintln!("  enforced:  phantom keys only in the container; real keys injected by paroled on pinned hosts");
    eprintln!("             Proxy-Authorization on every request; per-agent secrets/egress; audit names the agent");
    eprintln!("             --cap-drop ALL, no-new-privileges; CA mounted read-only");
    if plan.egress_locked {
        eprintln!(
            "             network '{}' is --internal: no direct route out; HTTP(S) leaves only through paroled",
            DOCKER_NETWORK
        );
        eprintln!(
            "  \x1b[33mnot enforced:\x1b[0m the container can still reach the host's address on '{}' (any host \
             service listening there or on 0.0.0.0) and other containers on '{}'",
            DOCKER_NETWORK, DOCKER_NETWORK
        );
    } else {
        eprintln!(
            "  \x1b[1;33mWARNING: direct egress is NOT blocked.\x1b[0m Programs that ignore HTTPS_PROXY reach the \
             internet directly (without Parole's policy, but also without any real key)."
        );
        if cfg!(target_os = "linux") {
            eprintln!("  (--no-lockdown given; drop it to use the --internal '{}' network)", DOCKER_NETWORK);
        } else {
            eprintln!(
                "  Docker Desktop: host.docker.internal reaches every service on this Mac's loopback, including \
                 Parole's unauthenticated local proxy port. A container that knows a phantom can use it there \
                 without agent restrictions. Lockdown needs a Linux Docker host."
            );
        }
    }
    if ephemeral && user_args.iter().any(|a| a == "-d" || a == "--detach") {
        eprintln!(
            "  \x1b[33mnote:\x1b[0m with --detach the temporary agent is removed when docker returns; use --agent for long-running containers"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(image: Option<&str>, args: &[&str]) -> DockerRunSpec {
        DockerRunSpec {
            network: Some(DOCKER_NETWORK.into()),
            add_host: Some("host.docker.internal:172.30.0.1".into()),
            ca_cert: PathBuf::from("/h/.parole/ca.crt.pem"),
            ca_bundle: PathBuf::from("/h/.parole/ca-bundle.pem"),
            env_file: PathBuf::from("/h/.parole/run/docker-env-x"),
            image: image.map(|s| s.to_string()),
            user_args: args.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn docker_argv_hardens_and_never_carries_the_token() {
        let a = build_docker_run_args(&spec(Some("node:22"), &["npm", "test"]));
        let joined = a.join(" ");
        assert_eq!(a[0], "run");
        assert!(joined.contains("--cap-drop ALL"));
        assert!(joined.contains("--security-opt no-new-privileges"));
        assert!(joined.contains("--network parole-net"));
        assert!(joined.contains("--add-host=host.docker.internal:172.30.0.1"));
        assert!(joined.contains("-v /h/.parole/ca.crt.pem:/etc/parole/ca.crt.pem:ro"));
        assert!(joined.contains("-v /h/.parole/ca-bundle.pem:/etc/parole/ca-bundle.pem:ro"));
        assert!(joined.contains("--env-file /h/.parole/run/docker-env-x"));
        // Image, then the command, after every Parole flag.
        let img = a.iter().position(|x| x == "node:22").unwrap();
        assert_eq!(&a[img + 1..], &["npm".to_string(), "test".to_string()]);
        assert!(a[..img].iter().all(|x| !x.contains("pagt_")));
        assert!(!joined.contains("vault"));
    }

    #[test]
    fn docker_argv_without_image_appends_raw_args() {
        let a = build_docker_run_args(&spec(None, &["--rm", "-it", "alpine", "sh"]));
        assert_eq!(&a[a.len() - 4..], &["--rm", "-it", "alpine", "sh"]);
        let env_idx = a.iter().position(|x| x == "--env-file").unwrap();
        assert!(env_idx < a.len() - 4);
    }

    #[test]
    fn user_args_cannot_undo_isolation() {
        let home = Path::new("/h/.parole");
        let ok: Vec<String> = ["--rm", "-it", "-v", "/src:/work", "alpine", "sh"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(check_user_docker_args(&ok, home).is_ok());
        for bad in [
            vec!["--privileged", "alpine"],
            vec!["--network=host", "alpine"],
            vec!["--net", "host", "alpine"],
            vec!["--cap-add", "NET_ADMIN", "alpine"],
            vec!["--security-opt", "seccomp=unconfined", "alpine"],
            vec!["--pid=host", "alpine"],
            vec!["-v", "/var/run/docker.sock:/var/run/docker.sock", "alpine"],
            vec!["-v", "/h/.parole:/p", "alpine"],
            vec!["--env-file", "/tmp/x", "alpine"],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(check_user_docker_args(&v, home).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn network_plans_are_honest_about_lockdown() {
        let locked = plan_network(true, true, Some("172.30.0.1")).unwrap();
        assert!(locked.egress_locked);
        assert_eq!(locked.listen_ip, "172.30.0.1");
        assert_eq!(locked.network.as_deref(), Some(DOCKER_NETWORK));
        assert_eq!(locked.add_host.as_deref(), Some("host.docker.internal:172.30.0.1"));

        let open = plan_network(true, false, Some("172.17.0.1")).unwrap();
        assert!(!open.egress_locked);
        assert_eq!(open.network, None);
        assert_eq!(open.add_host.as_deref(), Some("host.docker.internal:host-gateway"));

        let desktop = plan_network(false, true, None).unwrap();
        assert!(!desktop.egress_locked);
        assert_eq!(desktop.listen_ip, "127.0.0.1");
        assert_eq!(desktop.add_host, None);

        assert!(plan_network(true, true, None).is_err());
    }

    #[test]
    fn proxy_env_carries_credentials_and_ca_paths() {
        let url = remote_proxy_url("ci", "pagt_abc", "host.docker.internal", 47111);
        assert_eq!(url, "http://ci:pagt_abc@host.docker.internal:47111");
        assert_eq!(remote_proxy_url("ci", "t", "fd00::1", 1), "http://ci:t@[fd00::1]:1");
        let env = remote_agent_env("ci", &url, AGENT_CA_DIR);
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("HTTPS_PROXY").as_deref(), Some(url.as_str()));
        assert_eq!(get("HTTP_PROXY").as_deref(), Some(url.as_str()));
        assert_eq!(get("NO_PROXY").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(get("SSL_CERT_FILE").as_deref(), Some("/etc/parole/ca-bundle.pem"));
        assert_eq!(get("REQUESTS_CA_BUNDLE").as_deref(), Some("/etc/parole/ca-bundle.pem"));
        assert_eq!(get("NODE_EXTRA_CA_CERTS").as_deref(), Some("/etc/parole/ca.crt.pem"));
        assert_eq!(get("PAROLE_AGENT").as_deref(), Some("ci"));
    }

    #[test]
    fn split_host_port_handles_forms() {
        assert_eq!(split_host_port("10.0.0.2"), ("10.0.0.2".into(), None));
        assert_eq!(split_host_port("10.0.0.2:9000"), ("10.0.0.2".into(), Some(9000)));
        assert_eq!(split_host_port("box.lan:9"), ("box.lan".into(), Some(9)));
        assert_eq!(split_host_port("fd00::1"), ("fd00::1".into(), None));
        assert_eq!(split_host_port("[fd00::1]:5"), ("fd00::1".into(), Some(5)));
    }
}
