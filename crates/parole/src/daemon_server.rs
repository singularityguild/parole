use anyhow::{anyhow, Context, Result};
use parole_core::events::{ControlRequest, ControlResponse};
use parole_core::policy::ParolePolicyConfig;
use parole_core::pqc::CNSA2_SUITE_ID;
use parole_core::proxy::{serve_proxy_listener, serve_remote_proxy_listener, BrokerState};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode};
use parole_core::vault::VaultStore;
use serde::{Deserialize, Serialize};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonRuntimeInfo {
    pub pid: u32,
    pub proxy_port: u16,
    pub control_sock: PathBuf,
    /// Authenticated remote listeners (`--listen`, `parole docker`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_listeners: Vec<String>,
}

type RemoteListeners = Arc<Mutex<Vec<SocketAddr>>>;

/// Parses `ip:port` for a remote listener. The port must be explicit.
pub fn parse_listen_addr(listen: &str) -> Result<SocketAddr> {
    listen.trim().parse::<SocketAddr>().with_context(|| {
        format!(
            "invalid --listen address '{}': use ip:port, e.g. 172.17.0.1:{}",
            listen,
            parole_core::agents::DEFAULT_REMOTE_PORT
        )
    })
}

/// Binds an authenticated remote listener (or reuses one already on `addr`). Refuses when no
/// agent token exists, so a network listener can never run unauthenticated.
async fn start_remote_listener(
    state: &Arc<BrokerState>,
    addr: SocketAddr,
    shutdown_tx: &broadcast::Sender<()>,
    remotes: &RemoteListeners,
) -> Result<SocketAddr> {
    let existing = {
        let guard = remotes.lock().unwrap();
        guard
            .iter()
            .find(|a| **a == addr || (addr.port() == 0 && a.ip() == addr.ip()))
            .copied()
    };
    if let Some(existing) = existing {
        return Ok(existing);
    }
    state.agents.reload();
    if state.agents.is_empty() {
        anyhow::bail!(
            "refusing to start a remote listener on {} without agent tokens; create one with `parole agents add <name>`",
            addr
        );
    }
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind remote listener on {}", addr))?;
    let bound = listener.local_addr()?;
    if bound.ip().is_unspecified() {
        warn!(
            "remote listener on {} accepts connections on EVERY interface; only agent tokens protect it",
            bound
        );
    }
    info!(
        "paroled remote listener on {} (Proxy-Authorization required, {} agent(s))",
        bound,
        state.agents.len()
    );
    remotes.lock().unwrap().push(bound);
    let st = state.clone();
    let rx = shutdown_tx.subscribe();
    let remotes_c = remotes.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_remote_proxy_listener(listener, st, rx).await {
            warn!("remote listener {} stopped: {:#}", bound, e);
        }
        remotes_c.lock().unwrap().retain(|a| *a != bound);
    });
    Ok(bound)
}

fn write_runtime_info(parole_home: &Path, info: &DaemonRuntimeInfo) -> Result<()> {
    fs::write(runtime_info_path(parole_home), serde_json::to_string_pretty(info)?)?;
    Ok(())
}

pub fn runtime_info_path(parole_home: &Path) -> PathBuf {
    parole_home.join("run").join("daemon.json")
}

pub fn control_sock_path(parole_home: &Path) -> PathBuf {
    parole_home.join("run").join("control.sock")
}

/// macOS limits Unix socket paths to 104 bytes (Linux: 108). Past that, `bind` fails inside the
/// detached daemon and the client used to just time out, so check up front with a clear message.
pub fn check_control_sock_path(parole_home: &Path) -> Result<()> {
    const MAX_SUN_PATH: usize = if cfg!(target_os = "macos") { 103 } else { 107 };
    let p = control_sock_path(parole_home);
    let len = p.as_os_str().len();
    if len > MAX_SUN_PATH {
        anyhow::bail!(
            "parole home path is too long for a Unix socket ({} bytes, limit {}): {}\n\
             Use a shorter --home / PAROLE_HOME.",
            len,
            MAX_SUN_PATH,
            p.display()
        );
    }
    Ok(())
}

pub async fn run_daemon(
    parole_home: PathBuf,
    port: u16,
    project_config: Option<PathBuf>,
    touchid_mode: TouchIdMode,
    listen: Option<String>,
) -> Result<()> {
    check_control_sock_path(&parole_home)?;
    let run_dir = parole_home.join("run");
    fs::create_dir_all(&run_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;

    let sock_path = control_sock_path(&parole_home);
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }

    let vault = VaultStore::open(&parole_home)?;
    let secrets = vault.list_secrets()?;
    let ca = MitmCertificateAuthority::load_or_init(&parole_home)?;
    let policy = ParolePolicyConfig::load_merged(&parole_home, project_config.as_deref());
    let touchid = TouchIdGate::new(touchid_mode).with_home(parole_home.clone());
    // `--listen` wins over the global `[remote] listen` key (never a project policy).
    let listen_addr = match listen.or_else(|| policy.remote.listen.clone()) {
        Some(l) => Some(parse_listen_addr(&l)?),
        None => None,
    };

    let state = Arc::new(BrokerState::new(
        parole_home.clone(),
        ca,
        secrets,
        policy,
        touchid,
        Vec::new(),
    )?);
    // The remote approver's request and outcome go in the signed audit log.
    {
        let st = state.clone();
        state.touchid.set_audit_sink(Arc::new(move |ev| st.emit(ev)));
    }

    // The default port may be held by another parole home's daemon (or anything else): fall
    // back to a free port. Clients read the real port from runtime info, and the sandbox
    // profile is generated from it.
    let tcp_listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && port != 0 => {
            warn!("port {} in use; using a free port instead", port);
            TcpListener::bind(("127.0.0.1", 0))
                .await
                .context("failed to bind proxy listener on a free port")?
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to bind proxy listener on 127.0.0.1:{}", port))
        }
    };
    let actual_port = tcp_listener.local_addr()?.port();

    let unix_listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind control socket {}", sock_path.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);
    let remotes: RemoteListeners = Arc::new(Mutex::new(Vec::new()));
    if let Some(addr) = listen_addr {
        start_remote_listener(&state, addr, &shutdown_tx, &remotes).await?;
    }

    let info = DaemonRuntimeInfo {
        pid: std::process::id(),
        proxy_port: actual_port,
        control_sock: sock_path.clone(),
        remote_listeners: remotes.lock().unwrap().iter().map(|a| a.to_string()).collect(),
    };
    write_runtime_info(&parole_home, &info)?;

    info!(
        "paroled listening on 127.0.0.1:{} (suite: {}, secrets: {})",
        actual_port,
        CNSA2_SUITE_ID,
        state.secrets.read().len()
    );

    let ctrl_state = state.clone();
    let ctrl_shutdown_tx = shutdown_tx.clone();
    let project_cfg_clone = project_config.clone();
    let ctrl_remotes = remotes.clone();
    let ctrl_info = info.clone();
    let ctrl_handle = tokio::spawn(async move {
        let mut rx = ctrl_shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = rx.recv() => break,
                acc = unix_listener.accept() => {
                    match acc {
                        Ok((stream, _)) => {
                            let st = ctrl_state.clone();
                            let stx = ctrl_shutdown_tx.clone();
                            let pcfg = project_cfg_clone.clone();
                            let rem = ctrl_remotes.clone();
                            let inf = ctrl_info.clone();
                            tokio::spawn(async move {
                                let _ = handle_control_client(stream, actual_port, st, stx, pcfg, rem, inf).await;
                            });
                        }
                        Err(e) => warn!("control socket accept error: {}", e),
                    }
                }
            }
        }
    });

    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = sig_tx.send(());
        }
    });

    serve_proxy_listener(tcp_listener, state, shutdown_rx).await?;
    let _ = ctrl_handle.await;

    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(runtime_info_path(&parole_home));
    Ok(())
}

async fn handle_control_client(
    stream: UnixStream,
    proxy_port: u16,
    state: Arc<BrokerState>,
    shutdown_tx: broadcast::Sender<()>,
    project_config: Option<PathBuf>,
    remotes: RemoteListeners,
    base_info: DaemonRuntimeInfo,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        let req: ControlRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = ControlResponse::Error {
                    message: format!("invalid request: {}", e),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
                continue;
            }
        };

        match req {
            ControlRequest::Ping => {
                let egress_mode = state.policy.read().egress.mode;
                let resp = ControlResponse::Pong {
                    pid: std::process::id(),
                    proxy_addr: format!("127.0.0.1:{}", proxy_port),
                    secrets_loaded: state.secrets.read().len(),
                    active_leases: state.leases.list_active().len(),
                    crypto_suite: CNSA2_SUITE_ID.to_string(),
                    egress_mode,
                    remote_listeners: remotes
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|a| a.to_string())
                        .collect(),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::OauthRefresh { name } => {
                let resp = match parole_core::oauth::ensure_fresh(&state, &name, true).await {
                    Ok(_) => ControlResponse::Ok,
                    Err(e) => ControlResponse::Error {
                        message: e.to_string(),
                    },
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::SetEgressMode { mode } => {
                {
                    let mut pol = state.policy.write();
                    pol.egress.mode = mode;
                    persist_global_policy(&state.parole_home, &pol);
                }
                let resp = ControlResponse::Ok;
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::AllowHost { host } => {
                let clean = host.split(':').next().unwrap_or(&host).trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    let mut pol = state.policy.write();
                    pol.egress.blocked_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                    if !pol.egress.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                        pol.egress.allowed_hosts.push(clean);
                    }
                    persist_global_policy(&state.parole_home, &pol);
                }
                let resp = ControlResponse::Ok;
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::BlockHost { host } => {
                let clean = host.split(':').next().unwrap_or(&host).trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    let mut pol = state.policy.write();
                    pol.egress.allowed_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                    if !pol.egress.blocked_hosts.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                        pol.egress.blocked_hosts.push(clean);
                    }
                    persist_global_policy(&state.parole_home, &pol);
                }
                let resp = ControlResponse::Ok;
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::ListApprovals => {
                let resp = ControlResponse::Approvals {
                    approvals: state.touchid.pending(None),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::RetryApproval { id } => {
                let pol = state.policy.read().clone();
                let resp = match state.touchid.reprompt(&id, pol.lease_ttl_secs, &pol.approval) {
                    Some(p) => ControlResponse::Approvals { approvals: vec![p] },
                    None => ControlResponse::Error {
                        message: format!("no pending approval {} (used by a retry, or expired)", id),
                    },
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::ListLeases => {
                let resp = ControlResponse::Leases {
                    leases: state.leases.list_active(),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::RevokeLease { id } => {
                let hit = state.leases.revoke(&id);
                let resp = ControlResponse::Revoked {
                    count: if hit { 1 } else { 0 },
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::RevokeAllLeases => {
                let count = state.leases.revoke_all();
                let resp = ControlResponse::Revoked { count };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::ReloadVault => {
                let resp = match state.reload_from_disk(project_config.as_deref()) {
                    Ok(n) => ControlResponse::Reloaded { secrets_loaded: n },
                    Err(e) => ControlResponse::Error {
                        message: e.to_string(),
                    },
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::RecordExternalEvent { event } => {
                state.emit(event);
                let resp = ControlResponse::Ok;
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::EvaluateMcpToolCall {
                server_label,
                tool_name,
                arguments,
            } => {
                let started = std::time::Instant::now();
                let pol = state.policy.read().clone();
                let verdict =
                    parole_core::mcp::evaluate_mcp_tool_call(&pol, &tool_name, &arguments);
                let host = format!("mcp://{}", server_label);
                let path = format!("/tools/{}", tool_name);

                let resp = match verdict {
                    parole_core::policy::PolicyVerdict::Allow { reason } => {
                        state.emit(parole_core::events::WiretapEvent {
                            timestamp: chrono::Utc::now(),
                            verdict: parole_core::events::EventVerdict::Allowed,
                            method: "MCP".into(),
                            host,
                            path,
                            status_code: 200,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used: Vec::new(),
                            sigv4_signed: false,
                            response_scrubbed: false,
                            reason: reason.clone(),
                            lease_id: None,
                            upstream_kx: None,
                            agent: None,
                        });
                        ControlResponse::McpVerdict {
                            allowed: true,
                            code_tag: String::new(),
                            reason,
                        }
                    }
                    parole_core::policy::PolicyVerdict::Deny { reason } => {
                        state.emit(parole_core::events::WiretapEvent {
                            timestamp: chrono::Utc::now(),
                            verdict: parole_core::events::EventVerdict::BlockedPolicy,
                            method: "MCP".into(),
                            host,
                            path,
                            status_code: 403,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used: Vec::new(),
                            sigv4_signed: false,
                            response_scrubbed: false,
                            reason: reason.clone(),
                            lease_id: None,
                            upstream_kx: None,
                            agent: None,
                        });
                        ControlResponse::McpVerdict {
                            allowed: false,
                            code_tag: "parole_mcp_policy_denied".into(),
                            reason,
                        }
                    }
                    parole_core::policy::PolicyVerdict::RequireTouchId {
                        scope_key,
                        human_prompt,
                        reason,
                    } => {
                        if let Some(existing) = state.leases.find_active(&scope_key) {
                            let msg = format!("Covered by active MCP lease #{}", existing.id);
                            state.emit(parole_core::events::WiretapEvent {
                                timestamp: chrono::Utc::now(),
                                verdict: parole_core::events::EventVerdict::AllowedLease,
                                method: "MCP".into(),
                                host,
                                path,
                                status_code: 200,
                                latency_ms: started.elapsed().as_millis() as u64,
                                secrets_used: Vec::new(),
                                sigv4_signed: false,
                                response_scrubbed: false,
                                reason: msg.clone(),
                                lease_id: Some(existing.id),
                                upstream_kx: None,
                                agent: None,
                            });
                            ControlResponse::McpVerdict {
                                allowed: true,
                                code_tag: String::new(),
                                reason: msg,
                            }
                        } else {
                            match state
                                .touchid
                                .prompt_for_scope(
                                    &scope_key,
                                    &human_prompt,
                                    pol.lease_ttl_secs,
                                    &state.leases,
                                    &pol.approval,
                                )
                                .await
                            {
                                parole_core::touchid::ScopedApproval::Pending(p) => {
                                    state.emit(parole_core::events::WiretapEvent {
                                        timestamp: chrono::Utc::now(),
                                        verdict: parole_core::events::EventVerdict::ApprovalPending,
                                        method: "MCP".into(),
                                        host,
                                        path,
                                        status_code: 423,
                                        latency_ms: started.elapsed().as_millis() as u64,
                                        secrets_used: Vec::new(),
                                        sigv4_signed: false,
                                        response_scrubbed: false,
                                        reason: format!("Approval pending ({}): {}", p.id, reason),
                                        lease_id: None,
                                        upstream_kx: None,
                                        agent: None,
                                    });
                                    ControlResponse::McpVerdict {
                                        allowed: false,
                                        code_tag: "parole_approval_pending".into(),
                                        reason: p.agent_message(),
                                    }
                                }
                                parole_core::touchid::ScopedApproval::Existing(l)
                                | parole_core::touchid::ScopedApproval::Granted(l) => {
                                    let msg = format!("Approved via TouchID (lease #{})", l.id);
                                    state.emit(parole_core::events::WiretapEvent {
                                        timestamp: chrono::Utc::now(),
                                        verdict: parole_core::events::EventVerdict::ApprovedTouchId,
                                        method: "MCP".into(),
                                        host,
                                        path,
                                        status_code: 200,
                                        latency_ms: started.elapsed().as_millis() as u64,
                                        secrets_used: Vec::new(),
                                        sigv4_signed: false,
                                        response_scrubbed: false,
                                        reason: msg.clone(),
                                        lease_id: Some(l.id),
                                        upstream_kx: None,
                                        agent: None,
                                    });
                                    ControlResponse::McpVerdict {
                                        allowed: true,
                                        code_tag: String::new(),
                                        reason: msg,
                                    }
                                }
                                parole_core::touchid::ScopedApproval::Denied
                                | parole_core::touchid::ScopedApproval::Unavailable => {
                                    state.emit(parole_core::events::WiretapEvent {
                                        timestamp: chrono::Utc::now(),
                                        verdict: parole_core::events::EventVerdict::DeniedTouchId,
                                        method: "MCP".into(),
                                        host,
                                        path,
                                        status_code: 403,
                                        latency_ms: started.elapsed().as_millis() as u64,
                                        secrets_used: Vec::new(),
                                        sigv4_signed: false,
                                        response_scrubbed: false,
                                        reason: reason.clone(),
                                        lease_id: None,
                                        upstream_kx: None,
                                        agent: None,
                                    });
                                    ControlResponse::McpVerdict {
                                        allowed: false,
                                        code_tag: "parole_mcp_touchid_denied".into(),
                                        reason,
                                    }
                                }
                            }
                        }
                    }
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::EnsureRemoteListener { listen } => {
                let resp = match parse_listen_addr(&listen) {
                    Err(e) => ControlResponse::Error {
                        message: format!("{:#}", e),
                    },
                    Ok(addr) => match start_remote_listener(&state, addr, &shutdown_tx, &remotes)
                        .await
                    {
                        Ok(bound) => {
                            let mut info = base_info.clone();
                            info.remote_listeners =
                                remotes.lock().unwrap().iter().map(|a| a.to_string()).collect();
                            let _ = write_runtime_info(&state.parole_home, &info);
                            ControlResponse::RemoteListener {
                                addr: bound.to_string(),
                            }
                        }
                        Err(e) => ControlResponse::Error {
                            message: format!("{:#}", e),
                        },
                    },
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::TripwireTest => {
                let (webhook, notified) = state.fire_test_tripwire();
                let resp = ControlResponse::TripwireFired { webhook, notified };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::SessionStart { pid } => {
                state.taint.session_start(pid);
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&ControlResponse::Ok)?).as_bytes())
                    .await?;
            }
            ControlRequest::SessionEnd { pid } => {
                if state.taint.session_end(pid) {
                    info!("last parole run session ended; local taint cleared");
                }
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&ControlResponse::Ok)?).as_bytes())
                    .await?;
            }
            ControlRequest::TaintClear { agent, all } => {
                if all {
                    state.taint.clear_all();
                } else {
                    state.taint.clear(&agent);
                }
                let resp = ControlResponse::Taint {
                    entries: state.taint.list(),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::TaintStatus => {
                let resp = ControlResponse::Taint {
                    entries: state.taint.list(),
                };
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
            }
            ControlRequest::Shutdown => {
                let resp = ControlResponse::Ok;
                writer
                    .write_all(format!("{}\n", serde_json::to_string(&resp)?).as_bytes())
                    .await?;
                let _ = shutdown_tx.send(());
                break;
            }
            ControlRequest::SubscribeEvents => {
                let mut rx = state.event_tx.subscribe();
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            let resp = ControlResponse::Event { event: ev };
                            let line = format!("{}\n", serde_json::to_string(&resp)?);
                            if writer.write_all(line.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                break;
            }
        }
    }
    Ok(())
}

fn persist_global_policy(parole_home: &Path, cfg: &ParolePolicyConfig) {
    if let Ok(s) = toml::to_string_pretty(cfg) {
        let _ = fs::write(parole_home.join("parole.toml"), s);
    }
}

#[allow(dead_code)]
pub async fn send_control_request(
    parole_home: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse> {
    let sock = control_sock_path(parole_home);
    let stream = UnixStream::connect(&sock)
        .await
        .with_context(|| format!("paroled is not running (socket {} not found)", sock.display()))?;
    let (reader, mut writer) = stream.into_split();
    let payload = format!("{}\n", serde_json::to_string(req)?);
    writer.write_all(payload.as_bytes()).await?;

    let mut lines = BufReader::new(reader).lines();
    let line = lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("control socket closed without response"))?;
    Ok(serde_json::from_str(&line)?)
}

/// Ensures `paroled` is running using an advisory `flock(LOCK_EX)` file lock so concurrent
/// subagent processes never race to spawn duplicate daemons.
#[allow(dead_code)]
pub async fn ensure_daemon_running_locked(home: &Path) -> Result<DaemonRuntimeInfo> {
    check_control_sock_path(home)?;
    if let Ok(ControlResponse::Pong { .. }) =
        send_control_request(home, &ControlRequest::Ping).await
    {
        if let Ok(raw) = fs::read_to_string(runtime_info_path(home)) {
            if let Ok(info) = serde_json::from_str::<DaemonRuntimeInfo>(&raw) {
                return Ok(info);
            }
        }
    }

    let run_dir = home.join("run");
    fs::create_dir_all(&run_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700))?;

    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(run_dir.join("startup.lock"))?;

    #[cfg(unix)]
    unsafe {
        libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
    }

    // Re-check under lock in case another process started `paroled` while we waited
    if let Ok(ControlResponse::Pong { .. }) =
        send_control_request(home, &ControlRequest::Ping).await
    {
        if let Ok(raw) = fs::read_to_string(runtime_info_path(home)) {
            if let Ok(info) = serde_json::from_str::<DaemonRuntimeInfo>(&raw) {
                #[cfg(unix)]
                unsafe {
                    libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
                }
                return Ok(info);
            }
        }
    }

    let exe = std::env::current_exe().context("failed to locate parole executable")?;
    let mut cmd = Command::new(exe);
    cmd.arg("--home")
        .arg(home)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Keep the daemon's errors so a failed start can say why instead of just timing out.
    let log_path = run_dir.join("daemon.log");
    if let Ok(log) = fs::File::create(&log_path) {
        cmd.stderr(Stdio::from(log));
    }

    let project_cfg = PathBuf::from("parole.toml");
    if project_cfg.exists() {
        if let Ok(abs) = project_cfg.canonicalize() {
            cmd.arg("--config").arg(abs);
        }
    }

    cmd.spawn()
        .context("failed to auto-start paroled background daemon")?;

    let mut result = Err(anyhow!("timed out waiting for paroled daemon to start"));
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(ControlResponse::Pong { .. }) =
            send_control_request(home, &ControlRequest::Ping).await
        {
            if let Ok(raw) = fs::read_to_string(runtime_info_path(home)) {
                if let Ok(info) = serde_json::from_str::<DaemonRuntimeInfo>(&raw) {
                    result = Ok(info);
                    break;
                }
            }
        }
    }

    #[cfg(unix)]
    unsafe {
        libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
    }
    if result.is_err() {
        let tail = fs::read_to_string(&log_path).unwrap_or_default();
        let tail = tail.trim();
        if !tail.is_empty() {
            return Err(anyhow!("paroled failed to start:\n{}", tail));
        }
    }
    result
}
