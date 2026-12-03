use crate::daemon_server::{ensure_daemon_running_locked, send_control_request};
use anyhow::{Context, Result};
use chrono::Utc;
use parole_core::events::{ControlRequest, EventVerdict, WiretapEvent};
use parole_core::mcp::{
    build_mcp_blocked_response, check_or_record_mcp_lease, evaluate_mcp_tool_call,
    scrub_mcp_json_line,
};
use parole_core::policy::{LeaseManager, ParolePolicyConfig, PolicyVerdict};
use parole_core::sandbox::{
    child_proxy_env, generate_linux_bwrap_args, generate_macos_seatbelt_profile,
};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode, TouchIdOutcome};
use parole_core::vault::VaultStore;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

pub async fn run_mcp_stdio_firewall(
    home: &Path,
    no_sandbox: bool,
    argv: &[String],
) -> Result<()> {
    if argv.is_empty() {
        return Err(anyhow::anyhow!("missing MCP server command"));
    }

    let ca = MitmCertificateAuthority::load_or_init(home)?;
    let daemon_info = ensure_daemon_running_locked(home).await?;
    let vault = VaultStore::open(home)?;
    let secrets = Arc::new(vault.list_secrets()?);
    let project_cfg = PathBuf::from("parole.toml");
    let policy = Arc::new(ParolePolicyConfig::load_merged(
        home,
        if project_cfg.exists() {
            Some(project_cfg.as_path())
        } else {
            None
        },
    ));
    let leases = Arc::new(LeaseManager::new());
    let touchid = Arc::new(TouchIdGate::new(TouchIdMode::from_env()));

    let envs = child_proxy_env(
        daemon_info.proxy_port,
        &ca.ca_cert_path,
        &ca.ca_bundle_path,
    );

    let mut child_cmd = if !no_sandbox && cfg!(target_os = "macos") {
        let profile = generate_macos_seatbelt_profile(home, daemon_info.proxy_port, true);
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).args(argv);
        c
    } else if !no_sandbox && cfg!(target_os = "linux") && Path::new("/usr/bin/bwrap").exists() {
        let bwrap_args = generate_linux_bwrap_args(home, argv);
        let mut c = Command::new("/usr/bin/bwrap");
        c.args(bwrap_args);
        c
    } else {
        let mut c = Command::new(&argv[0]);
        if argv.len() > 1 {
            c.args(&argv[1..]);
        }
        c
    };

    for (k, v) in envs {
        child_cmd.env(k, v);
    }
    for k in parole_core::sandbox::STRIPPED_CHILD_ENV {
        child_cmd.env_remove(k);
    }
    for sec in secrets.iter() {
        child_cmd.env(&sec.name, &sec.phantom_token);
    }

    child_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = child_cmd
        .spawn()
        .with_context(|| format!("failed to spawn MCP server '{}'", argv[0]))?;

    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();

    let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel::<String>(256);

    // Writer task to host stdout (serialized so intercepted error responses & server responses never interleave)
    let writer_task = tokio::spawn(async move {
        let mut host_stdout = tokio::io::stdout();
        while let Some(mut line) = stdout_rx.recv().await {
            if !line.ends_with('\n') {
                line.push('\n');
            }
            if host_stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            let _ = host_stdout.flush().await;
        }
    });

    // Child stdout -> scrub secrets -> host stdout
    let secrets_out = secrets.clone();
    let stdout_tx_child = stdout_tx.clone();
    let child_reader_task = tokio::spawn(async move {
        let mut lines = BufReader::new(child_stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let (scrubbed, _) = scrub_mcp_json_line(&line, &secrets_out);
            if stdout_tx_child.send(scrubbed).await.is_err() {
                break;
            }
        }
    });

    // Host stdin -> inspect JSON-RPC `tools/call` -> forward or block/TouchID
    let home_owned = home.to_path_buf();
    let server_label = argv[0]
        .rsplit('/')
        .next()
        .unwrap_or(&argv[0])
        .to_string();
    let mut host_lines = BufReader::new(tokio::io::stdin()).lines();

    while let Ok(Some(line)) = host_lines.next_line().await {
        let started = Instant::now();
        if let Ok(json_msg) = serde_json::from_str::<Value>(&line) {
            let method = json_msg
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if method == "tools/call" {
                let id = json_msg.get("id").cloned().unwrap_or(Value::Null);
                let params = json_msg.get("params").cloned().unwrap_or(Value::Null);
                let tool_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown_tool");
                let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);

                let verdict = evaluate_mcp_tool_call(&policy, tool_name, &arguments);
                match verdict {
                    PolicyVerdict::Allow { reason } => {
                        let ev = WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::Allowed,
                            method: "MCP".into(),
                            host: format!("mcp://{}", server_label),
                            path: format!("/tools/{}", tool_name),
                            status_code: 200,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used: Vec::new(),
                            sigv4_signed: false,
                            response_scrubbed: false,
                            reason,
                            lease_id: None,
                            upstream_kx: None,
                        };
                        let _ = send_control_request(
                            &home_owned,
                            &ControlRequest::RecordExternalEvent { event: ev },
                        )
                        .await;
                    }
                    PolicyVerdict::Deny { reason } => {
                        let ev = WiretapEvent {
                            timestamp: Utc::now(),
                            verdict: EventVerdict::BlockedPolicy,
                            method: "MCP".into(),
                            host: format!("mcp://{}", server_label),
                            path: format!("/tools/{}", tool_name),
                            status_code: 403,
                            latency_ms: started.elapsed().as_millis() as u64,
                            secrets_used: Vec::new(),
                            sigv4_signed: false,
                            response_scrubbed: false,
                            reason: reason.clone(),
                            lease_id: None,
                            upstream_kx: None,
                        };
                        let _ = send_control_request(
                            &home_owned,
                            &ControlRequest::RecordExternalEvent { event: ev },
                        )
                        .await;
                        let err_line =
                            build_mcp_blocked_response(&id, "parole_mcp_policy_denied", &reason);
                        let _ = stdout_tx.send(err_line).await;
                        continue;
                    }
                    PolicyVerdict::RequireTouchId {
                        scope_key,
                        human_prompt,
                        reason,
                    } => {
                        if let Some(lease_id) = check_or_record_mcp_lease(&leases, &scope_key) {
                            let ev = WiretapEvent {
                                timestamp: Utc::now(),
                                verdict: EventVerdict::AllowedLease,
                                method: "MCP".into(),
                                host: format!("mcp://{}", server_label),
                                path: format!("/tools/{}", tool_name),
                                status_code: 200,
                                latency_ms: started.elapsed().as_millis() as u64,
                                secrets_used: Vec::new(),
                                sigv4_signed: false,
                                response_scrubbed: false,
                                reason: format!("Covered by active MCP lease #{}", lease_id),
                                lease_id: Some(lease_id),
                                upstream_kx: None,
                            };
                            let _ = send_control_request(
                                &home_owned,
                                &ControlRequest::RecordExternalEvent { event: ev },
                            )
                            .await;
                        } else {
                            match touchid.prompt(&human_prompt, policy.lease_ttl_secs).await {
                                TouchIdOutcome::Approved => {
                                    let l = leases.grant(
                                        scope_key,
                                        human_prompt,
                                        policy.lease_ttl_secs,
                                    );
                                    let ev = WiretapEvent {
                                        timestamp: Utc::now(),
                                        verdict: EventVerdict::ApprovedTouchId,
                                        method: "MCP".into(),
                                        host: format!("mcp://{}", server_label),
                                        path: format!("/tools/{}", tool_name),
                                        status_code: 200,
                                        latency_ms: started.elapsed().as_millis() as u64,
                                        secrets_used: Vec::new(),
                                        sigv4_signed: false,
                                        response_scrubbed: false,
                                        reason: format!("Approved via TouchID (lease #{})", l.id),
                                        lease_id: Some(l.id),
                                        upstream_kx: None,
                                    };
                                    let _ = send_control_request(
                                        &home_owned,
                                        &ControlRequest::RecordExternalEvent { event: ev },
                                    )
                                    .await;
                                }
                                TouchIdOutcome::Denied | TouchIdOutcome::Unavailable => {
                                    let ev = WiretapEvent {
                                        timestamp: Utc::now(),
                                        verdict: EventVerdict::DeniedTouchId,
                                        method: "MCP".into(),
                                        host: format!("mcp://{}", server_label),
                                        path: format!("/tools/{}", tool_name),
                                        status_code: 403,
                                        latency_ms: started.elapsed().as_millis() as u64,
                                        secrets_used: Vec::new(),
                                        sigv4_signed: false,
                                        response_scrubbed: false,
                                        reason: reason.clone(),
                                        lease_id: None,
                                        upstream_kx: None,
                                    };
                                    let _ = send_control_request(
                                        &home_owned,
                                        &ControlRequest::RecordExternalEvent { event: ev },
                                    )
                                    .await;
                                    let err_line = build_mcp_blocked_response(
                                        &id,
                                        "parole_mcp_touchid_denied",
                                        &reason,
                                    );
                                    let _ = stdout_tx.send(err_line).await;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut forward = line;
        forward.push('\n');
        if child_stdin.write_all(forward.as_bytes()).await.is_err() {
            break;
        }
        let _ = child_stdin.flush().await;
    }

    drop(child_stdin);
    let _ = child.wait().await;
    let _ = child_reader_task.await;
    drop(stdout_tx);
    let _ = writer_task.await;
    Ok(())
}
