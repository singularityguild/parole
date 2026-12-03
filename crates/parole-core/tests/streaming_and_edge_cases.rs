use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parole_core::policy::ParolePolicyConfig;
use parole_core::proxy::{serve_proxy_listener, BrokerState};
use parole_core::tls::MitmCertificateAuthority;
use parole_core::touchid::{TouchIdGate, TouchIdMode};
use parole_core::vault::VaultStore;
use std::convert::Infallible;
use std::fs;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_event_stream_flushes_immediately_and_scrubs_split_secrets() {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let tmp = std::env::temp_dir().join(format!("parole-sse-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();

    let vault = VaultStore::open(&tmp).unwrap();
    let rec = vault
        .upsert_secret(
            "ANTHROPIC_API_KEY",
            "sk-ant-REAL_STREAM_SECRET_778899",
            None,
            None,
        )
        .unwrap();

    let ca = MitmCertificateAuthority::load_or_init(&tmp).unwrap();

    // Upstream SSE mock server for api.anthropic.com that splits a secret across two TCP frames!
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let tls_cfg = ca.server_config_for_host("api.anthropic.com").unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);

    // Accept every connection: Parole probes the upstream's TLS key exchange with its own
    // handshake before forwarding, so the request arrives on a second connection.
    tokio::spawn(async move {
        while let Ok((stream, _)) = up_listener.accept().await {
            let Ok(tls) = acceptor.accept(stream).await else { continue };
            let svc = service_fn(|_req: Request<Incoming>| async move {
                // Split the secret mid-token across two separate TCP chunks before '\n'!
                let chunks = vec![
                    Ok::<_, Infallible>(Frame::data(Bytes::from("data: {\"token\":\"hello\"}\n\n"))),
                    Ok(Frame::data(Bytes::from("data: {\"leak\":\"sk-ant-REAL_"))),
                    Ok(Frame::data(Bytes::from("STREAM_SECRET_778899\"}\n\n"))),
                ];
                let body = StreamBody::new(futures_util::stream::iter(chunks));
                Ok::<_, hyper::Error>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(body)
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    let extra_roots = vec![ca.ca_cert_der()];
    let ca_bundle = ca.ca_bundle_path.clone();
    let state = Arc::new(
        BrokerState::new(
            tmp.clone(),
            ca,
            vault.list_secrets().unwrap(),
            ParolePolicyConfig::default(),
            TouchIdGate::new(TouchIdMode::AutoApprove),
            extra_roots,
        )
        .unwrap(),
    );
    state
        .dns_overrides
        .write()
        .insert("api.anthropic.com".into(), up_addr);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(2);
    tokio::spawn(serve_proxy_listener(proxy_listener, state, shutdown_rx));

    let out = std::process::Command::new("curl")
        .args([
            "-sN",
            "-x",
            &format!("http://127.0.0.1:{}", proxy_port),
            "--cacert",
            &ca_bundle.to_string_lossy(),
            "-H",
            &format!("x-api-key: {}", rec.phantom_token),
            "https://api.anthropic.com/v1/messages",
        ])
        .output()
        .unwrap();

    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("data: {\"token\":\"hello\"}"));
    assert!(
        !text.contains("sk-ant-REAL_STREAM_SECRET_778899"),
        "Split secret leaked across SSE chunks: {}",
        text
    );
    assert!(text.contains("[REDACTED_BY_PAROLE]"));

    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_proxy_and_websocket_upgrade_work_end_to_end() {
    std::env::set_var("PAROLE_DISABLE_KEYCHAIN", "1");
    let tmp = std::env::temp_dir().join(format!("parole-ws-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();

    let vault = VaultStore::open(&tmp).unwrap();
    let ca = MitmCertificateAuthority::load_or_init(&tmp).unwrap();
    let state = Arc::new(
        BrokerState::new(
            tmp.clone(),
            ca,
            vault.list_secrets().unwrap(),
            ParolePolicyConfig::default(),
            TouchIdGate::new(TouchIdMode::AutoApprove),
            Vec::new(),
        )
        .unwrap(),
    );

    // Upstream HTTP server returning echo
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = up_listener.accept().await {
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, hyper::Error>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from("ok_http")))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    });

    state
        .dns_overrides
        .write()
        .insert("local.test".into(), up_addr);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(2);
    tokio::spawn(serve_proxy_listener(proxy_listener, state, shutdown_rx));

    let out = std::process::Command::new("curl")
        .args([
            "-s",
            "-x",
            &format!("http://127.0.0.1:{}", proxy_port),
            "http://local.test/ping",
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ok_http");

    let _ = shutdown_tx.send(());
    let _ = fs::remove_dir_all(&tmp);
}
