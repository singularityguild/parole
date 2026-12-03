use std::path::Path;

/// Builds a macOS XNU Seatbelt (`sandbox-exec`) profile that enforces two kernel-level guarantees:
/// 1. Denies all file reads/writes to `<parole_home>/vault` and `<parole_home>/run` (so an agent
///    running under the same UNIX UID still gets `EPERM` if it tries to read `vault.enc`, `master.key`,
///    `ca.key.pem`, or talk to `control.sock`).
/// 2. Denies raw outbound IP connections (`curl --noproxy '*'`, raw Python sockets) EXCEPT through
///    `paroled`'s local proxy port (plus optional localhost ports when `--allow-localhost` is passed).
pub fn generate_macos_seatbelt_profile(
    parole_home: &Path,
    proxy_port: u16,
    allow_localhost: bool,
) -> String {
    let canonical_home = parole_home
        .canonicalize()
        .unwrap_or_else(|_| parole_home.to_path_buf());
    let vault_dir = escape_sbpl(&canonical_home.join("vault").to_string_lossy());
    let run_dir = escape_sbpl(&canonical_home.join("run").to_string_lossy());

    // Also include raw non-canonical path in case of /var -> /private/var symlinks on macOS
    let raw_vault_dir = escape_sbpl(&parole_home.join("vault").to_string_lossy());
    let raw_run_dir = escape_sbpl(&parole_home.join("run").to_string_lossy());

    let localhost_rule = if allow_localhost {
        "(allow network-outbound (remote ip \"localhost:*\"))".to_string()
    } else {
        format!(
            "(allow network-outbound (remote ip \"localhost:{}\"))",
            proxy_port
        )
    };

    format!(
        r#"(version 1)
(allow default)

;; 1. Kernel Mandatory Access Control: lock agent out of Parole vault & control socket
(deny file-read* file-write*
    (subpath "{vault_dir}")
    (subpath "{run_dir}")
    (subpath "{raw_vault_dir}")
    (subpath "{raw_run_dir}"))

;; 2. Zero-bypass network boundary: block direct outbound TCP/UDP sockets, allow only paroled proxy
(deny network-outbound (remote ip "*:*"))
{localhost_rule}
"#
    )
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Builds Bubblewrap (`bwrap`) CLI arguments on Linux to mask `<parole_home>/vault` and
/// `<parole_home>/run` with empty `tmpfs` mounts inside a private mount namespace.
pub fn generate_linux_bwrap_args(parole_home: &Path, argv: &[String]) -> Vec<String> {
    let vault_dir = parole_home.join("vault").to_string_lossy().to_string();
    let run_dir = parole_home.join("run").to_string_lossy().to_string();
    let mut args = vec![
        "--bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        vault_dir,
        "--tmpfs".into(),
        run_dir,
        "--die-with-parent".into(),
        "--".into(),
    ];
    args.extend_from_slice(argv);
    args
}

/// Generates a production `launchd` plist for running `paroled` as a separate dedicated
/// `_paroled` system user on macOS (`/Library/LaunchDaemons/sh.parole.paroled.plist`),
/// providing hardware/UID privilege separation in addition to Seatbelt MAC.
pub fn generate_launchd_plist(paroled_bin: &Path, parole_home: &Path, proxy_port: u16) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>sh.parole.paroled</string>
    <key>UserName</key>
    <string>_paroled</string>
    <key>GroupName</key>
    <string>_paroled</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>--home</string>
        <string>{home}</string>
        <string>--port</string>
        <string>{port}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/paroled.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/paroled.err.log</string>
</dict>
</plist>
"#,
        bin = paroled_bin.display(),
        home = parole_home.display(),
        port = proxy_port
    )
}

/// Environment variables injected into sandboxed child processes so Node, Python, Rust,
/// Go, Ruby, Deno, AWS CLI, Git, and curl seamlessly route through `paroled` and trust the CA.
pub fn child_proxy_env(
    proxy_port: u16,
    ca_cert_path: &Path,
    ca_bundle_path: &Path,
) -> Vec<(String, String)> {
    let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
    let cert = ca_cert_path.to_string_lossy().to_string();
    let bundle = ca_bundle_path.to_string_lossy().to_string();

    vec![
        ("HTTP_PROXY".into(), proxy_url.clone()),
        ("HTTPS_PROXY".into(), proxy_url.clone()),
        ("ALL_PROXY".into(), proxy_url.clone()),
        ("http_proxy".into(), proxy_url.clone()),
        ("https_proxy".into(), proxy_url.clone()),
        ("all_proxy".into(), proxy_url),
        ("NO_PROXY".into(), "".into()),
        ("no_proxy".into(), "".into()),
        ("NODE_EXTRA_CA_CERTS".into(), cert.clone()),
        ("DENO_CERT".into(), cert),
        ("SSL_CERT_FILE".into(), bundle.clone()),
        ("CURL_CA_BUNDLE".into(), bundle.clone()),
        ("REQUESTS_CA_BUNDLE".into(), bundle.clone()),
        ("AWS_CA_BUNDLE".into(), bundle.clone()),
        ("GIT_SSL_CAINFO".into(), bundle.clone()),
        ("CARGO_HTTP_CAINFO".into(), bundle),
        ("PAROLE_ACTIVE".into(), "1".into()),
    ]
}
