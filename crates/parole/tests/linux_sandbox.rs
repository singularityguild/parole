//! Runs the real Linux sandbox (bubblewrap + the `parole __sandbox-init` helper) and checks
//! each guarantee in THREAT_MODEL.md with a probe that would succeed without it.
//!
//! Needs `bwrap` and `python3`, and a kernel that allows unprivileged user namespaces. If the
//! sandbox cannot start, the test is skipped with a message, unless `PAROLE_REQUIRE_LINUX_SANDBOX=1`
//! (then it fails). In Docker: `--security-opt seccomp=unconfined --security-opt
//! systempaths=unconfined`.
#![cfg(target_os = "linux")]

use parole_core::sandbox::{generate_linux_bwrap_args, LinuxSandboxSpec, SandboxExtras};
use parole_core::sandbox_linux::ProxyBridge;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

const HELPER: &str = env!("CARGO_BIN_EXE_parole");

fn bwrap() -> Option<PathBuf> {
    ["/usr/bin/bwrap", "/usr/local/bin/bwrap"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// A Unix socket that answers "pong" to every connection.
fn pong_socket(path: &Path) {
    let l = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut c = c;
            let _ = c.write_all(b"pong");
        }
    });
}

#[test]
fn linux_sandbox_blocks_secrets_credentials_sockets_and_direct_network() {
    let required = std::env::var_os("PAROLE_REQUIRE_LINUX_SANDBOX").is_some();
    let Some(bwrap) = bwrap() else {
        assert!(!required, "bwrap not installed");
        eprintln!("SKIP: bwrap not installed");
        return;
    };

    let root = std::env::temp_dir().join(format!("pls-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("ph");
    let user_home = root.join("u");
    let rt = root.join("xdg");
    for d in [
        home.join("vault"),
        home.join("run"),
        user_home.join(".aws"),
        user_home.join(".docker/run"),
        rt.clone(),
        root.join("proj"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join("vault/vault.enc"), "ciphertext").unwrap();
    fs::write(home.join("parole.toml"), "x").unwrap();
    fs::write(user_home.join(".aws/credentials"), "aws").unwrap();
    fs::write(root.join("proj/parole.toml"), "x").unwrap();
    fs::write(root.join("proj/src.txt"), "x").unwrap();
    pong_socket(&home.join("run/control.sock"));
    pong_socket(&user_home.join(".docker/run/docker.sock"));
    pong_socket(&rt.join("bus"));
    pong_socket(&root.join("agent.sock"));
    pong_socket(&root.join("ok.sock"));

    // A stand-in for paroled's proxy on the host loopback.
    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = proxy.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in proxy.incoming().flatten() {
            let mut c = c;
            let mut b = [0u8; 4];
            let _ = c.read_exact(&mut b);
            let _ = c.write_all(b"proxied");
        }
    });
    // Another host loopback service, which the sandbox must not reach.
    let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let other_port = other.local_addr().unwrap().port();
    thread::spawn(move || for _ in other.incoming() {});

    let bridge = ProxyBridge::start(port).unwrap();
    let extras = SandboxExtras {
        user_home: Some(user_home.clone()),
        read_only_files: vec![root.join("proj/parole.toml")],
        blocked_sockets: vec![root.join("agent.sock")],
        runtime_dir: Some(rt.clone()),
        ..Default::default()
    };
    let spec = |nested_off: bool| LinuxSandboxSpec {
        helper_exe: PathBuf::from(HELPER),
        bridge_socket: bridge.socket_path().to_path_buf(),
        proxy_port: port,
        disable_nested_userns: nested_off,
    };
    let run = |nested_off: bool, script: &str| {
        let argv = vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()];
        Command::new(&bwrap)
            .args(generate_linux_bwrap_args(
                &home,
                &extras,
                &spec(nested_off),
                &argv,
            ))
            .current_dir(root.join("proj"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let nested_off = if run(true, "true").status.success() {
        true
    } else if run(false, "true").status.success() {
        false
    } else {
        let err = String::from_utf8_lossy(&run(false, "true").stderr).to_string();
        assert!(!required, "sandbox cannot start: {err}");
        eprintln!("SKIP: sandbox cannot start here: {err}");
        return;
    };

    let check = |label: &str, cmd: String, expect_ok: bool| {
        let out = run(nested_off, &cmd);
        assert_eq!(
            out.status.success(),
            expect_ok,
            "{label}: `{cmd}` stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let q = |p: PathBuf| format!("'{}'", p.display());
    let connect = |p: PathBuf| {
        format!(
            "python3 -c \"import socket;s=socket.socket(socket.AF_UNIX);s.settimeout(3);s.connect('{}');assert s.recv(4)==b'pong'\"",
            p.display()
        )
    };
    let tcp = |host: &str, p: u16, expect: &str| {
        format!(
            "python3 -c \"import socket;s=socket.create_connection(('{host}',{p}),timeout=3);s.sendall(b'ping');assert s.recv(16)==b'{expect}'\""
        )
    };

    check(
        "read vault",
        format!("cat {}", q(home.join("vault/vault.enc"))),
        false,
    );
    check(
        "connect control socket",
        connect(home.join("run/control.sock")),
        false,
    );
    check(
        "write global policy",
        format!("echo y >> {}", q(home.join("parole.toml"))),
        false,
    );
    check(
        "plant file in parole home",
        format!("echo y > {}", q(home.join("x"))),
        false,
    );
    check(
        "write project policy",
        format!("echo y >> {}", q(root.join("proj/parole.toml"))),
        false,
    );
    check(
        "write project source",
        format!("echo y >> {}", q(root.join("proj/src.txt"))),
        true,
    );
    check(
        "read ~/.aws",
        format!("cat {}", q(user_home.join(".aws/credentials"))),
        false,
    );
    check(
        "connect docker socket",
        connect(user_home.join(".docker/run/docker.sock")),
        false,
    );
    check("connect ssh agent", connect(root.join("agent.sock")), false);
    check("connect session bus", connect(rt.join("bus")), false);
    check("connect other socket", connect(root.join("ok.sock")), true);
    check(
        "proxy reachable via bridge",
        tcp("127.0.0.1", port, "proxied"),
        true,
    );
    check(
        "other host loopback port",
        tcp("127.0.0.1", other_port, ""),
        false,
    );
    check("direct TCP", tcp("1.1.1.1", 443, ""), false);
    check(
        "direct UDP",
        "python3 -c \"import socket;socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'x',('1.1.1.1',53))\"".into(),
        false,
    );
    check(
        "host processes hidden",
        format!("test -e /proc/{}/environ", std::process::id()),
        false,
    );
    check(
        "TIOCSTI filtered",
        "python3 -c \"import fcntl,termios,errno\ntry:\n fcntl.ioctl(open('/dev/null'),termios.TIOCSTI,b'x')\nexcept OSError as e:\n assert e.errno==errno.EPERM\nelse:\n raise SystemExit(1)\"".into(),
        true,
    );
    if nested_off {
        check("nested user namespace", "unshare -Ur true".into(), false);
    }
    // Exit status passes through the helper.
    assert_eq!(run(nested_off, "exit 7").status.code(), Some(7));

    drop(bridge);
    let _ = fs::remove_dir_all(&root);
}
