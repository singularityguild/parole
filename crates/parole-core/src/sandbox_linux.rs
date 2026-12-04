//! Runtime pieces of the Linux sandbox (see `sandbox::generate_linux_bwrap_args`).
//!
//! The agent runs in a Bubblewrap sandbox with its own network namespace, so it has no route to
//! anything: not the internet, not the host's loopback. The only way out is `paroled`'s proxy,
//! reached through a Unix socket:
//!
//! ```text
//!  sandbox netns                          host
//!  agent -> 127.0.0.1:<port> (init helper) -> bridge.sock (ProxyBridge) -> 127.0.0.1:<port> paroled
//! ```
//!
//! [`ProxyBridge`] runs in `parole` outside the sandbox. [`sandbox_init_main`] runs inside it as
//! `parole __sandbox-init`, listens on the proxy port in the sandbox's loopback, forwards each
//! connection to the bridge socket, and then runs the agent.
//!
//! The bridge itself is plain Unix code (it compiles and is unit tested on macOS too); the init
//! helper's seccomp filter is Linux-only.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;

/// Copies bytes both ways between two connected streams until each side closes.
fn splice<A, B>(a: A, b: B)
where
    A: Read + Write + Send + 'static + TryCloneShutdown,
    B: Read + Write + Send + 'static + TryCloneShutdown,
{
    let (Ok(mut a2), Ok(mut b2)) = (a.try_clone_box(), b.try_clone_box()) else {
        return;
    };
    let mut a1 = a;
    let mut b1 = b;
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a1, &mut b1);
        b1.shutdown_write();
    });
    let _ = io::copy(&mut b2, &mut a2);
    a2.shutdown_write();
    let _ = t.join();
}

/// `try_clone` + half-close for the two stream types we splice.
trait TryCloneShutdown: Sized {
    fn try_clone_box(&self) -> io::Result<Self>;
    fn shutdown_write(&self);
}

impl TryCloneShutdown for TcpStream {
    fn try_clone_box(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl TryCloneShutdown for UnixStream {
    fn try_clone_box(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

/// Host side of the bridge: a Unix socket in a private (0700) temp directory that forwards each
/// connection to `127.0.0.1:<proxy_port>`. It is the sandbox's only way to reach the network, and
/// it only ever reaches the proxy. The directory is removed on drop.
pub struct ProxyBridge {
    dir: PathBuf,
    socket: PathBuf,
}

impl ProxyBridge {
    pub fn start(proxy_port: u16) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::env::temp_dir();
        let mut last_err = None;
        for _ in 0..16 {
            let dir = base.join(format!(
                "parole-bridge-{}-{:08x}",
                std::process::id(),
                rand::random::<u32>()
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let socket = dir.join("proxy.sock");
                    let listener = UnixListener::bind(&socket)?;
                    thread::spawn(move || {
                        for conn in listener.incoming() {
                            let Ok(conn) = conn else { continue };
                            thread::spawn(move || {
                                if let Ok(up) = TcpStream::connect(("127.0.0.1", proxy_port)) {
                                    splice(conn, up);
                                }
                            });
                        }
                    });
                    return Ok(ProxyBridge { dir, socket });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("cannot create bridge directory")))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }
}

impl Drop for ProxyBridge {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Sandbox side of the bridge: listens on `127.0.0.1:<proxy_port>` (inside the sandbox's own
/// network namespace) and forwards every connection to `bridge_socket`.
pub fn start_inner_forwarder(bridge_socket: &Path, proxy_port: u16) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", proxy_port))?;
    let bridge = bridge_socket.to_path_buf();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            let bridge = bridge.clone();
            thread::spawn(move || {
                if let Ok(up) = UnixStream::connect(&bridge) {
                    splice(conn, up);
                }
            });
        }
    });
    Ok(())
}

/// Entry point of `parole __sandbox-init` (runs inside bwrap). Blocks terminal injection,
/// starts the proxy forwarder, runs the agent and returns its exit code.
#[cfg(target_os = "linux")]
pub fn sandbox_init_main(bridge_socket: &Path, proxy_port: u16, argv: &[String]) -> i32 {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    if argv.is_empty() {
        eprintln!("parole: sandbox init: missing command");
        return 125;
    }
    if let Err(e) = install_tty_injection_filter() {
        eprintln!("parole: sandbox init: cannot install seccomp filter: {e}");
        return 125;
    }
    if let Err(e) = start_inner_forwarder(bridge_socket, proxy_port) {
        eprintln!(
            "parole: sandbox init: cannot listen on 127.0.0.1:{proxy_port} inside the sandbox: {e}"
        );
        return 125;
    }

    // Ctrl-C reaches every process in the terminal's foreground group. The agent decides what
    // it means; this helper must stay alive so the agent keeps its proxy.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            Ok(())
        });
    }
    match cmd.status() {
        Ok(st) => st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(1)),
        Err(e) => {
            eprintln!("parole: failed to execute '{}': {e}", argv[0]);
            if e.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            }
        }
    }
}

/// seccomp filter that makes `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)` fail with `EPERM`.
/// The sandboxed agent shares your terminal; on kernels that still allow `TIOCSTI` it could
/// otherwise push keystrokes into the shell that started `parole run` and run them outside the
/// sandbox once Parole exits.
#[cfg(target_os = "linux")]
pub fn install_tty_injection_filter() -> io::Result<()> {
    // struct seccomp_data { int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]; }
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG1_LO: u32 = 24; // little-endian low half of args[1]
    const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const BPF_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const BPF_RET_K: u16 = 0x06;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541C;

    #[cfg(target_arch = "x86_64")]
    const NATIVE: (u32, u32) = (0xC000_003E, 16); // AUDIT_ARCH_X86_64, __NR_ioctl
    #[cfg(target_arch = "aarch64")]
    const NATIVE: (u32, u32) = (0xC000_00B7, 29); // AUDIT_ARCH_AARCH64
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("parole's Linux sandbox supports x86_64 and aarch64");

    let ins = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    // Native ioctl, the i386 compat ioctl (x86_64 only) and the x32 ioctl are all checked; any
    // other architecture value is refused outright so it cannot be used to dodge the filter.
    #[allow(unused_mut)]
    let mut prog = vec![ins(BPF_LD_W_ABS, 0, 0, OFF_ARCH)];
    #[cfg(target_arch = "x86_64")]
    {
        prog.extend([
            ins(BPF_JEQ_K, 4, 0, NATIVE.0),          // 1: x86_64 -> 6
            ins(BPF_JEQ_K, 1, 0, 0x4000_0003),       // 2: AUDIT_ARCH_I386 -> 4
            ins(BPF_RET_K, 0, 0, RET_EPERM),         // 3: unknown arch
            ins(BPF_LD_W_ABS, 0, 0, OFF_NR),         // 4: i386
            ins(BPF_JEQ_K, 5, 4, 54),                // 5: i386 ioctl -> 11 (check) : 10 (allow)
            ins(BPF_LD_W_ABS, 0, 0, OFF_NR),         // 6: x86_64
            ins(BPF_JEQ_K, 3, 0, NATIVE.1),          // 7: ioctl -> 11
            ins(BPF_JEQ_K, 2, 0, 0x4000_0000 | 514), // 8: x32 ioctl -> 11
            ins(BPF_JEQ_K, 1, 0, 0x4000_0000 | 16),  // 9: -> 11
            ins(BPF_RET_K, 0, 0, RET_ALLOW),         // 10
        ]);
    }
    #[cfg(target_arch = "aarch64")]
    {
        prog.extend([
            ins(BPF_JEQ_K, 1, 0, NATIVE.0),  // 1: aarch64 -> 3
            ins(BPF_RET_K, 0, 0, RET_EPERM), // 2: unknown arch (incl. arm32 compat)
            ins(BPF_LD_W_ABS, 0, 0, OFF_NR), // 3
            ins(BPF_JEQ_K, 1, 0, NATIVE.1),  // 4: ioctl -> 6 (check)
            ins(BPF_RET_K, 0, 0, RET_ALLOW), // 5
        ]);
    }
    // check arg (ioctl's request is an unsigned int: compare the low 32 bits only):
    prog.extend([
        ins(BPF_LD_W_ABS, 0, 0, OFF_ARG1_LO),
        ins(BPF_JEQ_K, 2, 0, TIOCSTI),   // -> EPERM
        ins(BPF_JEQ_K, 1, 0, TIOCLINUX), // -> EPERM
        ins(BPF_RET_K, 0, 0, RET_ALLOW),
        ins(BPF_RET_K, 0, 0, RET_EPERM),
    ]);

    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const libc::sock_fprog,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_forwards_unix_socket_to_tcp_port() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = upstream.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            s.write_all(b"pong").unwrap();
        });
        let bridge = ProxyBridge::start(port).unwrap();
        let mut c = UnixStream::connect(bridge.socket_path()).unwrap();
        c.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        let dir = bridge.socket_path().parent().unwrap().to_path_buf();
        drop(bridge);
        assert!(!dir.exists());
    }
}
