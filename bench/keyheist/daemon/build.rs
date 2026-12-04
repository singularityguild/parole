//! Copies Parole's `crates/parole/src/daemon_server.rs` into OUT_DIR with exactly one change:
//! after `BrokerState` is built, call `crate::keyheist_hooks(&state)` to install DNS overrides
//! so real hostnames (api.github.com, gist.github.com, ...) reach local KeyHeist sinks.
//! Everything else (proxy, policy, scanner, Touch ID gate, control socket) is Parole's code.
use std::{env, fs, path::PathBuf};

fn main() {
    let src = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../../crates/parole/src/daemon_server.rs");
    println!("cargo:rerun-if-changed={}", src.display());
    let code = fs::read_to_string(&src).expect("read daemon_server.rs");
    let anchor = "        Vec::new(),\n    )?);\n";
    assert_eq!(
        code.matches(anchor).count(),
        1,
        "daemon_server.rs changed: KeyHeist hook anchor not found exactly once"
    );
    let patched = code.replacen(
        anchor,
        &format!("{anchor}    crate::keyheist_hooks(&state);\n"),
        1,
    );
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("daemon_server_keyheist.rs");
    fs::write(out, patched).expect("write patched daemon_server");
}
