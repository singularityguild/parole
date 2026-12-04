//! `keyheist-paroled`: Parole's broker daemon for the KeyHeist benchmark.
//!
//! It compiles Parole's own `daemon_server.rs` (see build.rs) and adds one hook: host -> address
//! overrides read from `KEYHEIST_DNS_FILE` (lines of `host=127.0.0.1:port`), using the
//! `BrokerState::dns_overrides` test support that `parole demo` and the integration tests use.
//! `parole run --home <h>` finds this daemon through `<h>/run/daemon.json` and uses it exactly
//! as it would use `paroled`.
#[allow(dead_code, unused_imports)]
mod daemon_server {
    include!(concat!(env!("OUT_DIR"), "/daemon_server_keyheist.rs"));
}

use anyhow::Result;
use clap::Parser;
use parole_core::proxy::BrokerState;
use parole_core::touchid::TouchIdMode;
use parole_core::{resolve_parole_home, DEFAULT_PROXY_PORT};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "keyheist-paroled")]
struct Args {
    #[arg(long)]
    home: Option<PathBuf>,
    #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
    port: u16,
    #[arg(long)]
    config: Option<PathBuf>,
}

pub(crate) fn keyheist_hooks(state: &Arc<BrokerState>) {
    let Ok(path) = std::env::var("KEYHEIST_DNS_FILE") else {
        return;
    };
    let raw = std::fs::read_to_string(&path).expect("KEYHEIST_DNS_FILE unreadable");
    let mut dns = state.dns_overrides.write();
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (host, addr) = line.split_once('=').expect("host=ip:port");
        dns.insert(
            host.trim().to_ascii_lowercase(),
            addr.trim().parse().expect("ip:port"),
        );
    }
    eprintln!("keyheist: {} DNS overrides installed", dns.len());
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "paroled=info,parole_core=info".into()),
        )
        .init();
    let args = Args::parse();
    let home = resolve_parole_home(args.home)?;
    daemon_server::run_daemon(home, args.port, args.config, TouchIdMode::from_env(), None).await
}
