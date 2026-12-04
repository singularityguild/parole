#[path = "../daemon_server.rs"]
mod daemon_server;

use anyhow::Result;
use clap::Parser;
use parole_core::touchid::TouchIdMode;
use parole_core::{resolve_parole_home, DEFAULT_PROXY_PORT};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "paroled", about = "Parole privilege-separated capability broker daemon")]
struct Args {
    #[arg(long)]
    home: Option<PathBuf>,

    #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
    port: u16,

    #[arg(long)]
    config: Option<PathBuf>,

    /// Also accept authenticated remote agents on this ip:port (see `parole agents`)
    #[arg(long)]
    listen: Option<String>,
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

    daemon_server::run_daemon(home, args.port, args.config, TouchIdMode::from_env(), args.listen).await
}
