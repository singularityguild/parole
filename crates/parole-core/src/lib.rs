pub mod audit;
pub mod events;
pub mod license;
pub mod mcp;
pub mod policy;
pub mod pq;
pub mod pqc;
pub mod proxy;
pub mod sandbox;
pub mod signer;
pub mod sigv4;
pub mod tls;
pub mod touchid;
pub mod vault;

use anyhow::{anyhow, Result};
use std::path::PathBuf;

pub const DEFAULT_PROXY_PORT: u16 = 47110;

pub fn default_parole_home() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("PAROLE_HOME") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow!("unable to resolve home directory"))?;
    Ok(home.join(".parole"))
}
