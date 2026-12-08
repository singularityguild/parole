pub mod agents;
pub mod approval;
pub mod alerts;
pub mod audit;
pub mod events;
pub mod guard;
pub mod license;
pub mod mcp;
pub mod oauth;
pub mod limits;
pub mod outbound;
pub mod minted;
pub mod policy;
pub mod phone_approver;
pub mod pq;
pub mod pqc;
pub mod proxy;
pub mod remote_approver;
pub mod sandbox;
#[cfg(unix)]
pub mod sandbox_linux;
pub mod signer;
pub mod sigv4;
pub mod taint;
pub mod tls;
pub mod touchid;
pub mod vault;

use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_PROXY_PORT: u16 = 47110;

/// Resolves an explicit `--home` or `$PAROLE_HOME` (or `~/.parole`) to a canonical absolute path.
/// Seatbelt (`subpath`), the Unix control socket, and the vault path all require a stable
/// absolute directory regardless of later working-directory changes.
pub fn resolve_parole_home(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let raw = match explicit {
        Some(p) => p,
        None => {
            if let Ok(custom) = std::env::var("PAROLE_HOME") {
                let trimmed = custom.trim();
                if !trimmed.is_empty() {
                    PathBuf::from(trimmed)
                } else {
                    dirs::home_dir()
                        .ok_or_else(|| anyhow!("unable to resolve home directory"))?
                        .join(".parole")
                }
            } else {
                dirs::home_dir()
                    .ok_or_else(|| anyhow!("unable to resolve home directory"))?
                    .join(".parole")
            }
        }
    };

    let abs = if raw.is_absolute() {
        raw
    } else {
        std::env::current_dir()
            .context("unable to resolve current directory for relative parole home")?
            .join(raw)
    };

    if abs.exists() {
        Ok(abs.canonicalize().unwrap_or(abs))
    } else {
        fs::create_dir_all(&abs)
            .with_context(|| format!("cannot create parole home {}", abs.display()))?;
        Ok(abs.canonicalize().unwrap_or(abs))
    }
}

pub fn default_parole_home() -> Result<PathBuf> {
    resolve_parole_home(None)
}
