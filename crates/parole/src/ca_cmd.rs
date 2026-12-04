//! `parole ca status` and `parole ca rotate`.
//!
//! The MITM root is never regenerated implicitly (AGENTS.md invariant 5): `load_or_init` always
//! reuses `ca.crt.pem` + `vault/ca.key.pem`. `parole ca rotate` is the one explicit migration,
//! and it refuses to run while `paroled` answers on the control socket.

use crate::daemon_server::send_control_request;
use anyhow::{bail, Result};
use parole_core::events::{ControlRequest, ControlResponse};
use parole_core::tls::{describe_ca_key, CaRotation, MitmCertificateAuthority};
use std::path::Path;

async fn daemon_running(home: &Path) -> bool {
    matches!(
        send_control_request(home, &ControlRequest::Ping).await,
        Ok(ControlResponse::Pong { .. })
    )
}

pub fn cmd_ca_status(home: &Path) -> Result<()> {
    match describe_ca_key(home)? {
        None => println!("No Parole CA yet (`parole init` or the first `parole run` creates one, ECDSA P-384 / SHA-384)."),
        Some(alg) => {
            let ca = MitmCertificateAuthority::load_or_init(home)?;
            println!("CA certificate: {}", ca.ca_cert_path.display());
            println!("Algorithm:      {} (root and every leaf it signs)", alg);
            println!("Leaf keys:      ECDSA P-384, DigitalSignature only, per host");
            println!("SHA-384:        {}", ca.ca_fingerprint_sha384());
            if !parole_core::tls::ca_is_p384(home)? {
                println!("\n\x1b[33mThis CA is not P-384.\x1b[0m Stop paroled and run `parole ca rotate` to move to ECDSA P-384 / SHA-384.");
            }
        }
    }
    Ok(())
}

/// Rotation itself, separated from the daemon check so tests can drive it.
pub fn rotate_ca(home: &Path, daemon_is_running: bool) -> Result<CaRotation> {
    if daemon_is_running {
        bail!(
            "paroled is running and holds the current CA key in memory. Stop it first:\n  parole stop\n\
             then run `parole ca rotate` again. (If Parole.app is open, quit it too: it restarts paroled.)"
        );
    }
    let (_, info) = MitmCertificateAuthority::rotate(home)?;
    Ok(info)
}

pub fn retrust_instructions(home: &Path, info: &CaRotation) -> String {
    let new = home.join("ca.crt.pem");
    let mut s = String::new();
    s.push_str("What to do now:\n");
    s.push_str("  1. Agents started with `parole run`: nothing. Each run points SSL_CERT_FILE, \
                NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, ... at the new files. Restart agents that \
                were already running.\n");
    s.push_str(&format!(
        "  2. If you added the old CA to the macOS keychain, remove it, then trust the new one:\n     \
         security delete-certificate -c \"Parole Local Root CA\" ~/Library/Keychains/login.keychain-db\n     \
         security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db {}\n",
        new.display()
    ));
    s.push_str(&format!(
        "  3. Linux system store (only if you installed it there):\n     \
         sudo cp {} /usr/local/share/ca-certificates/parole.crt && sudo update-ca-certificates --fresh\n",
        new.display()
    ));
    s.push_str("  4. Containers from `parole docker`: restart them (they mount the CA read-only at start). \
                Remote agents set up with `parole agents env`: copy the new ca.crt.pem and ca-bundle.pem to them again.\n");
    if let Some(old) = &info.retired_cert {
        s.push_str(&format!(
            "  The old certificate is kept at {} so you can find and remove it; its private key is deleted.\n",
            old.display()
        ));
    }
    s
}

pub async fn cmd_ca_rotate(home: &Path, yes: bool) -> Result<()> {
    let current = describe_ca_key(home)?;
    match &current {
        Some(alg) if parole_core::tls::ca_is_p384(home)? => println!(
            "The current CA is already {}. Rotating replaces its key and certificate anyway \
             (useful if the key may have leaked); every client must trust the new root.",
            alg
        ),
        Some(alg) => println!("The current CA uses {}. Rotating moves it to ECDSA P-384 / SHA-384.", alg),
        None => println!("No CA exists yet; this creates an ECDSA P-384 / SHA-384 root."),
    }
    if !yes && current.is_some() {
        print!("Replace the Parole CA? [y/N] ");
        use std::io::Write;
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            println!("Nothing changed.");
            return Ok(());
        }
    }
    let info = rotate_ca(home, daemon_running(home).await)?;
    println!(
        "\x1b[1;32m✓ New Parole CA\x1b[0m: {} (SHA-384 {})",
        info.new_algorithm, info.new_fingerprint_sha384
    );
    if let (Some(a), Some(fp)) = (&info.previous_algorithm, &info.previous_fingerprint_sha384) {
        println!("  replaced: {} (SHA-384 {})", a, fp);
    }
    println!("\n{}", retrust_instructions(home, &info));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "parole-ca-{}-{}",
            tag,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rotate_refuses_while_daemon_runs_and_leaves_ca_untouched() {
        let home = tmp("busy");
        let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
        let before = fs::read(&ca.ca_cert_path).unwrap();
        let err = rotate_ca(&home, true).unwrap_err().to_string();
        assert!(err.contains("parole stop"), "{}", err);
        assert_eq!(fs::read(home.join("ca.crt.pem")).unwrap(), before);
        assert!(home.join("vault/ca.key.pem").exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn rotate_replaces_ca_and_prints_retrust_steps() {
        let home = tmp("rot");
        let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
        let old_fp = ca.ca_fingerprint_sha384();
        let info = rotate_ca(&home, false).unwrap();
        assert_eq!(info.new_algorithm, "ECDSA P-384 / SHA-384");
        assert_eq!(info.previous_fingerprint_sha384.as_deref(), Some(old_fp.as_str()));
        assert_ne!(info.new_fingerprint_sha384, old_fp);
        let text = retrust_instructions(&home, &info);
        assert!(text.contains("security add-trusted-cert"));
        assert!(text.contains("retired"));
        let _ = fs::remove_dir_all(&home);
    }
}
