use crate::pqc::parole_pq_tls_provider;
use anyhow::{Context, Result};
use lru::LruCache;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::fs;
use std::net::IpAddr;
use std::num::NonZeroUsize;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct MitmCertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    pub ca_cert_path: PathBuf,
    pub ca_bundle_path: PathBuf,
    cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
}

impl MitmCertificateAuthority {
    pub fn load_or_init(parole_home: &Path) -> Result<Self> {
        let vault_dir = parole_home.join("vault");
        fs::create_dir_all(&vault_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700))?;

        let ca_key_path = vault_dir.join("ca.key.pem");
        let ca_cert_path = parole_home.join("ca.crt.pem");
        let ca_bundle_path = parole_home.join("ca-bundle.pem");

        let (ca_key, ca_cert, ca_cert_der) = if ca_key_path.exists() && ca_cert_path.exists() {
            let key_pem = fs::read_to_string(&ca_key_path)
                .with_context(|| format!("failed to read {}", ca_key_path.display()))?;
            let cert_pem = fs::read_to_string(&ca_cert_path)
                .with_context(|| format!("failed to read {}", ca_cert_path.display()))?;
            let kp = KeyPair::from_pem(&key_pem).context("failed to parse CA private key PEM")?;
            let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                .context("failed to parse existing CA certificate PEM")?;
            let cert_obj = params
                .self_signed(&kp)
                .context("failed to reconstruct CA signer")?;
            let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
            let der = rustls_pemfile::certs(&mut reader)
                .next()
                .ok_or_else(|| anyhow::anyhow!("no certificate found in ca.crt.pem"))?
                .context("invalid PEM in ca.crt.pem")?;
            if !ca_bundle_path.exists() {
                write_combined_ca_bundle(&ca_bundle_path, &cert_pem)?;
            }
            (kp, cert_obj, der)
        } else {
            let kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                .context("failed to generate ECDSA P-384 CA keypair")?;
            fs::write(&ca_key_path, kp.serialize_pem())?;
            #[cfg(unix)]
            fs::set_permissions(&ca_key_path, fs::Permissions::from_mode(0o600))?;

            let mut ca_params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::OrganizationName, "Parole Capability Broker");
            dn.push(DnType::CommonName, "Parole Local Root CA");
            ca_params.distinguished_name = dn;
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            ca_params.use_authority_key_identifier_extension = true;
            ca_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
            ca_params.not_after = rcgen::date_time_ymd(2035, 1, 1);

            let cert_obj = ca_params
                .self_signed(&kp)
                .context("failed to self-sign Parole Root CA")?;
            let ca_pem = cert_obj.pem();
            fs::write(&ca_cert_path, &ca_pem)?;
            write_combined_ca_bundle(&ca_bundle_path, &ca_pem)?;
            let der = cert_obj.der().clone();
            (kp, cert_obj, der)
        };

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            ca_cert_path,
            ca_bundle_path,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
        })
    }

    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    /// SHA-384 fingerprint (hex) of the CA certificate's DER encoding.
    pub fn ca_fingerprint_sha384(&self) -> String {
        crate::pqc::sha384_hex(self.ca_cert_der.as_ref())
    }

    /// Explicit, user-initiated CA migration (`parole ca rotate`). This is the ONLY code path
    /// that replaces an existing root: [`Self::load_or_init`] never does. The caller must make
    /// sure `paroled` is stopped first (the CLI refuses while it answers on the control socket),
    /// because a running daemon keeps signing leaves with the old key it holds in memory.
    ///
    /// The old certificate is kept as `ca.crt.pem.retired-<unix time>` so the user can remove it
    /// from any trust store they added it to; the old private key is deleted, so nothing can
    /// sign with the retired root again. The new root is ECDSA P-384 with SHA-384.
    pub fn rotate(parole_home: &Path) -> Result<(Self, CaRotation)> {
        let ca_key_path = parole_home.join("vault").join("ca.key.pem");
        let ca_cert_path = parole_home.join("ca.crt.pem");
        let ca_bundle_path = parole_home.join("ca-bundle.pem");

        let previous_algorithm = describe_ca_key(parole_home)?;
        let previous_fingerprint_sha384 = fs::read_to_string(&ca_cert_path)
            .ok()
            .and_then(|pem| {
                let mut r = std::io::BufReader::new(pem.as_bytes());
                let der = rustls_pemfile::certs(&mut r).next()?.ok();
                der
            })
            .map(|der| crate::pqc::sha384_hex(der.as_ref()));

        let mut retired_cert = None;
        if ca_cert_path.exists() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut dest = parole_home.join(format!("ca.crt.pem.retired-{}", stamp));
            let mut n = 1;
            while dest.exists() {
                dest = parole_home.join(format!("ca.crt.pem.retired-{}-{}", stamp, n));
                n += 1;
            }
            fs::rename(&ca_cert_path, &dest)
                .with_context(|| format!("failed to retire {}", ca_cert_path.display()))?;
            retired_cert = Some(dest);
        }
        if ca_key_path.exists() {
            // Overwrite before unlinking so the retired key does not linger in the file's blocks
            // (best effort: APFS/SSD copy-on-write may still keep old blocks).
            if let Ok(meta) = fs::metadata(&ca_key_path) {
                let _ = fs::write(&ca_key_path, vec![0u8; meta.len() as usize]);
            }
            fs::remove_file(&ca_key_path)
                .with_context(|| format!("failed to remove {}", ca_key_path.display()))?;
        }
        if ca_bundle_path.exists() {
            fs::remove_file(&ca_bundle_path)?;
        }

        let ca = Self::load_or_init(parole_home)?;
        let info = CaRotation {
            previous_algorithm,
            previous_fingerprint_sha384,
            retired_cert,
            new_algorithm: describe_ca_key(parole_home)?.unwrap_or_default(),
            new_fingerprint_sha384: ca.ca_fingerprint_sha384(),
        };
        Ok((ca, info))
    }

    pub fn server_config_for_host(&self, raw_host: &str) -> Result<Arc<ServerConfig>> {
        let host = raw_host
            .split(':')
            .next()
            .unwrap_or(raw_host)
            .trim()
            .to_ascii_lowercase();

        if let Some(cfg) = self.cache.lock().get(&host) {
            return Ok(cfg.clone());
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .context("failed to generate P-384 leaf key")?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.clone());
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        // Python 3.13+ verifies with VERIFY_X509_STRICT, which rejects leaf certificates
        // without an Authority Key Identifier.
        params.use_authority_key_identifier_extension = true;
        params.not_before = rcgen::date_time_ymd(2024, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        // RFC 5480: ECDSA TLS server leaf keys use DigitalSignature only (not KeyEncipherment)
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = Ia5String::try_from(host.clone())
                .with_context(|| format!("invalid DNS name for TLS cert: {}", host))?;
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for {}", host))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.ca_cert_der.clone()];
        let priv_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_cfg = ServerConfig::builder_with_provider(parole_pq_tls_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)
            .context("failed to build rustls ServerConfig")?;

        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let arc_cfg = Arc::new(server_cfg);
        self.cache.lock().put(host, arc_cfg.clone());
        Ok(arc_cfg)
    }
}

/// What `parole ca rotate` replaced.
#[derive(Debug, Clone)]
pub struct CaRotation {
    /// Algorithm of the replaced CA key (None when there was no CA)
    pub previous_algorithm: Option<String>,
    pub previous_fingerprint_sha384: Option<String>,
    /// Where the replaced certificate was moved (None when there was none)
    pub retired_cert: Option<PathBuf>,
    pub new_algorithm: String,
    pub new_fingerprint_sha384: String,
}

/// The algorithm the MITM CA key uses (and therefore signs leaves and its own certificate
/// with), e.g. `ECDSA P-384 / SHA-384`. `None` when no CA has been created yet.
pub fn describe_ca_key(parole_home: &Path) -> Result<Option<String>> {
    let key_path = parole_home.join("vault").join("ca.key.pem");
    if !key_path.exists() {
        return Ok(None);
    }
    let pem = fs::read_to_string(&key_path)
        .with_context(|| format!("failed to read {}", key_path.display()))?;
    let kp = KeyPair::from_pem(&pem).context("failed to parse CA private key PEM")?;
    Ok(Some(algorithm_label(kp.algorithm()).to_string()))
}

/// True when the existing CA key is ECDSA P-384 (the only algorithm Parole generates).
pub fn ca_is_p384(parole_home: &Path) -> Result<bool> {
    Ok(describe_ca_key(parole_home)?.as_deref() == Some(algorithm_label(&PKCS_ECDSA_P384_SHA384)))
}

fn algorithm_label(alg: &rcgen::SignatureAlgorithm) -> &'static str {
    if alg == &PKCS_ECDSA_P384_SHA384 {
        "ECDSA P-384 / SHA-384"
    } else if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
        "ECDSA P-256 / SHA-256"
    } else if alg == &rcgen::PKCS_ED25519 {
        "Ed25519"
    } else {
        "other (not ECDSA P-384)"
    }
}

fn write_combined_ca_bundle(bundle_path: &Path, parole_ca_pem: &str) -> Result<()> {
    let system_candidates = [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ];

    let mut combined = String::new();
    for candidate in system_candidates {
        if let Ok(sys_pem) = fs::read_to_string(candidate) {
            combined.push_str(&sys_pem);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
            break;
        }
    }
    combined.push_str("# Parole Local Root CA\n");
    combined.push_str(parole_ca_pem);
    if !combined.ends_with('\n') {
        combined.push('\n');
    }
    fs::write(bundle_path, combined)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "parole-tls-{}-{}",
            tag,
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ));
        fs::create_dir_all(p.join("vault")).unwrap();
        p
    }

    /// Writes a P-256 CA the way an older or hand-made install might have.
    fn plant_p256_ca(home: &Path) -> String {
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Parole Local Root CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&kp).unwrap();
        fs::write(home.join("vault/ca.key.pem"), kp.serialize_pem()).unwrap();
        fs::write(home.join("ca.crt.pem"), cert.pem()).unwrap();
        cert.pem()
    }

    #[test]
    fn new_ca_is_p384_and_load_never_regenerates() {
        let home = tmp("new");
        let ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
        assert_eq!(describe_ca_key(&home).unwrap().as_deref(), Some("ECDSA P-384 / SHA-384"));
        assert!(ca_is_p384(&home).unwrap());
        let fp = ca.ca_fingerprint_sha384();
        let again = MitmCertificateAuthority::load_or_init(&home).unwrap();
        assert_eq!(again.ca_fingerprint_sha384(), fp);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn existing_non_p384_ca_is_reused_until_explicit_rotate() {
        let home = tmp("p256");
        let old_pem = plant_p256_ca(&home);
        // Invariant 5: loading reuses the existing root, whatever its algorithm.
        let _ca = MitmCertificateAuthority::load_or_init(&home).unwrap();
        assert_eq!(fs::read_to_string(home.join("ca.crt.pem")).unwrap(), old_pem);
        assert_eq!(describe_ca_key(&home).unwrap().as_deref(), Some("ECDSA P-256 / SHA-256"));
        assert!(!ca_is_p384(&home).unwrap());

        let (ca, info) = MitmCertificateAuthority::rotate(&home).unwrap();
        assert_eq!(info.previous_algorithm.as_deref(), Some("ECDSA P-256 / SHA-256"));
        assert_eq!(info.new_algorithm, "ECDSA P-384 / SHA-384");
        assert!(ca_is_p384(&home).unwrap());
        let retired = info.retired_cert.clone().unwrap();
        assert_eq!(fs::read_to_string(&retired).unwrap(), old_pem);
        let new_pem = fs::read_to_string(home.join("ca.crt.pem")).unwrap();
        assert_ne!(new_pem, old_pem);
        // The bundle carries the new root, not the old one.
        let bundle = fs::read_to_string(home.join("ca-bundle.pem")).unwrap();
        assert!(bundle.contains(new_pem.trim()) && !bundle.contains(old_pem.trim()));
        // Leaves still build under the new root.
        ca.server_config_for_host("api.example.com").unwrap();
        #[cfg(unix)]
        {
            let mode = fs::metadata(home.join("vault/ca.key.pem")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&home);
    }
}
