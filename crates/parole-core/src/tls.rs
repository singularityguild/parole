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
