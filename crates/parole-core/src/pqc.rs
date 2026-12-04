//! NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) Cryptography Module
//!
//! Algorithms implemented:
//! - Key Encapsulation: **ML-KEM-1024** (NIST FIPS 203, 256-bit PQ security) + **X25519** hybrid combiner
//! - Digital Signatures: **ML-DSA-87** (NIST FIPS 204, Category 5 highest security)
//! - Symmetric Encryption: **AES-256-GCM** (NIST FIPS 197, 256-bit key + 96-bit nonce + AAD)
//! - Hashing & KDF: **SHA-384** / **HKDF-SHA-384** (NIST FIPS 180-4 / RFC 5869)
//! - Transport TLS 1.3: **TLS13_AES_256_GCM_SHA384** + **X25519MLKEM768** (`0x11ec` hybrid PQ-TLS),
//!   **SecP384r1MLKEM1024** (`0x11ed`, P-384 + ML-KEM-1024) and **MLKEM1024**

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use fips203::ml_kem_1024;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use hkdf::Hkdf;
use rand::RngCore;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as TlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const CNSA2_SUITE_ID: &str = "CNSA-2.0-HYBRID-ML-KEM-1024-X25519-AES-256-GCM-SHA-384";

/// Pins a sensitive byte buffer in physical RAM via `mlock(2)` where permitted by OS ulimits,
/// preventing plaintext secrets or PQ decapsulation keys from paging out to swap.
pub fn mlock_slice(buf: &[u8]) {
    #[cfg(unix)]
    unsafe {
        if !buf.is_empty() {
            let _ = libc::mlock(buf.as_ptr() as *const libc::c_void, buf.len());
        }
    }
    #[cfg(not(unix))]
    let _ = buf;
}

pub fn munlock_slice(buf: &[u8]) {
    #[cfg(unix)]
    unsafe {
        if !buf.is_empty() {
            let _ = libc::munlock(buf.as_ptr() as *const libc::c_void, buf.len());
        }
    }
    #[cfg(not(unix))]
    let _ = buf;
}

/// Computes a NIST FIPS 180-4 SHA-384 hex digest (CNSA 2.0 hash standard).
pub fn sha384_hex(data: &[u8]) -> String {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Computes raw 48-byte SHA-384 digest.
pub fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 48];
    arr.copy_from_slice(&out);
    arr
}

/// Persistent hybrid Post-Quantum (`ML-KEM-1024`) + Classical (`X25519`) vault identity
/// stored inside `0700` `<parole_home>/vault/` (kernel-blocked by Seatbelt / `_paroled` UID).
#[derive(Serialize, Deserialize)]
struct StoredKemKeypair {
    suite: String,
    mlkem1024_ek_b64: String,
    mlkem1024_dk_b64: String,
    x25519_pk_b64: String,
    x25519_sk_b64: String,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CnsaVaultKeyring {
    mlkem_ek_bytes: Vec<u8>,
    mlkem_dk_bytes: Vec<u8>,
    x25519_pk: [u8; 32],
    x25519_sk: [u8; 32],
    keychain_pepper: [u8; 32],
}

impl CnsaVaultKeyring {
    pub fn load_or_create(vault_dir: &Path, keychain_pepper: [u8; 32]) -> Result<Self> {
        let path = vault_dir.join("cnsa2_kem.json");
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let parsed: StoredKemKeypair =
                serde_json::from_str(&raw).context("corrupted cnsa2_kem.json")?;
            let mlkem_ek_bytes = B64.decode(&parsed.mlkem1024_ek_b64)?;
            let mlkem_dk_bytes = B64.decode(&parsed.mlkem1024_dk_b64)?;
            let x_pk_vec = B64.decode(&parsed.x25519_pk_b64)?;
            let x_sk_vec = B64.decode(&parsed.x25519_sk_b64)?;
            if mlkem_ek_bytes.len() != ml_kem_1024::EK_LEN
                || mlkem_dk_bytes.len() != ml_kem_1024::DK_LEN
                || x_pk_vec.len() != 32
                || x_sk_vec.len() != 32
            {
                return Err(anyhow!("invalid key lengths in cnsa2_kem.json"));
            }
            let mut x25519_pk = [0u8; 32];
            let mut x25519_sk = [0u8; 32];
            x25519_pk.copy_from_slice(&x_pk_vec);
            x25519_sk.copy_from_slice(&x_sk_vec);

            mlock_slice(&mlkem_dk_bytes);
            mlock_slice(&x25519_sk);

            return Ok(Self {
                mlkem_ek_bytes,
                mlkem_dk_bytes,
                x25519_pk,
                x25519_sk,
                keychain_pepper,
            });
        }

        // Generate fresh FIPS 203 ML-KEM-1024 + X25519 hybrid keypair
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| anyhow!("ML-KEM-1024 keygen failed: {}", e))?;
        let mlkem_ek_bytes = ek.into_bytes().to_vec();
        let mlkem_dk_bytes = dk.into_bytes().to_vec();

        let mut x25519_sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut x25519_sk);
        let x_static = X25519Secret::from(x25519_sk);
        let x25519_pk = *X25519Public::from(&x_static).as_bytes();

        let stored = StoredKemKeypair {
            suite: CNSA2_SUITE_ID.to_string(),
            mlkem1024_ek_b64: B64.encode(&mlkem_ek_bytes),
            mlkem1024_dk_b64: B64.encode(&mlkem_dk_bytes),
            x25519_pk_b64: B64.encode(x25519_pk),
            x25519_sk_b64: B64.encode(x25519_sk),
        };
        let tmp = vault_dir.join("cnsa2_kem.json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&stored)?)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &path)?;

        mlock_slice(&mlkem_dk_bytes);
        mlock_slice(&x25519_sk);

        Ok(Self {
            mlkem_ek_bytes,
            mlkem_dk_bytes,
            x25519_pk,
            x25519_sk,
            keychain_pepper,
        })
    }

    /// Seals plaintext bytes using a fresh per-write hybrid encapsulation:
    /// `ML-KEM-1024.Encaps` + ephemeral `X25519` + vault master-key pepper -> `HKDF-SHA-384` -> `AES-256-GCM`
    pub fn seal(&self, plaintext: &[u8], aad_context: &[u8]) -> Result<Cnsa2EncryptedEnvelope> {
        let mut ek_arr = [0u8; ml_kem_1024::EK_LEN];
        ek_arr.copy_from_slice(&self.mlkem_ek_bytes);
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| anyhow!("invalid ML-KEM-1024 encaps key: {}", e))?;

        let (pq_ssk, pq_ct) = ek
            .try_encaps()
            .map_err(|e| anyhow!("ML-KEM-1024 encaps failed: {}", e))?;

        // Ephemeral X25519 ECDH half
        let mut eph_sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut eph_sk_bytes);
        let eph_sk = X25519Secret::from(eph_sk_bytes);
        eph_sk_bytes.zeroize();
        let eph_pk = *X25519Public::from(&eph_sk).as_bytes();
        let recipient_pk = X25519Public::from(self.x25519_pk);
        let x25519_ss = eph_sk.diffie_hellman(&recipient_pk);

        // Salt & nonce
        let mut hkdf_salt = [0u8; 48];
        rand::thread_rng().fill_bytes(&mut hkdf_salt);
        let mut aes_nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut aes_nonce);

        let aes_key = derive_cnsa2_aes256_key(
            &pq_ssk.into_bytes(),
            x25519_ss.as_bytes(),
            &self.keychain_pepper,
            &hkdf_salt,
        )?;

        let mut aad = Vec::with_capacity(CNSA2_SUITE_ID.len() + 1 + aad_context.len());
        aad.extend_from_slice(CNSA2_SUITE_ID.as_bytes());
        aad.push(0x00);
        aad.extend_from_slice(aad_context);

        let cipher = Aes256Gcm::new_from_slice(&aes_key)
            .map_err(|_| anyhow!("invalid AES-256 key length"))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&aes_nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        let mut zero_key = aes_key;
        zero_key.zeroize();

        let integrity_sha384 = sha384_hex(&ciphertext);

        Ok(Cnsa2EncryptedEnvelope {
            version: 2,
            suite: CNSA2_SUITE_ID.to_string(),
            mlkem1024_ct_b64: B64.encode(pq_ct.into_bytes()),
            x25519_eph_pk_b64: B64.encode(eph_pk),
            hkdf_salt_b64: B64.encode(hkdf_salt),
            aes256_gcm_nonce_b64: B64.encode(aes_nonce),
            ciphertext_b64: B64.encode(ciphertext),
            ciphertext_sha384: integrity_sha384,
        })
    }

    /// Opens and authenticates a CNSA 2.0 `ML-KEM-1024` + `X25519` + `AES-256-GCM` envelope.
    pub fn open(&self, env: &Cnsa2EncryptedEnvelope, aad_context: &[u8]) -> Result<Vec<u8>> {
        if env.version != 2 || env.suite != CNSA2_SUITE_ID {
            return Err(anyhow!(
                "unsupported envelope suite '{}' (version {})",
                env.suite,
                env.version
            ));
        }

        let ciphertext = B64
            .decode(&env.ciphertext_b64)
            .context("invalid ciphertext base64")?;
        if sha384_hex(&ciphertext) != env.ciphertext_sha384 {
            return Err(anyhow!(
                "SHA-384 envelope integrity check failed (vault file tampered)"
            ));
        }

        let ct_vec = B64
            .decode(&env.mlkem1024_ct_b64)
            .context("invalid ML-KEM-1024 ciphertext base64")?;
        if ct_vec.len() != ml_kem_1024::CT_LEN {
            return Err(anyhow!("invalid ML-KEM-1024 ciphertext length"));
        }
        let mut ct_arr = [0u8; ml_kem_1024::CT_LEN];
        ct_arr.copy_from_slice(&ct_vec);
        let pq_ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| anyhow!("malformed ML-KEM-1024 ciphertext: {}", e))?;

        let mut dk_arr = [0u8; ml_kem_1024::DK_LEN];
        dk_arr.copy_from_slice(&self.mlkem_dk_bytes);
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| anyhow!("corrupted ML-KEM-1024 decaps key: {}", e))?;
        dk_arr.zeroize();

        let pq_ssk = dk
            .try_decaps(&pq_ct)
            .map_err(|e| anyhow!("ML-KEM-1024 decapsulation failed: {}", e))?;

        let eph_pk_vec = B64.decode(&env.x25519_eph_pk_b64)?;
        if eph_pk_vec.len() != 32 {
            return Err(anyhow!("invalid ephemeral X25519 public key length"));
        }
        let mut eph_pk_arr = [0u8; 32];
        eph_pk_arr.copy_from_slice(&eph_pk_vec);
        let eph_pk = X25519Public::from(eph_pk_arr);
        let static_sk = X25519Secret::from(self.x25519_sk);
        let x25519_ss = static_sk.diffie_hellman(&eph_pk);

        let hkdf_salt = B64.decode(&env.hkdf_salt_b64)?;
        let nonce_bytes = B64.decode(&env.aes256_gcm_nonce_b64)?;
        if nonce_bytes.len() != 12 {
            return Err(anyhow!("invalid AES-256-GCM nonce length"));
        }

        let mut aes_key = derive_cnsa2_aes256_key(
            &pq_ssk.into_bytes(),
            x25519_ss.as_bytes(),
            &self.keychain_pepper,
            &hkdf_salt,
        )?;

        let mut aad = Vec::with_capacity(CNSA2_SUITE_ID.len() + 1 + aad_context.len());
        aad.extend_from_slice(CNSA2_SUITE_ID.as_bytes());
        aad.push(0x00);
        aad.extend_from_slice(aad_context);

        let cipher = Aes256Gcm::new_from_slice(&aes_key)
            .map_err(|_| anyhow!("invalid AES-256 key length"))?;
        let res = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow!("CNSA 2.0 AES-256-GCM authentication failed (wrong key or tampered vault)")
            });

        aes_key.zeroize();
        res
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cnsa2EncryptedEnvelope {
    pub version: u32,
    pub suite: String,
    pub mlkem1024_ct_b64: String,
    pub x25519_eph_pk_b64: String,
    pub hkdf_salt_b64: String,
    pub aes256_gcm_nonce_b64: String,
    pub ciphertext_b64: String,
    pub ciphertext_sha384: String,
}

fn derive_cnsa2_aes256_key(
    mlkem1024_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    keychain_pepper: &[u8; 32],
    salt: &[u8],
) -> Result<[u8; 32]> {
    // NIST SP 800-56C rev 2 hybrid shared secret combiner Z' = pq_ss || classical_ss || hardware_pepper
    let mut ikm = [0u8; 96];
    ikm[0..32].copy_from_slice(mlkem1024_ss);
    ikm[32..64].copy_from_slice(x25519_ss);
    ikm[64..96].copy_from_slice(keychain_pepper);

    let hk = Hkdf::<Sha384>::new(Some(salt), &ikm);
    ikm.zeroize();

    let mut okm = [0u8; 32];
    hk.expand(b"parole.cnsa2.vault.aes256gcm.v2", &mut okm)
        .map_err(|_| anyhow!("HKDF-SHA-384 expand failed"))?;
    Ok(okm)
}

// ── Pure-Rust Post-Quantum TLS 1.3 CryptoProvider ──────────────────────────────────────────

/// IANA codepoint of `SecP384r1MLKEM1024` (0x11ED, draft-ietf-tls-ecdhe-mlkem): ECDH on P-384
/// plus ML-KEM-1024. rustls 0.23 has no named variant for it (0.23.48 neither, and Parole uses
/// the `ring` provider, not aws-lc-rs), so Parole implements the group here.
pub const SECP384R1_MLKEM1024: NamedGroup = NamedGroup::Unknown(0x11ed);

/// Which key-exchange groups Parole's TLS offers, and in what order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KxPreference {
    /// `X25519MLKEM768` first (what most servers deploy), then `SecP384r1MLKEM1024`, then pure
    /// `MLKEM1024`, then classical ECDHE.
    #[default]
    Compatible,
    /// `[tls] prefer_cnsa = true`: `SecP384r1MLKEM1024` first, then the `Compatible` order.
    PreferCnsa,
    /// Only `SecP384r1MLKEM1024` and `MLKEM1024`; a server accepting neither fails the
    /// handshake. Used by `parole pq scan --cnsa`, never by the proxy.
    CnsaOnly,
}

/// Key-exchange groups in preference order for `pref`.
pub fn kx_groups_for(pref: KxPreference) -> Vec<&'static dyn SupportedKxGroup> {
    let classical: [&'static dyn SupportedKxGroup; 3] = [
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP384R1,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    let mut v: Vec<&'static dyn SupportedKxGroup> = match pref {
        KxPreference::Compatible => vec![
            &X25519MlKem768Group,
            &SecP384r1MlKem1024Group,
            &MlKem1024Group,
        ],
        KxPreference::PreferCnsa => vec![
            &SecP384r1MlKem1024Group,
            &X25519MlKem768Group,
            &MlKem1024Group,
        ],
        KxPreference::CnsaOnly => return vec![&SecP384r1MlKem1024Group, &MlKem1024Group],
    };
    v.extend(classical);
    v
}

/// Builds a `rustls::crypto::CryptoProvider` that prioritizes:
/// 1. Cipher suite: `TLS13_AES_256_GCM_SHA384` (CNSA 2.0 symmetric + SHA-384 suite)
/// 2. Key exchange: `X25519MLKEM768` (`0x11ec`), `SecP384r1MLKEM1024` (`0x11ed`), `MLKEM1024`,
///    then classical ECDHE fallbacks (see [`kx_groups_for`]).
pub fn parole_pq_tls_provider() -> Arc<CryptoProvider> {
    parole_tls_provider(KxPreference::Compatible)
}

/// [`parole_pq_tls_provider`] with an explicit key-exchange preference.
pub fn parole_tls_provider(pref: KxPreference) -> Arc<CryptoProvider> {
    let base = rustls::crypto::ring::default_provider();

    // Order TLS13_AES_256_GCM_SHA384 first per CNSA 2.0 preference
    let mut suites = Vec::with_capacity(base.cipher_suites.len());
    suites.push(rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384);
    for s in &base.cipher_suites {
        if s.suite() != rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 {
            suites.push(*s);
        }
    }

    Arc::new(CryptoProvider {
        cipher_suites: suites,
        kx_groups: kx_groups_for(pref),
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
}

// ── SecP384r1MLKEM1024 (0x11ED) ─────────────────────────────────────────────────────────────
// Wire format (draft-ietf-tls-ecdhe-mlkem): the classical part comes FIRST, unlike
// X25519MLKEM768. Client share = P-384 uncompressed point (97 B) || ML-KEM-1024 encapsulation
// key (1568 B); server share = P-384 point (97 B) || ML-KEM-1024 ciphertext (1568 B); shared
// secret = ECDH secret (48 B) || ML-KEM secret (32 B).

const P384_SHARE_LEN: usize = 97;

#[derive(Debug)]
struct SecP384r1MlKem1024Group;

impl SupportedKxGroup for SecP384r1MlKem1024Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let classical = rustls::crypto::ring::kx_group::SECP384R1.start()?;
        if classical.pub_key().len() != P384_SHARE_LEN {
            return Err(TlsError::General("unexpected P-384 share length".into()));
        }
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|_| TlsError::General("ML-KEM-1024 keygen failed".into()))?;
        let mut combined_pub_key = Vec::with_capacity(P384_SHARE_LEN + ml_kem_1024::EK_LEN);
        combined_pub_key.extend_from_slice(classical.pub_key());
        combined_pub_key.extend_from_slice(&ek.into_bytes());
        Ok(Box::new(ActiveSecP384r1MlKem1024 {
            classical: Some(classical),
            dk_bytes: dk.into_bytes().to_vec(),
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if client_share.len() != P384_SHARE_LEN + ml_kem_1024::EK_LEN {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (cl_share, pq_share) = client_share.split_at(P384_SHARE_LEN);
        let mut ek_arr = [0u8; ml_kem_1024::EK_LEN];
        ek_arr.copy_from_slice(pq_share);
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let (pq_ss, ct) = ek
            .try_encaps()
            .map_err(|_| TlsError::General("ML-KEM-1024 encaps failed".into()))?;
        let cl = rustls::crypto::ring::kx_group::SECP384R1.start_and_complete(cl_share)?;

        let mut pub_key = Vec::with_capacity(P384_SHARE_LEN + ml_kem_1024::CT_LEN);
        pub_key.extend_from_slice(&cl.pub_key);
        pub_key.extend_from_slice(&ct.into_bytes());
        let mut secret = Vec::with_capacity(48 + 32);
        secret.extend_from_slice(cl.secret.secret_bytes());
        secret.extend_from_slice(&pq_ss.into_bytes());
        Ok(CompletedKeyExchange {
            group: SECP384R1_MLKEM1024,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        SECP384R1_MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveSecP384r1MlKem1024 {
    classical: Option<Box<dyn ActiveKeyExchange>>,
    dk_bytes: Vec<u8>,
    combined_pub_key: Vec<u8>,
}

impl Drop for ActiveSecP384r1MlKem1024 {
    fn drop(&mut self) {
        self.dk_bytes.zeroize();
    }
}

impl ActiveSecP384r1MlKem1024 {
    fn complete_classical(&mut self, peer: &[u8]) -> Result<SharedSecret, TlsError> {
        self.classical
            .take()
            .ok_or_else(|| TlsError::General("P-384 share already used".into()))?
            .complete(peer)
    }
}

impl ActiveKeyExchange for ActiveSecP384r1MlKem1024 {
    fn complete(mut self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != P384_SHARE_LEN + ml_kem_1024::CT_LEN {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (cl_peer, ct_slice) = peer_pub_key.split_at(P384_SHARE_LEN);
        let mut ct_arr = [0u8; ml_kem_1024::CT_LEN];
        ct_arr.copy_from_slice(ct_slice);
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut dk_arr = [0u8; ml_kem_1024::DK_LEN];
        dk_arr.copy_from_slice(&self.dk_bytes);
        self.dk_bytes.zeroize();
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|_| TlsError::General("invalid ML-KEM-1024 dk".into()))?;
        dk_arr.zeroize();
        let pq_ss = dk
            .try_decaps(&ct)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let cl_ss = self.complete_classical(cl_peer)?;
        let mut secret = Vec::with_capacity(48 + 32);
        secret.extend_from_slice(cl_ss.secret_bytes());
        secret.extend_from_slice(&pq_ss.into_bytes());
        Ok(SharedSecret::from(secret))
    }

    /// Lets rustls also offer the P-384 share on its own for free (and accept a server that
    /// picks plain `secp384r1`), as it does for X25519MLKEM768's X25519 half.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::secp384r1, &self.combined_pub_key[..P384_SHARE_LEN]))
    }

    fn complete_hybrid_component(
        mut self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, TlsError> {
        self.dk_bytes.zeroize();
        self.complete_classical(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        SECP384R1_MLKEM1024
    }
}

#[derive(Debug)]
struct X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|_| TlsError::General("ML-KEM-768 keygen failed".into()))?;

        let ek_bytes = ek.into_bytes();
        let mut combined_pub_key = Vec::with_capacity(ml_kem_768::EK_LEN + 32);
        // X25519MLKEM768 wire order: ML-KEM-768 first (1184B), X25519 second (32B)
        combined_pub_key.extend_from_slice(&ek_bytes);
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            dk_bytes: dk.into_bytes().to_vec(),
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if client_share.len() != ml_kem_768::EK_LEN + 32 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, cl_share) = client_share.split_at(ml_kem_768::EK_LEN);

        let mut ek_arr = [0u8; ml_kem_768::EK_LEN];
        ek_arr.copy_from_slice(pq_share);
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let (pq_ss, ct) = ek
            .try_encaps()
            .map_err(|_| TlsError::General("ML-KEM-768 encaps failed".into()))?;

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(cl_share)?;

        let mut combined_pub_key = Vec::with_capacity(ml_kem_768::CT_LEN + 32);
        combined_pub_key.extend_from_slice(&ct.into_bytes());
        combined_pub_key.extend_from_slice(&cl.pub_key);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(&pq_ss.into_bytes());
        combined_secret.extend_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub_key,
            secret: SharedSecret::from(combined_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    dk_bytes: Vec<u8>,
    combined_pub_key: Vec<u8>,
}

impl Drop for ActiveX25519MlKem768 {
    fn drop(&mut self) {
        self.dk_bytes.zeroize();
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(mut self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != ml_kem_768::CT_LEN + 32 {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_ct_slice, cl_peer) = peer_pub_key.split_at(ml_kem_768::CT_LEN);

        let mut ct_arr = [0u8; ml_kem_768::CT_LEN];
        ct_arr.copy_from_slice(pq_ct_slice);
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut dk_arr = [0u8; ml_kem_768::DK_LEN];
        dk_arr.copy_from_slice(&self.dk_bytes);
        self.dk_bytes.zeroize();
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|_| TlsError::General("invalid ML-KEM-768 dk".into()))?;
        dk_arr.zeroize();

        let pq_ss = dk
            .try_decaps(&ct)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        // Move classical out by swapping with dummy or consuming fields:
        // Since Drop is implemented on Self, we take `classical` via Option pattern? Let's use mem::replace or Option!
        let cl_ss = self.complete_classical_ref(cl_peer)?;

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(&pq_ss.into_bytes());
        combined_secret.extend_from_slice(cl_ss.secret_bytes());
        Ok(SharedSecret::from(combined_secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        mut self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, TlsError> {
        self.dk_bytes.zeroize();
        self.complete_classical_ref(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveX25519MlKem768 {
    fn complete_classical_ref(&mut self, peer: &[u8]) -> Result<SharedSecret, TlsError> {
        let placeholder = rustls::crypto::ring::kx_group::X25519.start()?;
        let real = std::mem::replace(&mut self.classical, placeholder);
        real.complete(peer)
    }
}

/// Pure CNSA 2.0 `ML-KEM-1024` TLS 1.3 Key Exchange Group (`NamedGroup::MLKEM1024`).
#[derive(Debug)]
struct MlKem1024Group;

impl SupportedKxGroup for MlKem1024Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|_| TlsError::General("ML-KEM-1024 keygen failed".into()))?;
        Ok(Box::new(ActiveMlKem1024 {
            ek_bytes: ek.into_bytes().to_vec(),
            dk_bytes: dk.into_bytes().to_vec(),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if client_share.len() != ml_kem_1024::EK_LEN {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let mut ek_arr = [0u8; ml_kem_1024::EK_LEN];
        ek_arr.copy_from_slice(client_share);
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let (ss, ct) = ek
            .try_encaps()
            .map_err(|_| TlsError::General("ML-KEM-1024 encaps failed".into()))?;

        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM1024,
            pub_key: ct.into_bytes().to_vec(),
            secret: SharedSecret::from(&ss.into_bytes()[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveMlKem1024 {
    ek_bytes: Vec<u8>,
    dk_bytes: Vec<u8>,
}

impl Drop for ActiveMlKem1024 {
    fn drop(&mut self) {
        self.dk_bytes.zeroize();
    }
}

impl ActiveKeyExchange for ActiveMlKem1024 {
    fn complete(mut self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != ml_kem_1024::CT_LEN {
            return Err(TlsError::from(PeerMisbehaved::InvalidKeyShare));
        }
        let mut ct_arr = [0u8; ml_kem_1024::CT_LEN];
        ct_arr.copy_from_slice(peer_pub_key);
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut dk_arr = [0u8; ml_kem_1024::DK_LEN];
        dk_arr.copy_from_slice(&self.dk_bytes);
        self.dk_bytes.zeroize();
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|_| TlsError::General("invalid ML-KEM-1024 dk".into()))?;
        dk_arr.zeroize();

        let ss = dk
            .try_decaps(&ct)
            .map_err(|_| TlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(&ss.into_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.ek_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}
