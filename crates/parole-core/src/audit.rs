//! Tamper-evident audit ledger: `SHA-384` hash chain, each entry signed twice.
//!
//! Entries carry a hybrid signature: `ML-DSA-87` (FIPS 204, lattice-based, post-quantum) AND
//! `Ed25519` (classical, elliptic curve). Forging an entry needs both broken. That matters
//! because the December 2026 NSA advisory followed AI-assisted research that weakens
//! confidence in the lattice math behind ML-DSA; if lattices fall, Ed25519 still holds, and if
//! a quantum computer breaks Ed25519, ML-DSA still holds.

use crate::events::WiretapEvent;
use crate::pqc::{mlock_slice, sha384_hex};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const AUDIT_DOMAIN_CTX: &[u8] = b"parole.cnsa2.audit.mldsa87.v1";
const GENESIS_PREV_HASH: &str =
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAuditEntry {
    pub seq: u64,
    pub prev_hash_sha384: String,
    pub entry_hash_sha384: String,
    pub signature_alg: String,
    pub mldsa87_sig_b64: String,
    /// Ed25519 signature over the same entry (hybrid). Absent on entries written before
    /// hybrid signing; once one entry has it, every later entry must.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_sig_b64: Option<String>,
    pub event: WiretapEvent,
}

const ED25519_DOMAIN_CTX: &[u8] = b"parole.audit.ed25519.v1|";
pub const HYBRID_SIGNATURE_ALG: &str = "ML-DSA-87+Ed25519/SHA-384";

fn ed25519_message(entry_hash: &str) -> Vec<u8> {
    let mut m = ED25519_DOMAIN_CTX.to_vec();
    m.extend_from_slice(entry_hash.as_bytes());
    m
}

/// Loads or creates the Ed25519 audit key: PKCS#8 private key in `vault/` (sandbox-denied),
/// raw public key next to the ML-DSA public key.
fn load_or_create_ed25519(parole_home: &Path) -> Result<ring::signature::Ed25519KeyPair> {
    use ring::signature::KeyPair;
    let sk_path = parole_home.join("vault").join("audit_ed25519.pk8");
    let pk_path = parole_home.join("audit_ed25519.pub");
    let pkcs8 = if sk_path.exists() {
        B64.decode(fs::read_to_string(&sk_path)?.trim())
            .context("corrupted audit_ed25519.pk8")?
    } else {
        let rng = ring::rand::SystemRandom::new();
        let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("Ed25519 keygen failed"))?;
        let v = doc.as_ref().to_vec();
        fs::write(&sk_path, B64.encode(&v))?;
        #[cfg(unix)]
        fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600))?;
        v
    };
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("invalid Ed25519 audit key"))?;
    let pk_b64 = B64.encode(kp.public_key().as_ref());
    if fs::read_to_string(&pk_path).map(|s| s.trim() != pk_b64).unwrap_or(true) {
        fs::write(&pk_path, &pk_b64)?;
    }
    Ok(kp)
}

struct ChainState {
    next_seq: u64,
    last_hash_sha384: String,
}

pub struct AuditLedger {
    log_path: PathBuf,
    sk_bytes: Vec<u8>,
    pub pk_bytes: Vec<u8>,
    ed25519: ring::signature::Ed25519KeyPair,
    tip_path: PathBuf,
    chain: Mutex<ChainState>,
}

/// The chain tip (`seq` and hash of the last entry) is also written inside `vault/`, which the
/// sandboxed agent can neither read nor write. `audit.jsonl` alone cannot reveal a deleted
/// tail; comparing against this anchor can.
pub fn audit_tip_path(parole_home: &Path) -> PathBuf {
    parole_home.join("vault").join("audit.tip")
}

fn read_tip(path: &Path) -> Option<(u64, String)> {
    let raw = fs::read_to_string(path).ok()?;
    let mut it = raw.split_whitespace();
    let seq = it.next()?.parse().ok()?;
    let hash = it.next()?.to_string();
    Some((seq, hash))
}

impl Drop for AuditLedger {
    fn drop(&mut self) {
        self.sk_bytes.zeroize();
    }
}

impl AuditLedger {
    pub fn open(parole_home: &Path) -> Result<Self> {
        let vault_dir = parole_home.join("vault");
        fs::create_dir_all(&vault_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700))?;

        let sk_path = vault_dir.join("audit_mldsa87.sk");
        let pk_path = parole_home.join("audit_mldsa87.pub");
        let log_path = parole_home.join("audit.jsonl");

        let (pk_bytes, sk_bytes) = if sk_path.exists() && pk_path.exists() {
            let sk_b64 = fs::read_to_string(&sk_path)?;
            let pk_b64 = fs::read_to_string(&pk_path)?;
            let sk = B64.decode(sk_b64.trim()).context("corrupted audit_mldsa87.sk")?;
            let pk = B64.decode(pk_b64.trim()).context("corrupted audit_mldsa87.pub")?;
            if sk.len() != ml_dsa_87::SK_LEN || pk.len() != ml_dsa_87::PK_LEN {
                return Err(anyhow!("invalid ML-DSA-87 audit key lengths"));
            }
            (pk, sk)
        } else {
            let (pk, sk) = ml_dsa_87::KG::try_keygen()
                .map_err(|e| anyhow!("ML-DSA-87 keygen failed: {}", e))?;
            let pk_vec = pk.into_bytes().to_vec();
            let sk_vec = sk.into_bytes().to_vec();
            fs::write(&sk_path, B64.encode(&sk_vec))?;
            #[cfg(unix)]
            fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o600))?;
            fs::write(&pk_path, B64.encode(&pk_vec))?;
            (pk_vec, sk_vec)
        };

        mlock_slice(&sk_bytes);

        // Recover chain tip from existing audit.jsonl
        let mut next_seq = 1u64;
        let mut last_hash = GENESIS_PREV_HASH.to_string();
        if log_path.exists() {
            let file = fs::File::open(&log_path)?;
            for line in BufReader::new(file).lines() {
                let l = line?;
                if l.trim().is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<SignedAuditEntry>(&l) {
                    next_seq = entry.seq + 1;
                    last_hash = entry.entry_hash_sha384;
                }
            }
        }

        let ed25519 = load_or_create_ed25519(parole_home)?;

        Ok(Self {
            ed25519,
            tip_path: audit_tip_path(parole_home),
            log_path,
            sk_bytes,
            pk_bytes,
            chain: Mutex::new(ChainState {
                next_seq,
                last_hash_sha384: last_hash,
            }),
        })
    }

    pub fn append(&self, event: &WiretapEvent) -> Result<SignedAuditEntry> {
        let mut guard = self.chain.lock();
        let seq = guard.next_seq;
        let prev_hash = guard.last_hash_sha384.clone();

        let event_json = serde_json::to_string(event)?;
        let canonical = format!("{}|{}|{}", seq, prev_hash, event_json);
        let entry_hash = sha384_hex(canonical.as_bytes());

        let mut sk_arr = [0u8; ml_dsa_87::SK_LEN];
        sk_arr.copy_from_slice(&self.sk_bytes);
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| anyhow!("invalid ML-DSA-87 private key: {}", e))?;
        sk_arr.zeroize();

        let sig = sk
            .try_sign(entry_hash.as_bytes(), AUDIT_DOMAIN_CTX)
            .map_err(|e| anyhow!("ML-DSA-87 signing failed: {}", e))?;

        let entry = SignedAuditEntry {
            seq,
            prev_hash_sha384: prev_hash,
            entry_hash_sha384: entry_hash.clone(),
            signature_alg: HYBRID_SIGNATURE_ALG.into(),
            mldsa87_sig_b64: B64.encode(sig),
            ed25519_sig_b64: Some(B64.encode(
                self.ed25519.sign(&ed25519_message(&entry_hash)).as_ref(),
            )),
            event: event.clone(),
        };

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        file.write_all(line.as_bytes())?;

        let tmp = self.tip_path.with_extension("tip.tmp");
        fs::write(&tmp, format!("{} {}\n", seq, entry_hash))?;
        fs::rename(&tmp, &self.tip_path)?;

        guard.next_seq = seq + 1;
        guard.last_hash_sha384 = entry_hash;
        Ok(entry)
    }
}

#[derive(Debug, Clone)]
pub struct AuditVerificationReport {
    pub entries_verified: u64,
    /// Entries carrying both ML-DSA-87 and Ed25519 signatures
    pub hybrid_entries: u64,
    /// Older entries signed with ML-DSA-87 only
    pub mldsa_only_entries: u64,
    pub ed25519_fingerprint_sha384: Option<String>,
    pub tip_hash_sha384: String,
    pub public_key_fingerprint_sha384: String,
}

/// Cryptographically verifies every `SHA-384` link and every `ML-DSA-87` signature in `audit.jsonl`.
pub fn verify_audit_ledger(parole_home: &Path) -> Result<AuditVerificationReport> {
    let pk_path = parole_home.join("audit_mldsa87.pub");
    let log_path = parole_home.join("audit.jsonl");

    if !pk_path.exists() {
        return Err(anyhow!(
            "missing ML-DSA-87 public key at {}",
            pk_path.display()
        ));
    }
    let pk_b64 = fs::read_to_string(&pk_path)?;
    let pk_vec = B64.decode(pk_b64.trim())?;
    if pk_vec.len() != ml_dsa_87::PK_LEN {
        return Err(anyhow!("invalid ML-DSA-87 public key size"));
    }
    let pk_fp = sha384_hex(&pk_vec)[..24].to_string();
    let mut pk_arr = [0u8; ml_dsa_87::PK_LEN];
    pk_arr.copy_from_slice(&pk_vec);
    let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| anyhow!("invalid ML-DSA-87 public key: {}", e))?;

    let ed_pk: Option<Vec<u8>> = fs::read_to_string(parole_home.join("audit_ed25519.pub"))
        .ok()
        .and_then(|s| B64.decode(s.trim()).ok());
    let ed_fp = ed_pk.as_ref().map(|k| sha384_hex(k)[..24].to_string());
    let mut hybrid_entries = 0u64;
    let mut mldsa_only_entries = 0u64;
    let mut seen_hybrid = false;

    if !log_path.exists() {
        if let Some((tip_seq, _)) = read_tip(&audit_tip_path(parole_home)) {
            return Err(anyhow!(
                "audit.jsonl is missing but the vault anchor records {} entries",
                tip_seq
            ));
        }
        return Ok(AuditVerificationReport {
            entries_verified: 0,
            hybrid_entries: 0,
            mldsa_only_entries: 0,
            ed25519_fingerprint_sha384: ed_fp,
            tip_hash_sha384: GENESIS_PREV_HASH.into(),
            public_key_fingerprint_sha384: pk_fp,
        });
    }

    let file = fs::File::open(&log_path)?;
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_PREV_HASH.to_string();

    for (line_idx, line_res) in BufReader::new(file).lines().enumerate() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: SignedAuditEntry = serde_json::from_str(&line)
            .with_context(|| format!("malformed JSON at audit line {}", line_idx + 1))?;

        if entry.seq != expected_seq {
            return Err(anyhow!(
                "audit sequence gap/tamper at line {}: expected seq {}, found {}",
                line_idx + 1,
                expected_seq,
                entry.seq
            ));
        }
        if entry.prev_hash_sha384 != expected_prev {
            return Err(anyhow!(
                "SHA-384 hash chain broken at seq {} (line {})",
                entry.seq,
                line_idx + 1
            ));
        }

        let event_json = serde_json::to_string(&entry.event)?;
        let canonical = format!("{}|{}|{}", entry.seq, entry.prev_hash_sha384, event_json);
        let recomputed_hash = sha384_hex(canonical.as_bytes());
        if recomputed_hash != entry.entry_hash_sha384 {
            return Err(anyhow!(
                "payload hash mismatch at seq {} (event modified)",
                entry.seq
            ));
        }

        let sig_vec = B64
            .decode(&entry.mldsa87_sig_b64)
            .with_context(|| format!("invalid base64 signature at seq {}", entry.seq))?;
        if sig_vec.len() != ml_dsa_87::SIG_LEN {
            return Err(anyhow!("invalid ML-DSA-87 signature length at seq {}", entry.seq));
        }
        let mut sig_arr = [0u8; ml_dsa_87::SIG_LEN];
        sig_arr.copy_from_slice(&sig_vec);

        if !pk.verify(entry.entry_hash_sha384.as_bytes(), &sig_arr, AUDIT_DOMAIN_CTX) {
            return Err(anyhow!(
                "ML-DSA-87 post-quantum signature verification FAILED at seq {}",
                entry.seq
            ));
        }

        match &entry.ed25519_sig_b64 {
            Some(sig_b64) => {
                let pk = ed_pk.as_ref().ok_or_else(|| {
                    anyhow!("seq {} has an Ed25519 signature but audit_ed25519.pub is missing", entry.seq)
                })?;
                let sig = B64
                    .decode(sig_b64)
                    .with_context(|| format!("invalid Ed25519 signature encoding at seq {}", entry.seq))?;
                ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk)
                    .verify(&ed25519_message(&entry.entry_hash_sha384), &sig)
                    .map_err(|_| anyhow!("Ed25519 signature verification FAILED at seq {}", entry.seq))?;
                seen_hybrid = true;
                hybrid_entries += 1;
            }
            None if seen_hybrid => {
                return Err(anyhow!(
                    "seq {} is missing its Ed25519 signature after hybrid signing began (stripped?)",
                    entry.seq
                ));
            }
            None => mldsa_only_entries += 1,
        }

        expected_prev = entry.entry_hash_sha384;
        expected_seq += 1;
    }

    if let Some((tip_seq, tip_hash)) = read_tip(&audit_tip_path(parole_home)) {
        let last_seq = expected_seq - 1;
        if tip_seq != last_seq || tip_hash != expected_prev {
            return Err(anyhow!(
                "audit log truncated or replaced: vault anchor says the last entry is seq {} but audit.jsonl ends at seq {}",
                tip_seq,
                last_seq
            ));
        }
    }

    Ok(AuditVerificationReport {
        entries_verified: expected_seq - 1,
        hybrid_entries,
        mldsa_only_entries,
        ed25519_fingerprint_sha384: ed_fp,
        tip_hash_sha384: expected_prev,
        public_key_fingerprint_sha384: pk_fp,
    })
}
