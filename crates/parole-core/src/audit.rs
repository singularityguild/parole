//! Tamper-Evident CNSA 2.0 Audit Ledger (`SHA-384` Hash Chain + `ML-DSA-87` FIPS 204 Signatures)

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
    pub event: WiretapEvent,
}

struct ChainState {
    next_seq: u64,
    last_hash_sha384: String,
}

pub struct AuditLedger {
    log_path: PathBuf,
    sk_bytes: Vec<u8>,
    pub pk_bytes: Vec<u8>,
    chain: Mutex<ChainState>,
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

        Ok(Self {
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
            signature_alg: "ML-DSA-87-SHA-384".into(),
            mldsa87_sig_b64: B64.encode(sig),
            event: event.clone(),
        };

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        file.write_all(line.as_bytes())?;

        guard.next_seq = seq + 1;
        guard.last_hash_sha384 = entry_hash;
        Ok(entry)
    }
}

#[derive(Debug, Clone)]
pub struct AuditVerificationReport {
    pub entries_verified: u64,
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

    if !log_path.exists() {
        return Ok(AuditVerificationReport {
            entries_verified: 0,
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

        expected_prev = entry.entry_hash_sha384;
        expected_seq += 1;
    }

    Ok(AuditVerificationReport {
        entries_verified: expected_seq - 1,
        tip_hash_sha384: expected_prev,
        public_key_fingerprint_sha384: pk_fp,
    })
}
