//! Offline Post-Quantum (`ML-DSA-87` FIPS 204) License Keys for Parole.app ($49 One-Time Pro)
//!
//! Zero license-server phone-home required: Stripe Webhook signs a compact JSON claim using the
//! vendor's offline `ML-DSA-87` private key; `Parole.app` & `parole license verify` verify offline.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use chrono::{DateTime, Utc};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const LICENSE_CTX: &[u8] = b"parole.pro.license.mldsa87.v1";
const LICENSE_PREFIX: &str = "PAROLE1.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseClaims {
    pub license_id: String,
    pub email: String,
    pub tier: String,
    pub issued_at: DateTime<Utc>,
    pub stripe_session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorKeypairBundle {
    pub algorithm: String,
    pub public_key_b64url: String,
    pub private_key_b64url: String,
}

pub fn generate_vendor_keypair() -> Result<VendorKeypairBundle> {
    let (pk, sk) = ml_dsa_87::KG::try_keygen()
        .map_err(|e| anyhow!("ML-DSA-87 vendor keygen failed: {}", e))?;
    Ok(VendorKeypairBundle {
        algorithm: "ML-DSA-87".into(),
        public_key_b64url: B64URL.encode(pk.into_bytes()),
        private_key_b64url: B64URL.encode(sk.into_bytes()),
    })
}

pub fn issue_license_token(
    private_key_b64url: &str,
    email: &str,
    tier: &str,
    stripe_session_id: Option<String>,
) -> Result<(String, LicenseClaims)> {
    let sk_vec = B64URL
        .decode(private_key_b64url.trim())
        .context("invalid vendor private key base64url")?;
    if sk_vec.len() != ml_dsa_87::SK_LEN {
        return Err(anyhow!(
            "invalid ML-DSA-87 private key length (expected {} bytes)",
            ml_dsa_87::SK_LEN
        ));
    }
    let mut sk_arr = [0u8; ml_dsa_87::SK_LEN];
    sk_arr.copy_from_slice(&sk_vec);
    let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| anyhow!("malformed ML-DSA-87 private key: {}", e))?;

    let claims = LicenseClaims {
        license_id: format!("lic_{}", &Uuid::new_v4().simple().to_string()[..12]),
        email: email.trim().to_ascii_lowercase(),
        tier: tier.to_string(),
        issued_at: Utc::now(),
        stripe_session_id,
    };

    let claims_bytes = serde_json::to_vec(&claims)?;
    let sig = sk
        .try_sign(&claims_bytes, LICENSE_CTX)
        .map_err(|e| anyhow!("ML-DSA-87 license signing failed: {}", e))?;

    let token = format!(
        "{}{}.{}",
        LICENSE_PREFIX,
        B64URL.encode(&claims_bytes),
        B64URL.encode(sig)
    );
    Ok((token, claims))
}

pub fn verify_license_token(public_key_b64url: &str, token: &str) -> Result<LicenseClaims> {
    let body = token
        .trim()
        .strip_prefix(LICENSE_PREFIX)
        .ok_or_else(|| anyhow!("license must start with '{}'", LICENSE_PREFIX))?;

    let (claims_b64, sig_b64) = body
        .split_once('.')
        .ok_or_else(|| anyhow!("malformed license token structure"))?;

    let claims_bytes = B64URL
        .decode(claims_b64)
        .context("invalid license claims encoding")?;
    let sig_vec = B64URL
        .decode(sig_b64)
        .context("invalid license signature encoding")?;
    if sig_vec.len() != ml_dsa_87::SIG_LEN {
        return Err(anyhow!("invalid ML-DSA-87 signature length in license"));
    }

    let pk_vec = B64URL
        .decode(public_key_b64url.trim())
        .context("invalid vendor public key base64url")?;
    if pk_vec.len() != ml_dsa_87::PK_LEN {
        return Err(anyhow!("invalid vendor ML-DSA-87 public key length"));
    }

    let mut pk_arr = [0u8; ml_dsa_87::PK_LEN];
    pk_arr.copy_from_slice(&pk_vec);
    let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| anyhow!("corrupted vendor ML-DSA-87 public key: {}", e))?;

    let mut sig_arr = [0u8; ml_dsa_87::SIG_LEN];
    sig_arr.copy_from_slice(&sig_vec);

    if !pk.verify(&claims_bytes, &sig_arr, LICENSE_CTX) {
        return Err(anyhow!("ML-DSA-87 signature verification failed (forged or corrupted license)"));
    }

    let claims: LicenseClaims =
        serde_json::from_slice(&claims_bytes).context("invalid license claims JSON")?;
    Ok(claims)
}
