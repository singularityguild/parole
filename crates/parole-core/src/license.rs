//! Offline Post-Quantum (`ML-DSA-87` FIPS 204) License Keys for Parole.app ($19.99 One-Time Pro)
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

/// Embedded production vendor `ML-DSA-87` public key (`2592` raw bytes encoded as base64url)
/// so `parole license activate <token>` and `Parole.app` verify offline with zero flags.
/// Overridable via `--public-key` or `PAROLE_VENDOR_PUBLIC_KEY` for tests and custom builds.
pub const DEFAULT_VENDOR_PUBLIC_KEY_B64URL: &str = "Jh_nAMIDyr4GthMtKP7aJZ-3ALeSVF45WaQNSxqo5iwvu9EMkN3hxWpWhc_rMf2FxOh7jUoc2DEld8xsT28s7U4DiOoOo2l9jl_69ShLpmJ9X4tapKLiW8DIPj9hGjuePa_NjZVlHo4_RVrgiT8Pz9uZBw42PnUWkqUgjFt1gOcKs8MxERYetiyL08ej7pwk7FIlwVm-xuqYhQobDG7tV6mffB6H5BzHbQ6aIMSJhYvp3Hk9ve-P68JUXHhC255zPz7rlxzthCBpdVWBYaVgmc9HHwD4ghoNG0H3sBYCR-xw0vVgVszudnJqmh2iHhDsMHGOuTjdgWSGz34QUXlWqD4g-ZEtRYu9egbIWwVCTQA1aKdbLVkk7rtFm9X58HYuoYykeYZu_FkciPsKzQzEfIdZiuHpiFuOt9Z21S6pCoq8-mgq-g6y42kQccvVpwhUXS4Z1QlwvSXeoQ9Gd7RqzLW0LJM02mMdAL1dFXiy5JebNGeKZZziSfQIG0TQZ7R8pJUMyoUyLv4vnMmYPkIWl6p13dotcDY6dhn0cwXL0YSaMokbRAj9wsFkepVJHKwHLsWd4RN4g-2f0hg5IM_WDXbwYjCVtDkItqFuPS41b9qJf4TM7YXD0bZVSmaEAWQhpcbnM-375bSRNhDJBf-Q49DtbXu8OxYCPIqP1DSQHKF8JYv2MBR-k47LON6avKxMgZRiSXyI_B0QyECmcT_hOikw28WxMB5RlajCJCkv3JKeywgz2DciFO0fYK53sh7ul-Fl5lZ8Fo-7p7F7tBKmEVJOLtXvh_J7R3bImwUW62li5ioRw_KjWrxGxEOQXvnWJvfDPeCu_hgR9deQnkXKmbgA9qqPV9eTTmOTeNXwx5BOTvGSF8NweWeD08qAwivgU0ANdR9ElCnYU9Srt1MNJL60OTxfu14zi1RL4d2O3AbM9fF-MTtk83QL-_wkKak7DYR2UpHv0B4wx2E985eQCNZE2qbh5NjiNUWspxmiTleiGq3M-0Aj0BvpvtipGclSIk0sM1UjV7RgkvUu3m1cDCuYE0DfvMIpWkE1xUQTfJwrBjqDtXO_r-zsvU669tKlnlLd1UWy9beiTzk0Ar5yGb0V6YWLYFQHEiCyBy56UlrMCb01XJ9S3jkArpWNIbC0IFTsWGh15vx1-TskmbTvP2HuReD2thjGechIz7XmNgnHknpQfkxi9FL8OvFIQO3sVsPaCc6-P5XipXOBdW8x4jMM6LEhENQHCYYiunc764SjW5H1CYeezYHcGOjvcwzNWEVLi1Man-N6oLJC0a5l3wVb-bmEArQ64q3WJUuUVxfSlMMJ0J-Wq1rhpRyf4QAYFLPZ4-Ag3hZWbHuKKwb2JgJEii5qOuvsNqtGxig_Plhf7NVPG1Rt0pv5Vrk10ZLpEJTulY-BDjqVAwEOrVIcQXOEvi9noE8R4CvXtBBe9VxsLagBCkrRtQQNtBG01Q6beQ4LwMeG6SRQJepPfHVHvwvIiUEBN7925wZUcCLqicCjiMesLyrIO1RffOwAg0Vc9zsjRyHS8naM9dMaQOWuaABsAvTmg5XlxGJl2dMGID5t34Pyy9TREyhGSlo26b2pq15SmLpsjvsEl0UqYu1fmUkC0M77-dkZuKbcqE1AUpWeMnAIP9MgDLnXoRhtE2VfpRmKim15gdkvU9miDQ4WWEa0oXq3EMLCBylBjKduJIHZCqvCpo1EW-PF7bCMzUpPoFTK7D4WbW6B-l3VV5GVYgX5G9zag8Gvgdfju0-kqwLrBRVaPnXOAiWZeZsYVoDANlobLWgg5VFGJTViXmA0obeRUcx3uUMjPvoXkAl204bWJKrMDT-VbwYb_k7VUqAqXE3I_Bl2Nmqirzluu69AxQfSPIKOXLLPYzwyEor9HZEhbkJbm120HnlAh4FoX_CRKOyTCG1nZd7GRKv7b4-qsWUb4nJs7QQnK4o1hF_CpOPGGWo9k3REvEwlkGbfaoN4iOrJOP7vtlaTqD-89fnREOfTh486lDgJRrP7-MQwaxXARg04vC_nFG6mxfTMuFAJcMhXONbII9fmAd9Q-2mLd09-zrF5Bq7SFqaYtXOPiaiq4K6-7hfgA1ofYapN9qYT928XGXCEVliXYC3_uGA89IeLoQaXYGFLZ1wR-hD9NjLYExxeMS7xs0PvXiT6LSZ1fRrNWG16XGGOZMT1Uugw6y1UarIQ5mM1qtgrmKBC4rKfdWg9g_FRqzWA7g_muspbM32Io9rIktP4JZyQ8IagSiKnODop2tMB7S5rAQ3-8peclB_QWCfHJwtWrIbvDjplRqfkn4VNgMzG-FlM8opIg5CcUmvai1_oqsduvPQNbHZOr1qiYnjt3uXB9PbU-dglR9nS110URNH517hDdD4cbBfsz0AuvwEyLuxkTfRrHAHyoh4GcGIm2vkfvkgdJUcTj3Felc16fN-3kLR1qrlF-by8Mae0ZUNnbccvFEzl1TTO9mDqkacTl0_tnSlDdUx8SgaRZ-jLqDsurEGM5Zy1TDhE5oAWW4oYYBrbBnLbhEtsJb6LNjgteTlJ6RwpCniw8XTD9PG1W8g7gLQGJ91xfau_wl_Mj8zUSMd8C_f-a_TMIBg4yETAkCe08btQKJceouiK-_QFFIuqGqN9MAm-JbM5Ro3uiXQB4qeEz0ZiVApaFJ2NO-NzfzAPir-sRPtLwqOq2bB39jTXzb0NYOaG2Io6OYUjt-AK2qwYVmH7VahikUUSPU754pQ1Dhlt8GwH_pzdRhIXxJz0u32EGcO8AIceiX-rS3LgNlURIlqvrYfDhtRYJ91zLuF3bWPcMHxDQszgcSMuGvoaikOBQCO3OkQEbcUpKxPXoZ15hotchwVb79DBB1_Kq_bCY7lYBRpE57OwBreDwfsOb_cLfBR9id5RVbyfCjGxorxmWljMh8vEdtz9cwrp1FYLiY0lsmmtJMhH_y6ybXW0z6eZH_plGmavsQkiAbP1s7inZUvGahYHr6UrkFXxmOPIUqGlF2F83kq0xrhr8wTHlXF0nwofl4C4txQOgbymSlGy5E1taRmR54pCRCYKP9EB6HjktnDBT7MTFu74XoDasBWU_v7EREMpcAziu8miHLMcJi_Zkyu6Sq_0LhDByXuohhELfmzai5sL0nUGo3syh-4vhnLrgPFaPR9odFKLkrY08S21uaAo2pIezyw-psq9WwV6FWdAvyr56LJShCvpBnOWv7YcOMQb5cqHswOw4mvlcUjRR5p9wHTXP3KLUNcsHdIK5nIxu3KDk8ITWQtX5QE4_I-y7zV6bJkVwy7uVMgpqDYZD0iNDARnEVSOTJa03li-XRP-aLVL4xWZGuM6qkkK_aiZgHbUBDOT8RezQEsAQ4wg7A_mmF702yQ6mWjj-gtMPRJTVrMA1wlKhSALmH7-qOWvUlhkV8iD5TB_ISAsToo6ek4BNfanvJNnUULRg_Z5gjhp";

pub fn resolve_vendor_public_key(explicit: Option<&str>) -> &str {
    match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pk) => pk,
        None => DEFAULT_VENDOR_PUBLIC_KEY_B64URL,
    }
}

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
