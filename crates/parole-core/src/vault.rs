use crate::pqc::{mlock_slice, Cnsa2EncryptedEnvelope, CnsaVaultKeyring, CNSA2_SUITE_ID};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use chrono::{DateTime, Utc};
use rand::{distributions::Alphanumeric, Rng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

const VAULT_AAD_CONTEXT: &[u8] = b"parole.vault.secrets.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Github,
    Stripe,
    Openai,
    Anthropic,
    AwsAccessKey,
    AwsSecretKey,
    Slack,
    Linear,
    Resend,
    Supabase,
    /// OAuth access token brokered by `parole oauth` (refresh token kept in [`OAuthMeta`])
    Oauth,
    Generic,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Github => "github",
            ProviderKind::Stripe => "stripe",
            ProviderKind::Openai => "openai",
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::AwsAccessKey => "aws_access_key",
            ProviderKind::AwsSecretKey => "aws_secret_key",
            ProviderKind::Slack => "slack",
            ProviderKind::Linear => "linear",
            ProviderKind::Resend => "resend",
            ProviderKind::Supabase => "supabase",
            ProviderKind::Oauth => "oauth",
            ProviderKind::Generic => "generic",
        }
    }

    pub fn default_hosts(&self) -> Vec<String> {
        match self {
            ProviderKind::Github => vec![
                "api.github.com".into(),
                "uploads.github.com".into(),
                "*.githubusercontent.com".into(),
            ],
            ProviderKind::Stripe => vec!["api.stripe.com".into(), "files.stripe.com".into()],
            ProviderKind::Openai => vec!["api.openai.com".into()],
            ProviderKind::Anthropic => vec!["api.anthropic.com".into()],
            ProviderKind::AwsAccessKey | ProviderKind::AwsSecretKey => {
                vec!["*.amazonaws.com".into(), "amazonaws.com".into()]
            }
            ProviderKind::Slack => vec!["slack.com".into(), "*.slack.com".into()],
            ProviderKind::Linear => vec!["api.linear.app".into()],
            ProviderKind::Resend => vec!["api.resend.com".into()],
            ProviderKind::Supabase => vec!["*.supabase.co".into(), "api.supabase.com".into()],
            // Pinned to the resource origin at login time
            ProviderKind::Oauth | ProviderKind::Generic => vec![],
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretRecord {
    pub name: String,
    #[zeroize(skip)]
    pub provider: ProviderKind,
    pub real_value: String,
    pub phantom_token: String,
    #[zeroize(skip)]
    pub allowed_hosts: Vec<String>,
    /// Optional paired key name (e.g., AWS_ACCESS_KEY_ID <-> AWS_SECRET_ACCESS_KEY)
    pub paired_key: Option<String>,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    /// Where the real value comes from (`op://…`, `infisical:…`, `env:…`, …) so
    /// `parole refresh` can re-read it after rotation. Never the value itself. Stored inside
    /// the encrypted payload, so a tampered reference (e.g. a `cmd:` source) cannot be planted
    /// without the vault key. Absent in vaults written before external sources existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Set for OAuth secrets (`parole oauth login`): `real_value` is then the current access
    /// token and this holds the refresh token, issuer, client and scopes. Inside the encrypted
    /// payload; absent (and omitted) for ordinary secrets, so older vaults load unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<crate::oauth::OAuthMeta>,
    /// When the real value last changed (`parole set`/`refresh`/`init` with a new value). Absent
    /// until the first change; the key's age is then counted from `created_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub rotated_at: Option<DateTime<Utc>>,
    /// Set when the value is the password of a connection string (`postgres`, `mysql`, `redis`,
    /// `mongodb`, `amqp`…) that `parole init` took out of a URL. Database connections do not go
    /// through Parole's HTTP proxy, so the phantom left in the URL cannot be swapped back: the
    /// app cannot connect from inside `parole run` until a database proxy exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
}

impl SecretRecord {
    /// When the current value was set: `rotated_at`, else `created_at`.
    pub fn value_set_at(&self) -> DateTime<Utc> {
        self.rotated_at.unwrap_or(self.created_at)
    }

    /// Whole days since the current value was set.
    pub fn age_days(&self, now: DateTime<Utc>) -> i64 {
        (now - self.value_set_at()).num_days().max(0)
    }
}

impl std::fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRecord")
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("real_value", &"[REDACTED]")
            .field("phantom_token", &self.phantom_token)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("source", &self.source)
            .field("oauth", &self.oauth)
            .finish()
    }
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    version: u32,
    secrets: BTreeMap<String, SecretRecord>,
}

#[derive(Serialize, Deserialize)]
struct LegacyEncryptedEnvelopeV1 {
    version: u32,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub struct VaultStore {
    vault_dir: PathBuf,
    master_key: [u8; 32],
    cnsa_keyring: CnsaVaultKeyring,
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl VaultStore {
    pub fn open(parole_home: &Path) -> Result<Self> {
        let vault_dir = parole_home.join("vault");
        fs::create_dir_all(&vault_dir)
            .with_context(|| format!("failed to create vault dir {}", vault_dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700))?;

        let master_key = load_or_create_master_key(&vault_dir)?;
        mlock_slice(&master_key);
        let cnsa_keyring = CnsaVaultKeyring::load_or_create(&vault_dir, master_key)?;

        Ok(Self {
            vault_dir,
            master_key,
            cnsa_keyring,
        })
    }

    pub fn crypto_suite(&self) -> &'static str {
        CNSA2_SUITE_ID
    }

    fn vault_file(&self) -> PathBuf {
        self.vault_dir.join("vault.enc")
    }

    fn load_payload(&self) -> Result<VaultPayload> {
        let path = self.vault_file();
        if !path.exists() {
            return Ok(VaultPayload {
                version: 2,
                secrets: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;

        // Check version tag for CNSA 2.0 v2 (`ML-KEM-1024` + `X25519` + `AES-256-GCM` + `SHA-384`)
        let raw_val: serde_json::Value =
            serde_json::from_str(&raw).context("corrupted vault envelope JSON")?;
        let ver = raw_val.get("version").and_then(|v| v.as_u64()).unwrap_or(1);

        let mut plaintext = if ver >= 2 {
            let env2: Cnsa2EncryptedEnvelope =
                serde_json::from_value(raw_val).context("corrupted CNSA 2.0 v2 vault envelope")?;
            self.cnsa_keyring.open(&env2, VAULT_AAD_CONTEXT)?
        } else {
            let env1: LegacyEncryptedEnvelopeV1 =
                serde_json::from_value(raw_val).context("corrupted v1 vault envelope")?;
            let nonce_bytes = B64
                .decode(&env1.nonce_b64)
                .context("invalid vault nonce base64")?;
            if nonce_bytes.len() != 12 {
                return Err(anyhow!("invalid vault nonce length"));
            }
            let ciphertext = B64
                .decode(&env1.ciphertext_b64)
                .context("invalid vault ciphertext base64")?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.master_key));
            cipher
                .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
                .map_err(|_| anyhow!("failed to decrypt v1 vault"))?
        };

        let payload: VaultPayload =
            serde_json::from_slice(&plaintext).context("invalid decrypted vault payload")?;
        plaintext.zeroize();
        Ok(payload)
    }

    fn save_payload(&self, payload: &VaultPayload) -> Result<()> {
        let mut plaintext = serde_json::to_vec(payload)?;
        let env = self.cnsa_keyring.seal(&plaintext, VAULT_AAD_CONTEXT)?;
        plaintext.zeroize();

        let encoded = serde_json::to_string_pretty(&env)?;
        let tmp_path = self.vault_dir.join("vault.enc.tmp");
        fs::write(&tmp_path, encoded)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, self.vault_file())?;
        Ok(())
    }

    pub fn upsert_secret(
        &self,
        name: &str,
        real_value: &str,
        explicit_hosts: Option<Vec<String>>,
        paired_key: Option<String>,
    ) -> Result<SecretRecord> {
        self.upsert_secret_with_source(name, real_value, explicit_hosts, paired_key, None)
    }

    /// Like [`upsert_secret`](Self::upsert_secret), also recording where the value came from.
    /// `source = None` clears any earlier source: a value typed in by hand is the new truth.
    pub fn upsert_secret_with_source(
        &self,
        name: &str,
        real_value: &str,
        explicit_hosts: Option<Vec<String>>,
        paired_key: Option<String>,
        source: Option<String>,
    ) -> Result<SecretRecord> {
        let mut payload = self.load_payload()?;

        // Reuse existing phantom token if updating the same secret name so .env stays stable
        let provider = detect_provider(name, real_value);
        let phantom_token = if let Some(existing) = payload.secrets.get(name) {
            existing.phantom_token.clone()
        } else {
            generate_phantom_token(name, provider, real_value)
        };
        // Age tracking: the first vaulting stays `created_at`; a new value is a rotation.
        let (created_at, rotated_at, connection) = match payload.secrets.get(name) {
            Some(existing) if existing.real_value == real_value => (
                existing.created_at,
                existing.rotated_at,
                existing.connection.clone(),
            ),
            Some(existing) => (existing.created_at, Some(Utc::now()), existing.connection.clone()),
            None => (Utc::now(), None, None),
        };

        let allowed_hosts = explicit_hosts
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| provider.default_hosts());

        let record = SecretRecord {
            name: name.to_string(),
            provider,
            real_value: real_value.to_string(),
            phantom_token,
            allowed_hosts,
            paired_key,
            created_at,
            source,
            oauth: None,
            rotated_at,
            connection,
        };

        payload.secrets.insert(name.to_string(), record.clone());
        self.save_payload(&payload)?;
        Ok(record)
    }

    /// Replaces only the real value of an existing secret (phantom, hosts, provider, pairing and
    /// source are kept), for `parole refresh`. Returns `Ok(false)` if the value was unchanged.
    pub fn replace_value(&self, name: &str, real_value: &str) -> Result<bool> {
        let mut payload = self.load_payload()?;
        let rec = payload
            .secrets
            .get_mut(name)
            .ok_or_else(|| anyhow!("secret '{}' not found", name))?;
        if rec.real_value == real_value {
            return Ok(false);
        }
        rec.real_value.zeroize();
        rec.real_value = real_value.to_string();
        rec.rotated_at = Some(Utc::now());
        self.save_payload(&payload)?;
        Ok(true)
    }

    /// Stores (or replaces) an OAuth secret: `access_token` becomes the injected value, the
    /// phantom is reused when the name already exists, and the secret is pinned to `hosts`.
    pub fn upsert_oauth_secret(
        &self,
        name: &str,
        access_token: &str,
        hosts: Vec<String>,
        meta: crate::oauth::OAuthMeta,
    ) -> Result<SecretRecord> {
        let mut payload = self.load_payload()?;
        let phantom_token = match payload.secrets.get(name) {
            Some(existing) => existing.phantom_token.clone(),
            None => generate_phantom_token(name, ProviderKind::Oauth, access_token),
        };
        let created_at = payload
            .secrets
            .get(name)
            .map(|e| e.created_at)
            .unwrap_or_else(Utc::now);
        let record = SecretRecord {
            name: name.to_string(),
            provider: ProviderKind::Oauth,
            real_value: access_token.to_string(),
            phantom_token,
            allowed_hosts: hosts,
            paired_key: None,
            created_at,
            source: None,
            oauth: Some(meta),
            // OAuth access tokens are refreshed by paroled; the grant's age is what matters.
            rotated_at: None,
            connection: None,
        };
        payload.secrets.insert(name.to_string(), record.clone());
        self.save_payload(&payload)?;
        Ok(record)
    }

    /// Replaces the access token and OAuth metadata of an existing OAuth secret (after a
    /// refresh or a policy change), keeping its phantom and pinned hosts.
    pub fn update_oauth_secret(
        &self,
        name: &str,
        access_token: &str,
        meta: crate::oauth::OAuthMeta,
    ) -> Result<SecretRecord> {
        let mut payload = self.load_payload()?;
        let rec = payload
            .secrets
            .get_mut(name)
            .filter(|r| r.oauth.is_some())
            .ok_or_else(|| anyhow!("OAuth secret '{}' not found", name))?;
        rec.real_value.zeroize();
        rec.real_value = access_token.to_string();
        rec.oauth = Some(meta);
        let out = rec.clone();
        self.save_payload(&payload)?;
        Ok(out)
    }

    /// Records that `name` is the password of a `scheme://` connection string (see
    /// [`SecretRecord::connection`]).
    pub fn mark_connection(&self, name: &str, scheme: &str) -> Result<()> {
        let mut payload = self.load_payload()?;
        let rec = payload
            .secrets
            .get_mut(name)
            .ok_or_else(|| anyhow!("secret '{}' not found", name))?;
        if rec.connection.as_deref() != Some(scheme) {
            rec.connection = Some(scheme.to_string());
            self.save_payload(&payload)?;
        }
        Ok(())
    }

    pub fn remove_secret(&self, name: &str) -> Result<bool> {
        let mut payload = self.load_payload()?;
        let existed = payload.secrets.remove(name).is_some();
        if existed {
            self.save_payload(&payload)?;
        }
        Ok(existed)
    }

    pub fn list_secrets(&self) -> Result<Vec<SecretRecord>> {
        let payload = self.load_payload()?;
        Ok(payload.secrets.into_values().collect())
    }

    pub fn get_by_name(&self, name: &str) -> Result<Option<SecretRecord>> {
        let payload = self.load_payload()?;
        Ok(payload.secrets.get(name).cloned())
    }

    fn blob_file(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(anyhow!("invalid vault blob name"));
        }
        Ok(self.vault_dir.join(format!("{}.enc", name)))
    }

    /// Stores private bytes that are not a secret for agents (no phantom, never injected), sealed
    /// with the vault keys in `vault/<name>.enc`. Used for the phone-approver pairing.
    pub fn seal_blob(&self, name: &str, data: &[u8]) -> Result<()> {
        let path = self.blob_file(name)?;
        let aad = format!("parole.vault.blob.v1/{}", name);
        let env = self.cnsa_keyring.seal(data, aad.as_bytes())?;
        let tmp = path.with_extension("enc.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&env)?)?;
        #[cfg(unix)]
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Reads a blob written by [`Self::seal_blob`]. `None` when there is none.
    pub fn open_blob(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.blob_file(name)?;
        let raw = match fs::read_to_string(&path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let env: Cnsa2EncryptedEnvelope = serde_json::from_str(&raw).context("corrupted vault blob")?;
        let aad = format!("parole.vault.blob.v1/{}", name);
        Ok(Some(self.cnsa_keyring.open(&env, aad.as_bytes())?))
    }

    /// Deletes a blob. `false` when there was none.
    pub fn remove_blob(&self, name: &str) -> Result<bool> {
        let path = self.blob_file(name)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

pub fn detect_provider(name: &str, value: &str) -> ProviderKind {
    let upper = name.to_ascii_uppercase();
    if value.starts_with("ghp_")
        || value.starts_with("github_pat_")
        || value.starts_with("gho_")
        || value.starts_with("ghs_")
        || upper.contains("GITHUB")
    {
        return ProviderKind::Github;
    }
    if value.starts_with("sk_live_")
        || value.starts_with("sk_test_")
        || value.starts_with("rk_live_")
        || value.starts_with("rk_test_")
        || upper.contains("STRIPE")
    {
        return ProviderKind::Stripe;
    }
    if value.starts_with("sk-ant-") || upper.contains("ANTHROPIC") {
        return ProviderKind::Anthropic;
    }
    if value.starts_with("sk-") || upper.contains("OPENAI") {
        return ProviderKind::Openai;
    }
    if ((value.starts_with("AKIA") || value.starts_with("ASIA")) && value.len() >= 16)
        || upper == "AWS_ACCESS_KEY_ID"
    {
        return ProviderKind::AwsAccessKey;
    }
    if upper == "AWS_SECRET_ACCESS_KEY" || upper.ends_with("_AWS_SECRET_KEY") {
        return ProviderKind::AwsSecretKey;
    }
    if value.starts_with("xoxb-") || value.starts_with("xoxp-") || upper.contains("SLACK") {
        return ProviderKind::Slack;
    }
    if value.starts_with("lin_api_") || upper.contains("LINEAR") {
        return ProviderKind::Linear;
    }
    if value.starts_with("re_") || upper.contains("RESEND") {
        return ProviderKind::Resend;
    }
    if upper.contains("SUPABASE") {
        return ProviderKind::Supabase;
    }
    ProviderKind::Generic
}

pub fn generate_phantom_token(name: &str, provider: ProviderKind, real_value: &str) -> String {
    let mut rng = rand::thread_rng();
    let rand_alnum = |len: usize, rng: &mut rand::rngs::ThreadRng| -> String {
        (0..len).map(|_| rng.sample(Alphanumeric) as char).collect()
    };
    let rand_upper_alnum = |len: usize, rng: &mut rand::rngs::ThreadRng| -> String {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        (0..len)
            .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
            .collect()
    };

    match provider {
        ProviderKind::Stripe => {
            if real_value.starts_with("sk_test_") {
                format!("sk_test_parole_{}", rand_alnum(24, &mut rng))
            } else {
                format!("sk_live_parole_{}", rand_alnum(24, &mut rng))
            }
        }
        ProviderKind::Github => format!("ghp_parole_{}", rand_alnum(29, &mut rng)),
        ProviderKind::Openai => format!("sk-parole-{}", rand_alnum(32, &mut rng)),
        ProviderKind::Anthropic => format!("sk-ant-parole-{}", rand_alnum(32, &mut rng)),
        ProviderKind::AwsAccessKey => {
            // Exact 20-char AKIA format so AWS SDKs pass client-side validation
            format!("AKIAPAROLE{}", rand_upper_alnum(10, &mut rng))
        }
        ProviderKind::AwsSecretKey => {
            // Exact 40-char AWS secret format
            format!("paroleAwsSecret{}", rand_alnum(25, &mut rng))
        }
        ProviderKind::Slack => format!("xoxb-parole-{}", rand_alnum(24, &mut rng)),
        ProviderKind::Linear => format!("lin_api_parole_{}", rand_alnum(24, &mut rng)),
        ProviderKind::Resend => format!("re_parole_{}", rand_alnum(24, &mut rng)),
        ProviderKind::Oauth => format!("oauth_parole_{}", rand_alnum(32, &mut rng)),
        ProviderKind::Supabase | ProviderKind::Generic => {
            let slug: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .take(20)
                .collect();
            format!("parole_phantom_{}_{}", slug, rand_alnum(20, &mut rng))
        }
    }
}

pub fn is_likely_secret_var(name: &str, value: &str) -> bool {
    if value.is_empty()
        || value.contains("parole_")
        || value.starts_with("AKIAPAROLE")
        || value.starts_with("sk-parole-")
        || value.starts_with("sk-ant-parole-")
        || value.starts_with("xoxb-parole-")
        || value.starts_with("paroleAwsSecret")
    {
        return false;
    }

    let upper = name.to_ascii_uppercase();
    // Skip obvious public/config variables
    if upper.starts_with("NEXT_PUBLIC_")
        || upper.starts_with("VITE_PUBLIC_")
        || matches!(
            upper.as_str(),
            "PORT"
                | "HOST"
                | "NODE_ENV"
                | "RUST_LOG"
                | "ENVIRONMENT"
                | "APP_ENV"
                | "AWS_REGION"
                | "AWS_DEFAULT_REGION"
                | "TZ"
                | "DEBUG"
        )
    {
        return false;
    }

    // Identifiers named after a provider (`SLACK_CHANNEL_ID`, `S3_BUCKET`, `GITHUB_ORG`) are not
    // credentials, unless the value itself is key-shaped.
    const ID_SUFFIXES: &[&str] = &[
        "_CHANNEL", "_CHANNEL_ID", "_CHANNELS", "_BUCKET", "_BUCKET_NAME", "_REGION", "_ORG",
        "_OWNER", "_REPO", "_USERNAME", "_USER", "_EMAIL", "_TEAM_ID", "_WORKSPACE",
    ];
    let key_shaped_value = [
        "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "sk_live_", "sk_test_", "rk_live_",
        "rk_test_", "sk-", "xoxb-", "xoxp-", "xoxa-", "AKIA", "ASIA", "lin_api_",
    ]
    .iter()
    .any(|p| value.starts_with(p));
    if ID_SUFFIXES.iter().any(|s| upper.ends_with(s)) && !key_shaped_value {
        return false;
    }

    let provider = detect_provider(name, value);
    if provider != ProviderKind::Generic {
        return true;
    }

    let secret_markers = [
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "AUTH_KEY",
        "ACCESS_KEY",
        "SERVICE_ROLE",
        "WEBHOOK_SECRET",
    ];
    secret_markers.iter().any(|m| upper.contains(m))
}

#[derive(Debug, Clone)]
pub struct MigratedVar {
    pub name: String,
    pub provider: ProviderKind,
    pub phantom_token: String,
    pub allowed_hosts: Vec<String>,
    /// The `.env` variable the value came from (differs from `name` for connection-string
    /// passwords and for a variant file whose value clashes with an existing secret).
    pub env_var: String,
    /// `Some(scheme)` when only the password of a connection string was vaulted.
    pub connection: Option<String>,
}

/// Scans a `.env` file, imports real secrets into `VaultStore`, and rewrites `.env`
/// in-place with format-preserving phantom tokens while keeping comments & non-secrets intact.
pub fn migrate_dotenv_file(dotenv_path: &Path, vault: &VaultStore) -> Result<Vec<MigratedVar>> {
    migrate_dotenv_file_with_resolver(dotenv_path, vault, None)
}

/// A value in `.env` that is a reference to an external secret store (e.g. `op://vault/item/field`)
/// and how to resolve it: returns `Ok(Some((real_value, source_ref)))` for references it handles,
/// `Ok(None)` for ordinary values.
pub type ReferenceResolver<'a> =
    dyn FnMut(&str, &str) -> Result<Option<(zeroize::Zeroizing<String>, String)>> + 'a;

/// [`migrate_dotenv_file`] with an optional resolver for secret-store references. A value the
/// resolver recognises is vaulted whatever its variable name, with the reference recorded as its
/// source, so the reference itself is never mistaken for the secret.
pub fn migrate_dotenv_file_with_resolver(
    dotenv_path: &Path,
    vault: &VaultStore,
    resolver: Option<&mut ReferenceResolver<'_>>,
) -> Result<Vec<MigratedVar>> {
    migrate_dotenv_file_opts(
        dotenv_path,
        vault,
        MigrateOptions {
            resolver,
            ..Default::default()
        },
    )
}

/// How [`migrate_dotenv_file_opts`] treats a file.
#[derive(Default)]
pub struct MigrateOptions<'r, 'a> {
    pub resolver: Option<&'r mut ReferenceResolver<'a>>,
    /// Vault the password inside connection strings (`postgres://user:PASS@host/db`) to remote
    /// hosts, leaving a phantom in the URL. Loopback hosts are left alone.
    pub connection_passwords: bool,
    /// For variant files (`.env.production` -> `PRODUCTION`): when the vault already holds the
    /// same name with a *different* value, the value is vaulted as `<NAME>__<SUFFIX>` instead of
    /// replacing it (both files keep working, each with its own phantom).
    pub variant_suffix: Option<String>,
}

/// URL schemes whose password [`find_connection_password`] takes out: databases and brokers that
/// clients reach directly, not through an HTTP proxy.
pub const CONNECTION_SCHEMES: &[&str] = &[
    "postgres",
    "postgresql",
    "mysql",
    "mysql2",
    "mariadb",
    "redis",
    "rediss",
    "mongodb",
    "mongodb+srv",
    "amqp",
    "amqps",
    "mssql",
    "sqlserver",
    "clickhouse",
    "cockroachdb",
];

/// The password inside a connection string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPassword {
    pub scheme: String,
    /// As written in the URL (still percent-encoded if it was).
    pub password: String,
    pub host: String,
}

impl ConnectionPassword {
    pub fn is_loopback(&self) -> bool {
        let h = self
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        h == "localhost" || h == "::1" || h == "0.0.0.0" || h.starts_with("127.") || h.is_empty()
    }
}

/// Finds `scheme://user:PASSWORD@host…` in a value (also `jdbc:` URLs). Placeholders
/// (`${DB_PASS}`, `password`, `changeme`, …) and phantoms are ignored.
pub fn find_connection_password(value: &str) -> Option<ConnectionPassword> {
    let v = value.trim();
    let v = v.strip_prefix("jdbc:").unwrap_or(v);
    let (scheme, rest) = v.split_once("://")?;
    let scheme_l = scheme.to_ascii_lowercase();
    if !CONNECTION_SCHEMES.contains(&scheme_l.as_str()) {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at = authority.rfind('@')?;
    let (_user, password) = authority[..at].split_once(':')?;
    let host_part = &authority[at + 1..];
    let host = if let Some(stripped) = host_part.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("").to_string()
    } else {
        host_part.split([':', ',']).next().unwrap_or("").to_string()
    };
    let pl = password.to_ascii_lowercase();
    if password.is_empty()
        || password.starts_with('$')
        || password.starts_with('<')
        || pl.contains("parole")
        || matches!(
            pl.as_str(),
            "password"
                | "pass"
                | "passwd"
                | "secret"
                | "changeme"
                | "change_me"
                | "xxx"
                | "xxxx"
                | "****"
                | "example"
                | "placeholder"
        )
    {
        return None;
    }
    Some(ConnectionPassword {
        scheme: scheme_l,
        password: password.to_string(),
        host,
    })
}

fn variant_name(vault: &VaultStore, key: &str, value: &str, suffix: Option<&str>) -> Result<String> {
    if let Some(sfx) = suffix {
        if let Some(existing) = vault.get_by_name(key)? {
            if existing.real_value != value {
                return Ok(format!("{key}__{sfx}"));
            }
        }
    }
    Ok(key.to_string())
}

/// [`migrate_dotenv_file_with_resolver`] with all options (see [`MigrateOptions`]).
pub fn migrate_dotenv_file_opts(
    dotenv_path: &Path,
    vault: &VaultStore,
    opts: MigrateOptions<'_, '_>,
) -> Result<Vec<MigratedVar>> {
    let MigrateOptions {
        mut resolver,
        connection_passwords,
        variant_suffix,
    } = opts;
    let suffix = variant_suffix.as_deref();
    let content = fs::read_to_string(dotenv_path)
        .with_context(|| format!("failed to read {}", dotenv_path.display()))?;

    // First pass: collect candidate secrets so we can pair AWS_ACCESS_KEY_ID <-> AWS_SECRET_ACCESS_KEY
    let mut raw_vars: BTreeMap<String, String> = BTreeMap::new();
    for line in content.lines() {
        if let Some((k, v)) = parse_dotenv_assignment(line) {
            raw_vars.insert(k, v);
        }
    }

    let has_aws_pair =
        raw_vars.contains_key("AWS_ACCESS_KEY_ID") && raw_vars.contains_key("AWS_SECRET_ACCESS_KEY");

    let mut migrated = Vec::new();
    let mut out_lines = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }

        if let Some((key, val)) = parse_dotenv_assignment(line) {
            let resolved = match resolver.as_mut() {
                Some(r) => r(&key, &val)?,
                None => None,
            };
            if resolved.is_some() || is_likely_secret_var(&key, &val) {
                let paired = if has_aws_pair && key == "AWS_ACCESS_KEY_ID" {
                    Some("AWS_SECRET_ACCESS_KEY".to_string())
                } else if has_aws_pair && key == "AWS_SECRET_ACCESS_KEY" {
                    Some("AWS_ACCESS_KEY_ID".to_string())
                } else {
                    None
                };

                let rec = match &resolved {
                    Some((real, source)) => {
                        let name = variant_name(vault, &key, real, suffix)?;
                        vault.upsert_secret_with_source(
                            &name,
                            real,
                            None,
                            paired,
                            Some(source.clone()),
                        )?
                    }
                    None => {
                        let name = variant_name(vault, &key, &val, suffix)?;
                        // A renamed AWS key's partner is renamed the same way (it differs too,
                        // or the pair would not have clashed).
                        let paired = paired.map(|p| match suffix {
                            Some(sfx) if name != key => format!("{p}__{sfx}"),
                            _ => p,
                        });
                        vault.upsert_secret(&name, &val, None, paired)?
                    }
                };
                let has_export = trimmed.starts_with("export ");
                let prefix = if has_export { "export " } else { "" };
                out_lines.push(format!("{}{}={}", prefix, key, rec.phantom_token));
                migrated.push(MigratedVar {
                    name: rec.name.clone(),
                    provider: rec.provider,
                    phantom_token: rec.phantom_token.clone(),
                    allowed_hosts: rec.allowed_hosts.clone(),
                    env_var: key,
                    connection: None,
                });
                continue;
            }
            if connection_passwords {
                if let Some(cp) = find_connection_password(&val) {
                    if !cp.is_loopback() {
                        let base = format!("{key}_PASSWORD");
                        let name = variant_name(vault, &base, &cp.password, suffix)?;
                        let rec = vault.upsert_secret(&name, &cp.password, None, None)?;
                        vault.mark_connection(&name, &cp.scheme)?;
                        out_lines.push(line.replacen(
                            &format!(":{}@", cp.password),
                            &format!(":{}@", rec.phantom_token),
                            1,
                        ));
                        migrated.push(MigratedVar {
                            name: rec.name.clone(),
                            provider: rec.provider,
                            phantom_token: rec.phantom_token.clone(),
                            allowed_hosts: rec.allowed_hosts.clone(),
                            env_var: key,
                            connection: Some(cp.scheme),
                        });
                        continue;
                    }
                }
            }
        }
        out_lines.push(line.to_string());
    }

    let mut rewritten = out_lines.join("\n");
    if content.ends_with('\n') {
        rewritten.push('\n');
    }
    fs::write(dotenv_path, rewritten)?;
    Ok(migrated)
}

/// `.env` files `parole init` migrates in `dir`: `.env` first, then variants such as
/// `.env.local`, `.env.development`, `.env.production`, `.env.test`, `.env.staging.local`.
/// Templates (`.env.example`, `.sample`, `.template`, `.dist`, `.defaults`, `.schema`, `.tpl`),
/// encrypted `.env.vault` files, dotenvx `.env.keys`, backups and editor leftovers are skipped.
pub fn discover_dotenv_files(dir: &Path) -> Vec<PathBuf> {
    const SKIP_PARTS: &[&str] = &[
        "example", "examples", "sample", "samples", "template", "templates", "tpl", "dist",
        "default", "defaults", "schema", "vault", "bak", "backup", "orig", "old", "swp", "tmp",
        "save", "parole-bak", "keys",
    ];
    let mut out = Vec::new();
    let primary = dir.join(".env");
    if primary.is_file() {
        out.push(primary);
    }
    let mut variants = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(rest) = name.strip_prefix(".env.") else {
                continue;
            };
            if rest.is_empty() || rest.ends_with('~') || !e.path().is_file() {
                continue;
            }
            let parts: Vec<String> = rest.split('.').map(|p| p.to_ascii_lowercase()).collect();
            if parts.iter().any(|p| SKIP_PARTS.contains(&p.as_str())) {
                continue;
            }
            variants.push(e.path());
        }
    }
    variants.sort();
    out.extend(variants);
    out
}

/// `PRODUCTION` for `.env.production`, `DEVELOPMENT_LOCAL` for `.env.development.local`;
/// `None` for `.env` itself.
pub fn dotenv_variant_suffix(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().to_string();
    let rest = name.strip_prefix(".env.")?;
    let s: String = rest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parses one `KEY=value` line of a `.env` file (comments, `export`, quotes handled).
pub fn parse_dotenv_assignment(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
    let (raw_k, raw_v) = body.split_once('=')?;
    let key = raw_k.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut val = raw_v.trim();
    if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
        || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
    {
        val = &val[1..val.len() - 1];
    } else if let Some((before_comment, _)) = val.split_once(" #") {
        val = before_comment.trim();
    }
    Some((key.to_string(), val.to_string()))
}

pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.split(':').next().unwrap_or(&host);
    let pat = pattern.to_ascii_lowercase();
    if pat == "*" {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{}", suffix));
    }
    host == pat
}

fn load_or_create_master_key(vault_dir: &Path) -> Result<[u8; 32]> {
    // 1. Explicit env override (used for isolated testing / headless servers)
    if let Ok(hex_key) = std::env::var("PAROLE_MASTER_KEY") {
        let decoded = hex::decode(hex_key.trim())
            .context("PAROLE_MASTER_KEY must be 64 hex chars (32 bytes)")?;
        if decoded.len() != 32 {
            return Err(anyhow!("PAROLE_MASTER_KEY must decode to exactly 32 bytes"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }

    let key_file = vault_dir.join("master.key");
    if key_file.exists() {
        let hex_str = fs::read_to_string(&key_file)?;
        let decoded = hex::decode(hex_str.trim()).context("corrupted master.key")?;
        if decoded.len() != 32 {
            return Err(anyhow!("invalid master.key length"));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Ok(out);
    }

    // 2. Migrate a key left in the macOS Keychain by older versions. The Keychain item was
    //    created by `/usr/bin/security`, so any process of the same user (including a
    //    sandboxed agent) could read it back silently. The key now lives only in `vault/`,
    //    which the sandbox denies.
    #[cfg(target_os = "macos")]
    {
        let account = format!("vault:{}", vault_dir.display());
        if let Ok(output) = std::process::Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", "sh.parole.vault", "-a", &account, "-w"])
            .output()
        {
            if output.status.success() {
                let s = String::from_utf8_lossy(&output.stdout);
                if let Ok(decoded) = hex::decode(s.trim()) {
                    if decoded.len() == 32 {
                        let mut out = [0u8; 32];
                        out.copy_from_slice(&decoded);
                        write_master_key_file(&key_file, &out)?;
                        let _ = std::process::Command::new("/usr/bin/security")
                            .args(["delete-generic-password", "-s", "sh.parole.vault", "-a", &account])
                            .output();
                        return Ok(out);
                    }
                }
            }
        }
    }

    // 3. New key: 0600 file inside the 0700 vault directory (denied to the sandbox)
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    write_master_key_file(&key_file, &key)?;
    Ok(key)
}

fn write_master_key_file(key_file: &Path, key: &[u8; 32]) -> Result<()> {
    fs::write(key_file, hex::encode(key))?;
    #[cfg(unix)]
    fs::set_permissions(key_file, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(test)]
mod source_field_tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "parole-vault-src-{}-{}-{}",
            tag,
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// A vault written before `source` existed (no such key in the sealed JSON) must still load.
    #[test]
    fn vault_without_source_field_still_loads() {
        let home = temp_home("legacy");
        let vault = VaultStore::open(&home).unwrap();
        let legacy_payload = serde_json::json!({
            "version": 2,
            "secrets": {
                "OPENAI_API_KEY": {
                    "name": "OPENAI_API_KEY",
                    "provider": "openai",
                    "real_value": "sk-legacy-real-value",
                    "phantom_token": "sk-parole-legacyphantom",
                    "allowed_hosts": ["api.openai.com"],
                    "paired_key": null,
                    "created_at": "2026-11-01T00:00:00Z"
                }
            }
        });
        let plaintext = serde_json::to_vec(&legacy_payload).unwrap();
        let env = vault.cnsa_keyring.seal(&plaintext, VAULT_AAD_CONTEXT).unwrap();
        fs::write(vault.vault_file(), serde_json::to_string(&env).unwrap()).unwrap();

        let rec = vault.get_by_name("OPENAI_API_KEY").unwrap().unwrap();
        assert_eq!(rec.real_value, "sk-legacy-real-value");
        assert_eq!(rec.source, None);

        // Updating it keeps the phantom; `source` is omitted when absent and older code
        // ignores it when present (serde skips unknown fields), so both directions load.
        vault
            .upsert_secret_with_source(
                "OPENAI_API_KEY",
                "sk-new",
                None,
                None,
                Some("op://Private/OpenAI/credential".into()),
            )
            .unwrap();
        let rec = vault.get_by_name("OPENAI_API_KEY").unwrap().unwrap();
        assert_eq!(rec.phantom_token, "sk-parole-legacyphantom");
        assert_eq!(rec.source.as_deref(), Some("op://Private/OpenAI/credential"));
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn plain_upsert_clears_source_and_replace_value_keeps_it() {
        let home = temp_home("replace");
        let vault = VaultStore::open(&home).unwrap();
        vault
            .upsert_secret_with_source(
                "API_TOKEN",
                "one",
                Some(vec!["api.example.com".into()]),
                None,
                Some("env:X".into()),
            )
            .unwrap();
        assert!(!vault.replace_value("API_TOKEN", "one").unwrap());
        assert!(vault.replace_value("API_TOKEN", "two").unwrap());
        let rec = vault.get_by_name("API_TOKEN").unwrap().unwrap();
        assert_eq!(rec.real_value, "two");
        assert_eq!(rec.source.as_deref(), Some("env:X"));
        assert_eq!(rec.allowed_hosts, vec!["api.example.com".to_string()]);
        vault.upsert_secret("API_TOKEN", "three", None, None).unwrap();
        assert_eq!(vault.get_by_name("API_TOKEN").unwrap().unwrap().source, None);
        let _ = fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "parole-vault-mig-{}-{}-{}",
            tag,
            std::process::id(),
            rand::thread_rng().gen::<u32>()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn connection_passwords_are_found_and_placeholders_skipped() {
        let c = find_connection_password("postgres://app:pgSECRET123@db.internal:5432/app").unwrap();
        assert_eq!((c.scheme.as_str(), c.password.as_str(), c.host.as_str()), ("postgres", "pgSECRET123", "db.internal"));
        assert!(!c.is_loopback());
        for (url, pw, host) in [
            ("mysql://root:my%40pw@mysql.example.com/db", "my%40pw", "mysql.example.com"),
            ("redis://:redisPw9@cache:6379/0", "redisPw9", "cache"),
            ("rediss://default:r3d1s@[::1]:6380", "r3d1s", "::1"),
            ("mongodb+srv://u:m0ng0Pw@cluster0.abc.mongodb.net/db?retryWrites=true", "m0ng0Pw", "cluster0.abc.mongodb.net"),
            ("amqps://guest:rabbitPw@mq.example.com/vhost", "rabbitPw", "mq.example.com"),
            ("jdbc:postgresql://u:jdbcPw@db:5432/x", "jdbcPw", "db"),
        ] {
            let c = find_connection_password(url).unwrap_or_else(|| panic!("{url}"));
            assert_eq!((c.password.as_str(), c.host.as_str()), (pw, host), "{url}");
        }
        assert!(find_connection_password("rediss://default:r3d1s@[::1]:6380").unwrap().is_loopback());
        assert!(find_connection_password("postgres://u:pw1234@localhost/db").unwrap().is_loopback());
        assert!(find_connection_password("postgres://u:pw1234@127.0.0.1/db").unwrap().is_loopback());
        for none in [
            "postgres://app@db/app",                       // no password
            "postgres://app:${DB_PASSWORD}@db/app",        // interpolation
            "postgres://app:password@db/app",              // placeholder
            "postgres://app:parole_phantom_x_abc@db/app",  // already a phantom
            "https://user:pw123456@example.com/",          // not a database
            "not a url",
        ] {
            assert!(find_connection_password(none).is_none(), "{none}");
        }
    }

    #[test]
    fn discovers_dotenv_variants_but_not_templates() {
        let d = temp_dir("disc");
        for f in [
            ".env", ".env.local", ".env.production", ".env.development.local", ".env.test",
            ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.local.example",
            ".env.vault", ".env.keys", ".env.bak", ".env.production~", ".envrc", "env.txt",
        ] {
            fs::write(d.join(f), "X=1\n").unwrap();
        }
        let names: Vec<String> = discover_dotenv_files(&d)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            names,
            vec![".env", ".env.development.local", ".env.local", ".env.production", ".env.test"]
        );
        assert_eq!(dotenv_variant_suffix(Path::new("/x/.env.production")).as_deref(), Some("PRODUCTION"));
        assert_eq!(dotenv_variant_suffix(Path::new(".env.development.local")).as_deref(), Some("DEVELOPMENT_LOCAL"));
        assert_eq!(dotenv_variant_suffix(Path::new(".env")), None);
    }

    #[test]
    fn migration_vaults_db_passwords_and_keeps_variant_values_apart() {
        let home = temp_dir("home");
        let proj = temp_dir("proj");
        let vault = VaultStore::open(&home).unwrap();
        let dev_key = "sk_test_51DevDevDevDevDevDevDevDevDev";
        let prod_key = "sk_live_51ProdProdProdProdProdProdProd";
        fs::write(
            proj.join(".env"),
            format!(
                "STRIPE_SECRET_KEY={dev_key}\nDATABASE_URL=\"postgres://app:pgRemotePw1@db.internal:5432/app\"\n\
                 LOCAL_DB=postgres://u:localpw1@localhost/dev\nPORT=3000\n"
            ),
        )
        .unwrap();
        fs::write(
            proj.join(".env.production"),
            format!("STRIPE_SECRET_KEY={prod_key}\nSAME={dev_key}\n"),
        )
        .unwrap();

        let m1 = migrate_dotenv_file_opts(
            &proj.join(".env"),
            &vault,
            MigrateOptions { connection_passwords: true, ..Default::default() },
        )
        .unwrap();
        let db = m1.iter().find(|m| m.env_var == "DATABASE_URL").unwrap();
        assert_eq!(db.name, "DATABASE_URL_PASSWORD");
        assert_eq!(db.connection.as_deref(), Some("postgres"));
        assert!(db.allowed_hosts.is_empty(), "a DB password is pinned to no HTTP host");
        let env = fs::read_to_string(proj.join(".env")).unwrap();
        assert!(env.contains(&format!(
            "DATABASE_URL=\"postgres://app:{}@db.internal:5432/app\"",
            db.phantom_token
        )), "{env}");
        assert!(!env.contains("pgRemotePw1") && !env.contains(dev_key));
        // Loopback databases are left alone; so are ordinary settings.
        assert!(env.contains("LOCAL_DB=postgres://u:localpw1@localhost/dev") && env.contains("PORT=3000"));
        let rec = vault.get_by_name("DATABASE_URL_PASSWORD").unwrap().unwrap();
        assert_eq!(rec.real_value, "pgRemotePw1");
        assert_eq!(rec.connection.as_deref(), Some("postgres"));

        let m2 = migrate_dotenv_file_opts(
            &proj.join(".env.production"),
            &vault,
            MigrateOptions {
                connection_passwords: true,
                variant_suffix: dotenv_variant_suffix(&proj.join(".env.production")),
                ..Default::default()
            },
        )
        .unwrap();
        // A different value under the same name gets its own secret and phantom...
        let prod = m2.iter().find(|m| m.env_var == "STRIPE_SECRET_KEY").unwrap();
        assert_eq!(prod.name, "STRIPE_SECRET_KEY__PRODUCTION");
        assert_eq!(vault.get_by_name("STRIPE_SECRET_KEY").unwrap().unwrap().real_value, dev_key);
        assert_eq!(vault.get_by_name("STRIPE_SECRET_KEY__PRODUCTION").unwrap().unwrap().real_value, prod_key);
        let penv = fs::read_to_string(proj.join(".env.production")).unwrap();
        assert!(penv.contains(&format!("STRIPE_SECRET_KEY={}", prod.phantom_token)));
        assert!(!penv.contains(prod_key));
        // ...while the variable name the app reads is unchanged.
        assert!(m2.iter().all(|m| !m.name.is_empty()));

        // Without the option, connection strings are untouched.
        fs::write(proj.join(".env.local"), "DATABASE_URL=postgres://a:keepMe123@db.example.com/x\n").unwrap();
        let m3 = migrate_dotenv_file_opts(&proj.join(".env.local"), &vault, MigrateOptions::default()).unwrap();
        assert!(m3.is_empty());
        assert!(fs::read_to_string(proj.join(".env.local")).unwrap().contains("keepMe123"));

        // Running again is a no-op: phantoms are recognised.
        let again = migrate_dotenv_file_opts(
            &proj.join(".env"),
            &vault,
            MigrateOptions { connection_passwords: true, ..Default::default() },
        )
        .unwrap();
        assert!(again.is_empty(), "{:?}", again);
    }

    #[test]
    fn rotation_timestamps() {
        let home = temp_dir("rot");
        let v = VaultStore::open(&home).unwrap();
        let a = v.upsert_secret("K", "value-one-123456", None, None).unwrap();
        assert!(a.rotated_at.is_none());
        let b = v.upsert_secret("K", "value-one-123456", None, None).unwrap();
        assert_eq!((b.created_at, b.rotated_at), (a.created_at, None));
        let c = v.upsert_secret("K", "value-two-123456", None, None).unwrap();
        assert_eq!(c.created_at, a.created_at);
        assert!(c.rotated_at.is_some());
        assert_eq!(c.phantom_token, a.phantom_token);
        assert!(v.replace_value("K", "value-three-1234").unwrap());
        let d = v.get_by_name("K").unwrap().unwrap();
        assert_eq!(d.created_at, a.created_at);
        assert!(d.rotated_at >= c.rotated_at);
        assert_eq!(d.age_days(Utc::now() + chrono::Duration::days(10)), 10);
    }
}
