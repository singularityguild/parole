use std::collections::HashMap;
use std::ffi::CString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::{watch, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::approval::{
    self, ApprovalPolicy, CodeAsker, DialogCodeAsker, Factor, FactorStore, HidKeyDevice, KeyDevice,
};
use crate::policy::{CapabilityLease, LeaseManager};

/// After a prompt is cancelled, other requests for the same scope are refused for this long without
/// asking again, so one "Cancel" covers a burst of queued connections.
const DENIAL_MEMORY: StdDuration = StdDuration::from_secs(30);

/// Result of [`TouchIdGate::prompt_for_scope`].
#[derive(Debug, Clone)]
pub enum ScopedApproval {
    /// An approval granted earlier (possibly while this request waited in line) still covers the scope.
    Existing(CapabilityLease),
    /// The user approved (just now, or while the agent was busy elsewhere); a lease was granted.
    Granted(CapabilityLease),
    /// The user cancelled (now, earlier while the agent was away, or within the last few seconds).
    Denied,
    /// Touch ID could not be shown; callers fail closed.
    Unavailable,
    /// Nobody answered within `[approval] wait_secs`. The prompt stays up; the request is refused
    /// for now and the agent is told to carry on and retry. Approving later lets the retry through.
    Pending(PendingApproval),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingStatus {
    /// The prompt is still on screen (or queued behind another prompt).
    Waiting,
    /// Approved after the request was answered "pending": the next matching retry goes through.
    Approved,
    /// Cancelled (or the factor failed or timed out): retries are refused until `retry_until`.
    Denied,
    /// The prompt could not be shown; the next retry asks again.
    Unavailable,
}

/// One approval that outlived the request that asked for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub scope_key: String,
    pub summary: String,
    pub severity: String,
    pub status: PendingStatus,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// An answer is held for a retry until this time (`[approval] retry_window_secs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_until: Option<DateTime<Utc>>,
}

impl PendingApproval {
    /// Whether this approval belongs to `agent` (`None` = the local agent). Remote agents' scopes
    /// carry an `agent:<name>|` prefix, so one client never sees another's approvals.
    pub fn belongs_to(&self, agent: Option<&str>) -> bool {
        match agent {
            Some(name) => self.scope_key.starts_with(&format!("agent:{}|", name)),
            None => !self.scope_key.starts_with("agent:"),
        }
    }

    /// What to tell the agent, in words a model acts on.
    pub fn agent_message(&self) -> String {
        match self.status {
            PendingStatus::Waiting => format!(
                "Waiting for the user to approve: {}. The user is not at the keyboard right now. Do not \
                 stop or report the task as done: carry on with other work that does not need this call, \
                 then retry this exact request later (approval id {}). If nothing else is left, wait with \
                 `curl -s 'http://{}/{}?wait=110'` (repeat it until the status is no longer \
                 \"waiting\") and retry when it says approved.",
                self.summary, self.id, APPROVALS_HOST, self.id
            ),
            PendingStatus::Approved => format!(
                "The user approved: {}. Retry this exact request now (approval id {}).",
                self.summary, self.id
            ),
            PendingStatus::Denied => format!(
                "The user did not approve: {} (approval id {}). Do not retry it; tell the user in your \
                 summary that this step was refused.",
                self.summary, self.id
            ),
            PendingStatus::Unavailable => format!(
                "The approval prompt could not be shown: {} (approval id {}). Retry later; the user will \
                 be asked again.",
                self.summary, self.id
            ),
        }
    }
}

/// Requests through the proxy to this host never leave the Mac: the agent reads its pending
/// approvals there (`GET /`, `GET /<id>?wait=<secs>`). `.invalid` never resolves (RFC 2606).
pub const APPROVALS_HOST: &str = "approvals.parole.invalid";

struct PendingEntry {
    info: PendingApproval,
    done: watch::Receiver<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchIdOutcome {
    Approved,
    Denied,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchIdMode {
    Native,
    AutoApprove,
    AutoDeny,
}

impl TouchIdMode {
    pub fn from_env() -> Self {
        match std::env::var("PAROLE_TOUCHID_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "approve" | "auto_approve" | "allow" => Self::AutoApprove,
            "deny" | "auto_deny" | "block" => Self::AutoDeny,
            _ => Self::Native,
        }
    }
}

/// Where the second factors come from. `home` locates the enrolled factors
/// (`vault/approval_factors.json`); without it, levels that need a key or a code fail closed.
pub struct FactorBackends {
    pub home: Option<PathBuf>,
    pub key: Arc<dyn KeyDevice>,
    pub code: Arc<dyn CodeAsker>,
}

impl Default for FactorBackends {
    fn default() -> Self {
        Self {
            home: None,
            key: Arc::new(HidKeyDevice),
            code: Arc::new(DialogCodeAsker),
        }
    }
}

/// Asks for approvals. Despite the name it handles every factor: what a prompt needs comes from
/// the scope's severity and `[approval]` in the policy (see [`crate::approval`]).
///
/// Prompts run in the background. A request waits up to `[approval] wait_secs` for the answer;
/// after that it gets [`ScopedApproval::Pending`] and the prompt stays up. An answer given later is
/// held for `retry_window_secs`, so the agent's retry of the same scope goes through (or is refused)
/// without a second prompt.
pub struct TouchIdGate {
    inner: Arc<GateInner>,
}

struct GateInner {
    mode: TouchIdMode,
    prompt_lock: Mutex<()>,
    recent_denials: parking_lot::Mutex<HashMap<String, Instant>>,
    pending: parking_lot::Mutex<HashMap<String, PendingEntry>>,
    prompts_shown: std::sync::atomic::AtomicUsize,
    backends: FactorBackends,
    /// HTTP for the remote approver (`[approval] approver = "remote"`); tests replace it.
    remote_transport: Arc<dyn crate::remote_approver::ApprovalTransport>,
    /// Where remote-approval audit events go (the daemon points it at the signed audit log).
    audit_sink: parking_lot::Mutex<Option<Arc<dyn Fn(crate::events::WiretapEvent) + Send + Sync>>>,
}

/// What [`TouchIdGate::resolve`] found for a scope.
enum Found {
    Done(ScopedApproval),
    Wait(watch::Receiver<bool>, PendingApproval),
    Ask,
}

impl TouchIdGate {
    pub fn new(mode: TouchIdMode) -> Self {
        Self {
            inner: Arc::new(GateInner {
                mode,
                prompt_lock: Mutex::new(()),
                recent_denials: parking_lot::Mutex::new(HashMap::new()),
                pending: parking_lot::Mutex::new(HashMap::new()),
                prompts_shown: std::sync::atomic::AtomicUsize::new(0),
                backends: FactorBackends::default(),
                remote_transport: Arc::new(crate::remote_approver::HttpTransport),
                audit_sink: parking_lot::Mutex::new(None),
            }),
        }
    }

    /// Replaces the HTTP transport of the remote approver (tests).
    pub fn with_remote_transport(mut self, t: Arc<dyn crate::remote_approver::ApprovalTransport>) -> Self {
        self.inner_mut().remote_transport = t;
        self
    }

    /// Where the remote approver records its request and outcome (the signed audit log).
    pub fn set_audit_sink(&self, sink: Arc<dyn Fn(crate::events::WiretapEvent) + Send + Sync>) {
        *self.inner.audit_sink.lock() = Some(sink);
    }

    fn inner_mut(&mut self) -> &mut GateInner {
        Arc::get_mut(&mut self.inner).expect("configure the approval gate before using it")
    }

    /// Reads enrolled security keys and the authenticator secret from `<parole_home>/vault/`.
    pub fn with_home(mut self, parole_home: impl Into<PathBuf>) -> Self {
        self.inner_mut().backends.home = Some(parole_home.into());
        self
    }

    /// Replaces the factor backends (tests use a software key and a scripted code source).
    pub fn with_backends(mut self, backends: FactorBackends) -> Self {
        self.inner_mut().backends = backends;
        self
    }

    /// Ask once per scope. Concurrent requests for the same scope share one prompt; when it is
    /// answered they reuse the approval, or a denial from the last [`DENIAL_MEMORY`], instead of
    /// showing another. If nobody answers within `approval.wait_secs` (0 = wait as long as it
    /// takes), the result is [`ScopedApproval::Pending`] and the prompt stays up.
    pub async fn prompt_for_scope(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        leases: &LeaseManager,
        approval: &ApprovalPolicy,
    ) -> ScopedApproval {
        let wait = (approval.wait_secs > 0).then(|| StdDuration::from_secs(approval.wait_secs));
        self.prompt_for_scope_waiting(scope_key, action_summary, lease_ttl_secs, leases, approval, wait)
            .await
    }

    /// [`Self::prompt_for_scope`] with an explicit wait (`None` = until answered).
    pub async fn prompt_for_scope_waiting(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        leases: &LeaseManager,
        approval: &ApprovalPolicy,
        wait: Option<StdDuration>,
    ) -> ScopedApproval {
        let deadline = wait.map(|w| tokio::time::Instant::now() + w);
        loop {
            let (mut rx, info) = match self.resolve(scope_key, lease_ttl_secs, leases) {
                Found::Done(r) => return r,
                Found::Wait(rx, info) => (rx, info),
                Found::Ask => self.start_prompt(scope_key, action_summary, lease_ttl_secs, approval),
            };
            let answered = async {
                while !*rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            match deadline {
                None => answered.await,
                Some(d) => {
                    if tokio::time::timeout_at(d, answered).await.is_err() {
                        return ScopedApproval::Pending(info);
                    }
                }
            }
            // Answered: loop to take the result under the lock (another waiter may have taken it).
        }
    }

    /// Looks at leases, recent denials and pending prompts for `scope_key`, atomically, and takes a
    /// held answer if there is one.
    fn resolve(&self, scope_key: &str, lease_ttl_secs: u64, leases: &LeaseManager) -> Found {
        let mut pending = self.inner.pending.lock();
        if let Some(existing) = leases.find_active(scope_key) {
            return Found::Done(ScopedApproval::Existing(existing));
        }
        {
            let mut denials = self.inner.recent_denials.lock();
            denials.retain(|_, at| at.elapsed() < DENIAL_MEMORY);
            if denials.contains_key(scope_key) {
                return Found::Done(ScopedApproval::Denied);
            }
        }
        let now = Utc::now();
        pending.retain(|_, e| e.info.retry_until.map_or(true, |u| u > now));
        let Some(entry) = pending.get(scope_key) else {
            return Found::Ask;
        };
        match entry.info.status {
            PendingStatus::Waiting => Found::Wait(entry.done.clone(), entry.info.clone()),
            PendingStatus::Approved => {
                let e = pending.remove(scope_key).expect("present");
                Found::Done(ScopedApproval::Granted(leases.grant(
                    scope_key.to_string(),
                    e.info.summary,
                    lease_ttl_secs,
                )))
            }
            PendingStatus::Denied => {
                // Short denial memory for the burst; the entry itself answers later retries.
                self.inner.recent_denials.lock().insert(scope_key.to_string(), Instant::now());
                Found::Done(ScopedApproval::Denied)
            }
            PendingStatus::Unavailable => {
                pending.remove(scope_key);
                Found::Done(ScopedApproval::Unavailable)
            }
        }
    }

    /// Records a waiting approval and shows its prompt in the background.
    fn start_prompt(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        approval: &ApprovalPolicy,
    ) -> (watch::Receiver<bool>, PendingApproval) {
        let (tx, rx) = watch::channel(false);
        let info = PendingApproval {
            id: uuid::Uuid::new_v4().simple().to_string()[..10].to_string(),
            scope_key: scope_key.to_string(),
            summary: action_summary.to_string(),
            severity: approval.severity_for_scope(scope_key).as_str().to_string(),
            status: PendingStatus::Waiting,
            created_at: Utc::now(),
            decided_at: None,
            retry_until: None,
        };
        self.inner.pending.lock().insert(
            scope_key.to_string(),
            PendingEntry { info: info.clone(), done: rx.clone() },
        );
        let inner = self.inner.clone();
        let (scope, summary, policy) = (scope_key.to_string(), action_summary.to_string(), approval.clone());
        let window = chrono::Duration::seconds(approval.retry_window_secs.max(1) as i64);
        tokio::spawn(async move {
            let outcome = {
                let _guard = inner.prompt_lock.lock().await;
                inner.prompt_unlocked(&scope, &summary, lease_ttl_secs, &policy).await
            };
            {
                let mut pending = inner.pending.lock();
                if let Some(e) = pending.get_mut(&scope) {
                    let now = Utc::now();
                    e.info.status = match outcome {
                        TouchIdOutcome::Approved => PendingStatus::Approved,
                        TouchIdOutcome::Denied => PendingStatus::Denied,
                        TouchIdOutcome::Unavailable => PendingStatus::Unavailable,
                    };
                    e.info.decided_at = Some(now);
                    e.info.retry_until = Some(now + window);
                    if outcome == TouchIdOutcome::Approved {
                        approval::notify(
                            "Parole: approved",
                            &format!("{} — the agent's retry will go through", summary),
                        );
                    }
                }
            }
            let _ = tx.send(true);
        });
        (rx, info)
    }

    /// Approvals that outlived their request, oldest first (`None` = every client's).
    pub fn pending(&self, agent: Option<Option<&str>>) -> Vec<PendingApproval> {
        let now = Utc::now();
        let mut out: Vec<PendingApproval> = self
            .inner
            .pending
            .lock()
            .values()
            .map(|e| e.info.clone())
            .filter(|i| i.retry_until.map_or(true, |u| u > now))
            .filter(|i| agent.map_or(true, |a| i.belongs_to(a)))
            .collect();
        out.sort_by_key(|i| i.created_at);
        out
    }

    /// One pending approval by id, after waiting up to `wait` for it to be answered.
    pub async fn pending_by_id(&self, id: &str, wait: Option<StdDuration>) -> Option<PendingApproval> {
        let rx = {
            let p = self.inner.pending.lock();
            p.values().find(|e| e.info.id == id).map(|e| e.done.clone())
        };
        if let (Some(mut rx), Some(w)) = (rx, wait) {
            let _ = tokio::time::timeout(w, async {
                while !*rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }
        self.pending(None).into_iter().find(|i| i.id == id)
    }

    /// Shows the prompt of a refused, failed or timed-out approval again (`parole approval retry`).
    /// Returns the approval as it now stands, or `None` if the id is unknown or expired.
    pub fn reprompt(&self, id: &str, lease_ttl_secs: u64, approval: &ApprovalPolicy) -> Option<PendingApproval> {
        let (scope, summary, status) = {
            let p = self.inner.pending.lock();
            let e = p.values().find(|e| e.info.id == id)?;
            (e.info.scope_key.clone(), e.info.summary.clone(), e.info.status)
        };
        if matches!(status, PendingStatus::Waiting | PendingStatus::Approved) {
            return self.pending(None).into_iter().find(|i| i.id == id);
        }
        self.inner.pending.lock().remove(&scope);
        self.inner.recent_denials.lock().remove(&scope);
        let (_, mut info) = self.start_prompt(&scope, &summary, lease_ttl_secs, approval);
        // Keep the id the agent was given.
        if let Some(e) = self.inner.pending.lock().get_mut(&scope) {
            e.info.id = id.to_string();
            info.id = id.to_string();
        }
        Some(info)
    }

    /// One approval for `scope_key` without lease bookkeeping (callers keep their own leases).
    pub async fn prompt(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        approval: &ApprovalPolicy,
    ) -> TouchIdOutcome {
        // Serialize prompts so multiple concurrent tool calls never stack overlapping OS sheets
        let _guard = self.inner.prompt_lock.lock().await;
        self.inner
            .prompt_unlocked(scope_key, action_summary, lease_ttl_secs, approval)
            .await
    }

    pub fn mode(&self) -> TouchIdMode {
        self.inner.mode
    }

    /// How many prompts (or automatic answers) this gate has produced; for tests and the audit view.
    pub fn prompts_shown(&self) -> usize {
        self.inner.prompts_shown.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl GateInner {
    async fn prompt_unlocked(
        &self,
        scope_key: &str,
        action_summary: &str,
        lease_ttl_secs: u64,
        approval: &ApprovalPolicy,
    ) -> TouchIdOutcome {
        let (severity, req) = approval.requirement_for_scope(scope_key);
        let req = req.clone();
        if req.is_none() {
            // `[approval] <level> = "none"`: approved without asking (still audited and leased).
            return TouchIdOutcome::Approved;
        }
        self.prompts_shown.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.mode {
            TouchIdMode::AutoApprove => return TouchIdOutcome::Approved,
            TouchIdMode::AutoDeny => return TouchIdOutcome::Denied,
            TouchIdMode::Native => {}
        }
        // 0 = a one-off approval (e.g. enrolling a factor), not a lease.
        let lasts = if lease_ttl_secs == 0 {
            String::new()
        } else {
            human_duration(lease_ttl_secs)
        };
        for factor in req.factors() {
            let outcome = match factor {
                Factor::None => TouchIdOutcome::Approved,
                Factor::Local if approval.approver == crate::remote_approver::ApproverKind::Remote => {
                    self.remote_prompt(approval, scope_key, action_summary, severity, &lasts).await
                }
                Factor::Local if approval.approver == crate::remote_approver::ApproverKind::Phone => {
                    self.phone_prompt(approval, scope_key, action_summary, severity, &lasts).await
                }
                Factor::Local => self.local_prompt(action_summary, &lasts).await,
                Factor::SecurityKey => self.security_key_prompt(action_summary, severity).await,
                Factor::Totp => self.totp_prompt(action_summary, severity, &lasts).await,
            };
            if outcome != TouchIdOutcome::Approved {
                return outcome;
            }
        }
        TouchIdOutcome::Approved
    }

    /// The `local` factor answered by the remote approval service. Fails closed: only an
    /// authentic, hash-bound "approved" approves. After a missing answer (not after a denial)
    /// it asks Touch ID instead if, and only if, `[approval.remote] fallback = "touchid"`.
    async fn remote_prompt(
        &self,
        approval: &ApprovalPolicy,
        scope_key: &str,
        action_summary: &str,
        severity: approval::Severity,
        lasts: &str,
    ) -> TouchIdOutcome {
        use crate::remote_approver as ra;
        let cfg = &approval.remote;
        let sink = self.audit_sink.lock().clone();
        let emit = move |e: crate::events::WiretapEvent| {
            if let Some(s) = &sink {
                s(e);
            }
        };
        let outcome = match (self.backends.home.as_deref(), cfg.credential.as_deref()) {
            (Some(home), Some(name)) => match ra::load_credential(home, name) {
                Ok((token, secrets)) => {
                    let ask = ra::ask_for_scope(cfg, action_summary, scope_key, severity.as_str(), &secrets);
                    ra::request_approval(
                        cfg,
                        &token,
                        self.remote_transport.as_ref(),
                        &ask,
                        ra::Timing::from_config(cfg),
                        &emit,
                    )
                    .await
                }
                Err(e) => ra::RemoteOutcome::Failed(e),
            },
            _ => ra::RemoteOutcome::Failed("remote approver is not configured".into()),
        };
        match outcome {
            ra::RemoteOutcome::Approved { .. } => TouchIdOutcome::Approved,
            ra::RemoteOutcome::Denied => TouchIdOutcome::Denied,
            other => {
                tracing::warn!("remote approver gave no usable answer: {:?}", other);
                if cfg.fallback == ra::Fallback::Touchid {
                    return self.local_prompt(action_summary, lasts).await;
                }
                match other {
                    ra::RemoteOutcome::Expired => TouchIdOutcome::Denied,
                    _ => TouchIdOutcome::Unavailable,
                }
            }
        }
    }

    /// The `local` factor answered by the paired phone through the parole.sh relay. Only a
    /// passkey assertion that this Mac verifies against the paired key approves. Fallback rules
    /// are the remote approver's: Touch ID only after "no answer", and only if configured.
    async fn phone_prompt(
        &self,
        approval: &ApprovalPolicy,
        scope_key: &str,
        action_summary: &str,
        severity: approval::Severity,
        lasts: &str,
    ) -> TouchIdOutcome {
        use crate::phone_approver as pa;
        use crate::remote_approver as ra;
        let cfg = &approval.phone;
        let sink = self.audit_sink.lock().clone();
        let emit = move |e: crate::events::WiretapEvent| {
            if let Some(s) = &sink {
                s(e);
            }
        };
        let outcome = match self.backends.home.as_deref() {
            None => ra::RemoteOutcome::Failed("phone approver has no Parole home".into()),
            Some(home) => match (pa::load_pairing(home), ra::load_all_secrets(home)) {
                (Ok(Some(mut pairing)), Ok(secrets)) => {
                    let ask = pa::ask_for_scope(action_summary, scope_key, severity.as_str(), &secrets);
                    let res =
                        pa::request_approval(&pairing, self.remote_transport.as_ref(), &ask, cfg.timing(), &emit)
                            .await;
                    if let Some(n) = res.sign_count {
                        if n != pairing.sign_count {
                            pairing.sign_count = n;
                            if let Err(e) = pa::save_pairing(home, &pairing) {
                                tracing::warn!("could not record the passkey counter: {}", e);
                            }
                        }
                    }
                    res.outcome
                }
                (Ok(None), _) => ra::RemoteOutcome::Failed("no phone is paired (`parole approver pair`)".into()),
                (Err(e), _) | (_, Err(e)) => ra::RemoteOutcome::Failed(e),
            },
        };
        match outcome {
            ra::RemoteOutcome::Approved { .. } => TouchIdOutcome::Approved,
            ra::RemoteOutcome::Denied => TouchIdOutcome::Denied,
            other => {
                tracing::warn!("phone approver gave no usable answer: {:?}", other);
                if cfg.fallback == ra::Fallback::Touchid {
                    return self.local_prompt(action_summary, lasts).await;
                }
                match other {
                    ra::RemoteOutcome::Expired => TouchIdOutcome::Denied,
                    _ => TouchIdOutcome::Unavailable,
                }
            }
        }
    }

    async fn security_key_prompt(
        &self,
        action_summary: &str,
        severity: approval::Severity,
    ) -> TouchIdOutcome {
        let Some(home) = self.backends.home.clone() else {
            tracing::warn!("security key required but no Parole home configured: refusing");
            return TouchIdOutcome::Unavailable;
        };
        let key = self.backends.key.clone();
        approval::notify(
            &format!("Parole: touch your security key ({})", severity.as_str()),
            action_summary,
        );
        tokio::task::spawn_blocking(move || {
            let mut store = match FactorStore::load(&home) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("cannot read enrolled security keys: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            };
            if store.security_keys.is_empty() {
                tracing::warn!(
                    "approval needs a security key but none is enrolled (`parole approval add-key`)"
                );
                return TouchIdOutcome::Unavailable;
            }
            let ch = approval::challenge();
            let a = match key.assert(approval::RP_ID, &ch, &store.credential_ids()) {
                Ok(a) => a,
                Err(e) => {
                    let m = format!("{:#}", e);
                    tracing::warn!("security key approval failed: {}", m);
                    return if m.contains("no security key found")
                        || m.contains("more than one security key")
                    {
                        TouchIdOutcome::Unavailable
                    } else {
                        TouchIdOutcome::Denied
                    };
                }
            };
            match approval::verify_assertion(&mut store.security_keys, &ch, &a) {
                Ok(_) => {
                    if let Err(e) = store.save(&home) {
                        tracing::warn!("could not record security key counter: {:#}", e);
                    }
                    TouchIdOutcome::Approved
                }
                Err(e) => {
                    tracing::warn!("security key assertion rejected: {}", e);
                    TouchIdOutcome::Denied
                }
            }
        })
        .await
        .unwrap_or(TouchIdOutcome::Unavailable)
    }

    async fn totp_prompt(
        &self,
        action_summary: &str,
        severity: approval::Severity,
        lasts: &str,
    ) -> TouchIdOutcome {
        let Some(home) = self.backends.home.clone() else {
            tracing::warn!("authenticator code required but no Parole home configured: refusing");
            return TouchIdOutcome::Unavailable;
        };
        let asker = self.backends.code.clone();
        let prompt = format!(
            "Allow: {}\n\nSeverity: {}.{}\n\nEnter the code from your authenticator app.",
            action_summary,
            severity.as_str(),
            if lasts.is_empty() {
                String::new()
            } else {
                format!(" Approval lasts {}.", lasts)
            }
        );
        tokio::task::spawn_blocking(move || {
            match FactorStore::load(&home) {
                Ok(s) if s.totp.is_some() => {}
                Ok(_) => {
                    tracing::warn!(
                        "approval needs an authenticator code but none is set up (`parole approval totp-setup`)"
                    );
                    return TouchIdOutcome::Unavailable;
                }
                Err(e) => {
                    tracing::warn!("cannot read authenticator settings: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            }
            let code = match asker.ask(&prompt) {
                Ok(Some(c)) => c,
                Ok(None) => return TouchIdOutcome::Denied,
                Err(e) => {
                    tracing::warn!("cannot ask for an authenticator code: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
            };
            // Re-read after the wait so a code used meanwhile (another prompt) is not reused.
            let mut store = match FactorStore::load(&home) {
                Ok(s) => s,
                Err(_) => return TouchIdOutcome::Unavailable,
            };
            let Some(rec) = store.totp.as_mut() else {
                return TouchIdOutcome::Unavailable;
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if approval::verify_totp(rec, &code, now) {
                if let Err(e) = store.save(&home) {
                    // Without the saved step the code could be replayed: refuse.
                    tracing::warn!("could not record authenticator code use: {:#}", e);
                    return TouchIdOutcome::Unavailable;
                }
                TouchIdOutcome::Approved
            } else {
                tracing::warn!("wrong or reused authenticator code");
                TouchIdOutcome::Denied
            }
        })
        .await
        .unwrap_or(TouchIdOutcome::Unavailable)
    }

    async fn local_prompt(&self, action_summary: &str, lasts: &str) -> TouchIdOutcome {
        let reason = if lasts.is_empty() {
            format!("allow this: {}", action_summary)
        } else {
            format!("allow this: {} (approval lasts {})", action_summary, lasts)
        };

        #[cfg(target_os = "macos")]
        {
            let reason_clean = reason.replace('\0', "");
            let res = tokio::task::spawn_blocking(move || {
                let c_str = match CString::new(reason_clean) {
                    Ok(s) => s,
                    Err(_) => return -1,
                };
                // SAFETY: `c_str` is a valid NUL-terminated UTF-8 string that outlives the synchronous call.
                unsafe { parole_touchid_authenticate(c_str.as_ptr()) }
            })
            .await
            .unwrap_or(-1);

            match res {
                1 => TouchIdOutcome::Approved,
                0 => TouchIdOutcome::Denied,
                _ => TouchIdOutcome::Unavailable,
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = reason;
            TouchIdOutcome::Unavailable
        }
    }
}

#[cfg(target_os = "macos")]
extern "C" {
    fn parole_touchid_authenticate(reason_utf8: *const std::os::raw::c_char) -> std::os::raw::c_int;
    fn parole_approval_method() -> std::os::raw::c_int;
}

/// How approval prompts are answered on this Mac. Prompts always use the best one available:
/// Touch ID, then a paired Apple Watch, then the login password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMethod {
    TouchId,
    AppleWatch,
    Password,
    /// No prompt can be shown (no GUI session, or not macOS): gated requests are refused.
    Unavailable,
}

impl ApprovalMethod {
    /// Asks LocalAuthentication without showing anything.
    pub fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            // SAFETY: takes no arguments and only queries LocalAuthentication.
            match unsafe { parole_approval_method() } {
                3 => Self::TouchId,
                2 => Self::AppleWatch,
                1 => Self::Password,
                _ => Self::Unavailable,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Unavailable
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TouchId => "touch_id",
            Self::AppleWatch => "apple_watch",
            Self::Password => "password",
            Self::Unavailable => "unavailable",
        }
    }
}

/// "60 seconds", "5 minutes", "8 hours".
pub fn human_duration(secs: u64) -> String {
    let (n, unit) = if secs >= 3600 && secs % 3600 == 0 {
        (secs / 3600, "hour")
    } else if secs >= 60 && secs % 60 == 0 {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    format!("{} {}{}", n, unit, if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    async fn burst(mode: TouchIdMode) -> (Arc<TouchIdGate>, Vec<ScopedApproval>) {
        let gate = Arc::new(TouchIdGate::new(mode));
        let leases = Arc::new(LeaseManager::new());
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let (g, l) = (gate.clone(), leases.clone());
            tasks.push(tokio::spawn(async move {
                g.prompt_for_scope("egress:host:example.com", "connect", 3600, &l, &ApprovalPolicy::default())
                    .await
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        (gate, out)
    }

    #[tokio::test]
    async fn concurrent_requests_for_one_host_prompt_once_when_approved() {
        let (gate, out) = burst(TouchIdMode::AutoApprove).await;
        assert_eq!(gate.prompts_shown(), 1);
        assert_eq!(out.iter().filter(|o| matches!(o, ScopedApproval::Granted(_))).count(), 1);
        assert_eq!(out.iter().filter(|o| matches!(o, ScopedApproval::Existing(_))).count(), 9);
    }

    #[tokio::test]
    async fn concurrent_requests_for_one_host_prompt_once_when_cancelled() {
        let (gate, out) = burst(TouchIdMode::AutoDeny).await;
        assert_eq!(gate.prompts_shown(), 1);
        assert!(out.iter().all(|o| matches!(o, ScopedApproval::Denied)));
    }

    #[tokio::test]
    async fn different_hosts_still_each_prompt() {
        let gate = TouchIdGate::new(TouchIdMode::AutoApprove);
        let leases = LeaseManager::new();
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases, &ApprovalPolicy::default()).await;
        gate.prompt_for_scope("egress:host:b.com", "b", 60, &leases, &ApprovalPolicy::default()).await;
        gate.prompt_for_scope("egress:host:a.com", "a", 60, &leases, &ApprovalPolicy::default()).await;
        assert_eq!(gate.prompts_shown(), 2);
    }

    struct Codes(parking_lot::Mutex<Vec<Option<String>>>);
    impl CodeAsker for Codes {
        fn ask(&self, _prompt: &str) -> anyhow::Result<Option<String>> {
            Ok(self.0.lock().remove(0))
        }
    }

    fn tiered_gate(home: &std::path::Path, key: Arc<dyn KeyDevice>, codes: Vec<Option<String>>) -> TouchIdGate {
        TouchIdGate::new(TouchIdMode::Native).with_backends(FactorBackends {
            home: Some(home.to_path_buf()),
            key,
            code: Arc::new(Codes(parking_lot::Mutex::new(codes))),
        })
    }

    fn policy(high: Vec<Factor>, critical: Vec<Factor>) -> ApprovalPolicy {
        ApprovalPolicy {
            low: approval::Requirement::new(vec![Factor::None]),
            high: approval::Requirement::new(high),
            critical: approval::Requirement::new(critical),
            ..ApprovalPolicy::default()
        }
    }

    #[tokio::test]
    async fn none_level_approves_without_prompting() {
        let tmp = tempdir();
        let gate = tiered_gate(&tmp, Arc::new(approval::tests::SoftKey::new()), vec![]);
        let leases = LeaseManager::new();
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey]);
        let r = gate.prompt_for_scope("egress:host:x.com", "connect", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert_eq!(gate.prompts_shown(), 0);
    }

    #[tokio::test]
    async fn security_key_level_needs_an_enrolled_key_and_a_valid_assertion() {
        let tmp = tempdir();
        let key = Arc::new(approval::tests::SoftKey::new());
        let gate = tiered_gate(&tmp, key.clone(), vec![]);
        let leases = LeaseManager::new();
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey]);
        // Nothing enrolled: fail closed.
        let r = gate.prompt_for_scope("stripe:/v1/refunds:9000", "refund", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Unavailable));

        let cred = key.register(approval::RP_ID, &approval::challenge(), None).unwrap();
        let mut store = FactorStore::default();
        store.security_keys.push(approval::record_from_credential("soft", &cred));
        store.save(&tmp).unwrap();
        let r = gate.prompt_for_scope("stripe:/v1/refunds:9000", "refund", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert_eq!(FactorStore::load(&tmp).unwrap().security_keys[0].sign_count, 1);

        // A different key, not enrolled, is refused.
        let gate2 = tiered_gate(&tmp, Arc::new(approval::tests::SoftKey::new()), vec![]);
        let r = gate2.prompt_for_scope("github:admin:acme:x", "admin", 60, &leases, &p).await;
        assert!(matches!(r, ScopedApproval::Denied));
    }

    #[tokio::test]
    async fn totp_level_accepts_a_fresh_code_once() {
        let tmp = tempdir();
        let secret = approval::new_totp_secret();
        let mut store = FactorStore::default();
        store.totp = Some(approval::TotpRecord {
            secret: approval::base32_encode(&secret),
            digits: 6,
            period: 30,
            last_step: 0,
            added_at: chrono::Utc::now(),
        });
        store.save(&tmp).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code = approval::totp_code(&secret, now / 30, 6);
        let gate = tiered_gate(
            &tmp,
            Arc::new(approval::tests::SoftKey::new()),
            vec![Some("123".into()), None, Some(code.clone()), Some(code)],
        );
        let p = policy(vec![Factor::Totp], vec![Factor::Totp]);
        let ask = |scope: &'static str| {
            let (g, p) = (&gate, &p);
            async move { g.prompt(scope, "x", 60, p).await }
        };
        assert_eq!(ask("aws:delete:a").await, TouchIdOutcome::Denied, "wrong code");
        assert_eq!(ask("aws:delete:b").await, TouchIdOutcome::Denied, "cancelled");
        assert_eq!(ask("aws:delete:c").await, TouchIdOutcome::Approved);
        assert_eq!(ask("aws:delete:d").await, TouchIdOutcome::Denied, "replayed code");
    }

    #[tokio::test]
    async fn every_factor_of_a_level_must_pass() {
        let tmp = tempdir();
        let key = Arc::new(approval::tests::SoftKey::new());
        let cred = key.register(approval::RP_ID, &approval::challenge(), None).unwrap();
        let mut store = FactorStore::default();
        store.security_keys.push(approval::record_from_credential("soft", &cred));
        store.save(&tmp).unwrap();
        // Key passes, but no authenticator is set up: the whole approval fails closed.
        let gate = tiered_gate(&tmp, key, vec![]);
        let p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey, Factor::Totp]);
        let leases = LeaseManager::new();
        assert!(matches!(
            gate.prompt_for_scope("aws:iam:mutation", "iam", 60, &leases, &p).await,
            ScopedApproval::Unavailable
        ));
        assert!(leases.find_active("aws:iam:mutation").is_none());
    }

    /// A security key the user only touches after `delay` (or never: `refuse`).
    struct SlowKey {
        inner: approval::tests::SoftKey,
        delay: std::time::Duration,
        refuse: std::sync::atomic::AtomicBool,
    }
    impl KeyDevice for SlowKey {
        fn register(&self, rp: &str, c: &[u8], pin: Option<&str>) -> anyhow::Result<approval::NewCredential> {
            self.inner.register(rp, c, pin)
        }
        fn assert(&self, rp: &str, c: &[u8], ids: &[Vec<u8>]) -> anyhow::Result<approval::RawAssertion> {
            std::thread::sleep(self.delay);
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                anyhow::bail!("cancelled on the key");
            }
            self.inner.assert(rp, c, ids)
        }
    }

    /// A gate whose high level needs a security key that takes `delay_ms` to be touched, and a
    /// policy that gives up waiting after 40 ms.
    fn away_gate(delay_ms: u64, refuse: bool) -> (TouchIdGate, ApprovalPolicy, Arc<SlowKey>) {
        let tmp = tempdir();
        let key = Arc::new(SlowKey {
            inner: approval::tests::SoftKey::new(),
            delay: std::time::Duration::from_millis(delay_ms),
            refuse: std::sync::atomic::AtomicBool::new(refuse),
        });
        let cred = key.register(approval::RP_ID, &approval::challenge(), None).unwrap();
        let mut store = FactorStore::default();
        store.security_keys.push(approval::record_from_credential("slow", &cred));
        store.save(&tmp).unwrap();
        let gate = tiered_gate(&tmp, key.clone(), vec![]);
        let mut p = policy(vec![Factor::SecurityKey], vec![Factor::SecurityKey]);
        p.wait_secs = 0; // the tests pass explicit waits
        (gate, p, key)
    }

    const AWAY: Option<std::time::Duration> = Some(std::time::Duration::from_millis(40));
    const REFUND: &str = "stripe:/v1/refunds:4200";

    async fn settle() {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }

    #[tokio::test]
    async fn unanswered_prompt_returns_pending_and_a_later_approval_lets_the_retry_through() {
        let (gate, p, _) = away_gate(150, false);
        let leases = LeaseManager::new();
        let r = gate.prompt_for_scope_waiting(REFUND, "refund $4,200", 60, &leases, &p, AWAY).await;
        let ScopedApproval::Pending(info) = r else { panic!("expected pending, got {:?}", r) };
        assert_eq!(info.status, PendingStatus::Waiting);
        assert_eq!(info.severity, "high");
        assert!(info.agent_message().contains("retry this exact request later"));
        // A retry while the prompt is still up shares it instead of asking again.
        let r = gate.prompt_for_scope_waiting(REFUND, "refund $4,200", 60, &leases, &p, AWAY).await;
        assert!(matches!(&r, ScopedApproval::Pending(i) if i.id == info.id));
        settle().await; // the user comes back and touches the key
        assert_eq!(gate.pending(None)[0].status, PendingStatus::Approved);
        let r = gate.prompt_for_scope_waiting(REFUND, "refund $4,200", 60, &leases, &p, AWAY).await;
        assert!(matches!(r, ScopedApproval::Granted(_)), "the retry uses the held approval");
        assert!(gate.pending(None).is_empty(), "a held approval is used once");
        let r = gate.prompt_for_scope_waiting(REFUND, "refund $4,200", 60, &leases, &p, AWAY).await;
        assert!(matches!(r, ScopedApproval::Existing(_)), "then the normal lease covers it");
        assert_eq!(gate.prompts_shown(), 1);
    }

    #[tokio::test]
    async fn a_held_approval_covers_only_its_own_scope() {
        let (gate, p, _) = away_gate(150, false);
        let leases = LeaseManager::new();
        gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await;
        settle().await;
        let r = gate.prompt_for_scope_waiting("stripe:/v1/refunds:99000", "bigger refund", 60, &leases, &p, AWAY).await;
        assert!(matches!(r, ScopedApproval::Pending(_)), "a different amount asks again");
        assert_eq!(gate.prompts_shown(), 2);
    }

    #[tokio::test]
    async fn a_later_refusal_is_remembered_for_retries() {
        let (gate, p, _) = away_gate(150, true);
        let leases = LeaseManager::new();
        assert!(matches!(
            gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await,
            ScopedApproval::Pending(_)
        ));
        settle().await;
        for _ in 0..3 {
            assert!(matches!(
                gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await,
                ScopedApproval::Denied
            ));
        }
        assert_eq!(gate.prompts_shown(), 1, "no new prompt for a refused call");
        assert!(leases.find_active(REFUND).is_none());
    }

    #[tokio::test]
    async fn retry_command_shows_a_refused_prompt_again() {
        let (gate, p, key) = away_gate(100, true);
        let leases = LeaseManager::new();
        let ScopedApproval::Pending(info) =
            gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await
        else {
            panic!()
        };
        settle().await;
        key.refuse.store(false, std::sync::atomic::Ordering::SeqCst);
        let again = gate.reprompt(&info.id, 60, &p).expect("known id");
        assert_eq!(again.id, info.id, "the agent keeps the id it was given");
        settle().await;
        let r = gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert!(gate.reprompt("nope", 60, &p).is_none());
    }

    #[tokio::test]
    async fn held_answers_expire_after_the_retry_window() {
        let (gate, mut p, _) = away_gate(50, false);
        p.retry_window_secs = 1;
        let leases = LeaseManager::new();
        gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await;
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
        assert!(gate.pending(None).is_empty());
        let r = gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await;
        assert!(matches!(r, ScopedApproval::Pending(_)), "an expired approval is asked again");
        assert_eq!(gate.prompts_shown(), 2);
    }

    #[tokio::test]
    async fn an_answer_within_the_wait_behaves_as_before() {
        let (gate, p, _) = away_gate(20, false);
        let leases = LeaseManager::new();
        let r = gate
            .prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, Some(std::time::Duration::from_secs(5)))
            .await;
        assert!(matches!(r, ScopedApproval::Granted(_)));
        assert!(gate.pending(None).is_empty());
    }

    #[tokio::test]
    async fn agents_only_see_their_own_approvals() {
        let (gate, p, _) = away_gate(300, false);
        let leases = LeaseManager::new();
        gate.prompt_for_scope_waiting(REFUND, "local", 60, &leases, &p, AWAY).await;
        gate.prompt_for_scope_waiting(&format!("agent:ci|{}", REFUND), "remote", 60, &leases, &p, AWAY).await;
        assert_eq!(gate.pending(None).len(), 2);
        let local = gate.pending(Some(None));
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].summary, "local");
        let ci = gate.pending(Some(Some("ci")));
        assert_eq!(ci.len(), 1);
        assert_eq!(ci[0].summary, "remote");
        assert!(gate.pending(Some(Some("other"))).is_empty());
    }

    #[tokio::test]
    async fn status_long_poll_returns_once_answered() {
        let (gate, p, _) = away_gate(150, false);
        let leases = LeaseManager::new();
        let ScopedApproval::Pending(info) =
            gate.prompt_for_scope_waiting(REFUND, "refund", 60, &leases, &p, AWAY).await
        else {
            panic!()
        };
        let t0 = std::time::Instant::now();
        let got = gate.pending_by_id(&info.id, Some(std::time::Duration::from_secs(5))).await.unwrap();
        assert_eq!(got.status, PendingStatus::Approved);
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        assert!(got.agent_message().contains("Retry this exact request now"));
    }

    fn tempdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("parole-approval-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human_duration(60), "1 minute");
        assert_eq!(human_duration(28800), "8 hours");
        assert_eq!(human_duration(45), "45 seconds");
    }
}
