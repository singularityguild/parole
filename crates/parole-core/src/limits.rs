//! Rate limits and spending caps (`[[limits]]` in `parole.toml`).
//!
//! Each limit counts matching requests that Parole forwarded, and the sum of their `amount`
//! (Stripe style, smallest currency unit), over a sliding window. A request that would go over
//! a limit needs approval (`action = "touchid"`, the default) or is refused (`"block"`).
//!
//! The counts live in `<parole_home>/vault/limits.json`, which the sandbox can't read or write,
//! so restarting the daemon or the agent doesn't reset a daily cap.
//!
//! Fail closed: when a limit has `max_amount` and a matching request's amount can't be read
//! (for example a Stripe refund with no `amount`, which refunds the whole charge), the request
//! counts as over the cap.

use crate::policy::{extract_amount_cents, LimitAction, LimitRule};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

/// At most this many entries are kept per limit (oldest dropped first).
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    /// Unix seconds.
    t: i64,
    /// Amount counted (0 when the limit has no `max_amount` or none was readable).
    a: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    limits: BTreeMap<String, VecDeque<Entry>>,
}

/// A limit the request would go over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitHit {
    pub name: String,
    pub action: LimitAction,
    /// Human text: "stripe refunds: 20 of 20 requests in the last 1h used".
    pub describe: String,
    /// Approval scope: the limit plus a hash of this exact request, so a retry of the same
    /// request reuses its approval and a different request asks again.
    pub scope: String,
}

pub struct LimitTracker {
    path: Option<PathBuf>,
    store: Mutex<Store>,
}

fn window_text(secs: u64) -> String {
    match secs {
        s if s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s % 3_600 == 0 => format!("{}h", s / 3_600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{}s", s),
    }
}

impl LimitTracker {
    /// Counts kept in memory only (tests).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            store: Mutex::new(Store::default()),
        }
    }

    /// Counts persisted in `<parole_home>/vault/limits.json`.
    pub fn open(parole_home: &std::path::Path) -> Self {
        let path = parole_home.join("vault").join("limits.json");
        let store = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Store>(&b).ok())
            .unwrap_or_default();
        Self {
            path: Some(path),
            store: Mutex::new(store),
        }
    }

    fn save(&self, store: &Store) {
        let Some(path) = &self.path else { return };
        let Ok(bytes) = serde_json::to_vec(store) else { return };
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, bytes).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp, path);
        }
    }

    /// Limits this request would go over, without recording anything.
    pub fn check(
        &self,
        rules: &[LimitRule],
        method: &str,
        host: &str,
        path: &str,
        body: &[u8],
        now: i64,
    ) -> Vec<LimitHit> {
        let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let clean_path =
            crate::policy::normalize_http_path(path.split('?').next().unwrap_or(path));
        let store = self.store.lock();
        let mut hits = Vec::new();
        for r in rules.iter().filter(|r| r.matches(method, &clean_host, &clean_path)) {
            let since = now - r.window_secs as i64;
            let (count, sum) = store
                .limits
                .get(&r.name)
                .map(|q| {
                    q.iter()
                        .filter(|e| e.t > since)
                        .fold((0u64, 0u64), |(c, s), e| (c + 1, s.saturating_add(e.a)))
                })
                .unwrap_or((0, 0));
            let win = window_text(r.window_secs);
            let mut why: Vec<String> = Vec::new();
            if let Some(max) = r.max_requests {
                if count + 1 > max {
                    why.push(format!("{} of {} requests in the last {} used", count, max, win));
                }
            }
            let amount = extract_amount_cents(body);
            if let Some(max) = r.max_amount {
                match amount {
                    Some(a) if sum.saturating_add(a) <= max => {}
                    Some(a) => why.push(format!(
                        "this {} plus {} already spent in the last {} is over the cap of {}",
                        a, sum, win, max
                    )),
                    None => why.push(format!(
                        "amount unreadable, so it counts as over the cap of {} per {}",
                        max, win
                    )),
                }
            }
            if why.is_empty() {
                continue;
            }
            let mut h = Sha256::new();
            h.update(method.to_ascii_uppercase().as_bytes());
            h.update(b"\n");
            h.update(clean_host.as_bytes());
            h.update(b"\n");
            h.update(path.as_bytes());
            h.update(b"\n");
            h.update(body);
            hits.push(LimitHit {
                name: r.name.clone(),
                action: r.action,
                describe: format!("Limit '{}': {}", r.name, why.join("; ")),
                scope: format!("limit:{}:{}", r.name, &hex::encode(h.finalize())[..16]),
            });
        }
        hits
    }

    /// Counts a request Parole is about to forward against every limit it matches.
    pub fn record(
        &self,
        rules: &[LimitRule],
        method: &str,
        host: &str,
        path: &str,
        body: &[u8],
        now: i64,
    ) {
        let clean_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let clean_path =
            crate::policy::normalize_http_path(path.split('?').next().unwrap_or(path));
        let matching: Vec<&LimitRule> = rules
            .iter()
            .filter(|r| r.matches(method, &clean_host, &clean_path))
            .collect();
        if matching.is_empty() {
            return;
        }
        let amount = extract_amount_cents(body).unwrap_or(0);
        let mut store = self.store.lock();
        for r in matching {
            let q = store.limits.entry(r.name.clone()).or_default();
            let since = now - r.window_secs as i64;
            while q.front().map(|e| e.t <= since).unwrap_or(false) {
                q.pop_front();
            }
            q.push_back(Entry {
                t: now,
                a: if r.max_amount.is_some() { amount } else { 0 },
            });
            while q.len() > MAX_ENTRIES {
                q.pop_front();
            }
        }
        // Forget limits that are no longer configured.
        store.limits.retain(|k, _| rules.iter().any(|r| &r.name == k));
        self.save(&store);
    }

    /// Current use of each configured limit: (name, requests, amount) in its window.
    pub fn usage(&self, rules: &[LimitRule], now: i64) -> Vec<(String, u64, u64)> {
        let store = self.store.lock();
        rules
            .iter()
            .map(|r| {
                let since = now - r.window_secs as i64;
                let (c, s) = store
                    .limits
                    .get(&r.name)
                    .map(|q| {
                        q.iter()
                            .filter(|e| e.t > since)
                            .fold((0u64, 0u64), |(c, s), e| (c + 1, s.saturating_add(e.a)))
                    })
                    .unwrap_or((0, 0));
                (r.name.clone(), c, s)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refunds(max_requests: Option<u64>, max_amount: Option<u64>) -> LimitRule {
        LimitRule {
            name: "stripe refunds".into(),
            host: "api.stripe.com".into(),
            methods: vec!["POST".into()],
            path_regex: Some("^/v1/refunds".into()),
            max_requests,
            max_amount,
            window_secs: 3600,
            action: LimitAction::Touchid,
        }
    }

    #[test]
    fn request_count_limit_trips_after_max() {
        let t = LimitTracker::in_memory();
        let rules = vec![refunds(Some(2), None)];
        let body = b"charge=ch_1&amount=100";
        for i in 0..2 {
            assert!(t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", body, 1000 + i).is_empty());
            t.record(&rules, "POST", "api.stripe.com", "/v1/refunds", body, 1000 + i);
        }
        let hits = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", body, 1002);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].describe.contains("2 of 2 requests"));
        // Other paths and hosts don't count.
        assert!(t.check(&rules, "POST", "api.stripe.com", "/v1/customers", body, 1002).is_empty());
        assert!(t.check(&rules, "GET", "api.stripe.com", "/v1/refunds", body, 1002).is_empty());
        // The window slides.
        assert!(t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", body, 1000 + 3601).is_empty());
    }

    #[test]
    fn spending_cap_sums_amounts_and_fails_closed() {
        let t = LimitTracker::in_memory();
        let rules = vec![refunds(None, Some(5000))];
        t.record(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=3000", 10);
        assert!(t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=2000", 11).is_empty());
        let over = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=2001", 11);
        assert_eq!(over.len(), 1);
        assert!(over[0].describe.contains("over the cap of 5000"));
        // JSON bodies too.
        assert_eq!(
            t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", br#"{"amount":2001}"#, 11).len(),
            1
        );
        // No amount (a full refund): counts as over.
        let none = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"charge=ch_1", 11);
        assert_eq!(none.len(), 1);
        assert!(none[0].describe.contains("amount unreadable"));
    }

    #[test]
    fn scope_is_per_request() {
        let t = LimitTracker::in_memory();
        let rules = vec![refunds(Some(0), None)];
        let a = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=1", 1);
        let a2 = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=1", 2);
        let b = t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=2", 1);
        assert_eq!(a[0].scope, a2[0].scope);
        assert_ne!(a[0].scope, b[0].scope);
    }

    #[test]
    fn counts_survive_a_restart() {
        let home = std::env::temp_dir().join(format!(
            "parole-limits-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(home.join("vault")).unwrap();
        let rules = vec![refunds(Some(1), None)];
        {
            let t = LimitTracker::open(&home);
            t.record(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=1", 100);
        }
        let t = LimitTracker::open(&home);
        assert_eq!(t.check(&rules, "POST", "api.stripe.com", "/v1/refunds", b"amount=1", 101).len(), 1);
        assert_eq!(t.usage(&rules, 101), vec![("stripe refunds".to_string(), 1, 0)]);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn broken_path_regex_still_limits() {
        let mut r = refunds(Some(0), None);
        r.path_regex = Some("([".into());
        let t = LimitTracker::in_memory();
        assert_eq!(t.check(&[r], "POST", "api.stripe.com", "/anything", b"", 1).len(), 1);
    }
}
