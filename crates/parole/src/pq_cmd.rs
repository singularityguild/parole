//! `parole pq scan` and `parole pq report`.

use anyhow::Result;
use parole_core::audit::SignedAuditEntry;
use parole_core::pq::{
    exposure_report, is_cnsa_group, probe_host_with, probe_roots, ExposureReport, KxClass,
    KxProbe, AGENT_API_HOSTS,
};
use parole_core::pqc::KxPreference;
use parole_core::vault::VaultStore;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Hosts to scan: the explicit list, or the common agent APIs plus every concrete host a
/// vaulted key is pinned to.
fn scan_targets(home: &Path, explicit: Vec<String>) -> Vec<String> {
    if !explicit.is_empty() {
        return explicit;
    }
    let mut set: BTreeSet<String> = AGENT_API_HOSTS.iter().map(|s| s.to_string()).collect();
    // Only read an existing vault: opening one creates it (and a master key).
    if !home.join("vault").join("vault.enc").exists() {
        return set.into_iter().collect();
    }
    if let Ok(vault) = VaultStore::open(home) {
        if let Ok(secrets) = vault.list_secrets() {
            for s in &secrets {
                for h in &s.allowed_hosts {
                    if !h.contains('*') {
                        set.insert(h.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

/// Scan preference: with `--cnsa` only SecP384r1MLKEM1024 and MLKEM1024 are offered;
/// otherwise the order `paroled` uses (from `[tls] prefer_cnsa`).
fn scan_preference(home: &Path, cnsa: bool) -> KxPreference {
    if cnsa {
        KxPreference::CnsaOnly
    } else {
        parole_core::policy::ParolePolicyConfig::load_merged(home, None)
            .tls
            .kx_preference()
    }
}

pub async fn cmd_pq_scan(home: &Path, hosts: Vec<String>, json: bool, cnsa: bool) -> Result<()> {
    let targets = scan_targets(home, hosts);
    let roots = probe_roots(&[]);
    let pref = scan_preference(home, cnsa);
    let mut set = tokio::task::JoinSet::new();
    for (i, h) in targets.iter().enumerate() {
        let roots = roots.clone();
        let h = h.clone();
        set.spawn(async move { (i, probe_host_with(&h, None, roots, pref).await) });
    }
    let mut results: Vec<(usize, KxProbe)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(x) = r {
            results.push(x);
        }
    }
    results.sort_by_key(|(i, _)| *i);
    let probes: Vec<KxProbe> = results.into_iter().map(|(_, p)| p).collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&probes)?);
        return Ok(());
    }

    if cnsa {
        print_cnsa_scan(&probes);
        return Ok(());
    }

    println!(
        "\x1b[1m{:<42} {:<16} POST-QUANTUM\x1b[0m",
        "HOST", "KEY EXCHANGE"
    );
    let (mut pq, mut classical, mut failed) = (0, 0, 0);
    for p in &probes {
        let (group, verdict) = match (&p.group, &p.error) {
            (Some(g), _) if p.post_quantum => {
                pq += 1;
                (g.clone(), "\x1b[32myes\x1b[0m".to_string())
            }
            (Some(g), _) => {
                classical += 1;
                (g.clone(), "\x1b[1;31mno\x1b[0m".to_string())
            }
            (None, Some(e)) => {
                failed += 1;
                ("-".into(), format!("\x1b[90mno answer ({})\x1b[0m", short(e)))
            }
            _ => {
                failed += 1;
                ("-".into(), "\x1b[90mno answer\x1b[0m".into())
            }
        };
        println!("{:<42} {:<16} {}", p.host, group, verdict);
    }
    println!(
        "\n{} post-quantum, {} classical only, {} no answer. Tested from this machine with \
         Parole's own TLS client; results can differ by region and change over time.",
        pq, classical, failed
    );
    Ok(())
}

/// One line per host for `--cnsa`: did it complete a handshake when offered only
/// SecP384r1MLKEM1024 and MLKEM1024?
pub fn cnsa_verdict(p: &KxProbe) -> (&'static str, String) {
    match (&p.group, &p.error) {
        (Some(g), _) if is_cnsa_group(g) => ("accepts", g.clone()),
        // Cannot happen with CnsaOnly (nothing else is offered), but never call it accepted.
        (Some(g), _) => ("other", g.clone()),
        (None, Some(e)) => ("refuses", short(e)),
        (None, None) => ("refuses", "no answer".into()),
    }
}

fn print_cnsa_scan(probes: &[KxProbe]) {
    println!(
        "Offered only SecP384r1MLKEM1024 (P-384 + ML-KEM-1024) and MLKEM1024.\n\n\x1b[1m{:<42} {:<20} RESULT\x1b[0m",
        "HOST", "GROUP"
    );
    let mut accepted = 0;
    for p in probes {
        let (verdict, detail) = cnsa_verdict(p);
        let line = match verdict {
            "accepts" => {
                accepted += 1;
                "\x1b[32maccepts\x1b[0m".to_string()
            }
            _ => format!("\x1b[90mrefuses ({})\x1b[0m", detail),
        };
        let group = if verdict == "accepts" { detail.as_str() } else { "-" };
        println!("{:<42} {:<20} {}", p.host, group, line);
    }
    println!(
        "\n{} of {} hosts accept a CNSA-aligned group. A refusal here also covers network \
         errors. paroled still connects to hosts that refuse, with the normal order \
         (`parole pq scan` shows what they negotiate).",
        accepted,
        probes.len()
    );
}

fn short(e: &str) -> String {
    let e = e.lines().next().unwrap_or(e);
    if e.len() > 40 {
        format!("{}…", &e[..40])
    } else {
        e.to_string()
    }
}

pub fn read_audit_entries(home: &Path) -> Result<Vec<SignedAuditEntry>> {
    let path = home.join("audit.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for line in BufReader::new(fs::File::open(path)?).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<SignedAuditEntry>(&line) {
            out.push(e);
        }
    }
    Ok(out)
}

pub fn cmd_pq_report(home: &Path, json: bool) -> Result<()> {
    let rep = exposure_report(&read_audit_entries(home)?);
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
        return Ok(());
    }
    print_report(&rep);
    Ok(())
}

fn pct(n: u64, d: u64) -> String {
    if d == 0 {
        "-".into()
    } else {
        format!("{:.0}%", 100.0 * n as f64 / d as f64)
    }
}

fn print_report(rep: &ExposureReport) {
    println!("\x1b[1;36mQuantum exposure of your agents' keys\x1b[0m (from the signed audit log)\n");
    if rep.keyed_requests == 0 {
        println!("No requests that used a vaulted key have been recorded yet. Run an agent with `parole run` first.");
    } else {
        let known = rep.keyed_post_quantum + rep.keyed_classical;
        println!(
            "{} of {} keyed requests with a known key exchange crossed post-quantum TLS ({}).\n",
            rep.keyed_post_quantum,
            known,
            pct(rep.keyed_post_quantum, known)
        );
        println!(
            "\x1b[1m{:<26} {:>8} {:>8} {:>10} {:>8}  HOSTS\x1b[0m",
            "KEY", "REQUESTS", "PQ", "CLASSICAL", "UNKNOWN"
        );
        for k in &rep.keys {
            let hosts: Vec<String> = k.hosts.iter().map(|(h, g)| format!("{} ({})", h, g)).collect();
            let color = if k.classical > 0 { "\x1b[1;31m" } else { "\x1b[32m" };
            println!(
                "{}{:<26}\x1b[0m {:>8} {:>8} {:>10} {:>8}  {}",
                color,
                k.name,
                k.requests,
                k.post_quantum,
                k.classical,
                k.unknown,
                hosts.join(", ")
            );
        }
        let exposed: Vec<&str> = rep
            .keys
            .iter()
            .filter(|k| k.classical > 0)
            .map(|k| k.name.as_str())
            .collect();
        if !exposed.is_empty() {
            println!(
                "\n\x1b[33mClassical key exchange:\x1b[0m {}. Traffic carrying these keys could be \
                 recorded now and decrypted once quantum attacks are practical. The API's servers \
                 decide this, not Parole; what you control is how long a captured key stays useful, \
                 so give these keys short lifetimes or rotate them often.",
                exposed.join(", ")
            );
        }
    }

    let other: Vec<_> = rep
        .hosts
        .iter()
        .filter(|h| h.keyed_requests == 0 && h.class == Some(KxClass::Classical))
        .map(|h| h.host.as_str())
        .collect();
    if !other.is_empty() {
        println!(
            "\nHosts reached without a vaulted key over classical key exchange: {}",
            other.join(", ")
        );
    }
    if !rep.downgrades.is_empty() {
        println!("\n\x1b[1;31mDowngrades detected:\x1b[0m");
        for d in &rep.downgrades {
            println!("  {}", d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(group: Option<&str>, error: Option<&str>) -> KxProbe {
        KxProbe {
            host: "h.test".into(),
            group: group.map(Into::into),
            post_quantum: group.map(parole_core::pq::is_post_quantum_group).unwrap_or(false),
            tls_version: None,
            error: error.map(Into::into),
            checked_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn cnsa_verdicts() {
        assert_eq!(cnsa_verdict(&p(Some("SecP384r1MLKEM1024"), None)).0, "accepts");
        assert_eq!(cnsa_verdict(&p(Some("MLKEM1024"), None)).0, "accepts");
        assert_eq!(cnsa_verdict(&p(Some("X25519MLKEM768"), None)).0, "other");
        assert_eq!(cnsa_verdict(&p(None, Some("handshake failure"))).0, "refuses");
    }

    #[test]
    fn scan_uses_cnsa_only_with_flag_and_policy_order_otherwise() {
        let home = crate::check_cmd::tests::temp_dir("pqscan");
        assert_eq!(scan_preference(&home, true), KxPreference::CnsaOnly);
        assert_eq!(scan_preference(&home, false), KxPreference::Compatible);
        fs::write(home.join("parole.toml"), "[tls]\nprefer_cnsa = true\n").unwrap();
        assert_eq!(scan_preference(&home, false), KxPreference::PreferCnsa);
        let _ = fs::remove_dir_all(&home);
    }
}
