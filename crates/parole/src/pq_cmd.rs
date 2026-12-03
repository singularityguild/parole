//! `parole pq scan` and `parole pq report`.

use anyhow::Result;
use parole_core::audit::SignedAuditEntry;
use parole_core::pq::{
    exposure_report, probe_host, probe_roots, ExposureReport, KxClass, KxProbe, AGENT_API_HOSTS,
};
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

pub async fn cmd_pq_scan(home: &Path, hosts: Vec<String>, json: bool) -> Result<()> {
    let targets = scan_targets(home, hosts);
    let roots = probe_roots(&[]);
    let mut set = tokio::task::JoinSet::new();
    for (i, h) in targets.iter().enumerate() {
        let roots = roots.clone();
        let h = h.clone();
        set.spawn(async move { (i, probe_host(&h, None, roots).await) });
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

    println!(
        "\x1b[1m{:<42} {:<16} {}\x1b[0m",
        "HOST", "KEY EXCHANGE", "POST-QUANTUM"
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
            "\x1b[1m{:<26} {:>8} {:>8} {:>10} {:>8}  {}\x1b[0m",
            "KEY", "REQUESTS", "PQ", "CLASSICAL", "UNKNOWN", "HOSTS"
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
