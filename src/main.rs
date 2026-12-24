mod args;
mod config;
mod cti_enrichment;
mod display;
mod event_log;
mod huntevil;
mod process;
mod signature;
mod types;

use anyhow::{bail, Context, Result};
use chrono::Local;
use colored::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use args::Args;
use config::Config;
use cti_enrichment::run_cti_lookups;
use display::{
    display_banner, display_delta_summary, display_phase, display_results, display_run_header,
    display_summary, display_threats, display_top_risks, local_port_label, write_json_output,
    write_tsv_output, DeltaSummary, PhaseStatus, RunContext,
};
use event_log::{new_events, EventLog};
use huntevil::{is_known, run_huntevil_checks};
use process::get_process_list;
use types::ProcessData;

fn calculate_risk_score(p: &ProcessData) -> u8 {
    let mut score = 0u8;

    if !p.hunt_flags.is_empty() {
        score = score.saturating_add((p.hunt_flags.len() as u8).saturating_mul(10).min(30));
    }

    if p.has_malware() {
        score = score.saturating_add(40);
    }

    let has_cti_confidence = (p.hash_cti_confidence != "-" && !p.hash_cti_confidence.is_empty())
        || (p.rip_cti_confidence != "-" && !p.rip_cti_confidence.is_empty());
    if has_cti_confidence {
        score = score.saturating_add(20);
    }

    if p.rip_type.as_ref() == "PUBLIC" {
        score = score.saturating_add(10);
    }

    score.min(100)
}

/// The exit code with `--exit-code` if anything was found. An error is 1, and wrong options are 2.
const FOUND: u8 = 3;

/// The number of processes that the records are about
fn count_processes(records: &[ProcessData]) -> usize {
    records.iter().map(|p| p.pid).collect::<HashSet<_>>().len()
}

/// Whether a record is listed without `--all`
fn is_notable(p: &ProcessData) -> bool {
    p.has_socket() || !p.hunt_flags.is_empty()
}

/// The number of processes whose path or user could not be read. The kernel has no path.
fn count_unreadable(records: &[ProcessData]) -> usize {
    records
        .iter()
        .filter(|p| p.pid > 4 && !(is_known(&p.ppath) && is_known(&p.puser)))
        .map(|p| p.pid)
        .collect::<HashSet<_>>()
        .len()
}

/// Create the folder for the output files if needed, and check that files can be created in it.
fn prepare_output_dir(folder: &Path) -> Result<()> {
    std::fs::create_dir_all(folder)
        .with_context(|| format!("Could not create the folder {}", folder.display()))?;
    // The name is not used by any other run, and an existing file is never overwritten
    let now = Local::now().timestamp_micros();
    let test_file = folder.join(format!("patrolman_{}_{now}.tmp", std::process::id()));
    std::fs::File::create_new(&test_file)
        .with_context(|| format!("Could not create files in the folder {}", folder.display()))?;
    std::fs::remove_file(&test_file)
        .with_context(|| format!("Could not remove {}", test_file.display()))
}

/// Identity of a record across runs.
///
/// Sockets without a remote peer (TCP listeners and all UDP sockets) are keyed by their
/// local endpoint, so each port a process opens is tracked separately. Connections are
/// keyed by remote endpoint, so reconnecting from another ephemeral port is not a change.
/// Windows can give the ID of a process that has exited to a new one, which then has another
/// start time.
fn snapshot_key(p: &ProcessData) -> String {
    let process = format!("{}|{}|{}", p.pid, p.started, p.pname);
    if !p.has_remote() {
        format!("{process}|{}|local|{}|{}", p.protocol, p.lip, p.lport)
    } else {
        format!("{process}|{}|{}", p.rip, p.rport)
    }
}

/// The fields of a record that are compared between runs.
#[derive(Clone, Debug, PartialEq)]
struct RecordState {
    risk_score: u8,
    hunt_flags: Vec<String>,
    hash_cti_malware: String,
    hash_mb_signature: String,
    rip_cti_malware: String,
    failed_lookups: Vec<String>,
    path: String,
    user: String,
    signature: String,
}

/// Describe a record in one line, such as `app.exe (PID 42) to 192.0.2.1:443`
fn describe_record(p: &ProcessData) -> String {
    let process = format!("{} (PID {})", p.pname, p.pid);
    if p.has_remote() {
        format!("{process} to {}", p.remote_label())
    } else if p.lport != 0 {
        format!("{process} on local port {}", local_port_label(p))
    } else {
        process
    }
}

impl RecordState {
    fn new(p: &ProcessData) -> Self {
        Self {
            risk_score: p.risk_score,
            hunt_flags: p.hunt_flags.clone(),
            hash_cti_malware: p.hash_cti_malware.clone(),
            hash_mb_signature: p.hash_mb_signature.clone(),
            rip_cti_malware: p.rip_cti_malware.clone(),
            failed_lookups: p.failed_lookups.clone(),
            path: p.ppath.clone(),
            user: p.puser.clone(),
            signature: p.signature.clone(),
        }
    }

    /// Describe what differs from the previous run, or `None` if nothing does.
    fn describe_change(&self, previous: &Self) -> Option<String> {
        let fields = [
            ("user", self.user != previous.user),
            ("path", self.path != previous.path),
            ("signature", self.signature != previous.signature),
            ("risk", self.risk_score != previous.risk_score),
            ("flags", self.hunt_flags != previous.hunt_flags),
            (
                "hash intel",
                self.hash_cti_malware != previous.hash_cti_malware
                    || self.hash_mb_signature != previous.hash_mb_signature,
            ),
            ("IP intel", self.rip_cti_malware != previous.rip_cti_malware),
            (
                "failed lookups",
                self.failed_lookups != previous.failed_lookups,
            ),
        ];
        let changed: Vec<&str> = fields
            .iter()
            .filter(|(_, differs)| *differs)
            .map(|(name, _)| *name)
            .collect();

        if changed.is_empty() {
            None
        } else {
            Some(format!("{} changed", changed.join(", ")))
        }
    }
}

/// Record states and descriptions from one run, by snapshot key.
type Snapshot = HashMap<String, (RecordState, String)>;

/// Compare a scan with the previous one. The returned map holds the reason each new or
/// changed record is reported, by snapshot key.
fn compute_delta(
    previous: &Snapshot,
    current: &[ProcessData],
) -> (DeltaSummary, Snapshot, HashMap<String, String>) {
    let mut current_map = HashMap::new();
    let mut changes = HashMap::new();
    let mut new_count = 0usize;
    let mut changed_count = 0usize;
    let mut persistent_count = 0usize;
    let mut critical_count = 0usize;

    for p in current {
        let key = snapshot_key(p);
        let state = RecordState::new(p);
        if p.risk_score >= 80 {
            critical_count += 1;
        }

        match previous.get(&key) {
            None => {
                new_count += 1;
                changes.insert(key.clone(), "new".to_string());
            }
            Some((prev_state, _)) => {
                persistent_count += 1;
                if let Some(reason) = state.describe_change(prev_state) {
                    changed_count += 1;
                    changes.insert(key.clone(), reason);
                }
            }
        }

        current_map.insert(key, (state, describe_record(p)));
    }

    let mut resolved: Vec<String> = previous
        .iter()
        .filter(|(key, _)| !current_map.contains_key(*key))
        .map(|(_, (_, description))| description.clone())
        .collect();
    resolved.sort();

    (
        DeltaSummary {
            new_count,
            changed_count,
            resolved,
            persistent_count,
            critical_count,
        },
        current_map,
        changes,
    )
}

/// Look up the hashes and public IPs of all records and show the progress
async fn look_up(records: Vec<ProcessData>, config: &Config) -> Result<Vec<ProcessData>> {
    display_phase(
        "Cyber Threat Intelligence enrichment",
        PhaseStatus::Starting,
    );
    let (enriched, problems) = run_cti_lookups(records, config).await?;
    for problem in problems {
        println!("{}", format!("[!] {problem}").yellow());
    }

    // RIPE needs no API key
    if config.threatfox_api_key.is_none() {
        let looked_up = enriched.iter().filter(|p| p.rip_cidr != "-").count();
        display_phase("CTI enrichment (RIPE)", PhaseStatus::Complete(looked_up));
        display_phase(
            "CTI enrichment (ThreatFox + MalwareBazaar)",
            PhaseStatus::Skipped("No API key"),
        );
        return Ok(enriched);
    }

    let threat_count = enriched.iter().filter(|p| p.has_malware()).count();
    display_phase(
        "CTI enrichment (ThreatFox + MalwareBazaar + RIPE)",
        PhaseStatus::Complete(threat_count),
    );
    Ok(enriched)
}

async fn execute_scan(args: &Args, config: &Config) -> Result<(Vec<ProcessData>, usize)> {
    // Phase 1: Process enumeration
    display_phase("Process enumeration", PhaseStatus::Starting);
    let process_list = get_process_list(args.test).await?;
    display_phase(
        "Process enumeration",
        PhaseStatus::Complete(count_processes(&process_list)),
    );

    let unreadable = count_unreadable(&process_list);
    if unreadable > 0 {
        println!(
            "{}",
            format!(
                "[!] The path or user of {unreadable} processes could not be read, so they are only partly checked. Run as administrator to check them fully."
            )
            .yellow()
        );
    }

    // Phase 2: Hunt Evil detection
    display_phase(
        "Process anomaly detection (Hunt Evil)",
        PhaseStatus::Starting,
    );
    let mut huntevil_list = run_huntevil_checks(process_list);
    if !args.all {
        huntevil_list.retain(is_notable);
    }
    let flagged_count = huntevil_list
        .iter()
        .filter(|p| !p.hunt_flags.is_empty())
        .count();
    display_phase(
        "Process anomaly detection",
        PhaseStatus::Complete(flagged_count),
    );

    // Track metrics for summary
    let processes_with_hashes = huntevil_list.iter().filter(|p| p.phash != "-").count();
    let processes_with_public_ips = huntevil_list.iter().filter(|p| p.has_remote()).count();

    // Phase 3: CTI enrichment
    let enriched_list = if args.no_lookup {
        display_phase("CTI enrichment", PhaseStatus::Skipped("Turned off"));
        huntevil_list
    } else {
        look_up(huntevil_list, config).await?
    };

    // Calculate deduplication savings (estimate unique hashes and IPs)
    let unique_hashes = enriched_list
        .iter()
        .filter(|p| p.phash != "-")
        .map(|p| p.phash.as_str())
        .collect::<std::collections::HashSet<_>>()
        .len();
    let unique_ips = enriched_list
        .iter()
        .filter(|p| p.has_remote())
        .map(|p| p.rip.as_str())
        .collect::<std::collections::HashSet<_>>()
        .len();
    let dedup_savings = (processes_with_hashes.saturating_sub(unique_hashes))
        + (processes_with_public_ips.saturating_sub(unique_ips));

    // Filter to public IPs only if requested and assign risk score
    let mut final_list: Vec<ProcessData> = if args.public {
        enriched_list
            .into_iter()
            .filter(|p| p.rip_type.as_ref() == "PUBLIC")
            .collect()
    } else {
        enriched_list
    };

    for pdata in &mut final_list {
        pdata.risk_score = calculate_risk_score(pdata);
    }

    // Generate output filename with hostname and timestamp
    let hostname = hostname::get()
        .unwrap_or_else(|_| std::ffi::OsString::from("unknown"))
        .to_string_lossy()
        .to_string();
    let timestamp = Local::now().format("%Y%m%d.%H%M%S");
    let base_filename = format!("patrolman_{}_{}", hostname, timestamp);

    // Write output based on flags with enhanced export banner
    let mut exports = Vec::new();

    if !args.no_json {
        let json_path = args.output_dir.join(format!("{}.json", base_filename));
        write_json_output(&final_list, &json_path)?;
        exports.push(("JSON", json_path.display().to_string(), final_list.len()));
    }

    if args.tsv {
        let tsv_path = args.output_dir.join(format!("{}.tsv", base_filename));
        write_tsv_output(&final_list, &tsv_path)?;
        exports.push(("TSV", tsv_path.display().to_string(), final_list.len()));
    }

    // Display export banner
    if !exports.is_empty() {
        println!("\n{}", "[+] Results exported:".green().bold());
        for (format, path, count) in exports {
            println!(
                "    {}: {} ({} processes)",
                format,
                path.bright_white(),
                count
            );
        }
    }

    Ok((final_list, dedup_savings))
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    // Initialize logger
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();

    // Parse command-line arguments
    let args = Args::parse_args();

    // Configure debug logging if requested
    if args.debug {
        log::set_max_level(log::LevelFilter::Debug);
    }

    // Load configuration
    let config = Config::load("patrolman.conf")?;

    // Secret hygiene checks (warn by default, optional strict failure mode)
    if config.insecure_config_key_detected {
        if let Some(message) = &config.secret_hygiene_message {
            eprintln!("{} {}", "[!]".bright_red().bold(), message.bright_red());
            eprintln!(
                "{}",
                "    Recommendation: set THREATFOX_API_KEY in your environment and replace patrolman.conf key with a placeholder."
                    .bright_black()
            );
        }

        let strict_secret_hygiene = std::env::var("PATROLMAN_STRICT_SECRET_HYGIENE")
            .map(|v| {
                let normalized = v.trim().to_ascii_lowercase();
                matches!(normalized.as_str(), "1" | "true" | "yes" | "on")
            })
            .unwrap_or(false);

        if strict_secret_hygiene {
            bail!("Strict secret hygiene check failed due to repo-local API key in patrolman.conf");
        }
    }

    // Checked before the scan, so that its results are not lost
    if !args.no_json || args.tsv {
        prepare_output_dir(&args.output_dir)?;
    }

    let event_log = args.event_log.then(EventLog::open).transpose()?;

    // Display banner
    display_banner();

    let start_time = Instant::now();
    let max_duration = if args.duration > 0 {
        Some(Duration::from_secs(args.duration * 60))
    } else {
        None
    };

    let mut found = false; // by any of the scans
    let mut reported = HashSet::new(); // findings that are in the event log already
    let mut run_number = 1u64;
    let mut previous_snapshot: Snapshot = HashMap::new();
    loop {
        let (final_list, dedup_savings) = execute_scan(&args, &config).await?;

        found |= final_list.iter().any(ProcessData::has_finding);

        let (delta_summary, next_snapshot, changes) =
            compute_delta(&previous_snapshot, &final_list);
        previous_snapshot = next_snapshot;

        if args.display {
            let hostname = hostname::get()
                .unwrap_or_else(|_| std::ffi::OsString::from("unknown"))
                .to_string_lossy()
                .to_string();

            let run_context = RunContext {
                hostname,
                run_number,
                total_records: final_list.len(),
                is_continuous: args.interval > 0,
            };
            display_run_header(&run_context);
            if args.interval > 0 {
                display_delta_summary(&delta_summary);
            }

            let unique_hashes = final_list
                .iter()
                .filter(|p| p.phash != "-")
                .map(|p| p.phash.as_str())
                .collect::<HashSet<_>>()
                .len();
            let unique_ips = final_list
                .iter()
                .filter(|p| p.has_remote())
                .map(|p| p.rip.as_str())
                .collect::<HashSet<_>>()
                .len();

            let show_deltas = args.only_deltas && args.interval > 0;
            let display_rows: Vec<ProcessData> = if show_deltas {
                final_list
                    .iter()
                    .filter(|p| changes.contains_key(&snapshot_key(p)))
                    .cloned()
                    .collect()
            } else {
                final_list.clone()
            };

            display_summary(&display_rows, unique_hashes, unique_ips, dedup_savings);
            display_top_risks(&display_rows, 10);
            display_threats(&display_rows);
            let change_label =
                |p: &ProcessData| changes.get(&snapshot_key(p)).cloned().unwrap_or_default();
            display_results(
                &display_rows,
                if show_deltas {
                    Some(&change_label)
                } else {
                    None
                },
            )?;
        }

        if let Some(log) = &event_log {
            let events = new_events(&final_list, &mut reported);
            for event in &events {
                log.warn(event)?;
            }
            println!(
                "{}",
                format!(
                    "[+] Events written to the Windows Event Log: {}",
                    events.len()
                )
                .green()
            );
        }

        if args.interval == 0 {
            break;
        }

        if let Some(limit) = max_duration {
            if start_time.elapsed() >= limit {
                println!(
                    "{}",
                    "[+] Continuous mode duration reached. Exiting.".green()
                );
                break;
            }
        }

        println!(
            "{}",
            format!(
                "[i] Waiting {}s before next scan. Press Ctrl+C to stop.",
                args.interval
            )
            .bright_black()
        );

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("{}", "[+] Shutdown signal received. Exiting continuous mode.".yellow());
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(args.interval)) => {}
        }

        run_number += 1;
    }

    Ok(if args.exit_code && found {
        ExitCode::from(FOUND)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anomalies_and_malware_matches_are_findings() {
        let clean = record(1, "9.9.9.9", 10);
        let empty = ProcessData {
            hash_cti_malware: String::new(),
            rip_cti_malware: String::new(),
            hash_mb_file_type: String::new(),
            hash_mb_signature: String::new(),
            ..clean.clone()
        };
        assert!(!clean.has_finding() && !empty.has_finding());

        let mut flagged = clean.clone();
        flagged.hunt_flags = vec!["LSASS parent should be WinInit".to_string()];
        assert!(flagged.has_finding() && !flagged.has_malware());

        let set: [fn(&mut ProcessData) -> &mut String; 4] = [
            |p| &mut p.hash_cti_malware,
            |p| &mut p.rip_cti_malware,
            |p| &mut p.hash_mb_file_type,
            |p| &mut p.hash_mb_signature,
        ];
        for field in set {
            let mut malware = clean.clone();
            *field(&mut malware) = "QakBot".to_string();
            assert!(malware.has_finding() && malware.has_malware());
        }
    }

    fn record(pid: u32, rip: &str, risk_score: u8) -> ProcessData {
        ProcessData {
            pid,
            pname: format!("proc{pid}.exe"),
            rip: rip.to_string(),
            rport: 443,
            risk_score,
            ..Default::default()
        }
    }

    #[test]
    fn output_folder_is_created_and_checked() {
        let base = std::env::temp_dir().join(format!("patrolman_test_{}", std::process::id()));
        let folder = base.join("a").join("b");
        prepare_output_dir(&folder).unwrap();
        prepare_output_dir(&folder).unwrap();
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);

        let file = base.join("file");
        std::fs::write(&file, "").unwrap();
        let error = prepare_output_dir(&file).unwrap_err().to_string();
        assert!(error.starts_with("Could not create the folder"), "{error}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn first_run_reports_every_record_as_new() {
        let current = [record(1, "192.0.2.1", 0), record(2, "192.0.2.2", 90)];
        let (delta, snapshot, changed) = compute_delta(&HashMap::new(), &current);

        assert_eq!(delta.new_count, 2);
        assert_eq!(delta.persistent_count, 0);
        assert!(delta.resolved.is_empty());
        assert_eq!(delta.critical_count, 1);
        assert_eq!(snapshot.len(), 2);
        assert_eq!(changed.len(), 2);
    }

    #[test]
    fn identical_run_reports_no_changes() {
        let current = [record(1, "192.0.2.1", 0)];
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &current);
        let (delta, _, changed) = compute_delta(&snapshot, &current);

        assert_eq!(delta.new_count, 0);
        assert_eq!(delta.changed_count, 0);
        assert_eq!(delta.persistent_count, 1);
        assert!(changed.is_empty());
    }

    #[test]
    fn detects_changed_new_and_resolved_records() {
        let before = [record(1, "192.0.2.1", 0), record(2, "192.0.2.2", 0)];
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &before);
        let after = [record(1, "192.0.2.1", 60), record(3, "192.0.2.3", 0)];
        let (delta, _, changed) = compute_delta(&snapshot, &after);

        assert_eq!(delta.changed_count, 1);
        assert_eq!(delta.new_count, 1);
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.persistent_count, 1);
        assert!(changed.contains_key(&snapshot_key(&after[0])));
        assert!(changed.contains_key(&snapshot_key(&after[1])));
    }

    fn listener(pid: u32, protocol: &str, lport: u16) -> ProcessData {
        ProcessData {
            lip: "0.0.0.0".to_string(),
            lport,
            rport: 0,
            protocol: protocol.into(),
            ..record(pid, "0.0.0.0", 0)
        }
    }

    #[test]
    fn a_restarted_process_is_new_even_with_the_same_id() {
        let mut before = record(1, "-", 0);
        before.protocol = "-".into();
        before.started = 100;
        let (_, snapshot, _) = compute_delta(&HashMap::new(), std::slice::from_ref(&before));
        let (delta, _, _) = compute_delta(&snapshot, std::slice::from_ref(&before));
        assert_eq!((delta.new_count, delta.resolved.len()), (0, 0));
        let mut after = before.clone();
        after.started = 200;
        let (delta, _, _) = compute_delta(&snapshot, &[after]);
        assert_eq!((delta.new_count, delta.resolved.len()), (1, 1));
    }

    #[test]
    fn detects_new_and_closed_listening_ports_in_same_process() {
        let before = [listener(1, "TCP", 8080), listener(1, "TCP", 8081)];
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &before);
        let after = [listener(1, "TCP", 8080), listener(1, "TCP", 4444)];
        let (delta, _, changed) = compute_delta(&snapshot, &after);

        assert_eq!(delta.new_count, 1);
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.persistent_count, 1);
        assert_eq!(changed.len(), 1);
        assert!(changed.contains_key(&snapshot_key(&after[1])));
    }

    #[test]
    fn distinguishes_tcp_and_udp_on_same_port() {
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &[listener(1, "TCP", 53)]);
        let after = [listener(1, "TCP", 53), listener(1, "UDP", 53)];
        let (delta, _, _) = compute_delta(&snapshot, &after);

        assert_eq!(delta.new_count, 1);
        assert_eq!(delta.persistent_count, 1);
    }

    #[test]
    fn reconnecting_from_another_local_port_is_not_new() {
        let mut before = record(1, "192.0.2.1", 0);
        before.lport = 50000;
        let mut after = before.clone();
        after.lport = 50001;
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &[before]);
        let (delta, _, _) = compute_delta(&snapshot, &[after]);

        assert_eq!(delta.new_count, 0);
        assert_eq!(delta.persistent_count, 1);
    }

    #[test]
    fn detects_same_process_running_as_another_user() {
        let mut before = record(1, "192.0.2.1", 0);
        before.puser = "HOST\\alice".to_string();
        let mut after = before.clone();
        after.puser = "HOST\\bob".to_string();
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &[before]);
        let (delta, _, changed) = compute_delta(&snapshot, &[after]);

        assert_eq!(delta.changed_count, 1);
        assert_eq!(changed.values().collect::<Vec<_>>(), vec!["user changed"]);
    }

    #[test]
    fn detects_a_changed_signature() {
        let mut before = record(1, "192.0.2.1", 0);
        before.signature = "valid".to_string();
        let mut after = before.clone();
        after.signature = "none".to_string();
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &[before]);
        let (_, _, changed) = compute_delta(&snapshot, &[after]);
        assert_eq!(
            changed.values().collect::<Vec<_>>(),
            vec!["signature changed"]
        );
    }

    #[test]
    fn reports_when_lookups_start_or_stop_failing() {
        let known = record(1, "8.8.8.8", 0);
        let mut unknown = known.clone();
        unknown.failed_lookups = vec!["RIPE".to_string()];
        for (before, after) in [(&known, &unknown), (&unknown, &known)] {
            let (_, previous, _) = compute_delta(&HashMap::new(), std::slice::from_ref(before));
            let (_, _, changed) = compute_delta(&previous, std::slice::from_ref(after));
            assert_eq!(
                changed.values().collect::<Vec<_>>(),
                vec!["failed lookups changed"]
            );
        }
    }

    #[test]
    fn resolved_records_are_described() {
        let mut other = record(3, "2001:db8::1", 0);
        other.rport = 443;
        let first = [listener(1, "TCP", 4444), record(2, "9.9.9.9", 0), other];
        let (_, previous, _) = compute_delta(&HashMap::new(), &first);
        let (delta, _, _) = compute_delta(&previous, &first[1..2]);
        assert_eq!(
            delta.resolved,
            [
                "proc1.exe (PID 1) on local port 4444/TCP",
                "proc3.exe (PID 3) to [2001:db8::1]:443",
            ]
        );
    }

    #[test]
    fn processes_without_sockets_are_listed_if_flagged() {
        let mut p = record(1, "-", 0);
        assert!(is_notable(&p));
        p.protocol = std::sync::Arc::from("-");
        assert!(!is_notable(&p));
        p.hunt_flags = vec!["flag".to_string()];
        assert!(is_notable(&p));
        assert_eq!(count_processes(&[p.clone(), p, record(2, "-", 0)]), 2);
    }

    #[test]
    fn reports_why_each_record_is_listed() {
        let (_, snapshot, _) = compute_delta(&HashMap::new(), &[record(1, "192.0.2.1", 0)]);
        let mut updated = record(1, "192.0.2.1", 60);
        updated.hunt_flags = vec!["example".to_string()];
        updated.rip_cti_malware = "example".to_string();
        let after = [updated, record(2, "192.0.2.2", 0)];
        let (_, _, changes) = compute_delta(&snapshot, &after);

        assert_eq!(
            changes[&snapshot_key(&after[0])],
            "risk, flags, IP intel changed"
        );
        assert_eq!(changes[&snapshot_key(&after[1])], "new");
    }

    #[test]
    fn counts_processes_with_unreadable_details_once() {
        let known = ProcessData {
            ppath: "C:\\app.exe".to_string(),
            puser: "WORKSTATION\\user".to_string(),
            ..record(100, "203.0.113.5", 10)
        };
        let no_user = ProcessData {
            pid: 101,
            puser: "-".to_string(),
            ..known.clone()
        };
        let kernel = record(4, "0.0.0.0", 0);
        assert_eq!(count_unreadable(&[known, kernel]), 0);
        assert_eq!(count_unreadable(&[no_user.clone(), no_user]), 1);
    }

    /// Source, documentation and workflows stay plain ASCII: no emoji or typographic symbols
    #[test]
    fn repository_text_files_are_plain_ascii() {
        fn collect(path: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
            if path.is_dir() {
                for entry in std::fs::read_dir(path).unwrap() {
                    collect(&entry.unwrap().path(), files);
                }
            } else {
                files.push(path.to_path_buf());
            }
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for name in [
            ".cargo",
            ".github",
            "src",
            ".gitignore",
            "build.rs",
            "Cargo.toml",
            "patrolman.conf.example",
            "README.md",
        ] {
            let path = root.join(name);
            assert!(path.exists(), "{name} is missing: update this list");
            collect(&path, &mut files);
        }

        let mut found = Vec::new();
        for file in files {
            let name = file.strip_prefix(root).unwrap().display().to_string();
            let bytes = std::fs::read(&file).unwrap();
            for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
                if !line.is_ascii() {
                    found.push(format!("{}:{}", name, index + 1));
                }
            }
        }
        assert!(
            found.is_empty(),
            "characters outside plain ASCII in {}",
            found.join(", ")
        );
    }
}
