//! Findings in the Windows Event Log

use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_WARNING_TYPE,
};

use crate::types::{ProcessData, BLANK};

/// The name of the source in the Application log
const SOURCE: PCWSTR = w!("Patrolman");
/// The event ID for a process with findings
const FINDING: u32 = 1;
/// Windows accepts 31,839 characters
const MAX_LENGTH: usize = 30_000;

/// An open connection to the Application log
pub struct EventLog(HANDLE);

impl EventLog {
    pub fn open() -> Result<Self> {
        unsafe { RegisterEventSourceW(None, SOURCE) }
            .map(Self)
            .context("Could not open the Windows Event Log")
    }

    /// Write a warning
    pub fn warn(&self, text: &str) -> Result<()> {
        let text = event_text(text);
        unsafe {
            ReportEventW(
                self.0,
                EVENTLOG_WARNING_TYPE,
                0,
                FINDING,
                None,
                0,
                Some(&[PCWSTR(text.as_ptr())]),
                None,
            )
        }
        .context("Could not write to the Windows Event Log")
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        let _ = unsafe { DeregisterEventSource(self.0) };
    }
}

/// Bring a text into the form for the Windows function, which ends at the first zero. The event
/// viewer would replace %1 and the like, so these get a space.
fn event_text(text: &str) -> Vec<u16> {
    let mut result = String::with_capacity(text.len());
    let mut after_percent = false;
    for c in text.chars() {
        if after_percent && c.is_ascii_digit() {
            result.push(' ');
        }
        after_percent = c == '%';
        result.push(if c.is_control() && c != '\n' { ' ' } else { c });
    }
    let mut units: Vec<u16> = result.encode_utf16().take(MAX_LENGTH).collect();
    units.push(0);
    units
}

/// The texts of the events for a scan, one for each process with findings. Processes whose
/// findings were reported before are left out.
pub fn new_events(records: &[ProcessData], reported: &mut HashSet<String>) -> Vec<String> {
    let mut processes: Vec<Vec<&ProcessData>> = Vec::new();
    let mut positions = HashMap::new();
    for p in records.iter().filter(|p| p.has_finding()) {
        let position = *positions.entry((p.pid, p.started)).or_insert_with(|| {
            processes.push(Vec::new());
            processes.len() - 1
        });
        processes[position].push(p);
    }
    processes
        .iter()
        .filter_map(|records| describe_process(records, reported))
        .collect()
}

/// Describe a process that has these records. The command line is left out, because it can
/// contain passwords, and more people can read the event log than the results.
fn describe_process(records: &[&ProcessData], reported: &mut HashSet<String>) -> Option<String> {
    let p = records[0];
    let mut findings: Vec<String> = Vec::new();
    for p in records {
        let anomalies = p.hunt_flags.iter().map(|flag| format!("Anomaly: {flag}"));
        // MalwareBazaar does not know the name of every malware file
        let bazaar = match p.hash_mb_signature.as_str() {
            "" | BLANK => &p.hash_mb_file_type,
            _ => &p.hash_mb_signature,
        };
        let matches = [
            ("ThreatFox, file", &p.hash_cti_malware, None),
            ("MalwareBazaar, file", bazaar, None),
            ("ThreatFox, remote IP", &p.rip_cti_malware, Some(&p.rip)),
        ]
        .into_iter()
        .filter(|(_, value, _)| !matches!(value.as_str(), "" | BLANK))
        .map(|(source, value, ip)| match ip {
            Some(ip) => format!("Malware: {value} ({source} {ip})"),
            None => format!("Malware: {value} ({source})"),
        });
        for finding in anomalies.chain(matches) {
            if !findings.contains(&finding) {
                findings.push(finding);
            }
        }
    }

    // Nothing new if every finding of this process was reported before
    let new: Vec<bool> = findings
        .iter()
        .map(|finding| reported.insert(format!("{}|{}|{finding}", p.pid, p.started)))
        .collect();
    if !new.contains(&true) {
        return None;
    }

    let risk_score = records.iter().map(|p| p.risk_score).max().unwrap_or(0);
    Some(format!(
        "{} (PID {})\n{}\nRisk score: {risk_score}\nPath: {}\nUser: {}\nParent: {} (PID {})\nSHA-256: {}",
        p.pname,
        p.pid,
        findings.join("\n"),
        p.ppath,
        p.puser,
        p.ppid_name,
        p.ppid,
        p.phash,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(pid: u32, flags: &[&str]) -> ProcessData {
        ProcessData {
            pid,
            pname: "svc.exe".to_string(),
            cmdline: "svc.exe --password secret".to_string(),
            hunt_flags: flags.iter().map(|flag| flag.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn each_process_with_findings_gets_one_event() {
        let malware = ProcessData {
            rip: "9.9.9.9".to_string(),
            rip_cti_malware: "QakBot".to_string(),
            risk_score: 60,
            ..record(1, &["Wrong path"])
        };
        let mut reported = HashSet::new();
        let events = new_events(
            &[
                record(1, &["Wrong path"]),
                record(2, &[]),
                malware,
                record(3, &["Wrong user"]),
            ],
            &mut reported,
        );
        assert_eq!(
            events,
            [
                "svc.exe (PID 1)\nAnomaly: Wrong path\nMalware: QakBot (ThreatFox, remote IP 9.9.9.9)\n\
                 Risk score: 60\nPath: -\nUser: -\nParent: - (PID 0)\nSHA-256: -",
                "svc.exe (PID 3)\nAnomaly: Wrong user\n\
                 Risk score: 0\nPath: -\nUser: -\nParent: - (PID 0)\nSHA-256: -",
            ]
        );
    }

    #[test]
    fn malware_files_are_named_if_possible() {
        for (signature, file_type, expected) in [
            ("QakBot", "exe", "Malware: QakBot (MalwareBazaar, file)"),
            ("QakBot", BLANK, "Malware: QakBot (MalwareBazaar, file)"),
            (BLANK, "exe", "Malware: exe (MalwareBazaar, file)"),
        ] {
            let p = ProcessData {
                hash_mb_signature: signature.to_string(),
                hash_mb_file_type: file_type.to_string(),
                ..record(1, &[])
            };
            let events = new_events(&[p], &mut HashSet::new());
            assert_eq!(events[0].lines().nth(1), Some(expected));
        }
    }

    #[test]
    fn only_new_findings_are_reported_again() {
        let mut reported = HashSet::new();
        let mut count = |record: ProcessData| new_events(&[record], &mut reported).len();
        assert_eq!(count(record(1, &["a"])), 1);
        assert_eq!(count(record(1, &["a"])), 0);
        assert_eq!(count(record(1, &["a", "b"])), 1);
        assert_eq!(count(record(1, &["b"])), 0);
        // Another process with the same ID
        let other = ProcessData {
            started: 5,
            ..record(1, &["a"])
        };
        assert_eq!(count(other), 1);
    }

    #[test]
    fn texts_are_safe_for_the_event_log() {
        let text = |text: &str| {
            let mut units = event_text(text);
            assert_eq!(units.pop(), Some(0));
            String::from_utf16_lossy(&units)
        };
        assert_eq!(text("fe80::1%12\n%a 5% %%1"), "fe80::1% 12\n%a 5% %% 1");
        assert_eq!(text("a\0b\tc"), "a b c");
        assert_eq!(
            event_text(&"a".repeat(MAX_LENGTH + 5)).len(),
            MAX_LENGTH + 1
        );
    }

    /// Only on the test computers of GitHub, so that no test events end up in a real log
    #[test]
    fn events_arrive_in_the_application_log() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let text = format!("Test event of process {}", std::process::id());
        let log = EventLog::open().unwrap();
        log.warn(&text).unwrap();
        // The setup from the README, so that Windows can show the text of the event
        let setup = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command"])
            .arg("New-EventLog -LogName Application -Source Patrolman -ErrorAction Stop")
            .status()
            .unwrap();
        assert!(setup.success());
        let query = "*[System[Provider[@Name='Patrolman'] and (EventID=1) and (Level=3)]]";
        let mut shown = String::new();
        for _ in 0..20 {
            let output = std::process::Command::new("wevtutil")
                .args(["qe", "Application", "/c:5", "/rd:true", "/f:RenderedXml"])
                .arg(format!("/q:{query}"))
                .output()
                .unwrap();
            // The message is empty or missing if the description of the event was not found
            shown = String::from_utf8_lossy(&output.stdout).to_string();
            if shown.contains(&format!("<Message>{text}")) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        panic!("The event did not arrive as expected: {shown}");
    }
}
