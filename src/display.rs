use anyhow::Result;
use colored::Colorize;
use comfy_table::{presets::ASCII_FULL, Attribute, Cell, Color, ContentArrangement, Table};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::types::ProcessData;

/// Display application banner
pub fn display_banner() {
    let banner = r#"
    ____        __             __                     
   / __ \____ _/ /__________  / /___ ___  ____ _____  
  / /_/ / __ `/ __/ ___/ __ \/ / __ `__ \/ __ `/ __ \ 
 / ____/ /_/ / /_/ /  / /_/ / / / / / / / /_/ / / / / 
/_/    \__,_/\__/_/   \____/_/_/ /_/ /_/\__,_/_/ /_/  
"#;
    println!("{}", banner.bright_cyan());
    println!(
        "{}",
        concat!(
            "    Windows Security Analysis Tool v",
            env!("CARGO_PKG_VERSION")
        )
        .bright_white()
        .bold()
    );
    println!(
        "{}",
        "    Hunt Evil | CTI Enrichment | Network Forensics\n".bright_black()
    );
}

/// Display a phase indicator with spinner-style prefix
pub fn display_phase(phase: &str, status: PhaseStatus) {
    match status {
        PhaseStatus::Starting => {
            println!("{} {}", "[*]".bright_cyan().bold(), phase.cyan());
        }
        PhaseStatus::Complete(count) => {
            println!(
                "{} {} {}",
                "[+]".bright_green().bold(),
                phase.green(),
                format!("({} items)", count).bright_black()
            );
        }
        PhaseStatus::Skipped(reason) => {
            println!(
                "{} {} {}",
                "[-]".bright_yellow(),
                phase.yellow(),
                format!("[{}]", reason).bright_black()
            );
        }
    }
}

pub enum PhaseStatus {
    Starting,
    Complete(usize),
    Skipped(&'static str),
}

pub struct RunContext {
    pub hostname: String,
    pub run_number: u64,
    pub total_records: usize,
    pub is_continuous: bool,
}

pub struct DeltaSummary {
    pub new_count: usize,
    pub changed_count: usize,
    /// Descriptions of the records that were there in the previous run and are gone now
    pub resolved: Vec<String>,
    pub persistent_count: usize,
    pub critical_count: usize,
}

fn risk_band(score: u8) -> &'static str {
    if score >= 80 {
        "CRIT"
    } else if score >= 60 {
        "HIGH"
    } else if score >= 30 {
        "MED"
    } else {
        "LOW"
    }
}

fn risk_band_color(score: u8) -> Color {
    if score >= 80 {
        Color::Red
    } else if score >= 60 {
        Color::Yellow
    } else if score >= 30 {
        Color::Cyan
    } else {
        Color::DarkGrey
    }
}

fn colorize_for_console(score: u8, text: &str) -> String {
    if score >= 80 {
        text.bright_red().bold().to_string()
    } else if score >= 60 {
        text.bright_yellow().bold().to_string()
    } else if score >= 30 {
        text.bright_cyan().bold().to_string()
    } else {
        text.bright_black().to_string()
    }
}

fn truncate_with_ellipsis(value: &str, max_len: usize) -> String {
    if value.chars().count() <= max_len {
        return value.to_string();
    }

    if max_len <= 3 {
        return "...".to_string();
    }

    let truncated: String = value.chars().take(max_len - 3).collect();
    format!("{}...", truncated)
}

fn print_summary_rule(width: usize) {
    let inner_width = width.saturating_sub(2);
    println!("{}", format!("+{}+", "=".repeat(inner_width)).bright_blue());
}

fn print_summary_row(content: &str, width: usize) {
    let inner_width = width.saturating_sub(4);
    let content = truncate_with_ellipsis(content, inner_width);
    println!(
        "{}",
        format!("| {:<inner_width$} |", content, inner_width = inner_width).bright_blue()
    );
}

fn key_flag(p: &ProcessData) -> String {
    p.hunt_flags
        .first()
        .map(|f| truncate_with_ellipsis(f, 32))
        .unwrap_or_else(|| "-".to_string())
}

fn intel_summary(p: &ProcessData) -> String {
    let mut intel = Vec::new();
    if p.hash_cti_malware != "-" && !p.hash_cti_malware.is_empty() {
        intel.push("TF:hash");
    }
    if p.hash_mb_file_type != "-" && !p.hash_mb_file_type.is_empty() {
        intel.push("MB");
    }
    if p.rip_cti_malware != "-" && !p.rip_cti_malware.is_empty() {
        intel.push("TF:ip");
    }
    if !p.failed_lookups.is_empty() {
        intel.push("?"); // not everything could be checked
    }

    if intel.is_empty() {
        "-".to_string()
    } else {
        intel.join("+")
    }
}

/// Local port and protocol, e.g. `445/TCP`, or `-` for records without a socket.
pub fn local_port_label(p: &ProcessData) -> String {
    if p.lport == 0 {
        "-".to_string()
    } else {
        format!("{}/{}", p.lport, p.protocol)
    }
}

pub fn display_run_header(context: &RunContext) {
    let time_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let run_label = if context.is_continuous {
        format!("Run #{}", context.run_number)
    } else {
        "Single run".to_string()
    };

    println!(
        "{} {} {} {} {}",
        "[Run]".bright_cyan().bold(),
        context.hostname.bright_white().bold(),
        format!("| {}", run_label).bright_black(),
        format!("| {}", time_str).bright_black(),
        format!("| records: {}", context.total_records).bright_black()
    );
}

pub fn display_delta_summary(delta: &DeltaSummary) {
    println!(
        "{} {} {} {} {}",
        "[Delta]".bright_cyan().bold(),
        format!("new: {}", delta.new_count).bright_green(),
        format!("changed: {}", delta.changed_count).bright_yellow(),
        format!("resolved: {}", delta.resolved.len()).bright_blue(),
        format!(
            "persistent: {} | critical: {}",
            delta.persistent_count, delta.critical_count
        )
        .bright_black()
    );
    for line in resolved_lines(&delta.resolved) {
        println!("{}", line.bright_blue());
    }
}

/// The most resolved records to list by name
const MAX_RESOLVED: usize = 20;

/// The lines that list the resolved records
fn resolved_lines(resolved: &[String]) -> Vec<String> {
    let mut lines: Vec<String> = resolved
        .iter()
        .take(MAX_RESOLVED)
        .map(|record| format!("    resolved: {record}"))
        .collect();
    if resolved.len() > MAX_RESOLVED {
        lines.push(format!("    and {} more", resolved.len() - MAX_RESOLVED));
    }
    lines
}

/// Display summary dashboard with key metrics
pub fn display_summary(
    process_list: &[ProcessData],
    unique_hashes: usize,
    unique_ips: usize,
    dedup_savings: usize,
) {
    let term_width = terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .unwrap_or(120);
    let summary_width = term_width.clamp(76, 140);

    let total_processes = process_list.len();
    let flagged_count = process_list
        .iter()
        .filter(|p| !p.hunt_flags.is_empty())
        .count();
    let public_ips = process_list
        .iter()
        .filter(|p| p.rip_type.as_ref() == "PUBLIC")
        .count();
    let threat_count = process_list
        .iter()
        .filter(|p| {
            (p.hash_cti_malware != "-" && !p.hash_cti_malware.is_empty())
                || (p.hash_mb_signature != "-" && !p.hash_mb_signature.is_empty())
                || (p.rip_cti_malware != "-" && !p.rip_cti_malware.is_empty())
        })
        .count();
    let mb_hits = process_list
        .iter()
        .filter(|p| p.hash_mb_file_type != "-" && !p.hash_mb_file_type.is_empty())
        .count();

    println!();
    print_summary_rule(summary_width);
    print_summary_row("SCAN SUMMARY", summary_width);
    print_summary_rule(summary_width);
    print_summary_row("Triage-first metrics overview", summary_width);
    print_summary_rule(summary_width);

    // Metrics row 1
    let process_str = format!("{}", total_processes);
    print_summary_row(
        &format!(
            "Processes: {}    Hunt Evil Flags: {}",
            process_str, flagged_count
        ),
        summary_width,
    );

    // Metrics row 2
    let public_str = format!("{}", public_ips);
    let hash_str = format!("{}", unique_hashes);
    print_summary_row(
        &format!("Public IPs: {}    Unique Hashes: {}", public_str, hash_str),
        summary_width,
    );

    // Metrics row 3 - Threat intelligence
    let mb_str = format!("{}", mb_hits);
    print_summary_row(
        &format!("Threat Hits: {}    MalwareBazaar: {}", threat_count, mb_str),
        summary_width,
    );

    // Deduplication savings
    let dedup_str = format!("{} API calls saved", dedup_savings);
    let ip_str = format!("{} unique", unique_ips);
    print_summary_row(
        &format!("Dedup Savings: {}    IP Lookups: {}", dedup_str, ip_str),
        summary_width,
    );

    print_summary_rule(summary_width);
    println!();
}

pub fn display_top_risks(process_list: &[ProcessData], limit: usize) {
    let mut sorted = process_list.to_vec();
    sorted.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(a.pid.cmp(&b.pid)));

    if sorted.is_empty() {
        return;
    }

    println!("{}", "[Top Risks]".bright_red().bold());
    for pdata in sorted.iter().take(limit) {
        let band = risk_band(pdata.risk_score);
        let score_label = colorize_for_console(pdata.risk_score, &pdata.risk_score.to_string());
        let band_label = colorize_for_console(pdata.risk_score, band);
        let remote = pdata.remote_label();
        println!(
            "  {} [{}|{}] {} (PID {}) local={} remote={} intel={} flag={}",
            ">".bright_red(),
            score_label,
            band_label,
            truncate_with_ellipsis(&pdata.pname, 28).bright_white(),
            pdata.pid,
            local_port_label(pdata).bright_black(),
            truncate_with_ellipsis(&remote, 22).bright_black(),
            intel_summary(pdata).bright_black(),
            key_flag(pdata).yellow()
        );
    }

    if sorted.len() > limit {
        println!(
            "  {}",
            format!("(+{} more rows hidden)", sorted.len() - limit).bright_black()
        );
    }
    println!();
}

/// Display threat detections in a highlighted panel
pub fn display_threats(process_list: &[ProcessData]) {
    use colored::Colorize;

    let mut threats: Vec<&ProcessData> = process_list
        .iter()
        .filter(|p| {
            !p.hunt_flags.is_empty()
                || (p.hash_cti_malware != "-" && !p.hash_cti_malware.is_empty())
                || (p.hash_mb_signature != "-" && !p.hash_mb_signature.is_empty())
                || (p.rip_cti_malware != "-" && !p.rip_cti_malware.is_empty())
        })
        .collect();

    threats.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(a.pid.cmp(&b.pid)));

    if threats.is_empty() {
        println!(
            "{}",
            "  [+] No threats or anomalies detected"
                .bright_green()
                .bold()
        );
        return;
    }

    let title = " DETECTIONS ";
    let side = "-".repeat(37);
    println!("{}", format!("+{side}{title}{side}+").bright_red());

    for pdata in &threats {
        let pid_str = format!("PID {}", pdata.pid);
        let band = risk_band(pdata.risk_score);
        let score_label = colorize_for_console(pdata.risk_score, &pdata.risk_score.to_string());
        let band_label = colorize_for_console(pdata.risk_score, band);
        println!(
            "| {} [{}|{}] {} ({})",
            ">".bright_red(),
            score_label,
            band_label,
            pdata.pname.bright_white().bold(),
            pid_str.bright_black()
        );

        let mut evidence = Vec::new();
        if !pdata.hunt_flags.is_empty() {
            evidence.push(format!("HuntFlag={}", pdata.hunt_flags.join("|")));
        }
        if pdata.hash_cti_malware != "-" && !pdata.hash_cti_malware.is_empty() {
            evidence.push(format!("ThreatFoxHash={}", pdata.hash_cti_malware));
        }
        if pdata.hash_mb_file_type != "-" && !pdata.hash_mb_file_type.is_empty() {
            let sig = if pdata.hash_mb_signature != "-" {
                pdata.hash_mb_signature.as_str()
            } else {
                "Unknown"
            };
            evidence.push(format!("MalwareBazaar={}", sig));
        }
        if pdata.rip_cti_malware != "-" && !pdata.rip_cti_malware.is_empty() {
            evidence.push(format!("RemoteIP={}", pdata.rip_cti_malware));
        }

        println!(
            "|   {} {}",
            "Evidence:".bright_black(),
            truncate_with_ellipsis(&evidence.join("; "), 95).bright_white()
        );

        if pdata.ppath != "-" && !pdata.ppath.is_empty() {
            println!(
                "|   {} {}",
                "Path:".bright_black(),
                truncate_with_ellipsis(&pdata.ppath, 95).bright_black()
            );
        }

        println!("|");
    }

    println!(
        "{}",
        format!("+{}+", "-".repeat(2 * side.len() + title.len())).bright_red()
    );
    println!();
}

fn change_header() -> Cell {
    Cell::new("Change")
        .fg(Color::Cyan)
        .add_attribute(Attribute::Bold)
}

/// Returns the reason a record is listed when only new or changed records are shown
pub type ChangeLabel<'a> = &'a dyn Fn(&ProcessData) -> String;

/// Build the results table, highest risk first, using fewer columns on narrow terminals.
/// A "Change" column is included when `change_label` is given.
fn build_results_table(
    process_list: &[ProcessData],
    term_width: u16,
    change_label: Option<ChangeLabel>,
) -> Table {
    let mut sorted = process_list.to_vec();
    sorted.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(a.pid.cmp(&b.pid)));

    let compact = term_width < 105;
    let with_state = term_width >= 125;

    let mut table = Table::new();
    table.load_style(ASCII_FULL);
    table.set_truncation_indicator("...");
    table.set_width(term_width.saturating_sub(1));
    table.set_content_arrangement(ContentArrangement::Dynamic);

    if compact {
        let mut header = vec![
            Cell::new("PID")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Process")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Risk")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Band")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Local Port")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Remote")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Intel")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Key Flag")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
        ];
        if change_label.is_some() {
            header.insert(2, change_header());
        }
        table.set_header(header);

        for pdata in &sorted {
            let band_color = risk_band_color(pdata.risk_score);
            let mut row = vec![
                Cell::new(pdata.pid.to_string()),
                Cell::new(truncate_with_ellipsis(&pdata.pname, 28)),
                Cell::new(pdata.risk_score.to_string()),
                Cell::new(risk_band(pdata.risk_score)).fg(band_color),
                Cell::new(local_port_label(pdata)),
                Cell::new(truncate_with_ellipsis(&pdata.remote_label(), 47)),
                Cell::new(intel_summary(pdata)),
                Cell::new(key_flag(pdata)),
            ];
            if let Some(label) = change_label {
                row.insert(2, Cell::new(label(pdata)));
            }
            table.add_row(row);
        }
    } else {
        let mut header = vec![
            Cell::new("PID")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Process")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Risk")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Band")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("User")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Local Port")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Remote")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Intel")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
            Cell::new("Key Flag")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold),
        ];
        if with_state {
            let state = Cell::new("State")
                .fg(Color::Cyan)
                .add_attribute(Attribute::Bold);
            header.insert(7, state);
        }
        if change_label.is_some() {
            header.insert(2, change_header());
        }
        table.set_header(header);

        for pdata in &sorted {
            let band_color = risk_band_color(pdata.risk_score);
            let mut row = vec![
                Cell::new(pdata.pid.to_string()),
                Cell::new(truncate_with_ellipsis(&pdata.pname, 42)),
                Cell::new(pdata.risk_score.to_string()),
                Cell::new(risk_band(pdata.risk_score)).fg(band_color),
                Cell::new(truncate_with_ellipsis(&pdata.puser, 22)),
                Cell::new(local_port_label(pdata)),
                Cell::new(truncate_with_ellipsis(&pdata.remote_label(), 47)),
                Cell::new(intel_summary(pdata)),
                Cell::new(key_flag(pdata)),
            ];
            if with_state {
                row.insert(7, Cell::new(&pdata.state));
            }
            if let Some(label) = change_label {
                row.insert(2, Cell::new(label(pdata)));
            }
            table.add_row(row);
        }
    }

    table
}

/// Display results in a formatted table with color-coded threat levels
pub fn display_results(
    process_list: &[ProcessData],
    change_label: Option<ChangeLabel>,
) -> Result<()> {
    let term_width = terminal_size::terminal_size()
        .map(|(w, _)| w.0)
        .unwrap_or(120);

    println!("{}", "[All Records]".bright_cyan().bold());
    println!(
        "{}",
        build_results_table(process_list, term_width, change_label)
    );

    if process_list.len() > 10 {
        println!(
            "{}",
            format!(
                "[i] Showing all records (top {} shown separately above)",
                10
            )
            .bright_black()
        );
    }

    Ok(())
}

/// Write JSON output
pub fn write_json_output<P: AsRef<Path>>(process_list: &[ProcessData], path: P) -> Result<()> {
    let json = serde_json::to_string_pretty(process_list)?;
    let mut file = File::create(path)?;
    file.write_all(json.as_bytes())?;
    Ok(())
}

/// Write TSV output
pub fn write_tsv_output<P: AsRef<Path>>(process_list: &[ProcessData], path: P) -> Result<()> {
    let mut file = BufWriter::new(File::create(path)?);
    let header = tsv_row(&ProcessData::default()).map(|(name, _)| name);
    writeln!(file, "{}", header.join("\t"))?;
    for pdata in process_list {
        let values = tsv_row(pdata).map(|(_, value)| tsv_value(&value));
        writeln!(file, "{}", values.join("\t"))?;
    }
    file.flush()?;
    Ok(())
}

/// The names and values of a record's columns. New columns go last, so that programs that read
/// the file by position keep working.
fn tsv_row(p: &ProcessData) -> [(&'static str, String); 32] {
    [
        ("pid", p.pid.to_string()),
        ("pname", p.pname.clone()),
        ("ppid", p.ppid.to_string()),
        ("ppid_name", p.ppid_name.clone()),
        ("ppath", p.ppath.clone()),
        ("puser", p.puser.clone()),
        ("cmdline", p.cmdline.clone()),
        ("phash", p.phash.clone()),
        ("lip", p.lip.clone()),
        ("lport", p.lport.to_string()),
        ("rip", p.rip.clone()),
        ("rport", p.rport.to_string()),
        ("protocol", p.protocol.to_string()),
        ("lip_type", p.lip_type.to_string()),
        ("rip_type", p.rip_type.to_string()),
        ("hunt_flags", p.hunt_flags.join("|")),
        ("risk_score", p.risk_score.to_string()),
        ("hash_cti_confidence", p.hash_cti_confidence.clone()),
        ("hash_cti_threat_type", p.hash_cti_threat_type.clone()),
        ("hash_cti_malware", p.hash_cti_malware.clone()),
        ("rip_cidr", p.rip_cidr.clone()),
        ("rip_netname", p.rip_netname.clone()),
        ("rip_country", p.rip_country.clone()),
        ("rip_cti_confidence", p.rip_cti_confidence.clone()),
        ("rip_cti_threat_type", p.rip_cti_threat_type.clone()),
        ("rip_cti_malware", p.rip_cti_malware.clone()),
        ("hash_mb_signature", p.hash_mb_signature.clone()),
        ("hash_mb_tags", p.hash_mb_tags.clone()),
        ("hash_mb_file_type", p.hash_mb_file_type.clone()),
        ("failed_lookups", p.failed_lookups.join("|")),
        ("state", p.state.clone()),
        ("signature", p.signature.clone()),
    ]
}

/// Replace tabs and line breaks, which a command line can contain, so that every record stays
/// on one line with the right number of columns
fn tsv_value(value: &str) -> String {
    value.replace(|c: char| c.is_control(), " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener() -> ProcessData {
        ProcessData {
            pid: 42,
            pname: "svc.exe".to_string(),
            lport: 4444,
            rip: "0.0.0.0".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn tsv_has_every_field_and_one_line_per_record() {
        let mut p = listener();
        p.cmdline = "svc.exe \"a\tb\"\r\n--next".to_string();
        p.hash_mb_signature = "QakBot".to_string();
        p.failed_lookups = vec!["RIPE".to_string(), "ThreatFox IP".to_string()];
        let path = std::env::temp_dir().join(format!("patrolman_test_{}.tsv", std::process::id()));
        write_tsv_output(&[p.clone(), listener()], &path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row.len() == rows[0].len()));
        let value = |name: &str| rows[1][rows[0].iter().position(|n| *n == name).unwrap()];
        assert_eq!(value("cmdline"), "svc.exe \"a b\"  --next");
        assert_eq!(value("lport"), "4444");
        assert_eq!(value("hash_mb_signature"), "QakBot");
        assert_eq!(value("failed_lookups"), "RIPE|ThreatFox IP");

        // The JSON output has the same fields
        let json = serde_json::to_value(&p).unwrap();
        let mut fields: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        let mut columns = rows[0].clone();
        fields.sort();
        columns.sort();
        assert_eq!(columns, fields);
    }

    #[test]
    fn long_lists_of_resolved_records_are_cut() {
        let records = |count| -> Vec<String> { (0..count).map(|n| format!("r{n}")).collect() };
        assert_eq!(resolved_lines(&[]), Vec::<String>::new());
        assert_eq!(resolved_lines(&records(1)), ["    resolved: r0"]);
        assert_eq!(resolved_lines(&records(MAX_RESOLVED)).len(), MAX_RESOLVED);
        let lines = resolved_lines(&records(MAX_RESOLVED + 5));
        assert_eq!(lines.len(), MAX_RESOLVED + 1);
        assert_eq!(lines[MAX_RESOLVED], "    and 5 more");
    }

    #[test]
    fn local_port_label_includes_protocol() {
        assert_eq!(local_port_label(&listener()), "4444/TCP");
    }

    #[test]
    fn local_port_label_is_blank_without_a_socket() {
        assert_eq!(local_port_label(&ProcessData::default()), "-");
    }

    #[test]
    fn results_table_shows_local_port_at_both_widths() {
        for width in [80, 160] {
            let table = build_results_table(&[listener()], width, None);
            let rendered = table.to_string();
            let header_count = table.header().map(|h| h.cell_iter().count());
            let row_count = table.row(0).map(|r| r.cell_iter().count());

            assert!(rendered.contains("4444/TCP"), "width {width}:\n{rendered}");
            assert!(rendered.is_ascii(), "width {width}:\n{rendered}");
            assert_eq!(header_count, row_count, "width {width}");
        }
    }

    #[test]
    fn results_table_shows_change_reason_only_when_given() {
        let label = |_: &ProcessData| "user changed".to_string();
        for width in [80, 160] {
            let with = build_results_table(&[listener()], width, Some(&label));
            let without = build_results_table(&[listener()], width, None);
            println!("{with}");
            let columns = |t: &Table| t.row(0).map(|r| r.cell_iter().count());

            assert_eq!(with.header().map(|h| h.cell_iter().count()), columns(&with));
            assert_eq!(columns(&with), columns(&without).map(|n| n + 1));
            assert_eq!(
                with.row(0)
                    .and_then(|r| r.cell_iter().nth(2))
                    .map(Cell::content),
                Some("user changed".to_string())
            );
        }
    }
}
