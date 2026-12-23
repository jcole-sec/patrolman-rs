use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "patrolman",
    version,
    about = "Windows security analysis tool for networked processes with malware detection",
    long_about = None
)]
pub struct Args {
    /// Write a JSON file (this is the default)
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Do not write a JSON file
    #[arg(long, default_value_t = false, overrides_with = "json")]
    pub no_json: bool,

    /// Enable TSV (tab-separated) output
    #[arg(long, default_value_t = false)]
    pub tsv: bool,

    /// Write the JSON and TSV files to this folder, which is created if needed
    #[arg(
        long,
        value_name = "FOLDER",
        default_value = ".",
        hide_default_value = true
    )]
    pub output_dir: PathBuf,

    /// Enable console display output
    #[arg(short = 'd', long, default_value_t = false)]
    pub display: bool,

    /// List all processes, not only those with network connections or anomalies
    #[arg(short = 'a', long, default_value_t = false)]
    pub all: bool,

    /// Filter results to public IP addresses only
    #[arg(short = 'p', long, default_value_t = false)]
    pub public: bool,

    /// Do not send hashes and IP addresses to the lookup services
    #[arg(long, default_value_t = false)]
    pub no_lookup: bool,

    /// Enable debug logging
    #[arg(long, default_value_t = false)]
    pub debug: bool,

    /// Insert synthetic test data for validation
    #[arg(long, default_value_t = false)]
    pub test: bool,

    /// Repeat scans every N seconds (0 = run once)
    #[arg(long, default_value_t = 0)]
    pub interval: u64,

    /// Stop continuous mode after N minutes (0 = run until interrupted)
    #[arg(long, default_value_t = 0)]
    pub duration: u64,

    /// In continuous mode, print only records that are new or changed since previous run
    #[arg(long, default_value_t = false)]
    pub only_deltas: bool,

    /// Write processes with an anomaly or malware match to the Windows Event Log
    #[arg(long, default_value_t = false)]
    pub event_log: bool,

    /// Exit with code 3 if an anomaly or malware was found
    #[arg(long, default_value_t = false)]
    pub exit_code: bool,
}

impl Args {
    pub fn parse_args() -> Self {
        Args::parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn json_is_written_unless_turned_off() {
        for (options, expected) in [
            (vec![], true),
            (vec!["--json"], true),
            (vec!["--no-json"], false),
            (vec!["--json", "--no-json"], false),
        ] {
            let args = Args::parse_from([&["patrolman"], options.as_slice()].concat());
            assert_eq!(!args.no_json, expected, "{options:?}");
        }
    }

    #[test]
    fn reported_version_matches_cargo_toml() {
        assert_eq!(
            Args::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }
}
