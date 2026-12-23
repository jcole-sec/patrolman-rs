use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "patrolman",
    version,
    about = "Windows security analysis tool for networked processes with malware detection",
    long_about = None
)]
pub struct Args {
    /// Enable JSON output (default: true)
    #[arg(long, default_value_t = true)]
    pub json: bool,

    /// Enable TSV (tab-separated) output
    #[arg(long, default_value_t = false)]
    pub tsv: bool,

    /// Enable console display output
    #[arg(short = 'd', long, default_value_t = false)]
    pub display: bool,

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
    fn reported_version_matches_cargo_toml() {
        assert_eq!(
            Args::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }
}
