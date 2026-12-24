# Patrolman
[![Secret Scan](https://github.com/jcole-sec/patrolman-rs/actions/workflows/secret-scan.yml/badge.svg)](https://github.com/jcole-sec/patrolman-rs/actions/workflows/secret-scan.yml)
```
    ____        __             __
   / __ \____ _/ /__________  / /___ ___  ____ _____
  / /_/ / __ `/ __/ ___/ __ \/ / __ `__ \/ __ `/ __ \
 / ____/ /_/ / /_/ /  / /_/ / / / / / / / /_/ / / / /
/_/    \__,_/\__/_/   \____/_/_/ /_/ /_/\__,_/_/ /_/

    Windows Security Analysis Tool v2.4.0
    Hunt Evil | CTI Enrichment | Network Forensics
```

## What?

Patrolman enumerates running processes and identifies associated data attributes, including execution path and arguments, binary hash, and network connection details. 

Patrolman then attempts to identify malicious indicators by analyzing behavioral abnormalities and checking observable indicators for Cyber Threat Intelligence (CTI) pattern matches.

Patrolman is an upgrade to the netproc (Windows Networked Process Enumerator) tool that adds in the capability to detect malicious process patterns and network traffic.

The name Patrolman is derived from "patrolmen", an anagram of malnetproc (mal + netproc).

## Why?

This tool is primarily intended for security investigation use cases.

Some example use cases include:
- Configure as a detective tool to run and log periodically via a scheduler.
- Run interactively during a Windows DFIR investigation to identify malicious process execution.
- Use during an image build process to identify native baseline behaviors.

## How?

Patrolman is written in **Rust** for performance, safety, and reliability. It uses the `sysinfo` crate for process enumeration and native Windows APIs for network connection details.

These data attributes include:
- Process name and ID
- Process sockets (local and remote IP/ports, protocol, and the TCP state such as `LISTENING` or `ESTABLISHED`), for IPv4 and IPv6
- Process network communication type (such as PUBLIC, PRIVATE or LOOPBACK, and UNSPECIFIED for listening ports)
- Process path and execution parameters (command line)
- Process SHA-256 hash and digital signature
- Process user account
- Parent process name and ID

Patrolman uses this data to run **Hunt Evil** detection, **CTI enrichment**, and **risk scoring** functions.

### Hunt Evil Detection

The Hunt Evil function leverages the detection logic outlined in the [SANS DFIR "Find Evil - Know Normal" poster](https://www.sans.org/posters/hunt-evil/). It validates critical Windows processes against known-good baselines:

| Process | Expected Path | Expected Parent | Expected User |
|---------|---------------|-----------------|---------------|
| System | N/A | None (PID 0) | SYSTEM |
| smss.exe | System32 | System | SYSTEM |
| csrss.exe | System32 | Orphan | SYSTEM |
| wininit.exe | System32 | Orphan | SYSTEM |
| services.exe | System32 | wininit.exe | SYSTEM |
| svchost.exe | System32 | services.exe | Varies |
| lsass.exe | System32 | wininit.exe | SYSTEM |
| lsaiso.exe | System32 | wininit.exe | SYSTEM |
| winlogon.exe | System32 | Orphan | SYSTEM |
| explorer.exe | %SystemRoot% | Orphan | User |
| RuntimeBroker.exe | System32 | svchost.exe | User |
| taskhostw.exe | System32 | svchost.exe | Varies |

All running processes are checked. The results have the processes with network connections, and those without any if an anomaly was found. `--all` lists every process.

Anomalies are flagged when processes deviate from these baselines (wrong path, wrong parent, wrong user, etc.). The program must be directly in the expected folder of this Windows installation: a copy in `C:\Users\Public\System32` or in a folder below the real `System32` is flagged.

Names that are easily mistaken for a Windows program are flagged too, such as `scvhost.exe`, `svch0st.exe` or `lsasss.exe`. They differ from one of 22 well-known names by one character or by two swapped ones.

Programs running from folders that every user can write to, but hardly any installed program runs from, are flagged: temporary folders (also `C:\Temp` and `C:\Tmp`), download folders, `C:\Users\Public`, the recycle bin and `C:\PerfLogs`. Installers run from temporary folders for a short time too. Patrolman itself is left out.

Windows programs that are often misused to run or download code are flagged if their command line looks like it:

| Program | Flagged |
|---------|---------|
| powershell.exe, pwsh.exe | An encoded command (`-EncodedCommand` and its short forms), or downloading and running code (`iex` with `iwr`, `DownloadString` and similar) |
| mshta.exe | A web address, or a script on the command line |
| regsvr32.exe | `/i:` with a web address or network folder |
| rundll32.exe | A script on the command line |
| certutil.exe | `-urlcache` or `-verifyctl` with a web address |
| bitsadmin.exe | `/transfer` or `/addfile` with a web address |
| wmic.exe | `/format:` with a web address or network folder |

Management software and installers also use some of these, so check which program started the process (`ppid_name`). A scan only sees programs that are running at that moment.

### Digital Signatures

The `signature` field of the JSON and TSV output shows whether the program file has a digital signature:

| Value | Meaning |
|-------|---------|
| `valid` | Signed by someone that this computer trusts, in the file or in a catalog of Windows |
| `none` | Not signed |
| `changed` | The file is not the one that was signed. This is also flagged as an anomaly |
| `not trusted` | Signed, but not trusted by this computer, for example with a self-made certificate |
| `-` | The file could not be read |

The signature of many Windows files is in a catalog that lists their hashes. If such a file is changed, its hash is no longer in the catalog, so it is shown as `none`, not as `changed`. Because of this, the 22 well-known Windows programs from above are also flagged if they have no valid signature.

Many other harmless programs are not signed, and some malware is, so this is only one clue. The check does not use the network, so revoked certificates are not noticed.

### CTI Enrichment

The CTI enrichment function checks processes communicating with public remote IPs:

- **RIPE Stat API**: Returns IP geolocation, network name, and country of registration (no API key required)
- **ThreatFox API**: Returns malware classification, threat confidence, and IOC reputation (requires free API key)
- **MalwareBazaar API**: Returns malware signature, file type, and tags for known malicious hashes (requires free API key)

Hash lookups are performed for all processes in the results. With `--all`, these are all running processes.

A lookup is repeated if there was no connection or the service was busy. `api_max_retries` and `api_retry_backoff` in `patrolman.conf` set how often and how fast. Once a service has failed for a whole group of lookups, the rest are tried only once.

If lookups fail, for example because the API key is wrong or a service is busy, the program says which ones and why. The affected records show `?` in the Intel column and list the failed lookups in the `failed_lookups` field of the JSON output, so "nothing found" can be told apart from "not checked".

### Output Formats

Tool output defaults to a JSON file for every scan (turn it off with `--no-json`), but also supports TSV and an interactive triage-first console display with risk bands, top-risk ranking, evidence-focused detections, and adaptive width-aware tables.

### Continuous Scan Mode

Patrolman can run once (default) or continuously on an interval:

- `--interval <seconds>`: repeats scans every N seconds
- `--duration <minutes>`: optional cap for continuous mode (`0` = run until interrupted)
- `--only-deltas`: in continuous mode, display only new/changed records compared with the previous run, with a "Change" column giving the reason (for example `new` or `user changed`)

When running continuously, Patrolman now prints run headers and a delta summary (`new`, `changed`, `resolved`, `persistent`, `critical`) and supports graceful shutdown with `Ctrl+C`. Resolved records, which were there in the previous run and are gone now, are listed below the summary (at most 20), for example `resolved: app.exe (PID 4321) to 192.0.2.1:443`.

### Windows Event Log

With `--event-log`, Patrolman writes a warning (event ID 1, source `Patrolman`) to the Application log for each process in the results that has an anomaly or a malware match. Tools that collect Windows events can then raise an alert. In continuous mode, a process is only reported again if something new is found about it.

The command line is not in the events, because it can contain passwords and many accounts can read this log. It is in the JSON and TSV files.

Without further setup, the event viewer adds a note that the description of the event cannot be found. To avoid this, register the source once as administrator, in Windows PowerShell (not PowerShell 7):

```powershell
New-EventLog -LogName Application -Source Patrolman
```

### Exit Codes

With `--exit-code`, a script or a scheduled task can tell whether something was found:

| Code | Meaning |
|------|---------|
| 0 | Nothing was found |
| 1 | The scan failed |
| 2 | An option was not valid |
| 3 | At least one process in the results has an anomaly or a malware match |

In continuous mode, the code is 3 if any of the scans found something. Without `--exit-code`, it is 0 also if something was found.

### Risk Scoring

Each process record now includes a normalized `risk_score` (`0-100`) based on:

- Hunt Evil anomaly flags
- CTI malware/threat confidence signals
- Public remote IP communication

## Future Improvements

- [x] Add scheduled continuous scan mode (`--interval`, `--duration`)
- [x] Add normalized per-process risk scoring (`risk_score`)
- [x] Expand detective logic for process patterns (including common LOLBins)
- [x] Publish to Windows Event Log as a dedicated application
- [ ] Add detective logic for Linux and macOS abnormal process patterns
- [ ] Add VirusTotal API integration for hash lookups

## Install

### Prerequisites

- **Rust toolchain** (1.88+): Install from [rust-lang.org](https://www.rust-lang.org/tools/install)
- **Windows SDK** (for Windows API access)
- **Administrator privileges** (required for full process enumeration)

### Build from Source

```powershell
# Clone or navigate to the repository
cd patrolman

# Build release binary (includes embedded icon and metadata)
cargo build --release

# Binary will be at target\release\patrolman.exe
```

### Development Build

```powershell
# Build and run with debug output
cargo run -- --debug --display

# Run tests
cargo test

# Check code
cargo clippy
```

### Publishing a Release

Run the **Build and Release** workflow from the Actions tab, or with the GitHub CLI:

```powershell
# Bump the version, then test, build and publish (patch, minor or major)
gh workflow run release.yml -f bump=minor

# Release the version already in Cargo.toml, or finish a release whose tag was pushed but that was not published
gh workflow run release.yml -f bump=none

# Build and verify only, without publishing
gh workflow run release.yml -f bump=patch -f dry_run=true
```

The workflow updates the version in `Cargo.toml`, `Cargo.lock` and this README, tags it, and attaches `patrolman.exe` with its SHA-256 checksum.

## Project Structure

```
patrolman/
|-- src/
|   |-- main.rs           # Entry point & orchestration
|   |-- args.rs           # CLI argument parsing (clap)
|   |-- config.rs         # Configuration file handling
|   |-- types.rs          # ProcessData struct & constants
|   |-- process.rs        # Process enumeration & hashing
|   |-- signature.rs      # Digital signatures of program files
|   |-- huntevil.rs       # SANS Hunt Evil anomaly detection
|   |-- cti_enrichment.rs # ThreatFox, MalwareBazaar, RIPE APIs
|   |-- event_log.rs      # Findings in the Windows Event Log
|   `-- display.rs        # Console output & formatting
|-- assets/
|   `-- Users-Police-icon.ico  # Application icon
|-- build.rs              # Windows resource embedding
|-- Cargo.toml            # Dependencies & metadata
`-- patrolman.conf        # Runtime configuration
```

### Configure ThreatFox API Key (Optional)

To enable full Cyber Threat Intelligence (CTI) enrichment, register for a free API key from [abuse.ch](https://abuse.ch/register/). This unlocks ThreatFox and MalwareBazaar lookups.

#### Configuration Methods

**Method 1: Configuration File (Recommended)**

Edit `patrolman.conf` in the application directory:
```ini
threatfox_api_key=your_api_key_here
api_request_delay=1.0
api_max_retries=3
api_retry_backoff=2.0
```

Security note:
- Prefer environment variable configuration for real API keys.
- Keep `patrolman.conf` placeholder-only in repository-controlled paths.
- Set `PATROLMAN_STRICT_SECRET_HYGIENE=1` to fail fast when a likely real key is detected in repo-local `patrolman.conf`.

**Method 2: Environment Variable**

Set the environment variable before running Patrolman:

```powershell
# PowerShell (temporary)
$env:THREATFOX_API_KEY = "your_api_key_here"
.\patrolman.exe --display

# PowerShell (permanent - user level)
[Environment]::SetEnvironmentVariable("THREATFOX_API_KEY", "your_api_key_here", "User")
```

#### Priority Order

Patrolman checks for API keys in this order:
1. **Environment variable** (`THREATFOX_API_KEY`). If it is set but empty, no key is used.
2. **Configuration file** (`patrolman.conf`)
3. **None** - Running in limited mode (RIPE lookups only)

**Note**: Without an API key, RIPE lookups still work (public geolocation data), but ThreatFox/MalwareBazaar checks will be skipped. Use `--no-lookup` if the public IP addresses that your processes are connected to should not be sent to RIPE.


## Usage

Run as administrator (required for additional data, such as user enumeration for privileged processes).

```powershell
# Basic usage (JSON output by default)
.\patrolman.exe

# Display results in console with threat highlighting
.\patrolman.exe --display

# Export to TSV format
.\patrolman.exe --tsv

# Write the files to another folder than the current one
.\patrolman.exe --tsv --output-dir C:\Logs\patrolman

# List all processes, also those without network connections or anomalies
.\patrolman.exe --all --display

# Filter to public IP connections only
.\patrolman.exe --public --display

# Include synthetic test data for validation
.\patrolman.exe --test --display

# Do not contact the lookup services
.\patrolman.exe --no-lookup --display

# Enable debug logging
.\patrolman.exe --debug

# Continuous scanning every 60 seconds until interrupted
.\patrolman.exe --interval 60 --display

# Continuous scanning every 30 seconds for 15 minutes
.\patrolman.exe --interval 30 --duration 15 --display

# Continuous scanning with quiet delta-focused display
.\patrolman.exe --interval 30 --display --only-deltas

# Continuous scanning on the screen only, without writing a file for every scan
.\patrolman.exe --interval 30 --display --no-json

# Combine options
.\patrolman.exe --display --tsv --public --debug
```

### Command-Line Options

```
Options:
      --json       Write a JSON file (this is the default)
      --no-json    Do not write a JSON file
      --tsv        Enable TSV (tab-separated) output
      --output-dir Write the JSON and TSV files to this folder, which is created if needed
  -d, --display    Enable console display output
  -a, --all        List all processes, not only those with network connections or anomalies
  -p, --public     Filter results to public IP addresses only
      --no-lookup  Do not send hashes and IP addresses to the lookup services
      --debug      Enable debug logging
      --test       Insert synthetic test data for validation
      --interval   Repeat scans every N seconds (0 = run once)
      --duration   Stop continuous mode after N minutes (0 = run until interrupted)
      --only-deltas In continuous mode, print only records that are new or changed since previous run
      --event-log  Write processes with an anomaly or malware match to the Windows Event Log
      --exit-code  Exit with code 3 if an anomaly or malware was found
  -h, --help       Print help
  -V, --version    Print version
```

### Sample Console Output

```
    ____        __             __
   / __ \____ _/ /__________  / /___ ___  ____ _____
  / /_/ / __ `/ __/ ___/ __ \/ / __ `__ \/ __ `/ __ \
 / ____/ /_/ / /_/ /  / /_/ / / / / / / / /_/ / / / /
/_/    \__,_/\__/_/   \____/_/_/ /_/ /_/\__,_/_/ /_/

    Windows Security Analysis Tool v2.4.0
    Hunt Evil | CTI Enrichment | Network Forensics

[*] Process enumeration
[+] Process enumeration (156 items)
[*] Process anomaly detection (Hunt Evil)
[+] Process anomaly detection (12 items)
[*] Cyber Threat Intelligence enrichment
[+] CTI enrichment (ThreatFox + MalwareBazaar + RIPE) (0 items)

+==============================================================================+
| SCAN SUMMARY                                                                 |
+==============================================================================+
| Triage-first metrics overview                                                |
+==============================================================================+
| Processes: 156    Hunt Evil Flags: 12                                        |
| Public IPs: 89    Unique Hashes: 42                                          |
| Threat Hits: 0    MalwareBazaar: 0                                           |
| Dedup Savings: 150 API calls saved    IP Lookups: 53 unique                  |
+==============================================================================+
```


## Architecture & Performance

### Data Pipeline

```mermaid
flowchart LR
    A["Enumeration<br>sysinfo crate<br>Windows APIs<br>SHA-256 hash"]
    B["Hunt Evil<br>SANS baselines<br>Path checks<br>Parent checks"]
    C["CTI Enrichment<br>ThreatFox<br>MalwareBazaar<br>RIPE Stat"]
    D["Output<br>JSON/TSV<br>Console table<br>Threat panel"]
    A --> B --> C --> D
```

### Performance Optimizations

Patrolman v2.4.0 includes production-grade optimizations:

| Optimization | Description |
|--------------|-------------|
| **Parallel Hashing** | Rayon-based parallel SHA-256 computation across CPU cores |
| **Concurrent API Calls** | `tokio::join!` for simultaneous ThreatFox/MalwareBazaar/RIPE lookups |
| **Hash Deduplication** | Skip redundant API lookups for processes sharing the same binary |
| **IP Deduplication** | Skip redundant RIPE/ThreatFox lookups for repeated remote IPs |
| **Static Flag Messages** | Zero-allocation anomaly detection using `&'static str` constants |
| **Pre-computed Context** | Lowercase path/name computed once per process, not per check |
| **Interned Strings** | `Arc<str>` for common values (protocol, IP type) reduces memory |
| **Session Pooling** | HTTP connection reuse across API calls |
| **Dynamic Table Width** | Console output adapts to terminal width |

### Hunt Evil Detection

Uses parallel iteration (`rayon`) with pre-computed process context:

```rust
process_list
    .into_par_iter()
    .map(|mut pdata| {
        pdata.hunt_flags = check_process(&pdata);
        pdata
    })
    .collect()
```

Validates 12 critical Windows processes against SANS "Find Evil - Know Normal" baselines.


## Demonstration

Command with display output:
```powershell
.\patrolman.exe --display --test
```

`--test` adds three synthetic records to the processes found on the computer. The sample below was made without an API key and is limited to those three records, so a real run lists more:

```
[*] Networked process enumeration
[+] Networked process enumeration (3 items)
[*] Process anomaly detection (Hunt Evil)
[+] Process anomaly detection (3 items)
[*] Cyber Threat Intelligence enrichment
[+] CTI enrichment (RIPE) (3 items)
[-] CTI enrichment (ThreatFox + MalwareBazaar) [No API key]

[+] Results exported:
    JSON: patrolman_HOSTNAME_20261223.134859.json (3 processes)
[Run] HOSTNAME | Single run | 2026-12-23 13:48:59 | records: 3

+======================================================================================================================+
| SCAN SUMMARY                                                                                                         |
+======================================================================================================================+
| Triage-first metrics overview                                                                                        |
+======================================================================================================================+
| Processes: 3    Hunt Evil Flags: 3                                                                                   |
| Public IPs: 3    Unique Hashes: 3                                                                                    |
| Threat Hits: 0    MalwareBazaar: 0                                                                                   |
| Dedup Savings: 0 API calls saved    IP Lookups: 3 unique                                                             |
+======================================================================================================================+

[Top Risks]
  > [40|MED] svchost.exe (PID 9997) local=8080/TCP remote=5.6.7.8:443 intel=- flag=SvcHost should run from System32
  > [30|MED] services.exe (PID 9995) local=135/TCP remote=9.10.11.12:443 intel=- flag=Services parent should be Win...
  > [30|MED] System (PID 9999) local=443/TCP remote=1.2.3.4:80 intel=- flag=System process should not hav...

+------------------------------------- DETECTIONS -------------------------------------+
| > [40|MED] svchost.exe (PID 9997)
|   Evidence: HuntFlag=SvcHost should run from System32|SvcHost parent should be Services|SvcHost should h...
|   Path: c:\temp\svchost.exe
|
| > [30|MED] services.exe (PID 9995)
|   Evidence: HuntFlag=Services parent should be WinInit|Services should run as NT AUTHORITY\SYSTEM
|   Path: c:\windows\system32\services.exe
|
| > [30|MED] System (PID 9999)
|   Evidence: HuntFlag=System process should not have a path|System process should not have a parent (PPID...
|   Path: c:\temp\system.exe
|
+--------------------------------------------------------------------------------------+

[All Records]
+------+--------------+------+------+---------------------+------------+----------------+-------+---------------------+
| PID  | Process      | Risk | Band | User                | Local Port | Remote         | Intel | Key Flag            |
+=====================================================================================================================+
| 9997 | svchost.exe  | 40   | MED  | NT AUTHORITY\SYSTEM | 8080/TCP   | 5.6.7.8:443    | -     | SvcHost should run  |
|      |              |      |      |                     |            |                |       | from System32       |
|------+--------------+------+------+---------------------+------------+----------------+-------+---------------------|
| 9995 | services.exe | 30   | MED  | WORKSTATION\user    | 135/TCP    | 9.10.11.12:443 | -     | Services parent     |
|      |              |      |      |                     |            |                |       | should be Win...    |
|------+--------------+------+------+---------------------+------------+----------------+-------+---------------------|
| 9999 | System       | 30   | MED  | NT AUTHORITY\SYSTEM | 443/TCP    | 1.2.3.4:80     | -     | System process      |
|      |              |      |      |                     |            |                |       | should not hav...   |
+------+--------------+------+------+---------------------+------------+----------------+-------+---------------------+
```

Video demonstration: https://youtu.be/KJUr_yH_ooA


## Dependencies

| Crate | Purpose |
|-------|---------|
| `sysinfo` | Cross-platform process enumeration |
| `windows` | Native Windows API access |
| `reqwest` | HTTP client for API calls |
| `tokio` | Async runtime for concurrent I/O |
| `rayon` | Data parallelism for CPU-bound tasks |
| `serde` / `serde_json` | JSON serialization |
| `clap` | CLI argument parsing |
| `sha2` | SHA-256 hashing |
| `colored` | Terminal colors |
| `comfy-table` | Console table formatting |
| `chrono` | Timestamp handling |
| `log` / `env_logger` | Structured logging |


## License

MIT License - See LICENSE file for details.

For support, contact https://github.com/jcole-sec
