use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use futures::future::join_all;
use log::debug;
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::sleep;

use crate::config::Config;
use crate::process::{get_ip_type, lookup_address};
use crate::types::{ProcessData, BLANK};

const THREATFOX_URL: &str = "https://threatfox-api.abuse.ch/api/v1/";
const MALWAREBAZAAR_URL: &str = "https://mb-api.abuse.ch/api/v1/";
const RIPE_URL: &str = "https://stat.ripe.net/data/whois/data.json";

/// Lookups of one kind that are sent at the same time
const BATCH_SIZE: usize = 10;

/// The longest wait before trying again. If a service asks for more, the lookup fails instead.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);

/// How to try again after a temporary failure, such as a busy service
#[derive(Clone, Copy)]
struct Retries {
    max: u32,
    /// The first wait. Each further wait is longer by the factor `backoff`.
    first_wait: Duration,
    backoff: f64,
}

impl Retries {
    /// The wait before a retry, where the first one has number 0
    fn wait(&self, number: u32) -> Duration {
        let seconds = self.first_wait.as_secs_f64() * self.backoff.max(1.0).powf(number.into());
        // Also handles numbers that are too large, and a setting such as "NaN"
        Duration::try_from_secs_f64(seconds).map_or(MAX_RETRY_WAIT, |wait| wait.min(MAX_RETRY_WAIT))
    }
}

/// What ThreatFox knows about a hash or an IP, empty if it knows nothing
#[derive(Debug, Default, Deserialize)]
struct ThreatFoxData {
    ioc: Option<String>,
    confidence_level: Option<u32>,
    threat_type: Option<String>,
    malware_printable: Option<String>,
}

/// What MalwareBazaar knows about a hash, empty if it knows nothing
#[derive(Debug, Default, Deserialize)]
struct MalwareBazaarData {
    signature: Option<String>,
    file_type: Option<String>,
    tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RipeResponse {
    data: Option<RipeData>,
}

#[derive(Debug, Deserialize)]
struct RipeData {
    records: Option<Vec<Vec<RipeRecord>>>,
}

#[derive(Debug, Deserialize)]
struct RipeRecord {
    key: String,
    value: String,
}

/// The outcome of all lookups of one kind: what was found, and why the others failed
struct Lookups<T> {
    name: &'static str,
    found: HashMap<String, T>,
    failed: HashMap<String, String>,
}

impl<T> Lookups<T> {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            found: HashMap::new(),
            failed: HashMap::new(),
        }
    }

    /// Look up every item, some at a time
    async fn run<F, Fut>(
        name: &'static str,
        items: &[String],
        delay: Duration,
        retries: Retries,
        lookup: F,
    ) -> Self
    where
        F: Fn(String, Retries) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let mut lookups = Self::new(name);
        let mut retries = retries;
        for batch in items.chunks(BATCH_SIZE) {
            let answers = join_all(batch.iter().cloned().map(|item| lookup(item, retries))).await;
            if answers.iter().all(|answer| answer.is_err()) {
                // The service does not work now, so do not wait for it again and again
                retries.max = 0;
            }
            for (item, answer) in batch.iter().zip(answers) {
                match answer {
                    Ok(data) => {
                        lookups.found.insert(item.clone(), data);
                    }
                    Err(e) => {
                        debug!("{} lookup failed for {}: {}", name, item, e);
                        lookups.failed.insert(item.clone(), e.to_string());
                    }
                }
            }
            sleep(delay).await;
        }
        lookups
    }

    /// Return what was found for an item. If its lookup failed, note that in the record.
    fn apply<'a>(&'a self, item: &str, failed_lookups: &mut Vec<String>) -> Option<&'a T> {
        if self.failed.contains_key(item) {
            failed_lookups.push(self.name.to_string());
        }
        self.found.get(item)
    }

    /// Describe the failures in one line, with the most common reason
    fn problem(&self) -> Option<String> {
        let mut reasons: HashMap<&str, usize> = HashMap::new();
        for reason in self.failed.values() {
            *reasons.entry(reason).or_default() += 1;
        }
        let (reason, _) = reasons
            .into_iter()
            .max_by_key(|(reason, count)| (*count, *reason))?;
        Some(format!(
            "{}: {} of {} lookups failed: {}",
            self.name,
            self.failed.len(),
            self.failed.len() + self.found.len(),
            reason
        ))
    }
}

fn or_blank(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| BLANK.to_string())
}

/// Whether a value is a SHA-256 hash that can be looked up
fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Whether an entry from ThreatFox, such as `203.0.113.25:443`, is about this very IP.
/// The search also finds longer addresses, such as 203.0.113.250.
fn is_about_ip(data: &ThreatFoxData, ip: &str) -> bool {
    let ioc = data.ioc.as_deref().unwrap_or_default();
    // An IOC can be an IP, an IP with a port or a URL
    let host = ioc.split_once("://").map_or(ioc, |(_, rest)| rest);
    let host = host.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None if host.matches(':').count() == 1 => host.split(':').next().unwrap_or_default(),
        None => host,
    };
    match (host.parse::<IpAddr>(), ip.parse::<IpAddr>()) {
        (Ok(found), Ok(wanted)) => found == wanted,
        _ => false,
    }
}

/// The entry ThreatFox is most confident about
fn most_confident(entries: Vec<ThreatFoxData>) -> ThreatFoxData {
    entries
        .into_iter()
        .max_by_key(|entry| entry.confidence_level)
        .unwrap_or_default()
}

/// Send a request, and again after temporary failures. A request that got no answer in time is
/// not repeated, because it already took long.
async fn send(request: RequestBuilder, retries: Retries) -> reqwest::Result<Response> {
    for number in 0..retries.max {
        let Some(copy) = request.try_clone() else {
            break;
        };
        let mut wait = retries.wait(number);
        match copy.send().await {
            Ok(response) if is_temporary(response.status()) => {
                if let Some(wanted) = requested_wait(&response) {
                    if wanted > MAX_RETRY_WAIT {
                        return Ok(response);
                    }
                    wait = wait.max(wanted);
                }
                debug!("HTTP {}, trying again", response.status().as_u16());
            }
            Err(e) if !e.is_timeout() => debug!("No connection, trying again"),
            result => return result,
        }
        sleep(wait).await;
    }
    request.send().await
}

/// Whether a request may work later
fn is_temporary(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504)
}

/// The wait that a busy service asks for
fn requested_wait(response: &Response) -> Option<Duration> {
    let wanted = response.headers().get("Retry-After")?.to_str().ok()?;
    parse_retry_after(wanted, Utc::now())
}

/// Read a number of seconds, or a time such as `Wed, 23 Dec 2026 07:28:00 GMT`
fn parse_retry_after(wanted: &str, now: DateTime<Utc>) -> Option<Duration> {
    let wanted = wanted.trim();
    if !wanted.is_empty() && wanted.bytes().all(|b| b.is_ascii_digit()) {
        // A number that is too large for the type is certainly too long to wait
        return Some(Duration::from_secs(wanted.parse().unwrap_or(u64::MAX)));
    }
    let time = DateTime::parse_from_rfc2822(wanted).ok()?;
    // A time in the past means that it can be tried again now
    Some((time.to_utc() - now).to_std().unwrap_or_default())
}

/// Send a request and return the JSON answer
async fn read_json(request: RequestBuilder, retries: Retries) -> Result<Value> {
    let response = send(request, retries).await.map_err(|e| {
        anyhow!(if e.is_timeout() {
            "no answer in time"
        } else {
            "no connection"
        })
    })?;
    let status = response.status();
    if status != StatusCode::OK {
        bail!("HTTP {}", status.as_u16());
    }
    response
        .json()
        .await
        .map_err(|_| anyhow!("unexpected answer"))
}

/// Send a request to an abuse.ch service and return the entries it found
async fn abuse_ch_entries<T: DeserializeOwned>(
    request: RequestBuilder,
    retries: Retries,
) -> Result<Vec<T>> {
    let mut answer = read_json(request, retries).await.map_err(|e| {
        if matches!(e.to_string().as_str(), "HTTP 401" | "HTTP 403") {
            anyhow!("{e}, check the API key")
        } else {
            e
        }
    })?;
    match answer["query_status"].as_str() {
        Some("ok") => {
            serde_json::from_value(answer["data"].take()).map_err(|_| anyhow!("unexpected answer"))
        }
        Some("no_result" | "no_results" | "hash_not_found") => Ok(Vec::new()),
        Some(status) => bail!("the service answered {}", status.escape_default()),
        None => bail!("unexpected answer"),
    }
}

/// The lookup services
struct Services {
    client: Client,
    api_key: Option<String>,
    threatfox_url: String,
    malwarebazaar_url: String,
    ripe_url: String,
}

impl Services {
    fn new(api_key: Option<String>) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(30)) // RIPE can take more than ten seconds
                .pool_max_idle_per_host(20)
                .build()?,
            api_key,
            threatfox_url: THREATFOX_URL.to_string(),
            malwarebazaar_url: MALWAREBAZAAR_URL.to_string(),
            ripe_url: RIPE_URL.to_string(),
        })
    }

    async fn threatfox(&self, query: Value, retries: Retries) -> Result<Vec<ThreatFoxData>> {
        let request = self
            .client
            .post(&self.threatfox_url)
            .header("Auth-Key", self.api_key.as_deref().unwrap_or_default())
            .json(&query);
        abuse_ch_entries(request, retries).await
    }

    async fn threatfox_hash(&self, hash: String, retries: Retries) -> Result<ThreatFoxData> {
        let entries = self
            .threatfox(json!({"query": "search_hash", "hash": hash}), retries)
            .await?;
        Ok(most_confident(entries))
    }

    async fn threatfox_ip(&self, ip: String, retries: Retries) -> Result<ThreatFoxData> {
        let mut entries = self
            .threatfox(json!({"query": "search_ioc", "search_term": ip}), retries)
            .await?;
        entries.retain(|entry| is_about_ip(entry, &ip));
        Ok(most_confident(entries))
    }

    async fn malwarebazaar(&self, hash: String, retries: Retries) -> Result<MalwareBazaarData> {
        // MalwareBazaar uses form-urlencoded data, not JSON
        let request = self
            .client
            .post(&self.malwarebazaar_url)
            .header("Auth-Key", self.api_key.as_deref().unwrap_or_default())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!("query=get_info&hash={hash}"));
        Ok(abuse_ch_entries(request, retries)
            .await?
            .pop()
            .unwrap_or_default())
    }

    async fn ripe(&self, ip: String, retries: Retries) -> Result<HashMap<String, String>> {
        // For many IPv6 addresses, only questions about their network are answered
        let network = if ip.contains(':') { "/48" } else { "" };
        let request = self
            .client
            .get(format!("{}?resource={ip}{network}", self.ripe_url));
        let response: RipeResponse = serde_json::from_value(read_json(request, retries).await?)
            .map_err(|_| anyhow!("unexpected answer"))?;
        Ok(response
            .data
            .and_then(|data| data.records)
            .unwrap_or_default()
            .into_iter()
            .flatten()
            .map(|record| (record.key, record.value))
            .collect())
    }

    /// Look up the hashes and public IPs of all records, each one once. Returns the records
    /// with the results, and a description of each service that failed.
    async fn enrich(
        &self,
        mut records: Vec<ProcessData>,
        delay: Duration,
        retries: Retries,
    ) -> (Vec<ProcessData>, Vec<String>) {
        let hashes: HashSet<String> = records
            .iter()
            .filter(|p| self.api_key.is_some() && is_sha256(&p.phash))
            .map(|p| p.phash.clone())
            .collect();
        let ips: HashSet<String> = records
            .iter()
            .filter(|p| get_ip_type(&p.rip) == "PUBLIC")
            .map(|p| lookup_address(&p.rip))
            .collect();
        debug!(
            "Deduplication: {} processes -> {} unique hashes, {} unique IPs",
            records.len(),
            hashes.len(),
            ips.len()
        );
        let hashes: Vec<String> = hashes.into_iter().collect();
        let ips: Vec<String> = ips.into_iter().collect();
        let threatfox_ips: &[String] = if self.api_key.is_some() { &ips } else { &[] };

        let (threatfox_hashes, malwarebazaar, ripe, threatfox_ips) = tokio::join!(
            Lookups::run(
                "ThreatFox hash",
                &hashes,
                delay,
                retries,
                |hash, retries| self.threatfox_hash(hash, retries)
            ),
            Lookups::run("MalwareBazaar", &hashes, delay, retries, |hash, retries| {
                self.malwarebazaar(hash, retries)
            }),
            Lookups::run("RIPE", &ips, delay, retries, |ip, retries| self
                .ripe(ip, retries)),
            Lookups::run(
                "ThreatFox IP",
                threatfox_ips,
                delay,
                retries,
                |ip, retries| self.threatfox_ip(ip, retries)
            ),
        );

        for p in &mut records {
            let ip = lookup_address(&p.rip);
            let failed = &mut p.failed_lookups;
            if let Some(data) = threatfox_hashes.apply(&p.phash, failed) {
                p.hash_cti_confidence = or_blank(&data.confidence_level.map(|c| c.to_string()));
                p.hash_cti_threat_type = or_blank(&data.threat_type);
                p.hash_cti_malware = or_blank(&data.malware_printable);
            }
            if let Some(data) = malwarebazaar.apply(&p.phash, failed) {
                p.hash_mb_signature = or_blank(&data.signature);
                p.hash_mb_tags = or_blank(&data.tags.as_ref().map(|tags| tags.join(", ")));
                p.hash_mb_file_type = or_blank(&data.file_type);
            }
            if let Some(data) = ripe.apply(&ip, failed) {
                let first =
                    |keys: &[&str]| or_blank(&keys.iter().find_map(|k| data.get(*k).cloned()));
                p.rip_cidr = first(&["CIDR", "inetnum", "inet6num"]);
                p.rip_netname = first(&["netname", "NetName"]);
                p.rip_country = first(&["country", "Country"]);
            }
            if let Some(data) = threatfox_ips.apply(&ip, failed) {
                p.rip_cti_confidence = or_blank(&data.confidence_level.map(|c| c.to_string()));
                p.rip_cti_threat_type = or_blank(&data.threat_type);
                p.rip_cti_malware = or_blank(&data.malware_printable);
            }
        }

        let problems = [
            threatfox_hashes.problem(),
            malwarebazaar.problem(),
            ripe.problem(),
            threatfox_ips.problem(),
        ];
        (records, problems.into_iter().flatten().collect())
    }
}

/// Run CTI lookups for all processes. Also returns a description of each service that failed.
pub async fn run_cti_lookups(
    process_list: Vec<ProcessData>,
    config: &Config,
) -> Result<(Vec<ProcessData>, Vec<String>)> {
    let retries = Retries {
        max: config.api_max_retries,
        first_wait: Duration::from_secs(1),
        backoff: config.api_retry_backoff,
    };
    let services = Services::new(config.threatfox_api_key.clone())?;
    let delay = Duration::try_from_secs_f64(config.api_request_delay).unwrap_or_default();
    Ok(services.enrich(process_list, delay, retries).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const HASH: &str = "01b28477d034ad53c65c600e1cbe705efbaf34d512636afef3f20f288e003075";
    const IP: &str = "203.0.113.25";

    const NO_RETRIES: Retries = Retries {
        max: 0,
        first_wait: Duration::ZERO,
        backoff: 1.0,
    };

    /// Start a server that gives every request the same answer
    fn serve(status: u16, body: &str) -> String {
        serve_after(0, status, body).0
    }

    /// Start a server that is busy for some requests and then always gives the same answer.
    /// Also returns the number of requests it got.
    fn serve_after(busy: usize, status: u16, body: &str) -> (String, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let requests = count.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let answer = format!(
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let number = requests.fetch_add(1, Ordering::SeqCst);
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                // Read the whole request, or closing the connection could discard the answer
                loop {
                    let count = stream.read(&mut buffer).unwrap_or(0);
                    request.extend_from_slice(&buffer[..count]);
                    let text = String::from_utf8_lossy(&request).to_lowercase();
                    let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .map_or(0, |length| length.trim().parse().unwrap());
                        body.len() >= length
                    });
                    if count == 0 || done {
                        break;
                    }
                }
                let answer = if number < busy {
                    "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    &answer
                };
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        (url, count)
    }

    fn record() -> ProcessData {
        ProcessData {
            phash: HASH.to_string(),
            rip: IP.to_string(),
            ..Default::default()
        }
    }

    fn record_without_hash() -> ProcessData {
        ProcessData {
            rip: IP.to_string(),
            ..Default::default()
        }
    }

    async fn enrich(
        threatfox: String,
        malwarebazaar: String,
        ripe: String,
    ) -> (ProcessData, Vec<String>) {
        enrich_with(Some("key"), threatfox, malwarebazaar, ripe).await
    }

    async fn enrich_with(
        key: Option<&str>,
        threatfox: String,
        malwarebazaar: String,
        ripe: String,
    ) -> (ProcessData, Vec<String>) {
        let services = Services {
            threatfox_url: threatfox,
            malwarebazaar_url: malwarebazaar,
            ripe_url: ripe,
            ..Services::new(key.map(String::from)).unwrap()
        };
        let (mut records, problems) = services
            .enrich(vec![record()], Duration::ZERO, NO_RETRIES)
            .await;
        (records.remove(0), problems)
    }

    #[tokio::test]
    async fn results_are_added_to_the_record() {
        let (p, problems) = enrich(
            serve(200, r#"{"query_status": "ok", "data": [{"ioc": "203.0.113.25:443", "confidence_level": 75, "threat_type": "botnet_cc", "malware_printable": "QakBot"}]}"#),
            serve(200, r#"{"query_status": "ok", "data": [{"signature": "Quakbot", "file_type": "exe", "tags": ["a", "b"]}]}"#),
            serve(200, r#"{"data": {"records": [[{"key": "inetnum", "value": "203.0.113.0/24"}, {"key": "netname", "value": "EXAMPLE"}], [{"key": "country", "value": "US"}]]}}"#),
        )
        .await;
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(p.failed_lookups, Vec::<String>::new());
        assert_eq!(
            [
                &p.hash_cti_confidence,
                &p.hash_cti_malware,
                &p.rip_cti_threat_type,
                &p.rip_cti_malware
            ],
            ["75", "QakBot", "botnet_cc", "QakBot"]
        );
        assert_eq!(
            [&p.hash_mb_signature, &p.hash_mb_file_type, &p.hash_mb_tags],
            ["Quakbot", "exe", "a, b"]
        );
        assert_eq!(
            [&p.rip_cidr, &p.rip_netname, &p.rip_country],
            ["203.0.113.0/24", "EXAMPLE", "US"]
        );
    }

    #[tokio::test]
    async fn services_are_asked_about_the_ipv4_address_behind_nat64() {
        let services = Services {
            threatfox_url: serve(
                200,
                r#"{"query_status": "ok", "data": [{"ioc": "203.0.113.25:443", "malware_printable": "QakBot"}]}"#,
            ),
            ripe_url: serve(
                200,
                r#"{"data": {"records": [[{"key": "country", "value": "US"}]]}}"#,
            ),
            ..Services::new(Some("key".to_string())).unwrap()
        };
        let mut p = record_without_hash();
        p.rip = "64:ff9b::cb00:7119".to_string();
        let (records, problems) = services
            .enrich(vec![p, record_without_hash()], Duration::ZERO, NO_RETRIES)
            .await;
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(records[0].rip, "64:ff9b::cb00:7119");
        for p in records {
            assert_eq!([&p.rip_cti_malware, &p.rip_country], ["QakBot", "US"]);
        }
    }

    #[tokio::test]
    async fn only_ripe_is_asked_without_a_key() {
        // The other two would report a failure if they were asked
        let refuse = serve(403, "{}");
        let ripe = serve(
            200,
            r#"{"data": {"records": [[{"key": "country", "value": "US"}]]}}"#,
        );
        let (p, problems) = enrich_with(None, refuse.clone(), refuse, ripe).await;
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(p.failed_lookups, Vec::<String>::new());
        assert_eq!(p.rip_country, "US");
    }

    #[tokio::test]
    async fn finding_nothing_is_not_a_failure() {
        let (p, problems) = enrich(
            serve(
                200,
                r#"{"query_status": "no_result", "data": "Your search did not yield any results"}"#,
            ),
            serve(200, r#"{"query_status": "hash_not_found"}"#),
            serve(200, r#"{"data": {"records": []}}"#),
        )
        .await;
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(p.failed_lookups, Vec::<String>::new());
        assert_eq!(
            [&p.hash_cti_malware, &p.hash_mb_signature, &p.rip_cidr],
            ["-", "-", "-"]
        );
    }

    #[tokio::test]
    async fn failures_are_reported() {
        // A port that nothing listens on
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/", listener.local_addr().unwrap())
        };
        let (p, problems) = enrich(serve(403, "{}"), serve(200, "no json"), closed).await;
        assert_eq!(
            problems,
            [
                "ThreatFox hash: 1 of 1 lookups failed: HTTP 403, check the API key",
                "MalwareBazaar: 1 of 1 lookups failed: unexpected answer",
                "RIPE: 1 of 1 lookups failed: no connection",
                "ThreatFox IP: 1 of 1 lookups failed: HTTP 403, check the API key",
            ]
        );
        assert_eq!(
            p.failed_lookups,
            ["ThreatFox hash", "MalwareBazaar", "RIPE", "ThreatFox IP"]
        );
        assert_eq!([&p.hash_cti_malware, &p.rip_cti_malware], ["-", "-"]);
    }

    async fn ripe_with_retries(
        url: &str,
        max: u32,
        ips: usize,
    ) -> Lookups<HashMap<String, String>> {
        let services = Services {
            ripe_url: url.to_string(),
            ..Services::new(None).unwrap()
        };
        let retries = Retries { max, ..NO_RETRIES };
        let ips: Vec<String> = (0..ips).map(|n| format!("203.0.113.{n}")).collect();
        Lookups::run("RIPE", &ips, Duration::ZERO, retries, |ip, retries| {
            services.ripe(ip, retries)
        })
        .await
    }

    #[tokio::test]
    async fn temporary_failures_are_tried_again() {
        let answer = r#"{"data": {"records": []}}"#;
        for (busy, max, works, requests) in [(2, 2, true, 3), (3, 2, false, 3), (1, 0, false, 1)] {
            let (url, count) = serve_after(busy, 200, answer);
            let lookups = ripe_with_retries(&url, max, 1).await;
            assert_eq!(lookups.problem().is_none(), works, "{busy} {max}");
            assert_eq!(count.load(Ordering::SeqCst), requests, "{busy} {max}");
        }
        // Trying again would not help here
        let (url, count) = serve_after(0, 403, "{}");
        assert!(ripe_with_retries(&url, 2, 1).await.problem().is_some());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_service_that_is_down_is_not_tried_again_for_every_item() {
        let (url, count) = serve_after(usize::MAX, 200, "");
        let lookups = ripe_with_retries(&url, 2, 3 * BATCH_SIZE).await;
        assert_eq!(lookups.failed.len(), 3 * BATCH_SIZE);
        assert_eq!(count.load(Ordering::SeqCst), (3 + 1 + 1) * BATCH_SIZE);
    }

    #[test]
    fn requested_waits_are_understood() {
        let now = DateTime::parse_from_rfc2822("Wed, 23 Dec 2026 07:28:00 GMT")
            .unwrap()
            .to_utc();
        for (wanted, expected) in [
            ("7", Some(7)),
            (" 0 ", Some(0)),
            ("99999999999999999999999", Some(u64::MAX)),
            ("Wed, 23 Dec 2026 07:28:45 GMT", Some(45)),
            ("Wed, 23 Dec 2026 07:27:00 GMT", Some(0)),
            ("Thu, 24 Dec 2026 07:28:00 GMT", Some(86_400)),
            ("", None),
            ("-1", None),
            ("soon", None),
        ] {
            let wait = parse_retry_after(wanted, now);
            assert_eq!(wait, expected.map(Duration::from_secs), "{wanted}");
        }
    }

    #[test]
    fn waits_get_longer_up_to_a_limit() {
        let waits = |backoff| {
            let retries = Retries {
                max: 3,
                first_wait: Duration::from_secs(1),
                backoff,
            };
            [0, 1, 2, 9, u32::MAX].map(|number| retries.wait(number).as_secs())
        };
        assert_eq!(waits(2.0), [1, 2, 4, 60, 60]);
        for odd in [0.0, -1.0, f64::NAN] {
            assert_eq!(waits(odd), [1, 1, 1, 1, 1]);
        }
        assert_eq!(waits(f64::INFINITY)[1], 60);
    }

    #[tokio::test]
    async fn refused_queries_are_failures() {
        let url = serve(200, r#"{"query_status": "unknown_auth_key"}"#);
        let (_, problems) = enrich(url.clone(), url, serve(500, "")).await;
        assert_eq!(
            problems[..3],
            [
                "ThreatFox hash: 1 of 1 lookups failed: the service answered unknown_auth_key",
                "MalwareBazaar: 1 of 1 lookups failed: the service answered unknown_auth_key",
                "RIPE: 1 of 1 lookups failed: HTTP 500",
            ]
        );
    }

    #[tokio::test]
    async fn best_entry_about_the_ip_is_used() {
        let nothing = r#"{"query_status": "no_result"}"#;
        let answer = r#"{"query_status": "ok", "data": [
            {"ioc": "203.0.113.25:80", "confidence_level": 50, "malware_printable": "Low"},
            {"ioc": "203.0.113.25:443", "confidence_level": 90, "malware_printable": "High"},
            {"ioc": "203.0.113.25:8080", "malware_printable": "Unknown"},
            {"ioc": "203.0.113.250:443", "confidence_level": 100, "malware_printable": "Other"}]}"#;
        let ripe = serve(200, r#"{"data": {"records": []}}"#);
        let (p, _) = enrich(serve(200, answer), serve(200, nothing), ripe).await;
        assert_eq!([&p.rip_cti_confidence, &p.rip_cti_malware], ["90", "High"]);
    }

    #[test]
    fn iocs_are_matched_as_whole_addresses() {
        let about = |ioc: &str, ip| {
            let entry = ThreatFoxData {
                ioc: Some(ioc.to_string()),
                ..Default::default()
            };
            is_about_ip(&entry, ip)
        };
        for ioc in [
            "203.0.113.2",
            "203.0.113.2:443",
            "http://203.0.113.2/a:b",
            "https://203.0.113.2:8443/x?y#z",
        ] {
            assert!(about(ioc, "203.0.113.2"), "{ioc}");
        }
        for ioc in [
            "",
            "203.0.113.25",
            "203.0.113.25:443",
            "1203.0.113.2",
            "203.0.113.2.example.com",
            "http://example.com/203.0.113.2",
            "example.com",
        ] {
            assert!(!about(ioc, "203.0.113.2"), "{ioc}");
        }
        for ioc in [
            "2001:db8::1",
            "[2001:db8::1]:443",
            "http://[2001:DB8:0::1]/",
        ] {
            assert!(about(ioc, "2001:db8::1"), "{ioc}");
        }
        assert!(!about("[2001:db8::11]:443", "2001:db8::1"));
        assert!(!is_about_ip(&ThreatFoxData::default(), "203.0.113.2"));
    }

    #[test]
    fn only_real_hashes_are_looked_up() {
        assert!(is_sha256(HASH));
        for value in ["-", "", "bad_hash_1", &HASH[1..]] {
            assert!(!is_sha256(value), "{value}");
        }
    }
}
