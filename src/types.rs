use serde::{Deserialize, Serialize};
use std::sync::Arc;

lazy_static::lazy_static! {
    pub static ref INTERNED_BLANK: Arc<str> = Arc::from("-");
    pub static ref INTERNED_TCP: Arc<str> = Arc::from("TCP");
    pub static ref INTERNED_UDP: Arc<str> = Arc::from("UDP");
    pub static ref INTERNED_PUBLIC: Arc<str> = Arc::from("PUBLIC");
    pub static ref INTERNED_PRIVATE: Arc<str> = Arc::from("PRIVATE");
    pub static ref INTERNED_LOOPBACK: Arc<str> = Arc::from("LOOPBACK");
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessData {
    pub pid: u32,
    pub pname: String,
    pub ppid: u32,
    pub ppid_name: String,
    pub ppath: String,
    pub puser: String,
    pub cmdline: String,
    pub phash: String,
    /// Whether the program file has a digital signature: valid, none, changed or not trusted
    pub signature: String,

    // When the process started, as exactly as known. Only for telling apart processes with the same ID.
    #[serde(skip)]
    pub started: u64,

    // Network information - using Arc<str> for common values
    pub lip: String,
    pub lport: u16,
    pub rip: String,
    pub rport: u16,
    #[serde(serialize_with = "serialize_arc_str")]
    #[serde(deserialize_with = "deserialize_arc_str")]
    pub protocol: Arc<str>,
    /// State of a TCP socket with the names of netstat, such as ESTABLISHED
    pub state: String,
    #[serde(serialize_with = "serialize_arc_str")]
    #[serde(deserialize_with = "deserialize_arc_str")]
    pub lip_type: Arc<str>,
    #[serde(serialize_with = "serialize_arc_str")]
    #[serde(deserialize_with = "deserialize_arc_str")]
    pub rip_type: Arc<str>,

    // Hunt Evil flags
    pub hunt_flags: Vec<String>,

    // Normalized threat score (0-100)
    pub risk_score: u8,

    // CTI enrichment - ThreatFox Hash
    pub hash_cti_confidence: String,
    pub hash_cti_threat_type: String,
    pub hash_cti_malware: String,

    // CTI enrichment - MalwareBazaar Hash
    pub hash_mb_signature: String,
    pub hash_mb_tags: String,
    pub hash_mb_file_type: String,

    // CTI enrichment - Remote IP
    pub rip_cidr: String,
    pub rip_netname: String,
    pub rip_country: String,
    pub rip_cti_confidence: String,
    pub rip_cti_threat_type: String,
    pub rip_cti_malware: String,

    // The lookups that failed, so that nothing found can be told apart from not checked
    pub failed_lookups: Vec<String>,
}

impl ProcessData {
    /// Whether the record has a socket. A process without any has one record without a socket.
    pub fn has_socket(&self) -> bool {
        self.protocol.as_ref() != BLANK
    }

    /// Whether ThreatFox or MalwareBazaar know the program or the remote IP as malware
    pub fn has_malware(&self) -> bool {
        [
            &self.hash_cti_malware,
            &self.rip_cti_malware,
            &self.hash_mb_file_type,
            &self.hash_mb_signature,
        ]
        .into_iter()
        .any(|value| !matches!(value.as_str(), "" | BLANK))
    }

    /// Whether the record has an anomaly or a malware match
    pub fn has_finding(&self) -> bool {
        !self.hunt_flags.is_empty() || self.has_malware()
    }

    /// Whether the record is a connection to another address. Listening ports and UDP sockets
    /// have none.
    pub fn has_remote(&self) -> bool {
        !matches!(self.rip.as_str(), "" | BLANK | "0.0.0.0" | "::")
    }

    /// The remote address and port, such as `192.0.2.1:443` or `[2001:db8::1]:443`
    pub fn remote_label(&self) -> String {
        if !self.has_socket() {
            BLANK.to_string()
        } else if self.rip.contains(':') {
            format!("[{}]:{}", self.rip, self.rport)
        } else {
            format!("{}:{}", self.rip, self.rport)
        }
    }
}

// Serialization helpers for Arc<str>
fn serialize_arc_str<S>(value: &Arc<str>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(value)
}

fn deserialize_arc_str<'de, D>(deserializer: D) -> Result<Arc<str>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Ok(Arc::from(s.as_str()))
}

impl Default for ProcessData {
    fn default() -> Self {
        Self {
            pid: 0,
            pname: BLANK.to_string(),
            ppid: 0,
            ppid_name: BLANK.to_string(),
            ppath: BLANK.to_string(),
            puser: BLANK.to_string(),
            cmdline: BLANK.to_string(),
            phash: BLANK.to_string(),
            signature: BLANK.to_string(),
            started: 0,
            lip: BLANK.to_string(),
            lport: 0,
            rip: BLANK.to_string(),
            rport: 0,
            protocol: INTERNED_TCP.clone(),
            state: BLANK.to_string(),
            lip_type: INTERNED_BLANK.clone(),
            rip_type: INTERNED_BLANK.clone(),
            hunt_flags: Vec::new(),
            risk_score: 0,
            hash_cti_confidence: BLANK.to_string(),
            hash_cti_threat_type: BLANK.to_string(),
            hash_cti_malware: BLANK.to_string(),
            hash_mb_signature: BLANK.to_string(),
            hash_mb_tags: BLANK.to_string(),
            hash_mb_file_type: BLANK.to_string(),
            rip_cidr: BLANK.to_string(),
            rip_netname: BLANK.to_string(),
            rip_country: BLANK.to_string(),
            rip_cti_confidence: BLANK.to_string(),
            rip_cti_threat_type: BLANK.to_string(),
            rip_cti_malware: BLANK.to_string(),
            failed_lookups: Vec::new(),
        }
    }
}

pub const BLANK: &str = "-";
