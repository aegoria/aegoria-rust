use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::log_source::LogSource;
use crate::utils::text::{cut, printable};

// longer names than any system allows. a forged line can carry a book instead
const MAX_NAME: usize = 100;
// enough of the original line to check an event by hand
const MAX_RAW: usize = 1_000;

// ordered from quiet to loud, so severities can be compared and maxed
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// whether the action in the log line worked. absent when the line does not say
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Failure,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Authentication,
    ProcessExecution,
    NetworkConnection,
    WebRequest,
    FileAccess,
    PrivilegeEscalation,
    SystemEvent,
}

impl EventType {
    // compact name used in reports, stable across releases
    pub fn label(&self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::ProcessExecution => "processexecution",
            Self::NetworkConnection => "networkconnection",
            Self::WebRequest => "webrequest",
            Self::FileAccess => "fileaccess",
            Self::PrivilegeEscalation => "privilegeescalation",
            Self::SystemEvent => "systemevent",
        }
    }
}

// what a web server noted about one request
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Request {
    pub method: String,
    // path and query the way the server understands them, without percent signs and escapes
    pub target: String,
    // 0 when the server did not say
    pub status: u16,
    pub size: u64,
    pub agent: String,
}

impl Request {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    // a redirect does not count: many servers send every plain http request to https that way
    pub fn was_accepted(&self) -> bool {
        (200..300).contains(&self.status)
    }

    // some servers count the headers as well, so these two have a size without giving anything away
    pub fn was_answered(&self) -> bool {
        self.was_accepted() && self.size > 0 && !["HEAD", "OPTIONS"].contains(&self.method.as_str())
    }

    // there is no such page, or it is not for them
    pub fn was_denied(&self) -> bool {
        [403, 404, 410].contains(&self.status)
    }
}

// central pipeline data type
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub id: Uuid,
    pub device_id: String,
    pub hostname: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: EventType,
    pub source: LogSource,

    pub process_name: Option<String>,
    pub process_id: Option<u32>,
    pub username: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub privilege_level: Option<String>,
    pub file_path: Option<String>,
    pub network_port: Option<u16>,
    pub protocol: Option<String>,
    pub severity: Severity,
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub threat_tags: Vec<String>,

    #[serde(default)]
    pub outcome: Option<Outcome>,
    // the command line, when the log line carries one (sudo, cron, auditd)
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub request: Option<Request>,
    // syslog collapses duplicates into "message repeated n times", this keeps the real count
    #[serde(default = "one")]
    pub repeat_count: u32,
    // journald says that it was not written by the program whose name is on it
    #[serde(skip)]
    pub is_forged: bool,

    // everything after the process tag
    #[serde(default)]
    pub message: String,
    pub raw_log: String,
}

fn one() -> u32 {
    1
}

impl TelemetryEvent {
    pub fn new(
        device_id: String,
        hostname: String,
        timestamp: DateTime<Utc>,
        event_type: EventType,
        source: LogSource,
        severity: Severity,
        raw_log: String,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            device_id,
            hostname,
            timestamp,
            event_type,
            source,
            process_name: None,
            process_id: None,
            username: None,
            source_ip: None,
            destination_ip: None,
            privilege_level: None,
            file_path: None,
            network_port: None,
            protocol: None,
            severity,
            mitre_technique: None,
            threat_tags: Vec::new(),
            outcome: None,
            command: None,
            request: None,
            repeat_count: 1,
            is_forged: false,
            message: String::new(),
            raw_log,
        }
    }

    // whoever writes to a log chooses what is in it. every parser's result goes through here, so no
    // field can act on a terminal, a page or a file later on
    pub fn make_safe(&mut self) {
        let names = [
            &mut self.process_name,
            &mut self.username,
            &mut self.source_ip,
            &mut self.destination_ip,
            &mut self.privilege_level,
            &mut self.protocol,
        ];
        for name in names.into_iter().flatten().chain([&mut self.hostname]) {
            *name = cut(&printable(name), MAX_NAME).to_string();
        }
        let request =
            self.request.iter_mut().flat_map(|r| [&mut r.method, &mut r.target, &mut r.agent]);
        for text in [&mut self.file_path, &mut self.command].into_iter().flatten().chain(request) {
            *text = printable(text).into_owned();
        }
        self.message = printable(&self.message).into_owned();
        self.raw_log = cut(&printable(&self.raw_log), MAX_RAW).to_string();
    }

    // events built without an outcome fall back to severity, which is how failures used to be marked
    pub fn is_failed_login(&self) -> bool {
        self.event_type == EventType::Authentication
            && match self.outcome {
                Some(outcome) => outcome == Outcome::Failure,
                None => self.severity >= Severity::High,
            }
    }

    pub fn is_successful_login(&self) -> bool {
        self.event_type == EventType::Authentication
            && match self.outcome {
                Some(outcome) => outcome == Outcome::Success,
                None => self.severity == Severity::Low,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_to_json() {
        let event = TelemetryEvent::new(
            "device-001".into(),
            "web-server-1".into(),
            Utc::now(),
            EventType::Authentication,
            LogSource::AuthLog,
            Severity::Medium,
            "Mar 10 10:00:00 web-server-1 sshd[1234]: Failed password for root".into(),
        );

        let json = serde_json::to_string(&event).expect("serialize");
        assert!(json.contains("device-001"));
        assert!(json.contains("authentication"));
    }

    #[test]
    fn roundtrips_json() {
        let event = TelemetryEvent::new(
            "device-002".into(),
            "db-server".into(),
            Utc::now(),
            EventType::ProcessExecution,
            LogSource::Syslog,
            Severity::High,
            "suspicious binary execution".into(),
        );

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: TelemetryEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.device_id, "device-002");
        assert_eq!(deserialized.event_type, EventType::ProcessExecution);
    }
}
