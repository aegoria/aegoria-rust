use serde::{Deserialize, Serialize};

// log origin identifier
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    Syslog,
    AuthLog,
    WebServer,
    Audit,
}
