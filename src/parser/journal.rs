// entries of journald, one json object per line, as `journalctl -o json` writes them. a syslog file cannot tell who
// wrote a line, and anybody may write in the name of sshd. journald notes who it was, so here a login only counts
// when it is sshd that says so

use std::fmt;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};

use super::header::Header;
use crate::core::telemetry_event::{EventType, TelemetryEvent};
use crate::detect::is_telling;

// what these say decides who counts as an intruder
const WITNESSES: &[&str] =
    &["sshd", "sudo", "su", "login", "cron", "useradd", "usermod", "kernel", "audit"];
const WEB_SERVERS: &[&str] = &["nginx", "apache2", "httpd", "lighttpd"];
// only root can write to these
const SYSTEM_FOLDERS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/nix/store/"];

pub struct Entry {
    pub timestamp: DateTime<Utc>,
    pub hostname: String,
    // what the program calls itself
    pub name: String,
    pub pid: Option<u32>,
    pub message: String,
    // what journald found out about it. an export can leave these out, then its word is all there is
    transport: Option<String>,
    uid: Option<u32>,
    program: Option<String>,
    file: Option<String>,
    in_container: bool,
}

impl Entry {
    pub fn header(&self) -> Header<'_> {
        Header {
            timestamp: self.timestamp,
            hostname: &self.hostname,
            process: &self.name,
            pid: self.pid,
            message: &self.message,
            repeat_count: 1,
        }
    }

    // whether what was read out of the message counts. a login, an account, a command or an address only does when it
    // comes from whoever can know it, the rest is just something a program said
    pub fn vouches_for(&self, event: &TelemetryEvent) -> bool {
        if let Some(name) = known(&self.name) {
            let is_fact = event.outcome.is_some()
                || event.source_ip.is_some()
                || event.command.is_some()
                || is_telling(event);
            return !is_fact || self.is_from(name);
        }
        match event.event_type {
            // web servers have an account of their own, so the file decides. containers are taken at their word
            EventType::WebRequest => {
                self.is_root()
                    || self.system_program().is_some_and(|name| WEB_SERVERS.contains(&name))
            }
            // sshd knows who came in, other programs only what pam told them
            EventType::Authentication if event.outcome.is_some() => {
                event.message.starts_with("pam_")
                    && (event.source_ip.is_none() || self.is_from_root())
            }
            _ => event.command.is_none() && (event.source_ip.is_none() || self.is_from_root()),
        }
    }

    // whether the name on it is a lie. what runs in a container may well be another sshd
    pub fn is_forged(&self) -> bool {
        !self.in_container && known(&self.name).is_some_and(|name| !self.is_from(name))
    }

    // the program behind a forged entry, as far as anybody knows
    pub fn writer(&self) -> Option<&str> {
        let program = self.program.as_deref().filter(|program| known(program).is_none());
        program.or(self.file.as_deref())
    }

    // what comes out of a container is written down by root, but said by whatever runs in there
    pub fn is_from_root(&self) -> bool {
        self.is_root() && !self.in_container
    }

    // _UID is the one thing nobody can choose, the kernel sends it along with the message
    fn is_root(&self) -> bool {
        self.uid.is_none_or(|uid| uid == 0)
    }

    fn is_from(&self, name: &str) -> bool {
        if name == "kernel" || name == "audit" {
            return self.transport.as_deref().is_none_or(|via| via == name);
        }
        // _COMM can only speak against an entry. a program may change it, and one that ended before journald could
        // look has none
        if self.program.as_deref().is_some_and(|program| known(program) != Some(name)) {
            return false;
        }
        // sudo and su run with the number of whoever typed them
        let by_file = name == "sudo" || name == "su";
        self.is_from_root() || (by_file && self.system_program().and_then(known) == Some(name))
    }

    fn system_program(&self) -> Option<&str> {
        let file = self.file.as_deref()?;
        let is_system = SYSTEM_FOLDERS.iter().any(|folder| file.starts_with(folder));
        file.rsplit('/').next().filter(|_| is_system)
    }
}

// the way journalctl prints it with -o short-iso-precise, and who wrote it unless that was root. the text of sudo may
// name somebody else
impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let time = self.timestamp.to_rfc3339_opts(SecondsFormat::Micros, false);
        write!(f, "{time} {} {}", self.hostname, self.name)?;
        if let Some(pid) = self.pid {
            write!(f, "[{pid}]")?;
        }
        if let Some(uid) = self.uid.filter(|uid| *uid != 0) {
            write!(f, " (_UID={uid})")?;
        }
        write!(f, ": {}", self.message)
    }
}

pub fn read_journal(line: &str) -> Option<Entry> {
    let fields: Map<String, Value> = serde_json::from_str(line).ok()?;
    let get = |name: &str| fields.get(name).and_then(text);
    let number = |name: &str| get(name)?.parse::<i64>().ok();

    let micros = number("_SOURCE_REALTIME_TIMESTAMP").or_else(|| number("__REALTIME_TIMESTAMP"))?;
    let message = match fields.get("MESSAGE")? {
        Value::Null => "journalctl left this out because it is long, it needs --all".into(),
        message => text(message)?,
    };
    let program = get("_COMM");
    let name = get("SYSLOG_IDENTIFIER").or_else(|| program.clone());
    Some(Entry {
        timestamp: DateTime::from_timestamp_micros(micros)?,
        hostname: get("_HOSTNAME").unwrap_or_default(),
        name: name.unwrap_or_else(|| "unknown".into()),
        // the one a syslog file would show
        pid: number("SYSLOG_PID").or_else(|| number("_PID")).and_then(|pid| pid.try_into().ok()),
        message,
        transport: get("_TRANSPORT"),
        uid: get("_UID").map(|uid| uid.parse().unwrap_or(u32::MAX)),
        program,
        file: get("_EXE"),
        in_container: fields.contains_key("CONTAINER_ID"),
    })
}

fn known(name: &str) -> Option<&'static str> {
    let name = name.to_lowercase();
    let name = match name.as_str() {
        // newer versions of sshd hand each connection to another program
        "sshd-session" | "sshd-auth" => "sshd",
        "sudo-rs" => "sudo",
        "crond" => "cron",
        other => other,
    };
    WITNESSES.iter().copied().find(|witness| *witness == name)
}

// text that cannot be printed comes as a list of bytes, a field somebody sent twice as a list of texts. journalctl
// writes numbers as text, other programs that pass its entries on do not
fn text(value: &Value) -> Option<String> {
    let list = match value {
        Value::String(text) => return Some(text.clone()),
        Value::Number(number) => return Some(number.to_string()),
        Value::Array(list) => list,
        _ => return None,
    };
    if !list.iter().all(Value::is_number) {
        return list.first().and_then(text);
    }
    let bytes: Option<Vec<u8>> = list.iter().map(|b| u8::try_from(b.as_u64()?).ok()).collect();
    Some(String::from_utf8_lossy(&bytes?).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(changes: Value) -> Entry {
        let mut fields = json!({
            "__CURSOR": "s=6f1",
            "__REALTIME_TIMESTAMP": "1773136800500000",
            "_SOURCE_REALTIME_TIMESTAMP": "1773136800123456",
            "_HOSTNAME": "web",
            "_TRANSPORT": "syslog",
            "_UID": "0",
            "_COMM": "sshd",
            "_PID": "812",
            "SYSLOG_PID": "811",
            "SYSLOG_IDENTIFIER": "sshd",
            "MESSAGE": "Accepted publickey for alice from 10.0.0.8 port 50000 ssh2",
        });
        for (name, value) in changes.as_object().unwrap() {
            fields[name] = value.clone();
        }
        read_journal(&fields.to_string()).unwrap()
    }

    #[test]
    fn reads_what_a_syslog_line_would_say() {
        assert_eq!(
            entry(json!({})).to_string(),
            "2026-03-10T10:00:00.123456+00:00 web sshd[811]: Accepted publickey for alice from 10.0.0.8 port 50000 ssh2"
        );
        // services that just print have no name of their own, and the kernel has no number
        let printed = entry(
            json!({ "_SOURCE_REALTIME_TIMESTAMP": null, "SYSLOG_IDENTIFIER": null, "SYSLOG_PID": null }),
        );
        assert!(
            printed.to_string().starts_with("2026-03-10T10:00:00.500000+00:00 web sshd[812]: ")
        );
        let kernel = json!({ "_PID": null, "SYSLOG_PID": null, "SYSLOG_IDENTIFIER": "kernel" });
        assert!(entry(kernel).to_string().contains(" web kernel: "));
        let nameless = entry(json!({ "_COMM": null, "SYSLOG_IDENTIFIER": null }));
        assert!(nameless.to_string().contains(" web unknown[811]: "));
        let typed = json!({ "_UID": "1000", "SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "maria : x" });
        assert!(entry(typed).to_string().ends_with(" web sudo[811] (_UID=1000): maria : x"));
    }

    #[test]
    fn odd_values_are_read_too() {
        let message = |value: Value| entry(json!({ "MESSAGE": value })).message;
        assert_eq!(message(json!([104, 105, 27])), "hi\u{1b}");
        assert_eq!(message(json!(["one", "two"])), "one");
        assert_eq!(message(json!([[104, 105], "two"])), "hi");
        assert!(message(Value::Null).contains("--all"));
        // a number that cannot be read is not the one of root
        for (uid, is_root) in [(json!(0), true), (json!(1000), false), (json!("-"), false)] {
            assert_eq!(entry(json!({ "_UID": uid })).is_from_root(), is_root);
        }
    }

    #[test]
    fn other_json_is_left_alone() {
        for line in [
            "{",
            "{}",
            "[1]",
            r#"{"MESSAGE": "x"}"#,
            r#"{"MESSAGE": "x", "__REALTIME_TIMESTAMP": "soon", "_COMM": "a"}"#,
            r#"{"MESSAGE": "x", "__REALTIME_TIMESTAMP": "9223372036854775807", "_COMM": "a"}"#,
            r#"{"MESSAGE": [1, 999], "__REALTIME_TIMESTAMP": "1773136800500000", "_COMM": "a"}"#,
            r#"{"level": "info", "msg": "a program that logs json of its own"}"#,
        ] {
            assert!(read_journal(line).is_none(), "{line}");
        }
    }
}
