use anyhow::Context;

use crate::core::log_source::LogSource;
use crate::core::telemetry_event::{EventType, Outcome, Severity, TelemetryEvent};

use super::Parser;
use super::header::{Header, parse_header};
use crate::utils::text::address;

// auth log parser for ssh, sudo, su and pam events
pub struct AuthParser {
    pub device_id: String,
}

impl AuthParser {
    pub fn new(device_id: String) -> Self {
        Self { device_id }
    }

    // none when the entry is about something else
    pub fn read(&self, header: &Header, raw_line: &str) -> Option<TelemetryEvent> {
        let auth = classify(header.process, header.message)?;
        let mut event = TelemetryEvent::new(
            self.device_id.clone(),
            header.hostname.to_string(),
            header.timestamp,
            auth.event_type,
            LogSource::AuthLog,
            auth.severity,
            raw_line.to_string(),
        );
        event.process_name = Some(header.process.to_string());
        event.process_id = header.pid;
        event.message = header.message.to_string();
        event.repeat_count = header.repeat_count;
        event.outcome = auth.outcome;
        event.username = auth.username;
        event.source_ip = auth.source_ip;
        event.network_port = auth.port;
        event.command = auth.command;
        event.privilege_level = auth.privilege_level;
        event.mitre_technique = auth.technique.map(String::from);
        Some(event)
    }
}

impl Parser for AuthParser {
    fn parse(&self, raw_line: &str) -> anyhow::Result<TelemetryEvent> {
        self.read(&parse_header(raw_line)?, raw_line).context("not a recognized auth log entry")
    }
}

struct AuthInfo {
    event_type: EventType,
    severity: Severity,
    outcome: Option<Outcome>,
    username: Option<String>,
    source_ip: Option<String>,
    port: Option<u16>,
    command: Option<String>,
    privilege_level: Option<String>,
    technique: Option<&'static str>,
}

impl AuthInfo {
    fn new(event_type: EventType, severity: Severity) -> Self {
        Self {
            event_type,
            severity,
            outcome: None,
            username: None,
            source_ip: None,
            port: None,
            command: None,
            privilege_level: None,
            technique: None,
        }
    }
}

fn classify(process: &str, message: &str) -> Option<AuthInfo> {
    let lower = message.to_ascii_lowercase();
    let process = process.to_ascii_lowercase();
    let login = |severity, outcome, technique, remote: Remote| AuthInfo {
        outcome: Some(outcome),
        username: remote.user,
        source_ip: remote.ip,
        port: remote.port,
        technique,
        ..AuthInfo::new(EventType::Authentication, severity)
    };

    // ssh failures (t1110 brute force)
    if is_ssh_result(&lower, "failed ") {
        let remote = parse_remote(message, " for ");
        return Some(login(Severity::High, Outcome::Failure, Some("T1110"), remote));
    }
    // a name that does not exist here (t1078 valid accounts)
    if lower.starts_with("invalid user ") {
        let remote = parse_remote(message, "nvalid user ");
        return Some(login(Severity::High, Outcome::Failure, Some("T1078"), remote));
    }
    if is_ssh_result(&lower, "accepted ") {
        let remote = parse_remote(message, " for ");
        return Some(login(Severity::Low, Outcome::Success, None, remote));
    }

    if process == "sudo"
        && let Some((user, entry)) = message.split_once(" : ")
    {
        return Some(classify_sudo(user, entry));
    }
    // su: "(to root) alice on pts/0"
    if process == "su"
        && let Some((target, rest)) = message.strip_prefix("(to ").and_then(|m| m.split_once(") "))
    {
        return Some(AuthInfo {
            outcome: Some(Outcome::Success),
            username: first_word(rest),
            privilege_level: Some(target.to_string()),
            technique: Some("T1548"),
            ..AuthInfo::new(EventType::PrivilegeEscalation, Severity::Medium)
        });
    }

    // su on older debian and ubuntu: "Successful su for alice by www-data"
    if process == "su"
        && let Some((target, by)) =
            message.strip_prefix("Successful su for ").and_then(|m| m.split_once(" by "))
    {
        return Some(AuthInfo {
            outcome: Some(Outcome::Success),
            username: first_word(by),
            privilege_level: Some(target.to_string()),
            technique: Some("T1548"),
            ..AuthInfo::new(EventType::PrivilegeEscalation, Severity::Medium)
        });
    }

    // pam failures from anything but sshd, which logs its own line for the same attempt. since openssh 9.8 the
    // name is sshd-session. further on in a message, the words can be what a stranger typed
    let is_pam = ["pam_", "(pam_", "authentication failure"].iter().any(|s| lower.starts_with(s));
    if is_pam && lower.contains("authentication failure") && !process.starts_with("sshd") {
        // a typed name can also hold a second address, and then nobody knows which is real
        let address_is_clear = message.matches("rhost=").count() == 1;
        return Some(AuthInfo {
            outcome: Some(Outcome::Failure),
            username: field(message, " user="),
            source_ip: field(message, "rhost=")
                .filter(|_| address_is_clear)
                .and_then(|host| address(&host)),
            technique: Some("T1110"),
            ..AuthInfo::new(EventType::Authentication, Severity::High)
        });
    }
    if lower.starts_with("pam_unix")
        || lower.contains("session opened")
        || lower.contains("session closed")
        || lower.contains("authentication failure")
    {
        return Some(AuthInfo {
            username: after(message, "for user ").map(|u| trim_uid(&u)),
            ..AuthInfo::new(EventType::Authentication, Severity::Info)
        });
    }
    None
}

// "failed password for ..", but not systemd's "failed to start .. for .."
fn is_ssh_result(lower: &str, verb: &str) -> bool {
    const METHODS: &[&str] =
        &["password", "publickey", "keyboard-interactive", "none", "gssapi", "hostbased"];
    lower.contains(" for ")
        && lower.strip_prefix(verb).is_some_and(|rest| METHODS.iter().any(|m| rest.starts_with(m)))
}

// "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash". when sudo refuses, the reason comes first:
// "alice : a password is required ; TTY=.."
fn classify_sudo(user: &str, entry: &str) -> AuthInfo {
    let first = entry.split(" ; ").next().unwrap_or(entry);
    let denied = !first.contains('=') && !first.starts_with("(command continued)");
    AuthInfo {
        outcome: Some(if denied { Outcome::Failure } else { Outcome::Success }),
        username: first_word(user),
        privilege_level: field(entry, "USER=").or_else(|| Some("root".into())),
        command: entry
            .split_once("COMMAND=")
            .map(|(_, c)| c.trim().to_string())
            .filter(|c| !c.is_empty()),
        technique: Some("T1548"),
        ..AuthInfo::new(
            EventType::PrivilegeEscalation,
            if denied { Severity::High } else { Severity::Medium },
        )
    }
}

#[derive(Default)]
struct Remote {
    user: Option<String>,
    ip: Option<String>,
    port: Option<u16>,
}

// "<user> from <ip> port <n>", read from the right. the name is whatever the client typed, so a
// user called "x from 10.0.0.1" must not be able to pin an attack on someone else's address
fn parse_remote(message: &str, before_user: &str) -> Remote {
    let Some((_, rest)) = message.split_once(before_user) else {
        return Remote::default();
    };
    let (user, tail) = rest.rsplit_once(" from ").unwrap_or((rest, ""));
    let user = user.strip_prefix("invalid user ").unwrap_or(user).trim();
    let mut words = tail.split_whitespace();
    let ip = words.next().and_then(address);
    let port = match words.next() {
        Some("port") => words.next().and_then(|p| p.trim_end_matches(':').parse().ok()),
        _ => None,
    };
    Remote { user: (!user.is_empty()).then(|| user.to_string()), ip, port }
}

fn first_word(text: &str) -> Option<String> {
    text.split_whitespace().next().map(String::from)
}

// the word right after a marker. markers are ascii, so byte offsets stay on char boundaries
fn after(message: &str, marker: &str) -> Option<String> {
    let at = message.find(marker)?;
    first_word(&message[at + marker.len()..])
}

// like after, but an empty "rhost= user=root" yields nothing instead of the next field
fn field(message: &str, marker: &str) -> Option<String> {
    let at = message.find(marker)?;
    let value =
        message[at + marker.len()..].split(|c: char| c.is_whitespace() || c == ';').next()?;
    (!value.is_empty()).then(|| value.to_string())
}

// newer pam writes "root(uid=0)"
fn trim_uid(user: &str) -> String {
    user.split('(').next().unwrap_or(user).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Parser;

    fn parser() -> AuthParser {
        AuthParser::new("test-device".into())
    }

    #[test]
    fn parses_failed_password() {
        let line = "Mar 10 10:00:00 host sshd[500]: Failed password for root from 192.168.1.100 port 22 ssh2";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.event_type, EventType::Authentication);
        assert_eq!(event.severity, Severity::High);
        assert_eq!(event.username.as_deref(), Some("root"));
        assert_eq!(event.source_ip.as_deref(), Some("192.168.1.100"));
        assert_eq!(event.network_port, Some(22));
        assert_eq!(event.mitre_technique.as_deref(), Some("T1110"));
    }

    #[test]
    fn parses_accepted_password() {
        let line = "Mar 10 10:00:00 host sshd[501]: Accepted password for admin from 10.0.0.1 port 2222 ssh2";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.severity, Severity::Low);
        assert_eq!(event.username.as_deref(), Some("admin"));
        assert_eq!(event.source_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(event.network_port, Some(2222));
    }

    #[test]
    fn parses_invalid_user() {
        let line = "Mar 10 10:00:00 host sshd[502]: Invalid user hacker from 1.2.3.4 port 22";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.severity, Severity::High);
        assert_eq!(event.username.as_deref(), Some("hacker"));
        assert_eq!(event.mitre_technique.as_deref(), Some("T1078"));
    }

    #[test]
    fn parses_sudo_command() {
        let line = "Mar 10 10:00:00 host sudo[600]: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/bash";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.event_type, EventType::PrivilegeEscalation);
        assert_eq!(event.username.as_deref(), Some("admin"));
        assert_eq!(event.mitre_technique.as_deref(), Some("T1548"));
    }

    #[test]
    fn parses_session_opened() {
        let line = "Mar 10 10:00:00 host sshd[700]: pam_unix(sshd:session): session opened for user deploy";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.severity, Severity::Info);
        assert_eq!(event.username.as_deref(), Some("deploy"));
    }

    #[test]
    fn rejects_short_line() {
        assert!(parser().parse("short").is_err());
    }

    #[test]
    fn rejects_multibyte_boundary_without_panic() {
        // byte 14..16 is one char, so a plain [..15] slice would panic here
        assert!(parser().parse("Mar 10 10:00:0\u{e9} host sshd[1]: x").is_err());
    }

    #[test]
    fn parsed_auth_event_serializes() {
        let line =
            "Mar 10 10:00:00 host sshd[500]: Failed password for root from 1.2.3.4 port 22 ssh2";
        let event = parser().parse(line).unwrap();
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("T1110"));
    }

    #[test]
    fn service_failures_are_not_logins() {
        let line = "Mar 10 10:00:00 host systemd[1]: Failed to start backup for user deploy";
        assert!(parser().parse(line).is_err());
    }

    #[test]
    fn typed_text_cannot_blame_an_address() {
        let source = |message: &str| {
            let line = format!("Mar 10 10:00:00 host vsftpd[5]: {message}");
            parser().parse(&line).ok()?.source_ip
        };
        let pam = "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp";
        let line = format!("{pam} ruser=bob rhost=1.2.3.4 user=bob");
        assert_eq!(source(&line).as_deref(), Some("1.2.3.4"));
        for line in [
            // somebody typed "x rhost=9.9.9.9" as a name
            format!("{pam} ruser=x rhost=9.9.9.9 rhost=1.2.3.4"),
            format!("{pam} ruser= rhost=1.2.3.4 user=x rhost=9.9.9.9"),
            "no page authentication failure; rhost=9.9.9.9".into(),
        ] {
            assert_eq!(source(&line), None, "{line}");
        }
    }

    #[test]
    fn unknown_users_keep_their_real_name() {
        let line = "Mar 10 10:00:00 host sshd[500]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.username.as_deref(), Some("bob"));
        assert_eq!(event.source_ip.as_deref(), Some("1.2.3.4"));
        assert!(event.is_failed_login());
    }

    #[test]
    fn a_crafted_username_cannot_spoof_the_source_address() {
        let line = "Mar 10 10:00:00 host sshd[500]: Failed password for invalid user x from 10.0.0.1 from 6.6.6.6 port 22 ssh2";
        let event = parser().parse(line).unwrap();
        assert_eq!(event.source_ip.as_deref(), Some("6.6.6.6"));
        assert_eq!(event.username.as_deref(), Some("x from 10.0.0.1"));
    }

    #[test]
    fn reads_iso_timestamps_and_ipv6() {
        let line = "2026-03-10T10:00:00.123456+00:00 host sshd[500]: Accepted publickey for deploy from 2001:db8::7 port 50122 ssh2: ED25519 SHA256:abc";
        let event = parser().parse(line).unwrap();
        assert!(event.is_successful_login());
        assert_eq!(event.source_ip.as_deref(), Some("2001:db8::7"));
        assert_eq!(event.network_port, Some(50122));
    }

    #[test]
    fn sudo_keeps_the_command_and_marks_denials() {
        let ok = parser().parse("Mar 10 10:00:00 host sudo: admin : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow").unwrap();
        assert_eq!(ok.command.as_deref(), Some("/bin/cat /etc/shadow"));
        assert_eq!(ok.privilege_level.as_deref(), Some("root"));
        assert_eq!(ok.outcome, Some(Outcome::Success));

        for reason in
            ["user NOT in sudoers", "3 incorrect password attempts", "a password is required"]
        {
            let line = format!(
                "Mar 10 10:00:00 host sudo: eve : {reason} ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh"
            );
            let denied = parser().parse(&line).unwrap();
            assert_eq!(denied.outcome, Some(Outcome::Failure), "{reason}");
            assert_eq!(denied.severity, Severity::High);
        }
        // sudo's own troubles are nobody's command
        for line in [
            "Mar 10 10:00:00 host sudo: unable to resolve host web: Name or service not known",
            "Mar 10 10:00:00 host sudo[7]: conversation failed",
        ] {
            assert!(parser().parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn reads_su_and_pam_failures() {
        let su = parser().parse("Mar 10 10:00:00 host su[9]: (to root) alice on pts/0").unwrap();
        assert_eq!(su.event_type, EventType::PrivilegeEscalation);
        assert_eq!(su.username.as_deref(), Some("alice"));

        let pam = parser().parse("Mar 10 10:00:00 host gdm: pam_unix(gdm:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=1.2.3.4  user=root").unwrap();
        assert!(pam.is_failed_login());
        assert_eq!(pam.username.as_deref(), Some("root"));
        assert_eq!(pam.source_ip.as_deref(), Some("1.2.3.4"));

        // sshd already logged this attempt as "failed password", counting both would double it
        for name in ["sshd", "sshd-session"] {
            let line = format!(
                "Mar 10 10:00:00 host {name}[1]: pam_unix(sshd:auth): authentication failure; rhost=1.2.3.4  user=root"
            );
            assert!(!parser().parse(&line).unwrap().is_failed_login(), "{name}");
        }
    }
}
