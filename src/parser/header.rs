use anyhow::{Context, bail};
use chrono::{DateTime, Utc};

use crate::utils::time::{parse_iso_timestamp, parse_syslog_timestamp};

// the part every syslog line shares, whatever wrote it
#[derive(Debug, PartialEq)]
pub struct Header<'a> {
    pub timestamp: DateTime<Utc>,
    pub hostname: &'a str,
    pub process: &'a str,
    pub pid: Option<u32>,
    pub message: &'a str,
    pub repeat_count: u32,
}

// understands three layouts:
//   mar 10 10:00:00 host proc[12]: message              classic bsd syslog
//   2026-03-10T10:00:00.1+01:00 host proc[12]: message  current rsyslog, journalctl -o short-iso
//   <34>1 2026-03-10T10:00:00Z host proc 12 id - message  rfc 5424
pub fn parse_header(line: &str) -> anyhow::Result<Header<'_>> {
    let line = line.trim_end();
    if line.len() < 16 {
        bail!("line too short for syslog");
    }
    let body = strip_priority(line);

    if let Some(rest) = body.strip_prefix("1 ")
        && rest.starts_with(|c: char| c.is_ascii_digit())
    {
        return parse_rfc5424(rest);
    }

    let (timestamp, rest) = if body.starts_with(|c: char| c.is_ascii_digit()) {
        let (stamp, rest) = body.split_once(' ').context("no hostname")?;
        (parse_iso_timestamp(stamp).context("bad iso timestamp")?, rest)
    } else {
        // checked slicing: a multibyte char at the boundary would panic with [..15]
        let (Some(stamp), Some(rest)) = (body.get(..15), body.get(16..)) else {
            bail!("syslog line is not ascii aligned");
        };
        (parse_syslog_timestamp(stamp).context("bad syslog timestamp")?, rest)
    };

    let (hostname, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let (tag, message) = match rest.split_once(": ") {
        Some(parts) => parts,
        None => (rest.trim_end_matches(':'), ""),
    };
    let (process, pid) = split_tag(tag);
    let (message, repeat_count) = unfold_repeats(message);
    Ok(Header { timestamp, hostname, process, pid, message, repeat_count })
}

pub fn strip_priority(line: &str) -> &str {
    line.strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .filter(|(pri, _)| {
            !pri.is_empty() && pri.len() <= 3 && pri.bytes().all(|b| b.is_ascii_digit())
        })
        .map_or(line, |(_, rest)| rest)
}

fn parse_rfc5424(rest: &str) -> anyhow::Result<Header<'_>> {
    let mut parts = rest.splitn(6, ' ');
    let mut next = || parts.next().context("truncated rfc 5424 header");
    let timestamp = parse_iso_timestamp(next()?)?;
    let hostname = next()?;
    let process = next()?;
    let pid = next()?.parse().ok();
    let _message_id = next()?;
    let tail = next()?;
    // structured data is either "-" or one or more [..] blocks
    let message = match tail.strip_prefix('-') {
        Some(text) => text,
        None => tail.rsplit_once("] ").map_or("", |(_, text)| text),
    };
    Ok(Header {
        timestamp,
        hostname,
        process,
        pid,
        message: message.trim_start_matches('\u{feff}').trim_start(),
        repeat_count: 1,
    })
}

// "sshd[12]" to ("sshd", 12)
fn split_tag(tag: &str) -> (&str, Option<u32>) {
    match tag.split_once('[') {
        Some((name, pid)) => (name, pid.trim_end_matches(']').parse().ok()),
        None => (tag, None),
    }
}

// rsyslog folds duplicates: "message repeated 3 times: [ failed password for .. ]"
fn unfold_repeats(message: &str) -> (&str, u32) {
    let unfold = || {
        let (count, rest) = message.strip_prefix("message repeated ")?.split_once(" times: [")?;
        let digits = !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit());
        // a number too long to read still means a lot
        let count = digits.then(|| count.parse().unwrap_or(u32::MAX))?;
        Some((rest.trim().trim_end_matches(']').trim_end(), count.max(1)))
    };
    unfold().unwrap_or((message, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_all_three_layouts() {
        for line in [
            "Mar 10 10:00:00 web sshd[500]: hello there",
            "2026-03-10T10:00:00.5+00:00 web sshd[500]: hello there",
            "2026-03-10T11:00:00+0100 web sshd[500]: hello there",
            "<34>Mar 10 10:00:00 web sshd[500]: hello there",
            "<34>1 2026-03-10T10:00:00Z web sshd 500 - - hello there",
            "<34>1 2026-03-10T10:00:00Z web sshd 500 ID1 [a@1 b=\"c\"] hello there",
        ] {
            let h = parse_header(line).unwrap();
            assert_eq!(h.hostname, "web", "{line}");
            assert_eq!(h.process, "sshd", "{line}");
            assert_eq!(h.pid, Some(500), "{line}");
            assert_eq!(h.message, "hello there", "{line}");
            assert_eq!(h.timestamp.format("%H:%M").to_string(), "10:00", "{line}");
        }
    }

    #[test]
    fn unfolds_repeated_messages() {
        let h = parse_header(
            "Mar 10 10:00:00 web sshd[5]: message repeated 4 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]",
        )
        .unwrap();
        assert_eq!(h.repeat_count, 4);
        assert_eq!(h.message, "Failed password for root from 1.2.3.4 port 22 ssh2");
    }

    #[test]
    fn never_panics_on_odd_input() {
        for line in [
            "",
            "short",
            "Mar 10 10:00:0\u{e9} host cron[1]: x",
            "<999999>xxxxxxxxxxxxxxxxxxxxxxxx",
            "<34>1 2026-03-10T10:00:00Z web",
            "2026-03-10T10:00:00Z",
            "\u{1f525}\u{1f525}\u{1f525}\u{1f525}\u{1f525}\u{1f525}",
        ] {
            assert!(parse_header(line).is_err(), "{line}");
        }
    }
}
