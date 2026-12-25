// access logs of nginx and apache, in the common and the combined format, also with the name of the site
// in front. both servers escape quotes, so a visitor cannot end a field early and make up the rest

use chrono::{DateTime, Utc};

use crate::core::log_source::LogSource;
use crate::core::telemetry_event::{EventType, Outcome, Request, Severity, TelemetryEvent};
use crate::utils::text::address;

// 203.0.113.9 - alice [24/Dec/2026:10:00:00 +0100] "GET /a?b=c HTTP/1.1" 200 512 "referrer" "agent"
struct Entry {
    timestamp: DateTime<Utc>,
    source_ip: String,
    user: String,
    request: Request,
}

// the hostname stays empty, these logs do not say which machine wrote them
pub fn parse_access(line: &str, device_id: &str) -> Option<TelemetryEvent> {
    let entry = read(line)?;
    let request = entry.request;
    let mut event = TelemetryEvent::new(
        device_id.into(),
        String::new(),
        entry.timestamp,
        EventType::WebRequest,
        LogSource::WebServer,
        Severity::Info,
        line.into(),
    );
    event.message = format!("{} {} {}", request.method, request.target, request.status);
    event.source_ip = Some(entry.source_ip);
    event.username = Some(entry.user).filter(|user| !user.is_empty() && user != "-");
    event.protocol = Some("http".into());
    event.outcome = Some(if request.status < 400 { Outcome::Success } else { Outcome::Failure });
    event.request = Some(request);
    Some(event)
}

fn read(line: &str) -> Option<Entry> {
    // a visitor can type brackets into the name they sign in with, so the time is looked for from the right
    let (before, rest) = line.split_at(next_quote(line)?);
    let (who, time) = before.strip_suffix("] ")?.rsplit_once(" [")?;
    let timestamp = DateTime::parse_from_str(time, "%d/%b/%Y:%H:%M:%S %z").ok()?.to_utc();

    let mut words = who.split(' ');
    let (mut ip, mut ident) = (words.next()?, words.next()?);
    if ident != "-" {
        // debian's other_vhosts_access.log starts with the site
        (ip, ident) = (ident, words.next()?);
    }
    let source_ip = address(ip).filter(|_| ident == "-")?;

    let (request, rest) = quoted(rest)?;
    let mut numbers = rest.split_whitespace();
    let status = numbers.next()?.parse().ok()?;
    let size = numbers.next().and_then(|size| size.parse().ok()).unwrap_or(0);
    // missing in the common format, and when a line was cut because it is endless
    let agent = next_quote(rest)
        .and_then(|at| quoted(&rest[at..]))
        .and_then(|(_referrer, rest)| quoted(rest))
        .map_or("", |(agent, _)| agent);

    let (method, target) = split_request(request);
    Some(Entry {
        timestamp,
        source_ip,
        user: words.collect::<Vec<_>>().join(" "),
        request: Request {
            method: method.into(),
            target: decode(target),
            status,
            size,
            agent: String::from_utf8_lossy(&replace(agent.as_bytes(), escaped)).into_owned(),
        },
    })
}

// where the next quote is that was not escaped
fn next_quote(text: &str) -> Option<usize> {
    let mut after_backslash = false;
    text.bytes().position(|b| {
        let found = b == b'"' && !after_backslash;
        after_backslash = b == b'\\' && !after_backslash;
        found
    })
}

// what is between the quotes at the start, and what comes after them
fn quoted(text: &str) -> Option<(&str, &str)> {
    let inside = text.trim_start().strip_prefix('"')?;
    let end = next_quote(inside)?;
    Some((&inside[..end], &inside[end + 1..]))
}

// "GET /path HTTP/1.1". anything can arrive at a web server, what is no request is kept as the target
fn split_request(line: &str) -> (&str, &str) {
    let line = match line.rsplit_once(' ') {
        Some((rest, version)) if version.starts_with("HTTP/") => rest,
        _ => line,
    };
    match line.split_once(' ') {
        Some((method, target))
            if method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
                && !method.is_empty() =>
        {
            (method, target)
        }
        _ => ("", line),
    }
}

// undone twice: %252e is a percent sign and "2e" to a filter that looks once, and a dot to some servers
fn decode(target: &str) -> String {
    let mut text = replace(target.as_bytes(), escaped);
    if let Some(query) = text.iter().position(|b| *b == b'?') {
        text[query..].iter_mut().filter(|b| **b == b'+').for_each(|b| *b = b' ');
    }
    let text = replace(&replace(&text, percent), percent);
    String::from_utf8_lossy(&text).into_owned()
}

fn replace(mut text: &[u8], read: fn(&[u8]) -> Option<(u8, usize)>) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    while let Some(first) = text.first() {
        let (byte, used) = read(text).unwrap_or((*first, 1));
        out.push(byte);
        text = &text[used..];
    }
    out
}

// how the servers write what does not belong in a log
fn escaped(text: &[u8]) -> Option<(u8, usize)> {
    match text {
        [b'\\', b'x', a, b, ..] => Some((hex(*a, *b)?, 4)),
        [b'\\', byte @ (b'"' | b'\\'), ..] => Some((*byte, 2)),
        _ => None,
    }
}

fn percent(text: &[u8]) -> Option<(u8, usize)> {
    match text {
        [b'%', a, b, ..] => Some((hex(*a, *b)?, 3)),
        _ => None,
    }
}

fn hex(high: u8, low: u8) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    u8::try_from(digit(high)? * 16 + digit(low)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> TelemetryEvent {
        parse_access(line, "t").unwrap_or_else(|| panic!("not parsed: {line}"))
    }

    #[test]
    fn reads_the_common_formats() {
        for line in [
            r#"9.9.9.9 - - [10/Mar/2026:11:00:00 +0100] "GET /cart?id=7 HTTP/1.1" 200 512"#,
            r#"9.9.9.9 - - [10/Mar/2026:11:00:00 +0100] "GET /cart?id=7 HTTP/1.1" 200 512 "https://shop.example/" "Mozilla/5.0""#,
            r#"shop.example:443 9.9.9.9 - - [10/Mar/2026:11:00:00 +0100] "GET /cart?id=7 HTTP/2.0" 200 512 "-" "Mozilla/5.0""#,
            r#"9.9.9.9 - - [10/Mar/2026:11:00:00 +0100] "GET /cart?id=7 HTTP/1.1" 200 512 "-" "Mozilla/5.0" "10.0.0.7" 0.004"#,
        ] {
            let event = parse(line);
            assert_eq!(
                event.timestamp.format("%F %T").to_string(),
                "2026-03-10 10:00:00",
                "{line}"
            );
            assert_eq!(event.source_ip.as_deref(), Some("9.9.9.9"), "{line}");
            assert_eq!((event.username, event.severity), (None, Severity::Info), "{line}");
            let request = event.request.unwrap();
            assert_eq!((request.method.as_str(), request.target.as_str()), ("GET", "/cart?id=7"));
            assert_eq!((request.path(), request.status, request.size), ("/cart", 200, 512));
        }
        let ipv6 =
            parse(r#"2001:db8::7 - alice [10/Mar/2026:11:00:00 +0100] "GET / HTTP/1.1" 401 -"#);
        assert_eq!(ipv6.source_ip.as_deref(), Some("2001:db8::7"));
        assert_eq!(ipv6.username.as_deref(), Some("alice"));
        assert_eq!(ipv6.outcome, Some(Outcome::Failure));
    }

    #[test]
    fn a_request_reads_the_way_the_server_understood_it() {
        for (written, meant) in [
            ("/a%20b?q=c+d%2Be", "/a b?q=c d+e"),
            ("/a+b", "/a+b"),
            ("/%252e%252e/x", "/../x"),
            (r"/?q=\x22a\x5Cb", r#"/?q="a\b"#),
            (r#"/?q=\"a\\b"#, r#"/?q="a\b"#),
            ("/100%/%zz%4", "/100%/%zz%4"),
            ("/%ff", "/\u{fffd}"),
        ] {
            let line = format!(
                r#"9.9.9.9 - - [10/Mar/2026:11:00:00 +0100] "GET {written} HTTP/1.1" 200 5 "-" "-""#
            );
            assert_eq!(parse(&line).request.unwrap().target, meant, "{written}");
        }
    }

    #[test]
    fn a_visitor_cannot_make_up_the_rest_of_the_line() {
        // signed in with a name that looks like the end of a line. apache escapes the quotes in it
        let line = r#"6.6.6.6 - x [01/Jan/2020:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 [10/Mar/2026:11:00:00 +0100] "GET /admin HTTP/1.1" 401 9 "-" "-""#;
        let event = parse(line);
        assert_eq!(event.timestamp.format("%F").to_string(), "2026-03-10");
        assert_eq!(event.request.unwrap().status, 401);
        // the same in the address of the page and in the name of the browser
        let line = r#"6.6.6.6 - - [10/Mar/2026:11:00:00 +0100] "GET /\" 200 5 \"-\" \"a HTTP/1.1" 404 9 "\"-\" 200" "b\\" "7.7.7.7""#;
        let request = parse(line).request.unwrap();
        assert_eq!((request.status, request.size, request.agent.as_str()), (404, 9, r"b\"));
    }

    #[test]
    fn whatever_reaches_a_web_server_is_kept() {
        for (sent, target) in [(r"\x16\x03\x01\x02", "\u{16}\u{3}\u{1}\u{2}"), ("-", "-"), ("", "")]
        {
            let line =
                format!(r#"6.6.6.6 - - [10/Mar/2026:11:00:00 +0100] "{sent}" 400 150 "-" "-""#);
            let request = parse(&line).request.unwrap();
            assert_eq!((request.method.as_str(), request.target.as_str()), ("", target));
        }
    }

    #[test]
    fn other_lines_are_left_alone() {
        for line in [
            "",
            "\"",
            "Mar 10 10:00:00 web app[1]: said \"hello\"",
            r#"6.6.6.6 - - [10/Mar/2026:11:00:00 +0100] "GET / HTTP/1.1"#,
            r#"6.6.6.6 - - [10/Mar/2026:11:00:00 +0100] "GET / HTTP/1.1" ok 5"#,
            r#"6.6.6.6 - - [99/Mar/2026:11:00:00 +0100] "GET / HTTP/1.1" 200 5"#,
            r#"<img/src=x> - - [10/Mar/2026:11:00:00 +0100] "GET / HTTP/1.1" 200 5"#,
        ] {
            assert!(parse_access(line, "t").is_none(), "{line}");
        }
    }
}
