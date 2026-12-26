// attackers write part of every log. nothing in a line may stop the engine or act on whoever reads it

use std::io::Write;
use std::time::Instant;

use aegoria_rust::collector::{MAX_LINE, read_tail};
use aegoria_rust::engine;
use aegoria_rust::reports::report_builder::SecurityReport;
use aegoria_rust::streaming::log_watcher::LogTail;
use aegoria_rust::threat_intel::intel_engine::IntelEngine;

fn report(lines: &[&str]) -> SecurityReport {
    let mut events = engine::parse_lines(lines.iter().copied(), "test");
    engine::analyze(&mut events, &IntelEngine::new(), Instant::now())
}

#[test]
fn huge_repeat_counts_do_not_hide_a_brute_force() {
    // anyone with a shell can write this with logger. two of them added up to almost nothing
    let folded = |n: u32| {
        format!(
            "Mar 10 10:00:00 web sshd[5]: message repeated {n} times: [ Failed password for root from 9.9.9.9 port 22 ssh2]"
        )
    };
    let (half, rest) = (folded(u32::MAX), folded(5));
    let report = report(&[&half, &rest]);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule, "brute_force");
    // where the database stops counting
    assert_eq!(report.findings[0].count, i32::MAX as u32);
    assert_eq!(report.incidents[0].event_count, i32::MAX as u32);
}

#[test]
fn terminal_and_text_direction_codes_are_replaced() {
    let line = "Mar 10 10:00:00 web sshd[5]: Failed password for \u{1b}]0;owned\u{7}\u{1b}[2J\u{202e}toor from 9.9.9.9 port 22 ssh2";
    let report = report(&[line; 6]);
    let text = serde_json::to_string(&report).unwrap();
    for hidden in ["\\u001b", "\\u0007", "\u{202e}", "\u{9b}"] {
        assert!(!text.contains(hidden), "{hidden:?} is still in the report");
    }
    assert!(report.findings[0].description.contains("toor"));
}

#[test]
fn a_line_without_an_end_does_not_fill_the_memory() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let endless = vec![b'a'; MAX_LINE * 3];
    file.write_all(b"first\n").unwrap();
    let mut tail = LogTail::from_end(file.path());
    file.write_all(&endless).unwrap();
    file.write_all(b"\nlast\n").unwrap();

    for lines in [read_tail(file.path(), 0).unwrap()[1..].to_vec(), tail.read_new()] {
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE);
        assert_eq!(lines[1], "last");
    }
}

#[test]
fn odd_lines_never_panic() {
    let pieces = [
        "",
        " ",
        "\0",
        "Mar 10 10:00:00",
        "2026-03-10T10:00:00Z",
        "host",
        "sshd[",
        "sshd[99999999999]:",
        "sudo:",
        "su:",
        "COMMAND=",
        "USER=",
        " : ",
        "message repeated 0 times: [",
        "]",
        "Failed password for ",
        " from ",
        "Accepted password for",
        "(root) CMD (",
        "SRC= DPT=99999999",
        "\u{1f525}",
        "\u{e9}",
        "<34>1 ",
        "[a@1 b=\"]\"]",
        "\\",
        "9.9.9.9 - - [10/Mar/2026:10:00:00 +0000] \"GET /?cmd=",
        ";id %0a%2",
        " HTTP/1.1\" 200 5",
        "type=EXECVE msg=audit(1773136800.1:1): argc=9 a0=",
        "{\"__REALTIME_TIMESTAMP\":\"1\",\"MESSAGE\":\"",
    ];
    // every ordered choice of three pieces, joined in two ways
    for a in pieces {
        let lines: Vec<String> = pieces
            .iter()
            .flat_map(|b| pieces.iter().map(move |c| (b, c)))
            .flat_map(|(b, c)| [format!("{a} {b} {c}"), format!("Mar 10 10:00:00 web {a}{b}{c}")])
            .collect();
        report(&lines.iter().map(String::as_str).collect::<Vec<_>>());
    }
}

#[test]
fn a_flood_of_made_up_names_stays_quick_and_small() {
    let stamp = |i: usize| format!("Mar 10 10:{:02}:{:02}", i / 600 % 60, i / 10 % 60);
    let attack = (0..8).map(|i| {
        format!("{} web sshd[{i}]: Failed password for root from 9.9.9.9 port 1 ssh2", stamp(i))
    });
    let login = "Mar 10 10:00:05 web sshd[9]: Accepted password for root from 9.9.9.9 port 1 ssh2"
        .to_string();
    let flood = (0..20_000).map(|i| format!("{} web sudo: x{i} : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", stamp(i)));
    let lines: Vec<String> = attack.chain([login]).chain(flood).collect();

    let started = Instant::now();
    let report = report(&lines.iter().map(String::as_str).collect::<Vec<_>>());
    // when every pair of findings was compared, this took over a minute in a debug build
    assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
    assert!(report.findings.len() <= 2_000);
    assert_eq!(report.findings_left_out, 18_002);
    assert!(report.findings.iter().any(|f| f.rule == "login_after_brute_force"));
}

#[test]
fn a_flood_of_strange_requests_and_commands_stays_quick_and_small() {
    let lines: Vec<String> = (0..20_000)
        .flat_map(|i| {
            let ip = format!("9.9.{}.{}", i / 256, i % 256);
            let stamp = format!("msg=audit(1773136800.{}:{i}):", i / 100);
            [
                format!(r#"{ip} - - [10/Mar/2026:10:00:00 +0000] "GET /{i}?cmd=id HTTP/1.1" 200 {i} "-" "-""#),
                format!("node=web type=SYSCALL {stamp} uid=33"),
                format!("node=web type=EXECVE {stamp} argc=1 a0=\"id\""),
                format!("node=web type=CWD {stamp}"),
            ]
        })
        .collect();
    let started = Instant::now();
    let report = report(&lines.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
    assert!(report.findings.len() <= 2_000 && report.findings_left_out > 0);
}

#[test]
fn a_report_stays_below_what_the_dashboard_accepts() {
    // quotes take twice their size in json
    let quotes = "\"".repeat(1_100);
    let lines: Vec<String> = (0..6_000)
        .map(|i| {
            format!("Mar 10 10:{:02}:{:02} web sudo: x{i} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/etc/shadow {quotes}", i / 60 % 60, i % 60)
        })
        .collect();
    let report = report(&lines.iter().map(String::as_str).collect::<Vec<_>>());
    let size = serde_json::to_vec(&report).unwrap().len() / 1024 / 1024;
    assert!((15..24).contains(&size), "{size} mb");
}
