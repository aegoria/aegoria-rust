use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, bail};
use walkdir::WalkDir;

use aegoria_rust::collector::volume::{Volume, busiest};
use aegoria_rust::collector::{read_stdin, read_tail};
use aegoria_rust::engine;
use aegoria_rust::reports::report_builder::SecurityReport;
use aegoria_rust::threat_intel::intel_engine::IntelEngine;
use aegoria_rust::utils::config::Config;

const HELP: &str = "\
aegoria telemetry engine

usage:
  aegoria-rust                     start the api
  aegoria-rust demo [--summary]    analyze the bundled sample logs
  aegoria-rust scan <path>... [--summary] [--year 2014] [--host web-01]
                                   analyze log files, or every file in a folder. - reads what another
                                   program writes: journalctl -o json | aegoria-rust scan - --summary
                                   --year puts an old log that has no years in the right one.
                                   --host is the machine of logs that name none, such as those of a web server
  aegoria-rust --help | --version

the report is printed as json. --summary prints a readable overview instead.
settings are read from AEGORIA_* environment variables, see the readme.";

// true when a command ran and the api should not start
pub fn run() -> anyhow::Result<bool> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let summary = args.iter().any(|a| a == "--summary");
    args.retain(|a| a != "--summary");
    let year = match option(&mut args, "--year")? {
        Some(year) => match year.parse() {
            Ok(year) if (1970..=9999).contains(&year) => Some(year),
            _ => bail!("--year needs a year, such as --year 2014"),
        },
        None => None,
    };
    let options = Options { summary, year, host: option(&mut args, "--host")? };

    let Some((command, rest)) = args.split_first() else {
        if summary {
            bail!("--summary needs a command\n\n{HELP}");
        }
        return Ok(false);
    };
    match command.as_str() {
        "serve" if rest.is_empty() => return Ok(false),
        "help" | "-h" | "--help" => println!("{HELP}"),
        "-V" | "--version" => println!("aegoria-rust {}", env!("CARGO_PKG_VERSION")),
        "demo" if rest.is_empty() => print_report(&[demo_logs()?], &options)?,
        "scan" if !rest.is_empty() => {
            print_report(&rest.iter().map(PathBuf::from).collect::<Vec<_>>(), &options)?
        }
        // a bare path keeps working as a shorthand for scan
        path if rest.is_empty() && Path::new(path).exists() => {
            print_report(&[path.into()], &options)?
        }
        other => bail!("unknown command or missing file: {other}\n\n{HELP}"),
    }
    Ok(true)
}

struct Options {
    summary: bool,
    year: Option<i32>,
    host: Option<String>,
}

// takes "--name value" out of the arguments
fn option(args: &mut Vec<String>, name: &str) -> anyhow::Result<Option<String>> {
    let Some(at) = args.iter().position(|a| a == name) else { return Ok(None) };
    if at + 1 == args.len() || args[at + 1].starts_with("--") {
        bail!("{name} needs a value");
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

// ./testdata first, then the crate root, so the demo runs from anywhere
fn demo_logs() -> anyhow::Result<PathBuf> {
    [PathBuf::from("testdata"), Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")]
        .into_iter()
        .find(|p| p.is_dir())
        .context("testdata folder not found")
}

fn print_report(paths: &[PathBuf], options: &Options) -> anyhow::Result<()> {
    let started = Instant::now();
    let (mut sources, mut logs) = (Vec::new(), Vec::new());
    let mut read = |path: PathBuf, lines: Vec<String>| {
        let mut events = engine::parse_lines(lines.iter().map(String::as_str), "cli-scan");
        if let Some(year) = options.year {
            engine::set_year(&mut events, year);
        }
        logs.push(Volume::of(&path, lines.len(), &events));
        sources.push((path, events));
    };
    for path in paths {
        if path.as_os_str() == "-" {
            read(path.clone(), read_stdin()?);
            continue;
        }
        if !path.exists() {
            bail!("no such file or folder: {}", path.display());
        }
        for entry in WalkDir::new(path).sort_by_file_name().into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            match read_tail(entry.path(), 0) {
                Ok(lines) => read(entry.into_path(), lines),
                Err(e) => eprintln!("skipped: {e:#}"),
            }
        }
    }
    let files = sources.len();
    let config = Config::from_env()?;
    let intel = IntelEngine::with_list(config.intel_file.as_deref().map(Path::new))?;
    let host = options.host.as_deref().or(config.log_host.as_deref());
    let mut events = engine::merge(sources, host);
    let mut report = engine::analyze(&mut events, &intel, started);
    report.logs = busiest(logs);

    if options.summary {
        print_summary(&report);
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    eprintln!(
        "{files} files, {} events, {} incidents, risk {} in {:?}",
        report.events_processed,
        report.incidents.len(),
        report.risk_score,
        started.elapsed()
    );
    for log in report.logs.iter().take(3) {
        let Volume { path, lines, events_per_day, .. } = log;
        eprintln!("about {events_per_day} events a day from {path} ({lines} lines read)");
    }
    Ok(())
}

fn print_summary(report: &SecurityReport) {
    let level = format!("{:?}", report.risk_level).to_lowercase();
    println!("risk {}/100 ({level}), {} events\n", report.risk_score, report.events_processed);
    if report.incidents.is_empty() {
        println!("no incidents found");
    }
    if report.findings_left_out > 0 {
        println!("{} less severe findings are not shown\n", report.findings_left_out);
    }
    let findings: HashMap<&str, _> = report.findings.iter().map(|f| (f.id.as_str(), f)).collect();
    for incident in &report.incidents {
        let severity = format!("{:?}", incident.severity).to_lowercase();
        println!("[{severity}] {} (score {})", incident.title, incident.score);
        println!(
            "  {} to {} utc",
            incident.first_seen.format("%b %d %H:%M"),
            incident.last_seen.format("%H:%M")
        );
        println!("  stages: {}", incident.tactics.join(" > "));
        for finding in incident.finding_ids.iter().filter_map(|id| findings.get(id.as_str())) {
            println!(
                "  - {} {} ({})",
                finding.first_seen.format("%H:%M:%S"),
                finding.title,
                finding.technique
            );
        }
        if let Some(advice) = incident.recommendations.first() {
            println!("  next: {advice}");
        }
        println!();
    }
}
