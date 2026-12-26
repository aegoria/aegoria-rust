// a web server does not write which machine it runs on. without a name its requests could not be joined with
// what happened on that machine next

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::core::telemetry_event::TelemetryEvent;

pub struct Hosts {
    configured: Option<String>,
    // the machines each log names. whether it is one or several is all that matters
    named: BTreeMap<PathBuf, BTreeSet<String>>,
}

impl Hosts {
    pub fn new(configured: Option<&str>) -> Self {
        Self { configured: configured.map(String::from), named: BTreeMap::new() }
    }

    pub fn learn(&mut self, path: &Path, events: &[TelemetryEvent]) {
        let known = self.named.entry(path.into()).or_default();
        for name in events.iter().map(|e| &e.hostname).filter(|name| !name.is_empty()) {
            if known.len() < 2 && !known.contains(name) {
                known.insert(name.clone());
            }
        }
    }

    // the one from the settings, or the only one that the logs in the same folder name, or else those in the next
    // folder up. where many machines send their logs to one, it is that one itself
    pub fn of(&self, path: &Path) -> String {
        if let Some(host) = &self.configured {
            return host.clone();
        }
        for folder in path.ancestors().skip(1) {
            let near = self.named.iter().filter(|(log, _)| log.starts_with(folder));
            let names: BTreeSet<&String> = near.flat_map(|(_, names)| names).collect();
            match names.len() {
                0 => continue,
                1 => return names.into_iter().cloned().collect(),
                _ => break,
            }
        }
        this_machine()
    }
}

// short, as syslog writes it
fn this_machine() -> String {
    let linux = std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
    let names = [linux, std::env::var("HOSTNAME").ok(), std::env::var("COMPUTERNAME").ok()];
    let short = |name: String| name.trim().split('.').next().unwrap_or_default().to_string();
    let mut known = names.into_iter().flatten().map(short).filter(|name| !name.is_empty());
    known.next().unwrap_or_else(|| "localhost".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_lines;

    #[test]
    fn a_log_without_a_name_is_from_the_machine_of_the_logs_around_it() {
        let named = |hosts: &[&str]| {
            let lines: Vec<String> =
                hosts.iter().map(|host| format!("Mar 10 10:00:00 {host} cron[1]: done")).collect();
            parse_lines(lines.iter().map(String::as_str), "t")
        };
        let access = Path::new("logs/nginx/access.log");
        let host = |logs: &[(&str, &[&str])]| {
            let mut hosts = Hosts::new(None);
            for (path, names) in logs {
                hosts.learn(Path::new(path), &named(names));
            }
            hosts.of(access)
        };
        assert_eq!(host(&[("logs/syslog", &["web"]), ("logs/auth.log", &["web"])]), "web");
        // the nearest folder decides
        assert_eq!(
            host(&[("logs/syslog", &["db", "web"]), ("logs/nginx/error.log", &["web"])]),
            "web"
        );
        // a server that collects logs has many names in them, and one of its own
        for unclear in
            [host(&[]), host(&[("logs/syslog", &["db", "web"]), ("old/syslog", &["web"])])]
        {
            assert_eq!(unclear, this_machine());
            assert!(!unclear.is_empty());
        }
        let mut hosts = Hosts::new(Some("shop"));
        hosts.learn(Path::new("logs/syslog"), &named(&["web"]));
        assert_eq!(hosts.of(access), "shop");
    }
}
