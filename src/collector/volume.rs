// how much a log brings in, so that somebody can see which one floods the others

use std::cmp::Reverse;
use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::core::telemetry_event::TelemetryEvent;

// a folder can hold thousands of files, and the quiet ones flood nobody
const MAX_LOGS: usize = 100;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Volume {
    pub path: String,
    // what was read. of a log that is followed, in its last day
    pub lines: usize,
    pub events: usize,
    // on the last day of the log, or what a day would bring when it does not go back that far
    pub events_per_day: u64,
}

impl Volume {
    pub fn of(path: &Path, lines: usize, events: &[TelemetryEvent]) -> Self {
        let times = || events.iter().map(|event| event.timestamp);
        let oldest = times().min().unwrap_or_default();
        let newest = times().max().unwrap_or_default();
        let recent = times().filter(|time| newest - *time <= TimeDelta::days(1)).count();
        Self {
            path: path.display().to_string(),
            lines,
            events: events.len(),
            events_per_day: per_day(recent, newest - oldest),
        }
    }
}

// an hour at least, or two lines within a second would be thousands a day
fn per_day(events: usize, time: TimeDelta) -> u64 {
    let day = TimeDelta::days(1);
    let time = time.clamp(TimeDelta::hours(1), day);
    events as u64 * day.num_seconds() as u64 / time.num_seconds() as u64
}

pub fn busiest(mut volumes: Vec<Volume>) -> Vec<Volume> {
    volumes.sort_by_key(|volume| Reverse((volume.events_per_day, volume.lines)));
    volumes.truncate(MAX_LOGS);
    volumes
}

// the last day of a log that is followed, counted by the hour. a flood that is over is forgotten, a new one shows
pub struct Meter {
    since: DateTime<Utc>,
    hours: Vec<Hour>,
}

struct Hour {
    since: DateTime<Utc>,
    lines: usize,
    events: usize,
}

impl Meter {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self { since: now, hours: Vec::new() }
    }

    pub fn count(&mut self, now: DateTime<Utc>, lines: usize, events: usize) {
        self.hours.retain(|hour| now - hour.since <= TimeDelta::days(1));
        match self.hours.last_mut().filter(|hour| now - hour.since < TimeDelta::hours(1)) {
            Some(hour) => {
                hour.lines += lines;
                hour.events += events;
            }
            None => self.hours.push(Hour { since: now, lines, events }),
        }
    }

    pub fn volume(&self, path: &Path, now: DateTime<Utc>) -> Volume {
        let recent = || self.hours.iter().filter(|hour| now - hour.since <= TimeDelta::days(1));
        let events = recent().map(|hour| hour.events).sum();
        Volume {
            path: path.display().to_string(),
            lines: recent().map(|hour| hour.lines).sum(),
            events,
            events_per_day: per_day(events, now - self.since),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_lines;

    fn volume(times: &[&str]) -> Volume {
        let lines: Vec<String> =
            times.iter().map(|t| format!("2026-03-{t}Z web cron[1]: x")).collect();
        let events = parse_lines(lines.iter().map(String::as_str), "t");
        Volume::of(Path::new("syslog"), lines.len(), &events)
    }

    #[test]
    fn a_day_is_worked_out_from_what_is_there() {
        assert_eq!(volume(&[]).events_per_day, 0);
        // within an hour, over half a day, and over months with little on the last day
        assert_eq!(volume(&["10T10:00:00", "10T10:00:01"]).events_per_day, 48);
        assert_eq!(volume(&["10T10:00:00", "10T12:00:00", "10T22:00:00"]).events_per_day, 6);
        let old =
            volume(&["01T10:00:00", "02T10:00:00", "03T10:00:00", "20T09:00:00", "20T10:00:00"]);
        assert_eq!((old.lines, old.events, old.events_per_day), (5, 5, 2));
    }

    #[test]
    fn a_followed_log_shows_its_last_day() {
        let start = DateTime::from_timestamp(1_773_136_800, 0).unwrap();
        let at = |hours| start + TimeDelta::hours(hours);
        let path = Path::new("audit.log");
        let mut meter = Meter::new(start);
        assert_eq!(meter.volume(path, start).events_per_day, 0);
        // six lines for every program that was started
        meter.count(at(0), 600, 100);
        assert_eq!(meter.volume(path, at(6)).events_per_day, 400);
        // the flood is over, and then there is a new one
        for hour in 1..=48 {
            meter.count(at(hour), 6, 1);
        }
        let quiet = meter.volume(path, at(48));
        assert_eq!((quiet.lines, quiet.events, quiet.events_per_day), (150, 25, 25));
        meter.count(at(49), 6_000, 1_000);
        assert_eq!(meter.volume(path, at(49)).events, 1_024);
        // nothing came for a day
        assert_eq!(meter.volume(path, at(80)).lines, 0);
        assert!(meter.hours.len() <= 25);
    }

    #[test]
    fn the_busiest_come_first() {
        let logs = (0..200).map(|n| Volume { events_per_day: n, ..volume(&[]) }).collect();
        let busiest = busiest(logs);
        assert_eq!((busiest.len(), busiest[0].events_per_day), (MAX_LOGS, 199));
    }
}
