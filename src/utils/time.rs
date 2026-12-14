use chrono::{DateTime, Datelike, Duration, NaiveDateTime, Utc};

// parse a classic syslog timestamp (e.g. "mar 10 10:00:00"), which carries no year
pub fn parse_syslog_timestamp(raw: &str) -> anyhow::Result<DateTime<Utc>> {
    parse_relative_to(raw, Utc::now())
}

// a december line read in january belongs to last year, not eleven months in the future
fn parse_relative_to(raw: &str, now: DateTime<Utc>) -> anyhow::Result<DateTime<Utc>> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let in_year = |year: i32| {
        NaiveDateTime::parse_from_str(&format!("{year} {normalized}"), "%Y %b %e %H:%M:%S")
            .map(|t| t.and_utc())
    };
    match in_year(now.year()) {
        // one day of slack covers hosts that log in a timezone ahead of utc
        Ok(t) if t <= now + Duration::days(1) => Ok(t),
        // also reached for feb 29 in a non leap year
        _ => Ok(in_year(now.year() - 1)?),
    }
}

// iso 8601, the default on current debian, ubuntu and journald. accepts +0100 and +01:00
pub fn parse_iso_timestamp(raw: &str) -> anyhow::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .or_else(|_| DateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .map(|t| t.with_timezone(&Utc))
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn parses_syslog_timestamp() {
        let dt = parse_syslog_timestamp("Mar 10 10:00:00").unwrap();
        assert_eq!(dt.format("%m-%d %H:%M:%S").to_string(), "03-10 10:00:00");
    }

    #[test]
    fn parses_double_space_day() {
        let dt = parse_syslog_timestamp("Mar  1 09:30:00").unwrap();
        assert_eq!(dt.format("%m-%d %H:%M:%S").to_string(), "03-01 09:30:00");
    }

    #[test]
    fn rejects_invalid_timestamp() {
        assert!(parse_syslog_timestamp("not a timestamp").is_err());
    }

    #[test]
    fn december_lines_read_in_january_are_last_year() {
        let now = Utc.with_ymd_and_hms(2027, 1, 2, 8, 0, 0).unwrap();
        let dt = parse_relative_to("Dec 31 23:59:00", now).unwrap();
        assert_eq!(dt.year(), 2026);
        let dt = parse_relative_to("Jan  2 07:00:00", now).unwrap();
        assert_eq!(dt.year(), 2027);
    }

    #[test]
    fn iso_offsets_are_converted_to_utc() {
        for raw in
            ["2026-12-14T10:00:00.123456+01:00", "2026-12-14T10:00:00+0100", "2026-12-14T09:00:00Z"]
        {
            let dt = parse_iso_timestamp(raw).unwrap();
            assert_eq!(dt.format("%H:%M:%S").to_string(), "09:00:00", "{raw}");
        }
    }
}
