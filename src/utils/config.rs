use std::path::Path;
use std::str::FromStr;

use anyhow::bail;

// a shorter one can be guessed by trying
const MIN_TOKEN: usize = 16;

// application configuration, every field can be overridden through the environment
pub struct Config {
    pub syslog_path: String,
    pub authlog_path: String,
    // more files, such as the access log of a web server
    pub extra_logs: Vec<String>,
    // the machine the logs are from, for the ones that do not say it
    pub log_host: Option<String>,
    pub api_host: String,
    pub api_port: u16,
    pub max_scan_lines: usize,
    // extra reputation list, see threat_intel/ip_reputation.rs for the format
    pub intel_file: Option<String>,
    // what every request but /health has to carry, shared with the other services
    pub service_token: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            syslog_path: "/var/log/syslog".into(),
            authlog_path: "/var/log/auth.log".into(),
            extra_logs: Vec::new(),
            log_host: None,
            // the engine reads local logs, so by default it is only there for this machine
            api_host: "127.0.0.1".into(),
            api_port: 3000,
            max_scan_lines: 20_000,
            intel_file: None,
            service_token: None,
        }
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::read(|key| std::env::var(key).ok())
    }

    pub fn logs(&self) -> Vec<&Path> {
        let paths = [&self.syslog_path, &self.authlog_path].into_iter().chain(&self.extra_logs);
        paths.map(Path::new).collect()
    }

    // empty settings count as missing. ones that make no sense are an error: whoever set them would
    // otherwise only find out from what the engine does
    fn read(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let get = |key: &str| get(key).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let base = Self::default();
        let service_token = get("AEGORIA_SERVICE_TOKEN");
        if service_token.as_ref().is_some_and(|token| token.len() < MIN_TOKEN) {
            bail!("AEGORIA_SERVICE_TOKEN is too short, it needs at least {MIN_TOKEN} characters");
        }
        Ok(Self {
            syslog_path: get("AEGORIA_SYSLOG_PATH").unwrap_or(base.syslog_path),
            authlog_path: get("AEGORIA_AUTHLOG_PATH").unwrap_or(base.authlog_path),
            extra_logs: get("AEGORIA_EXTRA_LOGS")
                .iter()
                .flat_map(|list| list.split(','))
                .map(|path| path.trim().to_string())
                .filter(|path| !path.is_empty())
                .collect(),
            log_host: get("AEGORIA_LOG_HOST"),
            api_host: get("AEGORIA_HOST").unwrap_or(base.api_host),
            api_port: number("AEGORIA_PORT", get("AEGORIA_PORT"), base.api_port)?,
            max_scan_lines: number(
                "AEGORIA_MAX_SCAN_LINES",
                get("AEGORIA_MAX_SCAN_LINES"),
                base.max_scan_lines,
            )?,
            intel_file: get("AEGORIA_INTEL_FILE"),
            service_token,
        })
    }
}

fn number<T: FromStr>(key: &str, value: Option<String>, fallback: T) -> anyhow::Result<T> {
    match value {
        None => Ok(fallback),
        Some(text) => match text.parse() {
            Ok(number) => Ok(number),
            Err(_) => bail!("{key} is \"{text}\", which is not a number it can use"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(settings: &[(&str, &str)]) -> anyhow::Result<Config> {
        Config::read(|key| {
            settings.iter().find(|(name, _)| *name == key).map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn nothing_set_means_this_machine_only() {
        let config = read(&[("AEGORIA_PORT", " "), ("AEGORIA_SERVICE_TOKEN", "")]).unwrap();
        assert_eq!((config.api_host.as_str(), config.api_port), ("127.0.0.1", 3000));
        assert!(config.service_token.is_none() && config.intel_file.is_none());
    }

    #[test]
    fn extra_logs_are_a_list() {
        let config =
            read(&[("AEGORIA_EXTRA_LOGS", " /var/log/nginx/access.log,, /b c.log ,")]).unwrap();
        let logs: Vec<_> = config.logs().iter().map(|p| p.display().to_string()).collect();
        assert_eq!(
            logs,
            ["/var/log/syslog", "/var/log/auth.log", "/var/log/nginx/access.log", "/b c.log"]
        );
        assert!(read(&[]).unwrap().extra_logs.is_empty());
    }

    #[test]
    fn mistakes_are_named() {
        for (key, value) in [
            ("AEGORIA_PORT", "300O"),
            ("AEGORIA_PORT", "70000"),
            ("AEGORIA_MAX_SCAN_LINES", "all"),
            ("AEGORIA_SERVICE_TOKEN", "secret"),
        ] {
            let error = read(&[(key, value)]).err().expect(value).to_string();
            assert!(error.contains(key), "{error}");
        }
    }
}
