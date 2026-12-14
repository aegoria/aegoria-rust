// application configuration, every field can be overridden through the environment
pub struct Config {
    pub syslog_path: String,
    pub authlog_path: String,
    pub api_host: String,
    pub api_port: u16,
    pub max_scan_lines: usize,
    // extra reputation list, see threat_intel/ip_reputation.rs for the format
    pub intel_file: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            syslog_path: "/var/log/syslog".into(),
            authlog_path: "/var/log/auth.log".into(),
            // loopback by default: the engine reads local logs and should not be exposed
            api_host: "127.0.0.1".into(),
            api_port: 3000,
            max_scan_lines: 20_000,
            intel_file: None,
        }
    }
}

impl Config {
    // reads the aegoria_* variables and falls back to the defaults above
    pub fn from_env() -> Self {
        let base = Self::default();
        Self {
            syslog_path: env_string("AEGORIA_SYSLOG_PATH", base.syslog_path),
            authlog_path: env_string("AEGORIA_AUTHLOG_PATH", base.authlog_path),
            api_host: env_string("AEGORIA_HOST", base.api_host),
            api_port: env_parse("AEGORIA_PORT", base.api_port),
            max_scan_lines: env_parse("AEGORIA_MAX_SCAN_LINES", base.max_scan_lines),
            intel_file: Some(env_string("AEGORIA_INTEL_FILE", String::new()))
                .filter(|p| !p.is_empty()),
        }
    }
}

fn env_string(key: &str, fallback: String) -> String {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).unwrap_or(fallback)
}

fn env_parse<T: std::str::FromStr>(key: &str, fallback: T) -> T {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bind_to_loopback() {
        let config = Config::default();
        assert_eq!(config.api_host, "127.0.0.1");
        assert_eq!(config.api_port, 3000);
    }

    #[test]
    fn invalid_numbers_fall_back() {
        assert_eq!(env_parse("AEGORIA_TEST_UNSET_VARIABLE", 42u16), 42);
    }
}
