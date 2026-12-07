//! The agent's configuration: /etc/godeye/agent.json. Anything not set takes the default below. The key is never in it.

use serde::{Deserialize, Serialize};
use std::fs;

pub const DEFAULT_PATH: &str = "/etc/godeye/agent.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Where GodEye is: https only, unless allow_insecure (labs).
    pub server_url: String,
    pub allow_insecure: bool,
    pub key_file: String,
    pub state_dir: String,
    pub intervals: Intervals,
    pub prometheus: Prometheus,
    pub syslog: Syslog,
    pub openappsec_logs: OpenAppsecLogs,
    pub nginx: Nginx,
    pub health: Toggle,
    pub processes: Processes,
    pub queue: QueueLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Intervals {
    pub prometheus: u64,
    pub health: u64,
    pub heartbeat: u64,
    pub send: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Prometheus {
    pub enabled: bool,
    /// open-appsec's endpoint: port 7465. It listens on IPv6 only (`:::7465`), so `127.0.0.1` is refused: use `localhost`.
    pub url: String,
    /// Seconds to wait for one scrape. open-appsec's service sometimes stalls for several seconds while it gathers its own
    /// numbers, so this is generous, and a miss is tried once more before it counts.
    pub timeout: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Syslog {
    pub enabled: bool,
    /// Loopback only: open-appsec's Log Trigger sends here, nothing is exposed.
    pub host: String,
    pub udp_port: u16,
    pub tcp_port: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenAppsecLogs {
    pub enabled: bool,
    pub paths: Vec<String>,
    pub min_level: String,
    /// "end": only what's written after the agent starts; "beginning": the whole file.
    pub start_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Nginx {
    /// "auto" (when NGINX is found), true or false.
    pub enabled: serde_json::Value,
    pub config_paths: Vec<String>,
    pub access_logs: Vec<String>,
    pub error_logs: Vec<String>,
    pub start_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Toggle {
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Processes {
    pub openappsec: Vec<String>,
    pub nginx: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueLimits {
    pub max_mb: u64,
    pub batch_items: usize,
    pub batch_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server_url: String::new(),
            allow_insecure: false,
            key_file: "/etc/godeye/agent.key".into(),
            state_dir: "/var/lib/godeye-agent".into(),
            intervals: Intervals::default(),
            prometheus: Prometheus::default(),
            syslog: Syslog::default(),
            openappsec_logs: OpenAppsecLogs::default(),
            nginx: Nginx::default(),
            health: Toggle { enabled: true },
            processes: Processes::default(),
            queue: QueueLimits::default(),
        }
    }
}

impl Default for Intervals {
    fn default() -> Self {
        Intervals { prometheus: 15, health: 30, heartbeat: 30, send: 5 }
    }
}

impl Default for Prometheus {
    fn default() -> Self {
        Prometheus { enabled: true, url: "http://localhost:7465/metrics".into(), timeout: 15 }
    }
}

impl Default for Syslog {
    fn default() -> Self {
        Syslog { enabled: true, host: "127.0.0.1".into(), udp_port: 5514, tcp_port: 5514 }
    }
}

impl Default for OpenAppsecLogs {
    fn default() -> Self {
        OpenAppsecLogs {
            enabled: true,
            paths: vec![
                "/var/log/nano_agent/*.log".into(),
                // the HTTP transaction handler runs one instance per worker: .log1 … .log16
                "/var/log/nano_agent/*.log[0-9]".into(),
                "/var/log/nano_agent/*.log[0-9][0-9]".into(),
            ],
            min_level: "info".into(),
            start_at: "end".into(),
        }
    }
}

impl Default for Nginx {
    fn default() -> Self {
        Nginx {
            enabled: serde_json::Value::String("auto".into()),
            config_paths: vec!["/etc/nginx/nginx.conf".into()],
            access_logs: vec![],
            error_logs: vec![],
            start_at: "end".into(),
        }
    }
}

impl Default for Toggle {
    fn default() -> Self {
        Toggle { enabled: true }
    }
}

impl Default for Processes {
    fn default() -> Self {
        Processes {
            openappsec: vec!["cp-nano-agent".into(), "cp-nano-orchestration".into(), "cp-nano-http-transaction-handler".into()],
            nginx: vec!["nginx".into()],
        }
    }
}

impl Default for QueueLimits {
    fn default() -> Self {
        QueueLimits { max_mb: 200, batch_items: 1000, batch_bytes: 4_000_000 }
    }
}

pub fn load(path: &str) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("can't read {}: {}", path, e))?;
    serde_json::from_str(&text).map_err(|e| format!("{} isn't valid: {}", path, e))
}

/// Every problem with a configuration, in one list.
pub fn problems(config: &Config) -> Vec<String> {
    let mut found = Vec::new();
    let url = config.server_url.as_str();
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.len() < 10 {
        found.push("server_url must be GodEye's address, like https://godeye.example.com".into());
    } else if url.starts_with("http://") && !config.allow_insecure {
        found.push("server_url must use https (allow_insecure is for labs only)".into());
    }
    let i = &config.intervals;
    if [i.prometheus, i.health, i.heartbeat, i.send].contains(&0) {
        found.push("intervals must be at least 1 second".into());
    }
    if config.syslog.enabled && !["127.0.0.1", "::1", "localhost"].contains(&config.syslog.host.as_str()) {
        found.push("syslog.host must stay on loopback (127.0.0.1): the listener must never be reachable from outside".into());
    }
    if config.queue.max_mb < 10 {
        found.push("queue.max_mb must be at least 10".into());
    }
    if !["debug", "info", "warning", "error", "critical"].contains(&config.openappsec_logs.min_level.as_str()) {
        found.push("openappsec_logs.min_level is one of debug, info, warning, error, critical".into());
    }
    found
}

impl Config {
    pub fn nginx_wanted(&self) -> Option<bool> {
        match &self.nginx.enabled {
            serde_json::Value::Bool(b) => Some(*b),
            _ => None, // auto
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_configs_take_defaults_and_are_checked() {
        let config: Config = serde_json::from_str(r#"{"server_url": "http://godeye.local", "syslog": {"host": "0.0.0.0"}}"#).unwrap();
        assert_eq!(config.prometheus.url, "http://localhost:7465/metrics");
        assert_eq!(config.syslog.udp_port, 5514);
        let issues = problems(&config);
        assert!(issues.iter().any(|p| p.contains("https")));
        assert!(issues.iter().any(|p| p.contains("loopback")));
    }
}
