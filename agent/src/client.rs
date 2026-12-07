//! Talking to GodEye: outbound HTTPS only (rustls, no system TLS library), the agent's key as a Bearer token, JSON both ways.
//! A network failure comes back as status 0, so callers decide alike on every failure.

use serde_json::{json, Value};
use std::time::Duration;

pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn message(&self) -> String {
        let text = self.body.get("message").or_else(|| self.body.get("error")).and_then(|v| v.as_str()).unwrap_or("");
        text.chars().take(300).collect()
    }
}

pub struct Client {
    base: String,
    key: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(server_url: &str, key: &str) -> Client {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .user_agent(&format!("godeye-agent/{}", env!("CARGO_PKG_VERSION")))
            .build();
        Client { base: server_url.trim_end_matches('/').to_string(), key: key.to_string(), agent }
    }

    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Answer {
        let request = self
            .agent
            .request(method, &format!("{}{}", self.base, path))
            .set("Authorization", &format!("Bearer {}", self.key))
            .set("Accept", "application/json");
        let result = match body {
            Some(b) => request.send_json(b),
            None => request.call(),
        };
        match result {
            Ok(response) => {
                let status = response.status();
                Answer { status, body: response.into_json().unwrap_or(Value::Null) }
            }
            Err(ureq::Error::Status(status, response)) => {
                let body = response.into_json().unwrap_or_else(|_| json!({}));
                Answer { status, body }
            }
            Err(error) => Answer { status: 0, body: json!({"error": "unreachable", "message": error.to_string()}) },
        }
    }

    pub fn me(&self) -> Answer {
        self.call("GET", "/api/v1/agent/me", None)
    }

    pub fn heartbeat(&self, body: &Value) -> Answer {
        self.call("POST", "/api/v1/agent/heartbeat", Some(body))
    }

    pub fn telemetry(&self, batch: &Value) -> Answer {
        self.call("POST", "/api/v1/agent/telemetry", Some(batch))
    }
}

/// A plain local GET (open-appsec's Prometheus endpoint): the body, or why not.
pub fn fetch_text(url: &str, timeout_secs: u64) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(timeout_secs.max(1))).build();
    agent
        .get(url)
        .set("Accept", "text/plain;version=0.0.4")
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
}
