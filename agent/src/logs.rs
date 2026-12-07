//! Operational log lines (open-appsec's own logs) and NGINX logs, read into what GodEye stores.

use serde_json::{json, Value};

use crate::util;

const CATEGORIES: [(&str, &[&str]); 5] = [
    ("startup", &["start", "initializ", "boot", "loaded successfully"]),
    ("shutdown", &["shutdown", "shutting down", "stopp", "terminat", "exit"]),
    ("policy", &["policy", "practice"]),
    ("configuration", &["config", "settings", "invalid value"]),
    ("connectivity", &["connect", "network", "unreachable", "timed out", "timeout", "fog", "dns"]),
];

pub fn rank(level: &str) -> u8 {
    match level {
        "debug" => 0,
        "warning" => 2,
        "error" => 3,
        "critical" => 4,
        _ => 1,
    }
}

fn level_of(word: &str) -> Option<&'static str> {
    Some(match word.to_lowercase().as_str() {
        "trace" | "debug" => "debug",
        "info" | "notice" => "info",
        "warn" | "warning" => "warning",
        "err" | "error" => "error",
        "crit" | "critical" | "alert" | "emerg" | "fatal" => "critical",
        _ => return None,
    })
}

/// The first ISO 8601 time in a line, as written (a missing zone is taken as UTC).
fn iso_time(line: &str) -> Option<String> {
    let b = line.as_bytes();
    for i in 0..b.len().saturating_sub(18) {
        let s = &line[i..];
        let digits = |r: std::ops::Range<usize>| s.get(r.clone()).is_some_and(|x| x.bytes().all(|c| c.is_ascii_digit()));
        if digits(0..4) && &s[4..5] == "-" && digits(5..7) && &s[7..8] == "-" && digits(8..10)
            && (&s[10..11] == "T" || &s[10..11] == " ") && digits(11..13) && &s[13..14] == ":" && digits(14..16)
            && &s[16..17] == ":" && digits(17..19)
        {
            let mut end = 19;
            let rest = s.as_bytes();
            if rest.get(end) == Some(&b'.') {
                end += 1;
                while rest.get(end).is_some_and(|c| c.is_ascii_digit()) {
                    end += 1;
                }
            }
            let mut zone = "Z".to_string();
            if rest.get(end) == Some(&b'Z') {
                end += 1;
            } else if matches!(rest.get(end), Some(b'+') | Some(b'-')) && s.len() >= end + 5 {
                let z = &s[end..(end + 6).min(s.len())];
                zone = if z.len() == 6 && &z[3..4] == ":" { z.to_string() } else { format!("{}:{}", &z[..3], &z[3..5]) };
                end += if z.len() == 6 && &z[3..4] == ":" { 6 } else { 5 };
            }
            let _ = end;
            let stamp = s[..19].replacen(' ', "T", 1) + &s[19..].chars().take_while(|c| *c == '.' || c.is_ascii_digit()).collect::<String>();
            return Some(stamp + &zone);
        }
    }
    None
}

pub fn line_id(prefix: &str, source: &str, offset: u64, line: &str) -> String {
    format!("{}-{}", prefix, util::sha256_hex(&format!("{}|{}|{}", source, offset, line), 40))
}

/// `{level, category, message, occurred_at, component, source}` for one of open-appsec's own log lines.
/// open-appsec's own log lines are JSON (`eventName`, `eventLogLevel`/`eventSeverity`, `eventTime` in UTC without a zone,
/// `eventSource.serviceName`, details in `eventData`).
fn openappsec_json(line: &str, source: &str, component: &str) -> Option<Value> {
    let text = line.trim();
    if !text.starts_with('{') {
        return None;
    }
    let Value::Object(map) = serde_json::from_str::<Value>(text).ok()? else { return None };
    let name = map.get("eventName")?.as_str()?.to_string();
    let text_of = |key: &str| map.get(key).and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
    let level = level_of(&text_of("eventLogLevel"))
        .or_else(|| match text_of("eventSeverity").as_str() {
            "critical" => Some("critical"),
            "high" => Some("error"),
            "medium" => Some("warning"),
            _ => None,
        })
        .unwrap_or("info");
    let occurred_at = map
        .get("eventTime")
        .and_then(|v| v.as_str())
        .map(|t| if t.ends_with('Z') || t.contains('+') { t.to_string() } else { format!("{}Z", t) })
        .unwrap_or_else(util::now_rfc3339);
    let service = map.get("eventSource").and_then(|s| s.get("serviceName")).and_then(|v| v.as_str());
    let lowered = name.to_lowercase();
    let category = CATEGORIES.iter().find(|(_, words)| words.iter().any(|w| lowered.contains(w))).map(|(n, _)| *n).unwrap_or("other");
    Some(json!({
        "level": level,
        "category": category,
        "message": name,
        "occurred_at": occurred_at,
        "component": service.unwrap_or(component),
        "source": source,
        "attributes": {
            "eventData": map.get("eventData"),
            "eventTags": map.get("eventTags"),
            "severity": map.get("eventSeverity"),
            "priority": map.get("eventPriority"),
            "level": map.get("eventLevel"),
            "audience": map.get("eventAudience"),
            "agentId": map.get("eventSource").and_then(|s| s.get("agentId")),
            "service": service,
        },
    }))
}

pub fn operational(line: &str, source: &str, component: &str) -> Value {
    if let Some(parsed) = openappsec_json(line, source, component) {
        return parsed;
    }
    let level = line
        .split(|c: char| !c.is_ascii_alphabetic())
        .find_map(|word| if word.len() >= 3 && word.chars().all(|c| c.is_ascii_uppercase()) { level_of(word) } else { None })
        .or_else(|| line.split(|c: char| !c.is_ascii_alphabetic()).find_map(level_of))
        .unwrap_or("info");
    let lowered = line.to_lowercase();
    let mut category = CATEGORIES.iter().find(|(_, words)| words.iter().any(|w| lowered.contains(w))).map(|(n, _)| *n).unwrap_or("other");
    if category == "other" && rank(level) >= 3 {
        category = "runtime";
    }
    json!({
        "level": level,
        "category": category,
        "message": line.trim().chars().take(50_000).collect::<String>(),
        "occurred_at": iso_time(line).unwrap_or_else(util::now_rfc3339),
        "component": component,
        "source": source,
    })
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// `01/Dec/2026:10:00:00 +0000` → `2026-12-01T10:00:00+00:00`
fn nginx_time(text: &str) -> Option<String> {
    let (stamp, zone) = text.split_once(' ')?;
    let mut parts = stamp.splitn(3, '/');
    let (day, month, rest) = (parts.next()?, parts.next()?, parts.next()?);
    let (year, clock) = rest.split_once(':')?;
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    let zone = if zone.len() == 5 { format!("{}:{}", &zone[..3], &zone[3..]) } else { "Z".into() };
    Some(format!("{}-{:02}-{}T{}{}", year, month, day, clock, zone))
}

/// NGINX's "combined" access format, and the common `rt=`/upstream fields after it when present.
pub fn nginx_access(line: &str) -> Option<Value> {
    let line = line.trim();
    let (remote, rest) = line.split_once(' ')?;
    let open = rest.find('[')?;
    let close = rest[open..].find(']')? + open;
    let time = nginx_time(&rest[open + 1..close]);
    let after = &rest[close + 1..];
    let q1 = after.find('"')?;
    let q2 = after[q1 + 1..].find('"')? + q1 + 1;
    let mut request = after[q1 + 1..q2].split_whitespace();
    let method = request.next()?.to_string();
    let path = request.next().unwrap_or("").chars().take(8000).collect::<String>();
    let mut tail = after[q2 + 1..].split_whitespace();
    let status: i64 = tail.next()?.parse().ok()?;
    let bytes = tail.next().and_then(|b| b.parse::<i64>().ok());
    let quoted: Vec<&str> = after[q2 + 1..].split('"').skip(1).step_by(2).collect();
    let user_agent = quoted.get(1).map(|s| s.to_string());
    let extra = after[q2 + 1..].rsplit('"').next().unwrap_or("");
    let mut request_time = None;
    let mut upstream_status = None;
    let mut upstream_time = None;
    for token in extra.split_whitespace() {
        if let Some(v) = token.strip_prefix("rt=").or_else(|| token.strip_prefix("request_time=")) {
            request_time = v.parse::<f64>().ok();
        } else if let Some(v) = token.strip_prefix("us=").or_else(|| token.strip_prefix("upstream_status=")) {
            upstream_status = Some(v.trim_matches('"').to_string());
        } else if let Some(v) = token.strip_prefix("urt=").or_else(|| token.strip_prefix("upstream_response_time=")) {
            upstream_time = Some(v.trim_matches('"').to_string());
        } else if request_time.is_none() && token.parse::<f64>().is_ok() && token.contains('.') {
            request_time = token.parse::<f64>().ok();
        }
    }
    Some(json!({
        "occurred_at": time.unwrap_or_else(util::now_rfc3339),
        "remote_addr": remote,
        "method": method,
        "path": path,
        "status": status,
        "bytes_sent": bytes,
        "request_time": request_time,
        "upstream_status": upstream_status,
        "upstream_response_time": upstream_time,
        "user_agent": user_agent,
    }))
}

/// `2026/12/01 10:00:01 [error] 123#0: message`
pub fn nginx_error(line: &str) -> Option<Value> {
    let line = line.trim();
    if line.len() < 21 || &line[4..5] != "/" || &line[10..11] != " " {
        return None;
    }
    let open = line.find('[')?;
    let close = line[open..].find(']')? + open;
    let level = &line[open + 1..close];
    Some(json!({
        "occurred_at": format!("{}T{}Z", line[..10].replace('/', "-"), &line[11..19]),
        "level": level_of(level).unwrap_or(level),
        "message": line[close + 1..].trim().chars().take(50_000).collect::<String>(),
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn open_appsec_json_lines() {
        let line = r#"{"eventTime": "2026-12-01T08:00:17.112","eventName": "Agent's policy has been updated","eventSeverity": "Info","eventLogLevel": "info","eventSource": {"serviceName": "Orchestration"},"eventData": {"policyVersion": "1cd7"}}"#;
        let parsed = operational(line, "/var/log/nano_agent/cp-nano-orchestration.log", "cp-nano-orchestration");
        assert_eq!(parsed["message"], "Agent's policy has been updated");
        assert_eq!(parsed["occurred_at"], "2026-12-01T08:00:17.112Z");
        assert_eq!(parsed["component"], "Orchestration");
        assert_eq!(parsed["category"], "policy");
        assert_eq!(parsed["attributes"]["eventData"]["policyVersion"], "1cd7");
        assert_eq!(parsed["attributes"]["service"], "Orchestration");
    }

    use super::*;

    #[test]
    fn operational_lines() {
        let line = "2026-12-01T10:00:00Z ERROR cp-nano-orchestration: Failed to load policy from /etc/cp/conf/local_policy.yaml";
        let parsed = operational(line, "/var/log/nano_agent/cp-nano-orchestration.log", "cp-nano-orchestration");
        assert_eq!(parsed["level"], "error");
        assert_eq!(parsed["category"], "policy");
        assert_eq!(parsed["occurred_at"], "2026-12-01T10:00:00Z");
        assert!(rank("debug") < rank("info") && rank("error") > rank("info"));
    }

    #[test]
    fn nginx_lines() {
        let access = nginx_access(r#"203.0.113.5 - - [01/Dec/2026:10:00:00 +0000] "GET /shop?q=1 HTTP/1.1" 502 157 "-" "curl/8" rt=0.31 us=502"#).unwrap();
        assert_eq!(access["status"], 502);
        assert_eq!(access["path"], "/shop?q=1");
        assert_eq!(access["user_agent"], "curl/8");
        assert_eq!(access["occurred_at"], "2026-12-01T10:00:00+00:00");
        assert_eq!(access["request_time"], 0.31);
        assert_eq!(access["upstream_status"], "502");
        let error = nginx_error("2026/12/01 10:00:01 [error] 123#0: *4 upstream timed out (110: Connection timed out)").unwrap();
        assert_eq!(error["level"], "error");
        assert_eq!(error["occurred_at"], "2026-12-01T10:00:01Z");
        assert!(error["message"].as_str().unwrap().contains("upstream timed out"));
    }
}
