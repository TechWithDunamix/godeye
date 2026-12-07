//! open-appsec's security events, in the three shapes its Log Triggers really produce (checked against open-appsec 1.1.36):
//!
//! - syslog over UDP, one message per datagram: `<133>1 <time> <host> HTTPTransactionHandler - 1 - title='Web Request'
//!   agentId="…" eventReferenceId="…" securityAction="Prevent" …` — the docs show `key='value'`; real values are
//!   double-quoted with backslash escapes (`\=`, `\]`), only `title` is single-quoted.
//! - CEF, also over UDP whatever `proto` says: `CEF:0|Check Point|HTTPTransactionHandler||Event Driven|Web Request|High|
//!   eventTime=… agentId="…" …` — the same double-quoted pairs after the header.
//! - JSON lines in /var/log/nano_agent/*.log* (the trigger's `logToAgent`), with the event's fields nested in `eventData`
//!   and `eventSource`.
//!
//! All three copies of an event carry the same `eventReferenceId`, so GodEye stores it once.

use serde_json::{json, Map, Value};

use crate::util;

/// Fields only a security event carries (by their lowercase names in open-appsec's Events/Logs Schema).
const MARKERS: [&str; 5] = ["eventreferenceid", "securityaction", "waapincidenttype", "practicetype", "matchreason"];

fn unescape(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

/// `key=value` pairs where a value is `'…'`, `"…"` (backslash escapes) or bare up to the next ` key=` (CEF). A key starts
/// at the beginning or after a space; an escaped `\=` is never a separator.
pub fn pairs(text: &str) -> Map<String, Value> {
    let bytes = text.as_bytes();
    let mut keys: Vec<(usize, usize)> = Vec::new(); // (key start, '=' index)
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'=' && i > 0 && bytes[i - 1] != b'\\' {
            let mut start = i;
            while start > 0 && is_key_byte(bytes[start - 1]) {
                start -= 1;
            }
            if start < i && (start == 0 || bytes[start - 1] == b' ') {
                keys.push((start, i));
            }
        }
    }
    let mut out = Map::new();
    let mut resume = 0; // keys before this sit inside a quoted value already read
    for (n, &(start, eq)) in keys.iter().enumerate() {
        if start < resume {
            continue;
        }
        let key = &text[start..eq];
        let quote = bytes.get(eq + 1).copied().filter(|q| *q == b'"' || *q == b'\'');
        let value = if let Some(q) = quote {
            let mut j = eq + 2;
            while j < bytes.len() && bytes[j] != q {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            resume = j + 1;
            unescape(&text[eq + 2..j.min(bytes.len())])
        } else {
            let end = keys[n + 1..].iter().map(|k| k.0).find(|s| *s > eq).unwrap_or(text.len());
            resume = end;
            unescape(text[eq + 1..end].trim())
        };
        out.entry(key.to_string()).or_insert(json!(value)); // open-appsec repeats assetId/assetName: the first wins
    }
    out
}

/// open-appsec's JSON log line flattened: `eventData` and `eventSource` fields beside the top-level ones.
pub fn flatten(map: Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    let mut nested = Vec::new();
    for (key, value) in map {
        match value {
            Value::Object(inner) => nested.push(inner),
            other => {
                out.insert(key, other);
            }
        }
    }
    for inner in nested {
        for (key, value) in inner {
            out.entry(key).or_insert(value);
        }
    }
    out
}

/// `(format, fields)`: syslog, cef or json.
pub fn parse(line: &str) -> (&'static str, Map<String, Value>) {
    let text = line.trim();
    if text.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) {
            return ("json", flatten(map));
        }
    }
    if let Some(at) = text.find("CEF:") {
        let header: Vec<&str> = text[at..].splitn(8, '|').collect();
        let mut fields = Map::new();
        if header.len() >= 7 {
            fields.insert("cefDeviceProduct".into(), json!(header[2]));
            fields.insert("eventName".into(), json!(header[5]));
            fields.insert("cefSeverity".into(), json!(header[6]));
            if let Some(ext) = header.get(7) {
                for (key, value) in pairs(ext) {
                    fields.entry(key).or_insert(value);
                }
            }
        }
        return ("cef", fields);
    }
    ("syslog", pairs(text))
}

pub fn is_security_event(fields: &Map<String, Value>) -> bool {
    fields.keys().any(|k| MARKERS.contains(&k.to_lowercase().as_str()))
}

/// Stable across sources and restarts: from the eventReferenceId when there is one (the same event read twice is one).
pub fn item_id(fields: &Map<String, Value>, line: &str) -> String {
    let reference = fields.iter().find(|(k, _)| k.to_lowercase() == "eventreferenceid").and_then(|(_, v)| v.as_str());
    let basis = match reference {
        Some(r) if !r.is_empty() => format!("ref:{}", r),
        _ => format!("raw:{}", line.trim()),
    };
    format!("evt-{}", util::sha256_hex(&basis, 40))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured from open-appsec 1.1.36 blocking `GET /ping?host=127.0.0.1;cat%20/etc/passwd` (trimmed, same shape).
    const REAL_SYSLOG: &str = r#"<133>1 2026-12-01T08:07:31.800Z cpnano-agent-9056 HTTPTransactionHandler - 1 - title='Web Request' agentId="9056f59b" eventSeverity="Critical" eventReferenceId="92edb444-69d6-4548-b7ea-f3b4275593b0" assetId="Any" assetName="Any" sourceIP="172.17.0.1" httpMethod="GET" assetId="Other" httpUriPath="/ping" httpUriQuery="host\=127.0.0.1;cat%20/etc/passwd" httpRequestHeaders="[accept: */*; host: 127.0.0.1:8099\]" securityAction="Prevent" waapIncidentType="Remote Code Execution, Vulnerability Scanning" matchedSample="127.0.0.1;cat /etc/passwd" matchedParameter="host" learnedIndicators="" waapFinalScore="1000""#;
    const REAL_CEF: &str = r#"CEF:0|Check Point|HTTPTransactionHandler||Event Driven|Web Request|High|eventTime=2026-12-01T08:07:31.800 agentId="9056f59b" eventSeverity="Critical" eventReferenceId="92edb444-69d6-4548-b7ea-f3b4275593b0" sourceIP="172.17.0.1" httpUriPath="/ping" httpUriQuery="host\=127.0.0.1;cat%20/etc/passwd" securityAction="Prevent" waapIncidentType="Remote Code Execution, Vulnerability Scanning""#;
    const REAL_JSON: &str = r#"{"eventTime": "2026-12-01T08:07:31.800","eventName": "Web Request","eventSeverity": "Critical","eventLogLevel": "info","eventSource": {"agentId": "9056f59b","serviceName": "HTTP Transaction Handler"},"eventData": {"logIndex": 6,"eventReferenceId": "92edb444-69d6-4548-b7ea-f3b4275593b0","sourceIP": "172.17.0.1","httpUriPath": "/ping","securityAction": "Prevent","waapIncidentType": "Remote Code Execution, Vulnerability Scanning","waapFinalScore": 1000}}"#;

    #[test]
    fn reads_what_open_appsec_really_sends() {
        let (fmt, syslog) = parse(REAL_SYSLOG);
        assert_eq!(fmt, "syslog");
        assert!(is_security_event(&syslog));
        assert_eq!(syslog["title"], "Web Request");
        assert_eq!(syslog["securityAction"], "Prevent");
        assert_eq!(syslog["httpUriQuery"], "host=127.0.0.1;cat%20/etc/passwd");
        assert_eq!(syslog["httpRequestHeaders"], "[accept: */*; host: 127.0.0.1:8099]");
        assert_eq!(syslog["learnedIndicators"], "");
        assert_eq!(syslog["assetId"], "Any");
        assert_eq!(syslog["waapFinalScore"], "1000");

        let (fmt, cef) = parse(REAL_CEF);
        assert_eq!(fmt, "cef");
        assert_eq!(cef["eventName"], "Web Request");
        assert_eq!(cef["eventTime"], "2026-12-01T08:07:31.800");
        assert_eq!(cef["waapIncidentType"], "Remote Code Execution, Vulnerability Scanning");
        assert_eq!(cef["httpUriQuery"], "host=127.0.0.1;cat%20/etc/passwd");

        let (fmt, local) = parse(REAL_JSON);
        assert_eq!(fmt, "json");
        assert!(is_security_event(&local));
        assert_eq!(local["sourceIP"], "172.17.0.1");
        assert_eq!(local["serviceName"], "HTTP Transaction Handler");

        // one event, three copies, one id
        let id = item_id(&syslog, REAL_SYSLOG);
        assert_eq!(id, item_id(&cef, REAL_CEF));
        assert_eq!(id, item_id(&local, REAL_JSON));
    }

    #[test]
    fn still_reads_the_documented_shapes() {
        let (_, fields) = parse("<133>1 2026-12-01T05:55:37Z h X - - title='Web Request' eventReferenceId='r-1' matchReason='Value \\'x\\' too low: 1 < 2'");
        assert_eq!(fields["matchReason"], "Value 'x' too low: 1 < 2");
        let (_, cef) = parse("CEF:0|Check Point|X||Event Driven|Web Request|High|eventReferenceId=r-1 waapIncidentType=Cross Site Scripting httpUriPath=/search");
        assert_eq!(cef["waapIncidentType"], "Cross Site Scripting");
        assert_eq!(cef["httpUriPath"], "/search");
        let policy = r#"{"eventTime": "2026-12-01T08:00:00.118","eventName": "Web AppSec Policy Loaded Successfully","eventData": {"logIndex": 1}}"#;
        assert!(!is_security_event(&parse(policy).1));
        assert!(!is_security_event(&parse("[2026-12-01 10:00:00] INFO orchestration: policy loaded").1));
    }
}
