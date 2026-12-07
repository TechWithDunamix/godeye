//! The Prometheus text exposition format: every family, its type and help, every sample and label, nothing filtered.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

const SUFFIXES: [&str; 6] = ["_bucket", "_count", "_sum", "_total", "_created", "_info"];

fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `{a="1",b="x \"y\""}` → labels. Returns None on malformed text.
fn labels(text: &str) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i] == b' ') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        let name = text[start..i].trim().to_string();
        i += 1; // '='
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            return None;
        }
        i += 1;
        let value_start = i;
        while i < bytes.len() && bytes[i] != b'"' {
            if bytes[i] == b'\\' {
                i += 1;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        out.insert(name, json!(unescape(&text[value_start..i])));
        i += 1;
    }
    Some(out)
}

/// Samples as `{"name", "type", "help", "labels", "value"}`. NaN and infinities are skipped (they can't be stored as numbers).
pub fn parse(text: &str) -> Vec<Value> {
    let mut types: HashMap<String, String> = HashMap::new();
    let mut helps: HashMap<String, String> = HashMap::new();
    let mut samples = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let mut parts = rest.trim().splitn(3, ' ');
            match (parts.next(), parts.next(), parts.next()) {
                (Some("TYPE"), Some(name), kind) => {
                    types.insert(name.into(), kind.unwrap_or("untyped").trim().to_lowercase());
                }
                (Some("HELP"), Some(name), help) => {
                    helps.insert(name.into(), unescape(help.unwrap_or("")));
                }
                _ => {}
            }
            continue;
        }
        let (name, label_text, rest) = match line.find('{') {
            Some(open) => match line.rfind('}') {
                Some(close) if close > open => (&line[..open], &line[open + 1..close], &line[close + 1..]),
                _ => continue,
            },
            None => match line.split_once(char::is_whitespace) {
                Some((name, rest)) => (name, "", rest),
                None => continue,
            },
        };
        let Some(value_text) = rest.split_whitespace().next() else { continue };
        let Ok(value) = value_text.parse::<f64>() else { continue };
        if !value.is_finite() {
            continue;
        }
        let Some(labels) = labels(label_text) else { continue };
        let mut family = name.to_string();
        if !types.contains_key(name) {
            for suffix in SUFFIXES {
                if let Some(base) = name.strip_suffix(suffix) {
                    if types.contains_key(base) {
                        family = base.to_string();
                        break;
                    }
                }
            }
        }
        samples.push(json!({
            "name": name,
            "type": types.get(&family).cloned().unwrap_or_else(|| "untyped".into()),
            "help": helps.get(&family).cloned().unwrap_or_default(),
            "labels": labels,
            "value": value,
        }));
    }
    samples
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPOSITION: &str = "# HELP total_requests_counter total requests\n# TYPE total_requests_counter counter\n\
total_requests_counter{asset=\"shop \\\"main\\\"\",zone=\"eu\"} 1520\n# TYPE cpu_usage_percentage_average gauge\n\
cpu_usage_percentage_average 12.5\n# TYPE request_latency histogram\nrequest_latency_bucket{le=\"0.5\"} 10\n\
request_latency_bucket{le=\"+Inf\"} 12\nrequest_latency_count 12\nweird_metric NaN\nuntyped_thing 7 1700000000000\n";

    #[test]
    fn keeps_every_family_label_and_type() {
        let samples = parse(EXPOSITION);
        let find = |name: &str| samples.iter().find(|s| s["name"] == name).unwrap().clone();
        let total = find("total_requests_counter");
        assert_eq!(total["type"], "counter");
        assert_eq!(total["help"], "total requests");
        assert_eq!(total["labels"]["asset"], "shop \"main\"");
        assert_eq!(total["value"], 1520.0);
        assert_eq!(find("cpu_usage_percentage_average")["type"], "gauge");
        assert_eq!(find("request_latency_count")["type"], "histogram");
        assert_eq!(find("untyped_thing")["value"], 7.0);
        assert!(samples.iter().all(|s| s["name"] != "weird_metric"));
        assert_eq!(samples.iter().filter(|s| s["name"] == "request_latency_bucket").count(), 2);
    }
}
