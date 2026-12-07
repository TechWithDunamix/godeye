//! The agent's view of itself: each collector's last success and error, deliveries, and collection failures to report.
//! A collector failing the same way again and again is reported once a minute with a count, not once per attempt.

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::spool::Spool;
use crate::util;

const FOLD_SECONDS: f64 = 60.0;

struct Pending {
    message: String,
    first: f64,
    count: u64,
}

pub struct Status {
    spool: Arc<Spool>,
    pub started: f64,
    collectors: Mutex<Map<String, Value>>,
    pending: Mutex<HashMap<String, Pending>>,
    delivery: Mutex<(Option<String>, Option<Value>, u64)>,
}

impl Status {
    pub fn new(spool: Arc<Spool>) -> Status {
        Status {
            spool,
            started: util::now_secs(),
            collectors: Mutex::new(Map::new()),
            pending: Mutex::new(HashMap::new()),
            delivery: Mutex::new((None, None, 0)),
        }
    }

    pub fn ok(&self, collector: &str, detail: Option<Value>) {
        let mut all = self.collectors.lock().unwrap();
        let entry = all.entry(collector.to_string()).or_insert_with(|| json!({}));
        entry["state"] = json!("ok");
        entry["last_success_at"] = json!(util::now_rfc3339());
        if let Some(detail) = detail {
            entry["detail"] = detail;
        }
    }

    pub fn disabled(&self, collector: &str, reason: &str) {
        self.collectors.lock().unwrap().insert(collector.into(), json!({"state": "disabled", "reason": reason}));
    }

    pub fn failed(&self, collector: &str, message: &str) {
        let now = util::now_secs();
        {
            let mut all = self.collectors.lock().unwrap();
            let entry = all.entry(collector.to_string()).or_insert_with(|| json!({}));
            let errors = entry["errors"].as_u64().unwrap_or(0) + 1;
            entry["state"] = json!("failing");
            entry["last_error"] = json!(message.chars().take(500).collect::<String>());
            entry["last_error_at"] = json!(util::now_rfc3339());
            entry["errors"] = json!(errors);
        }
        let mut pending = self.pending.lock().unwrap();
        if let Some(run) = pending.get_mut(collector) {
            if run.message == message && now - run.first < FOLD_SECONDS {
                run.count += 1;
                return;
            }
        }
        if let Some(run) = pending.remove(collector) {
            self.report(collector, &run);
        }
        // The first of a run is reported at once; repeats are folded into it.
        let first = Pending { message: message.chars().take(5000).collect(), first: now, count: 1 };
        self.report(collector, &first);
        pending.insert(collector.into(), Pending { count: 0, ..first });
    }

    fn report(&self, collector: &str, run: &Pending) {
        if run.count == 0 {
            return;
        }
        let _ = self.spool.put("failures", &json!({
            "item_id": format!("fl-{}", util::random_hex()),
            "collector": collector,
            "occurred_at": util::rfc3339(run.first),
            "message": run.message,
            "count": run.count,
        }));
    }

    /// Report runs of failures that have been folding for a minute.
    pub fn flush_failures(&self) {
        let now = util::now_secs();
        let mut pending = self.pending.lock().unwrap();
        let due: Vec<String> = pending.iter().filter(|(_, r)| now - r.first >= FOLD_SECONDS).map(|(k, _)| k.clone()).collect();
        for collector in due {
            if let Some(run) = pending.remove(&collector) {
                self.report(&collector, &run);
            }
        }
    }

    pub fn transmitted(&self, items: usize) {
        let mut d = self.delivery.lock().unwrap();
        d.0 = Some(util::now_rfc3339());
        d.1 = None;
        d.2 += items as u64;
    }

    pub fn delivery_error(&self, message: &str) {
        self.delivery.lock().unwrap().1 = Some(json!({"message": message, "at": util::now_rfc3339()}));
    }

    pub fn collectors(&self) -> Value {
        Value::Object(self.collectors.lock().unwrap().clone())
    }

    pub fn snapshot(&self) -> Value {
        let d = self.delivery.lock().unwrap();
        json!({
            "collectors": self.collectors(),
            "last_transmission_at": d.0,
            "last_delivery_error": d.1,
            "transmitted_items": d.2,
            "started_at": util::rfc3339(self.started),
            "uptime_seconds": ((util::now_secs() - self.started) * 10.0).round() / 10.0,
        })
    }
}
