//! Delivering the spool: build a batch, send it, act on GodEye's answer.
//!
//! | Answer | Meaning | Done |
//! |---|---|---|
//! | 2xx | stored (or stored before: duplicate) | the batch leaves the spool |
//! | 413 | too big | it is rebuilt smaller |
//! | 422 | invalid, and always will be | dropped and counted (so nothing jams behind it) |
//! | 401 / 403 | key refused, agent disabled | kept; retried slowly; reported |
//! | 0 / 429 / 5xx | unreachable or busy | kept; retried with exponential backoff and jitter |

use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::client::Client;
use crate::spool::Spool;
use crate::status::Status;
use crate::util;

pub enum Outcome {
    Idle,
    Delivered,
    Split,
    Rejected,
    Refused,
    Failed,
}

pub struct Sender {
    spool: Arc<Spool>,
    client: Arc<Client>,
    status: Arc<Status>,
    batch_items: usize,
    batch_bytes: usize,
    hostname: String,
    failures: u32,
}

/// Up to `ceiling` seconds, doubling, with ±25 % jitter so thousands of agents don't retry in step.
pub fn backoff(failures: u32, ceiling: f64) -> f64 {
    let base = (2.0f64 * 2f64.powi(failures.saturating_sub(1).min(16) as i32)).min(ceiling);
    let mut byte = [0u8; 1];
    let _ = getrandom::getrandom(&mut byte);
    base * (0.75 + (byte[0] as f64 / 255.0) * 0.5)
}

impl Sender {
    pub fn new(spool: Arc<Spool>, client: Arc<Client>, status: Arc<Status>, batch_items: usize, batch_bytes: usize, hostname: String) -> Sender {
        Sender { spool, client, status, batch_items, batch_bytes, hostname, failures: 0 }
    }

    pub fn send_once(&mut self) -> Outcome {
        let hostname = self.hostname.clone();
        let wrap = move |batch_id: &str, items: serde_json::Map<String, Value>| {
            let mut body = json!({
                "batch_id": batch_id,
                "sent_at": util::now_rfc3339(),
                "agent_version": env!("CARGO_PKG_VERSION"),
                "hostname": hostname,
            });
            for kind in ["metrics", "events", "logs", "nginx", "health", "failures"] {
                body[kind] = items.get(kind).cloned().unwrap_or_else(|| json!([]));
            }
            body
        };
        let Some((batch_id, body, items)) = self.spool.next_batch(self.batch_items, self.batch_bytes, wrap) else {
            return Outcome::Idle;
        };
        let answer = self.client.telemetry(&body);
        if answer.ok() {
            let removed = self.spool.acknowledge();
            self.status.transmitted(removed);
            self.failures = 0;
            return Outcome::Delivered;
        }
        if answer.status == 413 && items > 1 {
            self.spool.split();
            self.batch_items = (self.batch_items.min(items) / 2).max(1);
            return Outcome::Split;
        }
        if answer.status == 413 || answer.status == 422 {
            eprintln!("GodEye refused batch {} for good ({}): dropped {} items", batch_id, answer.status, items);
            self.spool.reject();
            self.status.delivery_error(&format!("rejected {}: {}", answer.status, answer.message()));
            return Outcome::Rejected;
        }
        let refused = answer.status == 401 || answer.status == 403;
        self.status.delivery_error(&format!("{} ({}): {}", if refused { "refused" } else { "failed" }, answer.status, answer.message()));
        if refused { Outcome::Refused } else { Outcome::Failed }
    }

    pub fn run(mut self, interval: u64, stop: Arc<AtomicBool>) {
        let pause = |seconds: f64| {
            let until = util::now_secs() + seconds;
            while !stop.load(Ordering::Relaxed) && util::now_secs() < until {
                std::thread::sleep(Duration::from_millis(200));
            }
        };
        while !stop.load(Ordering::Relaxed) {
            match self.send_once() {
                Outcome::Delivered | Outcome::Split | Outcome::Rejected => continue, // more may be waiting
                Outcome::Idle => pause(interval as f64),
                outcome => {
                    self.failures += 1;
                    let mut delay = backoff(self.failures, 300.0);
                    if matches!(outcome, Outcome::Refused) {
                        delay = delay.max(60.0);
                    }
                    eprintln!("delivery {}; retrying in {:.0}s", if matches!(outcome, Outcome::Refused) { "refused" } else { "failed" }, delay);
                    pause(delay);
                }
            }
        }
    }
}
