//! The persistent queue, as plain files: telemetry waits here until GodEye has acknowledged storing it.
//!
//! Layout under `<state_dir>/spool`:
//!
//! ```text
//! events/00000000000000000001.jsonl   one item per line, appended; a new segment every 1 MiB
//! events/cursor                       "<segment> <offset>": where the next batch starts reading
//! …one folder per kind (events, failures, health, logs, nginx, metrics)
//! inflight.json                       the batch being delivered: its id, its body, and where each cursor moves on success
//! stats.json                          delivered / dropped / rejected counts, kept across restarts
//! ```
//!
//! A batch is written to `inflight.json` before it is sent and is re-sent as it is (same id, same items) until GodEye answers;
//! only then do the cursors move. A crash anywhere in between re-sends the same batch, which GodEye recognises. Priority:
//! events, then failures and health, then logs, then NGINX, then metrics. Over the disk limit, whole segments are dropped from
//! the least important kind first, security events last, and every dropped item is counted and reported.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util;

/// Sent first → dropped last.
pub const KINDS: [&str; 6] = ["events", "failures", "health", "logs", "nginx", "metrics"];
const SEGMENT_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Position {
    segment: u64,
    offset: u64,
}

struct Inflight {
    batch_id: String,
    body: Value,
    advance: BTreeMap<String, Position>,
    items: usize,
}

pub struct Spool {
    root: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

fn segment_name(n: u64) -> String {
    format!("{:020}.jsonl", n)
}

impl Spool {
    pub fn open(state_dir: &str, max_bytes: u64) -> std::io::Result<Spool> {
        let root = Path::new(state_dir).join("spool");
        for kind in KINDS {
            fs::create_dir_all(root.join(kind))?;
        }
        Ok(Spool { root, max_bytes, lock: Mutex::new(()) })
    }

    fn dir(&self, kind: &str) -> PathBuf {
        self.root.join(kind)
    }

    fn segments(&self, kind: &str) -> Vec<u64> {
        let mut found: Vec<u64> = fs::read_dir(self.dir(kind))
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str()?.strip_suffix(".jsonl")?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        found.sort_unstable();
        found
    }

    fn cursor(&self, kind: &str) -> Position {
        let text = fs::read_to_string(self.dir(kind).join("cursor")).unwrap_or_default();
        let mut parts = text.split_whitespace().filter_map(|p| p.parse::<u64>().ok());
        match (parts.next(), parts.next()) {
            (Some(segment), Some(offset)) => Position { segment, offset },
            _ => Position { segment: self.segments(kind).first().copied().unwrap_or(1), offset: 0 },
        }
    }

    fn set_cursor(&self, kind: &str, at: Position) -> std::io::Result<()> {
        util::write_atomic(&self.dir(kind).join("cursor"), format!("{} {}", at.segment, at.offset).as_bytes())
    }

    // ── adding ────────────────────────────────────────────────────────────

    /// Append one item (it carries its own `item_id`). Durable once this returns.
    pub fn put(&self, kind: &str, item: &Value) -> std::io::Result<()> {
        assert!(KINDS.contains(&kind), "unknown kind {}", kind);
        let mut line = serde_json::to_vec(item).unwrap_or_default();
        line.push(b'\n');
        let _guard = self.lock.lock().unwrap();
        let mut last = self.segments(kind).last().copied().unwrap_or(1);
        let path = self.dir(kind).join(segment_name(last));
        if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) + line.len() as u64 > SEGMENT_BYTES
            && fs::metadata(&path).is_ok()
        {
            last += 1;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(self.dir(kind).join(segment_name(last)))?;
        file.write_all(&line)?;
        file.sync_data()?;
        drop(file);
        self.enforce_limit();
        Ok(())
    }

    fn total_bytes(&self) -> u64 {
        KINDS.iter().map(|k| self.pending_bytes(k)).sum()
    }

    fn pending_bytes(&self, kind: &str) -> u64 {
        let cursor = self.cursor(kind);
        self.segments(kind)
            .into_iter()
            .filter(|s| *s >= cursor.segment)
            .map(|s| {
                let size = fs::metadata(self.dir(kind).join(segment_name(s))).map(|m| m.len()).unwrap_or(0);
                if s == cursor.segment { size.saturating_sub(cursor.offset) } else { size }
            })
            .sum()
    }

    /// Over the limit: drop the oldest unsent segment of the least important kind (never one a batch in flight reads).
    fn enforce_limit(&self) {
        let inflight = self.read_inflight();
        while self.total_bytes() > self.max_bytes {
            let mut dropped = false;
            for kind in KINDS.iter().rev() {
                let cursor = self.cursor(kind);
                let held = inflight.as_ref().and_then(|f| f.advance.get(*kind)).map(|p| p.segment).unwrap_or(0);
                let segments: Vec<u64> = self.segments(kind).into_iter().filter(|s| *s >= cursor.segment).collect();
                let Some(&oldest) = segments.iter().find(|s| **s > held || held == 0) else { continue };
                if segments.len() == 1 && oldest == cursor.segment && self.pending_bytes(kind) == 0 {
                    continue;
                }
                let path = self.dir(kind).join(segment_name(oldest));
                let lines = count_lines_from(&path, if oldest == cursor.segment { cursor.offset } else { 0 });
                // The next segment takes over; if this was the last one, writing continues in a fresh one.
                let next = oldest + 1;
                let _ = fs::remove_file(&path);
                if oldest == cursor.segment {
                    let _ = self.set_cursor(kind, Position { segment: next, offset: 0 });
                }
                self.count(&format!("dropped.{}", kind), lines as i64);
                dropped = true;
                break;
            }
            if !dropped {
                return; // nothing left that may be dropped
            }
        }
    }

    // ── counters ──────────────────────────────────────────────────────────

    fn counters(&self) -> Map<String, Value> {
        fs::read_to_string(self.root.join("stats.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    }

    fn count(&self, name: &str, by: i64) {
        if by == 0 {
            return;
        }
        let mut all = self.counters();
        let now = all.get(name).and_then(|v| v.as_i64()).unwrap_or(0);
        all.insert(name.into(), json!(now + by));
        let _ = util::write_atomic(&self.root.join("stats.json"), Value::Object(all).to_string().as_bytes());
    }

    // ── sending ───────────────────────────────────────────────────────────

    fn read_inflight(&self) -> Option<Inflight> {
        let value: Value = serde_json::from_str(&fs::read_to_string(self.root.join("inflight.json")).ok()?).ok()?;
        let advance = value["advance"]
            .as_object()?
            .iter()
            .filter_map(|(k, v)| {
                Some((k.clone(), Position { segment: v["segment"].as_u64()?, offset: v["offset"].as_u64()? }))
            })
            .collect();
        Some(Inflight {
            batch_id: value["batch_id"].as_str()?.to_string(),
            body: value["body"].clone(),
            advance,
            items: value["items"].as_u64().unwrap_or(0) as usize,
        })
    }

    /// The batch to send: the one in flight (unacknowledged: same id, same items), else a new one. `None` when empty.
    /// `wrap` turns the items by kind into the request body (adding the batch id and the agent's details).
    pub fn next_batch(
        &self,
        max_items: usize,
        max_bytes: usize,
        wrap: impl Fn(&str, Map<String, Value>) -> Value,
    ) -> Option<(String, Value, usize)> {
        let _guard = self.lock.lock().unwrap();
        if let Some(found) = self.read_inflight() {
            return Some((found.batch_id, found.body, found.items));
        }
        let mut items: Map<String, Value> = Map::new();
        let mut advance: BTreeMap<String, Position> = BTreeMap::new();
        let (mut count, mut bytes) = (0usize, 0usize);
        'kinds: for kind in KINDS {
            let mut at = self.cursor(kind);
            let mut taken: Vec<Value> = Vec::new();
            let start = at.segment;
            for segment in self.segments(kind).into_iter().filter(|s| *s >= start) {
                if segment > at.segment {
                    at = Position { segment, offset: 0 };
                }
                let Ok(file) = File::open(self.dir(kind).join(segment_name(segment))) else { continue };
                let mut reader = BufReader::new(file);
                if reader.seek(SeekFrom::Start(at.offset)).is_err() {
                    continue;
                }
                loop {
                    if count >= max_items || (bytes >= max_bytes && count > 0) {
                        if !taken.is_empty() {
                            items.insert(kind.into(), Value::Array(taken));
                            advance.insert(kind.into(), at);
                        }
                        break 'kinds;
                    }
                    let mut line = String::new();
                    let read = reader.read_line(&mut line).unwrap_or(0);
                    if read == 0 || !line.ends_with('\n') {
                        break; // the end, or a line still being written
                    }
                    at.offset += read as u64;
                    if let Ok(value) = serde_json::from_str::<Value>(line.trim_end()) {
                        taken.push(value);
                        count += 1;
                        bytes += read;
                    }
                }
            }
            if !taken.is_empty() || at != self.cursor(kind) {
                if !taken.is_empty() {
                    items.insert(kind.into(), Value::Array(taken));
                }
                advance.insert(kind.into(), at);
            }
        }
        if count == 0 {
            // Nothing to send; still move past what was read (unreadable lines, emptied segments).
            for (kind, at) in &advance {
                let _ = self.set_cursor(kind, *at);
            }
            return None;
        }
        let batch_id = format!("b-{}", util::random_hex());
        let body = wrap(&batch_id, items);
        let record = json!({
            "batch_id": batch_id,
            "body": body,
            "items": count,
            "advance": advance.iter().map(|(k, p)| (k.clone(), json!({"segment": p.segment, "offset": p.offset}))).collect::<Map<String, Value>>(),
        });
        if util::write_atomic(&self.root.join("inflight.json"), record.to_string().as_bytes()).is_err() {
            return None;
        }
        Some((batch_id, body, count))
    }

    fn finish(&self, counter: &str) -> usize {
        let Some(found) = self.read_inflight() else { return 0 };
        for (kind, at) in &found.advance {
            let _ = self.set_cursor(kind, *at);
            // Whole segments before the cursor are done.
            for segment in self.segments(kind).into_iter().filter(|s| *s < at.segment) {
                let _ = fs::remove_file(self.dir(kind).join(segment_name(segment)));
            }
        }
        self.count(counter, found.items as i64);
        let _ = fs::remove_file(self.root.join("inflight.json"));
        found.items
    }

    /// GodEye stored the batch in flight: its items leave the queue.
    pub fn acknowledge(&self) -> usize {
        let _guard = self.lock.lock().unwrap();
        self.finish("delivered")
    }

    /// GodEye refused the batch for good (invalid): it leaves the queue, counted, so nothing jams behind it.
    pub fn reject(&self) -> usize {
        let _guard = self.lock.lock().unwrap();
        self.finish("rejected")
    }

    /// The batch was too big: forget it (the cursors don't move) so its items go out again in smaller batches.
    pub fn split(&self) {
        let _guard = self.lock.lock().unwrap();
        let _ = fs::remove_file(self.root.join("inflight.json"));
    }

    // ── reporting ─────────────────────────────────────────────────────────

    pub fn stats(&self) -> Value {
        let _guard = self.lock.lock().unwrap();
        let counters = self.counters();
        let get = |name: &str| counters.get(name).and_then(|v| v.as_i64()).unwrap_or(0);
        let mut by_kind = Map::new();
        let mut pending = 0u64;
        let mut oldest: Option<f64> = None;
        for kind in KINDS {
            let cursor = self.cursor(kind);
            let mut n = 0u64;
            for segment in self.segments(kind).into_iter().filter(|s| *s >= cursor.segment) {
                let path = self.dir(kind).join(segment_name(segment));
                n += count_lines_from(&path, if segment == cursor.segment { cursor.offset } else { 0 });
                if let Ok(modified) = fs::metadata(&path).and_then(|m| m.created().or(m.modified())) {
                    let age = modified.elapsed().map(|d| d.as_secs_f64()).unwrap_or(0.0);
                    oldest = Some(oldest.map_or(age, |o: f64| o.max(age)));
                }
            }
            pending += n;
            by_kind.insert(kind.into(), json!(n));
        }
        let per = |prefix: &str| KINDS.iter().map(|k| (k.to_string(), json!(get(&format!("{}.{}", prefix, k))))).collect::<Map<String, Value>>();
        json!({
            "pending": pending,
            "pending_by_kind": by_kind,
            "bytes": self.total_bytes(),
            "max_bytes": self.max_bytes,
            "oldest_age_seconds": if pending > 0 { oldest.map(|o| (o * 10.0).round() / 10.0) } else { None },
            "delivered": get("delivered"),
            "dropped": per("dropped"),
            "rejected": json!(get("rejected")),
            "in_flight": self.read_inflight().map(|f| f.items).unwrap_or(0),
        })
    }
}

fn count_lines_from(path: &Path, offset: u64) -> u64 {
    let Ok(mut file) = File::open(path) else { return 0 };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return 0;
    }
    BufReader::new(file).split(b'\n').count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spool(max: u64) -> (Spool, PathBuf) {
        let dir = std::env::temp_dir().join(format!("godeye-spool-{}", util::random_hex()));
        (Spool::open(dir.to_str().unwrap(), max).unwrap(), dir)
    }

    fn wrap(id: &str, items: Map<String, Value>) -> Value {
        let mut body = items;
        body.insert("batch_id".into(), json!(id));
        Value::Object(body)
    }

    #[test]
    fn events_go_first_and_a_batch_keeps_its_id_until_acknowledged() {
        let (q, dir) = spool(100 * 1024 * 1024);
        q.put("metrics", &json!({"item_id": "m-1"})).unwrap();
        q.put("events", &json!({"item_id": "e-1"})).unwrap();
        let (first, body, n) = q.next_batch(1, 1 << 20, wrap).unwrap();
        assert_eq!(n, 1);
        assert!(body.get("events").is_some() && body.get("metrics").is_none());
        let (again, _, _) = q.next_batch(10, 1 << 20, wrap).unwrap();
        assert_eq!(again, first, "unacknowledged: the same batch again");
        assert_eq!(q.acknowledge(), 1);
        let (second, body, _) = q.next_batch(10, 1 << 20, wrap).unwrap();
        assert_ne!(second, first);
        assert!(body.get("metrics").is_some());
        q.split();
        assert_eq!(q.stats()["pending"], 1);
        q.next_batch(10, 1 << 20, wrap).unwrap();
        q.reject();
        let stats = q.stats();
        assert_eq!(stats["pending"], 0);
        assert_eq!(stats["delivered"], 1);
        assert_eq!(stats["rejected"], 1);
        assert!(q.next_batch(10, 1 << 20, wrap).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_restart_resends_the_batch_in_flight() {
        let (q, dir) = spool(100 * 1024 * 1024);
        q.put("events", &json!({"item_id": "e-1"})).unwrap();
        let (id, _, _) = q.next_batch(10, 1 << 20, wrap).unwrap();
        drop(q);
        let reopened = Spool::open(dir.to_str().unwrap(), 100 * 1024 * 1024).unwrap();
        assert_eq!(reopened.next_batch(10, 1 << 20, wrap).unwrap().0, id);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn over_the_limit_metrics_go_before_events_and_it_is_counted() {
        let (q, dir) = spool(2 * 1024 * 1024);
        let pad = "y".repeat(5000);
        q.put("events", &json!({"item_id": "e-1", "pad": pad})).unwrap();
        for i in 0..800 {
            q.put("metrics", &json!({"item_id": format!("m-{}", i), "pad": pad})).unwrap();
        }
        let stats = q.stats();
        assert_eq!(stats["pending_by_kind"]["events"], 1);
        assert!(stats["dropped"]["metrics"].as_i64().unwrap() > 0);
        assert_eq!(stats["dropped"]["events"], 0);
        assert!(stats["bytes"].as_u64().unwrap() <= 2 * 1024 * 1024);
        let _ = fs::remove_dir_all(dir);
    }
}
