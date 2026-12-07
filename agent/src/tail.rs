//! Following log files as they grow: from a saved checkpoint (inode + offset per path), across rotation and truncation.

use serde_json::{json, Map, Value};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::util;

const MAX_LINE: usize = 200_000;

/// `*` and `?` in a file name.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        let single = if pi < p.len() { one(&p, pi, n[ni]) } else { None };
        if let Some(next) = single {
            pi = next;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Whether the pattern element at `pi` (`?`, a class like `[0-9]`, or a plain character) matches `c`; the index after it.
fn one(p: &[char], pi: usize, c: char) -> Option<usize> {
    match p[pi] {
        '*' => None,
        '?' => Some(pi + 1),
        '[' => {
            let end = p[pi + 1..].iter().position(|&x| x == ']')? + pi + 1;
            let class = &p[pi + 1..end];
            let mut i = 0;
            let mut hit = false;
            while i < class.len() {
                if i + 2 < class.len() && class[i + 1] == '-' {
                    hit |= class[i] <= c && c <= class[i + 2];
                    i += 3;
                } else {
                    hit |= class[i] == c;
                    i += 1;
                }
            }
            hit.then_some(end + 1)
        }
        x if x == c => Some(pi + 1),
        _ => None,
    }
}

/// Files matching a path whose last part may hold wildcards (`/var/log/nano_agent/*.log`).
pub fn expand(pattern: &str) -> Vec<String> {
    let path = Path::new(pattern);
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else { return vec![] };
    if !name.contains('*') && !name.contains('?') {
        return if path.is_file() { vec![pattern.to_string()] } else { vec![] };
    }
    let mut found: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_file())
                .filter_map(|e| {
                    let n = e.file_name().to_str()?.to_string();
                    wildcard(name, &n).then(|| e.path().to_string_lossy().into_owned())
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// Where each file was read up to, saved on disk.
pub struct Checkpoints {
    path: PathBuf,
    data: Mutex<Map<String, Value>>,
}

impl Checkpoints {
    pub fn open(path: PathBuf) -> Checkpoints {
        let data = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        Checkpoints { path, data: Mutex::new(data) }
    }

    fn get(&self, file: &str) -> Option<(u64, u64)> {
        let data = self.data.lock().unwrap();
        let entry = data.get(file)?;
        Some((entry["inode"].as_u64()?, entry["offset"].as_u64()?))
    }

    fn set(&self, file: &str, inode: u64, offset: u64) {
        let mut data = self.data.lock().unwrap();
        data.insert(file.into(), json!({"inode": inode, "offset": offset}));
        let _ = util::write_atomic(&self.path, Value::Object(data.clone()).to_string().as_bytes());
    }
}

pub struct Tailer {
    pub patterns: Vec<String>,
    start_at_end: bool,
}

impl Tailer {
    pub fn new(patterns: Vec<String>, start_at: &str) -> Tailer {
        Tailer { patterns, start_at_end: start_at != "beginning" }
    }

    pub fn files(&self) -> Vec<String> {
        let mut all: Vec<String> = self.patterns.iter().flat_map(|p| expand(p)).collect();
        all.sort();
        all.dedup();
        all
    }

    /// Complete lines added since last time, as `(offset, line)` (at most `limit`), then saves the checkpoint.
    pub fn read(&self, checkpoints: &Checkpoints, path: &str, limit: usize) -> Vec<(u64, String)> {
        let Ok(meta) = fs::metadata(path) else { return vec![] };
        let (inode, size) = (meta.ino(), meta.len());
        let known = checkpoints.get(path);
        let mut offset = match known {
            None if self.start_at_end => size,
            None => 0,
            Some((old_inode, old_offset)) if old_inode != inode || size < old_offset => 0, // rotated or truncated
            Some((_, old_offset)) => old_offset,
        };
        if size == offset {
            if known.is_none() {
                checkpoints.set(path, inode, offset);
            }
            return vec![];
        }
        let mut lines = Vec::new();
        if let Ok(mut file) = File::open(path) {
            if file.seek(SeekFrom::Start(offset)).is_ok() {
                let mut reader = BufReader::new(file);
                while lines.len() < limit {
                    let mut raw = Vec::new();
                    let read = reader.by_ref().take(MAX_LINE as u64).read_until(b'\n', &mut raw).unwrap_or(0);
                    if read == 0 || raw.last() != Some(&b'\n') {
                        break; // the end, or a line still being written
                    }
                    let line = String::from_utf8_lossy(&raw).trim_end_matches(['\r', '\n']).to_string();
                    lines.push((offset, line));
                    offset += read as u64;
                }
            }
        }
        checkpoints.set(path, inode, offset);
        lines
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wildcards_take_classes() {
        assert!(wildcard("*.log[0-9]", "cp-nano-http-transaction-handler.log7"));
        assert!(wildcard("*.log[0-9][0-9]", "cp-nano-http-transaction-handler.log16"));
        assert!(!wildcard("*.log[0-9]", "x.log.1") && !wildcard("*.log[0-9][0-9]", "x.log.1"));
        assert!(wildcard("*.log", "cp-nano-orchestration.log") && !wildcard("*.log", "a.dbg"));
    }

    use super::*;
    use std::io::Write;

    #[test]
    fn resumes_from_its_checkpoint_and_follows_rotation() {
        let dir = std::env::temp_dir().join(format!("godeye-tail-{}", util::random_hex()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("agent.log");
        fs::write(&log, "old line\n").unwrap();
        let path = log.to_str().unwrap().to_string();
        let checkpoints = Checkpoints::open(dir.join("cp.json"));
        let tailer = Tailer::new(vec![format!("{}/*.log", dir.display())], "end");
        assert_eq!(tailer.files(), vec![path.clone()]);
        assert!(tailer.read(&checkpoints, &path, 100).is_empty(), "history isn't re-sent");
        fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b"first\nsecond\npartial").unwrap();
        let got: Vec<String> = tailer.read(&checkpoints, &path, 100).into_iter().map(|(_, l)| l).collect();
        assert_eq!(got, vec!["first", "second"]);
        let restarted = Checkpoints::open(dir.join("cp.json"));
        fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b" done\n").unwrap();
        let got: Vec<String> = tailer.read(&restarted, &path, 100).into_iter().map(|(_, l)| l).collect();
        assert_eq!(got, vec!["partial done"]);
        fs::rename(&log, dir.join("agent.log.1")).unwrap();
        fs::write(&log, "after rotation\n").unwrap();
        let got: Vec<String> = tailer.read(&restarted, &path, 100).into_iter().map(|(_, l)| l).collect();
        assert_eq!(got, vec!["after rotation"]);
        assert!(wildcard("*.log", "a.log") && !wildcard("*.log", "a.log.1") && wildcard("cp-?.log", "cp-1.log"));
        let _ = fs::remove_dir_all(dir);
    }
}
