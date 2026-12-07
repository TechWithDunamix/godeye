//! The server's health from /proc and statvfs: CPU, memory, every real disk, uptime, load, and which processes run.

use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::sync::Mutex;

use crate::util;

const REAL_FILESYSTEMS: [&str; 12] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "vfat", "ntfs", "apfs"];

/// CPU use between two readings of /proc/stat.
pub struct CpuMeter {
    last: Mutex<Option<(u64, u64)>>,
}

fn read_cpu() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let values: Vec<u64> = text.lines().next()?.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    let idle = values.get(3)? + values.get(4).copied().unwrap_or(0);
    Some((idle, values.iter().sum()))
}

impl CpuMeter {
    pub fn new() -> CpuMeter {
        CpuMeter { last: Mutex::new(read_cpu()) }
    }

    pub fn percent(&self) -> Option<f64> {
        let current = read_cpu();
        let mut last = self.last.lock().unwrap();
        let previous = std::mem::replace(&mut *last, current);
        let ((idle1, total1), (idle2, total2)) = (previous?, current?);
        if total2 <= total1 {
            return None;
        }
        let busy = 1.0 - (idle2 - idle1) as f64 / (total2 - total1) as f64;
        Some(((busy * 100.0).clamp(0.0, 100.0) * 100.0).round() / 100.0)
    }
}

fn memory() -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(text) = fs::read_to_string("/proc/meminfo") else { return out };
    let value = |name: &str| {
        text.lines().find(|l| l.starts_with(name)).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()).map(|kb| kb * 1024)
    };
    if let Some(total) = value("MemTotal:") {
        let available = value("MemAvailable:").or_else(|| value("MemFree:")).unwrap_or(0);
        let used = total.saturating_sub(available);
        out.insert("memory_total_bytes".into(), json!(total));
        out.insert("memory_used_bytes".into(), json!(used));
        out.insert("memory_percent".into(), json!(((used as f64 / total as f64) * 10_000.0).round() / 100.0));
    }
    out
}

fn statvfs(path: &str) -> Option<(u64, u64)> {
    let c = CString::new(path).ok()?;
    // Spare room after the struct: C libraries differ in the struct's tail, and the call must never write past our memory.
    #[repr(C)]
    struct Room {
        stats: libc_statvfs::Statvfs,
        spare: [u8; 256],
    }
    let mut room: Room = unsafe { std::mem::zeroed() };
    if unsafe { libc_statvfs::statvfs(c.as_ptr(), &mut room.stats) } != 0 {
        return None;
    }
    let stats = &room.stats;
    let block = stats.f_frsize as u64;
    Some((stats.f_blocks as u64 * block, stats.f_bavail as u64 * block))
}

/// The C statvfs call, declared here so no binding crate is needed.
mod libc_statvfs {
    use std::os::raw::{c_char, c_int, c_ulong};

    #[cfg(target_os = "linux")]
    #[repr(C)]
    pub struct Statvfs {
        pub f_bsize: c_ulong,
        pub f_frsize: c_ulong,
        pub f_blocks: u64,
        pub f_bfree: u64,
        pub f_bavail: u64,
        pub f_files: u64,
        pub f_ffree: u64,
        pub f_favail: u64,
        pub f_fsid: c_ulong,
        pub f_flag: c_ulong,
        pub f_namemax: c_ulong,
        pub __f_spare: [i32; 6],
    }

    #[cfg(not(target_os = "linux"))]
    #[repr(C)]
    pub struct Statvfs {
        pub f_bsize: c_ulong,
        pub f_frsize: c_ulong,
        pub f_blocks: u32,
        pub f_bfree: u32,
        pub f_bavail: u32,
        pub f_files: u32,
        pub f_ffree: u32,
        pub f_favail: u32,
        pub f_fsid: c_ulong,
        pub f_flag: c_ulong,
        pub f_namemax: c_ulong,
    }

    extern "C" {
        pub fn statvfs(path: *const c_char, buf: *mut Statvfs) -> c_int;
    }
}

fn disks() -> Vec<Value> {
    let mut mounts: Vec<(String, String)> = Vec::new();
    match fs::read_to_string("/proc/mounts") {
        Ok(text) => {
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && REAL_FILESYSTEMS.contains(&parts[2]) {
                    let mount = parts[1].replace("\\040", " ");
                    if !mounts.iter().any(|(m, _)| *m == mount) {
                        mounts.push((mount, parts[2].into()));
                    }
                }
            }
        }
        Err(_) => mounts.push(("/".into(), "unknown".into())),
    }
    mounts
        .into_iter()
        .filter_map(|(mount, kind)| {
            let (total, free) = statvfs(&mount)?;
            let used = total.saturating_sub(free);
            let percent = if total > 0 { ((used as f64 / total as f64) * 10_000.0).round() / 100.0 } else { 0.0 };
            Some(json!({"mount": mount, "filesystem": kind, "total_bytes": total, "used_bytes": used, "free_bytes": free,
                        "used_percent": percent}))
        })
        .collect()
}

fn uptime() -> Option<f64> {
    fs::read_to_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()
}

fn load_average() -> Vec<f64> {
    fs::read_to_string("/proc/loadavg")
        .map(|t| t.split_whitespace().take(3).filter_map(|v| v.parse().ok()).collect())
        .unwrap_or_default()
}

/// Names of running processes (comm, and the base name of argv[0]).
fn running() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(entries) = fs::read_dir("/proc") else { return names };
    for entry in entries.filter_map(|e| e.ok()) {
        let pid = entry.file_name();
        if !pid.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            names.insert(comm.trim().to_string());
        }
        if let Ok(cmdline) = fs::read(entry.path().join("cmdline")) {
            if let Some(first) = cmdline.split(|b| *b == 0).next() {
                let first = String::from_utf8_lossy(first);
                if !first.is_empty() {
                    names.insert(util::base_name(first.trim()).to_string());
                }
            }
        }
    }
    names
}

/// For each kind (openappsec, nginx): running or not, and which of its processes were found.
pub fn process_states(wanted: &[(&str, &Vec<String>)], nginx_expected: bool) -> Value {
    let names = running();
    let mut out = Map::new();
    for (kind, patterns) in wanted {
        let found: Vec<&String> = names.iter().filter(|n| patterns.iter().any(|p| n.contains(p.as_str()))).take(10).collect();
        out.insert((*kind).into(), json!({"running": !found.is_empty(), "found": found,
                                          "expected": if *kind == "nginx" { nginx_expected } else { true }}));
    }
    out.insert("agent".into(), json!({"running": true, "pid": std::process::id()}));
    Value::Object(out)
}

pub fn snapshot(cpu: &CpuMeter, processes: Value, queue: Value, collectors: Value) -> Value {
    let found = disks();
    let mut out = json!({
        "item_id": format!("hl-{}", util::random_hex()),
        "sampled_at": util::now_rfc3339(),
        "cpu_percent": cpu.percent(),
        "load_average": load_average(),
        "disks": found,
        "uptime_seconds": uptime(),
        "processes": processes,
        "queue": queue,
        "collectors": collectors,
        "connectivity": {},
    });
    out.as_object_mut().unwrap().extend(memory());
    out
}
