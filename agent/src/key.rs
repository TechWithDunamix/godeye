//! The agent key GodEye created for this server: kept in one root-only file (0600), never in the config, never on a command
//! line, never in a log.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// gde_<environment>_<12-character key id>_<40–64 url-safe characters>
pub fn valid(key: &str) -> bool {
    let parts: Vec<&str> = key.splitn(4, '_').collect();
    parts.len() == 4
        && parts[0] == "gde"
        && !parts[1].is_empty()
        && parts[1].chars().all(|c| c.is_ascii_lowercase())
        && parts[2].len() == 12
        && parts[2].chars().all(|c| c.is_ascii_alphanumeric())
        && (40..=64).contains(&parts[3].len())
        && parts[3].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map(|s| s.trim().to_string()).map_err(|e| format!("can't read the key at {}: {}", path, e))
}

/// Replace the key atomically; the file is created 0600 before anything is written to it.
pub fn write(path: &str, key: &str) -> Result<(), String> {
    let target = Path::new(path);
    if let Some(dir) = target.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = target.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(format!("{}\n", key.trim()).as_bytes()).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, target).map_err(|e| e.to_string())
}

/// What may be shown of a key: its environment and key id.
pub fn masked(key: &str) -> String {
    let parts: Vec<&str> = key.splitn(4, '_').collect();
    if parts.len() == 4 { format!("{}_{}_{}_…", parts[0], parts[1], parts[2]) } else { "(none)".into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked_stored_privately_and_masked() {
        let key = format!("gde_live_ABCDEFGHJKLM_{}", "x".repeat(43));
        assert!(valid(&key) && !valid("agt_123") && !valid("gde_live_short_x"));
        let dir = std::env::temp_dir().join(format!("godeye-key-{}", crate::util::random_hex()));
        let path = dir.join("agent.key");
        write(path.to_str().unwrap(), &key).unwrap();
        assert_eq!(read(path.to_str().unwrap()).unwrap(), key);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(masked(&key), "gde_live_ABCDEFGHJKLM_…");
        let _ = fs::remove_dir_all(dir);
    }
}
