//! Finding NGINX's logs from its own configuration (access_log / error_log, and the server_name around them), following
//! `include`s. The agent only reads NGINX's files, never changes them.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::tail;

pub fn present(config_paths: &[String]) -> bool {
    let on_path = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|dir| Path::new(dir).join("nginx").is_file());
    on_path || config_paths.iter().any(|p| Path::new(p).exists())
}

/// `(access, error)`: log path → the server_name it belongs to (if any).
const DEFAULT_ACCESS_LOG: &str = "/var/log/nginx/access.log";
const DEFAULT_ERROR_LOG: &str = "/var/log/nginx/error.log";

pub fn discover(config_paths: &[String]) -> (BTreeMap<String, Option<String>>, BTreeMap<String, Option<String>>) {
    let (mut access, mut error) = (BTreeMap::new(), BTreeMap::new());
    let mut todo: Vec<String> = config_paths.to_vec();
    let mut seen = Vec::new();
    while let Some(path) = todo.first().cloned() {
        todo.remove(0);
        if seen.contains(&path) || seen.len() > 200 {
            continue;
        }
        seen.push(path.clone());
        let Ok(text) = fs::read_to_string(&path) else { continue };
        let mut server: Option<String> = None;
        for statement in text.split([';', '{', '}']) {
            let clean: String = statement.lines().map(|l| l.split('#').next().unwrap_or("")).collect::<Vec<_>>().join(" ");
            let mut words = clean.split_whitespace();
            let (Some(name), Some(first)) = (words.next(), words.next()) else { continue };
            let first = first.trim_matches(|c| c == '"' || c == '\'').to_string();
            match name {
                "include" => {
                    let full = if first.starts_with('/') {
                        first.clone()
                    } else {
                        Path::new(&path).parent().unwrap_or(Path::new("/")).join(&first).to_string_lossy().into_owned()
                    };
                    let mut more = if full.contains('*') { tail::expand(&full) } else { vec![full] };
                    more.sort();
                    todo.extend(more);
                }
                "server_name" => server = Some(first),
                "access_log" | "error_log" => {
                    if first == "off" || first == "stderr" || first.starts_with("syslog:") || first.starts_with("/dev/") {
                        continue;
                    }
                    let target = if name == "access_log" { &mut access } else { &mut error };
                    target.insert(first, server.clone());
                }
                _ => {}
            }
        }
    }
    // No directive means NGINX's compiled-in default (open-appsec's own NGINX image sets error_log only).
    for (found, default) in [(&mut access, DEFAULT_ACCESS_LOG), (&mut error, DEFAULT_ERROR_LOG)] {
        if found.is_empty() && !seen.is_empty() && Path::new(default).exists() {
            found.insert(default.to_string(), None);
        }
    }
    (access, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_log_paths_through_includes() {
        let dir = std::env::temp_dir().join(format!("godeye-nginx-{}", crate::util::random_hex()));
        fs::create_dir_all(dir.join("sites")).unwrap();
        fs::write(dir.join("nginx.conf"), format!(
            "error_log /var/log/nginx/error.log warn;\nhttp {{\n  access_log /var/log/nginx/access.log;\n  include {}/sites/*.conf;\n}}\n",
            dir.display())).unwrap();
        fs::write(dir.join("sites/shop.conf"),
            "server {\n  server_name shop.example.com;\n  access_log /var/log/nginx/shop.access.log combined;\n  error_log off;\n}\n").unwrap();
        let (access, error) = discover(&[dir.join("nginx.conf").to_string_lossy().into_owned()]);
        assert_eq!(access.get("/var/log/nginx/shop.access.log").cloned(), Some(Some("shop.example.com".into())));
        assert!(access.contains_key("/var/log/nginx/access.log"));
        assert_eq!(error.keys().cloned().collect::<Vec<_>>(), vec!["/var/log/nginx/error.log".to_string()]);
        let _ = fs::remove_dir_all(dir);
    }
}
