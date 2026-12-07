//! godeye-agent: one static binary that installs, runs and looks after itself on a WAF server.
//!
//!     sudo godeye-agent install --url https://godeye.example.com     # asks for the key (hidden), or reads it from stdin
//!     sudo godeye-agent set-key                                      # a rotated key, without reinstalling
//!     sudo godeye-agent check                                        # config, key, connectivity
//!     sudo godeye-agent send-test                                    # one test event, straight to GodEye
//!     sudo godeye-agent status                                       # the service and the spool
//!     sudo godeye-agent uninstall [--purge]
//!     godeye-agent run                                               # what systemd starts
//!
//! The key is created on GodEye and given to the agent. It is never accepted as an argument (it would show in `ps` and shell
//! history): it comes from a hidden prompt or stdin and goes to a root-only file.

mod client;
mod config;
mod events;
mod key;
mod logs;
mod nginx;
mod prom;
mod runtime;
mod sender;
mod spool;
mod status;
mod syslog;
mod system;
mod tail;
mod util;

use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, ExitCode};

use config::Config;

const BINARY_PATH: &str = "/usr/local/bin/godeye-agent";
const UNIT_PATH: &str = "/etc/systemd/system/godeye-agent.service";

fn unit(config_path: &str, state_dir: &str, config_dir: &str) -> String {
    format!(
        "[Unit]
Description=GodEye Agent (open-appsec telemetry)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={bin} run --config {config}
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths={state} {config_dir}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
",
        bin = BINARY_PATH,
        config = config_path,
        state = state_dir,
        config_dir = config_dir
    )
}

struct Args {
    command: String,
    config: String,
    url: Option<String>,
    flags: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut raw = std::env::args().skip(1);
    let command = raw.next().unwrap_or_else(|| "help".into());
    let mut args = Args { command, config: config::DEFAULT_PATH.into(), url: None, flags: vec![] };
    while let Some(arg) = raw.next() {
        match arg.as_str() {
            "--config" => args.config = raw.next().ok_or("--config needs a path")?,
            "--url" => args.url = Some(raw.next().ok_or("--url needs GodEye's address")?),
            flag if flag.starts_with("--") => args.flags.push(flag.to_string()),
            other => return Err(format!("unexpected argument {:?} (the key is never an argument: it's read from stdin)", other)),
        }
    }
    Ok(args)
}

fn flag(args: &Args, name: &str) -> bool {
    args.flags.iter().any(|f| f == name)
}

/// The key from stdin, or a hidden prompt when stdin is a terminal (echo off with `stty`).
fn read_key(args: &Args) -> Result<String, String> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal() && !flag(args, "--key-stdin");
    if interactive {
        eprint!("Agent key from GodEye (input hidden): ");
        let _ = io::stderr().flush();
        let _ = Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if interactive {
        let _ = Command::new("stty").arg("echo").status();
        eprintln!();
    }
    read.map_err(|e| e.to_string())?;
    let key = line.trim().to_string();
    if !key::valid(&key) {
        return Err("that isn't a GodEye agent key (it starts with gde_)".into());
    }
    Ok(key)
}

fn require_root() -> Result<(), String> {
    let uid = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1).map(String::from)));
    match uid.as_deref() {
        Some("0") | None => Ok(()), // None: not Linux (development)
        _ => Err("run this with sudo".into()),
    }
}

fn check_connection(config: &Config, key: &str) -> Result<serde_json::Value, String> {
    let answer = client::Client::new(&config.server_url, key).me();
    match answer.status {
        200..=299 => Ok(answer.body),
        401 => Err("GodEye didn't accept the key (401): ask for a new one".into()),
        403 => Err("GodEye says this agent is disabled (403)".into()),
        status => Err(format!("can't reach GodEye at {}: {} {}", config.server_url, status, answer.message())),
    }
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl").args(args).status().map(|s| s.success()).unwrap_or(false)
}

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
}

fn load_or_default(path: &str) -> Result<Config, String> {
    if Path::new(path).exists() { config::load(path) } else { Ok(Config::default()) }
}

fn install(args: &Args) -> Result<(), String> {
    require_root()?;
    let mut config = load_or_default(&args.config)?;
    if let Some(url) = &args.url {
        config.server_url = url.trim_end_matches('/').to_string();
    }
    if flag(args, "--allow-insecure") {
        config.allow_insecure = true;
    }
    let problems = config::problems(&config);
    if !problems.is_empty() {
        return Err(format!("the configuration isn't usable:\n- {}", problems.join("\n- ")));
    }
    let key = read_key(args)?;
    let me = check_connection(&config, &key)?;
    println!("Authenticated as {} ({}).", me["name"].as_str().unwrap_or("?"), me["id"].as_str().unwrap_or("?"));

    // The binary itself, in place (a running copy is replaced by rename, so an upgrade never half-writes it).
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if current != Path::new(BINARY_PATH) {
        let tmp = format!("{}.new", BINARY_PATH);
        fs::copy(&current, &tmp).map_err(|e| format!("can't copy the binary to {}: {}", BINARY_PATH, e))?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fs::rename(&tmp, BINARY_PATH).map_err(|e| e.to_string())?;
    }
    let config_dir = Path::new(&args.config).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/etc/godeye".into());
    fs::create_dir_all(&config_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&config.state_dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    util::write_atomic(Path::new(&args.config), text.as_bytes()).map_err(|e| e.to_string())?;
    key::write(&config.key_file, &key)?;
    println!("Key stored in {} (root only): {}", config.key_file, key::masked(&key));
    if flag(args, "--no-service") || !has_systemd() {
        println!("No systemd service installed. Start it with: {} run --config {}", BINARY_PATH, args.config);
        return Ok(());
    }
    fs::write(UNIT_PATH, unit(&args.config, &config.state_dir, &config_dir)).map_err(|e| e.to_string())?;
    systemctl(&["daemon-reload"]);
    if !systemctl(&["enable", "--now", "godeye-agent"]) {
        return Err("systemd couldn't start godeye-agent: see journalctl -u godeye-agent".into());
    }
    if flag(args, "--upgrade") || Path::new(UNIT_PATH).exists() {
        systemctl(&["restart", "godeye-agent"]);
    }
    println!("godeye-agent {} is installed and running. Check it with: sudo godeye-agent status", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn set_key(args: &Args) -> Result<(), String> {
    require_root()?;
    let config = config::load(&args.config)?;
    let key = read_key(args)?;
    check_connection(&config, &key)?;
    key::write(&config.key_file, &key)?;
    println!("New key stored: {}", key::masked(&key));
    if has_systemd() && systemctl(&["restart", "godeye-agent"]) {
        println!("godeye-agent restarted with the new key.");
    }
    Ok(())
}

fn check(args: &Args) -> Result<(), String> {
    let config = config::load(&args.config)?;
    let problems = config::problems(&config);
    for problem in &problems {
        println!("config: {}", problem);
    }
    let key = key::read(&config.key_file)?;
    println!("key: {}", key::masked(&key));
    let me = check_connection(&config, &key)?;
    println!("GodEye: reachable, agent {} ({}), status {}", me["name"].as_str().unwrap_or("?"), me["id"].as_str().unwrap_or("?"),
             me["status"].as_str().unwrap_or("?"));
    if problems.is_empty() { Ok(()) } else { Err("the configuration has problems".into()) }
}

fn status(args: &Args) -> Result<(), String> {
    let config = config::load(&args.config)?;
    if has_systemd() {
        let _ = Command::new("systemctl").args(["--no-pager", "status", "godeye-agent"]).status();
    }
    let spool = spool::Spool::open(&config.state_dir, config.queue.max_mb * 1024 * 1024).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&spool.stats()).unwrap_or_default());
    Ok(())
}

fn uninstall(args: &Args) -> Result<(), String> {
    require_root()?;
    if has_systemd() {
        systemctl(&["disable", "--now", "godeye-agent"]);
        let _ = fs::remove_file(UNIT_PATH);
        systemctl(&["daemon-reload"]);
    }
    if flag(args, "--purge") {
        let config = load_or_default(&args.config)?;
        let _ = fs::remove_file(&config.key_file);
        let _ = fs::remove_file(&args.config);
        let _ = fs::remove_dir_all(&config.state_dir);
        let _ = fs::remove_file(BINARY_PATH);
        println!("Removed the service, the binary, its key, config and queued telemetry.");
    } else {
        println!("Removed the service. The binary, config, key and queue are kept (--purge removes them).");
    }
    Ok(())
}

fn run(args: &Args) -> Result<(), String> {
    let config = config::load(&args.config)?;
    let problems = config::problems(&config);
    if !problems.is_empty() {
        return Err(format!("the configuration isn't usable:\n- {}", problems.join("\n- ")));
    }
    runtime::Agent::new(config)?.run_forever()
}

fn send_test(args: &Args) -> Result<(), String> {
    let config = config::load(&args.config)?;
    let result = runtime::send_test(&config)?;
    println!("Sent a test event ({}). GodEye answered:\n{}", result["event_reference_id"].as_str().unwrap_or(""),
             serde_json::to_string_pretty(&result["answer"]).unwrap_or_default());
    Ok(())
}

const HELP: &str = "godeye-agent — open-appsec telemetry for GodEye

  sudo godeye-agent install --url https://godeye.example.com [--key-stdin] [--no-service] [--allow-insecure]
  sudo godeye-agent set-key [--key-stdin]      a rotated key, no reinstall
  sudo godeye-agent check                      config, key, connectivity
  sudo godeye-agent send-test                  one test event, straight to GodEye
  sudo godeye-agent status                     the service and its queue
  sudo godeye-agent uninstall [--purge]
  godeye-agent run [--config /etc/godeye/agent.json]
  godeye-agent version";

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("godeye-agent: {}", e);
            return ExitCode::from(2);
        }
    };
    let result = match args.command.as_str() {
        "install" => install(&args),
        "set-key" => set_key(&args),
        "check" => check(&args),
        "status" => status(&args),
        "uninstall" => uninstall(&args),
        "run" => run(&args),
        "send-test" => send_test(&args),
        "version" | "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("{}", HELP);
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("godeye-agent: {}", e);
            ExitCode::FAILURE
        }
    }
}
