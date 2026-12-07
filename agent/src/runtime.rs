//! The running agent: each collector in its own thread on its own interval, one sender, one heartbeat.
//!
//! Threads: syslog (UDP, TCP), Prometheus, file tailing (open-appsec logs and NGINX), server health, heartbeat, sender.
//! A slow scrape never holds up security events: they arrive on other threads and go to the spool, which sends them first.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::client::{self, Client};
use crate::config::Config;
use crate::sender::Sender;
use crate::spool::Spool;
use crate::status::Status;
use crate::tail::{Checkpoints, Tailer};
use crate::{events, key, logs, nginx, prom, syslog, system, util};

const TAIL_EVERY_MS: u64 = 2000;

pub struct Agent {
    config: Config,
    spool: Arc<Spool>,
    status: Arc<Status>,
    client: Arc<Client>,
    stop: Arc<AtomicBool>,
    nginx_on: bool,
    hostname: String,
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|h| h.trim().to_string())
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".into())
}

impl Agent {
    pub fn new(config: Config) -> Result<Agent, String> {
        std::fs::create_dir_all(&config.state_dir).map_err(|e| format!("can't create {}: {}", config.state_dir, e))?;
        let spool = Arc::new(Spool::open(&config.state_dir, config.queue.max_mb * 1024 * 1024).map_err(|e| e.to_string())?);
        let status = Arc::new(Status::new(spool.clone()));
        let client = Arc::new(Client::new(&config.server_url, &key::read(&config.key_file)?));
        let nginx_on = config.nginx_wanted().unwrap_or_else(|| nginx::present(&config.nginx.config_paths));
        Ok(Agent { config, spool, status, client, stop: Arc::new(AtomicBool::new(false)), nginx_on, hostname: hostname() })
    }

    /// One line from open-appsec (syslog or its local log files): a security event, else an operational log line.
    fn take_line(spool: &Spool, min_level: &str, line: &str, source: &str, offset: Option<u64>) {
        let (format, fields) = events::parse(line);
        if events::is_security_event(&fields) {
            let _ = spool.put("events", &json!({"item_id": events::item_id(&fields, line), "format": format, "raw": line,
                                                "fields": fields, "source": source}));
            return;
        }
        let component = match offset {
            Some(_) => util::base_name(source).split('.').next().unwrap_or("openappsec").to_string(),
            None => "syslog".into(),
        };
        let mut parsed = logs::operational(line, source, &component);
        if logs::rank(parsed["level"].as_str().unwrap_or("info")) < logs::rank(min_level) {
            return;
        }
        let id = match offset {
            Some(at) => logs::line_id("log", source, at, line),
            None => format!("log-{}", util::random_hex()),
        };
        parsed["item_id"] = json!(id);
        let _ = spool.put("logs", &parsed);
    }

    fn every(&self, name: &'static str, seconds: u64, work: impl Fn() -> Result<(), String> + Send + 'static) -> thread::JoinHandle<()> {
        let (stop, status) = (self.stop.clone(), self.status.clone());
        thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if let Err(error) = work() {
                        status.failed(name, &error);
                        eprintln!("{} failed: {}", name, error);
                    }
                    let until = util::now_secs() + seconds as f64;
                    while !stop.load(Ordering::Relaxed) && util::now_secs() < until {
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            })
            .expect("can't start a thread")
    }

    pub fn start(&self) -> Vec<thread::JoinHandle<()>> {
        let config = &self.config;
        let mut threads = Vec::new();

        // syslog / CEF from open-appsec's Log Trigger
        if config.syslog.enabled {
            let (spool, level) = (self.spool.clone(), config.openappsec_logs.min_level.clone());
            let on_line: syslog::OnLine = Arc::new(move |line: String, source: &'static str| {
                Agent::take_line(&spool, &level, &line, source, None)
            });
            let host = config.syslog.host.clone();
            let mut listening = Vec::new();
            if config.syslog.udp_port > 0 {
                match syslog::listen_udp(&host, config.syslog.udp_port, on_line.clone(), self.stop.clone()) {
                    Ok(()) => listening.push(format!("udp {}:{}", host, config.syslog.udp_port)),
                    Err(e) => self.status.failed("syslog", &format!("can't listen on udp {}:{}: {}", host, config.syslog.udp_port, e)),
                }
            }
            if config.syslog.tcp_port > 0 {
                match syslog::listen_tcp(&host, config.syslog.tcp_port, on_line, self.stop.clone()) {
                    Ok(()) => listening.push(format!("tcp {}:{}", host, config.syslog.tcp_port)),
                    Err(e) => self.status.failed("syslog", &format!("can't listen on tcp {}:{}: {}", host, config.syslog.tcp_port, e)),
                }
            }
            if !listening.is_empty() {
                self.status.ok("syslog", Some(json!({"listening": listening})));
            }
        } else {
            self.status.disabled("syslog", "turned off in the config");
        }

        // Prometheus
        if config.prometheus.enabled {
            let (spool, status, conf) = (self.spool.clone(), self.status.clone(), config.prometheus.clone());
            threads.push(self.every("prometheus", config.intervals.prometheus, move || {
                // One stall is open-appsec catching its breath, not an outage: try again once before reporting it.
                let text = client::fetch_text(&conf.url, conf.timeout).or_else(|_| {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    client::fetch_text(&conf.url, conf.timeout)
                })?;
                let samples = prom::parse(&text);
                if samples.is_empty() {
                    return Err("the endpoint answered but exposed no samples".into());
                }
                let count = samples.len();
                spool.put("metrics", &json!({"item_id": format!("pm-{}", util::random_hex()), "scraped_at": util::now_rfc3339(),
                                             "samples": samples})).map_err(|e| e.to_string())?;
                status.ok("prometheus", Some(json!({"samples": count})));
                Ok(())
            }));
        } else {
            self.status.disabled("prometheus", "turned off in the config");
        }

        // open-appsec's local logs, and NGINX's
        let checkpoints = Arc::new(Checkpoints::open(Path::new(&config.state_dir).join("checkpoints.json")));
        let oa = config.openappsec_logs.clone();
        let oa_tailer = Tailer::new(oa.paths.clone(), &oa.start_at);
        let ng = config.nginx.clone();
        let (found_access, found_error) = if self.nginx_on { nginx::discover(&ng.config_paths) } else { Default::default() };
        let pick = |listed: &Vec<String>, found: BTreeMap<String, Option<String>>, fallback: &str| -> BTreeMap<String, Option<String>> {
            if !listed.is_empty() {
                listed.iter().map(|p| (p.clone(), None)).collect()
            } else if !found.is_empty() {
                found
            } else {
                [(fallback.to_string(), None)].into_iter().collect()
            }
        };
        let access = pick(&ng.access_logs, found_access, "/var/log/nginx/access.log");
        let error = pick(&ng.error_logs, found_error, "/var/log/nginx/error.log");
        let vhosts: BTreeMap<String, Option<String>> = access.iter().chain(error.iter()).map(|(k, v)| (k.clone(), v.clone())).collect();
        let access_tailer = Tailer::new(access.keys().cloned().collect(), &ng.start_at);
        let error_tailer = Tailer::new(error.keys().cloned().collect(), &ng.start_at);
        if !self.nginx_on {
            self.status.disabled("nginx", "NGINX isn't installed here");
        }
        let (spool, status, nginx_on, min_level) = (self.spool.clone(), self.status.clone(), self.nginx_on, oa.min_level.clone());
        let stop = self.stop.clone();
        threads.push(
            thread::Builder::new()
                .name("tail".into())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        if oa.enabled {
                            let files = oa_tailer.files();
                            for path in &files {
                                for (offset, line) in oa_tailer.read(&checkpoints, path, 5000) {
                                    if !line.trim().is_empty() {
                                        Agent::take_line(&spool, &min_level, &line, path, Some(offset));
                                    }
                                }
                            }
                            status.ok("openappsec_logs", Some(json!({"files": files.len()})));
                        }
                        if nginx_on {
                            for (tailer, kind) in [(&access_tailer, "access"), (&error_tailer, "error")] {
                                for path in tailer.files() {
                                    for (offset, line) in tailer.read(&checkpoints, &path, 5000) {
                                        let parsed = if kind == "access" { logs::nginx_access(&line) } else { logs::nginx_error(&line) };
                                        let mut item = parsed.unwrap_or_else(|| {
                                            json!({"occurred_at": util::now_rfc3339(), "message": line.chars().take(50_000).collect::<String>()})
                                        });
                                        item["item_id"] = json!(logs::line_id("ngx", &path, offset, &line));
                                        item["kind"] = json!(kind);
                                        item["raw"] = json!(line.chars().take(50_000).collect::<String>());
                                        item["source"] = json!(path);
                                        item["vhost"] = json!(vhosts.get(&path).cloned().flatten());
                                        let _ = spool.put("nginx", &item);
                                    }
                                }
                            }
                            status.ok("nginx", Some(json!({"access_logs": access_tailer.files().len(), "error_logs": error_tailer.files().len()})));
                        }
                        thread::sleep(Duration::from_millis(TAIL_EVERY_MS));
                    }
                })
                .expect("can't start a thread"),
        );

        // server health
        let processes = config.processes.clone();
        if config.health.enabled {
            let (spool, status, cpu) = (self.spool.clone(), self.status.clone(), Arc::new(system::CpuMeter::new()));
            let processes = processes.clone();
            let nginx_on = self.nginx_on;
            threads.push(self.every("health", config.intervals.health, move || {
                let states = system::process_states(&[("openappsec", &processes.openappsec), ("nginx", &processes.nginx)], nginx_on);
                let snapshot = system::snapshot(&cpu, states, spool.stats(), status.collectors());
                spool.put("health", &snapshot).map_err(|e| e.to_string())?;
                status.ok("health", None);
                Ok(())
            }));
        }

        // heartbeat: straight to GodEye, not through the spool
        let (spool, status, client, host, nginx_on) =
            (self.spool.clone(), self.status.clone(), self.client.clone(), self.hostname.clone(), self.nginx_on);
        threads.push(self.every("heartbeat", config.intervals.heartbeat, move || {
            status.flush_failures();
            let me = status.snapshot();
            let body = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "hostname": host,
                "started_at": me["started_at"],
                "uptime_seconds": me["uptime_seconds"],
                "queue": spool.stats(),
                "collectors": me["collectors"],
                "processes": system::process_states(&[("openappsec", &processes.openappsec), ("nginx", &processes.nginx)], nginx_on),
            });
            let answer = client.heartbeat(&body);
            if answer.ok() {
                status.ok("heartbeat", None);
                Ok(())
            } else {
                Err(format!("GodEye answered {}: {}", answer.status, answer.message()))
            }
        }));

        // sender
        let sender = Sender::new(self.spool.clone(), self.client.clone(), self.status.clone(), config.queue.batch_items,
                                 config.queue.batch_bytes, self.hostname.clone());
        let (interval, stop) = (config.intervals.send, self.stop.clone());
        threads.push(thread::Builder::new().name("sender".into()).spawn(move || sender.run(interval, stop)).expect("can't start a thread"));

        eprintln!("godeye-agent {} running ({} threads)", env!("CARGO_PKG_VERSION"), threads.len());
        threads
    }

    pub fn run_forever(self) -> Result<(), String> {
        signal_hook::flag::register(signal_hook::consts::SIGTERM, self.stop.clone()).map_err(|e| e.to_string())?;
        signal_hook::flag::register(signal_hook::consts::SIGINT, self.stop.clone()).map_err(|e| e.to_string())?;
        let threads = self.start();
        for thread in threads {
            let _ = thread.join();
        }
        eprintln!("stopped");
        Ok(())
    }
}

/// A test event and a health snapshot, sent straight to GodEye: what an operator runs to see an install work end to end.
pub fn send_test(config: &Config) -> Result<Value, String> {
    let client = Client::new(&config.server_url, &key::read(&config.key_file)?);
    let reference = format!("godeye-test-{}", util::random_hex());
    let raw = format!(
        "<133>1 {} {} godeye-agent - - title='GodEye test event' eventReferenceId='{}' securityAction='Detect' \
         waapIncidentType='GodEye Agent Test' eventSeverity='Info' sourceIp='127.0.0.1' httpUriPath='/godeye-agent-test'",
        util::now_rfc3339(), hostname(), reference
    );
    let (format, fields) = events::parse(&raw);
    let batch = json!({
        "batch_id": format!("test-{}", util::random_hex()),
        "sent_at": util::now_rfc3339(),
        "agent_version": env!("CARGO_PKG_VERSION"),
        "hostname": hostname(),
        "events": [{"item_id": events::item_id(&fields, &raw), "format": format, "raw": raw, "fields": fields, "source": "send-test"}],
        "health": [system::snapshot(&system::CpuMeter::new(), json!({}), json!({}), json!({}))],
    });
    let answer = client.telemetry(&batch);
    if answer.ok() {
        Ok(json!({"event_reference_id": reference, "answer": answer.body}))
    } else {
        Err(format!("GodEye answered {}: {}", answer.status, answer.message()))
    }
}
