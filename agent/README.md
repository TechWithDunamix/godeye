# godeye-agent

Runs on each server with open-appsec. It collects the WAF's telemetry locally and delivers it to **GodEye** over outbound
HTTPS. GodEye is the central service; this is the per-server part, built and shipped on its own.

It's **one static binary** (Rust, musl, TLS built in): no runtime, no database, no packages. Copy it to the server and run
it. The queue is plain files on disk, and the key is one root-only file.

## Install

GodEye creates the agent and its key (`POST /api/v1/agents/`; Nobus does this). Give the key to the binary on stdin or at the
hidden prompt. It's never accepted as an argument, because arguments show up in `ps` and shell history.

```bash
sudo ./godeye-agent install --url https://godeye.example.com                    # asks for the key (hidden)
printf '%s\n' "$KEY" | sudo ./godeye-agent install --url https://… --key-stdin  # from automation
```

`install` does the following, in order:

1. Checks the key with GodEye (`GET /api/v1/agent/me`) and stops if it's refused.
2. Copies itself to `/usr/local/bin/godeye-agent`.
3. Writes `/etc/godeye/agent.json`. An existing file is kept, and only `--url` is applied to it.
4. Stores the key in `/etc/godeye/agent.key` (0600).
5. Installs and starts `godeye-agent.service`.

Running `install` again with a newer binary is an upgrade: the config, key and queue are kept.

```bash
sudo godeye-agent status                                         # the service and the queue (pending, oldest, dropped)
sudo godeye-agent check                                          # config, key, connectivity
sudo godeye-agent send-test                                      # one test event, straight to GodEye
printf '%s\n' "$NEW" | sudo godeye-agent set-key --key-stdin     # a rotated key, no reinstall
sudo godeye-agent uninstall [--purge]                            # --purge also removes the binary, key, config and queue
```

| Option | What it does |
|---|---|
| `--no-service` | Don't install the systemd unit; start the agent yourself with `godeye-agent run`. |
| `--allow-insecure` | Allow an `http://` GodEye URL. For tests only. |
| `--config PATH` | Use a config file other than `/etc/godeye/agent.json`. |

## Point open-appsec at it

Checked against open-appsec 1.1.36 (the `agent-unified` NGINX image), where several details differ from its docs.

1. **Security events:** in the local policy (`/ext/appsec/local_policy.yaml` on Docker, then
   `open-appsec-ctl --apply-policy …`), give the log trigger a syslog and/or CEF destination on `127.0.0.1:5514`.
   Write each one as a **single object, not a list**. The published schema shows a list, but open-appsec's parser ignores one
   without any error (`logToSyslog` stays `false` in `/etc/cp/conf/triggers/triggers.policy`).

   ```yaml
   logTriggers:
     - name: default-log-trigger
       appsecLogging: {detectEvents: true, preventEvents: true}
       logDestination:
         cloud: false
         logToAgent: true            # also writes each event to /var/log/nano_agent/*.log*
         syslogService: {address: 127.0.0.1, port: 5514, proto: udp}
         cefService: {address: 127.0.0.1, port: 5514, proto: udp}
   ```

   Both destinations arrive over UDP whatever `proto` says. Values are double-quoted (`key="value"`, with `\=` escapes),
   not the `key='value'` the docs show. Every copy of an event (syslog, CEF, local file) carries the same
   `eventReferenceId`, so GodEye stores it once. The agent listens on loopback only, so nothing is exposed.
2. **Prometheus:** set `PROMETHEUS=true` (an environment variable on the container, or before installing on Linux). It
   serves 17 metric families on port 7465, **IPv6 only** (`:::7465`), so the agent scrapes `http://localhost:7465/metrics`,
   because `127.0.0.1` is refused.
3. **Operational logs:** open-appsec writes JSON lines to `/var/log/nano_agent/*.log`. The HTTP transaction handler keeps
   one file per worker (`.log1` … `.log16`), and all of them are read. Debug files (`.dbg`) and error files (`.err`) are
   not.
4. **NGINX:** found automatically. Log paths are read from `/etc/nginx/nginx.conf` and its includes (the agent never edits
   them). When no `access_log` line exists (open-appsec's own image sets none), NGINX's default `/var/log/nginx/access.log`
   is used.

## Configuration (`/etc/godeye/agent.json`)

Any setting you leave out uses its default:

```json
{
  "server_url": "https://godeye.example.com",
  "key_file": "/etc/godeye/agent.key",
  "state_dir": "/var/lib/godeye-agent",
  "intervals": {"prometheus": 15, "health": 30, "heartbeat": 30, "send": 5},
  "prometheus": {"enabled": true, "url": "http://localhost:7465/metrics", "timeout": 15},
  "syslog": {"enabled": true, "host": "127.0.0.1", "udp_port": 5514, "tcp_port": 5514},
  "openappsec_logs": {"enabled": true, "paths": ["/var/log/nano_agent/*.log", "/var/log/nano_agent/*.log[0-9]", "/var/log/nano_agent/*.log[0-9][0-9]"],
                      "min_level": "info", "start_at": "end"},
  "nginx": {"enabled": "auto", "config_paths": ["/etc/nginx/nginx.conf"], "access_logs": [], "error_logs": [],
            "start_at": "end"},
  "processes": {"openappsec": ["cp-nano-agent", "cp-nano-orchestration", "cp-nano-http-transaction-handler"],
                "nginx": ["nginx"]},
  "queue": {"max_mb": 200, "batch_items": 1000, "batch_bytes": 4000000}
}
```

`start_at: "end"` means existing log history isn't sent on the first start, only what's written after it.

## How it behaves

- Each collector runs in its own thread: syslog, Prometheus, file tailing, health, heartbeat and sending. A slow scrape never
  delays security events.
- Everything goes through the on-disk queue (`state_dir`: append-only segments, a cursor, and the batch in flight). Data leaves
  the queue only after GodEye acknowledges storing it. A batch keeps its id until it's acknowledged, so a restart or a lost
  answer resends the same batch, and GodEye stores it once.
- While GodEye is unreachable, the agent keeps collecting and retries with exponential backoff (with jitter, up to 5 minutes).
- Security events are sent first and dropped last. When the queue reaches `queue.max_mb`, it drops metrics first, then NGINX
  logs, then operational logs, then health. Every drop is counted and reported in the heartbeat.
- When GodEye says a batch is too big (413), the agent splits it. A batch GodEye calls invalid (422) is dropped and counted, so
  the queue can't jam. If the key is refused (401/403), the data is kept and the agent retries slowly.
- Repeated collection failures are reported to GodEye once a minute, with a count.

## Build and test

```bash
make test     # unit tests (cargo test)
make linux    # target/linux/release/godeye-agent: static x86_64 musl binary, built in rust:alpine (only Docker needed)
make e2e      # that binary against a real GodEye (../godeye, or GODEYE_DIR) in a bare ubuntu:24.04 container
```

The end-to-end test does the following against a real GodEye:

1. Installs the agent with `install --key-stdin`.
2. Feeds it every source: a Prometheus stand-in, syslog datagrams, open-appsec and NGINX log files, and server health.
3. Checks that each item arrives once.
4. Stops GodEye, sends events while it's down, starts it again, and checks that every queued event arrives exactly once.
5. Runs `send-test`, rotates the key, and checks that the old key is refused and `set-key` installs the new one.
