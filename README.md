# GodEye

Central telemetry, security monitoring and agent management for independently deployed **open-appsec** WAF installations.

GodEye is a headless, API-first service built on **Sillo**. It has no users, logins or customers: **Nobus** owns customers and
deployments and talks to GodEye over HTTP; GodEye owns **agents** (one per monitored WAF server), their keys and their telemetry.

```
customer server                                   our infrastructure
┌──────────────────────────────────┐              ┌──────────────────────────────┐
│ open-appsec ── Prometheus :7465 ─┐│              │ GodEye (Sillo)               │
│      │  Log Trigger → 127.0.0.1  ││  HTTPS out   │  /api/v1/agent/*  ← agents   │
│      │  /var/log/nano_agent/*    ├┼────────────▶ │  /api/v1/agents/* ← Nobus    │
│ NGINX logs ──────────────────────┤│  (Bearer     │  /api/v1/analytics, alerts   │
│ /proc (CPU, memory, disks)       ││   agent key) │  PostgreSQL · Redis (cache)  │
│ godeye-agent (Rust, queue on disk)│             │  scheduler: alerts, retention│
└──────────────────────────────────┘              └──────────────────────────────┘
```

All traffic is outbound from the customer server. GodEye never connects to a customer server, and the agent never exposes
Prometheus, syslog or open-appsec: it reads them locally.

## What's here

| Path | What |
|---|---|
| `godeye/` | The central service (Sillo 1.3): agents, ingestion, telemetry APIs, analytics, alerts, retention |
| `godeye/migrations/` | Database migrations (`sillo db:migrate`) |
| `docs/nobus-integration.md` | The API for Nobus: provisioning flow, every endpoint, examples |
| `deploy/`, `Dockerfile`, `docker-compose.yml` | Running it |
| `tests/` | Tests: every API, ingestion edge cases, real migrations |

The agent that runs on each WAF server is a separate project, **godeye-agent** (`../godeye-agent`): one static Rust
binary with no runtime, no database and nothing to install on the server. Its end-to-end test runs it against this service.

## Running it

```bash
uv sync
cp .env.example .env            # set DATABASE_URL, GODEYE_MANAGEMENT_TOKENS, GODEYE_KEY_PEPPER
uv run sillo db:migrate         # a release step, never at start-up
uv run sillo dev                # development; production: uvicorn godeye.main:app --workers 4 (see deploy/)
uv run sillo schedule:run       # alerts and retention: exactly one of these per installation
```

With Docker: `POSTGRES_PASSWORD=… docker compose up -d` (PostgreSQL, Redis, a one-off migration, the service, the scheduler).
API docs are served at `/docs` (Swagger), `/redoc` and `/openapi.json`. `/healthz` needs no auth (load balancers).

## Security model

- **Two credentials, never mixed.** Nobus uses a management token (`GODEYE_MANAGEMENT_TOKENS`, several allowed so it can be
  rotated) for `/api/v1/agents`, `/api/v1/analytics` and `/api/v1/alerts`. Each agent uses its own key for `/api/v1/agent/*`
  only. An agent key on a management route is refused (403); the management token is not an agent key (401).
- **Agent keys** are `gde_<env>_<key id>_<32 random bytes>`. Only an HMAC-SHA256 under `GODEYE_KEY_PEPPER` is stored; the key
  is shown once (on creation and rotation), never logged and never returned again. The key id finds the record; the hash is
  compared in constant time. Keys can be revoked (immediately), rotated (immediately or with a grace period), and expire.
- **Identity comes from the key.** An ingest request speaks for the agent its key belongs to; an `agent_id` in the body is
  ignored. An agent can't read telemetry, manage agents or change its own identity.
- **Disabled** agents keep their keys but get 403; **revoked** agents' keys stop at once (401). Rotating a revoked agent's key
  brings it back.

## Delivery guarantees

The agent keeps everything in a SQLite queue on disk until GodEye acknowledges it, and GodEye only acknowledges a batch once
it is stored in one transaction. Batches keep their id across retries (a lost acknowledgement is answered "duplicate"), and
every item carries a stable `item_id` (an event's is its `eventReferenceId`), so nothing is stored twice even after an agent
restart, and the same event read from syslog and from a file is one event. Security events are sent first and dropped last;
when the agent's disk limit is reached it drops metrics first and reports every drop in its heartbeat.

## Telemetry

| Kind | Source on the server | Stored as |
|---|---|---|
| Metrics | open-appsec's Prometheus endpoint (every family, name, type and label as exposed) | samples with counter increases (resets detected), plus hourly rollups for analytics |
| Security events | Log Trigger syslog/CEF to the agent's loopback listener, and `/var/log/nano_agent` | normalised columns (action, incident type, source, request, match…) + every field + the raw line |
| Operational logs | open-appsec's own logs in `/var/log/nano_agent` | level, category (startup, policy, connectivity…), component, message |
| NGINX | access and error logs, paths read from NGINX's config | status, method, path, latency, upstream, vhost, errors |
| Server health | `/proc`, statvfs | CPU, memory, every disk, uptime, load, process states, the agent's queue and collectors |
| Collection failures | the agent's collectors | which collector, why, how many times |

Field names follow open-appsec's [Events/Logs Schema](https://docs.openappsec.io/references/events-logs-schema) and
[Prometheus metrics](https://docs.openappsec.io/prometheus).

## Alerts and retention

The scheduler evaluates rules every minute (agent offline, open-appsec or NGINX down, disk ≥ 90 %, queue backlog, telemetry
dropped, collection failing, attack spike) and opens/resolves one alert per agent and rule. GodEye sends nothing out: Nobus
reads `/api/v1/alerts`. Retention runs hourly (raw metrics 7 days, rollups 400, events 90, logs 30, health 30, by default).

## Tests

```bash
uv run pytest                                                         # SQLite
GODEYE_TEST_POSTGRES=postgres://user:pass@127.0.0.1:5432/postgres uv run pytest tests   # each test on a fresh PostgreSQL database
```

## Not verified against a real open-appsec

The agent was tested with open-appsec's documented formats (syslog, CEF, the Prometheus metric names, `/var/log/nano_agent`),
not against a live open-appsec install. Before rollout, check on one real server: the Prometheus path on port 7465 (the docs
don't give it; the default is `/metrics`), the exposition types it declares (the docs list some metrics as *Average* or *Max*,
which GodEye treats as gauges), the names of its processes, and the format of its local log files.

## Repository layout

- `godeye/`: the central GodEye service (Sillo).
- `agent/`: the GodEye agent (Rust), installed next to open-appsec.
- `deploy/lab/`: a local open-appsec lab and an attack loop to exercise it.
