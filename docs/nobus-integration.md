# GodEye for Nobus

How Nobus provisions, manages and reads GodEye agents. Every call below uses the management token:

```http
Authorization: Bearer <GODEYE_MANAGEMENT_TOKENS value>
```

The same API, with every request and a real answer for each route, is browsable at `/docs` (Swagger) and `/redoc`, and
machine-readable at `/openapi.json` (for generating a client).

Errors always look like `{"error": "<code>", "message": "<words>", "details": …}`. Lists take `?page=&per_page=` (up to 500)
and answer `{data, page, per_page, total, pages}`. Time windows take `?since=&until=` (ISO 8601, default the last 24 hours,
at most 400 days). Trailing slashes are optional.

## The provisioning flow

1. A customer gets a WAF deployment in Nobus.
2. Nobus creates an agent, passing its own deployment id as `external_reference`:

   ```http
   POST /api/v1/agents/
   {"name": "Production WAF 01", "external_reference": "nobus-deployment-123",
    "metadata": {"environment": "production", "region": "lagos"}}
   ```

   ```json
   201 {"id": "agt_…", "status": "pending", "connection": "never_connected", "api_key": "gde_live_…", …}
   ```

   `api_key` appears **only in this answer** (and in a rotation's). Store it encrypted or hand it straight to the agent.
3. Nobus copies the `godeye-agent` binary to the server (it's one static file, nothing else to install) and gives it the key
   on stdin (never as an argument):

   ```bash
   printf '%s\n' "$GODEYE_KEY" | sudo ./godeye-agent install --url https://godeye.example.com --key-stdin
   ```

   It checks the key with `GET /api/v1/agent/me`, copies itself to `/usr/local/bin`, stores the key root-only in
   `/etc/godeye/agent.key` and starts the `godeye-agent` systemd service.

4. The agent's first call turns it `active`; it sends telemetry from then on.
5. Nobus reads health, events, metrics and analytics (below).
6. When the deployment goes away: `POST /api/v1/agents/{id}/revoke/` (keeps history) or `DELETE /api/v1/agents/{id}/`
   (removes the agent and all its telemetry).

Find an agent by deployment: `GET /api/v1/agents/?external_reference=nobus-deployment-123`.

## Agents

| Call | What |
|---|---|
| `POST /api/v1/agents/` | create; answers the key once |
| `GET /api/v1/agents/` | list; `status`, `connection` (online, offline, never_connected), `external_reference`, `q` (name) |
| `GET /api/v1/agents/{id}/` | one agent, its keys (ids, use, expiry; never the key) and open alert count |
| `PATCH /api/v1/agents/{id}/` | change `name`, `external_reference`, `metadata` (never its id or keys) |
| `DELETE /api/v1/agents/{id}/` | delete with all its telemetry |
| `POST /api/v1/agents/{id}/rotate-key/` | new key; `{"grace_seconds": 600}` keeps the old ones working that long, `0` stops them now |
| `POST /api/v1/agents/{id}/revoke/` | every key stops at once; rotate a key to bring the agent back |
| `POST /api/v1/agents/{id}/disable/` · `/enable/` | refuse (403) / accept its telemetry again; keys are kept |
| `PUT /api/v1/agents/{id}/login/` | set the username and password clients sign in with to read this agent (see below) |
| `PUT /api/v1/agents/{id}/login/password/` | change only the password (`{"password": "…"}`); the username stays, every read token stops |
| `DELETE /api/v1/agents/{id}/login/` | remove the login; every read token for the agent stops at once |

Rotation without reinstalling: rotate with a grace period, deliver the new key with
`printf '%s\n' "$NEW_KEY" | sudo godeye-agent set-key --key-stdin`, and the old key expires by itself.

`status` is the lifecycle (pending, active, disabled, revoked); `connection` is whether it's talking to GodEye (online when its
last heartbeat is within `GODEYE_OFFLINE_AFTER_SECONDS`, 120 by default).

## One agent's telemetry

| Call | What |
|---|---|
| `GET /api/v1/agents/{id}/health/` | latest server health, processes (open-appsec, NGINX, agent), queue, collectors, recent failures, open alerts |
| `GET /api/v1/agents/{id}/heartbeat/` | last heartbeat, seconds since, version, what the agent reported |
| `GET /api/v1/agents/{id}/activity/` | counts of everything it sent in a window |
| `GET /api/v1/agents/{id}/delivery-status/` | last batch, batches per hour/day, its queue, drops |
| `GET /api/v1/agents/{id}/metrics/` | `view=series` (each series' latest value, default), `view=hourly` (rollups: increase, min, max, last, average), `view=samples&name=…` (raw); filter `name=` or `prefix=` |
| `GET /api/v1/agents/{id}/events/` | security events; `action`, `incident_type`, `severity`, `source_ip`, `event_reference_id`, `path`, `include_raw=true` |
| `GET /api/v1/agents/{id}/logs/` | `kind=operational` (default; `level`, `category`, `q`), `nginx_access` (`status`, `q` on the path), `nginx_error` (`level`, `q`) |
| `GET /api/v1/agents/{id}/health-history/` | health snapshots over time |
| `GET /api/v1/agents/{id}/failures/` | collection failures; `collector` |

A security event:

```json
{"id": 41, "event_reference_id": "4c9d…", "occurred_at": "2026-12-01T09:59:30Z", "severity": "High",
 "confidence": "Very High", "action": "Prevent", "incident_type": "SQL Injection",
 "source": {"ip": "203.0.113.9", "port": null, "country": null, "identifier": null},
 "request": {"host": "shop.example.com", "method": "POST", "uri_path": "/login", "uri_query": null},
 "match": {"location": "body", "parameter": "username", "sample": null, "reason": "SQLi pattern", "indicators": null},
 "practice": {…}, "rule_id": null, "source_format": "syslog", "fields": {"…every field open-appsec sent…"}}
```

## Analytics (all agents, or `?agent_id=` / `?external_reference=`)

| Call | What |
|---|---|
| `GET /api/v1/analytics/overview/` | agents by status, online/offline, requests and blocks, events by action, open alerts |
| `GET /api/v1/analytics/traffic/` | per hour: requests, blocked, 2xx/4xx/5xx (from open-appsec's counters) |
| `GET /api/v1/analytics/attacks/` | security events per hour, and attacks by type from the counters |
| `GET /api/v1/analytics/attack-categories/` | events by incident type |
| `GET /api/v1/analytics/top-source-ips/` | the busiest attacking addresses (`limit`, up to 500) |
| `GET /api/v1/analytics/blocked-requests/` | blocks per hour and by protection (WAF, API, bots, overrides) |
| `GET /api/v1/analytics/threat-levels/` | requests by threat level, events by severity |

Answers are cached for 30 seconds (the window is rounded to the minute).

## Alerts

`GET /api/v1/alerts/` — open by default; `status=open|resolved|all`, `agent_id`, `severity`, `rule`.
Rules: `agent_offline`, `openappsec_down`, `nginx_down`, `disk_low`, `queue_backlog`, `telemetry_dropped`,
`collection_failing`, `attack_spike`. One open alert per agent and rule; it resolves by itself when the condition stops.

## Reading one agent with a username and password

For a client that should see one agent's data and nothing else (a customer's own dashboard, a script on their side), Nobus
gives the agent a login instead of handing out the management token:

```http
PUT /api/v1/agents/{id}/login/
Authorization: Bearer <management token>

{"username": "shop-waf", "password": "at least twelve characters"}
```

Usernames are 3–64 characters (letters, digits, `. _ @ -`), stored in lower case and unique across agents (409
`username_taken`). Passwords are 12–72 bytes and kept only as a bcrypt hash. `GET /api/v1/agents/{id}/` shows
`login: {username, password_set_at, locked_until}` or `null`.

To change only the password, keeping the username:

```http
PUT /api/v1/agents/{id}/login/password/
Authorization: Bearer <management token>

{"password": "a brand new password"}
```

Only the management token can set, change or remove a login: a read token or the agent's own key gets 403, and an agent
without a login answers 409 `no_login`. Any of these ends every read token issued before and clears a lockout, and each one
is in the agent's audit log (`login_set`, `password_changed`, `login_removed`).

The client signs in, then sends the read token as a Bearer token:

```http
POST /api/v1/auth/token/
{"username": "shop-waf", "password": "…"}

200 {"access_token": "gdt_…", "token_type": "bearer", "expires_in": 3600, "expires_at": "…", "agent": {"id": "agt_…", "name": "…"}}
```

| Call | With a read token |
|---|---|
| `GET /api/v1/agents/{its id}/` and every `GET /api/v1/agents/{its id}/…` telemetry route above | yes (no keys or login in the answer) |
| `GET /api/v1/analytics/…` | yes, always narrowed to its agent; another `agent_id` or `external_reference` is 403 |
| `GET /api/v1/alerts/` | yes, its agent's only; another `agent_id` is 403 |
| `GET /api/v1/auth/me/` · `POST /api/v1/auth/logout/` | which agent it reads · end this token now |
| another agent, the agent list, the audit log, any change, `/api/v1/agent/*` | no (403, or 401 on the agent routes) |

Tokens last `GODEYE_ACCESS_TOKEN_MINUTES` (60); sign in again when one expires (401 `token_expired`). A wrong username and a
wrong password both answer 401 `invalid_login`. `GODEYE_LOGIN_MAX_FAILURES` (10) wrong passwords in a row lock that username
for `GODEYE_LOGIN_LOCK_MINUTES` (15): 429 `login_locked` with `Retry-After`. Revoking the agent ends its tokens and refuses
sign-in (403 `agent_revoked`); a disabled agent can still be read.
