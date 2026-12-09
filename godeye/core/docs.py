"""The API documentation: what /openapi.json, Swagger (/docs) and ReDoc (/redoc) say beyond what the routes declare.

Sillo builds the document from the routes. This finishes it in one place, so the route files stay about behaviour:

- the three credentials as security schemes, and on every operation the ones it really accepts (the same rules as
  ``godeye.core.auth``: ``tests/test_openapi.py`` checks the document against the running app);
- a description and a stable ``operationId`` for every operation;
- the error answers each operation can give, all in the one error shape;
- a real answer as each operation's example, captured by ``scripts/openapi_examples.py``;
- no duplicate HEAD operations (HEAD works on every GET route, it just isn't listed).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

EXAMPLES = Path(__file__).resolve().parent.parent / "openapi_examples.json"

INTRO = """\
Central telemetry, security monitoring and agent management for independently deployed **open-appsec** WAF servers.

One **agent** is one monitored WAF server. It sends its telemetry here over HTTPS; GodEye never connects to it.

## Credentials

Every call except `/healthz` and signing in sends one credential as a Bearer token: `Authorization: Bearer <credential>`.
They never mix: each one is refused on the others' routes.

| Credential | Looks like | Who has it | What it can do |
|---|---|---|---|
| **Management token** | anything set in `GODEYE_MANAGEMENT_TOKENS` | Nobus | everything under `/api/v1/agents`, `/api/v1/analytics`, `/api/v1/alerts` |
| **Agent key** | `gde_<env>_<key id>_<secret>` | one agent, from creation or rotation | send its own telemetry (`/api/v1/agent/*`) and nothing else |
| **Read token** | `gdt_<token id>_<secret>` | a client that signed in with an agent's username and password | read that one agent's data, for 60 minutes |

To get a read token: Nobus gives the agent a login (`PUT /api/v1/agents/{agent_id}/login/`), and the client signs in with
`POST /api/v1/auth/token/`. Only the management token can set, change or remove a login.

## Conventions

- **Errors** always answer `{"error": "<code>", "message": "<words>", "details": …}`; the code is stable, the words aren't.
- **Lists** take `page` and `per_page` (up to 500) and answer `{data, page, per_page, total, pages}`.
- **Time windows** take `since` and `until` (ISO 8601). The default is the last 24 hours, the most is 400 days.
- **Times** are UTC, ISO 8601 with a `Z`.
- **Trailing slashes** are optional.
"""

TAGS = [
    {
        "name": "agents",
        "description": "Provisioning and managing agents, their keys and their login (management token), and reading one "
        "agent's telemetry (management token, or a read token for that agent).",
    },
    {
        "name": "sign-in",
        "description": "Signing in with an agent's username and password for a read token, and using it.",
    },
    {
        "name": "analytics",
        "description": "Reports over every agent, or one agent or deployment. A read token always gets its own agent.",
    },
    {"name": "alerts", "description": "Alerts GodEye raises by itself and resolves when the condition stops."},
    {"name": "agent", "description": "What the agent on each WAF server calls, with its own key."},
    {"name": "service", "description": "Load balancer checks."},
]

SCHEMES = {
    "managementToken": {
        "type": "http",
        "scheme": "bearer",
        "description": "Nobus's management token, one of the values in `GODEYE_MANAGEMENT_TOKENS`.",
    },
    "readToken": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "gdt_<token id>_<secret>",
        "description": "From `POST /api/v1/auth/token/`. Reads only the agent it was issued for, and expires.",
    },
    "agentKey": {
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "gde_<env>_<key id>_<secret>",
        "description": "The agent's own key, shown once when the agent is created or its key rotated.",
    },
}

MANAGEMENT = [{"managementToken": []}]
READ = [{"managementToken": []}, {"readToken": []}]
READ_TOKEN = [{"readToken": []}]
AGENT_KEY = [{"agentKey": []}]

ERROR_SCHEMA = {
    "type": "object",
    "required": ["error", "message"],
    "properties": {
        "error": {"type": "string", "description": "A stable code to branch on", "example": "agent_not_found"},
        "message": {"type": "string", "description": "What went wrong, in words", "example": "No agent agt_…."},
        "details": {"description": "More about it, when there is more (for 422: every field that failed)"},
    },
}

#: Every error a status can mean here, as (code, message) for the example
ERRORS: dict[int, tuple[str, str, str]] = {
    400: (
        "Not for this credential",
        "not_a_read_token",
        "This answers for read tokens; the management token reads every agent.",
    ),
    401: (
        "No credential, or one that isn't valid, has expired or was revoked",
        "unauthorized",
        "Send the management token as a Bearer token.",
    ),
    403: ("A valid credential that can't do this", "forbidden", "A read token only reads its own agent's data."),
    404: ("No agent with that id", "agent_not_found", "No agent agt_0123456789abcdefghij."),
    409: ("Conflicts with the agent's state", "username_taken", "Another agent already signs in as shop-waf."),
    413: (
        "The request is too large",
        "payload_too_large",
        "A request carries at most 8388608 bytes; send smaller batches.",
    ),
    422: ("The request failed validation", "invalid_request", "password: String should have at least 12 characters"),
    429: (
        "Sign-in locked after too many wrong passwords",
        "login_locked",
        "Too many wrong passwords; try again later.",
    ),
    503: (
        "No management token is configured",
        "management_disabled",
        "No management token is configured on this GodEye.",
    ),
}

#: Per operation: its id, its description, and the errors beyond the ones its credential and path already imply
OPERATIONS: dict[str, tuple[str, str, tuple[int, ...]]] = {
    "post /api/v1/agents": (
        "createAgent",
        "Creates an agent in `pending` state and its first key. **The key is in this answer only**: GodEye keeps just a "
        "hash of it. Install it on the WAF server; the agent becomes `active` the first time it calls in.\n\n"
        "`external_reference` is Nobus's own id for the deployment, opaque to GodEye, and searchable.",
        (),
    ),
    "get /api/v1/agents": (
        "listAgents",
        "Every agent, newest first. Filter by lifecycle `status` (pending, active, disabled, revoked), by `connection` "
        "(online: heartbeat within `GODEYE_OFFLINE_AFTER_SECONDS`; offline; never_connected), by `external_reference`, "
        "or by `q` (part of the name).",
        (),
    ),
    "get /api/v1/agents/{agent_id}": (
        "getAgent",
        "One agent. With the management token it includes its keys (ids, use and expiry, never the key itself), its "
        "login (username and when the password was set, never the password) and the number of open alerts. With a read "
        "token, only the agent's own fields.",
        (),
    ),
    "patch /api/v1/agents/{agent_id}": (
        "updateAgent",
        "Changes `name`, `external_reference` or `metadata`; only the fields sent. An agent's id, keys and login can't "
        "be changed here.",
        (),
    ),
    "delete /api/v1/agents/{agent_id}": (
        "deleteAgent",
        "Deletes the agent with its keys, login, read tokens and all its telemetry. Its audit log is kept. To stop an "
        "agent but keep its history, revoke it instead.",
        (),
    ),
    "post /api/v1/agents/{agent_id}/rotate-key": (
        "rotateAgentKey",
        "Issues a new key, **shown in this answer only**. The agent's other keys stop at once, or after `grace_seconds` "
        "(up to 7 days) so the new key can reach the server first: deliver it with "
        "`printf '%s\\n' \"$NEW_KEY\" | sudo godeye-agent set-key --key-stdin`. Rotating a revoked agent's key brings it back.",
        (),
    ),
    "post /api/v1/agents/{agent_id}/revoke": (
        "revokeAgent",
        "Every key stops at once (401) and the agent's read tokens stop working. History is kept. Rotate a key to bring "
        "it back.",
        (),
    ),
    "post /api/v1/agents/{agent_id}/disable": (
        "disableAgent",
        "Refuses the agent's telemetry (403) until it is enabled again. Its keys, login and data are kept, and its data "
        "can still be read.",
        (409,),
    ),
    "post /api/v1/agents/{agent_id}/enable": (
        "enableAgent",
        "Accepts a disabled agent's telemetry again. A revoked agent can't be enabled (409): rotate its key instead.",
        (409,),
    ),
    "get /api/v1/agents/{agent_id}/audit": (
        "getAgentAudit",
        "Who changed what about the agent, newest first: created, updated, activated, disabled, enabled, revoked, "
        "key_rotated, login_set, password_changed, login_removed, deleted. Names which management token acted (by its "
        "position in `GODEYE_MANAGEMENT_TOKENS`), never a key, token or password. Kept after the agent is deleted.",
        (),
    ),
    "put /api/v1/agents/{agent_id}/login": (
        "setAgentLogin",
        "Sets the username and password a client signs in with (`POST /api/v1/auth/token/`) to read this agent's data. "
        "**Management token only.**\n\n"
        "- `username`: 3–64 characters (letters, digits, `. _ @ -`), stored in lower case, unique across agents (409 "
        "`username_taken`).\n"
        "- `password`: 12–72 bytes, kept only as a bcrypt hash and never returned.\n\n"
        "Setting it again replaces both, ends every read token issued before, and clears a lockout.",
        (409,),
    ),
    "put /api/v1/agents/{agent_id}/login/password": (
        "changeAgentPassword",
        "Changes only the password of the agent's existing login; the username stays. **Management token only**: a read "
        "token or the agent's key gets 403. Every read token issued before stops at once, and a lockout clears. An agent "
        "without a login answers 409 `no_login`.",
        (409,),
    ),
    "delete /api/v1/agents/{agent_id}/login": (
        "removeAgentLogin",
        "Removes the username and password. Every read token for the agent stops at once and nobody can sign in for it "
        "until a login is set again.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/health": (
        "getAgentHealth",
        "The server's latest health: CPU, load, memory, every disk, uptime, whether open-appsec, NGINX and the agent are "
        "running, the agent's local queue and collectors, collection failures in the last hour, and open alerts.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/heartbeat": (
        "getAgentHeartbeat",
        "When the agent last checked in, seconds since, whether it counts as online, its version and hostname, and "
        "what it reported about itself.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/activity": (
        "getAgentActivity",
        "Counts of everything the agent sent in the window: batches, metric samples, security events, logs, NGINX "
        "lines, health snapshots and failures.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/delivery-status": (
        "getAgentDeliveryStatus",
        "Whether telemetry is getting through: the last batch, batches in the last hour and day, the agent's queue and "
        "anything it dropped for lack of disk.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/metrics": (
        "getAgentMetrics",
        "open-appsec's Prometheus metrics, three ways:\n\n"
        "- `view=series` (default): each series' latest value.\n"
        "- `view=hourly`: hourly rollups in the window (increase for counters, min, max, last, average).\n"
        "- `view=samples&name=…`: raw samples of one metric.\n\n"
        "Narrow with `name=` or `prefix=`.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/events": (
        "getAgentEvents",
        "Security events, newest first, normalised from open-appsec's Log Trigger (syslog or CEF) and its log files: "
        "action, incident type, severity, source, request, the match, and every original field. Filter by `action`, "
        "`incident_type`, `severity` (several, comma separated), `source_ip`, `event_reference_id`, `path`, or `q`. "
        "`include_raw=true` adds the original line.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/logs": (
        "getAgentLogs",
        "Logs, newest first. `kind=operational` (default): open-appsec's own logs, filtered by `level`, `category` "
        "(startup, policy, connectivity…) and `q`. `kind=nginx_access`: by `status` and `q` on the path. "
        "`kind=nginx_error`: by `level` and `q`.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/health-history": (
        "getAgentHealthHistory",
        "Health snapshots over the window, newest first, for charts of CPU, memory, disk and queue.",
        (),
    ),
    "get /api/v1/agents/{agent_id}/failures": (
        "getAgentFailures",
        "Collection failures the agent reported: which collector, why, and how many times. Filter by `collector`.",
        (),
    ),
    "post /api/v1/auth/token": (
        "signIn",
        "Signs in with an agent's username and password and answers a **read token** for that agent. Send it as "
        "`Authorization: Bearer gdt_…` to read the agent, its telemetry, analytics and alerts.\n\n"
        "- The token lasts `GODEYE_ACCESS_TOKEN_MINUTES` (60); sign in again when it expires (401 `token_expired`).\n"
        "- A wrong username and a wrong password both answer 401 `invalid_login`.\n"
        "- `GODEYE_LOGIN_MAX_FAILURES` (10) wrong passwords in a row lock the username for `GODEYE_LOGIN_LOCK_MINUTES` "
        "(15): 429 `login_locked` with `Retry-After`.\n"
        "- A revoked agent can't be signed in to (403 `agent_revoked`).",
        (401, 403, 422, 429),
    ),
    "get /api/v1/auth/me": (
        "getReadTokenAgent",
        "The agent this read token reads, and the username it signed in with.",
        (400,),
    ),
    "post /api/v1/auth/logout": (
        "signOut",
        "Ends this read token now. Other tokens for the same agent keep working.",
        (400,),
    ),
    "get /api/v1/analytics/overview": (
        "getAnalyticsOverview",
        "Agents by status and connection, requests and blocks (from open-appsec's counters), security events by "
        "action, and open alerts, over the window.",
        (),
    ),
    "get /api/v1/analytics/traffic": (
        "getAnalyticsTraffic",
        "Requests, blocks and response classes per hour, from open-appsec's counters.",
        (),
    ),
    "get /api/v1/analytics/attacks": (
        "getAnalyticsAttacks",
        "Security events per hour, and attacks by type from the counters.",
        (),
    ),
    "get /api/v1/analytics/attack-categories": (
        "getAnalyticsAttackCategories",
        "Security events by incident type (SQL injection, cross-site scripting…).",
        (),
    ),
    "get /api/v1/analytics/top-source-ips": (
        "getAnalyticsTopSourceIps",
        "The source addresses behind the most security events, up to `limit` (20, at most 500).",
        (),
    ),
    "get /api/v1/analytics/blocked-requests": (
        "getAnalyticsBlockedRequests",
        "Blocked requests per hour and by protection.",
        (),
    ),
    "get /api/v1/analytics/threat-levels": (
        "getAnalyticsThreatLevels",
        "Requests by threat level (from the counters) and security events by severity.",
        (),
    ),
    "get /api/v1/analytics/dashboard": (
        "getAnalyticsDashboard",
        "Everything an AppSec dashboard shows in one call: traffic, malicious activity, actions taken, top sources, "
        "a timeline, threat levels and the most attacked assets. One agent's dashboard is always current; the rest "
        "are cached for 30 seconds.",
        (),
    ),
    "get /api/v1/alerts": (
        "listAlerts",
        "Alerts, newest first: open ones by default (`status=open|resolved|all`). Filter by `agent_id`, `severity` and "
        "`rule`: agent_offline, openappsec_down, nginx_down, disk_low, queue_backlog, telemetry_dropped, "
        "collection_failing, attack_spike. There is one open alert per agent and rule; it resolves by itself. A read "
        "token sees only its agent's.",
        (),
    ),
    "get /api/v1/agent/me": (
        "agentWhoAmI",
        "Which agent this key belongs to: the agent's connectivity check (`godeye-agent check`). The first call with a "
        "new agent's key makes it `active`.",
        (),
    ),
    "post /api/v1/agent/heartbeat": (
        "agentHeartbeat",
        "The agent is alive: its version, hostname, uptime, local queue, collectors and processes. Sent every 30 seconds; "
        "an agent without one for `GODEYE_OFFLINE_AFTER_SECONDS` counts as offline.",
        (),
    ),
    "post /api/v1/agent/telemetry": (
        "agentTelemetry",
        "A batch of telemetry: metric scrapes, security events, operational and NGINX logs, health and collection "
        "failures. It is acknowledged only once stored in one transaction. Sending the same `batch_id` again is safe "
        "(answered as a duplicate), and every item's `item_id` keeps it from being stored twice. The agent is the one "
        "the key belongs to; an `agent_id` in the body is ignored. At most `GODEYE_MAX_BATCH_ITEMS` items and "
        "`GODEYE_MAX_BODY_BYTES` per request.",
        (413,),
    ),
    "get /healthz": (
        "health",
        "Liveness and whether the database answers. No credential: for load balancers. 503 when the database doesn't.",
        (),
    ),
}

#: Under /api/v1/agents/{agent_id}/, GET routes a read token may not call (see godeye.core.auth.NOT_FOR_READERS)
MANAGEMENT_ONLY_READS = {"/api/v1/agents", "/api/v1/agents/{agent_id}/audit"}


def security_of(method: str, path: str) -> list[dict] | None:
    """The credentials an operation accepts: the same rules as godeye.core.auth."""
    if path == "/healthz" or (method, path) == ("post", "/api/v1/auth/token"):
        return None
    if path.startswith("/api/v1/agent/"):
        return AGENT_KEY
    if path.startswith("/api/v1/auth/"):
        return READ_TOKEN
    if path.startswith(("/api/v1/analytics", "/api/v1/alerts")):
        return READ
    if method == "get" and path.startswith("/api/v1/agents/{agent_id}") and path not in MANAGEMENT_ONLY_READS:
        return READ
    return MANAGEMENT


#: The 401 and 403 examples, in the words each credential really gets
CREDENTIAL_ERRORS = {
    "managementToken": {
        401: ("unauthorized", "Send the management token as a Bearer token."),
        403: ("forbidden", "A read token can't use the management API."),
    },
    "read": {
        401: ("token_expired", "That read token has expired; sign in again."),
        403: ("forbidden", "A read token only reads its own agent's data."),
    },
    "readToken": {401: ("unauthorized", "That read token isn't valid.")},
    "agentKey": {
        401: ("unauthorized", "That agent key isn't valid."),
        403: ("agent_disabled", "This agent is disabled."),
    },
    "signIn": {
        401: ("invalid_login", "Wrong username or password."),
        403: ("agent_revoked", "This agent has been revoked."),
    },
}


def error_response(status: int, code: str | None = None, message: str | None = None) -> dict:
    meaning, default_code, default_message = ERRORS[status]
    message = message or default_message
    return {
        "description": meaning,
        "content": {
            "application/json": {
                "schema": {"$ref": "#/components/schemas/Error"},
                "example": {"error": code or default_code, "message": message, "details": None},
            }
        },
    }


def credential_of(method: str, path: str, security: list[dict] | None) -> str | None:
    if (method, path) == ("post", "/api/v1/auth/token"):
        return "signIn"
    if security is READ:
        return "read"
    return next(iter(security[0])) if security else None


def errors_for(method: str, path: str, security: list[dict] | None, extra: tuple[int, ...], has_input: bool) -> dict:
    statuses = set(extra)
    if security:
        statuses |= {401}
        if security is MANAGEMENT:
            statuses |= {403, 503}
        if security is READ:
            statuses |= {403, 503}
        if security is AGENT_KEY:
            statuses |= {403}
    if "{agent_id}" in path:
        statuses.add(404)
    if has_input:
        statuses.add(422)
    words = CREDENTIAL_ERRORS.get(credential_of(method, path, security) or "", {})
    return {str(s): error_response(s, *words.get(s, (None, None))) for s in sorted(statuses)}


def load_examples() -> dict[str, dict]:
    try:
        return json.loads(EXAMPLES.read_text())
    except FileNotFoundError:
        return {}


def single_examples(node: Any) -> None:
    """Pydantic writes ``examples: [...]`` (JSON Schema); Swagger and ReDoc on OpenAPI 3.0 read ``example``."""
    if isinstance(node, dict):
        if isinstance(node.get("examples"), list) and node["examples"] and "example" not in node:
            node["example"] = node.pop("examples")[0]
        for value in node.values():
            single_examples(value)
    elif isinstance(node, list):
        for value in node:
            single_examples(value)


def finish(spec: dict[str, Any]) -> dict[str, Any]:
    """Complete the document Sillo built (see the module docstring)."""
    examples = load_examples()
    spec["info"]["description"] = INTRO
    spec["tags"] = TAGS
    components = spec.setdefault("components", {})
    components["securitySchemes"] = SCHEMES
    components.setdefault("schemas", {})["Error"] = ERROR_SCHEMA
    for path, item in spec["paths"].items():
        item.pop("head", None)
        for method, operation in item.items():
            if not isinstance(operation, dict) or "responses" not in operation:
                continue
            key = f"{method} {path}"
            operation_id, description, extra = OPERATIONS.get(key, (operation.get("operationId"), None, ()))
            operation["operationId"] = operation_id
            if description:
                operation["description"] = description
            security = security_of(method, path)
            if security:
                operation["security"] = security
            else:
                operation["security"] = []  # public: say so, rather than leave it to a global default
            body = operation.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
            if "properties" not in body and "$ref" not in body:
                operation.pop("requestBody", None)  # Sillo's placeholder on POSTs that take no body
            query = [p for p in operation.get("parameters", []) if p.get("in") != "path"]
            success = examples.get(key)
            status = str(success["status"]) if success else "200"
            answer: dict[str, Any] = {"description": "Created" if status == "201" else "OK"}
            if success and success["body"] is not None:
                answer["content"] = {"application/json": {"schema": {"type": "object"}, "example": success["body"]}}
            elif status == "200":
                answer["content"] = {"application/json": {"schema": {"type": "object"}}}
            if status == "204":
                answer = {"description": "Done; no body"}
            operation["responses"] = {status: answer} | errors_for(
                method, path, security, extra, "requestBody" in operation or bool(query)
            )
    single_examples(components.get("schemas"))
    for item in spec["paths"].values():
        for operation in item.values():
            if isinstance(operation, dict):
                single_examples(operation.get("requestBody"))
    return spec


def install(app) -> None:
    """Finish the document every time Sillo builds it (once per mount prefix, then served from memory)."""
    build = app.openapi.get_openapi

    def built(route, current_prefix: str = ""):
        return finish(build(route, current_prefix=current_prefix))

    app.openapi.get_openapi = built
