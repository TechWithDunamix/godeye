"""Capture a real answer from every route for the API docs: ``uv run python scripts/openapi_examples.py``.

It starts GodEye on a throwaway SQLite database, provisions two agents, sends them a realistic batch of telemetry, gives one
a login and signs in, then calls every route and writes what came back to ``godeye/openapi_examples.json``. The docs show
those answers as each route's example, so the examples are what the API really returns, not something written by hand.
Run it again after changing what a route answers (``tests/test_openapi.py`` fails when a documented route has no example).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
os.environ["SILLO_ENV_FILE"] = ""

from helpers import cef_event, scrape, syslog_event, uid  # noqa: E402
from sillo.testclient import TestClient  # noqa: E402

from godeye.config import Settings  # noqa: E402
from godeye.main import create_app  # noqa: E402

OUT = ROOT / "godeye" / "openapi_examples.json"
MANAGEMENT = "gdm_example_management_token"
PASSWORD = "correct horse battery"
#: Lists in examples keep this many items: enough to show the shape
KEEP = 2


def at(minutes_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def trim(value):
    if isinstance(value, list):
        return [trim(v) for v in value[:KEEP]]
    if isinstance(value, dict):
        return {k: trim(v) for k, v in value.items()}
    return value


def batch() -> dict:
    return {
        "batch_id": uid("batch"),
        "sent_at": at(0),
        "agent_version": "0.4.2",
        "hostname": "waf-01",
        "metrics": [
            scrape(at(90), total_requests_counter=1200, prevent_decisions_counter=31, detect_decisions_counter=12),
            scrape(at(30), total_requests_counter=1890, prevent_decisions_counter=44, detect_decisions_counter=19),
        ],
        "events": [syslog_event("a1b2c3", "203.0.113.9"), syslog_event("d4e5f6", "203.0.113.24"), cef_event("g7h8")],
        "logs": [
            {
                "item_id": uid("log"),
                "occurred_at": at(20),
                "level": "ERROR",
                "component": "orchestration",
                "category": "policy",
                "message": "Failed to load policy: local_policy.yaml line 14",
                "source": "/var/log/nano_agent/cp-nano-orchestration.log",
            }
        ],
        "nginx": [
            {
                "item_id": uid("ngx"),
                "kind": "access",
                "occurred_at": at(15),
                "raw": '203.0.113.9 - - "POST /login HTTP/1.1" 403 0 rt=0.004',
                "remote_addr": "203.0.113.9",
                "method": "POST",
                "path": "/login",
                "status": 403,
                "request_time": 0.004,
                "vhost": "shop.example.com",
            }
        ],
        "health": [
            {
                "item_id": uid("hl"),
                "sampled_at": at(1),
                "cpu_percent": 12.5,
                "load_average": [0.42, 0.37, 0.31],
                "memory_total_bytes": 4_294_967_296,
                "memory_used_bytes": 1_717_986_918,
                "memory_percent": 40.0,
                "disks": [{"mount": "/", "free_bytes": 21_474_836_480, "used_percent": 48.0}],
                "uptime_seconds": 864_000,
                "processes": {"openappsec": {"running": True}, "nginx": {"running": True}, "agent": {"running": True}},
                "queue": {"pending": 4, "bytes": 18_432},
            }
        ],
        "failures": [
            {
                "item_id": uid("fl"),
                "collector": "prometheus",
                "occurred_at": at(10),
                "message": "connection refused (127.0.0.1:7465)",
                "count": 3,
            }
        ],
    }


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        settings = Settings(
            database_url=f"sqlite://{folder}/examples.db",
            management_tokens=MANAGEMENT,
            key_pepper="example-pepper",
            generate_schemas=True,
        )
        examples: dict[str, dict] = {}
        with TestClient(create_app(settings)) as client:
            manage = {"Authorization": f"Bearer {MANAGEMENT}"}

            def keep(method: str, template: str, answer) -> dict:
                assert answer.status_code < 400, f"{method} {template}: {answer.status_code} {answer.text}"
                body = answer.json() if answer.content else None
                examples[f"{method} {template}"] = {"status": answer.status_code, "body": trim(body)}
                return body

            created = keep(
                "post",
                "/api/v1/agents",
                client.post(
                    "/api/v1/agents/",
                    json={
                        "name": "Shop WAF",
                        "external_reference": "nobus-deployment-123",
                        "metadata": {"plan": "pro"},
                    },
                    headers=manage,
                ),
            )
            agent_id = created["id"]
            key = {"Authorization": f"Bearer {created['api_key']}"}
            other = client.post("/api/v1/agents/", json={"name": "Blog WAF"}, headers=manage).json()

            keep("get", "/api/v1/agent/me", client.get("/api/v1/agent/me", headers=key))
            keep(
                "post",
                "/api/v1/agent/heartbeat",
                client.post(
                    "/api/v1/agent/heartbeat",
                    json={
                        "version": "0.4.2",
                        "hostname": "waf-01",
                        "uptime_seconds": 864_000,
                        "queue": {"pending": 4, "dropped": {"metrics": 0}},
                        "collectors": {"prometheus": {"enabled": True, "last_error": None}},
                        "processes": {"openappsec": {"running": True}, "nginx": {"running": True}},
                    },
                    headers=key,
                ),
            )
            keep("post", "/api/v1/agent/telemetry", client.post("/api/v1/agent/telemetry", json=batch(), headers=key))

            base = f"/api/v1/agents/{agent_id}"
            template = "/api/v1/agents/{agent_id}"
            keep(
                "put",
                f"{template}/login",
                client.put(f"{base}/login/", json={"username": "shop-waf", "password": PASSWORD}, headers=manage),
            )
            keep(
                "put",
                f"{template}/login/password",
                client.put(f"{base}/login/password/", json={"password": PASSWORD}, headers=manage),
            )
            token = keep(
                "post",
                "/api/v1/auth/token",
                client.post("/api/v1/auth/token/", json={"username": "shop-waf", "password": PASSWORD}),
            )
            reader = {"Authorization": f"Bearer {token['access_token']}"}
            keep("get", "/api/v1/auth/me", client.get("/api/v1/auth/me/", headers=reader))

            keep("get", "/api/v1/agents", client.get("/api/v1/agents/", headers=manage))
            keep("get", template, client.get(f"{base}/", headers=manage))
            keep("patch", template, client.patch(f"{base}/", json={"metadata": {"plan": "business"}}, headers=manage))
            for section in (
                "health",
                "heartbeat",
                "activity",
                "delivery-status",
                "metrics",
                "events",
                "logs",
                "health-history",
                "failures",
                "audit",
            ):
                keep("get", f"{template}/{section}", client.get(f"{base}/{section}/", headers=manage))
            for report in (
                "overview",
                "traffic",
                "attacks",
                "attack-categories",
                "top-source-ips",
                "blocked-requests",
                "threat-levels",
                "dashboard",
            ):
                keep("get", f"/api/v1/analytics/{report}", client.get(f"/api/v1/analytics/{report}/", headers=manage))
            keep("get", "/api/v1/alerts", client.get("/api/v1/alerts/?status=all", headers=manage))
            keep("get", "/healthz", client.get("/healthz"))

            other_base = f"/api/v1/agents/{other['id']}"
            keep(
                "post",
                f"{template}/rotate-key",
                client.post(f"{other_base}/rotate-key/", json={"grace_seconds": 600}, headers=manage),
            )
            keep("post", f"{template}/disable", client.post(f"{other_base}/disable/", headers=manage))
            keep("post", f"{template}/enable", client.post(f"{other_base}/enable/", headers=manage))
            keep("post", f"{template}/revoke", client.post(f"{other_base}/revoke/", headers=manage))
            keep("post", "/api/v1/auth/logout", client.post("/api/v1/auth/logout/", headers=reader))
            keep("delete", f"{template}/login", client.delete(f"{base}/login/", headers=manage))
            keep("delete", template, client.delete(f"{other_base}/", headers=manage))

        OUT.write_text(json.dumps(dict(sorted(examples.items())), indent=1) + "\n")
        print(f"{len(examples)} examples written to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
