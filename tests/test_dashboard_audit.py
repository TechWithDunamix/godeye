"""The AppSec dashboard, event search, and the audit log of who changed what."""

from datetime import timedelta

from godeye.core.clock import iso, now
from tests.helpers import cef_event, make_agent, send, syslog_event, uid

WINDOW = "since=2026-12-01T00:00:00Z&until=2026-12-02T00:00:00Z"


def access(ip: str, status: int, path: str = "/") -> dict:
    return {"item_id": uid("ngx"), "kind": "access", "occurred_at": "2026-12-01T09:59:00Z", "raw": f"{ip} GET {path}",
            "remote_addr": ip, "method": "GET", "path": path, "status": status}


def test_the_dashboard_counts_traffic_attacks_and_assets(client, manage):
    agent_id, key = make_agent(client, manage)
    send(client, key,
         events=[syslog_event("a", "203.0.113.1"), syslog_event("b", "203.0.113.1"), cef_event("c", "198.51.100.2")],
         nginx=[access("203.0.113.1", 403), access("203.0.113.1", 403), access("198.51.100.2", 200), access("10.0.0.5", 200)])
    board = client.get(f"/api/v1/analytics/dashboard/?agent_id={agent_id}&{WINDOW}", headers=manage).json()
    assert board["traffic"] == {"requests": 4, "sources": 3}
    assert board["malicious"]["suspected_sources"] == 2
    assert board["actions"]["prevents"] == 2 and board["actions"]["detects"] == 1
    assert board["levels"] == {"high": 2, "critical": 1}
    # only High and above, most events first
    assert board["top_sources_high_and_above"][0] == {"source_ip": "203.0.113.1", "events": 2}
    assert sum(h["events"] for h in board["timeline"]) == 3
    assert sum(h["prevented"] for h in board["timeline"]) == 2
    hosts = {a["asset"]: a for a in board["assets"]}
    assert hosts["shop.example.com"]["app_prevents"] == 2 and hosts["shop.example.com"]["high"] == 2


def test_events_can_be_searched_and_filtered_by_several_severities(client, manage):
    agent_id, key = make_agent(client, manage)
    send(client, key, events=[syslog_event("s1"), cef_event("s2")])
    base = f"/api/v1/agents/{agent_id}/events/?{WINDOW}"
    assert client.get(f"{base}&q=search", headers=manage).json()["total"] == 1  # the CEF one's path
    assert client.get(f"{base}&q=SQL", headers=manage).json()["total"] == 1
    assert client.get(f"{base}&severity=Critical,High", headers=manage).json()["total"] == 2
    assert client.get(f"{base}&severity=critical", headers=manage).json()["total"] == 1


def test_every_change_to_an_agent_is_audited_without_secrets(client, manage):
    agent_id, key = make_agent(client, manage, external_reference="nobus-1")
    client.get("/api/v1/agent/me", headers=key)  # first contact: activated
    client.patch(f"/api/v1/agents/{agent_id}/", json={"name": "Renamed"}, headers=manage)
    rotated = client.post(f"/api/v1/agents/{agent_id}/rotate-key/", json={}, headers=manage).json()
    client.post(f"/api/v1/agents/{agent_id}/disable/", headers=manage)
    client.post(f"/api/v1/agents/{agent_id}/enable/", headers=manage)
    client.delete(f"/api/v1/agents/{agent_id}/", headers=manage)

    since = iso(now() - timedelta(days=1))
    trail = client.get(f"/api/v1/agents/{agent_id}/audit/", params={"since": since}, headers=manage)
    assert trail.status_code == 200
    entries = trail.json()["data"]
    assert [e["action"] for e in reversed(entries)] == [
        "created", "activated", "updated", "key_rotated", "disabled", "enabled", "deleted"
    ]
    assert entries[-1]["actor"] == "management token 1"
    assert next(e for e in entries if e["action"] == "activated")["actor"] == "agent"
    assert next(e for e in entries if e["action"] == "updated")["details"] == {"changed": ["name"]}
    assert rotated["api_key"] not in trail.text and key["Authorization"].split()[1] not in trail.text
