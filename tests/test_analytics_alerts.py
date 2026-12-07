"""Analytics across agents, alert rules, and retention."""

from datetime import timedelta

import pytest
from sillo.testclient import AsyncTestClient

from godeye.alerts import rules
from godeye.background import tasks
from godeye.core.clock import iso, now
from godeye.models import Agent, MetricSample, SecurityEvent
from tests.helpers import cef_event, scrape, syslog_event, uid

WINDOW = "since=2026-12-01T00:00:00Z&until=2026-12-02T00:00:00Z"


async def agent(client, manage, name, reference=None):
    answer = await client.post("/api/v1/agents/", json={"name": name, "external_reference": reference}, headers=manage)
    body = answer.json()
    return body["id"], {"Authorization": f"Bearer {body['api_key']}"}


async def send(client, key, **parts):
    answer = await client.post("/api/v1/agent/telemetry", json={"batch_id": uid("batch"), **parts}, headers=key)
    assert answer.status_code == 200, answer.text
    return answer.json()


@pytest.fixture
async def running(app):
    async with AsyncTestClient(app) as client:
        yield client


async def test_analytics_add_up_across_agents_and_narrow_to_one_deployment(app, running, manage):
    first, first_key = await agent(running, manage, "A", "nobus-a")
    _, second_key = await agent(running, manage, "B", "nobus-b")
    for key, total, waf in ((first_key, (0, 100), (0, 7)), (second_key, (0, 50), (0, 3))):
        await send(
            running,
            key,
            metrics=[
                scrape(
                    "2026-12-01T10:00:00Z",
                    total_requests_counter=total[0],
                    requests_blocked_by_waf_counter=waf[0],
                    **{"5xx_status_code_responses_counter": 0, "requests_threat_level_low_counter": 0},
                ),
                scrape(
                    "2026-12-01T10:30:00Z",
                    total_requests_counter=total[1],
                    requests_blocked_by_waf_counter=waf[1],
                    **{"5xx_status_code_responses_counter": 2, "requests_threat_level_low_counter": 4},
                ),
            ],
        )
    await send(
        running,
        first_key,
        events=[syslog_event("a1", "10.0.0.1"), syslog_event("a2", "10.0.0.1"), cef_event("a3", "10.0.0.2")],
    )
    overview = (await running.get(f"/api/v1/analytics/overview/?{WINDOW}", headers=manage)).json()
    assert overview["agents"]["total"] == 2 and overview["agents"]["by_status"]["active"] == 2
    assert overview["requests"] == {
        "total": 150.0,
        "blocked": 10.0,
        "blocked_by": {"waf": 10.0, "open_api": 0.0, "bot_protection": 0.0, "force_and_exception": 0.0},
    }
    assert overview["security_events"] == {"total": 3, "by_action": {"Prevent": 2, "Detect": 1}}
    scoped = (
        await running.get(f"/api/v1/analytics/overview/?{WINDOW}&external_reference=nobus-b", headers=manage)
    ).json()
    assert scoped["requests"]["total"] == 50.0 and scoped["security_events"]["total"] == 0

    traffic = (await running.get(f"/api/v1/analytics/traffic/?{WINDOW}&agent_id={first}", headers=manage)).json()
    ten = next(h for h in traffic["hourly"] if h["hour"] == "2026-12-01T10:00:00Z")
    assert ten["requests"] == 100.0 and ten["blocked"] == 7.0 and ten["5xx"] == 2.0 and len(traffic["hourly"]) == 25

    attacks = (await running.get(f"/api/v1/analytics/attacks/?{WINDOW}", headers=manage)).json()
    assert attacks["events_total"] == 3
    # The two syslog events carry their time (09:59), the CEF one has none and is stamped when it arrived.
    assert next(h for h in attacks["events_hourly"] if h["hour"] == "2026-12-01T09:00:00Z")["events"] == 2
    categories = (await running.get(f"/api/v1/analytics/attack-categories/?{WINDOW}", headers=manage)).json()
    assert categories["categories"] == [
        {"incident_type": "SQL Injection", "events": 2},
        {"incident_type": "Cross Site Scripting", "events": 1},
    ]
    sources = (await running.get(f"/api/v1/analytics/top-source-ips/?{WINDOW}&limit=1", headers=manage)).json()
    assert sources["sources"] == [{"source_ip": "10.0.0.1", "events": 2}]
    blocked = (await running.get(f"/api/v1/analytics/blocked-requests/?{WINDOW}", headers=manage)).json()
    assert blocked["totals"]["blocked_requests"] == 10.0 and blocked["totals"]["blocked_events"] == 2
    threat = (await running.get(f"/api/v1/analytics/threat-levels/?{WINDOW}", headers=manage)).json()
    assert threat["requests_by_threat_level"]["low"] == 8.0
    assert threat["events_by_severity"] == {"High": 2, "Critical": 1}


async def test_alerts_open_when_a_condition_holds_and_resolve_when_it_stops(app, running, manage):
    agent_id, key = await agent(running, manage, "Watched")
    beat = {"processes": {"openappsec": {"running": False}}, "queue": {"pending": 20000, "dropped": {"metrics": 12}}}
    await running.post("/api/v1/agent/heartbeat", json=beat, headers=key)
    moment = iso(now())
    await send(
        running,
        key,
        health=[{"item_id": uid("hl"), "sampled_at": moment, "disks": [{"used_percent": 95.0}]}],
        failures=[
            {
                "item_id": uid("fl"),
                "collector": "prometheus",
                "occurred_at": moment,
                "message": "connection refused",
                "count": 6,
            }
        ],
    )
    assert (await tasks.in_database(app, lambda: rules.evaluate(120)))["opened"] == 5
    open_rules = {a["rule"] for a in (await running.get("/api/v1/alerts/", headers=manage)).json()["data"]}
    assert open_rules == {"openappsec_down", "queue_backlog", "telemetry_dropped", "disk_low", "collection_failing"}
    detail = (await running.get(f"/api/v1/agents/{agent_id}/", headers=manage)).json()
    assert detail["open_alerts"] == 5

    # The agent goes quiet and its WAF comes back: offline opens, the process alert resolves.
    await tasks.in_database(
        app,
        lambda: Agent.filter(id=agent_id).update(
            last_heartbeat_at=now() - timedelta(minutes=10),
            last_status={"processes": {"openappsec": {"running": True}}},
        ),
    )
    result = await tasks.in_database(app, lambda: rules.evaluate(120))
    open_rules = {a["rule"] for a in (await running.get("/api/v1/alerts/", headers=manage)).json()["data"]}
    assert "agent_offline" in open_rules and "openappsec_down" not in open_rules and result["resolved"] >= 3
    resolved = (await running.get("/api/v1/alerts/?status=resolved", headers=manage)).json()["data"]
    assert {"openappsec_down", "queue_backlog", "telemetry_dropped"} <= {a["rule"] for a in resolved}

    # Disabling the agent resolves what's left.
    await running.post(f"/api/v1/agents/{agent_id}/disable/", headers=manage)
    await tasks.in_database(app, lambda: rules.evaluate(120))
    assert (await running.get("/api/v1/alerts/", headers=manage)).json()["total"] == 0


async def test_an_attack_spike_is_raised(app, running, manage):
    agent_id, key = await agent(running, manage, "Busy")
    moment = now()
    events = [
        {
            "item_id": uid("evt"),
            "format": "json",
            "raw": "{}",
            "fields": {
                "eventReferenceId": f"spike-{i}",
                "securityAction": "Prevent",
                "eventTime": iso(moment - timedelta(minutes=2)),
            },
        }
        for i in range(60)
    ]
    await send(running, key, events=events)
    await tasks.in_database(app, lambda: rules.evaluate(120))
    spike = (await running.get(f"/api/v1/alerts/?agent_id={agent_id}&rule=attack_spike", headers=manage)).json()
    assert spike["total"] == 1 and spike["data"][0]["details"]["events_15_min"] == 60


async def test_retention_removes_only_what_is_older_than_kept(app, running, manage, settings):
    _, key = await agent(running, manage, "Old")
    old = iso(now() - timedelta(days=200))
    recent = iso(now() - timedelta(hours=1))
    await send(
        running,
        key,
        metrics=[scrape(old, total_requests_counter=1), scrape(recent, total_requests_counter=2)],
        events=[
            {
                "item_id": uid("evt"),
                "format": "json",
                "raw": "{}",
                "occurred_at": old,
                "fields": {"eventReferenceId": "old"},
            },
            {
                "item_id": uid("evt"),
                "format": "json",
                "raw": "{}",
                "occurred_at": recent,
                "fields": {"eventReferenceId": "new"},
            },
        ],
    )
    removed = await tasks.in_database(app, lambda: tasks.retention(settings))
    assert removed["MetricSample"] == 1 and removed["SecurityEvent"] == 1
    counts = await tasks.in_database(app, lambda: _counts())
    assert counts == (1, 1)


async def _counts():
    return await MetricSample.all().count(), await SecurityEvent.all().count()
