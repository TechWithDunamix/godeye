"""Taking in telemetry: counters, events, logs, health, idempotency, and identity from the key alone."""

from tests.helpers import cef_event, make_agent, scrape, send, syslog_event, uid


def test_counters_get_increases_and_resets_are_detected(client, manage):
    agent_id, key = make_agent(client, manage)
    result = send(
        client,
        key,
        metrics=[
            scrape("2026-12-01T10:00:00Z", total_requests_counter=100),
            scrape("2026-12-01T10:00:15Z", total_requests_counter=160),
            scrape("2026-12-01T10:00:30Z", total_requests_counter=25),  # the WAF restarted
            scrape("2026-12-01T10:00:45Z", total_requests_counter=40),
        ],
    )
    assert result["counts"]["metrics"] == {"samples": 4, "stored": 4, "resets": 1}
    raw = client.get(
        f"/api/v1/agents/{agent_id}/metrics/?view=samples&name=total_requests_counter"
        "&since=2026-12-01T00:00:00Z&until=2026-12-02T00:00:00Z",
        headers=manage,
    ).json()["data"]
    assert [(s["value"], s["increase"], s["reset"]) for s in raw] == [
        (100, None, False),
        (160, 60, False),
        (25, 25, True),
        (40, 15, False),
    ]
    hourly = client.get(
        f"/api/v1/agents/{agent_id}/metrics/?view=hourly&name=total_requests_counter"
        "&since=2026-12-01T00:00:00Z&until=2026-12-02T00:00:00Z",
        headers=manage,
    ).json()["data"]
    assert hourly == [
        {
            "name": "total_requests_counter",
            "hour": "2026-12-01T10:00:00Z",
            "increase": 100.0,
            "min": 25.0,
            "max": 160.0,
            "last": 40.0,
            "average": 81.25,
            "samples": 4,
        }
    ]
    series = client.get(f"/api/v1/agents/{agent_id}/metrics/", headers=manage).json()["data"]
    assert series[0]["value"] == 40 and series[0]["resets"] == 1


def test_every_metric_family_keeps_its_name_labels_and_type(client, manage):
    agent_id, key = make_agent(client, manage)
    samples = [
        {"name": "custom_gauge", "type": "gauge", "labels": {"asset": "shop"}, "value": 3, "help": "A gauge"},
        {"name": "custom_gauge", "type": "gauge", "labels": {"asset": "api"}, "value": 7},
        {"name": "latency_bucket", "type": "histogram", "labels": {"le": "0.5"}, "value": 10},
    ]
    send(client, key, metrics=[{"item_id": uid("scrape"), "scraped_at": "2026-12-01T10:00:00Z", "samples": samples}])
    series = client.get(f"/api/v1/agents/{agent_id}/metrics/?prefix=custom", headers=manage).json()["data"]
    assert sorted((s["labels"]["asset"], s["value"], s["type"]) for s in series) == [
        ("api", 7, "gauge"),
        ("shop", 3, "gauge"),
    ]
    assert series[0]["help"] == "A gauge" or series[1]["help"] == "A gauge"


def test_security_events_are_normalised_and_keep_every_field(client, manage):
    agent_id, key = make_agent(client, manage)
    json_event = {
        "item_id": uid("evt"),
        "format": "json",
        "raw": '{"eventReferenceId": "j-1"}',
        "fields": {
            "eventReferenceId": "j-1",
            "securityAction": "Prevent",
            "waapIncidentType": "Path Traversal",
            "sourceIp": "192.0.2.4",
            "httpUriPath": "/../etc/passwd",
            "eventSeverity": "Critical",
            "eventTime": "2026-12-01T09:00:00Z",
            "customField": "kept",
        },
    }
    result = send(client, key, events=[syslog_event("s-1"), cef_event("c-1"), json_event])
    assert result["counts"]["events"] == {"received": 3, "stored": 3}
    events = client.get(
        f"/api/v1/agents/{agent_id}/events/?since=2026-11-30T00:00:00Z&until=2026-12-02T00:00:00Z&include_raw=true",
        headers=manage,
    ).json()["data"]
    by_ref = {e["event_reference_id"]: e for e in events}
    syslog = by_ref["ref-s-1"]
    assert syslog["action"] == "Prevent" and syslog["incident_type"] == "SQL Injection"
    assert syslog["source"]["ip"] == "203.0.113.9" and syslog["request"] == {
        "host": "shop.example.com",
        "method": "POST",
        "uri_path": "/login",
        "uri_query": None,
    }
    assert syslog["match"]["parameter"] == "username" and syslog["severity"] == "High"
    assert syslog["occurred_at"] == "2026-12-01T09:59:30Z" and syslog["source_format"] == "syslog"
    assert "waapIncidentType='SQL Injection'" in syslog["raw"] and syslog["fields"]["agentId"] == "nano-1"
    cef = by_ref["cef-c-1"]
    assert (
        cef["action"] == "Detect" and cef["incident_type"] == "Cross Site Scripting" and cef["severity"] == "Critical"
    )
    custom = by_ref["j-1"]
    assert custom["fields"]["customField"] == "kept" and custom["occurred_at"] == "2026-12-01T09:00:00Z"
    filtered = client.get(
        f"/api/v1/agents/{agent_id}/events/?since=2026-11-30T00:00:00Z&until=2026-12-02T00:00:00Z&incident_type=sql injection",
        headers=manage,
    ).json()
    assert filtered["total"] == 1


def test_a_batch_sent_twice_is_stored_once(client, manage):
    agent_id, key = make_agent(client, manage)
    batch = {
        "batch_id": "batch-repeat-001",
        "events": [syslog_event("r-1")],
        "metrics": [scrape("2026-12-01T10:00:00Z", total_requests_counter=5)],
    }
    first = send(client, key, **dict(batch))
    again = send(client, key, **dict(batch))
    assert first["duplicate"] is False and again == {
        "batch_id": "batch-repeat-001",
        "accepted": True,
        "duplicate": True,
    }
    assert (
        client.get(
            f"/api/v1/agents/{agent_id}/events/?since=2026-11-30T00:00:00Z&until=2026-12-02T00:00:00Z", headers=manage
        ).json()["total"]
        == 1
    )


def test_an_item_resent_in_another_batch_is_skipped(client, manage):
    agent_id, key = make_agent(client, manage)
    event = syslog_event("x-1")
    send(client, key, events=[event])
    second = send(client, key, events=[event, syslog_event("x-2")])
    assert second["counts"]["events"] == {"received": 2, "stored": 1}
    old_scrape = scrape("2026-12-01T10:00:00Z", total_requests_counter=5)
    send(client, key, metrics=[old_scrape])
    assert send(client, key, metrics=[old_scrape])["counts"]["metrics"]["stored"] == 0


def test_the_agent_is_whoever_the_key_belongs_to(client, manage):
    first_id, first_key = make_agent(client, manage, name="First")
    second_id, _ = make_agent(client, manage, name="Second")
    batch = {"batch_id": uid("batch"), "agent_id": second_id, "events": [syslog_event("who-1")]}
    assert client.post("/api/v1/agent/telemetry", json=batch, headers=first_key).status_code == 200
    since = "?since=2026-11-30T00:00:00Z&until=2026-12-02T00:00:00Z"
    assert client.get(f"/api/v1/agents/{first_id}/events/{since}", headers=manage).json()["total"] == 1
    assert client.get(f"/api/v1/agents/{second_id}/events/{since}", headers=manage).json()["total"] == 0


def test_logs_nginx_health_and_failures_are_kept_apart(client, manage):
    agent_id, key = make_agent(client, manage)
    send(
        client,
        key,
        logs=[
            {
                "item_id": uid("log"),
                "occurred_at": "2026-12-01T10:00:00Z",
                "level": "ERROR",
                "component": "orchestration",
                "category": "policy",
                "message": "Failed to load policy",
                "source": "/var/log/nano_agent/cp-nano-orchestration.log",
            }
        ],
        nginx=[
            {
                "item_id": uid("ngx"),
                "kind": "access",
                "occurred_at": "2026-12-01T10:00:01Z",
                "raw": "1.2.3.4 - - ...",
                "remote_addr": "1.2.3.4",
                "method": "GET",
                "path": "/",
                "status": 502,
                "request_time": 0.31,
                "upstream_status": "502",
                "vhost": "shop.example.com",
            },
            {
                "item_id": uid("ngx"),
                "kind": "error",
                "occurred_at": "2026-12-01T10:00:02Z",
                "raw": "upstream timed out",
                "level": "error",
                "message": "upstream timed out (110: Connection timed out)",
            },
        ],
        health=[
            {
                "item_id": uid("hl"),
                "sampled_at": "2026-12-01T10:00:00Z",
                "cpu_percent": 12.5,
                "memory_percent": 40.0,
                "disks": [
                    {"mount": "/", "free_bytes": 1000, "used_percent": 91.0},
                    {"mount": "/var", "free_bytes": 5000, "used_percent": 20.0},
                ],
                "processes": {"openappsec": {"running": True}},
                "queue": {"pending": 4},
            }
        ],
        failures=[
            {
                "item_id": uid("fl"),
                "collector": "prometheus",
                "occurred_at": "2026-12-01T10:00:00Z",
                "message": "connection refused",
                "count": 3,
            }
        ],
    )
    window = "since=2026-11-30T00:00:00Z&until=2026-12-02T00:00:00Z"
    logs = client.get(f"/api/v1/agents/{agent_id}/logs/?{window}&level=error", headers=manage).json()["data"]
    assert logs[0]["category"] == "policy" and logs[0]["message"] == "Failed to load policy"
    access = client.get(f"/api/v1/agents/{agent_id}/logs/?{window}&kind=nginx_access&status=502", headers=manage).json()
    assert access["total"] == 1 and access["data"][0]["upstream_status"] == "502"
    errors = client.get(f"/api/v1/agents/{agent_id}/logs/?{window}&kind=nginx_error&q=timed", headers=manage).json()
    assert errors["total"] == 1
    history = client.get(f"/api/v1/agents/{agent_id}/health-history/?{window}", headers=manage).json()["data"]
    assert history[0]["disk_free_min_bytes"] == 1000 and history[0]["disk_used_max_percent"] == 91.0
    failures = client.get(f"/api/v1/agents/{agent_id}/failures/?{window}", headers=manage).json()["data"]
    assert failures == [
        {"collector": "prometheus", "occurred_at": "2026-12-01T10:00:00Z", "message": "connection refused", "count": 3}
    ]


def test_heartbeat_and_delivery_status(client, manage):
    agent_id, key = make_agent(client, manage)
    beat = {
        "version": "0.1.0",
        "hostname": "waf-01",
        "uptime_seconds": 120,
        "queue": {"pending": 12, "dropped": {"metrics": 0}},
        "processes": {"openappsec": {"running": True}},
    }
    assert client.post("/api/v1/agent/heartbeat", json=beat, headers=key).status_code == 200
    send(client, key, batch_id="batch-delivery-1", events=[syslog_event("d-1")])
    heartbeat = client.get(f"/api/v1/agents/{agent_id}/heartbeat/", headers=manage).json()
    assert heartbeat["connection"] == "online" and heartbeat["hostname"] == "waf-01"
    assert heartbeat["reported"]["queue"]["pending"] == 12
    delivery = client.get(f"/api/v1/agents/{agent_id}/delivery-status/", headers=manage).json()
    assert delivery["last_batch"]["batch_id"] == "batch-delivery-1" and delivery["batches_last_hour"] == 1
    health = client.get(f"/api/v1/agents/{agent_id}/health/", headers=manage).json()
    assert health["connection"] == "online" and health["version"] == "0.1.0"
    activity = client.get(f"/api/v1/agents/{agent_id}/activity/", headers=manage).json()
    assert activity["batches"] == 1


def test_limits_and_validation(client, manage, settings):
    _, key = make_agent(client, manage)
    settings.max_batch_items = 2
    too_many = client.post(
        "/api/v1/agent/telemetry",
        json={"batch_id": uid("batch"), "events": [syslog_event("l-1"), syslog_event("l-2"), syslog_event("l-3")]},
        headers=key,
    )
    assert too_many.status_code == 413 and too_many.json()["error"] == "batch_too_large"
    settings.max_body_bytes = 100
    big = client.post(
        "/api/v1/agent/telemetry", json={"batch_id": uid("batch"), "events": [syslog_event("l-4")]}, headers=key
    )
    assert big.status_code == 413 and big.json()["error"] == "payload_too_large"
    settings.max_body_bytes = 8 * 1024 * 1024
    bad = client.post("/api/v1/agent/telemetry", json={"batch_id": "x"}, headers=key)
    assert bad.status_code == 422 and bad.json()["error"] == "invalid_request"
