"""Shared builders for the tests: an agent with its key, and telemetry batches as an agent would send them."""

from __future__ import annotations

import itertools

_seq = itertools.count(1)

SYSLOG_EVENT = (
    "<133>1 2026-12-01T09:59:30.000Z waf-01 HTTPTransactionHandler - - title='Web Request' agentId='nano-1' "
    "eventSeverity='High' eventConfidence='Very High' securityAction='Prevent' waapIncidentType='SQL Injection' "
    "eventReferenceId='ref-{ref}' sourceIp='{ip}' httpHostName='shop.example.com' httpMethod='POST' "
    "httpUriPath='/login' matchedLocation='body' matchedParameter='username' matchReason='SQLi pattern'"
)
CEF_EVENT = (
    "CEF:0|Check Point|HTTPTransactionHandler||Event Driven|Web Request|Critical|eventReferenceId=cef-{ref} "
    "securityAction=Detect waapIncidentType=Cross Site Scripting sourceIp={ip} httpUriPath=/search httpMethod=GET"
)


def uid(prefix: str = "item") -> str:
    return f"{prefix}-{next(_seq):08d}"


def make_agent(client, manage, name="WAF 01", **extra):
    answer = client.post("/api/v1/agents/", json={"name": name, **extra}, headers=manage)
    assert answer.status_code == 201, answer.text
    body = answer.json()
    return body["id"], {"Authorization": f"Bearer {body['api_key']}"}


def scrape(at: str, **values) -> dict:
    """One scrape: counter values by metric name (``total_requests_counter=100``)."""
    samples = [{"name": name, "type": "counter", "value": float(v)} for name, v in values.items()]
    return {"item_id": uid("scrape"), "scraped_at": at, "samples": samples}


def syslog_event(ref: str, ip: str = "203.0.113.9") -> dict:
    return {"item_id": uid("evt"), "format": "syslog", "raw": SYSLOG_EVENT.format(ref=ref, ip=ip)}


def cef_event(ref: str, ip: str = "198.51.100.7") -> dict:
    return {"item_id": uid("evt"), "format": "cef", "raw": CEF_EVENT.format(ref=ref, ip=ip)}


def send(client, agent_headers, **parts) -> dict:
    batch = {"batch_id": parts.pop("batch_id", uid("batch")), "agent_version": "0.1.0", **parts}
    answer = client.post("/api/v1/agent/telemetry", json=batch, headers=agent_headers)
    assert answer.status_code == 200, answer.text
    return answer.json()
