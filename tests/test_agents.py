"""Agent provisioning and lifecycle, and the two ways in: the management token and agent keys."""

import asyncio
import logging
import sqlite3

import asyncpg

from godeye.core.security import hash_key
from tests.conftest import MANAGEMENT
from tests.helpers import make_agent


def test_creating_an_agent_returns_its_key_once(client, manage):
    answer = client.post(
        "/api/v1/agents/",
        json={
            "name": "Production WAF 01",
            "external_reference": "nobus-deployment-123",
            "metadata": {"region": "lagos"},
        },
        headers=manage,
    )
    assert answer.status_code == 201
    body = answer.json()
    assert body["id"].startswith("agt_") and body["status"] == "pending" and body["connection"] == "never_connected"
    assert body["api_key"].startswith("gde_live_") and body["external_reference"] == "nobus-deployment-123"
    shown = client.get(f"/api/v1/agents/{body['id']}/", headers=manage).json()
    assert "api_key" not in shown and body["api_key"] not in str(shown)
    assert shown["credentials"][0]["active"] is True and shown["metadata"] == {"region": "lagos"}


def test_only_a_hash_of_the_key_is_stored_and_the_key_is_never_logged(client, manage, settings, caplog):
    caplog.set_level(logging.DEBUG)
    answer = client.post("/api/v1/agents/", json={"name": "WAF"}, headers=manage).json()
    key = answer["api_key"]
    assert client.get("/api/v1/agent/me", headers={"Authorization": f"Bearer {key}"}).status_code == 200
    assert key not in caplog.text
    tables = every_row(settings.database_url)
    for table, rows in tables.items():
        assert key not in repr(rows), f"the raw key is stored in {table}"
    assert tables["agent_credentials"][0]["key_hash"] == hash_key(key, "test-pepper")


def every_row(url: str) -> dict:
    """Every row of every table, from SQLite or PostgreSQL, to look for anything that shouldn't be there."""
    if url.startswith("sqlite"):
        database = sqlite3.connect(url.removeprefix("sqlite://"))
        database.row_factory = sqlite3.Row
        names = [r[0] for r in database.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return {n: [dict(r) for r in database.execute(f'SELECT * FROM "{n}"')] for n in names}

    async def read():
        connection = await asyncpg.connect(url)
        try:
            names = [
                r["tablename"]
                for r in await connection.fetch("SELECT tablename FROM pg_tables WHERE schemaname='public'")
            ]
            return {n: [dict(r) for r in await connection.fetch(f'SELECT * FROM "{n}"')] for n in names}
        finally:
            await connection.close()

    return asyncio.run(read())


def test_management_needs_its_own_token_and_never_an_agent_key(client, manage):
    agent_id, agent = make_agent(client, manage)
    assert client.get("/api/v1/agents/").status_code == 401
    assert client.get("/api/v1/agents/", headers={"Authorization": "Bearer wrong"}).status_code == 401
    refused = client.get("/api/v1/agents/", headers=agent)
    assert refused.status_code == 403 and refused.json()["error"] == "forbidden"
    assert client.get(f"/api/v1/agents/{agent_id}/events/", headers=agent).status_code == 403
    # and the management token is not an agent key
    assert client.get("/api/v1/agent/me", headers={"Authorization": f"Bearer {MANAGEMENT}"}).status_code == 401


def test_first_contact_activates_and_listing_filters(client, manage):
    first, key = make_agent(client, manage, name="Alpha", external_reference="nobus-a")
    make_agent(client, manage, name="Beta", external_reference="nobus-b")
    assert client.get("/api/v1/agent/me", headers=key).json()["status"] == "active"
    listing = client.get("/api/v1/agents/?status=active", headers=manage).json()
    assert [a["id"] for a in listing["data"]] == [first] and listing["total"] == 1
    assert client.get("/api/v1/agents/?external_reference=nobus-b", headers=manage).json()["data"][0]["name"] == "Beta"
    assert client.get("/api/v1/agents/?q=alp", headers=manage).json()["total"] == 1
    assert client.get("/api/v1/agents/?connection=never_connected", headers=manage).json()["total"] == 1
    page = client.get("/api/v1/agents/?per_page=1&page=2", headers=manage).json()
    assert page["total"] == 2 and page["pages"] == 2 and len(page["data"]) == 1
    assert client.get("/api/v1/agents/?status=sleeping", headers=manage).status_code == 422


def test_update_changes_metadata_but_never_the_identity(client, manage):
    agent_id, _ = make_agent(client, manage)
    changed = client.patch(
        f"/api/v1/agents/{agent_id}/",
        json={"name": "Renamed", "external_reference": "nobus-9", "metadata": {"env": "staging"}, "id": "agt_other"},
        headers=manage,
    ).json()
    assert changed["id"] == agent_id and changed["name"] == "Renamed" and changed["metadata"] == {"env": "staging"}


def test_disable_refuses_telemetry_until_enabled(client, manage):
    agent_id, key = make_agent(client, manage)
    client.get("/api/v1/agent/me", headers=key)
    assert client.post(f"/api/v1/agents/{agent_id}/disable/", headers=manage).json()["status"] == "disabled"
    refused = client.post("/api/v1/agent/heartbeat", json={}, headers=key)
    assert refused.status_code == 403 and refused.json()["error"] == "agent_disabled"
    assert client.post(f"/api/v1/agents/{agent_id}/enable/", headers=manage).json()["status"] == "active"
    assert client.post("/api/v1/agent/heartbeat", json={}, headers=key).status_code == 200


def test_revoking_stops_every_key_at_once(client, manage):
    agent_id, key = make_agent(client, manage)
    assert client.get("/api/v1/agent/me", headers=key).status_code == 200
    revoked = client.post(f"/api/v1/agents/{agent_id}/revoke/", headers=manage).json()
    assert revoked["status"] == "revoked" and revoked["revoked_at"]
    assert client.get("/api/v1/agent/me", headers=key).status_code == 401
    assert client.post(f"/api/v1/agents/{agent_id}/enable/", headers=manage).status_code == 409


def test_rotating_replaces_the_key_now_or_after_a_grace_period(client, manage):
    agent_id, old = make_agent(client, manage)
    rotated = client.post(f"/api/v1/agents/{agent_id}/rotate-key/", json={}, headers=manage).json()
    new = {"Authorization": f"Bearer {rotated['api_key']}"}
    assert client.get("/api/v1/agent/me", headers=old).status_code == 401
    assert client.get("/api/v1/agent/me", headers=new).status_code == 200
    graced = client.post(f"/api/v1/agents/{agent_id}/rotate-key/", json={"grace_seconds": 600}, headers=manage).json()
    newest = {"Authorization": f"Bearer {graced['api_key']}"}
    assert graced["previous_keys_valid_until"]
    assert client.get("/api/v1/agent/me", headers=new).status_code == 200  # still valid during the grace period
    assert client.get("/api/v1/agent/me", headers=newest).status_code == 200


def test_rotating_brings_a_revoked_agent_back(client, manage):
    agent_id, key = make_agent(client, manage)
    client.get("/api/v1/agent/me", headers=key)
    client.post(f"/api/v1/agents/{agent_id}/revoke/", headers=manage)
    rotated = client.post(f"/api/v1/agents/{agent_id}/rotate-key/", json={}, headers=manage).json()
    assert rotated["status"] == "active" and rotated["revoked_at"] is None
    assert client.get("/api/v1/agent/me", headers={"Authorization": f"Bearer {rotated['api_key']}"}).status_code == 200


def test_deleting_an_agent_removes_it_and_its_keys(client, manage):
    agent_id, key = make_agent(client, manage)
    assert client.delete(f"/api/v1/agents/{agent_id}/", headers=manage).status_code == 204
    missing = client.get(f"/api/v1/agents/{agent_id}/", headers=manage)
    assert missing.status_code == 404 and missing.json()["error"] == "agent_not_found"
    assert client.get("/api/v1/agent/me", headers=key).status_code == 401


def test_a_forged_or_malformed_key_is_refused(client, manage):
    _, key = make_agent(client, manage)
    real = key["Authorization"].removeprefix("Bearer ")
    forged = real[:-4] + ("AAAA" if not real.endswith("AAAA") else "BBBB")
    assert client.get("/api/v1/agent/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    assert client.get("/api/v1/agent/me", headers={"Authorization": "Bearer agt_123"}).status_code == 401
    assert client.get("/api/v1/agent/me").status_code == 401


def test_healthz_needs_no_auth_and_reports_the_database(client):
    answer = client.get("/healthz")
    assert answer.status_code == 200 and answer.json()["status"] == "ok" and answer.json()["database"] is True
