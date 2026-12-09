"""Signing in with an agent's username and password, and what the read token may and may not read."""

from __future__ import annotations

from helpers import make_agent, scrape, send, syslog_event

PASSWORD = "correct horse battery"


def set_login(client, manage, agent_id, username="shop-waf", password=PASSWORD):
    answer = client.put(
        f"/api/v1/agents/{agent_id}/login/", json={"username": username, "password": password}, headers=manage
    )
    assert answer.status_code == 200, answer.text
    return answer.json()


def sign_in(client, username="shop-waf", password=PASSWORD):
    return client.post("/api/v1/auth/token/", json={"username": username, "password": password})


def reader(client, **kw):
    answer = sign_in(client, **kw)
    assert answer.status_code == 200, answer.text
    return {"Authorization": f"Bearer {answer.json()['access_token']}"}


def test_sign_in_reads_only_its_own_agent(client, manage):
    mine, mine_key = make_agent(client, manage, name="Mine")
    other, other_key = make_agent(client, manage, name="Other")
    send(
        client,
        mine_key,
        events=[syslog_event("a1")],
        metrics=[scrape("2026-12-01T10:00:00Z", total_requests_counter=5)],
    )
    send(client, other_key, events=[syslog_event("b1")])
    view = set_login(client, manage, mine, username="Shop-WAF")
    assert view["login"]["username"] == "shop-waf" and "password" not in str(view["login"]).replace(
        "password_set_at", ""
    )

    answer = sign_in(client, username="SHOP-waf")
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["token_type"] == "bearer" and body["access_token"].startswith("gdt_") and body["agent"]["id"] == mine
    headers = {"Authorization": f"Bearer {body['access_token']}"}

    assert client.get("/api/v1/auth/me/", headers=headers).json()["agent"]["id"] == mine
    one = client.get(f"/api/v1/agents/{mine}/", headers=headers)
    assert one.status_code == 200 and "credentials" not in one.json() and "login" not in one.json()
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
    ):
        assert client.get(f"/api/v1/agents/{mine}/{section}/", headers=headers).status_code == 200, section
    events = client.get(f"/api/v1/agents/{mine}/events/?since=2026-11-01T00:00:00Z", headers=headers).json()["data"]
    assert [e["event_reference_id"] for e in events] == ["ref-a1"]

    # Analytics and alerts are narrowed to its agent; asking for another is refused.
    assert client.get("/api/v1/analytics/overview/", headers=headers).status_code == 200
    assert client.get(f"/api/v1/analytics/overview/?agent_id={other}", headers=headers).status_code == 403
    assert client.get("/api/v1/alerts/?status=all", headers=headers).status_code == 200
    assert client.get(f"/api/v1/alerts/?agent_id={other}", headers=headers).status_code == 403

    # Never: another agent, the list, changes, keys, the audit log, ingest, or the management token's routes.
    assert client.get(f"/api/v1/agents/{other}/events/", headers=headers).status_code == 403
    assert client.get("/api/v1/agents/", headers=headers).status_code == 403
    assert client.get(f"/api/v1/agents/{mine}/audit/", headers=headers).status_code == 403
    assert client.patch(f"/api/v1/agents/{mine}/", json={"name": "x"}, headers=headers).status_code == 403
    assert client.post(f"/api/v1/agents/{mine}/rotate-key/", json={}, headers=headers).status_code == 403
    assert (
        client.put(
            f"/api/v1/agents/{mine}/login/", json={"username": "abc", "password": PASSWORD}, headers=headers
        ).status_code
        == 403
    )
    assert client.get("/api/v1/agent/me", headers=headers).status_code == 401


def test_wrong_password_unknown_user_and_lockout(client, manage, settings):
    agent_id, _ = make_agent(client, manage)
    set_login(client, manage, agent_id)
    assert sign_in(client, password="wrong password!").status_code == 401
    unknown = sign_in(client, username="nobody")
    assert unknown.status_code == 401 and unknown.json()["error"] == "invalid_login"
    for _ in range(settings.login_max_failures - 1):
        assert sign_in(client, password="wrong password!").status_code == 401
    locked = sign_in(client)  # even the right password, while locked
    assert locked.status_code == 429 and locked.json()["error"] == "login_locked" and "retry-after" in locked.headers
    assert client.get(f"/api/v1/agents/{agent_id}/", headers=manage).json()["login"]["locked_until"]
    # Nobus setting the password again unlocks it.
    set_login(client, manage, agent_id)
    assert sign_in(client).status_code == 200


def test_changing_or_removing_the_password_ends_tokens(client, manage):
    agent_id, _ = make_agent(client, manage)
    set_login(client, manage, agent_id)
    headers = reader(client)
    set_login(client, manage, agent_id, password="another long password")
    assert client.get(f"/api/v1/agents/{agent_id}/health/", headers=headers).status_code == 401
    assert sign_in(client).status_code == 401
    headers = reader(client, password="another long password")
    removed = client.delete(f"/api/v1/agents/{agent_id}/login/", headers=manage)
    assert removed.status_code == 200 and removed.json()["login"] is None
    assert client.get(f"/api/v1/agents/{agent_id}/health/", headers=headers).status_code == 401
    assert sign_in(client, password="another long password").status_code == 401
    actions = [e["action"] for e in client.get(f"/api/v1/agents/{agent_id}/audit/", headers=manage).json()["data"]]
    assert actions[:3] == ["login_removed", "login_set", "login_set"]


def test_logout_expiry_and_revoked_agent(client, manage, settings):
    agent_id, _ = make_agent(client, manage)
    set_login(client, manage, agent_id)
    headers = reader(client)
    assert client.post("/api/v1/auth/logout/", headers=headers).status_code == 204
    assert client.get(f"/api/v1/agents/{agent_id}/health/", headers=headers).status_code == 401

    object.__setattr__(settings, "access_token_minutes", 0)  # a token that is already over when it's issued
    headers = reader(client)
    answer = client.get(f"/api/v1/agents/{agent_id}/health/", headers=headers)
    assert answer.status_code == 401 and answer.json()["error"] == "token_expired"

    client.post(f"/api/v1/agents/{agent_id}/revoke/", headers=manage)
    assert sign_in(client).status_code == 403


def test_login_rules(client, manage):
    a, _ = make_agent(client, manage, name="A")
    b, _ = make_agent(client, manage, name="B")
    set_login(client, manage, a, username="taken")
    clash = client.put(f"/api/v1/agents/{b}/login/", json={"username": "TAKEN", "password": PASSWORD}, headers=manage)
    assert clash.status_code == 409 and clash.json()["error"] == "username_taken"
    short = client.put(f"/api/v1/agents/{b}/login/", json={"username": "bee", "password": "short"}, headers=manage)
    assert short.status_code == 422
    long = client.put(f"/api/v1/agents/{b}/login/", json={"username": "bee", "password": "é" * 40}, headers=manage)
    assert long.status_code == 422
    spaces = client.put(f"/api/v1/agents/{b}/login/", json={"username": "a b", "password": PASSWORD}, headers=manage)
    assert spaces.status_code == 422
    # The management API refuses a read token; the read routes refuse no token at all.
    assert client.get("/api/v1/analytics/overview/").status_code == 401
    assert client.get("/api/v1/auth/me/", headers=manage).status_code == 400


def test_only_the_management_token_changes_the_password(client, manage):
    agent_id, agent_key = make_agent(client, manage)
    url = f"/api/v1/agents/{agent_id}/login/password/"
    missing = client.put(url, json={"password": "a brand new password"}, headers=manage)
    assert missing.status_code == 409 and missing.json()["error"] == "no_login"
    set_login(client, manage, agent_id)
    headers = reader(client)
    # Neither the read token, the agent's own key nor no token at all may change it.
    assert client.put(url, json={"password": "a brand new password"}, headers=headers).status_code == 403
    assert client.put(url, json={"password": "a brand new password"}, headers=agent_key).status_code == 403
    assert client.put(url, json={"password": "a brand new password"}).status_code == 401
    assert client.put(url, json={"password": "short"}, headers=manage).status_code == 422
    changed = client.put(url, json={"password": "a brand new password"}, headers=manage)
    assert changed.status_code == 200 and changed.json()["login"]["username"] == "shop-waf"
    # The old token and password stop, the username stays.
    assert client.get(f"/api/v1/agents/{agent_id}/health/", headers=headers).status_code == 401
    assert sign_in(client).status_code == 401
    assert sign_in(client, password="a brand new password").status_code == 200
    actions = [e["action"] for e in client.get(f"/api/v1/agents/{agent_id}/audit/", headers=manage).json()["data"]]
    assert actions[0] == "password_changed"
