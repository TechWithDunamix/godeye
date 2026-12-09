"""The API docs: complete, and saying exactly what the app enforces."""

from __future__ import annotations

from helpers import make_agent
from test_login import reader, set_login

from godeye.core.docs import OPERATIONS


def operations(spec):
    for path, item in spec["paths"].items():
        for method, operation in item.items():
            yield method, path, operation


def test_every_operation_is_documented(client):
    spec = client.get("/openapi.json").json()
    seen = set()
    for method, path, operation in operations(spec):
        key = f"{method} {path}"
        assert key in OPERATIONS, f"{key} has no entry in godeye.core.docs.OPERATIONS"
        assert operation["description"] and operation["summary"], key
        success = [s for s in operation["responses"] if s < "400"]
        assert len(success) == 1, key
        if success[0] != "204":
            assert "example" in operation["responses"][success[0]]["content"]["application/json"], (
                f"{key} has no captured example: run scripts/openapi_examples.py"
            )
        for status, answer in operation["responses"].items():
            if status >= "400":
                assert answer["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/Error"}
        assert operation["operationId"] not in seen, operation["operationId"]
        seen.add(operation["operationId"])
        assert "head" not in spec["paths"][path]
    assert set(OPERATIONS) == {f"{m} {p}" for m, p, _ in operations(spec)}, "OPERATIONS lists a route that's gone"
    assert set(spec["components"]["securitySchemes"]) == {"managementToken", "readToken", "agentKey"}


def test_documented_security_is_what_the_app_enforces(client, manage):
    """Call every operation with each credential: refused exactly when the docs say that credential isn't accepted."""
    spec = client.get("/openapi.json").json()
    agent_id, agent_key = make_agent(client, manage)
    set_login(client, manage, agent_id)
    read_token = reader(client)
    credentials = {"readToken": read_token, "agentKey": agent_key}
    refused = {401, 403}
    # Logging out would end the read token the other calls use, so it goes last.
    ordered = sorted(operations(spec), key=lambda o: o[1] == "/api/v1/auth/logout")
    for method, path, operation in ordered:
        url = path.replace("{agent_id}", agent_id)
        accepted = {next(iter(s)) for s in operation["security"]}
        anonymous = client.request(method.upper(), url)
        if accepted:
            assert anonymous.status_code == 401, f"{method} {path} without a credential: {anonymous.status_code}"
        else:
            assert anonymous.status_code not in refused, f"{method} {path} is documented public"
            continue  # public: a credential is simply not looked at
        for name, headers in credentials.items():
            answer = client.request(method.upper(), url, headers=headers)
            if name in accepted:
                assert answer.status_code not in refused, f"{method} {path} refuses a {name}: {answer.text}"
            else:
                assert answer.status_code in refused, f"{method} {path} accepts a {name}: {answer.status_code}"
