"""The real agent binary against the real GodEye, end to end.

    python3 tests/e2e.py [path/to/linux/godeye-agent]

Needs Docker and a GodEye checkout (GODEYE_DIR, default ../godeye, run through `uv`). GodEye runs on the host (SQLite); the
agent runs in a bare ubuntu:24.04 container, installed with its own `install` command, so the test also proves the binary
needs nothing on the server. A stand-in for open-appsec's Prometheus endpoint runs on the host; the Log Trigger is played by
syslog datagrams sent inside the container; open-appsec's and NGINX's logs are files written inside the container.
Then GodEye is stopped, events are sent while it is down, and it is started again: every event must arrive exactly once.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
GODEYE_DIR = Path(os.environ.get("GODEYE_DIR", HERE.parent / "godeye")).resolve()
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else HERE / "target/linux/release/godeye-agent").resolve()
TOKEN = "gdm_e2e_management_token_0123456789"
CONTAINER = "godeye-agent-e2e"
HOST = "host.docker.internal"
WINDOW = "since=2026-11-30T00:00:00Z&until=2026-12-31T00:00:00Z"
SYSLOG = (
    "<133>1 2026-12-01T09:00:00Z waf HTTPTransactionHandler - - title='Web Request' eventReferenceId='e2e-{n}' "
    "securityAction='Prevent' waapIncidentType='SQL Injection' sourceIp='203.0.113.{n}' httpUriPath='/login'"
)
LAUNCHER = """
import sys, uvicorn
from godeye.config import Settings
from godeye.main import create_app
settings = Settings(DATABASE_URL="sqlite://" + sys.argv[1], management_tokens=sys.argv[3], key_pepper="e2e",
                    generate_schemas=True)
uvicorn.run(create_app(settings), host="0.0.0.0", port=int(sys.argv[2]), log_level="warning", lifespan="on")
"""


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("0.0.0.0", 0))
        return probe.getsockname()[1]


def wait(check, what, seconds=30.0):
    deadline = time.time() + seconds
    last = None
    while time.time() < deadline:
        try:
            if check():
                print(f"  ok: {what}")
                return
        except Exception as error:  # noqa: BLE001 - not ready yet
            last = error
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what} ({last})")


class GodEye:
    def __init__(self, database: str) -> None:
        self.database = database
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.process = None

    def start(self) -> None:
        env = dict(os.environ, SILLO_ENV_FILE="")
        self.process = subprocess.Popen(
            ["uv", "run", "--project", str(GODEYE_DIR), "python", "-c", LAUNCHER, self.database, str(self.port), TOKEN],
            cwd=GODEYE_DIR, env=env,
        )
        wait(lambda: self.get("/healthz")["status"] == "ok", "GodEye is up")

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=15)

    def call(self, method, path, body=None):
        request = urllib.request.Request(
            self.url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read() or b"null")

    def get(self, path):
        return self.call("GET", path)


def exporter() -> int:
    """open-appsec's Prometheus endpoint, played on the host; its counter goes up 10 on every scrape."""
    state = {"n": 100}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["n"] += 10
            body = (
                "# HELP total_requests_counter Requests seen\n# TYPE total_requests_counter counter\n"
                f"total_requests_counter {state['n']}\n"
                '# TYPE requests_blocked_by_waf_counter counter\nrequests_blocked_by_waf_counter{asset="web"} 3\n'
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def sh(script: str, stdin: str | None = None, check=True) -> str:
    result = subprocess.run(["docker", "exec", "-i", CONTAINER, "bash", "-c", script], input=stdin, text=True,
                            capture_output=True)
    if check and result.returncode != 0:
        raise AssertionError(f"{script!r} failed ({result.returncode}):\n{result.stdout}{result.stderr}")
    return result.stdout + result.stderr


def syslog(n: int) -> None:
    sh(f"printf '%s' \"{SYSLOG.format(n=n)}\" > /dev/udp/127.0.0.1/5514")


def queue() -> dict:
    out = sh("godeye-agent status")
    return json.loads(out[out.index("{"):])


def main() -> None:
    assert BINARY.exists(), f"build the Linux binary first: {BINARY}"
    workdir = tempfile.mkdtemp(prefix="godeye-e2e-")
    godeye = GodEye(os.path.join(workdir, "godeye.db"))
    metrics_port = exporter()
    subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
    try:
        godeye.start()
        created = godeye.call("POST", "/api/v1/agents/", {"name": "E2E WAF", "external_reference": "nobus-e2e"})
        base = f"/api/v1/agents/{created['id']}"

        subprocess.run(
            ["docker", "run", "-d", "--name", CONTAINER, "--add-host", f"{HOST}:host-gateway",
             "-v", f"{BINARY}:/tmp/godeye-agent:ro", "ubuntu:24.04", "sleep", "infinity"],
            check=True, capture_output=True,
        )
        config = {
            "server_url": f"http://{HOST}:{godeye.port}",
            "allow_insecure": True,
            "intervals": {"prometheus": 1, "health": 1, "heartbeat": 1, "send": 1},
            "prometheus": {"url": f"http://{HOST}:{metrics_port}/metrics", "timeout": 2},
            "openappsec_logs": {"paths": ["/var/log/nano_agent/*.log"], "start_at": "beginning"},
            "nginx": {"enabled": True, "access_logs": ["/var/log/nginx/access.log"],
                      "error_logs": ["/var/log/nginx/error.log"], "start_at": "beginning"},
            "processes": {"openappsec": ["no-such-process"], "nginx": ["no-such-nginx"]},
        }
        sh("mkdir -p /etc/godeye /var/log/nano_agent /var/log/nginx && cat > /etc/godeye/agent.json",
           stdin=json.dumps(config))
        print("install (no systemd in the container, so --no-service; the key from stdin):")
        print("  " + sh("/tmp/godeye-agent install --key-stdin --no-service", stdin=created["api_key"] + "\n")
              .strip().replace("\n", "\n  "))
        assert sh("stat -c %a /etc/godeye/agent.key").strip() == "600", "the key file must be root-only"
        assert created["api_key"] not in sh("cat /etc/godeye/agent.json"), "the key must not be in the config"
        bad = sh("godeye-agent install gde_live_x", check=False)
        assert "never an argument" in bad, bad
        print("  " + sh("godeye-agent check").strip().replace("\n", "\n  "))

        sh("nohup godeye-agent run > /var/log/godeye-agent.log 2>&1 &")
        time.sleep(1)
        sh("echo '2026-12-01T09:00:01Z ERROR orchestration: Failed to load policy' >> /var/log/nano_agent/cp-nano-orchestration.log")
        sh(f"echo \"{SYSLOG.format(n=1)}\" >> /var/log/nano_agent/cp-nano-orchestration.log")  # an event written locally
        sh("echo '203.0.113.7 - - [01/Dec/2026:09:00:02 +0000] \"GET /login HTTP/1.1\" 403 12 \"-\" \"curl/8\"' "
           ">> /var/log/nginx/access.log")
        syslog(2)
        syslog(1)  # the same event again, by syslog: stored once

        print("delivery:")
        wait(lambda: godeye.get(f"{base}/events/?{WINDOW}")["total"] == 2, "both security events (one deduplicated)")
        wait(lambda: godeye.get(f"{base}/logs/?{WINDOW}&level=error")["total"] == 1, "the operational log")
        wait(lambda: godeye.get(f"{base}/logs/?{WINDOW}&kind=nginx_access&status=403")["total"] == 1, "the NGINX line")
        wait(lambda: godeye.get(f"{base}/health-history/?since=2026-11-30T00:00:00Z")["total"] >= 1, "server health")
        wait(lambda: any(s["name"] == "total_requests_counter" and s["value"] >= 120
                         for s in godeye.get(f"{base}/metrics/")["data"]), "two scrapes of the counter")
        wait(lambda: godeye.get(f"{base}/heartbeat/")["connection"] == "online", "a heartbeat, agent online")
        health = godeye.get(f"{base}/health/")
        assert health["agent"]["processes"]["openappsec"]["running"] is False, health["agent"]["processes"]
        event = godeye.get(f"{base}/events/?{WINDOW}")["data"][0]
        print(f"  an event as stored: {event.get('incident_type') or event.get('fields', {}).get('waapIncidentType')}, "
              f"{event.get('source_ip') or event.get('fields', {}).get('sourceIp')}")

        print("outage:")
        godeye.stop()
        for n in range(3, 8):
            syslog(n)
        wait(lambda: queue()["pending_by_kind"]["events"] == 5, "5 events queued while GodEye is down")
        godeye.start()
        wait(lambda: godeye.get(f"{base}/events/?{WINDOW}")["total"] == 7, "the queued events, once each", 90)
        wait(lambda: queue()["pending_by_kind"]["events"] == 0, "the queue drained", 60)
        assert godeye.get(f"{base}/delivery-status/")["queue"]["dropped"]["events"] == 0

        print("send-test:")
        print("  " + sh("godeye-agent send-test").strip().splitlines()[0])
        wait(lambda: any(e.get("event_reference_id", "").startswith("godeye-test-") or "godeye-test-" in json.dumps(e)
                         for e in godeye.get(f"{base}/events/?{WINDOW}")["data"]), "the test event arrived")

        print("rotation: the old key is refused once revoked, set-key takes a new one without reinstalling")
        rotated = godeye.call("POST", f"{base}/rotate-key/", {})
        assert "401" in sh("godeye-agent check", check=False), "the old key must be refused after rotation"
        sh("godeye-agent set-key --key-stdin", stdin=rotated["api_key"] + "\n")
        assert "reachable" in sh("godeye-agent check")
        print("  ok: old key refused, rotated key accepted")
        print("\nPASS")
    except Exception:
        print(sh("tail -30 /var/log/godeye-agent.log", check=False), file=sys.stderr)
        raise
    finally:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        if godeye.process and godeye.process.poll() is None:
            godeye.stop()


if __name__ == "__main__":
    main()
