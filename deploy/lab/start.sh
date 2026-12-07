#!/bin/sh
# GodEye lab: open-appsec (NGINX + WAF) on http://127.0.0.1:8099 with the GodEye agent inside, reporting to GodEye on :8200.
#   ./deploy/lab/start.sh < key.txt      (the agent key from POST /api/v1/agents/, through stdin: never an argument)
# Needs: GodEye running on :8200, and ../godeye-agent built (make linux).
set -e
LAB="$(cd "$(dirname "$0")" && pwd)"
AGENT="$LAB/../../../godeye-agent/target/linux/release/godeye-agent"
docker rm -f godeye-lab >/dev/null 2>&1 || true
docker run -d --name godeye-lab -p 127.0.0.1:8099:80 -e PROMETHEUS=true -e autoPolicyLoad=true \
  --add-host host.docker.internal:host-gateway \
  -v "$LAB/local_policy.yaml:/ext/appsec/local_policy.yaml" -v "$LAB/lab.conf:/etc/nginx/conf.d/lab.conf:ro" \
  -v "$LAB/html:/srv/lab:ro" -v "$AGENT:/usr/local/bin/godeye-agent:ro" ghcr.io/openappsec/agent-unified:latest >/dev/null
echo "waiting for open-appsec…"; sleep 45
docker exec godeye-lab open-appsec-ctl --apply-policy /ext/appsec/local_policy.yaml | tail -1
cat | docker exec -i godeye-lab godeye-agent install --url http://host.docker.internal:8200 --allow-insecure --key-stdin --no-service | head -1
docker exec -d godeye-lab sh -c 'godeye-agent run --config /etc/godeye/agent.json > /var/log/godeye-agent.log 2>&1'
echo "lab up: http://127.0.0.1:8099  (try: curl '127.0.0.1:8099/?id=1%27%20OR%20%271%27=%271' -> 403)"
