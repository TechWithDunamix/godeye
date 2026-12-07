#!/usr/bin/env bash
# GodEye on one Ubuntu/Debian server, behind NGINX on plain HTTP (port 80). From inside the cloned repository:
#
#   git pull && sudo bash deploy/install.sh
#
# What it does, safe to run again (an upgrade keeps the secrets and the data):
#   1. installs Docker (with compose), NGINX and openssl
#   2. uses the code in the repository it sits in (pull first to upgrade)
#   3. writes .env once, with new random secrets and a DATABASE_URL that matches the Postgres password
#   4. builds and starts Postgres, Redis, the migration, GodEye and its scheduler (docker compose)
#   5. puts NGINX on port 80 in front of GodEye, and checks /healthz through it
set -euo pipefail

# The repository this script is in: deploy/install.sh → its parent folder.
GODEYE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
fail() { printf '\033[31mError: %s\033[0m\n' "$*" >&2; exit 1; }

# Everything here needs root: re-run under sudo when started as a normal user.
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null || fail "run this as root (sudo isn't installed)"
  exec sudo -E bash "$0" "$@"
fi
command -v apt-get >/dev/null || fail "this script is for Ubuntu or Debian (apt-get not found)"

say "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl openssl nginx ca-certificates >/dev/null
if ! command -v docker >/dev/null; then
  apt-get install -y -qq docker.io >/dev/null
fi
if ! docker compose version >/dev/null 2>&1; then
  apt-get install -y -qq docker-compose-v2 >/dev/null 2>&1 || apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 \
    || fail "couldn't install docker compose; install it, then run this again"
fi
systemctl enable --now docker >/dev/null
systemctl enable --now nginx >/dev/null

cd "$GODEYE_DIR"
[ -f docker-compose.yml ] && [ -f .env.example ] || fail "run this from the GodEye repository (deploy/install.sh)"
say "Using the code in $GODEYE_DIR"

say "Settings (.env)"
ENV_FILE="$GODEYE_DIR/.env"
# set_env KEY VALUE: replace the line, or add it.
set_env() {
  if grep -q "^$1=" "$ENV_FILE"; then
    sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"
  else
    printf '%s=%s\n' "$1" "$2" >> "$ENV_FILE"
  fi
}
if [ -f "$ENV_FILE" ] && grep -q '^GODEYE_KEY_PEPPER=.\+' "$ENV_FILE"; then
  echo "Keeping the existing .env (its secrets must not change: a new pepper would break every agent key)."
else
  cp .env.example "$ENV_FILE"
  PG_PASSWORD="$(openssl rand -hex 24)"
  set_env POSTGRES_PASSWORD "$PG_PASSWORD"
  # GodEye reaches Postgres and Redis by their compose service names.
  set_env DATABASE_URL "postgres://godeye:${PG_PASSWORD}@postgres:5432/godeye"
  set_env GODEYE_REDIS_URL "redis://redis:6379/0"
  set_env GODEYE_MANAGEMENT_TOKENS "gdm_$(openssl rand -hex 32)"
  set_env GODEYE_KEY_PEPPER "$(openssl rand -hex 32)"
  set_env GODEYE_KEY_ENVIRONMENT "live"
  # The scheduler runs in its own container, so the web process must not run it too.
  set_env GODEYE_RUN_SCHEDULER "false"
  echo "Wrote a new .env with fresh secrets."
fi
chmod 600 "$ENV_FILE"

say "Building and starting GodEye (first build takes a few minutes)"
# docker compose reads POSTGRES_PASSWORD from .env in this folder.
docker compose up -d --build

say "Waiting for GodEye to answer"
for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1; then break; fi
  sleep 3
done
curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1 || { docker compose ps; docker compose logs --tail 50 godeye; fail "GodEye didn't come up (logs above)"; }

say "Setting up NGINX on port 80"
# conf.d is read by every NGINX build (Debian's and nginx.org's); sites-enabled only by Debian's. The stock default sites would
# answer port 80 instead of GodEye, so they're moved aside (kept as *.disabled).
for stock in /etc/nginx/sites-enabled/default /etc/nginx/conf.d/default.conf; do
  if [ -e "$stock" ]; then mv "$stock" "$stock.disabled"; echo "Moved $stock aside"; fi
done
rm -f /etc/nginx/sites-enabled/godeye.conf /etc/nginx/sites-available/godeye.conf   # from an earlier version of this script
cat > /etc/nginx/conf.d/godeye.conf <<'EOF'
# GodEye behind NGINX on plain HTTP. Agents and the management API both come in here.
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    client_max_body_size 8m;      # matches GODEYE_MAX_BODY_BYTES
    access_log /var/log/nginx/godeye.access.log;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
EOF
nginx -t
systemctl restart nginx
# NGINX takes a moment to answer with the new config.
for _ in $(seq 1 10); do
  if curl -fsS http://127.0.0.1/healthz >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! curl -fsS http://127.0.0.1/healthz >/dev/null 2>&1; then
  echo "--- GodEye directly (port 8000):"; curl -sS -i --max-time 5 http://127.0.0.1:8000/healthz | head -5 || true
  echo "--- Through NGINX (port 80):";      curl -sS -i --max-time 5 http://127.0.0.1/healthz | head -8 || true
  echo "--- What listens on port 80:";      ss -ltnp 'sport = :80' || true
  echo "--- NGINX servers on port 80:";     nginx -T 2>/dev/null | grep -nE '^# configuration file|listen +(\[::\]:)?80|server_name' || true
  echo "--- NGINX error log:";              tail -n 15 /var/log/nginx/error.log || true
  fail "NGINX is up but doesn't reach GodEye (details above)"
fi

IP="$(curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
TOKEN="$(grep '^GODEYE_MANAGEMENT_TOKENS=' "$ENV_FILE" | cut -d= -f2 | cut -d, -f1)"

say "Done"
cat <<EOF
GodEye:            http://$IP   (health: http://$IP/healthz, API docs: http://$IP/docs)
Management token:  $TOKEN
                   (also in $ENV_FILE; keep it secret)

Create an agent (copy the "key" from the answer, it's shown once):
  curl -X POST http://$IP/api/v1/agents/ \\
    -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
    -d '{"name":"Production WAF 01","external_reference":"prod-waf-01"}'

On the WAF server:
  sudo ./godeye-agent install --url http://$IP --allow-insecure

Status:   cd $GODEYE_DIR && docker compose ps
Logs:     cd $GODEYE_DIR && docker compose logs -f godeye
Upgrade:  cd $GODEYE_DIR && git pull && sudo bash deploy/install.sh
EOF
