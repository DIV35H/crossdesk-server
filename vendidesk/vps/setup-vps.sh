#!/usr/bin/env bash
# VendiDesk: set up a fresh Ubuntu 24.04 cloud server from a move bundle.
# VendiDesk addition; LGPL-3.0 like this repository.
#
#   sudo bash vendidesk/vps/setup-vps.sh /root/move-YYYYMMDD-HHMMSS.tar.gz
#
# Reads vendidesk/vps/vps.env (copy vps.env.example and fill it in). Safe to run
# again: it never overwrites an existing database or settings file on this
# server unless FORCE_RESTORE=1 is set.
#
# What it does, in order:
#   1. installs Docker, the firewall (ufw), fail2ban and automatic security updates
#   2. firewall: SSH (from SSH_ALLOW_FROM), relay 3478 udp+tcp, relay traffic
#      50000-60000 udp; the website container may reach the server's port 9099;
#      everything else incoming is closed
#   3. /opt/crossdesk: compose.yaml from this repository, .env from the bundle
#      with this server's addresses and relay name
#   4. the database from the bundle
#   5. builds the server image from this repository and starts server + relay
#   6. deploys the website (sign-in page + web client) bound to 127.0.0.1
# The Cloudflare tunnel connector is installed by hand (see README.md): its
# token is a secret this script should not handle.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
BUNDLE=${1:-}
[ -n "$BUNDLE" ] && [ -s "$BUNDLE" ] || { echo "Usage: sudo bash $0 /path/to/move-....tar.gz" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
[ -f "$HERE/vps.env" ] || { echo "Copy $HERE/vps.env.example to $HERE/vps.env and fill it in first." >&2; exit 1; }
# shellcheck disable=SC1091
. "$HERE/vps.env"
ip_ok() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
ip_ok "${PUBLIC_IP:-}"  || { echo "PUBLIC_IP must be an IPv4 address" >&2; exit 1; }
[[ "${RELAY_HOST:-}" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "RELAY_HOST must be a DNS name" >&2; exit 1; }
[[ "${SSH_ALLOW_FROM:-}" == any ]] || ip_ok "${SSH_ALLOW_FROM:-}" || [[ "${SSH_ALLOW_FROM:-}" =~ ^[0-9.]+/[0-9]+$ ]] ||
  { echo "SSH_ALLOW_FROM must be an IPv4 address, a range like 198.51.100.0/24, or any" >&2; exit 1; }
[ -f "$SERVER_REPO/vendidesk/Dockerfile" ] || { echo "SERVER_REPO not found: $SERVER_REPO" >&2; exit 1; }
[ -f "$WEB_REPO/vendidesk/deploy/deploy.sh" ] || { echo "WEB_REPO not found: $WEB_REPO" >&2; exit 1; }
# The relay and the website both expect the public address on the network
# card. Providers that put servers behind address translation (AWS, Google
# Cloud, Azure) need manual changes this script does not make.
grep -q " inet $PUBLIC_IP/" <<<"$(ip -4 addr)" || {
  echo "PUBLIC_IP $PUBLIC_IP is not on this server's network card (see: ip -4 addr)." >&2
  echo "Choose a VPS whose public IP is on the server itself, or ask for help with the NAT setup." >&2
  exit 1; }
PRIVATE_IP=$PUBLIC_IP

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
umask 077
tar -C "$WORK" -xzf "$BUNDLE" crossdesk.env crossdesk-server.db
WEB_NET=172.30.99.0/24   # the website container's network (web-client compose.yaml)

echo "== 1. Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q docker.io docker-compose-v2 docker-buildx ufw fail2ban unattended-upgrades python3 >/dev/null
systemctl enable --now docker fail2ban >/dev/null
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null

echo "== 2. Firewall"
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
if [ "$SSH_ALLOW_FROM" = any ]; then ufw allow OpenSSH >/dev/null
else ufw allow from "$SSH_ALLOW_FROM" to any port 22 proto tcp >/dev/null; fi
ufw allow 3478/udp >/dev/null
ufw allow 3478/tcp >/dev/null
ufw allow 50000:60000/udp >/dev/null
ufw allow from "$WEB_NET" to any port 9099 proto tcp >/dev/null
ufw --force enable >/dev/null
ufw status verbose | sed -n '1,30p'

echo "== 3. Server settings"
install -d -m 0750 /opt/crossdesk
install -m 0644 "$SERVER_REPO/compose.yaml" /opt/crossdesk/compose.yaml
if [ -s /opt/crossdesk/.env ] && [ "${FORCE_RESTORE:-0}" != 1 ]; then
  echo "/opt/crossdesk/.env already exists - kept (FORCE_RESTORE=1 to replace)."
else
  python3 - "$WORK/crossdesk.env" /opt/crossdesk/.env "$PUBLIC_IP" "$PRIVATE_IP" "$RELAY_HOST" <<'EOF'
import sys
src, dst, public, private, relay = sys.argv[1:]
want = {"EXTERNAL_IP": public, "INTERNAL_IP": private, "COTURN_PUBLIC_HOST": relay,
        "CROSSDESK_ICE_SERVERS": "", "CROSSDESK_DATA_DIR": "/var/lib/crossdesk",
        "CROSSDESK_LOG_DIR": "/var/log/crossdesk", "VENDIDESK_TRUSTED_PROXIES": "172.30.99.10"}
out, seen = [], set()
for line in open(src, encoding="utf-8").read().splitlines():
    key = line.split("=", 1)[0] if "=" in line and not line.lstrip().startswith("#") else None
    if key in want:
        line = f"{key}={want[key]}"; seen.add(key)
    out.append(line)
out += [f"{k}={v}" for k, v in want.items() if k not in seen]
import os
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f: f.write("\n".join(out) + "\n")
EOF
  echo "Wrote /opt/crossdesk/.env (secrets from the bundle; addresses for this server)."
fi
IMAGE=$(sed -n 's/^CROSSDESK_IMAGE=//p' /opt/crossdesk/.env | tail -1)
[ -n "$IMAGE" ] || { echo "CROSSDESK_IMAGE missing in /opt/crossdesk/.env" >&2; exit 1; }

echo "== 4. Database"
install -d -m 0755 /var/lib/crossdesk /var/lib/crossdesk/db /var/log/crossdesk
if [ -s /var/lib/crossdesk/db/crossdesk-server.db ] && [ "${FORCE_RESTORE:-0}" != 1 ]; then
  echo "A database already exists - kept (FORCE_RESTORE=1 to replace)."
else
  docker compose -f /opt/crossdesk/compose.yaml --env-file /opt/crossdesk/.env down 2>/dev/null || true
  rm -f /var/lib/crossdesk/db/crossdesk-server.db-wal /var/lib/crossdesk/db/crossdesk-server.db-shm
  install -m 0644 "$WORK/crossdesk-server.db" /var/lib/crossdesk/db/crossdesk-server.db
  echo "Database restored."
fi

echo "== 5. Server image $IMAGE (takes a while the first time)"
DOCKER_BUILDKIT=1 docker build -f "$SERVER_REPO/vendidesk/Dockerfile" --build-arg VERSION="${IMAGE##*:}" -t "$IMAGE" "$SERVER_REPO"
cd /opt/crossdesk
docker compose up -d
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' vendidesk_server 2>/dev/null)" = healthy ] && break; sleep 2
done
docker ps --format '{{.Names}}: {{.Status}}' | grep vendidesk_

echo "== 6. Website"
install -d -m 0755 /opt/vendidesk-web
cat > /opt/vendidesk-web/settings.env <<EOF
VENDIDESK_SERVER_IP=$PUBLIC_IP
VENDIDESK_TUNNEL_IP=172.30.99.1
VENDIDESK_RELAY_HOST=$RELAY_HOST
VENDIDESK_HTTP_BIND=127.0.0.1:80
VENDIDESK_HTTPS_BIND=127.0.0.1:8443
EOF
chmod 0644 /opt/vendidesk-web/settings.env
bash "$WEB_REPO/vendidesk/deploy/deploy.sh"

echo
echo "Done. Next (see README.md): install the Cloudflare tunnel connector on this"
echo "server with service http://localhost:80, then check the sign-in page."
