#!/usr/bin/env bash
# VendiDesk: pack everything the cloud server needs from the current server.
# VendiDesk addition; LGPL-3.0 like this repository.
#
#   sudo bash vendidesk/vps/make-move-bundle.sh
#
# Writes /opt/vendidesk-backups/move-<date>.tar.gz (readable by root only) with:
#   crossdesk.env        the server settings, INCLUDING SECRETS (relay secret,
#                        admin password) - treat the bundle like a password
#   crossdesk-server.db  a consistent copy of the database (technicians, device
#                        library, groups, enrolment codes, connection log)
#   settings.txt         a note of the old addresses, for reference
#
# Not included on purpose: the server's internal certificates (the new server
# makes its own for its new address on first start), logs (kept here), and
# the website files (deployed again from the web-client repository).
#
# The server keeps running: the database is copied with SQLite's online backup.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }

ENV_FILE=${ENV_FILE:-/opt/crossdesk/.env}
DATA_DIR=$(sed -n 's/^CROSSDESK_DATA_DIR=//p' "$ENV_FILE" | tail -1)
DATA_DIR=${DATA_DIR:-/var/lib/crossdesk}
DB="$DATA_DIR/db/crossdesk-server.db"
OUT_DIR=/opt/vendidesk-backups
STAMP=$(date +%Y%m%d-%H%M%S)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
umask 077

[ -s "$ENV_FILE" ] || { echo "Missing $ENV_FILE" >&2; exit 1; }
[ -s "$DB" ] || { echo "Missing $DB" >&2; exit 1; }

install -m 0600 "$ENV_FILE" "$WORK/crossdesk.env"
python3 - "$DB" "$WORK/crossdesk-server.db" <<'EOF'
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
dst.close(); src.close()
if ok != "ok":
    sys.exit(f"database copy failed its integrity check: {ok}")
EOF
{
  echo "Made: $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(hostname)"
  grep -E '^(EXTERNAL_IP|INTERNAL_IP|COTURN_PUBLIC_HOST|CROSSDESK_IMAGE)=' "$ENV_FILE" || true
} > "$WORK/settings.txt"

install -d -m 0700 "$OUT_DIR"
BUNDLE="$OUT_DIR/move-$STAMP.tar.gz"
tar -C "$WORK" -czf "$BUNDLE" crossdesk.env crossdesk-server.db settings.txt
chmod 0600 "$BUNDLE"
sha256sum "$BUNDLE"
echo "Bundle ready: $BUNDLE"
echo "It contains secrets. Copy it straight to the new server (for example with scp),"
echo "and delete any other copies once the move is done."
