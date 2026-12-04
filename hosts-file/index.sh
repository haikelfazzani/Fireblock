#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m fireblock apply --hosts "$@"
elif command -v python >/dev/null 2>&1; then
  exec python -m fireblock apply --hosts "$@"
fi

# Legacy bash fallback (Linux only)
TEMP_FILE_PATH="./hosts-file/hosts_file.tmp"
HOSTS_FILE_PATH="/etc/hosts"
date=$(date +%F)
hostname=$(hostname)

echo ">> [Start] updating /etc/hosts"

cat <<EOF >"$TEMP_FILE_PATH"
# Last updated: $date
127.0.0.1       localhost
127.0.1.1       $hostname
::1             localhost ip6-localhost ip6-loopback

# Blocked domains
EOF

domains=$(curl -s -X GET \
  -H "Content-type: text/plain; charset=UTF-8" \
  -H "Accept: text/plain; charset=UTF-8" \
  "https://phishing.army/download/phishing_army_blocklist.txt")

echo "$domains" | sed 's/[|^]//g; /^$/d; s/ *$//' | sed -E "/^[^#]/ s/^/0.0.0.0       /" >>"$TEMP_FILE_PATH"
awk '!seen[$0]++' "$TEMP_FILE_PATH" > "${TEMP_FILE_PATH}.dedup"
mv "${TEMP_FILE_PATH}.dedup" "$TEMP_FILE_PATH"
cat "$TEMP_FILE_PATH" >"$HOSTS_FILE_PATH"

echo ">> [End] updating /etc/hosts"
