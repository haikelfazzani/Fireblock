#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m fireblock apply --ranges "$@"
elif command -v python >/dev/null 2>&1; then
  exec python -m fireblock apply --ranges "$@"
fi

# Legacy bash fallback (Linux only)
source ./firewall/constants.sh

SRC_URL="https://www.spamhaus.org/drop/drop.txt"
curl -s -X GET -H "Accept: plain/text" "$SRC_URL" >"$TEMP_FILE_PATH"
sed -r -i '/^\s*$/d; /^[[:blank:]]*#/d;s/#.*//' "$TEMP_FILE_PATH"

ipset_name="malicious-range"
ipset -q flush "$ipset_name" || true
ipset create "$ipset_name" hash:net -exist

while read -r ip_range; do
    ip=$(echo "$ip_range" | sed -r 's/\/.*//g')
    if [[ "$ip" =~ $ipRegexV4 ]]; then
        ipset add "$ipset_name" "$ip_range" -exist
    fi
done <"$TEMP_FILE_PATH"

iptables -D INPUT -m set --match-set "$ipset_name" src -j DROP 2>/dev/null || true
iptables -D OUTPUT -m set --match-set "$ipset_name" dst -j DROP 2>/dev/null || true
iptables -I INPUT -m set --match-set "$ipset_name" src -j DROP
iptables -I OUTPUT -m set --match-set "$ipset_name" dst -j DROP

if [ -d /etc/iptables ]; then
    iptables-save >/etc/iptables/rules.v4
fi
