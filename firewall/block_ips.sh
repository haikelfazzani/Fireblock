#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m fireblock apply --ips "$@"
elif command -v python >/dev/null 2>&1; then
  exec python -m fireblock apply --ips "$@"
fi

# Legacy bash fallback (Linux only)
source ./firewall/constants.sh

fetch_list_ip() {
    echo "Start fetching.."
    SRC_URL="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    curl -s -X GET -H "Accept: plain/text" "$SRC_URL" >"$TEMP_FILE_PATH"
    sed -i '/^$/d; / *#/d; /\//d' "$TEMP_FILE_PATH"
    sed -i 's/\s.*//' "$TEMP_FILE_PATH"
    awk '!seen[$0]++' "$TEMP_FILE_PATH" > "${TEMP_FILE_PATH}.dedup"
    mv "${TEMP_FILE_PATH}.dedup" "$TEMP_FILE_PATH"
    echo "Total number of IP: $(wc -l <"$TEMP_FILE_PATH")"
}

split_temp_file() {
    mkdir -p temp
    split -l 65000 -d "$TEMP_FILE_PATH" "temp/part_"
}

update_rules() {
    TEMP_FILE_PART="$1"
    ipset_name="malicious-ip-$2"
    ipset -q flush "$ipset_name" || true
    ipset create "$ipset_name" hash:net -exist

    while read -r ip; do
        if [[ "$ip" =~ $ipRegexV4 ]]; then
            ipset add "$ipset_name" "$ip" -exist
        fi
    done <"$TEMP_FILE_PART"

    iptables -D INPUT -m set --match-set "$ipset_name" src -j DROP 2>/dev/null || true
    iptables -D OUTPUT -m set --match-set "$ipset_name" dst -j DROP 2>/dev/null || true
    iptables -I INPUT -m set --match-set "$ipset_name" src -j DROP
    iptables -I OUTPUT -m set --match-set "$ipset_name" dst -j DROP
    if [ -d /etc/iptables ]; then
        iptables-save >/etc/iptables/rules.v4
    fi
}

fetch_list_ip
split_temp_file
COUNTER=0
for file in temp/part_*; do
    update_rules "$file" "$COUNTER"
    COUNTER=$((COUNTER + 1))
done
