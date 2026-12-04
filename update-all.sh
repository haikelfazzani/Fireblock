#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m fireblock update "$@"
elif command -v python >/dev/null 2>&1; then
  exec python -m fireblock update "$@"
fi

echo "Python 3 not found; install Python 3.9+ to fetch indicators. No system rules were changed." >&2
exit 1
