#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m fireblock apply --common-rules "$@"
elif command -v python >/dev/null 2>&1; then
  exec python -m fireblock apply --common-rules "$@"
fi

echo "Python 3 is required for cross-platform common rules."
exit 1
