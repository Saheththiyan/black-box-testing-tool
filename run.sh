#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
PYTHON="${XDG_DATA_HOME:-$HOME/.local/share}/black-box-testing-tool/venv/bin/python"
[[ -x "$PYTHON" ]] || { echo "Not installed yet. Run ./install.sh first."; exit 1; }
exec "$PYTHON" -m blackbox "$@"
