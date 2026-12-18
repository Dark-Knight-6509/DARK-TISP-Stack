#!/usr/bin/env bash
# DARK-TISP launcher (Linux / macOS / WSL) - one command to deploy, integrate,
# bootstrap and validate TISP. No arguments = full setup ("up").
#
#   ./dark-tisp.sh                        # full setup (core stack)
#   ./dark-tisp.sh up --with opencti,yeti # + optional OpenCTI and Yeti
#   ./dark-tisp.sh status | test | creds | logs misp | down
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$ROOT/DARK-TISP"
VENV="$TOOL/.venv-posix"
PY="$VENV/bin/python"
REQ="$TOOL/requirements.txt"
STAMP="$VENV/.requirements.sha256"

export PIP_CACHE_DIR="$TOOL/.cache/pip"
export PIP_DISABLE_PIP_VERSION_CHECK=1

find_python() {
    for c in python3 python; do
        if command -v "$c" >/dev/null 2>&1 && \
           "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
            echo "$c"; return 0
        fi
    done
    return 1
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

if [[ ! -x "$PY" ]]; then
    BASE="$(find_python)" || { echo "DARK-TISP needs Python 3.9+ (e.g. apt install python3 python3-venv)" >&2; exit 1; }
    echo "[DARK-TISP] creating Python environment in $VENV"
    "$BASE" -m venv "$VENV"
fi

HASH="$(sha256 "$REQ")"
if [[ ! -f "$STAMP" || "$(cat "$STAMP")" != "$HASH" ]]; then
    echo "[DARK-TISP] installing Python dependencies"
    "$PY" -m pip install --quiet --upgrade pip
    "$PY" -m pip install --quiet -r "$REQ"
    echo "$HASH" > "$STAMP"
fi

export PYTHONPATH="$TOOL"
if [[ $# -eq 0 ]]; then set -- up; fi
exec "$PY" -m darktisp "$@"
