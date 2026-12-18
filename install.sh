#!/usr/bin/env bash
# =============================================================================
# TISP / DARK-TISP one-command installer for Linux (and macOS with Docker Desktop)
#
#   bash install.sh                     # check/install prerequisites, register
#                                       # 'dark-tisp', deploy the platform
#   bash install.sh --no-start          # install + register only
#   bash install.sh --with opencti -y   # extra components, unattended
#   bash install.sh --uninstall         # remove the 'dark-tisp' command
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAUNCHER="$ROOT/dark-tisp.sh"
LINK_DIR="$HOME/.local/bin"
WITH="" DOMAIN="" NO_START=0 SKIP_PREREQ=0 YES=0 UNINSTALL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --with) WITH="$2"; shift 2 ;;
        --domain) DOMAIN="$2"; shift 2 ;;
        --no-start) NO_START=1; shift ;;
        --skip-prerequisites) SKIP_PREREQ=1; shift ;;
        -y|--yes) YES=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 64 ;;
    esac
done

step=0
section() { step=$((step+1)); printf '\n\033[36m[%02d] %s\033[0m\n' "$step" "$*"; }
ok()   { printf '  \033[32mOK\033[0m   %s\n' "$*"; }
warn() { printf '  \033[33mWARN\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; }
confirm() {
    [[ $YES -eq 1 ]] && return 0
    read -r -p "  ? $1 [Y/n] " a || true
    [[ -z "$a" || "$a" =~ ^[Yy] ]]
}
SUDO=""; [[ $EUID -ne 0 ]] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"

if [[ $UNINSTALL -eq 1 ]]; then
    rm -f "$LINK_DIR/dark-tisp"
    ok "removed $LINK_DIR/dark-tisp (platform data untouched; delete it with: dark-tisp down --volumes)"
    exit 0
fi

printf '\n  \033[36mDARK-TISP installer - Threat Intelligence Sharing Platform\033[0m\n  project: %s\n' "$ROOT"

# -- 1. Python ----------------------------------------------------------------
section "Python 3.9+ with venv"
if command -v python3 >/dev/null && python3 -c 'import sys, venv; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    ok "$(python3 --version)"
elif [[ $SKIP_PREREQ -eq 0 ]] && command -v apt-get >/dev/null && confirm "Install python3 + python3-venv with apt?"; then
    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq python3 python3-venv python3-pip
    ok "$(python3 --version)"
else
    fail "Python 3.9+ with the venv module is required (e.g. apt install python3 python3-venv)"; exit 1
fi

# -- 2. Docker ----------------------------------------------------------------
section "Docker Engine + Compose v2"
if ! command -v docker >/dev/null; then
    if [[ $SKIP_PREREQ -eq 0 && "$(uname)" == "Linux" ]] && confirm "Install Docker Engine with the official convenience script?"; then
        curl -fsSL https://get.docker.com | $SUDO sh
        $SUDO usermod -aG docker "$USER" || true
        warn "Log out and back in (docker group), then run: bash install.sh"
        exit 3
    fi
    fail "Docker is required: https://docs.docker.com/engine/install/"; exit 1
fi
if ! docker info >/dev/null 2>&1; then
    if [[ "$(uname)" == "Linux" ]]; then $SUDO systemctl start docker 2>/dev/null || true; sleep 3; fi
    docker info >/dev/null 2>&1 || { fail "Docker engine not reachable (start it / add your user to the docker group)"; exit 1; }
fi
ok "Docker $(docker info --format '{{.ServerVersion}}')"
docker compose version >/dev/null 2>&1 || { fail "Docker Compose v2 plugin missing (apt install docker-compose-plugin)"; exit 1; }
ok "Docker Compose $(docker compose version --short)"

# -- 3. Kernel setting for Elasticsearch ----------------------------------------
if [[ "$(uname)" == "Linux" ]]; then
    section "vm.max_map_count (Elasticsearch)"
    current="$(cat /proc/sys/vm/max_map_count)"
    if [[ "$current" -ge 262144 ]]; then
        ok "vm.max_map_count=$current"
    elif confirm "Set vm.max_map_count=262144 now and on every boot?"; then
        echo "vm.max_map_count=262144" | $SUDO tee /etc/sysctl.d/99-tisp-elasticsearch.conf >/dev/null
        $SUDO sysctl -q -w vm.max_map_count=262144
        ok "vm.max_map_count=262144 (persisted in /etc/sysctl.d/99-tisp-elasticsearch.conf)"
    else
        warn "vm.max_map_count=$current is below 262144"
    fi
fi

# -- 4. Toolkit environment ---------------------------------------------------
section "DARK-TISP toolkit"
chmod +x "$LAUNCHER" "$ROOT/01-Architecture/deploy.sh" 2>/dev/null || true
"$LAUNCHER" version
ok "Python environment ready ($ROOT/DARK-TISP/.venv-posix)"

# -- 5. Register the command --------------------------------------------------
section "Register the 'dark-tisp' command"
mkdir -p "$LINK_DIR"
ln -sf "$LAUNCHER" "$LINK_DIR/dark-tisp"
ok "$LINK_DIR/dark-tisp -> $LAUNCHER"
case ":$PATH:" in
    *":$LINK_DIR:"*) ok "$LINK_DIR is on your PATH" ;;
    *) echo "export PATH=\"$LINK_DIR:\$PATH\"" >> "$HOME/.bashrc"
       export PATH="$LINK_DIR:$PATH"
       ok "added $LINK_DIR to PATH in ~/.bashrc (open a new terminal)" ;;
esac

# -- 6. Pre-flight + deploy ---------------------------------------------------------
section "Pre-flight checks"
args=(doctor); [[ -n "$WITH" ]] && args+=(--with "$WITH")
"$LAUNCHER" "${args[@]}" || { fail "fix the FAIL items above, then run: dark-tisp"; exit 2; }

if [[ $NO_START -eq 1 ]]; then
    section "Done"; ok "Start the platform any time with: dark-tisp"; exit 0
fi
section "Deploy the platform (dark-tisp up)"
args=(up); [[ -n "$WITH" ]] && args+=(--with "$WITH"); [[ -n "$DOMAIN" ]] && args+=(--domain "$DOMAIN")
[[ $YES -eq 1 ]] && args+=(--yes)
exec "$LAUNCHER" "${args[@]}"
