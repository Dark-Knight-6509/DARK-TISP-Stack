#!/usr/bin/env bash
# =============================================================================
# deploy.sh - TISP deployment (Linux / macOS) - thin wrapper around DARK-TISP.
#
# Kept for backwards compatibility with earlier documentation. All deployment
# logic (pre-flight checks, secret generation, local CA + RSA-4096 certificate,
# MariaDB AES-256 key file, config rendering, docker compose, health waits,
# service bootstrap and self-tests) lives in DARK-TISP.
#
#   ./deploy.sh                      # domain from .env (default tisp.local)
#   ./deploy.sh tisp.corp.example    # custom domain
#   ./deploy.sh tisp.local opencti   # custom domain + optional profiles
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARGS=(up)
[[ -n "${1:-}" ]] && ARGS+=(--domain "$1")
[[ -n "${2:-}" ]] && ARGS+=(--with "$2")
exec "$HERE/../dark-tisp.sh" "${ARGS[@]}"
