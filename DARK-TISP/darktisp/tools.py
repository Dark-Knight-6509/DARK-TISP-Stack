"""Run the TISP analysis / integration scripts against the live platform.

The scripts in 03/04/05 read MISP_URL, MISP_KEY, VERIFY_TLS and HMAC_SALT from the
environment. DARK-TISP injects them, trusts the TISP CA (REQUESTS_CA_BUNDLE) and
writes outputs to the project's reports/ folder.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

from darktisp import paths, pki


def tool_env(env: dict[str, str], key: str | None = None) -> dict[str, str]:
    e = os.environ.copy()
    gateway = env.get("TISP_GATEWAY", "127.0.0.1")
    e.update({
        "MISP_URL": f"https://{gateway}",
        "MISP_KEY": key or env["MISP_AUTOMATION_KEY"],
        "VERIFY_TLS": "true",
        "REQUESTS_CA_BUNDLE": str(pki.CA_CERT),
        "HMAC_SALT": env["HMAC_SALT"],
        "PYTHONIOENCODING": "utf-8",
    })
    return e


def run_tool(name: str, args: list[str], env: dict[str, str], capture: bool = False,
             key: str | None = None, timeout: float | None = None) -> subprocess.CompletedProcess:
    script = paths.ANALYSIS_TOOLS[name]
    args = list(args)
    if name == "suricata" and "--output" not in args:
        args += ["--output", str(paths.REPORTS / f"tisp-suricata-{time.strftime('%Y%m%d-%H%M%S')}.rules")]
    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    return subprocess.run([sys.executable, str(script), *args], env=tool_env(env, key), cwd=str(paths.REPORTS),
                          text=True, capture_output=capture, timeout=timeout)
