"""Cortex: database migration, superadmin, analysis org, TheHive connector key,
and enablement of free (and optionally keyed) analyzers."""
from __future__ import annotations

import requests

from darktisp import ui
from darktisp.bootstrap import BootstrapError, Ctx
from darktisp.http import json_or_none

ORG = "TISP"
CONNECTOR_USER = "thehive"

# Analyzer definition-name prefixes enabled automatically (no API key required).
FREE_ANALYZERS = ("Abuse_Finder", "DShield_lookup", "URLhaus", "CyberCrime-Tracker", "Crt_sh_Transparency_Logs")
# Analyzers enabled only when the matching key is present in .env.
KEYED_ANALYZERS = {"VirusTotal_GetReport": "VIRUSTOTAL_API_KEY", "AbuseIPDB": "ABUSEIPDB_API_KEY"}

# TLP/PAP guard rails: analyzers refuse observables above AMBER (2).
BASE_CONFIG = {"check_tlp": True, "max_tlp": 2, "check_pap": True, "max_pap": 2,
               "auto_extract_artifacts": False}


def _admin_session(ctx: Ctx) -> requests.Session:
    """Authenticated session as the Cortex superadmin (Basic auth, falling back to login+XSRF)."""
    password = ctx.env["CORTEX_ADMIN_PASSWORD"]
    s = ctx.gw.session()
    s.auth = ("admin", password)
    r = ctx.gw.request("GET", "/cortex/api/user/current", session=s)
    if r.status_code == 200:
        return s
    s = ctx.gw.session()
    r = ctx.gw.request("POST", "/cortex/api/login", session=s, json_body={"user": "admin", "password": password})
    if r.status_code != 200:
        raise BootstrapError(f"Cortex admin login failed: HTTP {r.status_code} {r.text[:200]}")
    for cookie in s.cookies:
        if "XSRF" in cookie.name.upper():
            s.headers["X-" + cookie.name] = cookie.value
    return s


def run(ctx: Ctx) -> None:
    ctx.gw.wait_for("/cortex/api/status", timeout=900)

    r = ctx.gw.request("POST", "/cortex/api/maintenance/migrate", json_body={})
    if r.status_code not in (200, 204):
        ctx.warn(f"Cortex migrate returned HTTP {r.status_code}")
    else:
        ui.ok("Cortex database migrated")

    r = ctx.gw.request("POST", "/cortex/api/user", json_body={
        "login": "admin", "name": "Platform Administrator", "roles": ["superadmin"],
        "preferences": "{}", "password": ctx.env["CORTEX_ADMIN_PASSWORD"]})
    if r.status_code == 201:
        ui.ok("Cortex superadmin created")

    admin = _admin_session(ctx)

    r = ctx.gw.request("GET", f"/cortex/api/organization/{ORG}", session=admin)
    if r.status_code == 404:
        r = ctx.gw.request("POST", "/cortex/api/organization", session=admin, json_body={
            "name": ORG, "description": "TISP shared analysis organisation", "status": "Active"})
        if r.status_code not in (200, 201):
            raise BootstrapError(f"Cortex organisation creation failed: HTTP {r.status_code} {r.text[:200]}")
    ui.ok(f"Cortex organisation {ORG}")

    r = ctx.gw.request("GET", f"/cortex/api/user/{CONNECTOR_USER}", session=admin)
    if r.status_code == 404:
        r = ctx.gw.request("POST", "/cortex/api/user", session=admin, json_body={
            "login": CONNECTOR_USER, "name": "TheHive connector", "organization": ORG,
            "roles": ["read", "analyze", "orgadmin"]})
        if r.status_code not in (200, 201):
            raise BootstrapError(f"Cortex connector user creation failed: HTTP {r.status_code} {r.text[:200]}")
    ui.ok(f"Cortex connector user '{CONNECTOR_USER}' (read, analyze, orgadmin)")

    key = ctx.env.get("CORTEX_API_KEY", "")
    if key:
        probe = ctx.gw.request("GET", "/cortex/api/user/current", headers={"Authorization": f"Bearer {key}"})
        if probe.status_code != 200:
            key = ""
    if not key:
        r = ctx.gw.request("POST", f"/cortex/api/user/{CONNECTOR_USER}/key/renew", session=admin)
        if r.status_code != 200 or not r.text.strip():
            raise BootstrapError(f"Cortex API key generation failed: HTTP {r.status_code}")
        key = r.text.strip().strip('"')
        ctx.set_env(CORTEX_API_KEY=key)
        ui.ok("Cortex API key issued for TheHive (CORTEX_API_KEY)")

    _enable_analyzers(ctx, key)
    ctx.state.mark("cortex")


def _enable_analyzers(ctx: Ctx, key: str) -> None:
    bearer = {"Authorization": f"Bearer {key}"}
    r = ctx.gw.request("GET", "/cortex/api/analyzerdefinition?range=all", headers=bearer, timeout=120)
    definitions = json_or_none(r) if r.status_code == 200 else None
    if not definitions:
        ctx.warn("Cortex analyzer catalogue unavailable (needs Internet access); enable analyzers later in the UI")
        return
    r = ctx.gw.request("GET", "/cortex/api/organization/analyzer?range=all", headers=bearer)
    enabled = {a.get("analyzerDefinitionId") for a in (json_or_none(r) or [])} if r.status_code == 200 else set()

    wanted: dict[str, dict] = {}
    for d in definitions:
        did = d.get("id") or d.get("name", "")
        if any(did.startswith(p) for p in FREE_ANALYZERS):
            wanted[did] = {}
        for prefix, env_key in KEYED_ANALYZERS.items():
            if did.startswith(prefix) and ctx.env.get(env_key):
                wanted[did] = {"key": ctx.env[env_key]}

    count = 0
    for did, extra in sorted(wanted.items()):
        if did in enabled:
            count += 1
            continue
        r = ctx.gw.request("POST", f"/cortex/api/organization/analyzer/{did}", headers=bearer, json_body={
            "name": did, "configuration": {**BASE_CONFIG, **extra}, "jobCache": 10, "jobTimeout": 30})
        if r.status_code in (200, 201):
            count += 1
        else:
            ctx.warn(f"analyzer {did} not enabled: HTTP {r.status_code}")
    ui.ok(f"Cortex analyzers enabled: {count} (TLP/PAP capped at AMBER)")
    ctx.state.set_id("cortex_analyzers", sorted(wanted))
