"""MISP multi-organisation bootstrap (replaces the manual steps of init-orgs.sh).

Creates/updates, idempotently:
  * Org A (host, renamed default org), Org B (partner), Org C (guest)
  * per-org users with least-privilege MISP roles
  * API keys: integration user (TheHive / TAXII sync / OpenCTI) + self-test keys
  * sharing groups "TISP Partners (A+B)" and "TISP Public (A+B+C)"
  * security & enrichment settings (TOTP required, auth-failure logging, ...)
  * TLP / Admiralty-scale / PAP taxonomies and the OSINT feeds
"""
from __future__ import annotations

import json
from typing import Any

import requests

from darktisp import docker, ui
from darktisp.bootstrap import BootstrapError, Ctx
from darktisp.http import Gateway, json_or_none

# MISP built-in role IDs
ROLE_ADMIN, ROLE_ORG_ADMIN, ROLE_USER, ROLE_PUBLISHER, ROLE_SYNC, ROLE_READ_ONLY = 1, 2, 3, 4, 5, 6

SHARING_GROUPS = {
    "partners": ("TISP Partners (A+B)",
                 "Restricted sharing between FinCorp SOC and TelcoGuard SOC - TLP:AMBER events",
                 ["A", "B"]),
    "public": ("TISP Public (A+B+C)",
               "Community sharing for all TISP members - TLP:CLEAR/GREEN events",
               ["A", "B", "C"]),
}

TAXONOMIES = ["tlp", "admiralty-scale", "PAP"]

FEEDS: list[dict[str, Any]] = [
    {"name": "CIRCL OSINT Feed", "provider": "CIRCL", "url": "https://www.circl.lu/doc/misp/feed-osint",
     "source_format": "misp", "fixed_event": False, "delta_merge": False, "settings": ""},
    {"name": "Botvrij.eu OSINT", "provider": "Botvrij.eu", "url": "https://www.botvrij.eu/data/feed-osint",
     "source_format": "misp", "fixed_event": False, "delta_merge": False, "settings": ""},
    {"name": "Abuse.ch URLhaus (recent)", "provider": "Abuse.ch",
     "url": "https://urlhaus.abuse.ch/downloads/csv_recent/", "source_format": "csv",
     "fixed_event": True, "delta_merge": True,
     "settings": json.dumps({"csv": {"value": "3", "delimiter": ","}, "common": {"excluderegex": ""}})},
    {"name": "Abuse.ch Feodo Tracker C2 IPs", "provider": "Abuse.ch",
     "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", "source_format": "csv",
     "fixed_event": True, "delta_merge": True,
     "settings": json.dumps({"csv": {"value": "2", "delimiter": ","}, "common": {"excluderegex": ""}})},
]


class Misp:
    """Minimal MISP REST client over the TISP gateway."""

    def __init__(self, gw: Gateway, key: str) -> None:
        self.gw = gw
        self.session: requests.Session = gw.session()
        self.session.headers.update({"Authorization": key, "Accept": "application/json",
                                     "Content-Type": "application/json"})

    def call(self, method: str, path: str, body: Any = None, ok: tuple[int, ...] = (200,)) -> Any:
        resp = self.gw.request(method, path, session=self.session, json_body=body, timeout=120)
        if resp.status_code not in ok:
            raise BootstrapError(f"MISP {method} {path} -> HTTP {resp.status_code}: {resp.text[:300]}")
        return json_or_none(resp)

    def try_call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        resp = self.gw.request(method, path, session=self.session, json_body=body, timeout=120)
        return resp.status_code, json_or_none(resp)


def _orgs(ctx: Ctx) -> dict[str, dict[str, str]]:
    e = ctx.env
    return {
        "A": {"name": e["ORG_A_NAME"], "description": "Primary CTI hub - financial-sector SOC (host, Tier 1)",
              "sector": "Finance", "nationality": "United Kingdom"},
        "B": {"name": e["ORG_B_NAME"], "description": "Telecommunications SOC - partner sharing tier (Tier 2)",
              "sector": "Telecommunications", "nationality": "Germany"},
        "C": {"name": e["ORG_C_NAME"], "description": "External consumer - TLP:CLEAR/GREEN only (Tier 3)",
              "sector": "Other", "nationality": "United States"},
    }


def _users(ctx: Ctx) -> list[dict[str, Any]]:
    e = ctx.env
    return [
        {"key": "analyst_a", "org": "A", "email": e["ORG_A_ANALYST_EMAIL"], "password": e["ORG_A_ANALYST_PASSWORD"], "role": ROLE_PUBLISHER},
        {"key": "integration", "org": "A", "email": e["MISP_INTEGRATION_EMAIL"], "password": e["MISP_INTEGRATION_PASSWORD"], "role": ROLE_USER},
        {"key": "admin_b", "org": "B", "email": e["ORG_B_ADMIN_EMAIL"], "password": e["ORG_B_ADMIN_PASSWORD"], "role": ROLE_ORG_ADMIN},
        {"key": "analyst_b", "org": "B", "email": e["ORG_B_ANALYST_EMAIL"], "password": e["ORG_B_ANALYST_PASSWORD"], "role": ROLE_USER},
        {"key": "admin_c", "org": "C", "email": e["ORG_C_ADMIN_EMAIL"], "password": e["ORG_C_ADMIN_PASSWORD"], "role": ROLE_READ_ONLY},
        {"key": "analyst_c", "org": "C", "email": e["ORG_C_ANALYST_EMAIL"], "password": e["ORG_C_ANALYST_PASSWORD"], "role": ROLE_READ_ONLY},
    ]


def wait_for_api(ctx: Ctx, timeout: float = 1200) -> Misp:
    """Wait for the MISP API to accept the automation key; set the key via cake if needed."""
    key = ctx.env["MISP_AUTOMATION_KEY"]
    misp = Misp(ctx.gw, key)
    import time
    deadline = time.monotonic() + timeout
    cake_tried = False
    last = "no response"
    while time.monotonic() < deadline:
        try:
            status, body = misp.try_call("GET", "/users/view/me")
        except requests.RequestException as exc:
            status, body, last = 0, None, str(exc)
        if status == 200 and isinstance(body, dict) and "User" in body:
            return misp
        if status in (401, 403) and not cake_tried:
            cake_tried = True
            ui.info("automation key not active yet - registering it with MISP (cake User change_authkey)")
            proc = docker.exec_in("misp", ["/var/www/MISP/app/Console/cake", "User", "change_authkey", "1", key],
                                  user="www-data", timeout=180)
            if proc.returncode != 0:
                ctx.warn(f"cake change_authkey failed: {(proc.stderr or proc.stdout)[-300:]}")
        last = f"HTTP {status}"
        time.sleep(15)
    raise BootstrapError(f"MISP API not ready with the automation key ({last})")


def _ensure_orgs(ctx: Ctx, misp: Misp) -> dict[str, int]:
    me = misp.call("GET", "/users/view/me")
    host_id = int(me["Organisation"]["id"])
    specs = _orgs(ctx)
    existing = {o["Organisation"]["name"]: int(o["Organisation"]["id"])
                for o in misp.call("GET", "/organisations/index") or []}
    ids: dict[str, int] = {"A": host_id}

    a = specs["A"]
    misp.call("POST", f"/admin/organisations/edit/{host_id}",
              {"Organisation": {"name": a["name"], "description": a["description"], "sector": a["sector"],
                                "nationality": a["nationality"], "local": True}})
    for letter in ("B", "C"):
        spec = specs[letter]
        if spec["name"] in existing:
            ids[letter] = existing[spec["name"]]
            continue
        created = misp.call("POST", "/admin/organisations/add",
                            {"Organisation": {**spec, "local": True}})
        ids[letter] = int(created["Organisation"]["id"])
    for letter, org_id in ids.items():
        ui.ok(f"organisation {letter}: {specs[letter]['name']} (id {org_id})")
    ctx.state.set_id("misp_orgs", ids)
    return ids


def _ensure_users(ctx: Ctx, misp: Misp, org_ids: dict[str, int]) -> dict[str, int]:
    existing = {u["User"]["email"].lower(): int(u["User"]["id"]) for u in misp.call("GET", "/admin/users") or []}
    ids: dict[str, int] = {}
    for u in _users(ctx):
        email = u["email"].lower()
        if email in existing:
            ids[u["key"]] = existing[email]
            continue
        created = misp.call("POST", "/admin/users/add", {"User": {
            "email": u["email"], "org_id": org_ids[u["org"]], "role_id": u["role"],
            "password": u["password"], "confirm_password": u["password"],
            "change_pw": False, "termsaccepted": True, "disabled": False, "autoalert": False,
        }})
        ids[u["key"]] = int(created["User"]["id"])
        ui.ok(f"user {u['email']} (org {u['org']}, role {u['role']})")
    ctx.state.set_id("misp_users", ids)
    return ids


def _new_authkey(misp: Misp, user_id: int, comment: str) -> str:
    status, body = misp.try_call("POST", f"/auth_keys/add/{user_id}", {"comment": comment})
    if status == 200 and isinstance(body, dict):
        raw = (body.get("AuthKey") or {}).get("authkey_raw")
        if raw:
            return raw
    view = misp.call("GET", f"/admin/users/view/{user_id}")
    legacy = (view or {}).get("User", {}).get("authkey")
    if legacy and len(legacy) == 40 and "*" not in legacy:
        return legacy
    raise BootstrapError(f"could not create an API key for MISP user {user_id} (HTTP {status})")


def _ensure_keys(ctx: Ctx, misp: Misp, user_ids: dict[str, int]) -> None:
    wanted = {"MISP_INTEGRATION_KEY": ("integration", "DARK-TISP integration (TheHive/TAXII/OpenCTI)"),
              "MISP_ORGB_KEY": ("analyst_b", "DARK-TISP self-test (Org B)"),
              "MISP_ORGC_KEY": ("analyst_c", "DARK-TISP self-test (Org C)")}
    for env_key, (user_key, comment) in wanted.items():
        current = ctx.env.get(env_key, "")
        if current:
            probe = Misp(ctx.gw, current)
            status, _ = probe.try_call("GET", "/users/view/me")
            if status == 200:
                continue
        ctx.set_env(**{env_key: _new_authkey(misp, user_ids[user_key], comment)})
        ui.ok(f"API key issued: {env_key}")


def _ensure_sharing_groups(ctx: Ctx, misp: Misp, org_ids: dict[str, int]) -> dict[str, int]:
    listing = misp.call("GET", "/sharing_groups") or {}
    rows = listing.get("response", listing) if isinstance(listing, dict) else listing
    existing = {r["SharingGroup"]["name"]: r for r in rows or []}
    ids: dict[str, int] = {}
    for key, (name, description, members) in SHARING_GROUPS.items():
        row = existing.get(name)
        if row:
            sg_id = int(row["SharingGroup"]["id"])
            present = {int(o.get("org_id", 0)) for o in row.get("SharingGroupOrg", [])}
        else:
            created = misp.call("POST", "/sharing_groups/add", {"SharingGroup": {
                "name": name, "description": description, "releasability": "TISP member organisations",
                "active": True, "local": True, "roaming": False}})
            sg_id = int(created["SharingGroup"]["id"])
            present = {org_ids["A"]}
        for letter in members:
            if org_ids[letter] not in present:
                misp.call("POST", f"/sharing_groups/addOrg/{sg_id}/{org_ids[letter]}",
                          {"extend": letter == "A"})
        ids[key] = sg_id
        ui.ok(f"sharing group '{name}' (id {sg_id}) members: {', '.join(members)}")
    ctx.state.set_id("misp_sharing_groups", ids)
    return ids


def _apply_settings(ctx: Ctx, misp: Misp) -> None:
    settings: dict[str, Any] = {
        "MISP.default_event_distribution": "0",
        "MISP.default_attribute_distribution": "5",
        "MISP.tagging": True,
        "MISP.log_auth": True,
        "MISP.log_user_ips": True,
        "MISP.log_user_ips_authkeys": True,
        "Security.log_each_individual_auth_fail": True,
        "Security.password_policy_length": 12,
        "Security.otp_required": True,
        "Security.otp_issuer": f"TISP {ctx.env['DOMAIN']}",
        "Plugin.Enrichment_services_enable": True,
        "Plugin.Enrichment_services_url": "http://misp-modules",
        "Plugin.Import_services_enable": True,
        "Plugin.Import_services_url": "http://misp-modules",
        "Plugin.Export_services_enable": True,
        "Plugin.Export_services_url": "http://misp-modules",
    }
    applied = 0
    for name, value in settings.items():
        status, _ = misp.try_call("POST", f"/servers/serverSettingsEdit/{name}", {"value": value, "force": True})
        if status == 200:
            applied += 1
        else:
            ctx.warn(f"MISP setting {name} not applied (HTTP {status})")
    ui.ok(f"MISP settings applied: {applied}/{len(settings)} (TOTP required, auth logging, enrichment)")


def _enable_taxonomies(ctx: Ctx, misp: Misp) -> None:
    misp.try_call("POST", "/taxonomies/update")
    listing = misp.call("GET", "/taxonomies") or []
    by_ns = {t["Taxonomy"]["namespace"].lower(): t["Taxonomy"] for t in listing if "Taxonomy" in t}
    for ns in TAXONOMIES:
        tax = by_ns.get(ns.lower())
        if not tax:
            ctx.warn(f"taxonomy {ns} not available")
            continue
        if not tax.get("enabled"):
            misp.call("POST", f"/taxonomies/enable/{tax['id']}")
        misp.try_call("POST", f"/taxonomies/addTag/{tax['id']}")
        ui.ok(f"taxonomy {ns} enabled")


def _ensure_feeds(ctx: Ctx, misp: Misp, org_a: int, fetch: bool) -> None:
    existing = {f["Feed"]["name"] for f in misp.call("GET", "/feeds") or [] if "Feed" in f}
    for feed in FEEDS:
        if feed["name"] in existing:
            continue
        misp.call("POST", "/feeds/add", {"Feed": {
            **feed, "enabled": True, "caching_enabled": True, "distribution": 1, "sharing_group_id": 0,
            "tag_id": 0, "default": False, "event_id": 0, "publish": False, "override_ids": False,
            "input_source": "network", "delete_local_file": False, "lookup_visible": True,
            "force_to_ids": False, "orgc_id": org_a,
        }})
        ui.ok(f"feed registered: {feed['name']}")
    if fetch:
        misp.try_call("GET", "/feeds/cacheFeeds/all")
        misp.try_call("GET", "/feeds/fetchFromAllFeeds")
        ui.ok("feed fetch queued on MISP background workers")
    else:
        ui.info("feeds registered but not fetched (run: dark-tisp feeds --fetch)")


def run(ctx: Ctx, fetch_feeds: bool = False) -> None:
    misp = wait_for_api(ctx)
    version = misp.try_call("GET", "/servers/getVersion")[1] or {}
    ui.ok(f"MISP API ready (version {version.get('version', 'unknown')})")
    org_ids = _ensure_orgs(ctx, misp)
    user_ids = _ensure_users(ctx, misp, org_ids)
    _ensure_keys(ctx, misp, user_ids)
    _ensure_sharing_groups(ctx, misp, org_ids)
    _apply_settings(ctx, misp)
    _enable_taxonomies(ctx, misp)
    _ensure_feeds(ctx, misp, org_ids["A"], fetch_feeds)
    ctx.state.mark("misp")


def fetch_feeds(ctx: Ctx) -> None:
    misp = wait_for_api(ctx, timeout=120)
    _ensure_feeds(ctx, misp, int(ctx.state.get_id("misp_orgs", {}).get("A", 1)), fetch=True)
