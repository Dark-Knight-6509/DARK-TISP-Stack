"""TheHive 5: rotate the default admin password, create the three organisations and
their users (logins match the Keycloak e-mails so OIDC SSO resolves the account),
and issue an automation API key."""
from __future__ import annotations

from darktisp import ui
from darktisp.bootstrap import BootstrapError, Ctx

ADMIN = "admin@thehive.local"
DEFAULT_ADMIN_PASSWORD = "secret"
API = "/thehive/api/v1"


def wait(ctx: Ctx, timeout: float = 900) -> None:
    try:
        ctx.gw.wait_for("/thehive/api/status", timeout=timeout)
    except TimeoutError:
        ctx.gw.wait_for(f"{API}/status", timeout=120)


def _admin_auth(ctx: Ctx) -> tuple[str, str]:
    target = ctx.env["THEHIVE_ADMIN_PASSWORD"]
    r = ctx.gw.request("GET", f"{API}/user/current", auth=(ADMIN, target))
    if r.status_code == 200:
        return ADMIN, target
    r = ctx.gw.request("GET", f"{API}/user/current", auth=(ADMIN, DEFAULT_ADMIN_PASSWORD))
    if r.status_code != 200:
        raise BootstrapError(f"TheHive admin authentication failed (HTTP {r.status_code})")
    r = ctx.gw.request("POST", f"{API}/user/{ADMIN}/password/change", auth=(ADMIN, DEFAULT_ADMIN_PASSWORD),
                       json_body={"currentPassword": DEFAULT_ADMIN_PASSWORD, "password": target})
    if r.status_code not in (200, 204):
        raise BootstrapError(f"TheHive admin password rotation failed (HTTP {r.status_code} {r.text[:200]})")
    ui.ok("TheHive default admin password rotated")
    return ADMIN, target


def _users(ctx: Ctx) -> list[dict[str, str]]:
    e = ctx.env
    return [
        {"login": e["ORG_A_ANALYST_EMAIL"], "name": "Alex Hunter (SOC lead)", "org": e["ORG_A_NAME"],
         "profile": "org-admin", "password": e["ORG_A_ANALYST_PASSWORD"]},
        {"login": e["ORG_B_ADMIN_EMAIL"], "name": "TelcoGuard org admin", "org": e["ORG_B_NAME"],
         "profile": "org-admin", "password": e["ORG_B_ADMIN_PASSWORD"]},
        {"login": e["ORG_B_ANALYST_EMAIL"], "name": "Blake Reeves (analyst)", "org": e["ORG_B_NAME"],
         "profile": "analyst", "password": e["ORG_B_ANALYST_PASSWORD"]},
        {"login": e["ORG_C_ADMIN_EMAIL"], "name": "External guest admin", "org": e["ORG_C_NAME"],
         "profile": "read-only", "password": e["ORG_C_ADMIN_PASSWORD"]},
        {"login": e["ORG_C_ANALYST_EMAIL"], "name": "Casey Morgan (guest)", "org": e["ORG_C_NAME"],
         "profile": "read-only", "password": e["ORG_C_ANALYST_PASSWORD"]},
    ]


def run(ctx: Ctx) -> None:
    wait(ctx)
    auth = _admin_auth(ctx)

    descriptions = {
        ctx.env["ORG_A_NAME"]: "Org A - host organisation (Tier 1)",
        ctx.env["ORG_B_NAME"]: "Org B - partner organisation (Tier 2)",
        ctx.env["ORG_C_NAME"]: "Org C - external guest (Tier 3)",
    }
    for org, description in descriptions.items():
        r = ctx.gw.request("GET", f"{API}/organisation/{org}", auth=auth)
        if r.status_code == 200:
            continue
        r = ctx.gw.request("POST", f"{API}/organisation", auth=auth,
                           json_body={"name": org, "description": description})
        if r.status_code not in (200, 201):
            ctx.warn(f"TheHive organisation '{org}' not created: HTTP {r.status_code} {r.text[:160]}")
            continue
        ui.ok(f"TheHive organisation '{org}'")

    for u in _users(ctx):
        r = ctx.gw.request("GET", f"{API}/user/{u['login']}", auth=auth)
        if r.status_code != 200:
            r = ctx.gw.request("POST", f"{API}/user", auth=auth, json_body={
                "login": u["login"], "name": u["name"], "organisation": u["org"], "profile": u["profile"]})
            if r.status_code not in (200, 201):
                ctx.warn(f"TheHive user {u['login']} not created: HTTP {r.status_code} {r.text[:160]}")
                continue
            ui.ok(f"TheHive user {u['login']} ({u['profile']} @ {u['org']})")
        ctx.gw.request("POST", f"{API}/user/{u['login']}/password/set", auth=auth,
                       json_body={"password": u["password"]})

    key = ctx.env.get("THEHIVE_API_KEY", "")
    if key:
        probe = ctx.gw.request("GET", f"{API}/user/current", headers={"Authorization": f"Bearer {key}"})
        if probe.status_code != 200:
            key = ""
    if not key:
        r = ctx.gw.request("POST", f"{API}/user/{ADMIN}/key/renew", auth=auth)
        if r.status_code == 200 and r.text.strip():
            ctx.set_env(THEHIVE_API_KEY=r.text.strip().strip('"'))
            ui.ok("TheHive automation key issued (THEHIVE_API_KEY)")
        else:
            ctx.warn(f"TheHive API key not issued: HTTP {r.status_code}")
    ctx.state.mark("thehive")
