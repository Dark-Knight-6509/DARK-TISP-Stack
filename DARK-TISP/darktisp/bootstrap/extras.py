"""Optional profiles: OpenCTI (graph correlation) and Yeti (repository)."""
from __future__ import annotations

from darktisp import docker, ui
from darktisp.bootstrap import Ctx


def opencti(ctx: Ctx) -> None:
    try:
        ctx.gw.wait_for("/opencti/graphql", ok_status=(200, 400, 401, 405), timeout=900)
    except TimeoutError as exc:
        ctx.warn(f"OpenCTI not reachable through the gateway: {exc}")
        return
    query = {"query": "query { about { version } }"}
    r = ctx.gw.request("POST", "/opencti/graphql", json_body=query,
                       headers={"Authorization": f"Bearer {ctx.env['OPENCTI_ADMIN_TOKEN']}"})
    if r.status_code == 200 and "version" in r.text:
        ui.ok(f"OpenCTI API ready ({r.json()['data']['about']['version']}); MISP connector feeds it every 5 min")
        ctx.state.mark("opencti")
    else:
        ctx.warn(f"OpenCTI API check returned HTTP {r.status_code}")


def yeti(ctx: Ctx) -> None:
    proc = docker.exec_in("yeti-api", ["/docker-entrypoint.sh", "create-user", "admin",
                                       ctx.env["YETI_ADMIN_PASSWORD"], "--admin"], timeout=180)
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode == 0 or "already exists" in output.lower():
        ui.ok("Yeti admin account ready (https://<domain>:8443/)")
        ctx.state.mark("yeti")
    else:
        ctx.warn(f"Yeti admin creation failed: {output[-300:]}")
