"""Kibana: wait for availability and import the TISP dashboards (NDJSON)."""
from __future__ import annotations

from darktisp import paths, ui
from darktisp.bootstrap import BootstrapError, Ctx
from darktisp.http import json_or_none


def run(ctx: Ctx) -> None:
    auth = ("elastic", ctx.env["ELASTIC_PASSWORD"])
    resp = ctx.gw.wait_for("/kibana/api/status", ok_status=(200,), auth=auth, timeout=900)
    level = ((json_or_none(resp) or {}).get("status", {}).get("overall", {}) or {}).get("level")
    ui.ok(f"Kibana status: {level or 'responding'}")

    ndjson = paths.KIBANA_NDJSON.read_bytes()
    resp = ctx.gw.request(
        "POST", "/kibana/api/saved_objects/_import?overwrite=true",
        headers={"kbn-xsrf": "true"}, auth=auth, timeout=120,
        files={"file": ("kibana-tisp-dashboards.ndjson", ndjson, "application/ndjson")},
    )
    body = json_or_none(resp) or {}
    if resp.status_code != 200 or not body.get("success", False):
        errors = body.get("errors") or resp.text[:400]
        raise BootstrapError(f"Kibana dashboard import failed: HTTP {resp.status_code} {errors}")
    ui.ok(f"Kibana saved objects imported: {body.get('successCount', 0)}")
    ctx.state.mark("kibana", imported=body.get("successCount", 0))
