"""TAXII 2.1: verify discovery/collection through the gateway and run a first sync."""
from __future__ import annotations

import json

from darktisp import docker, ui
from darktisp.bootstrap import BootstrapError, Ctx
from darktisp.http import json_or_none
from darktisp.taxii_sync import TAXII_MEDIA

HEADERS = {"Accept": TAXII_MEDIA}


def run(ctx: Ctx) -> None:
    reader = (ctx.env["TAXII_READER_USER"], ctx.env["TAXII_READER_PASSWORD"])
    resp = ctx.gw.wait_for("/taxii/taxii2/", auth=reader, headers=HEADERS, timeout=300)
    discovery = json_or_none(resp) or {}
    ui.ok(f"TAXII discovery: {discovery.get('title')} - api roots {discovery.get('api_roots')}")

    cid = ctx.env["TAXII_COLLECTION_ID"]
    r = ctx.gw.request("GET", f"/taxii/tisp/collections/{cid}/", auth=reader, headers=HEADERS)
    if r.status_code != 200:
        raise BootstrapError(f"TAXII collection {cid} not reachable: HTTP {r.status_code}")
    ui.ok(f"TAXII collection '{(json_or_none(r) or {}).get('title')}' readable by {reader[0]}")

    proc = docker.exec_in("taxii-sync", ["python", "-m", "darktisp.taxii_sync", "--once"], timeout=600)
    line = (proc.stdout or "").strip().splitlines()[-1:] or [""]
    try:
        result = json.loads(line[0])
    except json.JSONDecodeError:
        result = {"event": "unknown", "raw": (proc.stdout or proc.stderr or "")[-300:]}
    if result.get("event") == "sync_complete":
        ui.ok(f"MISP -> TAXII sync: {result.get('succeeded', 0)} object(s) published")
    else:
        ctx.warn(f"MISP -> TAXII first sync did not complete: {result}")
    ctx.state.mark("taxii", first_sync=result)
