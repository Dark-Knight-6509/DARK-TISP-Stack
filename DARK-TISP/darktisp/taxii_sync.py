"""MISP -> TAXII 2.1 publisher.

Pulls published MISP events as a STIX 2.1 bundle (restSearch, returnFormat=stix2)
and pushes the objects into a TAXII 2.1 collection. Only events explicitly tagged
with a shareable TLP marking (CLEAR/WHITE/GREEN) are exported - AMBER and RED are
never published to the TAXII feed, whatever the configuration says.

Runs inside the ``taxii-sync`` container (``python -m darktisp.taxii_sync --loop``)
and on demand from ``dark-tisp taxii sync``. Depends only on ``requests``.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import requests
import urllib3

TAXII_MEDIA = "application/taxii+json;version=2.1"
CHUNK = 100

TLP_LADDER = {
    "CLEAR": ["tlp:clear", "tlp:white"],
    "WHITE": ["tlp:clear", "tlp:white"],
    "GREEN": ["tlp:clear", "tlp:white", "tlp:green"],
}

log = logging.getLogger("darktisp.taxii_sync")


@dataclass
class SyncConfig:
    misp_url: str
    misp_key: str
    misp_verify: bool | str
    taxii_url: str
    api_root: str
    collection_id: str
    taxii_user: str
    taxii_password: str
    max_tlp: str = "GREEN"
    lookback_days: int = 90
    interval: int = 900

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "SyncConfig":
        e = env if env is not None else os.environ
        verify_raw = e.get("MISP_VERIFY_TLS", "true")
        verify: bool | str
        if verify_raw.lower() in ("false", "0", "no"):
            verify = False
        elif verify_raw.lower() in ("true", "1", "yes"):
            verify = True
        else:
            verify = verify_raw
        return cls(
            misp_url=e.get("MISP_URL", "https://misp").rstrip("/"),
            misp_key=e.get("MISP_KEY", ""),
            misp_verify=verify,
            taxii_url=e.get("TAXII_URL", "http://taxii:5000").rstrip("/"),
            api_root=e.get("TAXII_API_ROOT", "tisp"),
            collection_id=e.get("TAXII_COLLECTION_ID", ""),
            taxii_user=e.get("TAXII_USER", ""),
            taxii_password=e.get("TAXII_PASSWORD", ""),
            max_tlp=e.get("TAXII_MAX_TLP", "GREEN").upper(),
            lookback_days=int(e.get("TAXII_LOOKBACK_DAYS", "90")),
            interval=int(e.get("TAXII_SYNC_INTERVAL", "900")),
        )

    def allowed_tags(self) -> list[str]:
        if self.max_tlp not in TLP_LADDER:
            log.warning("TAXII_MAX_TLP=%s is not shareable on an open feed; capping at GREEN", self.max_tlp)
            return TLP_LADDER["GREEN"]
        return TLP_LADDER[self.max_tlp]


@dataclass
class SyncResult:
    bundle_objects: int = 0
    pushed: int = 0
    succeeded: int = 0
    duplicates: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


# -----------------------------------------------------------------------------
# MISP side
# -----------------------------------------------------------------------------
def fetch_misp_bundle(cfg: SyncConfig, session: requests.Session | None = None) -> dict[str, Any]:
    s = session or requests.Session()
    body = {
        "returnFormat": "stix2",
        "stix-version": "2.1",
        "published": True,
        "tags": cfg.allowed_tags(),
        "publish_timestamp": f"{cfg.lookback_days}d",
        "enforceWarninglist": True,
        "includeEventTags": True,
    }
    resp = s.post(
        f"{cfg.misp_url}/events/restSearch",
        headers={"Authorization": cfg.misp_key, "Accept": "application/json",
                 "Content-Type": "application/json"},
        data=json.dumps(body), verify=cfg.misp_verify, timeout=300,
    )
    resp.raise_for_status()
    bundle = resp.json()
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError(f"MISP did not return a STIX bundle (got {str(bundle)[:200]})")
    return bundle


def shareable_objects(bundle: dict[str, Any], allowed_tags: Iterable[str]) -> list[dict[str, Any]]:
    """Defence in depth: drop anything carrying an AMBER/RED marking even if MISP returned it."""
    restricted = {"amber", "amber+strict", "red"}
    blocked_markings = set()
    for obj in bundle.get("objects", []):
        if obj.get("type") != "marking-definition":
            continue
        name = (obj.get("name") or "").strip().lower()
        definition = obj.get("definition") or {}
        tlp_value = str(definition.get("tlp", "")).lower() if isinstance(definition, dict) else ""
        if tlp_value in restricted or name in {f"tlp:{r}" for r in restricted}:
            blocked_markings.add(obj.get("id"))
    out = []
    for obj in bundle.get("objects", []):
        if obj.get("id") in blocked_markings:
            continue
        if blocked_markings.intersection(obj.get("object_marking_refs", [])):
            continue
        labels = {str(l).lower() for l in obj.get("labels", [])}
        if any(l.startswith("tlp:") and l not in set(allowed_tags) for l in labels):
            continue
        out.append(obj)
    return out


# -----------------------------------------------------------------------------
# TAXII side
# -----------------------------------------------------------------------------
def taxii_session(cfg: SyncConfig) -> requests.Session:
    s = requests.Session()
    s.auth = (cfg.taxii_user, cfg.taxii_password)
    s.headers.update({"Accept": TAXII_MEDIA, "Content-Type": TAXII_MEDIA})
    return s


def collection_url(cfg: SyncConfig) -> str:
    return f"{cfg.taxii_url}/{cfg.api_root}/collections/{cfg.collection_id}/"


def push_objects(cfg: SyncConfig, objects: list[dict[str, Any]],
                 session: requests.Session | None = None) -> SyncResult:
    s = session or taxii_session(cfg)
    result = SyncResult(bundle_objects=len(objects))
    url = collection_url(cfg) + "objects/"
    for i in range(0, len(objects), CHUNK):
        chunk = objects[i:i + CHUNK]
        resp = s.post(url, data=json.dumps({"objects": chunk}), timeout=120)
        result.pushed += len(chunk)
        if resp.status_code not in (200, 202):
            result.failed += len(chunk)
            result.errors.append(f"HTTP {resp.status_code}: {resp.text[:300]}")
            continue
        status = resp.json()
        result.succeeded += int(status.get("success_count", 0))
        # A TAXII server rejects an object whose id+version it already holds
        # (medallion: "Unable to process object"). Periodic re-syncs re-send the
        # whole look-back window, so those rejections are duplicates, not errors.
        for failure in status.get("failures", []):
            message = str(failure.get("message", "")).lower()
            if any(k in message for k in ("unable to process", "already", "exist", "duplicate")):
                result.duplicates += 1
            else:
                result.failed += 1
                result.errors.append(f"{failure.get('id')}: {failure.get('message')}")
    return result


def count_objects(cfg: SyncConfig, session: requests.Session | None = None) -> int:
    s = session or taxii_session(cfg)
    total, url, params = 0, collection_url(cfg) + "objects/", {"limit": "100"}
    while True:
        resp = s.get(url, params=params, timeout=60)
        resp.raise_for_status()
        envelope = resp.json()
        total += len(envelope.get("objects", []))
        if not envelope.get("more"):
            return total
        params = {"limit": "100", "next": envelope.get("next")}


def sync_once(cfg: SyncConfig) -> SyncResult:
    if not cfg.misp_key or not cfg.collection_id:
        raise ValueError("MISP_KEY and TAXII_COLLECTION_ID must be set")
    if cfg.misp_verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    bundle = fetch_misp_bundle(cfg)
    objects = shareable_objects(bundle, cfg.allowed_tags())
    if not objects:
        return SyncResult()
    return push_objects(cfg, objects)


def _emit(event: str, **fields: Any) -> None:
    print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "component": "taxii-sync", "event": event, **fields}), flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish TLP-shareable MISP intelligence to TAXII 2.1")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="run a single synchronisation (default)")
    mode.add_argument("--loop", action="store_true", help="synchronise every TAXII_SYNC_INTERVAL seconds")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    cfg = SyncConfig.from_env()

    if not args.loop:
        try:
            res = sync_once(cfg)
        except Exception as exc:
            _emit("sync_failed", error=str(exc))
            return 1
        _emit("sync_complete", **res.as_dict())
        return 0 if res.failed == 0 else 2

    backoff = 30
    while True:
        try:
            res = sync_once(cfg)
            _emit("sync_complete", **res.as_dict())
            backoff = 30
            time.sleep(cfg.interval)
        except Exception as exc:
            _emit("sync_failed", error=str(exc), retry_in=backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, cfg.interval)


if __name__ == "__main__":
    sys.exit(main())
