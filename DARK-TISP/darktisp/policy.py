"""Governance gate: data-sharing policies must be accepted by every participant
before the platform is deployed (project brief, "Additional Guidelines").

Acceptance records are bound to the SHA-256 of the current Data Sharing
Agreement, TLP & Trust Model Policy and RBAC Role Matrix. Editing any of those
documents invalidates prior acceptances until participants re-accept.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import time
from typing import Any

from darktisp import paths


def document_hashes() -> dict[str, str]:
    out: dict[str, str] = {}
    for doc in paths.POLICY_DOCUMENTS:
        out[doc.name] = hashlib.sha256(doc.read_bytes()).hexdigest() if doc.exists() else "missing"
    return out


def load() -> dict[str, Any]:
    if paths.POLICY_FILE.exists():
        try:
            return json.loads(paths.POLICY_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {"schema": 1, "participants": []}


def save(data: dict[str, Any]) -> None:
    tmp = paths.POLICY_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")
    os.replace(tmp, paths.POLICY_FILE)


def organisations(env: dict[str, str]) -> list[str]:
    return [env.get("ORG_A_NAME", "FinCorp SOC"), env.get("ORG_B_NAME", "TelcoGuard SOC"),
            env.get("ORG_C_NAME", "External Guest")]


def status(env: dict[str, str]) -> list[dict[str, Any]]:
    current = document_hashes()
    records = {p["org"]: p for p in load().get("participants", [])}
    rows = []
    for org in organisations(env):
        rec = records.get(org)
        rows.append({
            "org": org,
            "accepted": bool(rec) and rec.get("document_hashes") == current,
            "stale": bool(rec) and rec.get("document_hashes") != current,
            "signatory": rec.get("signatory") if rec else None,
            "accepted_at": rec.get("accepted_at") if rec else None,
        })
    return rows


def all_accepted(env: dict[str, str]) -> bool:
    return all(r["accepted"] for r in status(env))


def accept(org: str, signatory: str, role: str, simulated: bool = False) -> dict[str, Any]:
    data = load()
    record = {
        "org": org,
        "signatory": signatory,
        "role": role,
        "simulated": simulated,
        "recorded_by": getpass.getuser(),
        "accepted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "document_hashes": document_hashes(),
    }
    data["participants"] = [p for p in data.get("participants", []) if p.get("org") != org] + [record]
    save(data)
    return record


def accept_simulation(env: dict[str, str]) -> list[dict[str, Any]]:
    """Record acceptance for the three simulated organisations (lab use)."""
    return [accept(org, f"{org} - SOC manager (simulated participant)", "Authorised signatory", simulated=True)
            for org in organisations(env)]
