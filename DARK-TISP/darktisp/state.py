"""Persistent DARK-TISP state (runtime/state.json): profiles, bootstrap progress, IDs."""
from __future__ import annotations

import json
import os
import time
from typing import Any

from darktisp import paths


class State:
    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.data: dict[str, Any] = data or {"profiles": [], "steps": {}, "ids": {}}

    @classmethod
    def load(cls) -> "State":
        if paths.STATE_FILE.exists():
            try:
                return cls(json.loads(paths.STATE_FILE.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                pass
        return cls()

    def save(self) -> None:
        paths.RUNTIME.mkdir(parents=True, exist_ok=True)
        tmp = paths.STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, paths.STATE_FILE)

    # -- profiles ----------------------------------------------------------------
    @property
    def profiles(self) -> list[str]:
        return list(self.data.get("profiles", []))

    @profiles.setter
    def profiles(self, value: list[str]) -> None:
        self.data["profiles"] = sorted(set(value))
        self.save()

    # -- steps -------------------------------------------------------------------
    def done(self, step: str) -> bool:
        return bool(self.data.setdefault("steps", {}).get(step, {}).get("done"))

    def mark(self, step: str, **details: Any) -> None:
        self.data.setdefault("steps", {})[step] = {"done": True, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **details}
        self.save()

    def reset_step(self, step: str) -> None:
        self.data.setdefault("steps", {}).pop(step, None)
        self.save()

    # -- ids ---------------------------------------------------------------------
    def set_id(self, key: str, value: Any) -> None:
        self.data.setdefault("ids", {})[key] = value
        self.save()

    def get_id(self, key: str, default: Any = None) -> Any:
        return self.data.setdefault("ids", {}).get(key, default)
