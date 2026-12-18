"""Post-deployment configuration of every TISP service (idempotent)."""
from __future__ import annotations

from dataclasses import dataclass, field

from darktisp import envfile
from darktisp.http import Gateway
from darktisp.state import State


class BootstrapError(RuntimeError):
    pass


@dataclass
class Ctx:
    env: dict[str, str]
    state: State
    gw: Gateway
    profiles: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def set_env(self, **values: str) -> None:
        envfile.update_env(values)
        self.env.update(values)

    def warn(self, msg: str) -> None:
        from darktisp import ui
        self.warnings.append(msg)
        ui.warn(msg)
