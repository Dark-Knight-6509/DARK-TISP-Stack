"""Docker / Docker Compose integration."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Iterable

from darktisp import paths, ui

PROJECT = "tisp"

# Services without a container healthcheck - "running" counts as ready.
NO_HEALTHCHECK = {
    "filebeat", "opencti-redis", "opencti-minio", "opencti-rabbitmq", "opencti-worker",
    "opencti-connector-misp", "yeti-redis", "yeti-arangodb", "yeti-api", "yeti-tasks",
    "yeti-frontend", "taxii-sync",
}
ONE_SHOT = {"thehive-init"}

CORE_SERVICES = [
    "misp-db", "misp-redis", "keycloak-db", "elasticsearch", "cortex-es",
    "misp", "misp-modules", "keycloak", "logstash", "kibana", "filebeat",
    "cortex", "thehive-init", "thehive", "taxii", "taxii-sync", "nginx",
]
PROFILE_SERVICES = {
    "opencti": ["opencti-redis", "opencti-minio", "opencti-rabbitmq", "opencti",
                "opencti-worker", "opencti-connector-misp"],
    "yeti": ["yeti-redis", "yeti-arangodb", "yeti-api", "yeti-tasks", "yeti-frontend"],
}


class DockerError(RuntimeError):
    pass


def container(service: str) -> str:
    return f"tisp-{service}"


def docker_path() -> str | None:
    return shutil.which("docker")


def docker(*args: str, check: bool = True, input_text: str | None = None,
           timeout: float | None = 120, capture: bool = True) -> subprocess.CompletedProcess:
    exe = docker_path()
    if not exe:
        raise DockerError("docker CLI not found on PATH")
    try:
        proc = subprocess.run(
            [exe, *args], input=input_text, text=True, encoding="utf-8", errors="replace",
            capture_output=capture, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise DockerError(f"docker {' '.join(args[:3])} timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise DockerError(f"docker {' '.join(args[:4])} failed: {detail[-800:]}")
    return proc


def daemon_info() -> dict:
    proc = docker("info", "--format", "{{json .}}", timeout=30)
    return json.loads(proc.stdout or "{}")


def compose_version() -> str:
    proc = docker("compose", "version", "--short", timeout=30)
    return proc.stdout.strip().lstrip("v")


class Compose:
    def __init__(self, profiles: Iterable[str] = ()) -> None:
        self.profiles = sorted(set(profiles))

    def base(self) -> list[str]:
        cmd = ["compose", "--project-directory", str(paths.ARCH), "-f", str(paths.COMPOSE_FILE),
               "--env-file", str(paths.ENV_FILE), "-p", PROJECT]
        for p in self.profiles:
            cmd += ["--profile", p]
        return cmd

    def run(self, *args: str, check: bool = True, timeout: float | None = 600,
            input_text: str | None = None) -> subprocess.CompletedProcess:
        return docker(*self.base(), *args, check=check, timeout=timeout, input_text=input_text)

    def stream(self, *args: str, timeout: float | None = None) -> int:
        """Run with output streamed to the terminal; returns the exit code."""
        exe = docker_path()
        if not exe:
            raise DockerError("docker CLI not found on PATH")
        try:
            return subprocess.run([exe, *self.base(), *args], timeout=timeout).returncode
        except subprocess.TimeoutExpired as exc:
            raise DockerError(f"docker compose {' '.join(args[:2])} timed out") from exc

    def config_services(self) -> list[str]:
        out = self.run("config", "--services", timeout=60).stdout
        return [s.strip() for s in out.splitlines() if s.strip()]

    def validate(self) -> None:
        self.run("config", "--quiet", timeout=60)

    def services(self) -> list[str]:
        svcs = list(CORE_SERVICES)
        for p in self.profiles:
            svcs += PROFILE_SERVICES.get(p, [])
        return svcs


# -----------------------------------------------------------------------------
# Container helpers
# -----------------------------------------------------------------------------
def state(name: str) -> dict | None:
    proc = docker("inspect", "--format", "{{json .State}}", name, check=False, timeout=30)
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def health(service: str) -> str:
    st = state(container(service))
    if st is None:
        return "missing"
    status = st.get("Status", "unknown")
    if status == "exited":
        return f"exited({st.get('ExitCode')})"
    if status != "running":
        return status
    hc = st.get("Health")
    if hc:
        return hc.get("Status", "unknown")
    return "running"


def is_ready(service: str, status: str) -> bool:
    if service in ONE_SHOT:
        return status == "exited(0)"
    if service in NO_HEALTHCHECK:
        return status in ("running", "healthy")
    return status == "healthy"


def exec_in(service: str, cmd: list[str], user: str | None = None, input_text: str | None = None,
            timeout: float = 120, check: bool = False) -> subprocess.CompletedProcess:
    args = ["exec", "-i"]
    if user:
        args += ["--user", user]
    args += [container(service), *cmd]
    return docker(*args, check=check, input_text=input_text, timeout=timeout)


def copy_into(service: str, src: Path, dest: str) -> None:
    docker("cp", str(src), f"{container(service)}:{dest}", timeout=60)


def logs_tail(service: str, lines: int = 40) -> str:
    proc = docker("logs", "--tail", str(lines), container(service), check=False, timeout=30)
    return ((proc.stdout or "") + (proc.stderr or "")).strip()


def wait_ready(services: list[str], timeout: float, label: str, poll: float = 10) -> dict[str, str]:
    """Wait until every service is ready. Raises DockerError on timeout or crash."""
    deadline = time.monotonic() + timeout
    last_report = 0.0
    timer = ui.Timer()
    while True:
        statuses = {s: health(s) for s in services}
        pending = [s for s, st in statuses.items() if not is_ready(s, st)]
        crashed = [s for s, st in statuses.items()
                   if st.startswith("exited") and not (s in ONE_SHOT and st == "exited(0)")]
        if not pending:
            ui.ok(f"{label}: {len(services)} service(s) ready in {timer.human()}")
            return statuses
        if crashed:
            details = "\n".join(f"--- {s} ---\n{logs_tail(s, 25)}" for s in crashed)
            raise DockerError(f"{label}: container(s) stopped: {', '.join(crashed)}\n{details}")
        now = time.monotonic()
        if now > deadline:
            details = "\n".join(f"--- {s} ({statuses[s]}) ---\n{logs_tail(s, 20)}" for s in pending)
            raise DockerError(f"{label}: timed out after {timer.human()} waiting for {', '.join(pending)}\n{details}")
        if now - last_report >= 30:
            ui.info(f"{label}: waiting {timer.human()} - " +
                    ", ".join(f"{s}={statuses[s]}" for s in pending))
            last_report = now
        time.sleep(poll)
