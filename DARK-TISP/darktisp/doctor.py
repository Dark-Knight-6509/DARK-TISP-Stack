"""Pre-flight checks for a DARK-TISP deployment."""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import socket
import sys
from dataclasses import dataclass
from pathlib import Path

from darktisp import docker, paths, ui

GIB = 1024 ** 3
MEMORY_NEED = {"core": 10, "opencti": 6, "yeti": 2}     # recommended GiB
MEMORY_MIN_CORE = 8
DISK_NEED_GIB = 25


@dataclass
class Check:
    name: str
    status: str          # PASS | WARN | FAIL
    detail: str

    @property
    def fatal(self) -> bool:
        return self.status == "FAIL"


def _python() -> Check:
    v = sys.version_info
    ok = v >= (3, 9)
    return Check("Python", "PASS" if ok else "FAIL", f"{platform.python_version()} ({sys.executable})")


def _python_deps() -> Check:
    missing = [m for m in ("requests", "cryptography", "yaml", "pymisp") if importlib.util.find_spec(m) is None]
    if missing:
        return Check("Python packages", "FAIL", "missing: " + ", ".join(missing) + " (the launcher installs them)")
    return Check("Python packages", "PASS", "requests, cryptography, PyYAML, pymisp")


def _project_files() -> Check:
    required = [paths.COMPOSE_FILE, paths.ENV_EXAMPLE, paths.KIBANA_NDJSON, *paths.TEMPLATES.values(),
                *paths.ANALYSIS_TOOLS.values(), paths.TOOL_DIR / "taxii" / "Dockerfile"]
    missing = [str(p.relative_to(paths.ROOT)) for p in required if not p.exists()]
    if missing:
        return Check("Project files", "FAIL", "missing: " + ", ".join(missing))
    return Check("Project files", "PASS", f"{len(required)} required files present under {paths.ROOT}")


def _docker_checks(profiles: list[str]) -> list[Check]:
    out: list[Check] = []
    if not docker.docker_path():
        hint = ("install Docker Desktop (https://docs.docker.com/desktop/install/windows-install/)"
                if os.name == "nt" else "install Docker Engine + compose plugin (https://docs.docker.com/engine/install/)")
        return [Check("Docker CLI", "FAIL", f"docker not found on PATH - {hint}")]
    out.append(Check("Docker CLI", "PASS", docker.docker_path() or ""))
    try:
        info = docker.daemon_info()
    except docker.DockerError as exc:
        return out + [Check("Docker daemon", "FAIL", f"not reachable - start Docker ({str(exc)[:160]})")]
    os_type = info.get("OSType", "?")
    out.append(Check("Docker daemon", "PASS" if os_type == "linux" else "FAIL",
                     f"server {info.get('ServerVersion', '?')}, {os_type} containers, {info.get('NCPU', '?')} CPU"))
    try:
        version = docker.compose_version()
        major, minor = (int(x) for x in version.split(".")[:2])
        out.append(Check("Docker Compose", "PASS" if (major, minor) >= (2, 20) else "FAIL",
                         f"v{version} (>= 2.20 required)"))
    except (docker.DockerError, ValueError) as exc:
        out.append(Check("Docker Compose", "FAIL", f"compose v2 plugin not available ({exc})"))

    mem = int(info.get("MemTotal", 0))
    need = MEMORY_NEED["core"] + sum(MEMORY_NEED.get(p, 0) for p in profiles)
    gib = mem / GIB
    if gib < MEMORY_MIN_CORE:
        status = "FAIL"
    elif gib < need:
        status = "WARN"
    else:
        status = "PASS"
    out.append(Check("Docker memory", status,
                     f"{gib:.1f} GiB available, {need} GiB recommended for core"
                     + (f" + {', '.join(profiles)}" if profiles else "")
                     + (" - raise it in Docker Desktop > Settings > Resources" if status != "PASS" else "")))
    cpus = int(info.get("NCPU", 0))
    out.append(Check("Docker CPUs", "PASS" if cpus >= 4 else "WARN", f"{cpus} vCPU (4+ recommended)"))
    out.append(_disk_check(info))
    return out


def _disk_check(info: dict) -> Check:
    if os.name == "nt":
        local = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"))
        wsl_dir = local / "Docker" / "wsl"
        drive = (wsl_dir.drive or "C:") + "\\"
        free = shutil.disk_usage(drive).free / GIB
        on_default = wsl_dir.exists()
        if on_default and free < DISK_NEED_GIB:
            return Check("Docker disk", "WARN",
                         f"Docker Desktop images live on {drive} with only {free:.1f} GiB free; the stack pulls "
                         f"~10 GiB. Move the disk image to D: (Docker Desktop > Settings > Resources > Advanced > "
                         f"Disk image location) before continuing.")
        return Check("Docker disk", "PASS", f"{free:.1f} GiB free on {drive}" +
                     ("" if on_default else " (custom Docker Desktop disk location)"))
    root = info.get("DockerRootDir", "/var/lib/docker")
    try:
        free = shutil.disk_usage(root).free / GIB
    except OSError:
        return Check("Docker disk", "WARN", f"cannot inspect {root}")
    return Check("Docker disk", "PASS" if free >= DISK_NEED_GIB else "WARN",
                 f"{free:.1f} GiB free in {root} ({DISK_NEED_GIB} GiB recommended)")


def _ports(profiles: list[str]) -> Check:
    if docker.docker_path() and docker.health("nginx") in ("healthy", "running", "starting", "unhealthy"):
        return Check("Ports 80/443/8443", "PASS", "held by the running TISP gateway")
    busy = []
    for port in (80, 443, 8443):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", port))
            except OSError:
                busy.append(str(port))
    if busy:
        return Check("Ports 80/443/8443", "FAIL", f"in use: {', '.join(busy)} - stop the service using them")
    return Check("Ports 80/443/8443", "PASS", "free")


def _max_map_count() -> Check | None:
    p = Path("/proc/sys/vm/max_map_count")
    if not p.exists():
        return None
    value = int(p.read_text().strip())
    if value >= 262144:
        return Check("vm.max_map_count", "PASS", str(value))
    return Check("vm.max_map_count", "WARN",
                 f"{value} - run: sudo sysctl -w vm.max_map_count=262144 (persist in /etc/sysctl.d/)")


def resolves_locally(domain: str) -> bool:
    try:
        return socket.gethostbyname(domain) in ("127.0.0.1", "0.0.0.0")
    except OSError:
        return False


def hosts_file() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def ensure_hosts_entry(domain: str) -> tuple[bool, str]:
    """Map DOMAIN to 127.0.0.1 for browser access. Needs admin/root; never fatal."""
    if resolves_locally(domain):
        return True, f"{domain} already resolves to 127.0.0.1"
    hf = hosts_file()
    line = f"127.0.0.1  {domain}  # added by DARK-TISP\n"
    try:
        with hf.open("a", encoding="ascii") as fh:
            fh.write(line)
        return True, f"added '{line.strip()}' to {hf}"
    except OSError:
        how = ("run the launcher once from an elevated PowerShell" if os.name == "nt"
               else f"run: echo '127.0.0.1 {domain}' | sudo tee -a /etc/hosts")
        return False, f"{domain} does not resolve locally; add '127.0.0.1 {domain}' to {hf} ({how})"


def run(profiles: list[str], require_docker: bool = True) -> list[Check]:
    checks = [_python(), _python_deps(), _project_files()]
    if require_docker:
        checks += _docker_checks(profiles)
        if all(not c.fatal for c in checks if c.name.startswith("Docker")):
            checks.append(_ports(profiles))
    mm = _max_map_count()
    if mm:
        checks.append(mm)
    return checks


def print_checks(checks: list[Check]) -> None:
    ui.table([[c.name, ui.status_word(c.status), c.detail] for c in checks], ["Check", "Result", "Detail"])
