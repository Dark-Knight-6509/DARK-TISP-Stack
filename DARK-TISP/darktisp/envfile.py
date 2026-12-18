"""Secret generation and .env management.

All secrets come from the operating-system CSPRNG (Python ``secrets``). Values are
restricted to characters that are safe in Docker Compose .env files, YAML, JSON,
HOCON, shell arguments and HTTP Basic credentials (no quotes, $, #, :, spaces).
"""
from __future__ import annotations

import getpass
import os
import re
import secrets
import shutil
import string
import subprocess
import uuid
from pathlib import Path

from darktisp import paths

PLACEHOLDER = "__GENERATE__"
LEGACY_PLACEHOLDERS = ("Ch@ng3M3", "REPLACE_WITH", "CHANGE-ME", "REPLACE_AFTER")

_ALNUM = string.ascii_letters + string.digits
_SPECIAL = "-_.@"

# Generator kind per key. Keys not listed here but holding __GENERATE__ get a password.
GENERATORS: dict[str, tuple[str, int]] = {
    "MISP_ENCRYPTION_KEY": ("alnum", 32),
    "MISP_AUTOMATION_KEY": ("alnum", 40),
    "KEYCLOAK_MISP_SECRET": ("alnum", 40),
    "KEYCLOAK_THEHIVE_SECRET": ("alnum", 40),
    "KEYCLOAK_CORTEX_SECRET": ("alnum", 40),
    "KIBANA_ENCRYPTION_KEY": ("alnum", 48),
    "THEHIVE_SECRET": ("hex", 32),
    "CORTEX_SECRET": ("hex", 32),
    "HMAC_SALT": ("hex", 32),
    "YETI_SECRET_KEY": ("hex", 32),
    "TAXII_COLLECTION_ID": ("uuid", 0),
    "OPENCTI_ADMIN_TOKEN": ("uuid", 0),
    "OPENCTI_CONNECTOR_MISP_ID": ("uuid", 0),
    "OPENCTI_HEALTH_KEY": ("alnum", 32),
}


def gen_password(length: int = 24) -> str:
    """Random password that satisfies the Keycloak and MISP complexity policies."""
    if length < 12:
        raise ValueError("password length must be >= 12")
    pool = _ALNUM + _SPECIAL
    while True:
        chars = [secrets.choice(string.ascii_letters)]
        chars += [secrets.choice(pool) for _ in range(length - 1)]
        candidate = "".join(chars)
        if password_meets_policy(candidate):
            return candidate


def password_meets_policy(pw: str, min_len: int = 12) -> bool:
    return (
        len(pw) >= min_len
        and any(c.islower() for c in pw)
        and any(c.isupper() for c in pw)
        and any(c.isdigit() for c in pw)
        and any(c in _SPECIAL or not c.isalnum() for c in pw)
    )


def gen_alnum(length: int) -> str:
    return "".join(secrets.choice(_ALNUM) for _ in range(length))


def generate_for(key: str) -> str:
    kind, size = GENERATORS.get(key, ("password", 24))
    if kind == "alnum":
        return gen_alnum(size)
    if kind == "hex":
        return secrets.token_hex(size)
    if kind == "uuid":
        return str(uuid.uuid4())
    return gen_password(size)


def is_placeholder(value: str) -> bool:
    return value == PLACEHOLDER or any(value.startswith(p) or p in value for p in LEGACY_PLACEHOLDERS)


# -----------------------------------------------------------------------------
# Parsing / writing
# -----------------------------------------------------------------------------
_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


def _unquote(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def read_env(path: Path = paths.ENV_FILE) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            data[m.group(1)] = _unquote(m.group(2))
    return data


def update_env(updates: dict[str, str], path: Path = paths.ENV_FILE) -> None:
    """Set keys in place (keeping comments/order) and append any new keys."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    pending = dict(updates)
    out: list[str] = []
    for line in lines:
        m = _LINE.match(line) if not line.lstrip().startswith("#") else None
        if m and m.group(1) in pending:
            key = m.group(1)
            out.append(f"{key}={pending.pop(key)}")
        else:
            out.append(line)
    if pending:
        out.append("")
        out.append("# -- Added by DARK-TISP " + "-" * 50)
        for key, value in pending.items():
            out.append(f"{key}={value}")
    tmp = path.with_suffix(".tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)
    restrict_permissions(path)


def restrict_permissions(path: Path) -> None:
    """Owner-only access to a secret-bearing file (POSIX 0600 / Windows ACL)."""
    try:
        if os.name == "nt":
            icacls = shutil.which("icacls")
            if not icacls:
                return
            user = os.environ.get("USERNAME") or getpass.getuser()
            subprocess.run(
                [icacls, str(path), "/inheritance:r", "/grant:r", f"{user}:F", "/grant:r", "SYSTEM:F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        else:
            os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_env(domain: str | None = None) -> tuple[dict[str, str], list[str]]:
    """Create/upgrade .env from .env.example and fill every placeholder.

    Returns the resulting environment and the list of keys that were generated.
    """
    example = read_env(paths.ENV_EXAMPLE)
    if not paths.ENV_FILE.exists():
        shutil.copyfile(paths.ENV_EXAMPLE, paths.ENV_FILE)
    current = read_env(paths.ENV_FILE)

    updates: dict[str, str] = {}
    generated: list[str] = []
    for key, template_value in example.items():
        value = current.get(key)
        if value is None:
            value = template_value
        if is_placeholder(value):
            value = generate_for(key)
            generated.append(key)
        if current.get(key) != value:
            updates[key] = value
    for key, value in current.items():
        if key not in example and is_placeholder(value):
            updates[key] = generate_for(key)
            generated.append(key)
    if domain and current.get("DOMAIN") != domain:
        updates["DOMAIN"] = domain
    if updates:
        update_env(updates)
    else:
        restrict_permissions(paths.ENV_FILE)
    return read_env(paths.ENV_FILE), generated


def tune_heaps(mem_bytes: int) -> dict[str, str]:
    """Pick JVM/DB memory sizes that fit the Docker VM / host memory."""
    gib = mem_bytes / (1024 ** 3) if mem_bytes else 0
    if gib and gib < 10:
        tier = {"ES_HEAP": "512m", "CORTEX_ES_HEAP": "384m", "THEHIVE_HEAP": "768m",
                "CORTEX_HEAP": "384m", "KEYCLOAK_HEAP": "512m", "LOGSTASH_HEAP": "384m",
                "MARIADB_BUFFER_POOL": "256M", "OPENCTI_NODE_HEAP_MB": "1024"}
    elif gib and gib < 16:
        tier = {"ES_HEAP": "1g", "CORTEX_ES_HEAP": "512m", "THEHIVE_HEAP": "1g",
                "CORTEX_HEAP": "512m", "KEYCLOAK_HEAP": "768m", "LOGSTASH_HEAP": "512m",
                "MARIADB_BUFFER_POOL": "512M", "OPENCTI_NODE_HEAP_MB": "2048"}
    else:
        tier = {"ES_HEAP": "2g", "CORTEX_ES_HEAP": "1g", "THEHIVE_HEAP": "2g",
                "CORTEX_HEAP": "1g", "KEYCLOAK_HEAP": "1g", "LOGSTASH_HEAP": "1g",
                "MARIADB_BUFFER_POOL": "1G", "OPENCTI_NODE_HEAP_MB": "4096"}
    return tier
