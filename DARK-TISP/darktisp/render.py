"""Render deployment-specific configuration from the 03-Configuration-Guides templates.

Templates use the lab domain "tisp.local"; rendering substitutes the configured
DOMAIN and injects secrets where a service cannot read them from the environment
(Keycloak realm import, medallion users). Output: 01-Architecture/runtime/conf/.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from darktisp import paths
from darktisp.envfile import restrict_permissions

TEMPLATE_DOMAIN = "tisp.local"
TAXII_API_ROOT = "tisp"

# Keycloak seeded users -> (password env key, email env key, org name env key)
SEED_USERS = {
    "admin": ("KC_SEED_ADMIN_PASSWORD", None, None),
    "analyst-a1": ("KC_SEED_ANALYST_A_PASSWORD", "ORG_A_ANALYST_EMAIL", "ORG_A_NAME"),
    "analyst-b1": ("KC_SEED_ANALYST_B_PASSWORD", "ORG_B_ANALYST_EMAIL", "ORG_B_NAME"),
    "guest-c1": ("KC_SEED_GUEST_C_PASSWORD", "ORG_C_ANALYST_EMAIL", "ORG_C_NAME"),
}
CLIENT_SECRETS = {
    "misp-client": "KEYCLOAK_MISP_SECRET",
    "thehive-client": "KEYCLOAK_THEHIVE_SECRET",
    "cortex-client": "KEYCLOAK_CORTEX_SECRET",
}


def _write(path: Path, text: str, secret: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)
    if secret:
        restrict_permissions(path)
    elif os.name != "nt":
        # Read by container processes through bind mounts; the runtime/ directory
        # itself is 0700 so other host users cannot reach these files.
        os.chmod(path, 0o644)


def _replace_domain(obj: Any, domain: str) -> Any:
    if isinstance(obj, str):
        return obj.replace(TEMPLATE_DOMAIN, domain)
    if isinstance(obj, list):
        return [_replace_domain(v, domain) for v in obj]
    if isinstance(obj, dict):
        return {k: _replace_domain(v, domain) for k, v in obj.items()}
    return obj


def render_text_template(name: str, domain: str) -> str:
    return paths.TEMPLATES[name].read_text(encoding="utf-8").replace(TEMPLATE_DOMAIN, domain)


def render_realm(env: dict[str, str]) -> dict[str, Any]:
    realm = json.loads(paths.TEMPLATES["realm"].read_text(encoding="utf-8"))
    realm = _replace_domain(realm, env["DOMAIN"])
    for client in realm.get("clients", []):
        key = CLIENT_SECRETS.get(client.get("clientId"))
        if key:
            client["secret"] = env[key]
    for user in realm.get("users", []):
        spec = SEED_USERS.get(user.get("username"))
        if not spec:
            continue
        pw_key, email_key, org_key = spec
        user["credentials"] = [{"type": "password", "value": env[pw_key], "temporary": True}]
        if email_key and env.get(email_key):
            user["email"] = env[email_key]
        if org_key and env.get(org_key):
            user.setdefault("attributes", {})["org_name"] = [env[org_key]]
    return realm


def medallion_config(env: dict[str, str]) -> dict[str, Any]:
    return {
        "backend": {
            "module": "medallion.backends.memory_backend",
            "module_class": "MemoryBackend",
            "filename": "/etc/medallion/data.json",
            "session_timeout": 30,
        },
        "users": {
            env["TAXII_ADMIN_USER"]: env["TAXII_ADMIN_PASSWORD"],
            env["TAXII_READER_USER"]: env["TAXII_READER_PASSWORD"],
        },
        "taxii": {"max_page_size": 100},
    }


def medallion_data(env: dict[str, str]) -> dict[str, Any]:
    base = f"https://{env['DOMAIN']}/taxii/{TAXII_API_ROOT}/"
    return {
        "/discovery": {
            "title": "TISP TAXII 2.1 Server",
            "description": "Standards-based CTI exchange for the TISP sharing community "
                           "(STIX 2.1 objects exported from MISP).",
            "contact": env.get("MISP_ADMIN_EMAIL", "soc@" + env["DOMAIN"]),
            "default": base,
            "api_roots": [base],
        },
        TAXII_API_ROOT: {
            "information": {
                "title": "TISP API Root",
                "description": "Published, TLP-filtered intelligence from the TISP MISP hub.",
                "versions": ["application/taxii+json;version=2.1"],
                "max_content_length": 104857600,
            },
            "status": [],
            "collections": [
                {
                    "id": env["TAXII_COLLECTION_ID"],
                    "title": "TISP Shared Indicators",
                    "description": f"Published MISP events tagged up to TLP:{env.get('TAXII_MAX_TLP', 'GREEN')} "
                                   f"from the last {env.get('TAXII_LOOKBACK_DAYS', '90')} days.",
                    "can_read": True,
                    "can_write": True,
                    "media_types": ["application/stix+json;version=2.1"],
                    "objects": [],
                    "manifest": [],
                }
            ],
        },
    }


def credentials_text(env: dict[str, str]) -> str:
    d = env["DOMAIN"]
    rows = [
        ("TISP credentials - generated by DARK-TISP. Keep this file private.", ""),
        ("", ""),
        ("Trust this CA in your browser/OS", str(paths.CERTS / "tisp-ca.crt")),
        ("", ""),
        ("MISP", f"https://{d}/"),
        ("  site admin", f"{env['MISP_ADMIN_EMAIL']} / {env['MISP_ADMIN_PASSWORD']}"),
        ("  Org A analyst", f"{env['ORG_A_ANALYST_EMAIL']} / {env['ORG_A_ANALYST_PASSWORD']}"),
        ("  Org B admin", f"{env['ORG_B_ADMIN_EMAIL']} / {env['ORG_B_ADMIN_PASSWORD']}"),
        ("  Org B analyst", f"{env['ORG_B_ANALYST_EMAIL']} / {env['ORG_B_ANALYST_PASSWORD']}"),
        ("  Org C admin", f"{env['ORG_C_ADMIN_EMAIL']} / {env['ORG_C_ADMIN_PASSWORD']}"),
        ("  Org C analyst", f"{env['ORG_C_ANALYST_EMAIL']} / {env['ORG_C_ANALYST_PASSWORD']}"),
        ("  (TOTP enrolment is enforced at first login)", ""),
        ("", ""),
        ("Keycloak admin console", f"https://{d}/auth/admin/  {env['KEYCLOAK_ADMIN']} / {env['KEYCLOAK_ADMIN_PASSWORD']}"),
        ("  realm 'tisp' seed users (temporary, TOTP required):", ""),
        ("    admin", env["KC_SEED_ADMIN_PASSWORD"]),
        ("    analyst-a1", env["KC_SEED_ANALYST_A_PASSWORD"]),
        ("    analyst-b1", env["KC_SEED_ANALYST_B_PASSWORD"]),
        ("    guest-c1", env["KC_SEED_GUEST_C_PASSWORD"]),
        ("", ""),
        ("TheHive", f"https://{d}/thehive/  admin@thehive.local / {env['THEHIVE_ADMIN_PASSWORD']}"),
        ("  org users", "same e-mail as Keycloak; password = matching MISP analyst password"),
        ("Cortex", f"https://{d}/cortex/  admin / {env['CORTEX_ADMIN_PASSWORD']}"),
        ("Kibana", f"https://{d}/kibana/  elastic / {env['ELASTIC_PASSWORD']}"),
        ("TAXII 2.1 discovery", f"https://{d}/taxii/taxii2/"),
        ("  reader", f"{env['TAXII_READER_USER']} / {env['TAXII_READER_PASSWORD']}"),
        ("  collection id", env["TAXII_COLLECTION_ID"]),
        ("", ""),
        ("OpenCTI (profile opencti)", f"https://{d}/opencti/  {env['OPENCTI_ADMIN_EMAIL']} / {env['OPENCTI_ADMIN_PASSWORD']}"),
        ("Yeti (profile yeti)", f"https://{d}:8443/  admin / {env['YETI_ADMIN_PASSWORD']}"),
    ]
    width = 34
    return "\n".join(f"{k:<{width}}{v}" if v else k for k, v in rows) + "\n"


def render_all(env: dict[str, str]) -> list[Path]:
    domain = env["DOMAIN"]
    out = paths.RENDERED
    written: list[Path] = []

    targets = {
        out / "nginx.conf": render_text_template("nginx", domain),
        out / "thehive.conf": render_text_template("thehive", domain),
        out / "cortex.conf": render_text_template("cortex", domain),
        out / "realm-tisp.json": json.dumps(render_realm(env), indent=2) + "\n",
        out / "medallion.json": json.dumps(medallion_config(env), indent=2) + "\n",
        out / "medallion-data.json": json.dumps(medallion_data(env), indent=2) + "\n",
    }
    for path, text in targets.items():
        _write(path, text)
        written.append(path)

    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    _write(paths.CREDENTIALS_FILE, credentials_text(env), secret=True)
    written.append(paths.CREDENTIALS_FILE)
    return written
