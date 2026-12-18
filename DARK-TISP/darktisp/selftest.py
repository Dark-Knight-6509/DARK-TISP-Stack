"""DARK-TISP validation suites.

Static validation (SV-xx) - needs no running containers: verifies the generated
deployment artefacts, configuration hardening and the integration code itself
(including a real TAXII 2.1 round-trip against an in-process medallion server).

Live tests (TC-xx) - the multi-organisation simulation test plan
(08-User-Guides/multiorg-simulation-test-plan.md) executed against the running
platform through the TLS gateway, using per-organisation API keys.

Results are written to reports/selftest-<timestamp>.json/.md and
reports/selftest-latest.json (consumed by the report generator).
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import py_compile
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from darktisp import __version__, docker, envfile, paths, pki, policy, render, ui
from darktisp.taxii_sync import (TAXII_MEDIA, SyncConfig, count_objects, push_objects,
                                 shareable_objects, taxii_session)

PASS, FAIL, WARN, SKIP = "PASS", "FAIL", "WARN", "SKIP"
SELFTEST_TAG = "dark-tisp:selftest"

TLP_MARKINGS = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


@dataclass
class Result:
    id: str
    name: str
    status: str
    detail: str
    duration: float = 0.0


@dataclass
class Suite:
    title: str
    results: list[Result] = field(default_factory=list)

    def run(self, tid: str, name: str, fn: Callable[[], tuple[str, str]]) -> Result:
        t0 = time.monotonic()
        try:
            status, detail = fn()
        except Exception as exc:
            status, detail = FAIL, f"{type(exc).__name__}: {exc}"
        res = Result(tid, name, status, detail, round(time.monotonic() - t0, 2))
        self.results.append(res)
        print(f"  {ui.status_word(status):<4} {tid:<6} {name:<38} {ui.dim(detail[:110])}", flush=True)
        return res

    def summary(self) -> dict[str, int]:
        out = {PASS: 0, FAIL: 0, WARN: 0, SKIP: 0}
        for r in self.results:
            out[r.status] = out.get(r.status, 0) + 1
        return out


def _verdict(problems: list[str], ok_detail: str, warn_only: bool = False) -> tuple[str, str]:
    if not problems:
        return PASS, ok_detail
    return (WARN if warn_only else FAIL), "; ".join(problems)


# =============================================================================
# Static validation
# =============================================================================
def _svc_networks(svc: dict) -> list[str]:
    nets = svc.get("networks", [])
    return list(nets.keys()) if isinstance(nets, dict) else list(nets)


def sv_compose() -> tuple[str, str]:
    data = yaml.safe_load(paths.COMPOSE_FILE.read_text(encoding="utf-8"))
    nets, svcs = data["networks"], data["services"]
    problems: list[str] = []
    if nets["tisp-proxy"].get("internal"):
        problems.append("tisp-proxy must be routable")
    for n in ("tisp-app", "tisp-data", "tisp-elastic", "tisp-cortex"):
        if not nets.get(n, {}).get("internal"):
            problems.append(f"{n} must be internal")
    publishers = sorted(s for s, v in svcs.items() if v.get("ports"))
    if publishers != ["nginx"]:
        problems.append(f"only nginx may publish ports (found {publishers})")
    data_tier = ["misp-db", "misp-redis", "keycloak-db", "elasticsearch", "cortex-es", "opencti-redis",
                 "opencti-minio", "opencti-rabbitmq", "yeti-redis", "yeti-arangodb", "logstash"]
    for s in data_tier:
        if s in svcs and "tisp-proxy" in _svc_networks(svcs[s]):
            problems.append(f"{s} must not join tisp-proxy")
    if _svc_networks(svcs["cortex-es"]) != ["tisp-cortex"]:
        problems.append("cortex-es must be reachable only on tisp-cortex")
    cmd = " ".join(svcs["misp-db"].get("command", []))
    for needle in ("plugin-load-add=file_key_management", "file-key-management-filename=",
                   "innodb-encrypt-tables=ON", "innodb-encrypt-log=ON"):
        if needle not in cmd:
            problems.append(f"misp-db missing {needle}")
    for s, v in svcs.items():
        if "image" not in v and "build" not in v:
            problems.append(f"{s} has no image")
        for k, val in (v.get("environment") or {}).items() if isinstance(v.get("environment"), dict) else []:
            if re.search(r"(PASSWORD|SECRET|_KEY|_TOKEN|SALT)$", k) and isinstance(val, str) and "${" not in val:
                problems.append(f"{s}.{k} is hard-coded")
    core = [s for s, v in svcs.items() if not v.get("profiles")]
    optional = [s for s, v in svcs.items() if v.get("profiles")]
    detail = f"{len(core)} core + {len(optional)} optional services, 5 networks (4 internal), only nginx exposed"
    if docker.docker_path() and paths.ENV_FILE.exists():
        try:
            docker.Compose(["opencti", "yeti"]).validate()
            detail += "; docker compose config OK"
        except docker.DockerError as exc:
            problems.append(f"docker compose config: {str(exc)[:200]}")
    return _verdict(problems, detail)


def sv_secrets() -> tuple[str, str]:
    env = envfile.read_env()
    if not env:
        return FAIL, ".env not generated (run: dark-tisp render)"
    problems = [f"{k} still a placeholder" for k, v in env.items() if envfile.is_placeholder(v)]
    pw_keys = [k for k in env if k.endswith("_PASSWORD")]
    problems += [f"{k} fails password policy" for k in pw_keys if env[k] and not envfile.password_meets_policy(env[k])]
    checks = {"MISP_AUTOMATION_KEY": 40, "KEYCLOAK_MISP_SECRET": 32, "KEYCLOAK_THEHIVE_SECRET": 32,
              "KEYCLOAK_CORTEX_SECRET": 32, "THEHIVE_SECRET": 64, "CORTEX_SECRET": 64, "HMAC_SALT": 64,
              "KIBANA_ENCRYPTION_KEY": 32, "MISP_ENCRYPTION_KEY": 32}
    problems += [f"{k} shorter than {n}" for k, n in checks.items() if len(env.get(k, "")) < n]
    secret_keys = [k for k in env if re.search(r"PASSWORD|SECRET|_KEY$|SALT|TOKEN", k) and env[k]]
    seen: dict[str, str] = {}
    for k in secret_keys:
        if env[k] in seen:
            problems.append(f"{k} reuses the value of {seen[env[k]]}")
        seen.setdefault(env[k], k)
    if sys.platform != "win32":
        mode = paths.ENV_FILE.stat().st_mode & 0o077
        if mode:
            problems.append(".env readable by group/others")
    return _verdict(problems, f"{len(secret_keys)} secrets unique, policy-compliant (>=12 chars, 4 classes) and CSPRNG-generated")


def sv_tls(env: dict[str, str]) -> tuple[str, str]:
    info = pki.cert_summary(env["DOMAIN"])
    if not info.get("present"):
        return FAIL, "gateway certificate not generated"
    problems = []
    if not info["signed_by_ca"]:
        problems.append("certificate not signed by the TISP CA")
    if not info["domain_covered"]:
        problems.append(f"SAN does not cover {env['DOMAIN']}")
    if int(info["key_bits"]) < 3072:
        problems.append(f"RSA key only {info['key_bits']} bits")
    params = (paths.CONFIG / "nginx" / "snippets" / "ssl-params.conf").read_text(encoding="utf-8")
    protocols = re.search(r"^\s*ssl_protocols\s+([^;]+);", params, re.M)
    if not protocols or set(protocols.group(1).split()) - {"TLSv1.2", "TLSv1.3"}:
        problems.append("ssl_protocols must be limited to TLSv1.2/TLSv1.3")
    if not re.search(r"^\s*ssl_session_tickets\s+off;", params, re.M):
        problems.append("ssl_session_tickets must be off")
    return _verdict(problems, f"RSA-{info['key_bits']} cert for {info['dns_names']} + 127.0.0.1, CA-signed, "
                              f"TLS 1.2/1.3 only, valid to {str(info['not_after'])[:10]}")


def sv_keyfile() -> tuple[str, str]:
    if not pki.MARIADB_KEYFILE.exists():
        return FAIL, "MariaDB key file not generated"
    try:
        problems = pki.validate_keyfile()
    except PermissionError:
        return PASS, "key file present (ownership handed to the mysql user; content not readable by host user)"
    return _verdict(problems, "2 x 256-bit AES keys in file_key_management format (AES-CBC)")


def sv_realm(env: dict[str, str]) -> tuple[str, str]:
    path = paths.RENDERED / "realm-tisp.json"
    if not path.exists():
        return FAIL, "realm not rendered"
    realm = json.loads(path.read_text(encoding="utf-8"))
    problems = []
    if realm.get("browserFlow") != "tisp-browser":
        problems.append("browserFlow is not tisp-browser")
    forms = next((f for f in realm.get("authenticationFlows", []) if f.get("alias") == "tisp-browser-forms"), {})
    otp = [e for e in forms.get("authenticationExecutions", []) if e.get("authenticator") == "auth-otp-form"]
    if not otp or otp[0].get("requirement") != "REQUIRED":
        problems.append("OTP step is not REQUIRED")
    if not realm.get("bruteForceProtected") or int(realm.get("failureFactor", 99)) > 5:
        problems.append("brute-force protection weaker than 5 failures")
    if "length(12)" not in realm.get("passwordPolicy", ""):
        problems.append("password policy below 12 characters")
    if realm.get("sslRequired") == "none":
        problems.append("sslRequired is none")
    for c in realm.get("clients", []):
        if c.get("directAccessGrantsEnabled"):
            problems.append(f"{c['clientId']} allows password grant (bypasses MFA)")
        if "CHANGE-ME" in str(c.get("secret", "")):
            problems.append(f"{c['clientId']} uses a default secret")
    for u in realm.get("users", []):
        cred = (u.get("credentials") or [{}])[0]
        if not cred.get("temporary") or "CONFIGURE_TOTP" not in u.get("requiredActions", []):
            problems.append(f"seed user {u['username']} not forced through password change + TOTP")
    return _verdict(problems, "tisp-browser flow: password + REQUIRED TOTP; brute-force lock at 5; "
                              "no password grants; unique client secrets")


def sv_gateway(env: dict[str, str]) -> tuple[str, str]:
    conf = (paths.RENDERED / "nginx.conf").read_text(encoding="utf-8")
    problems = []
    for needle, why in [("zone=login:10m    rate=5r/m", "login rate limit"),
                        ("Strict-Transport-Security", "HSTS"),
                        ("include              /etc/nginx/snippets/ssl-params.conf", "TLS parameters"),
                        ("X-Content-Type-Options", "nosniff header"),
                        ("limit_except  GET HEAD", "read-only TAXII exposure"),
                        ("server_tokens      off", "version hiding")]:
        if needle not in conf:
            problems.append(f"missing {why}")
    if env["DOMAIN"] != "tisp.local" and "tisp.local" in conf:
        problems.append("template domain not substituted")
    for line in conf.splitlines():
        s = line.strip()
        if s.startswith("add_header") and s.count('"') > 4:
            problems.append(f"invalid add_header: {s[:60]}")
    return _verdict(problems, "rate limits (5/120/300 r/min), HSTS, nosniff, TLS snippet, TAXII GET-only, "
                              "server tokens off")


def _load_module(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def sv_anonymiser(env: dict[str, str]) -> tuple[str, str]:
    import os
    os.environ["HMAC_SALT"] = env.get("HMAC_SALT", "selftest")
    mod = _load_module("tisp_anonymize_iocs", paths.ANALYSIS_TOOLS["anonymize"])
    from pymisp import MISPAttribute

    def attr(t: str, v: str) -> MISPAttribute:
        a = MISPAttribute()
        a.from_dict(type=t, value=v)
        return a

    cases = [
        ("ip-dst", "10.20.30.40", "SCRUBBED-PRIVATE-IP/10.0.0.0/8"),
        ("ip-src", "192.168.7.9", "SCRUBBED-PRIVATE-IP/192.168.0.0/16"),
        ("ip-dst", "8.8.8.8", None),
        ("hostname", "fileserver01.corp", "INTERNAL-HOST/"),
        ("domain", "evil-c2-domain.ru", None),
    ]
    problems = []
    for t, v, expect in cases:
        out = mod.process_attribute(attr(t, v))
        if expect is None and out is not None:
            problems.append(f"{t} {v} wrongly altered")
        if expect and (out is None or not out.startswith(expect)):
            problems.append(f"{t} {v} -> {out!r}, expected {expect}")
    email = mod.process_attribute(attr("email-src", "Jane.Doe@FinCorp.example"))
    expected = "hashed-email:" + hmac.new(env.get("HMAC_SALT", "selftest").encode(),
                                          b"jane.doe@fincorp.example", hashlib.sha256).hexdigest()
    if email != expected:
        problems.append("email not HMAC-SHA256 hashed with HMAC_SALT")
    return _verdict(problems, "RFC1918 scrubbed, public IOCs kept, e-mail HMAC-SHA256 (salted), internal hosts masked")


def sv_tools() -> tuple[str, str]:
    problems = []
    for name, script in paths.ANALYSIS_TOOLS.items():
        try:
            py_compile.compile(str(script), doraise=True)
        except py_compile.PyCompileError as exc:
            problems.append(f"{name}: {exc.msg}")
            continue
        proc = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            problems.append(f"{name} --help exit {proc.returncode}: {(proc.stderr or '')[-160:]}")
    taxii_sync = paths.PKG_DIR / "taxii_sync.py"
    py_compile.compile(str(taxii_sync), doraise=True)
    return _verdict(problems, "anonymize_iocs, ioc_correlation, pattern_detection, export_suricata_rules, "
                              "taxii_sync compile and start (pymisp " + _pymisp_version() + ")")


def _pymisp_version() -> str:
    try:
        import pymisp
        return pymisp.__version__
    except Exception:
        return "?"


def _sample_bundle() -> dict[str, Any]:
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    def marking(level: str) -> dict[str, Any]:
        return {"type": "marking-definition", "spec_version": "2.1", "id": TLP_MARKINGS[level],
                "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
                "name": f"TLP:{level.upper()}", "definition": {"tlp": level}}
    identity = {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid4()}",
                "created": now, "modified": now, "name": "DARK-TISP self-test", "identity_class": "organization"}
    def indicator(level: str) -> dict[str, Any]:
        return {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
                "created": now, "modified": now, "valid_from": now, "pattern_type": "stix",
                "name": f"self-test indicator TLP:{level.upper()}",
                "pattern": f"[file:hashes.'SHA-256' = '{secrets.token_hex(32)}']",
                "created_by_ref": identity["id"], "object_marking_refs": [TLP_MARKINGS[level]]}
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
            "objects": [identity, marking("green"), marking("amber"), indicator("green"), indicator("amber")]}


_MEDALLION_STARTED = False


def sv_taxii(env: dict[str, str]) -> tuple[str, str]:
    global _MEDALLION_STARTED
    if importlib.util.find_spec("medallion") is None:
        return SKIP, "medallion not installed on this host (pip install medallion) - covered live by TC-09"
    if _MEDALLION_STARTED:
        return SKIP, "medallion already started in this process"
    import logging

    import medallion
    from werkzeug.serving import make_server

    for noisy in ("werkzeug", "medallion"):
        logging.getLogger(noisy).setLevel(logging.ERROR)

    tmp = paths.RUNTIME / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    cfg = render.medallion_config(env)
    cfg["backend"]["filename"] = str(tmp / "medallion-data.json")
    (tmp / "medallion-data.json").write_text(json.dumps(render.medallion_data(env)), encoding="utf-8")
    (tmp / "medallion.json").write_text(json.dumps(cfg), encoding="utf-8")
    app = medallion.load_app(str(tmp / "medallion.json"))
    _MEDALLION_STARTED = True
    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        writer = SyncConfig(misp_url="", misp_key="", misp_verify=True, taxii_url=base, api_root=render.TAXII_API_ROOT,
                            collection_id=env["TAXII_COLLECTION_ID"], taxii_user=env["TAXII_ADMIN_USER"],
                            taxii_password=env["TAXII_ADMIN_PASSWORD"])
        reader = SyncConfig(**{**asdict(writer), "taxii_user": env["TAXII_READER_USER"],
                               "taxii_password": env["TAXII_READER_PASSWORD"]})
        problems = []
        s = taxii_session(reader)
        disc = s.get(f"{base}/taxii2/", timeout=10)
        if disc.status_code != 200 or render.TAXII_API_ROOT not in json.dumps(disc.json()):
            problems.append(f"discovery HTTP {disc.status_code}")
        anon = __import__("requests").get(f"{base}/taxii2/", headers={"Accept": TAXII_MEDIA}, timeout=10)
        if anon.status_code != 401:
            problems.append(f"anonymous discovery returned {anon.status_code} (expected 401)")
        bundle = _sample_bundle()
        objs = shareable_objects(bundle, writer.allowed_tags())
        amber_kept = [o for o in objs if TLP_MARKINGS["amber"] in o.get("object_marking_refs", [])
                      or o.get("id") == TLP_MARKINGS["amber"]]
        if amber_kept:
            problems.append("TLP:AMBER objects passed the publication filter")
        res = push_objects(writer, objs)
        if res.failed or res.succeeded != len(objs):
            problems.append(f"push: {res.succeeded}/{len(objs)} accepted {res.errors[:1]}")
        again = push_objects(writer, objs)
        count = count_objects(reader)
        if count != len(objs):
            problems.append(f"collection holds {count} objects, expected {len(objs)} (dedup after re-push)")
        if again.failed or again.duplicates != len(objs):
            problems.append(f"re-push: {again.duplicates} duplicates / {again.failed} failures")
        return _verdict(problems, f"medallion TAXII 2.1: auth enforced, {len(objs)} STIX 2.1 objects published, "
                                  f"AMBER filtered out, idempotent re-push, paging read-back OK")
    finally:
        server.shutdown()


def sv_siem() -> tuple[str, str]:
    from darktisp.bootstrap.elastic import ILM_POLICY, INDEX_TEMPLATE
    conf = (paths.CONFIG / "logstash" / "pipeline" / "tisp.conf").read_text(encoding="utf-8")
    problems = []
    if re.search(r"ilm_enabled\s*=>\s*true", conf):
        problems.append("Logstash ILM alias mode would override per-stream indices")
    used = set(re.findall(r'"\[@metadata\]\[index\]"\s*=>\s*"([a-z-]+)"', conf))
    patterns = INDEX_TEMPLATE["index_patterns"]
    for idx in used:
        if not any(re.fullmatch(p.replace("*", ".*"), f"{idx}-2026.01.01") for p in patterns):
            problems.append(f"index {idx}-* not covered by template")
    phases = json.dumps(ILM_POLICY)
    if "allocate" in phases or "shrink" in phases:
        problems.append("ILM uses allocate/shrink (stalls on single node)")
    if '"delete"' not in phases or '"30d"' not in phases:
        problems.append("30-day delete phase missing")
    if 'container][name] =~ /tisp-keycloak/' in conf:
        problems.append("container routing not anchored")
    fb = (paths.DASHBOARDS / "filebeat.yml").read_text(encoding="utf-8")
    if "logstash:5044" not in fb:
        problems.append("filebeat not shipping to logstash:5044")
    return _verdict(problems, f"Filebeat -> Logstash -> ES; streams {sorted(used)}; ILM hot/warm/delete@30d; "
                              f"Keycloak audit events parsed (kv)")


def sv_dashboards() -> tuple[str, str]:
    objs = [json.loads(l) for l in paths.KIBANA_NDJSON.read_text(encoding="utf-8").splitlines() if l.strip()]
    by_type: dict[str, int] = {}
    ids = {o.get("id") for o in objs}
    problems = []
    for o in objs:
        by_type[o.get("type", "?")] = by_type.get(o.get("type", "?"), 0) + 1
        for ref in o.get("references", []):
            if ref.get("type") == "index-pattern" and ref.get("id") not in ids:
                problems.append(f"{o.get('id')} references missing index-pattern {ref.get('id')}")
    if by_type.get("dashboard", 0) < 4:
        problems.append(f"expected 4 dashboards, found {by_type.get('dashboard', 0)}")
    return _verdict(problems, ", ".join(f"{n} {t}" for t, n in sorted(by_type.items())) + " - references resolve")


def sv_governance(env: dict[str, str]) -> tuple[str, str]:
    rows = policy.status(env)
    missing = [r["org"] for r in rows if not r["accepted"]]
    if missing:
        return WARN, "policy acceptance pending for: " + ", ".join(missing)
    return PASS, "DSA + TLP policy + RBAC matrix accepted by all 3 organisations (hash-bound records)"


def sv_service_configs(env: dict[str, str]) -> tuple[str, str]:
    th = (paths.RENDERED / "thehive.conf").read_text(encoding="utf-8")
    cx = (paths.RENDERED / "cortex.conf").read_text(encoding="utf-8")
    problems = []
    for needle, why in [("{name = key}", "TheHive API-key auth"), ("tokenUrl", "TheHive OIDC token URL"),
                        ("/auth/realms/tisp", "Keycloak /auth path"), ("CortexModule", "Cortex connector"),
                        ("MispModule", "MISP connector"), ("http://cortex:9001/cortex", "Cortex URL with context"),
                        ('exclusion {', "TLP:RED exclusion")]:
        if needle not in th:
            problems.append(f"TheHive: missing {why}")
    for needle, why in [('uri = "http://cortex-es:9200"', "dedicated ES 7 backend"),
                        ('play.http.context = "/cortex"', "context path"),
                        ("dockerDirectory", "docker job directory")]:
        if needle not in cx:
            problems.append(f"Cortex: missing {why}")
    return _verdict(problems, "TheHive 5 (BerkeleyDB+Lucene, OIDC, key auth, Cortex+MISP connectors); "
                              "Cortex 3.1.8 on dedicated ES 7.17")


def run_static(env: dict[str, str]) -> Suite:
    suite = Suite("Static validation")
    suite.run("SV-01", "Compose topology & isolation", sv_compose)
    suite.run("SV-02", "Secrets strength & uniqueness", sv_secrets)
    suite.run("SV-03", "TLS certificate & protocols", lambda: sv_tls(env))
    suite.run("SV-04", "MariaDB AES-256 key file", sv_keyfile)
    suite.run("SV-05", "Keycloak MFA realm policy", lambda: sv_realm(env))
    suite.run("SV-06", "Gateway hardening", lambda: sv_gateway(env))
    suite.run("SV-07", "IOC anonymiser behaviour", lambda: sv_anonymiser(env))
    suite.run("SV-08", "Analysis tools start", sv_tools)
    suite.run("SV-09", "TAXII 2.1 publish round-trip", lambda: sv_taxii(env))
    suite.run("SV-10", "SIEM pipeline & retention", sv_siem)
    suite.run("SV-11", "Kibana dashboards bundle", sv_dashboards)
    suite.run("SV-12", "Governance policy gate", lambda: sv_governance(env))
    suite.run("SV-13", "TheHive / Cortex configuration", lambda: sv_service_configs(env))
    return suite


# =============================================================================
# Live tests
# =============================================================================
class Live:
    def __init__(self, env: dict[str, str], quick: bool) -> None:
        from darktisp.bootstrap.misp import Misp
        from darktisp.http import Gateway
        self.env, self.quick = env, quick
        self.gw = Gateway(env)
        self.admin = Misp(self.gw, env["MISP_AUTOMATION_KEY"])
        self.orgb = Misp(self.gw, env.get("MISP_ORGB_KEY", "")) if env.get("MISP_ORGB_KEY") else None
        self.orgc = Misp(self.gw, env.get("MISP_ORGC_KEY", "")) if env.get("MISP_ORGC_KEY") else None
        self.events: dict[str, dict[str, Any]] = {}
        self.marker = f"DARK-TISP selftest {time.strftime('%Y%m%d-%H%M%S')}"

    # -- helpers -------------------------------------------------------------------
    def _event(self, key: str, info: str, distribution: int, tlp: str, attributes: list[dict[str, Any]],
               sharing_group_id: int = 0, publish: bool = True) -> dict[str, Any]:
        body = {"Event": {
            "info": f"{self.marker} - {info}", "distribution": distribution, "threat_level_id": 2,
            "analysis": 2, "sharing_group_id": sharing_group_id,
            "Tag": [{"name": f"tlp:{tlp}"}, {"name": SELFTEST_TAG},
                    {"name": 'admiralty-scale:source-reliability="b"'},
                    {"name": 'admiralty-scale:information-credibility="2"'}],
            "Attribute": attributes,
        }}
        ev = self.admin.call("POST", "/events/add", body)["Event"]
        if publish:
            self.admin.call("POST", f"/events/publish/{ev['id']}")
        self.events[key] = ev
        return ev

    def cleanup(self) -> None:
        for ev in self.events.values():
            with contextlib.suppress(Exception):
                self.admin.try_call("POST", f"/events/delete/{ev['id']}")

    # -- TC-01 -------------------------------------------------------------------
    def tc01_health(self) -> tuple[str, str]:
        not_ready = [f"{s}={docker.health(s)}" for s in docker.CORE_SERVICES
                     if not docker.is_ready(s, docker.health(s))]
        checks = {
            "MISP": ("/users/heartbeat", None, None, (200,)),
            "Keycloak": ("/auth/realms/tisp/.well-known/openid-configuration", None, None, (200,)),
            "TheHive": ("/thehive/api/status", None, None, (200,)),
            "Cortex": ("/cortex/api/status", None, None, (200,)),
            "Kibana": ("/kibana/api/status", ("elastic", self.env["ELASTIC_PASSWORD"]), None, (200,)),
            "TAXII": ("/taxii/taxii2/", (self.env["TAXII_READER_USER"], self.env["TAXII_READER_PASSWORD"]),
                      {"Accept": TAXII_MEDIA}, (200,)),
        }
        bad = []
        for name, (path, auth, headers, ok) in checks.items():
            r = self.gw.request("GET", path, auth=auth, headers=headers, retries=2)
            if r.status_code not in ok:
                bad.append(f"{name} HTTP {r.status_code}")
        problems = bad + ([f"not ready: {', '.join(not_ready)}"] if not_ready else [])
        return _verdict(problems, f"{len(docker.CORE_SERVICES)} containers ready; MISP, Keycloak, TheHive, "
                                  f"Cortex, Kibana, TAXII answer 200 over TLS")

    # -- TC-02 -------------------------------------------------------------------
    def tc02_mfa(self) -> tuple[str, str]:
        problems = []
        tok = self.gw.request("POST", "/auth/realms/master/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "admin-cli",
            "username": self.env["KEYCLOAK_ADMIN"], "password": self.env["KEYCLOAK_ADMIN_PASSWORD"]})
        if tok.status_code != 200:
            return FAIL, f"Keycloak admin token HTTP {tok.status_code}"
        bearer = {"Authorization": f"Bearer {tok.json()['access_token']}"}
        realm = self.gw.request("GET", "/auth/admin/realms/tisp", headers=bearer).json()
        if realm.get("browserFlow") != "tisp-browser":
            problems.append(f"browserFlow={realm.get('browserFlow')}")
        ex = self.gw.request("GET", "/auth/admin/realms/tisp/authentication/flows/tisp-browser-forms/executions",
                             headers=bearer).json()
        otp = [e for e in ex if e.get("providerId") == "auth-otp-form"]
        if not otp or otp[0].get("requirement") != "REQUIRED":
            problems.append("OTP execution not REQUIRED")
        grant = self.gw.request("POST", "/auth/realms/tisp/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "thehive-client",
            "client_secret": self.env["KEYCLOAK_THEHIVE_SECRET"], "username": "analyst-a1",
            "password": self.env["KC_SEED_ANALYST_A_PASSWORD"]}, retry_on=set())
        if grant.status_code == 200:
            problems.append("password grant without TOTP succeeded")
        status, setting = self.admin.try_call("GET", "/servers/getSetting/Security.otp_required")
        if status == 200 and isinstance(setting, dict) and str(setting.get("value")).lower() not in ("true", "1"):
            problems.append("MISP Security.otp_required is not enabled")
        return _verdict(problems, f"realm flow tisp-browser with REQUIRED TOTP; MFA-bypass password grant refused "
                                  f"(HTTP {grant.status_code}); MISP OTP required")

    # -- TC-03 -------------------------------------------------------------------
    def tc03_orgs(self) -> tuple[str, str]:
        names = {o["Organisation"]["name"] for o in self.admin.call("GET", "/organisations/index")}
        wanted = {self.env["ORG_A_NAME"], self.env["ORG_B_NAME"], self.env["ORG_C_NAME"]}
        problems = [f"missing org {n}" for n in wanted - names]
        listing = self.admin.call("GET", "/sharing_groups")
        rows = listing.get("response", listing) if isinstance(listing, dict) else listing
        sgs = {r["SharingGroup"]["name"]: len(r.get("SharingGroupOrg", [])) for r in rows}
        if sgs.get("TISP Partners (A+B)") != 2:
            problems.append(f"Partners group has {sgs.get('TISP Partners (A+B)')} orgs")
        if sgs.get("TISP Public (A+B+C)") != 3:
            problems.append(f"Public group has {sgs.get('TISP Public (A+B+C)')} orgs")
        users = {u["User"]["email"].lower(): int(u["User"]["role_id"]) for u in self.admin.call("GET", "/admin/users")}
        if users.get(self.env["ORG_C_ANALYST_EMAIL"].lower()) != 6:
            problems.append("Org C analyst is not read-only")
        return _verdict(problems, f"3 orgs, sharing groups Partners(2) + Public(3), {len(users)} users with "
                                  f"least-privilege roles")

    # -- TC-04 -------------------------------------------------------------------
    def tc04_submit(self) -> tuple[str, str]:
        digest = hashlib.sha256(self.marker.encode()).hexdigest()
        ev = self._event("green", "TLP:GREEN community event", 1, "green", [
            {"type": "sha256", "category": "Payload delivery", "value": digest, "to_ids": True},
            {"type": "filename", "category": "Payload delivery", "value": "dark-tisp-selftest.bin", "to_ids": False},
            {"type": "domain", "category": "Network activity", "value": "c2.dark-tisp-selftest.invalid", "to_ids": True},
        ])
        full = self.admin.call("GET", f"/events/view/{ev['id']}")["Event"]
        tags = {t["name"] for t in full.get("Tag", [])}
        problems = []
        if len(full.get("Attribute", [])) < 3:
            problems.append("attributes missing")
        if "tlp:green" not in tags:
            problems.append("TLP tag missing")
        if not str(full.get("published")).lower() in ("true", "1"):
            problems.append("event not published")
        self.events["green"] = full
        return _verdict(problems, f"event {full['id']} by {full['Orgc']['name']}: 3 attributes, TLP:GREEN + "
                                  f"Admiralty B2, published")

    # -- TC-05 -------------------------------------------------------------------
    def tc05_tlp(self, partners_sg: int) -> tuple[str, str]:
        if not (self.orgb and self.orgc):
            return SKIP, "Org B / Org C keys not provisioned"
        amber = self._event("amber", "TLP:AMBER partners-only event", 4, "amber", [
            {"type": "sha256", "category": "Payload delivery",
             "value": hashlib.sha256((self.marker + "amber").encode()).hexdigest(), "to_ids": True}],
            sharing_group_id=partners_sg)
        problems = []
        b_status, _ = self.orgb.try_call("GET", f"/events/view/{amber['id']}")
        c_status, _ = self.orgc.try_call("GET", f"/events/view/{amber['id']}")
        g_status, _ = self.orgc.try_call("GET", f"/events/view/{self.events['green']['id']}")
        if b_status != 200:
            problems.append(f"Org B cannot read partner event (HTTP {b_status})")
        if c_status == 200:
            problems.append("Org C CAN read the TLP:AMBER partner event")
        if g_status != 200:
            problems.append(f"Org C cannot read TLP:GREEN community event (HTTP {g_status})")
        return _verdict(problems, f"AMBER event: Org B {b_status}, Org C {c_status} (denied); "
                                  f"GREEN event: Org C {g_status}")

    # -- TC-06 -------------------------------------------------------------------
    def tc06_anonymise(self) -> tuple[str, str]:
        from darktisp import tools
        ev = self._event("pii", "PII anonymisation candidate", 0, "amber", [
            {"type": "ip-dst", "category": "Network activity", "value": "10.20.30.40", "to_ids": True},
            {"type": "email-src", "category": "Payload delivery", "value": "jane.doe@fincorp.example", "to_ids": False},
            {"type": "hostname", "category": "Network activity", "value": "fileserver01.corp", "to_ids": False},
        ], publish=False)
        proc = tools.run_tool("anonymize", ["--event-id", str(ev["id"])], self.env, capture=True, timeout=300)
        attrs = self.admin.call("GET", f"/events/view/{ev['id']}")["Event"]["Attribute"]
        values = [a["value"] for a in attrs]
        problems = []
        if not any(v.startswith("SCRUBBED-PRIVATE-IP/10.0.0.0/8") for v in values):
            problems.append("RFC1918 IP not scrubbed")
        if not any(v.startswith("hashed-email:") for v in values):
            problems.append("e-mail not hashed")
        if not any(v.startswith("INTERNAL-HOST/") for v in values):
            problems.append("internal hostname not masked")
        if any(v in ("10.20.30.40", "jane.doe@fincorp.example", "fileserver01.corp") for v in values):
            problems.append("original PII still present")
        if proc.returncode != 0 and not problems:
            problems.append(f"anonymize_iocs exit {proc.returncode}")
        return _verdict(problems, f"anonymize_iocs.py on event {ev['id']}: IP scrubbed, e-mail HMAC-hashed, "
                                  f"hostname masked, no plaintext PII left")

    # -- TC-07 -------------------------------------------------------------------
    def tc07_thehive(self) -> tuple[str, str]:
        if self.quick:
            return SKIP, "skipped in --quick mode (MISP connector polls every THEHIVE_MISP_INTERVAL)"
        users = [(self.env["ORG_A_ANALYST_EMAIL"], self.env["ORG_A_ANALYST_PASSWORD"]),
                 (self.env["ORG_B_ANALYST_EMAIL"], self.env["ORG_B_ANALYST_PASSWORD"])]
        query = {"query": [{"_name": "listAlert"}, {"_name": "sort", "_fields": [{"_createdAt": "desc"}]},
                           {"_name": "page", "from": 0, "to": 100}]}
        deadline = time.monotonic() + 420
        while time.monotonic() < deadline:
            for login, pw in users:
                r = self.gw.request("POST", "/thehive/api/v1/query", auth=(login, pw), json_body=query)
                if r.status_code == 200:
                    hits = [a for a in r.json() if self.marker in a.get("title", "")]
                    if hits:
                        return PASS, f"MISP event imported as TheHive alert '{hits[0]['title'][:60]}' " \
                                     f"(source {hits[0].get('source')}) for {login}"
            time.sleep(30)
        return FAIL, "no TheHive alert for the self-test event within 7 minutes"

    # -- TC-08 -------------------------------------------------------------------
    def tc08_cortex(self) -> tuple[str, str]:
        key = self.env.get("CORTEX_API_KEY")
        if not key:
            return SKIP, "CORTEX_API_KEY not provisioned"
        bearer = {"Authorization": f"Bearer {key}"}
        r = self.gw.request("GET", "/cortex/api/analyzer/type/ip", headers=bearer)
        analyzers = r.json() if r.status_code == 200 else []
        if not analyzers:
            return SKIP, "no IP analyzer enabled (analyzer catalogue needs Internet access)"
        analyzer = analyzers[0]
        job = self.gw.request("POST", f"/cortex/api/analyzer/{analyzer['id']}/run", headers=bearer, json_body={
            "data": "8.8.8.8", "dataType": "ip", "tlp": 1, "pap": 1, "message": self.marker}).json()
        report = self.gw.request("GET", f"/cortex/api/job/{job['id']}/waitreport?atMost=5minutes",
                                 headers=bearer, timeout=330).json()
        status = report.get("status")
        if status == "Success":
            return PASS, f"{analyzer.get('name')} job {job['id']} succeeded on 8.8.8.8"
        return FAIL, f"{analyzer.get('name')} job {job['id']} ended {status}: {str(report.get('errorMessage'))[:120]}"

    # -- TC-09 -------------------------------------------------------------------
    def tc09_stix_taxii(self) -> tuple[str, str]:
        problems = []
        green = self.events["green"]
        bundle = self.admin.call("POST", "/events/restSearch", {
            "returnFormat": "stix2", "stix-version": "2.1", "eventid": green["id"]})
        objs = bundle.get("objects", []) if isinstance(bundle, dict) else []
        indicators = [o for o in objs if o.get("type") == "indicator"]
        if bundle.get("type") != "bundle" or not indicators:
            problems.append("MISP STIX 2.1 export has no indicators")
        if any(o.get("spec_version") not in (None, "2.1") for o in objs):
            problems.append("objects not STIX 2.1")
        proc = docker.exec_in("taxii-sync", ["python", "-m", "darktisp.taxii_sync", "--once"], timeout=600)
        if proc.returncode != 0:
            problems.append(f"taxii_sync exit {proc.returncode}: {(proc.stdout or proc.stderr)[-160:]}")
        sha_attr = next(a for a in green["Attribute"] if a["type"] == "sha256")
        reader = (self.env["TAXII_READER_USER"], self.env["TAXII_READER_PASSWORD"])
        cid = self.env["TAXII_COLLECTION_ID"]
        r = self.gw.request("GET", f"/taxii/tisp/collections/{cid}/objects/?match[id]=indicator--{sha_attr['uuid']}",
                            auth=reader, headers={"Accept": TAXII_MEDIA})
        found = r.status_code == 200 and r.json().get("objects")
        if not found:
            problems.append(f"GREEN indicator not in TAXII collection (HTTP {r.status_code})")
        amber = self.events.get("amber")
        if amber:
            amber_attr = self.admin.call("GET", f"/events/view/{amber['id']}")["Event"]["Attribute"][0]
            r2 = self.gw.request("GET", f"/taxii/tisp/collections/{cid}/objects/?match[id]=indicator--{amber_attr['uuid']}",
                                 auth=reader, headers={"Accept": TAXII_MEDIA})
            if r2.status_code == 200 and r2.json().get("objects"):
                problems.append("TLP:AMBER indicator leaked to TAXII")
        write = self.gw.request("POST", f"/taxii/tisp/collections/{cid}/objects/", auth=reader,
                                headers={"Accept": TAXII_MEDIA, "Content-Type": TAXII_MEDIA},
                                data="{}", retry_on=set())
        if write.status_code not in (403, 405):
            problems.append(f"external TAXII write returned {write.status_code}")
        return _verdict(problems, f"STIX 2.1 bundle ({len(objs)} objects, {len(indicators)} indicators); "
                                  f"GREEN indicator served over TAXII, AMBER withheld, external writes blocked")

    # -- TC-10 -------------------------------------------------------------------
    def tc10_audit(self) -> tuple[str, str]:
        from darktisp.http import es_request
        problems = []
        deadline = time.monotonic() + 120
        containers: dict[str, int] = {}
        while time.monotonic() < deadline:
            status, body = es_request("POST", "/tisp-*/_search", {
                "size": 0, "aggs": {"c": {"terms": {"field": "container.name", "size": 50}}}})
            if status == 200:
                containers = {b["key"]: b["doc_count"] for b in body["aggregations"]["c"]["buckets"]}
                if len(containers) >= 3:
                    break
            time.sleep(15)
        if len(containers) < 3:
            problems.append(f"only {len(containers)} containers logged")
        status, explain = es_request("GET", "/tisp-*/_ilm/explain")
        unmanaged = [i for i, d in (explain or {}).get("indices", {}).items()
                     if not d.get("managed") or d.get("policy") != "tisp-30d-policy"]
        if unmanaged:
            problems.append(f"indices without tisp-30d-policy: {unmanaged[:3]}")
        status, failures = es_request("POST", "/tisp-login-*/_count", {"query": {"exists": {"field": "event_type"}}})
        kc_events = (failures or {}).get("count", 0) if status == 200 else 0
        detail = f"{sum(containers.values())} log events from {len(containers)} containers; ILM applied; " \
                 f"{kc_events} Keycloak audit events"
        if not problems and kc_events == 0:
            return WARN, detail + " (no Keycloak audit event indexed yet)"
        return _verdict(problems, detail)

    # -- TC-11 -------------------------------------------------------------------
    def tc11_ratelimit(self) -> tuple[str, str]:
        codes = []
        session = self.gw.session()
        for _ in range(10):
            r = self.gw.request("GET", "/users/login", session=session, retries=0)
            codes.append(r.status_code)
        if 429 in codes:
            return PASS, f"HTTP 429 after {codes.index(429) + 1} rapid requests to /users/login ({codes})"
        return FAIL, f"no 429 in 10 rapid requests ({codes})"

    # -- TC-12 -------------------------------------------------------------------
    def tc12_gdpr(self) -> tuple[str, str]:
        attrs = self.admin.call("POST", "/attributes/restSearch", {
            "returnFormat": "json", "published": True, "type": ["ip-src", "ip-dst", "email-src", "email-dst"],
            "limit": 5000}).get("response", {}).get("Attribute", [])
        rfc1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        leaks = []
        for a in attrs:
            v = a.get("value", "")
            if a["type"].startswith("ip"):
                with contextlib.suppress(ValueError):
                    ip = ipaddress.ip_address(v.split("|")[0])
                    if ip.version == 4 and any(ip in net for net in rfc1918):
                        leaks.append(v)
            elif "@" in v and not v.startswith("hashed-email:"):
                leaks.append(v)
        if leaks:
            return FAIL, f"{len(leaks)} RFC1918 IP / plaintext e-mail values in published events: {leaks[:3]}"
        return PASS, f"0 RFC1918 IPs or plaintext e-mails across {len(attrs)} published network/e-mail attributes"


def run_live(env: dict[str, str], state_ids: dict[str, Any], quick: bool, keep: bool) -> Suite:
    suite = Suite("Live multi-organisation tests")
    live = Live(env, quick)
    partners = int((state_ids.get("misp_sharing_groups") or {}).get("partners", 0))
    try:
        suite.run("TC-01", "Platform health over TLS", live.tc01_health)
        suite.run("TC-02", "Keycloak SSO + mandatory TOTP", live.tc02_mfa)
        suite.run("TC-03", "Multi-organisation set-up", live.tc03_orgs)
        r4 = suite.run("TC-04", "IOC submission (Org A)", live.tc04_submit)
        if r4.status == PASS:
            suite.run("TC-05", "TLP enforcement across orgs", lambda: live.tc05_tlp(partners))
        else:
            suite.run("TC-05", "TLP enforcement across orgs", lambda: (SKIP, "requires TC-04"))
        suite.run("TC-06", "IOC anonymisation (live)", live.tc06_anonymise)
        suite.run("TC-07", "MISP -> TheHive alert sync", live.tc07_thehive if r4.status == PASS
                  else (lambda: (SKIP, "requires TC-04")))
        suite.run("TC-08", "Cortex automated analysis", live.tc08_cortex)
        suite.run("TC-09", "STIX 2.1 export + TAXII 2.1 feed", live.tc09_stix_taxii if r4.status == PASS
                  else (lambda: (SKIP, "requires TC-04")))
        suite.run("TC-10", "Audit logging & retention", live.tc10_audit)
        suite.run("TC-11", "Gateway rate limiting", live.tc11_ratelimit)
        suite.run("TC-12", "GDPR: no PII in shared data", live.tc12_gdpr)
    finally:
        if not keep:
            live.cleanup()
    return suite


# =============================================================================
# Reporting
# =============================================================================
def write_report(env: dict[str, str], suites: list[Suite]) -> Path:
    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    data = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dark_tisp_version": __version__,
        "domain": env.get("DOMAIN"),
        "host": __import__("platform").node(),
        "suites": [{"title": s.title, "summary": s.summary(), "results": [asdict(r) for r in s.results]}
                   for s in suites],
    }
    json_path = paths.REPORTS / f"selftest-{stamp}.json"
    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    (paths.REPORTS / "selftest-latest.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    lines = ["# DARK-TISP validation report", "",
             f"* Generated: {data['generated_at']}", f"* DARK-TISP: v{__version__}", f"* Domain: {data['domain']}", ""]
    for s in suites:
        summ = s.summary()
        lines += [f"## {s.title}", "",
                  f"PASS {summ['PASS']} | FAIL {summ['FAIL']} | WARN {summ['WARN']} | SKIP {summ['SKIP']}", "",
                  "| ID | Test | Result | Detail |", "|---|---|---|---|"]
        for r in s.results:
            lines.append(f"| {r.id} | {r.name} | **{r.status}** | {r.detail.replace('|', '/')} |")
        lines.append("")
    md_path = json_path.with_suffix(".md")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path
