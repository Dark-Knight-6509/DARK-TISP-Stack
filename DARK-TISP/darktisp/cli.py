"""DARK-TISP command line interface.

    dark-tisp                      full setup (same as "dark-tisp up")
    dark-tisp up [--with opencti,yeti] [--domain D] [--yes]
    dark-tisp status | logs | creds | doctor | render | bootstrap | test
    dark-tisp analyze correlate|patterns [-- tool args]
    dark-tisp anonymize [-- tool args]
    dark-tisp export suricata|stix [...]
    dark-tisp taxii sync|status
    dark-tisp feeds [--fetch]
    dark-tisp policy status|accept|accept-simulation
    dark-tisp report | down | reset | version
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from darktisp import __version__, docker, doctor, envfile, paths, pki, policy, render, selftest, ui
from darktisp.state import State

PROFILES = ("opencti", "yeti")

WAIT_TIERS = [
    ("data tier", ["misp-db", "misp-redis", "keycloak-db", "elasticsearch", "cortex-es"], 900),
    ("identity & analytics", ["keycloak", "logstash", "kibana", "cortex"], 1200),
    ("CTI core", ["misp", "misp-modules"], 1800),
    ("collaboration & exchange", ["thehive-init", "thehive", "taxii", "taxii-sync", "filebeat", "nginx"], 1200),
]
PROFILE_TIERS = {
    "opencti": ("OpenCTI", ["opencti-redis", "opencti-minio", "opencti-rabbitmq", "opencti",
                            "opencti-worker", "opencti-connector-misp"], 1500),
    "yeti": ("Yeti", ["yeti-redis", "yeti-arangodb", "yeti-api", "yeti-tasks", "yeti-frontend"], 900),
}


# -----------------------------------------------------------------------------
# helpers
# -----------------------------------------------------------------------------
def _parse_profiles(value: str | None, saved: list[str]) -> list[str]:
    if value is None:
        return saved
    chosen = [p.strip().lower() for p in value.split(",") if p.strip()]
    if chosen == ["all"]:
        return list(PROFILES)
    if chosen == ["none"]:
        return []
    unknown = [p for p in chosen if p not in PROFILES]
    if unknown:
        raise SystemExit(f"unknown profile(s): {', '.join(unknown)} (choose from {', '.join(PROFILES)})")
    return sorted(set(chosen))


def _load_env() -> dict[str, str]:
    env = envfile.read_env()
    if not env:
        raise SystemExit("No .env yet - run 'dark-tisp up' (or 'dark-tisp render') first.")
    return env


def _secure_runtime() -> None:
    if os.name != "nt" and paths.RUNTIME.exists():
        os.chmod(paths.RUNTIME, 0o700)


def _ctx(env: dict[str, str], state: State):
    from darktisp.bootstrap import Ctx
    from darktisp.http import Gateway
    return Ctx(env=env, state=state, gw=Gateway(env), profiles=state.profiles)


def _urls(env: dict[str, str], profiles: list[str]) -> list[list[str]]:
    d = env["DOMAIN"]
    rows = [["MISP", f"https://{d}/"], ["Keycloak", f"https://{d}/auth/admin/"],
            ["TheHive", f"https://{d}/thehive/"], ["Cortex", f"https://{d}/cortex/"],
            ["Kibana", f"https://{d}/kibana/"], ["TAXII 2.1", f"https://{d}/taxii/taxii2/"]]
    if "opencti" in profiles:
        rows.append(["OpenCTI", f"https://{d}/opencti/"])
    if "yeti" in profiles:
        rows.append(["Yeti", f"https://{d}:8443/"])
    return rows


# -----------------------------------------------------------------------------
# up - the single command
# -----------------------------------------------------------------------------
def cmd_up(args: argparse.Namespace) -> int:
    timer = ui.Timer()
    ui.banner()
    state = State.load()
    profiles = _parse_profiles(args.with_, state.profiles)

    ui.section("Pre-flight checks")
    checks = doctor.run(profiles)
    doctor.print_checks(checks)
    if any(c.fatal for c in checks):
        ui.fail("pre-flight failed - fix the items marked FAIL and re-run")
        return 2
    disk = next((c for c in checks if c.name == "Docker disk" and c.status == "WARN"), None)
    if disk and not args.yes and not ui.confirm("Continue despite the disk-space warning?", default=False):
        return 2

    ui.section("Secrets")
    env, generated = envfile.ensure_env(args.domain)
    ui.ok(f".env ready ({len(generated)} secret(s) generated, owner-only permissions)")
    info = docker.daemon_info()
    mem = int(info.get("MemTotal", 0))
    if state.data.get("heaps_tuned_for") != mem:
        tuned = envfile.tune_heaps(mem)
        envfile.update_env(tuned)
        env.update(tuned)
        state.data["heaps_tuned_for"] = mem
        state.save()
        ui.ok(f"memory profile for {mem / 1024 ** 3:.1f} GiB: ES {tuned['ES_HEAP']}, TheHive {tuned['THEHIVE_HEAP']}, "
              f"Cortex {tuned['CORTEX_HEAP']}, Keycloak {tuned['KEYCLOAK_HEAP']}")

    ui.section("Governance - data-sharing policy acceptance")
    if not policy.all_accepted(env):
        for row in policy.status(env):
            ui.info(f"{row['org']}: {'accepted' if row['accepted'] else ('stale - policy changed' if row['stale'] else 'not accepted')}")
        if args.accept_policies or args.yes or ui.confirm(
                "Record acceptance of the DSA, TLP policy and RBAC matrix for the 3 simulated organisations?", True):
            policy.accept_simulation(env)
        else:
            ui.fail("deployment blocked: all participants must accept the data-sharing policies first "
                    "(dark-tisp policy accept --org ... --signatory ...)")
            return 3
    ui.ok("all participants accepted the current DSA / TLP policy / RBAC matrix")

    ui.section("PKI & encryption keys")
    if pki.ensure_server_cert(env["DOMAIN"]):
        ui.ok(f"issued RSA-4096 gateway certificate for {env['DOMAIN']} (local CA: {pki.CA_CERT})")
    else:
        ui.ok("gateway certificate valid")
    ui.ok("MariaDB AES-256 key file " + ("generated" if pki.ensure_mariadb_keyfile() else "present"))

    ui.section("Render configuration")
    written = render.render_all(env)
    _secure_runtime()
    ui.ok(f"{len(written)} files rendered to {paths.RENDERED.relative_to(paths.ROOT)} (+ credentials.txt)")
    ok_hosts, msg = doctor.ensure_hosts_entry(env["DOMAIN"])
    (ui.ok if ok_hosts else ui.warn)(msg)

    compose = docker.Compose(profiles)
    state.profiles = profiles
    ui.section("Container images" + (f" (profiles: {', '.join(profiles)})" if profiles else ""))
    compose.validate()
    ui.ok("docker compose configuration valid")
    if not args.skip_pull:
        rc = compose.stream("pull", "--ignore-buildable")
        if rc != 0:
            ui.warn("some images could not be pulled; retrying once")
            if compose.stream("pull", "--ignore-buildable") != 0:
                ui.fail("image pull failed - check Internet access / registry rate limits")
                return 4
    if compose.stream("build", "taxii") != 0:
        ui.fail("building the TAXII image failed")
        return 4

    ui.section("Start platform")
    if compose.stream("up", "-d", "--remove-orphans") != 0:
        ui.fail("docker compose up failed - see the output above, then: dark-tisp logs <service>")
        return 4

    ui.section("Wait for services")
    tiers = list(WAIT_TIERS) + [PROFILE_TIERS[p] for p in profiles]
    try:
        for label, services, timeout in tiers:
            docker.wait_ready(services, timeout, label)
    except docker.DockerError as exc:
        ui.fail(str(exc))
        return 5

    ui.section("Bootstrap services")
    from darktisp.bootstrap import BootstrapError, cortex, elastic, extras, kibana, misp, taxii, thehive
    ctx = _ctx(env, state)
    ctx.profiles = profiles
    failures: list[str] = []

    def step(name: str, fn) -> bool:
        ui.step(name)
        try:
            fn()
            return True
        except (BootstrapError, TimeoutError, docker.DockerError, OSError) as exc:
            failures.append(f"{name}: {exc}")
            ui.fail(f"{name}: {str(exc)[:400]}")
            return False

    step("Elasticsearch - passwords, ILM retention, templates, roles", lambda: elastic.run(ctx))
    step("Kibana - dashboards", lambda: kibana.run(ctx))
    if not step("MISP - organisations, users, keys, sharing groups, settings, feeds",
                lambda: misp.run(ctx, fetch_feeds=args.fetch_feeds)):
        ui.fail("MISP is the platform core - stopping here. Inspect: dark-tisp logs misp")
        return 6
    step("Cortex - superadmin, organisation, connector key, analyzers", lambda: cortex.run(ctx))

    ui.step("Recreate TheHive / TAXII sync with the issued integration keys")
    recreate = ["thehive", "taxii-sync"] + (["opencti-connector-misp"] if "opencti" in profiles else [])
    compose.stream("up", "-d", "--no-deps", "--force-recreate", *recreate)
    try:
        docker.wait_ready(["thehive", "taxii-sync"], 1200, "re-created services")
        docker.exec_in("nginx", ["nginx", "-s", "reload"], timeout=30)
    except docker.DockerError as exc:
        failures.append(f"recreate: {exc}")
        ui.fail(str(exc)[:400])

    step("TheHive - admin rotation, organisations, users, API key", lambda: thehive.run(ctx))
    step("TAXII 2.1 - discovery, collection, first MISP sync", lambda: taxii.run(ctx))
    if "opencti" in profiles:
        step("OpenCTI - API readiness", lambda: extras.opencti(ctx))
    if "yeti" in profiles:
        step("Yeti - admin account", lambda: extras.yeti(ctx))

    report_path = None
    live = None
    if not args.skip_tests:
        ui.section("Validation")
        static = selftest.run_static(ctx.env)
        live = selftest.run_live(ctx.env, state.data.get("ids", {}), quick=args.quick_tests, keep=False)
        report_path = selftest.write_report(ctx.env, [static, live])

    ui.section("Summary")
    ui.table(_urls(ctx.env, profiles), ["Service", "URL"])
    print()
    ui.info(f"credentials : {paths.CREDENTIALS_FILE}")
    ui.info(f"trust CA    : {pki.CA_CERT}")
    if report_path:
        ui.info(f"test report : {report_path}")
    for w in ctx.warnings:
        ui.warn(w)
    for f in failures:
        ui.fail(f)
    if live is not None:
        s = live.summary()
        ui.info(f"live tests  : PASS {s['PASS']}  FAIL {s['FAIL']}  WARN {s['WARN']}  SKIP {s['SKIP']}")
    print()
    if failures:
        ui.warn(f"DARK-TISP finished with {len(failures)} bootstrap issue(s) in {timer.human()} - "
                f"fix and re-run 'dark-tisp up' (idempotent)")
        return 1
    ui.ok(f"TISP is up in {timer.human()}. First login: enrol TOTP when prompted.")
    return 0


# -----------------------------------------------------------------------------
# other commands
# -----------------------------------------------------------------------------
def cmd_doctor(args: argparse.Namespace) -> int:
    state = State.load()
    checks = doctor.run(_parse_profiles(args.with_, state.profiles))
    doctor.print_checks(checks)
    return 2 if any(c.fatal for c in checks) else 0


def cmd_render(args: argparse.Namespace) -> int:
    env, generated = envfile.ensure_env(args.domain)
    ui.ok(f".env ready ({len(generated)} generated)")
    pki.ensure_server_cert(env["DOMAIN"])
    pki.ensure_mariadb_keyfile()
    written = render.render_all(env)
    _secure_runtime()
    for p in written:
        ui.ok(str(p.relative_to(paths.ROOT)))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    env = _load_env()
    state = State.load()
    compose = docker.Compose(state.profiles)
    rows = []
    for svc in compose.services():
        st = docker.health(svc)
        rows.append([svc, ui.status_word(st)])
    ui.table(rows, ["Service", "State"])
    print()
    ui.table(_urls(env, state.profiles), ["Service", "URL"])
    steps = state.data.get("steps", {})
    if steps:
        print()
        ui.table([[k, v.get("at", "")] for k, v in sorted(steps.items())], ["Bootstrap step", "Completed"])
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    state = State.load()
    extra = ["--tail", str(args.tail)] + (["-f"] if args.follow else []) + ([args.service] if args.service else [])
    return docker.Compose(state.profiles).stream("logs", *extra)


def cmd_creds(args: argparse.Namespace) -> int:
    if not paths.CREDENTIALS_FILE.exists():
        ui.fail("no credentials yet - run dark-tisp up")
        return 1
    print(paths.CREDENTIALS_FILE.read_text(encoding="utf-8"))
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    from darktisp.bootstrap import BootstrapError, cortex, elastic, extras, kibana, misp, taxii, thehive
    env = _load_env()
    state = State.load()
    ctx = _ctx(env, state)
    steps = {"elastic": lambda: elastic.run(ctx), "kibana": lambda: kibana.run(ctx),
             "misp": lambda: misp.run(ctx, fetch_feeds=args.fetch_feeds), "cortex": lambda: cortex.run(ctx),
             "thehive": lambda: thehive.run(ctx), "taxii": lambda: taxii.run(ctx),
             "opencti": lambda: extras.opencti(ctx), "yeti": lambda: extras.yeti(ctx)}
    selected = [s.strip() for s in args.only.split(",")] if args.only else \
        ["elastic", "kibana", "misp", "cortex", "thehive", "taxii"] + state.profiles
    rc = 0
    for name in selected:
        ui.step(name)
        try:
            steps[name]()
        except (BootstrapError, TimeoutError, docker.DockerError, KeyError) as exc:
            ui.fail(f"{name}: {exc}")
            rc = 1
    return rc


def cmd_test(args: argparse.Namespace) -> int:
    env = _load_env()
    state = State.load()
    suites = []
    if not args.live_only:
        ui.section("Static validation")
        suites.append(selftest.run_static(env))
    if not args.static_only:
        ui.section("Live multi-organisation tests")
        if not docker.docker_path() or docker.health("nginx") == "missing":
            ui.warn("platform is not running - live tests skipped (start it with: dark-tisp up)")
        else:
            suites.append(selftest.run_live(env, state.data.get("ids", {}), quick=args.quick, keep=args.keep))
    report = selftest.write_report(env, suites)
    ui.info(f"report: {report}")
    return 1 if any(s.summary()["FAIL"] for s in suites) else 0


def cmd_tool(name: str, extra: list[str]) -> int:
    from darktisp import tools
    if extra and extra[0] == "--":
        extra = extra[1:]
    env = _load_env()
    return tools.run_tool(name, extra, env).returncode


def cmd_export(args: argparse.Namespace) -> int:
    if args.kind == "suricata":
        return cmd_tool("suricata", args.extra)
    from darktisp.bootstrap.misp import Misp
    from darktisp.http import Gateway
    from darktisp.taxii_sync import TLP_LADDER
    env = _load_env()
    misp = Misp(Gateway(env), env["MISP_AUTOMATION_KEY"])
    tags = TLP_LADDER.get(args.tlp.upper(), TLP_LADDER["GREEN"])
    bundle = misp.call("POST", "/events/restSearch", {
        "returnFormat": "stix2", "stix-version": "2.1", "published": True, "tags": tags,
        "publish_timestamp": f"{args.days}d", "enforceWarninglist": True})
    out = paths.REPORTS / (args.out or f"tisp-stix21-{time.strftime('%Y%m%d-%H%M%S')}.json")
    paths.REPORTS.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    ui.ok(f"STIX 2.1 bundle with {len(bundle.get('objects', []))} objects -> {out}")
    return 0


def cmd_taxii(args: argparse.Namespace) -> int:
    env = _load_env()
    if args.action == "sync":
        proc = docker.exec_in("taxii-sync", ["python", "-m", "darktisp.taxii_sync", "--once"], timeout=900)
        print((proc.stdout or proc.stderr).strip())
        return proc.returncode
    from darktisp.http import Gateway
    from darktisp.taxii_sync import TAXII_MEDIA
    gw = Gateway(env)
    auth = (env["TAXII_READER_USER"], env["TAXII_READER_PASSWORD"])
    cid = env["TAXII_COLLECTION_ID"]
    total, params = 0, "?limit=100"
    while True:
        r = gw.request("GET", f"/taxii/tisp/collections/{cid}/objects/{params}", auth=auth,
                       headers={"Accept": TAXII_MEDIA})
        if r.status_code != 200:
            ui.fail(f"TAXII HTTP {r.status_code}")
            return 1
        body = r.json()
        total += len(body.get("objects", []))
        if not body.get("more"):
            break
        params = f"?limit=100&next={body.get('next')}"
    ui.ok(f"collection {cid}: {total} STIX objects published")
    ui.info(f"discovery: https://{env['DOMAIN']}/taxii/taxii2/  (user {auth[0]})")
    return 0


def cmd_feeds(args: argparse.Namespace) -> int:
    from darktisp.bootstrap import misp
    env = _load_env()
    ctx = _ctx(env, State.load())
    misp.fetch_feeds(ctx) if args.fetch else misp.run(ctx, fetch_feeds=False)
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    env = envfile.read_env() or envfile.read_env(paths.ENV_EXAMPLE)
    if args.action == "accept":
        if not (args.org and args.signatory):
            raise SystemExit("--org and --signatory are required")
        policy.accept(args.org, args.signatory, args.role)
    elif args.action == "accept-simulation":
        policy.accept_simulation(env)
    rows = policy.status(env)
    ui.table([[r["org"], ui.status_word("accepted" if r["accepted"] else ("stale" if r["stale"] else "pending")),
               r["signatory"] or "-", r["accepted_at"] or "-"] for r in rows],
             ["Organisation", "Status", "Signatory", "Accepted at"])
    for name, digest in policy.document_hashes().items():
        ui.info(f"{name}: sha256 {digest[:16]}...")
    return 0 if all(r["accepted"] for r in rows) else 1


def cmd_report(args: argparse.Namespace) -> int:
    if not paths.REPORT_BUILDER.exists():
        ui.warn("the final-report generator ships with the full TISP project, not the standalone tool package; "
                "validation reports are still produced by 'dark-tisp test' (reports/selftest-*.md)")
        return 1
    if not args.no_tests and envfile.read_env():
        cmd_test(argparse.Namespace(static_only=not args.live, live_only=False, quick=True, keep=False))
    proc = subprocess.run([sys.executable, str(paths.REPORT_BUILDER)])
    return proc.returncode


def cmd_down(args: argparse.Namespace) -> int:
    extra = []
    if args.volumes:
        if not (args.yes or ui.confirm("Delete ALL platform data volumes (irreversible)?", False)):
            return 1
        extra.append("-v")
    return docker.Compose(list(PROFILES)).stream("down", "--remove-orphans", *extra)


def cmd_reset(args: argparse.Namespace) -> int:
    if not (args.yes or ui.confirm("Reset: remove containers + data volumes and clear bootstrap state "
                                   "(secrets, certificates and .env are kept)?", False)):
        return 1
    docker.Compose(list(PROFILES)).stream("down", "--remove-orphans", "-v")
    if paths.STATE_FILE.exists():
        paths.STATE_FILE.unlink()
    shutil.rmtree(paths.RUNTIME / "tmp", ignore_errors=True)
    for key in ("MISP_INTEGRATION_KEY", "MISP_ORGB_KEY", "MISP_ORGC_KEY", "CORTEX_API_KEY", "THEHIVE_API_KEY"):
        envfile.update_env({key: ""})
    ui.ok("reset complete - run dark-tisp up to rebuild")
    return 0


# -----------------------------------------------------------------------------
# parser
# -----------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dark-tisp", description="DARK-TISP - one command to deploy, integrate, "
                                "bootstrap and validate the Threat Intelligence Sharing Platform.")
    p.add_argument("--version", action="version", version=f"DARK-TISP {__version__}")
    sub = p.add_subparsers(dest="cmd")

    up = sub.add_parser("up", help="full setup: preflight, secrets, PKI, deploy, bootstrap, self-test")
    up.add_argument("--with", dest="with_", metavar="PROFILES", help="optional profiles: opencti,yeti | all | none")
    up.add_argument("--domain", help="platform FQDN (default from .env, tisp.local)")
    up.add_argument("--skip-pull", action="store_true", help="do not pull images")
    up.add_argument("--skip-tests", action="store_true", help="skip the validation suites")
    up.add_argument("--quick-tests", action="store_true", help="skip slow live tests (TheHive alert polling)")
    up.add_argument("--fetch-feeds", action="store_true", help="download the OSINT feeds into MISP now")
    up.add_argument("--accept-policies", action="store_true", help="record policy acceptance for the simulated orgs")
    up.add_argument("-y", "--yes", action="store_true", help="answer yes to prompts")
    up.set_defaults(func=cmd_up)

    d = sub.add_parser("doctor", help="pre-flight checks only")
    d.add_argument("--with", dest="with_", metavar="PROFILES")
    d.set_defaults(func=cmd_doctor)

    r = sub.add_parser("render", help="generate secrets, certificates and configs without starting containers")
    r.add_argument("--domain")
    r.set_defaults(func=cmd_render)

    sub.add_parser("status", help="service health and URLs").set_defaults(func=cmd_status)

    lg = sub.add_parser("logs", help="container logs")
    lg.add_argument("service", nargs="?")
    lg.add_argument("-f", "--follow", action="store_true")
    lg.add_argument("--tail", type=int, default=100)
    lg.set_defaults(func=cmd_logs)

    sub.add_parser("creds", help="print generated credentials").set_defaults(func=cmd_creds)

    b = sub.add_parser("bootstrap", help="re-run post-deployment configuration")
    b.add_argument("--only", help="comma list: elastic,kibana,misp,cortex,thehive,taxii,opencti,yeti")
    b.add_argument("--fetch-feeds", action="store_true")
    b.set_defaults(func=cmd_bootstrap)

    t = sub.add_parser("test", help="run static + live validation suites")
    t.add_argument("--static", dest="static_only", action="store_true", help="static validation only")
    t.add_argument("--live", dest="live_only", action="store_true", help="live tests only")
    t.add_argument("--quick", action="store_true", help="skip slow live tests")
    t.add_argument("--keep", action="store_true", help="keep self-test MISP events")
    t.set_defaults(func=cmd_test)

    a = sub.add_parser("analyze", help="run IOC correlation or pattern detection")
    a.add_argument("tool", choices=["correlate", "patterns"])
    a.add_argument("extra", nargs=argparse.REMAINDER)
    a.set_defaults(func=lambda ns: cmd_tool(ns.tool, ns.extra))

    an = sub.add_parser("anonymize", help="run the IOC anonymiser (pass tool flags after --)")
    an.add_argument("extra", nargs=argparse.REMAINDER)
    an.set_defaults(func=lambda ns: cmd_tool("anonymize", ns.extra))

    ex = sub.add_parser("export", help="export Suricata rules or a STIX 2.1 bundle")
    ex.add_argument("kind", choices=["suricata", "stix"])
    ex.add_argument("--tlp", default="GREEN", help="stix: highest TLP to include (CLEAR/GREEN)")
    ex.add_argument("--days", type=int, default=30, help="stix: publication look-back")
    ex.add_argument("--out", help="stix: output file name under reports/")
    ex.add_argument("extra", nargs=argparse.REMAINDER)
    ex.set_defaults(func=cmd_export)

    tx = sub.add_parser("taxii", help="TAXII 2.1 feed operations")
    tx.add_argument("action", choices=["sync", "status"])
    tx.set_defaults(func=cmd_taxii)

    f = sub.add_parser("feeds", help="register / fetch MISP OSINT feeds")
    f.add_argument("--fetch", action="store_true")
    f.set_defaults(func=cmd_feeds)

    po = sub.add_parser("policy", help="data-sharing policy acceptance (governance gate)")
    po.add_argument("action", choices=["status", "accept", "accept-simulation"])
    po.add_argument("--org")
    po.add_argument("--signatory")
    po.add_argument("--role", default="Authorised signatory")
    po.set_defaults(func=cmd_policy)

    rp = sub.add_parser("report", help="validate and rebuild the final project report (PPTX)")
    rp.add_argument("--no-tests", action="store_true")
    rp.add_argument("--live", action="store_true", help="include live tests (platform must be running)")
    rp.set_defaults(func=cmd_report)

    dn = sub.add_parser("down", help="stop the platform")
    dn.add_argument("--volumes", action="store_true", help="also delete data volumes")
    dn.add_argument("-y", "--yes", action="store_true")
    dn.set_defaults(func=cmd_down)

    rs = sub.add_parser("reset", help="wipe containers + data and clear bootstrap state")
    rs.add_argument("-y", "--yes", action="store_true")
    rs.set_defaults(func=cmd_reset)

    sub.add_parser("version", help="print version").set_defaults(func=lambda ns: print(f"DARK-TISP {__version__}") or 0)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        args = parser.parse_args(["up", *(argv or [])])
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print()
        ui.warn("interrupted - re-run the same command to resume (all steps are idempotent)")
        return 130
    except docker.DockerError as exc:
        ui.fail(str(exc))
        return 4
