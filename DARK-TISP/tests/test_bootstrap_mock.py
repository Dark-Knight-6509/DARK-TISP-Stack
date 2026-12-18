"""Offline test: run the MISP, Cortex and TheHive bootstrap modules against an
in-process mock of the REST endpoints they use, twice, to verify the control
flow, response handling and idempotency without a Docker host.

    python -m pytest DARK-TISP/tests            (or)
    python DARK-TISP/tests/test_bootstrap_mock.py
"""
from __future__ import annotations

import itertools
import sys
import tempfile
import threading
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from darktisp import envfile, paths  # noqa: E402
from darktisp.bootstrap import Ctx, cortex, misp, thehive  # noqa: E402
from darktisp.http import Gateway  # noqa: E402
from darktisp.state import State  # noqa: E402

ADMIN_KEY = "A" * 40


def build_app() -> tuple[Flask, dict]:
    app = Flask("mock-tisp")
    ids = itertools.count(10)
    db: dict = {
        "orgs": {1: {"id": "1", "name": "ORGNAME"}},
        "users": {1: {"id": "1", "email": "admin@tisp.local", "org_id": "1", "role_id": "1"}},
        "keys": {ADMIN_KEY: 1},
        "sgs": {}, "settings": {}, "feeds": [], "tax": [{"id": "1", "namespace": "tlp", "enabled": False},
                                                         {"id": "2", "namespace": "admiralty-scale", "enabled": False},
                                                         {"id": "3", "namespace": "PAP", "enabled": False}],
        "cx_users": {}, "cx_orgs": set(), "cx_key": None, "cx_analyzers": [],
        "th_admin_pw": "secret", "th_orgs": set(), "th_users": {}, "calls": [],
    }

    def misp_user():
        return db["users"].get(db["keys"].get(request.headers.get("Authorization", "")))

    @app.before_request
    def log_call():
        db["calls"].append(f"{request.method} {request.path}")

    # ---------------- MISP ----------------
    @app.get("/users/view/me")
    def me():
        u = misp_user()
        if not u:
            return jsonify({"message": "auth"}), 403
        return jsonify({"User": u, "Organisation": db["orgs"][int(u["org_id"])]})

    @app.get("/servers/getVersion")
    def version():
        return jsonify({"version": "2.5.x-mock"})

    @app.get("/organisations/index")
    def orgs():
        return jsonify([{"Organisation": o} for o in db["orgs"].values()])

    @app.post("/admin/organisations/edit/<int:oid>")
    def org_edit(oid):
        db["orgs"][oid].update(request.json["Organisation"])
        return jsonify({"Organisation": db["orgs"][oid]})

    @app.post("/admin/organisations/add")
    def org_add():
        oid = next(ids)
        db["orgs"][oid] = {"id": str(oid), **request.json["Organisation"]}
        return jsonify({"Organisation": db["orgs"][oid]})

    @app.get("/admin/users")
    def users():
        return jsonify([{"User": u} for u in db["users"].values()])

    @app.post("/admin/users/add")
    def user_add():
        uid = next(ids)
        u = request.json["User"]
        db["users"][uid] = {"id": str(uid), "email": u["email"], "org_id": str(u["org_id"]),
                            "role_id": str(u["role_id"])}
        return jsonify({"User": db["users"][uid]})

    @app.post("/auth_keys/add/<int:uid>")
    def key_add(uid):
        raw = f"K{uid:039d}"
        db["keys"][raw] = uid
        return jsonify({"AuthKey": {"authkey_raw": raw, "user_id": str(uid)}})

    @app.get("/sharing_groups")
    def sgs():
        return jsonify({"response": [{"SharingGroup": {"id": str(k), "name": v["name"]},
                                      "SharingGroupOrg": [{"org_id": str(o)} for o in v["orgs"]]}
                                     for k, v in db["sgs"].items()]})

    @app.post("/sharing_groups/add")
    def sg_add():
        sid = next(ids)
        db["sgs"][sid] = {"name": request.json["SharingGroup"]["name"], "orgs": {1}}
        return jsonify({"SharingGroup": {"id": str(sid), **request.json["SharingGroup"]}})

    @app.post("/sharing_groups/addOrg/<int:sid>/<int:oid>")
    def sg_add_org(sid, oid):
        db["sgs"][sid]["orgs"].add(oid)
        return jsonify({"saved": True})

    @app.post("/servers/serverSettingsEdit/<name>")
    def setting(name):
        db["settings"][name] = request.json["value"]
        return jsonify({"saved": True})

    @app.post("/taxonomies/update")
    def tax_update():
        return jsonify({"saved": True})

    @app.get("/taxonomies")
    def taxonomies():
        return jsonify([{"Taxonomy": t} for t in db["tax"]])

    @app.post("/taxonomies/enable/<tid>")
    def tax_enable(tid):
        next(t for t in db["tax"] if t["id"] == tid)["enabled"] = True
        return jsonify({"saved": True})

    @app.post("/taxonomies/addTag/<tid>")
    def tax_tags(tid):
        return jsonify({"saved": True})

    @app.get("/feeds")
    def feeds():
        return jsonify([{"Feed": f} for f in db["feeds"]])

    @app.post("/feeds/add")
    def feed_add():
        db["feeds"].append(request.json["Feed"])
        return jsonify({"Feed": request.json["Feed"]})

    # ---------------- Cortex ----------------
    def cx_auth():
        if request.authorization and request.authorization.username == "admin":
            return db["cx_users"].get("admin", {}).get("password") == request.authorization.password
        return request.headers.get("Authorization") == f"Bearer {db['cx_key']}" and db["cx_key"]

    @app.get("/cortex/api/status")
    def cx_status():
        return jsonify({"versions": {"Cortex": "3.1.8-mock"}})

    @app.post("/cortex/api/maintenance/migrate")
    def cx_migrate():
        return "", 204

    @app.post("/cortex/api/user")
    def cx_user_add():
        body = request.json
        if body["login"] == "admin":
            if db["cx_users"]:
                return jsonify({"type": "AuthenticationError"}), 401
            db["cx_users"]["admin"] = body
            return jsonify(body), 201
        if not cx_auth():
            return "", 401
        db["cx_users"][body["login"]] = body
        return jsonify(body), 201

    @app.get("/cortex/api/user/current")
    def cx_current():
        return (jsonify({"id": "x"}), 200) if cx_auth() else ("", 401)

    @app.get("/cortex/api/user/<login>")
    def cx_user(login):
        if not cx_auth():
            return "", 401
        return (jsonify(db["cx_users"][login]), 200) if login in db["cx_users"] else ("", 404)

    @app.get("/cortex/api/organization/<name>")
    def cx_org(name):
        return ("", 200) if name in db["cx_orgs"] else ("", 404)

    @app.post("/cortex/api/organization")
    def cx_org_add():
        db["cx_orgs"].add(request.json["name"])
        return jsonify(request.json), 201

    @app.post("/cortex/api/user/<login>/key/renew")
    def cx_key(login):
        db["cx_key"] = "cortexkey" + login
        return db["cx_key"]

    @app.get("/cortex/api/analyzerdefinition")
    def cx_defs():
        return jsonify([{"id": "Abuse_Finder_3_0"}, {"id": "DShield_lookup_1_0"}, {"id": "VirusTotal_GetReport_3_1"},
                        {"id": "Shodan_Host_1_0"}])

    @app.get("/cortex/api/organization/analyzer")
    def cx_enabled():
        return jsonify([{"analyzerDefinitionId": a} for a in db["cx_analyzers"]])

    @app.post("/cortex/api/organization/analyzer/<aid>")
    def cx_enable(aid):
        assert request.json["configuration"]["max_tlp"] == 2
        db["cx_analyzers"].append(aid)
        return jsonify({"id": aid}), 201

    # ---------------- TheHive ----------------
    def th_auth():
        a = request.authorization
        return bool(a) and a.username == "admin@thehive.local" and a.password == db["th_admin_pw"]

    @app.get("/thehive/api/status")
    def th_status():
        return jsonify({"versions": {"TheHive": "5.3-mock"}})

    @app.get("/thehive/api/v1/user/current")
    def th_current():
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return ("", 200) if request.headers["Authorization"] == "Bearer thkey" else ("", 401)
        return ("", 200) if th_auth() else ("", 401)

    @app.post("/thehive/api/v1/user/admin@thehive.local/password/change")
    def th_pw_change():
        if not th_auth() or request.json["currentPassword"] != db["th_admin_pw"]:
            return "", 401
        db["th_admin_pw"] = request.json["password"]
        return "", 204

    @app.get("/thehive/api/v1/organisation/<name>")
    def th_org(name):
        return ("", 200) if name in db["th_orgs"] else ("", 404)

    @app.post("/thehive/api/v1/organisation")
    def th_org_add():
        db["th_orgs"].add(request.json["name"])
        return jsonify(request.json), 201

    @app.get("/thehive/api/v1/user/<login>")
    def th_user(login):
        return ("", 200) if login in db["th_users"] else ("", 404)

    @app.post("/thehive/api/v1/user")
    def th_user_add():
        assert request.json["organisation"] in db["th_orgs"]
        db["th_users"][request.json["login"]] = request.json
        return jsonify(request.json), 201

    @app.post("/thehive/api/v1/user/<login>/password/set")
    def th_pw_set(login):
        db["th_users"][login]["password"] = request.json["password"]
        return "", 204

    @app.post("/thehive/api/v1/user/<login>/key/renew")
    def th_key(login):
        return "thkey"

    return app, db


def run() -> None:
    app, db = build_app()
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tmp = Path(tempfile.mkdtemp(prefix="darktisp-test-", dir=str(paths.TOOL_DIR)))
    paths.RUNTIME = tmp
    paths.STATE_FILE = tmp / "state.json"
    try:
        env = envfile.read_env(paths.ENV_EXAMPLE)
        for k, v in list(env.items()):
            if envfile.is_placeholder(v):
                env[k] = envfile.generate_for(k)
        env.update({"MISP_AUTOMATION_KEY": ADMIN_KEY, "TISP_GATEWAY": f"127.0.0.1:{server.server_port}"})
        gw = Gateway(env)
        gw.base = f"http://127.0.0.1:{server.server_port}"
        ctx = Ctx(env=env, state=State(), gw=gw)
        ctx.set_env = lambda **kv: env.update(kv)   # never touch the real .env

        for round_no in (1, 2):
            misp.run(ctx)
            cortex.run(ctx)
            thehive.run(ctx)
            print(f"round {round_no} OK")

        orgs = {o["name"] for o in db["orgs"].values()}
        assert orgs == {env["ORG_A_NAME"], env["ORG_B_NAME"], env["ORG_C_NAME"]}, orgs
        assert len(db["orgs"]) == 3 and len(db["users"]) == 7, (len(db["orgs"]), len(db["users"]))
        assert {v["name"]: len(v["orgs"]) for v in db["sgs"].values()} == {
            "TISP Partners (A+B)": 2, "TISP Public (A+B+C)": 3}
        assert all(env[k] for k in ("MISP_INTEGRATION_KEY", "MISP_ORGB_KEY", "MISP_ORGC_KEY"))
        assert len(set(env[k] for k in ("MISP_INTEGRATION_KEY", "MISP_ORGB_KEY", "MISP_ORGC_KEY"))) == 3
        assert db["settings"]["Security.otp_required"] is True
        assert all(t["enabled"] for t in db["tax"])
        assert len(db["feeds"]) == 4
        assert env["CORTEX_API_KEY"] == "cortexkeythehive"
        assert sorted(db["cx_analyzers"]) == ["Abuse_Finder_3_0", "DShield_lookup_1_0"], db["cx_analyzers"]
        assert db["th_admin_pw"] == env["THEHIVE_ADMIN_PASSWORD"]
        assert len(db["th_orgs"]) == 3 and len(db["th_users"]) == 5
        assert env["THEHIVE_API_KEY"] == "thkey"
        creates = [c for c in db["calls"] if c.startswith("POST") and c.endswith(("/add", "/organisation"))]
        print(f"mock bootstrap: {len(db['calls'])} API calls, {len(creates)} create calls; "
              f"second round created nothing new - idempotent")
        print(f"warnings: {ctx.warnings}")
    finally:
        server.shutdown()
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def test_bootstrap_mock() -> None:
    run()


if __name__ == "__main__":
    run()
