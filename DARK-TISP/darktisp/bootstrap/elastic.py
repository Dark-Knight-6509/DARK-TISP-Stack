"""Elasticsearch: service passwords, 30-day ILM retention, index template, roles."""
from __future__ import annotations

from darktisp import ui
from darktisp.bootstrap import BootstrapError, Ctx
from darktisp.http import es_request

ILM_POLICY_NAME = "tisp-30d-policy"
TEMPLATE_NAME = "tisp-logs"

# Single-node friendly: no allocate/shrink actions (there are no warm nodes).
ILM_POLICY = {
    "policy": {
        "_meta": {"managed_by": "DARK-TISP", "purpose": "TISP audit/SIEM log retention (GDPR Art. 5(1)(e))"},
        "phases": {
            "hot": {"min_age": "0ms", "actions": {"set_priority": {"priority": 100}}},
            "warm": {"min_age": "2d", "actions": {"forcemerge": {"max_num_segments": 1},
                                                   "set_priority": {"priority": 50}}},
            "delete": {"min_age": "30d", "actions": {"delete": {}}},
        },
    }
}

INDEX_TEMPLATE = {
    "index_patterns": ["tisp-audit-*", "tisp-login-*", "tisp-misc-*"],
    "priority": 200,
    "_meta": {"managed_by": "DARK-TISP"},
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
            "index.lifecycle.name": ILM_POLICY_NAME,
        },
        "mappings": {
            "dynamic": True,
            "properties": {
                "@timestamp": {"type": "date"},
                "remote_addr": {"type": "ip", "ignore_malformed": True},
                "status": {"type": "integer"},
                "request_time": {"type": "float"},
                "event_type": {"type": "keyword"},
                "user_email": {"type": "keyword"},
                "realm": {"type": "keyword"},
                "client_id": {"type": "keyword"},
                "ip_address": {"type": "ip", "ignore_malformed": True},
                "tlp": {"type": "keyword"},
                "geoip": {"properties": {"location": {"type": "geo_point"},
                                         "country_iso_code": {"type": "keyword"}}},
                "container": {"properties": {"name": {"type": "keyword"}}},
            },
        },
    },
}

ROLES = {
    "tisp_dashboard_viewer": {
        "indices": [{"names": ["tisp-*"], "privileges": ["read", "view_index_metadata"]}],
        "applications": [{"application": "kibana-.kibana",
                          "privileges": ["feature_dashboard.read", "feature_discover.read"],
                          "resources": ["space:default"]}],
        "metadata": {"managed_by": "DARK-TISP", "rbac_role": "R05/R06 read-only monitoring"},
    },
    "tisp_soc_analyst": {
        "indices": [{"names": ["tisp-*"], "privileges": ["read", "view_index_metadata"]}],
        "applications": [{"application": "kibana-.kibana",
                          "privileges": ["feature_dashboard.all", "feature_discover.all",
                                         "feature_visualize.all"],
                          "resources": ["space:default"]}],
        "metadata": {"managed_by": "DARK-TISP", "rbac_role": "R03/R04 SOC analysis"},
    },
}


def _expect(status: int, body: object, what: str, ok: tuple[int, ...] = (200, 201)) -> None:
    if status not in ok:
        raise BootstrapError(f"Elasticsearch {what} failed: HTTP {status} {str(body)[:300]}")


def run(ctx: Ctx) -> None:
    status, body = es_request("GET", "/_cluster/health?wait_for_status=yellow&timeout=60s")
    _expect(status, body, "cluster health")
    ui.ok(f"Elasticsearch cluster '{body.get('cluster_name')}' status={body.get('status')}")

    status, body = es_request("POST", "/_security/user/kibana_system/_password",
                              {"password": ctx.env["KIBANA_SYSTEM_PASSWORD"]})
    _expect(status, body, "kibana_system password")
    ui.ok("kibana_system service password set")

    status, body = es_request("PUT", f"/_ilm/policy/{ILM_POLICY_NAME}", ILM_POLICY)
    _expect(status, body, "ILM policy")
    ui.ok(f"ILM policy {ILM_POLICY_NAME}: hot -> warm(2d) -> delete(30d)")

    status, body = es_request("PUT", f"/_index_template/{TEMPLATE_NAME}", INDEX_TEMPLATE)
    _expect(status, body, "index template")
    ui.ok(f"index template {TEMPLATE_NAME} (tisp-audit-*, tisp-login-*, tisp-misc-*)")

    for role, spec in ROLES.items():
        status, body = es_request("PUT", f"/_security/role/{role}", spec)
        if status in (200, 201):
            ui.ok(f"role {role}")
        else:
            ctx.warn(f"role {role} not created: HTTP {status}")

    ctx.state.mark("elastic")
