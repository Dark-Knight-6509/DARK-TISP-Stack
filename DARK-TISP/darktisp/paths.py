"""Filesystem layout of the TISP project as seen by DARK-TISP."""
from __future__ import annotations

from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
TOOL_DIR = PKG_DIR.parent
ROOT = TOOL_DIR.parent

ARCH = ROOT / "01-Architecture"
GOVERNANCE = ROOT / "02-Governance"
CONFIG = ROOT / "03-Configuration-Guides"
ANALYSIS = ROOT / "04-Automated-Analysis"
INTEGRATIONS = ROOT / "05-Integrations"
DASHBOARDS = ROOT / "06-Dashboards"
COMPLIANCE = ROOT / "07-Compliance"
GUIDES = ROOT / "08-User-Guides"
REPORTS = ROOT / "reports"

COMPOSE_FILE = ARCH / "docker-compose.yml"
ENV_FILE = ARCH / ".env"
ENV_EXAMPLE = ARCH / ".env.example"

RUNTIME = ARCH / "runtime"
CERTS = RUNTIME / "certs"
CA_DIR = RUNTIME / "ca"
MARIADB_KEYS = RUNTIME / "mariadb"
RENDERED = RUNTIME / "conf"
STATE_FILE = RUNTIME / "state.json"
CREDENTIALS_FILE = RUNTIME / "credentials.txt"

POLICY_FILE = GOVERNANCE / "policy-acceptance.json"
POLICY_DOCUMENTS = [
    GOVERNANCE / "Data-Sharing-Agreement-Template.md",
    GOVERNANCE / "TLP-and-Trust-Model-Policy.md",
    GOVERNANCE / "RBAC-Role-Matrix.md",
]

KIBANA_NDJSON = DASHBOARDS / "kibana-tisp-dashboards.ndjson"

ANALYSIS_TOOLS = {
    "anonymize": CONFIG / "anonymize_iocs.py",
    "correlate": ANALYSIS / "ioc_correlation.py",
    "patterns": ANALYSIS / "pattern_detection.py",
    "suricata": INTEGRATIONS / "export_suricata_rules.py",
}

TEMPLATES = {
    "nginx": CONFIG / "nginx" / "nginx.conf",
    "thehive": CONFIG / "thehive" / "application.conf",
    "cortex": CONFIG / "cortex" / "application.conf",
    "realm": CONFIG / "keycloak" / "realm-tisp.json",
}

REPORT_BUILDER = TOOL_DIR / "report" / "build_report_pptx.py"
REPORT_PPTX = ROOT / "TISP-Final-Project-Report.pptx"
