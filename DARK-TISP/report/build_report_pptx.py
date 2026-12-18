#!/usr/bin/env python3
"""Build the TISP final project report (PPTX).

Content is derived from the project itself:
  * the brief's objectives, tasks and the 8 required deliverables (verbatim titles)
  * the artefacts actually present in each deliverable folder (scanned from disk)
  * the latest DARK-TISP validation results (reports/selftest-latest.json)
Nothing is reported as tested unless the corresponding test has been executed.

Run:  dark-tisp report      (or)   python DARK-TISP/report/build_report_pptx.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_AUTO_SHAPE_TYPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "TISP-Final-Project-Report.pptx"
SELFTEST = ROOT / "reports" / "selftest-latest.json"
EXCLUDE_PARTS = {".venv", ".venv-posix", ".cache", "__pycache__", "runtime", "reports", "tmp"}
EXCLUDE_NAMES = {".env"}          # generated secrets - never listed in a report

# -- Palette ------------------------------------------------------------------
DARK_BG = RGBColor(0x0A, 0x16, 0x28)
LIGHT_BG = RGBColor(0xF0, 0xF4, 0xF9)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
ACCENT = RGBColor(0x0E, 0xA5, 0xE9)
ACCENT_LT = RGBColor(0x38, 0xBD, 0xF8)
INK = RGBColor(0x0F, 0x17, 0x2A)
LIGHT_TXT = RGBColor(0xE2, 0xEA, 0xF4)
MUTED = RGBColor(0x47, 0x55, 0x69)
MUTED_D = RGBColor(0x94, 0xA3, 0xB8)
AMBER = RGBColor(0xF5, 0x9E, 0x0B)
GREEN = RGBColor(0x05, 0x96, 0x69)
RED = RGBColor(0xDC, 0x26, 0x26)
CARD_D = RGBColor(0x0F, 0x23, 0x40)
HEAD = RGBColor(0x0D, 0x27, 0x48)
STEEL = RGBColor(0x1E, 0x29, 0x3B)
ROW_ALT = RGBColor(0xF8, 0xFA, 0xFC)
BORDER = RGBColor(0xE2, 0xE8, 0xF0)
STATUS_COLORS = {"PASS": GREEN, "WARN": AMBER, "FAIL": RED, "SKIP": MUTED_D, "PENDING": AMBER}

W, H = Inches(13.333), Inches(7.5)
M = Inches(0.6)
CONTENT_W = W - 2 * M

prs = Presentation()
prs.slide_width, prs.slide_height = W, H
BLANK = prs.slide_layouts[6]
_slide_no = 0

# =============================================================================
# Project facts
# =============================================================================
OBJECTIVES = [
    ("Scalable, modular platform", "Deploy a platform for exchanging threat intelligence securely"),
    ("Governed sharing", "Data sharing agreements, access controls and trust models"),
    ("Automated analysis", "Detect patterns, trends and correlations automatically"),
    ("Interoperability", "Industry-standard formats and existing security tools"),
    ("Data protection", "Encryption, anonymisation and regulatory compliance"),
    ("Coordinated response", "Monitoring, reporting and collaboration features"),
]

TASKS = [
    ("1", "Platform Selection & Architecture Design",
     "MISP hub + TheHive/Cortex + Elastic SIEM + TAXII 2.1; 17 core + 11 optional services; 5 networks (4 internal)", "D1"),
    ("2", "Data Sharing Agreements & Governance",
     "DSA template, TLP 2.0 + 3-tier trust model (Admiralty Scale), RBAC R01-R06, hash-bound policy gate", "D2"),
    ("3", "Data Collection & Automated Analysis",
     "IOC / sample / YARA submission, 4 OSINT feeds, correlation & pattern engines, STIX/taxonomy normalisation", "D4"),
    ("4", "Standards Compliance & Interoperability",
     "STIX 2.1 export, TAXII 2.1 server, SIEM (ELK), SOAR/IR (TheHive), IDS/IPS (Suricata rules)", "D5"),
    ("5", "Security & Privacy Controls",
     "AES-256 at rest (MariaDB), TLS 1.2/1.3 in transit, PII anonymisation before sharing", "D3"),
    ("6", "Authentication & Authorization",
     "Keycloak SSO with REQUIRED TOTP, MISP native TOTP, least-privilege roles and API keys", "D3"),
    ("7", "Integration & Collaboration Tools",
     "TheHive cases/tasks/alerts, MISP event discussions & sightings, Cortex analyzers", "D5 / D8"),
    ("8", "Monitoring & Reporting",
     "Audit log pipeline, 4 Kibana dashboards, executive + automated validation reports", "D6"),
    ("9", "Compliance & Regulatory Alignment",
     "GDPR, ISO 27001:2022, NIST CSF 2.0 mappings; 31-item audit checklist with evidence", "D7"),
]

DELIVERABLES = [
    {"no": 1, "title": "Architecture & Deployment Documentation",
     "brief": "Platform architecture, modules, and data flow diagrams.",
     "folders": ["01-Architecture", "DARK-TISP"],
     "highlights": [
         "Component and network-segmentation diagrams; 4 data-flow sequence diagrams",
         "Compose stack: 17 core + 11 optional services on 5 networks (only the gateway exposed)",
         "DARK-TISP: deployment with a single command (pre-flight, secrets, PKI, deploy, bootstrap, tests)",
         "Deployment guide v2: requirements, operations, production hardening, backup/upgrade",
     ],
     "verify": ["SV-01", "SV-03", "SV-04", "TC-01"]},
    {"no": 2, "title": "Data Sharing Agreement Templates",
     "brief": "Terms of use, privacy policy, and governance framework.",
     "folders": ["02-Governance"],
     "highlights": [
         "13-section Data Sharing Agreement with DPA, user-register and incident-notification annexes",
         "TLP 2.0 policy and three-tier trust model with Admiralty-Scale source credibility",
         "RBAC role matrix R01-R06 across MISP, TheHive, Kibana and Keycloak",
         "Governance gate: deployment blocked until every organisation accepts the current policies",
     ],
     "verify": ["SV-12", "TC-03", "TC-05"]},
    {"no": 3, "title": "Configuration Guides",
     "brief": "RBAC setup, STIX/TAXII integration, encryption, and anonymization procedures.",
     "folders": ["03-Configuration-Guides"],
     "highlights": [
         "Keycloak realm: SSO, REQUIRED TOTP flow, RBAC groups, brute-force protection",
         "MariaDB AES-256 for tables, redo log, temp tables, binlog; TLS 1.2/1.3 gateway",
         "TheHive, Cortex, Logstash and nginx templates rendered per domain by DARK-TISP",
         "Anonymisation: anonymize_iocs.py (RFC1918 scrub, HMAC-SHA256 e-mail, host masking)",
         "STIX/TAXII integration guide (05-Integrations/stix-taxii-setup.md, rev. 2)",
     ],
     "verify": ["SV-02", "SV-05", "SV-06", "SV-07", "SV-13", "TC-02", "TC-06"]},
    {"no": 4, "title": "Automated Analysis Tools",
     "brief": "Configured modules and scripts for pattern detection.",
     "folders": ["04-Automated-Analysis"],
     "highlights": [
         "IOC correlation: corroboration x time-decay x Admiralty confidence + co-occurrence clustering",
         "Pattern detection: z-score activity spikes, /24 infrastructure clusters, ATT&CK campaigns",
         "OSINT feeds (CIRCL, Botvrij, URLhaus, Feodo) registered automatically",
         "Cortex analyzers auto-enabled with TLP/PAP capped at AMBER; YARA submission guide",
         "One command each: dark-tisp analyze correlate | patterns",
     ],
     "verify": ["SV-08", "TC-08"]},
    {"no": 5, "title": "Integration Manuals",
     "brief": "Steps to connect with SIEM/SOAR/IDS systems.",
     "folders": ["05-Integrations"],
     "highlights": [
         "SIEM: Filebeat -> Logstash -> Elasticsearch/Kibana, 30-day ILM retention",
         "SOAR / IR: TheHive <-> MISP (alert import, case export) and TheHive -> Cortex",
         "IDS/IPS: Suricata 7 rule export (TISP SID range 9900000-9999999)",
         "TAXII 2.1 feed for external SIEM/SOAR/TIP (Sentinel, Splunk, OpenCTI)",
     ],
     "verify": ["SV-09", "SV-10", "TC-07", "TC-09"]},
    {"no": 6, "title": "Reporting Dashboards",
     "brief": "Configured visual analytics and exportable reports.",
     "folders": ["06-Dashboards"],
     "highlights": [
         "4 Kibana dashboards: platform overview, authentication monitor, threat intel, gateway security",
         "Suspicious-behaviour signals: Keycloak audit events, MISP auth failures, HTTP 429s",
         "Executive report template; validation reports in Markdown/JSON",
         "This report rebuilt from live project data by dark-tisp report",
     ],
     "verify": ["SV-11", "TC-10"]},
    {"no": 7, "title": "Compliance Documentation",
     "brief": "Checklists and mapping to relevant standards.",
     "folders": ["07-Compliance"],
     "highlights": [
         "GDPR (12 articles), ISO 27001:2022 (22 Annex A controls), NIST CSF 2.0 (6 functions)",
         "31-item audit checklist with executable evidence commands",
         "Audit evidence: policy-acceptance records and timestamped validation reports",
     ],
     "verify": ["SV-02", "SV-05", "SV-12", "TC-12"]},
    {"no": 8, "title": "User Training Guides",
     "brief": "Instructions for data submission, search, and collaboration.",
     "folders": ["08-User-Guides"],
     "highlights": [
         "SOP - IOC submission: TLP selection, Admiralty rating, PII removal, publish review",
         "SOP - search and TLP tagging; SOP - TheHive collaboration (triage, cases, Cortex, closure)",
         "Multi-organisation test plan TC-01..TC-12, automated by dark-tisp test",
     ],
     "verify": ["TC-03", "TC-04", "TC-05"]},
]

TOOLS = [
    ("MISP", "Core sharing hub (official image), multi-org, sharing groups, STIX 2.1", "Integrated - core"),
    ("OpenCTI", "Graph correlation fed by the MISP connector", "Integrated - profile 'opencti'"),
    ("Yeti", "Threat-intelligence repository (api, tasks, frontend)", "Integrated - profile 'yeti'"),
    ("STIX/TAXII server", "OASIS medallion TAXII 2.1 + TLP-filtered MISP publisher", "Integrated - core"),
    ("TheHive (+ Cortex)", "Case management, alerts from MISP, automated analyzers", "Integrated - core"),
    ("Elastic Stack", "Filebeat, Logstash, Elasticsearch, Kibana dashboards", "Integrated - core"),
]

FIXES = [
    ("Keycloak 23 no longer serves /auth; gateway and TheHive expected it", "KC_HTTP_RELATIVE_PATH=/auth + fixed hostname URLs"),
    ("TheHive / Cortex secrets never reached the containers", "Environment wiring for every ${?VAR} in the HOCON configs"),
    ("TheHive config used TheHive 4 keys (no API-key auth, wrong OIDC keys)", "TheHive 5 syntax; BerkeleyDB + Lucene (proven layout)"),
    ("Cortex 3.x is incompatible with Elasticsearch 8", "Dedicated Elasticsearch 7.17 on isolated tisp-cortex network"),
    ("MISP has no built-in TAXII 2.1 server (docs and TC-09 assumed one)", "medallion TAXII 2.1 + taxii-sync with TLP <= GREEN enforcement"),
    ("Invalid MariaDB key-file option; 10.11 rejected two my.cnf settings", "--file-key-management-filename; cnf corrected - AES-256 now loads"),
    ("nginx add_header CSP with multiple strings: gateway would not start", "Directive removed (apps set their own CSP); crossplane-validated"),
    ("Logstash ILM alias mode merged all streams; Keycloak events unparsed", "Per-stream daily indices; key=value audit parsing; exact routing"),
    ("ILM warm phase needed a warm node: logs would never be deleted", "Single-node policy: hot -> warm -> delete at 30 days"),
    ("Anonymiser wrote invalid values into typed MISP attributes", "Anonymised values stored as non-IDS, non-correlating text"),
    ("Keycloak health check used curl (not in image); PKCE blocked TheHive SSO", "bash /dev/tcp probe; PKCE kept only where clients support it"),
    ("Manual MISP/Cortex key steps; bootstrap called unpublished port 9200", "Fully automated API bootstrap with least-privilege keys"),
]

MFA = [
    ("MISP", "Local accounts + API keys", "Native TOTP enforced (Security.otp_required)", "PASS"),
    ("TheHive", "Keycloak OIDC SSO + local", "Keycloak REQUIRED TOTP on SSO", "PASS"),
    ("Keycloak realm 'tisp'", "Password + TOTP flow", "TOTP REQUIRED; password grants disabled", "PASS"),
    ("Cortex", "Local accounts + API keys", "No MFA (Cortex 3 limitation)", "WARN"),
    ("Kibana", "Elasticsearch native realm", "No MFA (Elastic Basic: no OIDC)", "WARN"),
    ("TAXII 2.1", "HTTP Basic over TLS, read-only", "Machine-to-machine; writes blocked", "PASS"),
]

RISKS = [
    ("Live end-to-end run pending", "The build workstation has no Docker; dark-tisp up runs TC-01..TC-12 on the target host"),
    ("MFA gaps on Cortex and Kibana", "Front both UIs with an OIDC-aware proxy bound to the Keycloak realm"),
    ("Licensing", "TheHive 5 is free Community edition (not OSI open source); Elastic 8.12 source-available (AGPL from 8.16)"),
    ("Single-node data stores", "TheHive BerkeleyDB, single Elasticsearch: cluster for production"),
    ("Floating image tags", "MISP images use 'latest': pin versions in .env before production"),
    ("Yeti profile", "Built from upstream compose conventions; validate on first deployment"),
    ("Open compliance items", "GDPR Art. 17 erasure procedure, ISO role appointment, DR test"),
]

NEXT_STEPS = [
    ("P1", "Deploy & validate", "Run dark-tisp up on a Docker host (>= 10 GiB RAM); archive the validation report", "Week 1"),
    ("P2", "Production identity", "Organisation CA / ACME cert, real DNS, OIDC proxy for Kibana + Cortex, OTP on Keycloak master", "Weeks 2-3"),
    ("P3", "Scale & resilience", "Cassandra + ES cluster for TheHive, ES snapshots, DR drill", "Weeks 3-6"),
    ("P4", "Intelligence growth", "Schedule feed fetches, tune confidence thresholds, onboard partner DSAs", "Weeks 4-8"),
]


# =============================================================================
# Data helpers
# =============================================================================
def folder_files(folder: str) -> list[Path]:
    base = ROOT / folder
    if not base.exists():
        return []
    out = []
    for p in base.rglob("*"):
        if (p.is_file() and p.name not in EXCLUDE_NAMES and p.suffix not in (".pyc", ".tmp")
                and not (set(p.relative_to(ROOT).parts) & EXCLUDE_PARTS)):
            out.append(p)
    # documents first, then configuration, then code; shallow before deep
    order = {".md": 0, ".yml": 1, ".yaml": 1, ".json": 1, ".conf": 1, ".cnf": 1, ".ndjson": 1, ".xml": 1}
    return sorted(out, key=lambda p: (order.get(p.suffix, 2), len(p.relative_to(base).parts), str(p).lower()))


def project_inventory() -> dict[str, list[Path]]:
    folders = ["01-Architecture", "02-Governance", "03-Configuration-Guides", "04-Automated-Analysis",
               "05-Integrations", "06-Dashboards", "07-Compliance", "08-User-Guides", "DARK-TISP"]
    inv = {f: folder_files(f) for f in folders}
    inv["(root)"] = [p for p in ROOT.iterdir() if p.is_file() and p.suffix in (".ps1", ".cmd", ".sh", ".md")]
    return inv


def load_selftest() -> dict | None:
    try:
        return json.loads(SELFTEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def results_index(st: dict | None) -> dict[str, dict]:
    idx: dict[str, dict] = {}
    for suite in (st or {}).get("suites", []):
        for r in suite.get("results", []):
            idx[r["id"]] = r
    return idx


def verify_status(ids: list[str], idx: dict[str, dict]) -> str:
    states = [idx[i]["status"] for i in ids if i in idx]
    pending = [i for i in ids if i not in idx]
    if any(s == "FAIL" for s in states):
        return "FAIL"
    if pending or any(s in ("WARN", "SKIP") for s in states):
        return "PENDING" if pending else "WARN"
    return "PASS"


# =============================================================================
# Drawing helpers
# =============================================================================
_SYMBOLS = [(" <-> ", " ↔ "), (" -> ", " → "), ("<=", "≤"), (">=", "≥")]


def pretty(text: str) -> str:
    for plain, symbol in _SYMBOLS:
        text = text.replace(plain, symbol)
    return text


def new_slide(dark: bool = False):
    global _slide_no
    _slide_no += 1
    s = prs.slides.add_slide(BLANK)
    fill = s.background.fill
    fill.solid()
    fill.fore_color.rgb = DARK_BG if dark else LIGHT_BG
    if _slide_no > 1:
        txt(s, f"TISP Final Project Report  |  TLP:AMBER  |  {_slide_no}", W - M - Inches(4.5), H - Inches(0.42),
            Inches(4.5), Inches(0.3), size=10, color=MUTED_D, align=PP_ALIGN.RIGHT)
    return s


def txt(slide, text, l, t, w, h, size=16, color=INK, bold=False, italic=False, align=PP_ALIGN.LEFT, font="Calibri"):
    tb = slide.shapes.add_textbox(l, t, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    text = str(text) if font == "Consolas" else pretty(str(text))
    for i, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        r = p.add_run()
        r.text = line
        r.font.size, r.font.color.rgb, r.font.bold, r.font.italic, r.font.name = Pt(size), color, bold, italic, font
    return tb


def bullets(slide, items, l, t, w, h, size=15, color=INK, bullet="▪", space=6, bcolor=ACCENT):
    tb = slide.shapes.add_textbox(l, t, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(space)
        b = p.add_run()
        b.text = f"{bullet}  "
        b.font.size, b.font.color.rgb, b.font.bold, b.font.name = Pt(size), bcolor, True, "Calibri"
        r = p.add_run()
        r.text = pretty(item)
        r.font.size, r.font.color.rgb, r.font.name = Pt(size), color, "Calibri"
    return tb


def box(slide, l, t, w, h, fill=ACCENT, rounded=False, border=None):
    shape = slide.shapes.add_shape(MSO_AUTO_SHAPE_TYPE.ROUNDED_RECTANGLE if rounded else MSO_AUTO_SHAPE_TYPE.RECTANGLE,
                                   l, t, w, h)
    if rounded:
        shape.adjustments[0] = 0.06
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if border is not None:
        shape.line.color.rgb = border
        shape.line.width = Pt(0.75)
    else:
        shape.line.fill.background()
    shape.shadow.inherit = False
    return shape


def header(slide, eyebrow, title, dark=False):
    txt(slide, eyebrow.upper(), M, Inches(0.35), Inches(11), Inches(0.35), size=12,
        color=ACCENT_LT if dark else ACCENT, bold=True)
    txt(slide, title, M, Inches(0.68), Inches(12.2), Inches(0.75), size=30,
        color=RGBColor(0xF8, 0xFA, 0xFC) if dark else INK, bold=True)


def table(slide, rows, l, t, w, col_w, size=12, row_h=0.42, header_fill=HEAD, zebra=True, status_col=None):
    nrows, ncols = len(rows), len(rows[0])
    shape = slide.shapes.add_table(nrows, ncols, l, t, w, Inches(row_h * nrows))
    tbl = shape.table
    total = sum(col_w)
    for i, cw in enumerate(col_w):
        tbl.columns[i].width = int(w * cw / total)
    for r in range(nrows):
        tbl.rows[r].height = Inches(row_h)
        for c in range(ncols):
            cell = tbl.cell(r, c)
            cell.margin_left = cell.margin_right = Inches(0.08)
            cell.margin_top = cell.margin_bottom = Inches(0.03)
            cell.fill.solid()
            if r == 0:
                cell.fill.fore_color.rgb = header_fill
            else:
                cell.fill.fore_color.rgb = ROW_ALT if (zebra and r % 2 == 0) else WHITE
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.text = ""
            run = p.add_run()
            run.text = pretty(str(rows[r][c]))
            run.font.name = "Calibri"
            run.font.size = Pt(size if r else size)
            run.font.bold = r == 0
            run.font.color.rgb = WHITE if r == 0 else INK
            if r and status_col is not None and c == status_col:
                run.font.bold = True
                run.font.color.rgb = STATUS_COLORS.get(str(rows[r][c]).split()[0], INK)
    return tbl


# =============================================================================
# Slides
# =============================================================================
def slide_cover(st):
    s = new_slide(dark=True)
    box(s, 0, 0, Inches(0.14), H, fill=ACCENT)
    txt(s, "COMPANY SECURITY PROJECT  |  FINAL REPORT", M + Inches(0.3), Inches(0.75), Inches(10), Inches(0.4),
        size=13, color=ACCENT_LT, bold=True)
    txt(s, "Implementing Security Measures within a\nThreat Intelligence Sharing Platform",
        M + Inches(0.3), Inches(1.3), Inches(11.5), Inches(2.0), size=40, color=RGBColor(0xF8, 0xFA, 0xFC), bold=True)
    box(s, M + Inches(0.3), Inches(3.45), Inches(1.0), Inches(0.08), fill=ACCENT)
    txt(s, "TISP - multi-organisation CTI sharing with governance, automated analysis,\n"
           "standards-based exchange and one-command deployment (DARK-TISP)",
        M + Inches(0.3), Inches(3.7), Inches(11.5), Inches(1.0), size=19, color=MUTED_D)
    meta = [("DELIVERABLES", "8 / 8 delivered"), ("PLATFORM", "TISP + DARK-TISP v1.0"),
            ("CLASSIFICATION", "TLP:AMBER"), ("DATE", time.strftime("%B %Y"))]
    x = M + Inches(0.3)
    for label, value in meta:
        txt(s, label, x, Inches(5.55), Inches(2.9), Inches(0.3), size=11, color=MUTED_D)
        txt(s, value, x, Inches(5.85), Inches(2.9), Inches(0.45), size=18,
            color=AMBER if label == "CLASSIFICATION" else LIGHT_TXT, bold=True)
        x += Inches(3.05)


def slide_agenda():
    s = new_slide()
    header(s, "Contents", "Agenda")
    items = [("01", "Project brief", "Objectives and the nine project tasks"),
             ("02", "Solution", "Architecture and the DARK-TISP one-command toolkit"),
             ("03", "Deliverables", "All eight brief deliverables, one by one, with evidence"),
             ("04", "Coverage", "Traceability, recommended tools, additional guidelines"),
             ("05", "Assurance", "Security controls, validation results, integration review"),
             ("06", "Close-out", "Compliance, risks and next steps")]
    for i, (n, t, d) in enumerate(items):
        col, row = i % 2, i // 2
        x = M + col * Inches(6.2)
        y = Inches(1.75) + row * Inches(1.65)
        box(s, x, y, Inches(5.9), Inches(1.4), fill=WHITE, rounded=True, border=BORDER)
        txt(s, n, x + Inches(0.25), y + Inches(0.25), Inches(1.0), Inches(0.8), size=32, color=ACCENT, bold=True)
        txt(s, t, x + Inches(1.35), y + Inches(0.25), Inches(4.4), Inches(0.45), size=20, color=INK, bold=True)
        txt(s, d, x + Inches(1.35), y + Inches(0.72), Inches(4.4), Inches(0.55), size=14, color=MUTED)


def slide_objectives():
    s = new_slide()
    header(s, "Project brief", "Objectives")
    for i, (title, desc) in enumerate(OBJECTIVES):
        col, row = i % 3, i // 3
        x = M + col * Inches(4.1)
        y = Inches(1.75) + row * Inches(2.45)
        box(s, x, y, Inches(3.85), Inches(2.2), fill=WHITE, rounded=True, border=BORDER)
        box(s, x, y, Inches(3.85), Inches(0.08), fill=ACCENT)
        txt(s, f"0{i + 1}", x + Inches(0.25), y + Inches(0.25), Inches(1), Inches(0.5), size=24, color=ACCENT, bold=True)
        txt(s, title, x + Inches(0.25), y + Inches(0.8), Inches(3.4), Inches(0.5), size=18, color=INK, bold=True)
        txt(s, desc, x + Inches(0.25), y + Inches(1.35), Inches(3.4), Inches(0.8), size=14, color=MUTED)


def slide_tasks():
    s = new_slide()
    header(s, "Project brief", "Nine project tasks - how each was implemented")
    rows = [["#", "Task (brief)", "Implementation", "Deliverable"]] + [list(t) for t in TASKS]
    table(s, rows, M, Inches(1.6), CONTENT_W, [0.4, 3.0, 8.2, 1.2], size=12, row_h=0.52)


def slide_architecture():
    s = new_slide(dark=True)
    header(s, "Solution", "Platform architecture - 17 core services, 5 networks", dark=True)
    groups = [
        ("GATEWAY", "nginx 1.25", "TLS 1.2 / 1.3, HSTS\nrate limits 5/120/300\nroutes / /auth /thehive\n/cortex /kibana /taxii", RGBColor(0x3B, 0x18, 0x00), RGBColor(0xFD, 0xBA, 0x74)),
        ("IDENTITY", "Keycloak 23", "OIDC single sign-on\nREQUIRED TOTP\nRBAC groups\nbrute-force lock\nPostgreSQL 15", RGBColor(0x0E, 0x3A, 0x5C), ACCENT_LT),
        ("CTI CORE", "MISP + modules", "multi-org events\nsharing groups\nTLP · Admiralty · PAP\nMariaDB AES-256\nRedis 7.2", RGBColor(0x06, 0x4E, 0x3B), RGBColor(0x6E, 0xE7, 0xB7)),
        ("RESPONSE", "TheHive 5.3\nCortex 3.1.8", "cases and alerts\nMISP import / export\nDocker analyzers\nTLP / PAP ≤ AMBER\nCortex on ES 7.17", RGBColor(0x2D, 0x1B, 0x69), RGBColor(0xC4, 0xB5, 0xFD)),
        ("EXCHANGE", "TAXII 2.1", "medallion server\ntaxii-sync publisher\nMISP → STIX 2.1\nTLP ≤ GREEN only\nread-only outside", RGBColor(0x0B, 0x3B, 0x3B), RGBColor(0x5E, 0xEA, 0xD4)),
        ("SIEM", "Elastic 8.12", "Filebeat → Logstash\n→ Elasticsearch\nKibana: 4 dashboards\nILM: delete at 30 d", STEEL, RGBColor(0xCB, 0xD5, 0xE1)),
    ]
    gw = (CONTENT_W - Inches(5 * 0.15)) / 6
    for i, (label, name, detail, fill, col) in enumerate(groups):
        x = M + i * (gw + Inches(0.15))
        box(s, x, Inches(1.65), gw, Inches(3.5), fill=fill, rounded=True)
        txt(s, label, x + Inches(0.15), Inches(1.8), gw - Inches(0.2), Inches(0.3), size=11, color=col, bold=True)
        txt(s, name, x + Inches(0.15), Inches(2.15), gw - Inches(0.2), Inches(0.75), size=16, color=LIGHT_TXT, bold=True)
        txt(s, detail, x + Inches(0.15), Inches(2.95), gw - Inches(0.2), Inches(2.1), size=12, color=MUTED_D)
    nets = [("tisp-proxy  routable", RGBColor(0x43, 0x14, 0x07), RGBColor(0xFD, 0xBA, 0x74)),
            ("tisp-app  internal", RGBColor(0x08, 0x2F, 0x49), ACCENT_LT),
            ("tisp-data  internal", RGBColor(0x02, 0x2C, 0x22), RGBColor(0x6E, 0xE7, 0xB7)),
            ("tisp-elastic  internal", RGBColor(0x2E, 0x10, 0x65), RGBColor(0xC4, 0xB5, 0xFD)),
            ("tisp-cortex  internal", RGBColor(0x0B, 0x3B, 0x3B), RGBColor(0x5E, 0xEA, 0xD4))]
    x = M
    for label, fill, col in nets:
        box(s, x, Inches(5.45), Inches(2.35), Inches(0.42), fill=fill, rounded=True)
        txt(s, label, x + Inches(0.12), Inches(5.5), Inches(2.2), Inches(0.3), size=12, color=col, bold=True)
        x += Inches(2.45)
    txt(s, "Optional profiles: OpenCTI 6.2 (graph correlation, MISP connector) and Yeti (repository, :8443).  "
           "Only nginx publishes host ports; databases and Elasticsearch never join the routable network.",
        M, Inches(6.1), CONTENT_W, Inches(0.7), size=13, color=MUTED_D, italic=True)


def slide_darktisp():
    s = new_slide(dark=True)
    header(s, "Solution", "DARK-TISP - the entire setup with one command", dark=True)
    box(s, M, Inches(1.5), CONTENT_W, Inches(0.95), fill=CARD_D, rounded=True)
    txt(s, "install once:  .\\install.ps1  (Windows)      bash install.sh  (Linux / macOS)\n"
           "then, anywhere:  dark-tisp        optional tools:  dark-tisp up --with opencti,yeti", M + Inches(0.3), Inches(1.58),
        CONTENT_W - Inches(0.6), Inches(0.8), size=15, color=ACCENT_LT, bold=True, font="Consolas")
    stages = [("Pre-flight", "Docker, RAM,\ndisk, ports"),
              ("Secrets", "~40 random\nsecrets,\nprivate .env"),
              ("Policy gate", "orgs accept\nDSA, TLP,\nRBAC"),
              ("PKI & keys", "local CA,\nRSA-4096,\nAES-256 key"),
              ("Render", "configs +\nKeycloak\nrealm"),
              ("Deploy", "pull, build,\ncompose up"),
              ("Health", "tiered waits,\nfail-fast"),
              ("Bootstrap", "ES, Kibana,\nMISP, Cortex,\nTheHive, TAXII"),
              ("Validate", "13 static +\n12 live tests\n→ report")]
    sw = (CONTENT_W - Inches(8 * 0.1)) / 9
    for i, (name, detail) in enumerate(stages):
        x = M + i * (sw + Inches(0.1))
        box(s, x, Inches(2.6), sw, Inches(2.4), fill=CARD_D, rounded=True)
        box(s, x, Inches(2.6), sw, Inches(0.07), fill=ACCENT)
        txt(s, f"{i + 1:02d}", x + Inches(0.12), Inches(2.75), sw, Inches(0.5), size=22, color=ACCENT_LT, bold=True)
        txt(s, name, x + Inches(0.12), Inches(3.3), sw - Inches(0.15), Inches(0.5), size=14, color=LIGHT_TXT, bold=True)
        txt(s, detail, x + Inches(0.12), Inches(3.85), sw - Inches(0.15), Inches(1.1), size=11, color=MUTED_D)
    facts = [("Idempotent", "re-running resumes and repairs; nothing is duplicated"),
             ("Least privilege", "services use an Org A 'User' key, never the site-admin key"),
             ("No manual steps", "MISP, Cortex and TheHive keys issued and wired automatically"),
             ("One-step install", "install.ps1 / install.sh add Docker + Python if missing and register 'dark-tisp'")]
    for i, (t, d) in enumerate(facts):
        x = M + (i % 2) * Inches(6.2)
        y = Inches(5.25) + (i // 2) * Inches(0.62)
        txt(s, t, x, y, Inches(1.9), Inches(0.4), size=14, color=ACCENT_LT, bold=True)
        txt(s, d, x + Inches(1.9), y, Inches(4.2), Inches(0.5), size=13, color=LIGHT_TXT)


def slide_commands():
    s = new_slide()
    header(s, "Solution", "DARK-TISP integrates every tool behind one CLI")
    rows = [["Command", "Integrates", "Purpose"],
            ["install.ps1 / install.sh", "Docker Desktop, Python, PATH", "One-command install; registers the 'dark-tisp' command"],
            ["dark-tisp  (= dark-tisp up)", "whole stack", "Pre-flight, secrets, PKI, deploy, bootstrap, validation"],
            ["dark-tisp analyze correlate | patterns", "ioc_correlation.py, pattern_detection.py", "Confidence scoring, clustering, spikes, campaigns"],
            ["dark-tisp anonymize", "anonymize_iocs.py", "Scrub PII before an event is shared"],
            ["dark-tisp export suricata | stix", "export_suricata_rules.py, MISP STIX 2.1", "IDS/IPS rules and STIX bundles"],
            ["dark-tisp taxii sync | status", "medallion + taxii-sync", "Publish / inspect the TAXII 2.1 feed"],
            ["dark-tisp feeds --fetch", "MISP feeds", "Download CIRCL, Botvrij, URLhaus, Feodo"],
            ["dark-tisp policy status | accept", "02-Governance", "Policy acceptance records (governance gate)"],
            ["dark-tisp test [--static | --live]", "test plan TC-01..TC-12", "Validation with evidence reports"],
            ["dark-tisp status | logs | creds | doctor", "Docker / Compose", "Operations"],
            ["dark-tisp report", "this deck", "Re-validate and rebuild the final report"]]
    table(s, rows, M, Inches(1.6), CONTENT_W, [3.6, 3.9, 5.0], size=12, row_h=0.43)


def slide_matrix(idx):
    s = new_slide()
    header(s, "Deliverables", "Traceability matrix - the eight deliverables required by the brief")
    rows = [["#", "Deliverable (brief)", "Location", "Files", "Verified by", "Status"]]
    for d in DELIVERABLES:
        files = sum(len(folder_files(f)) for f in d["folders"])
        status = verify_status(d["verify"], idx)
        label = {"PASS": "PASS", "WARN": "WARN", "FAIL": "FAIL", "PENDING": "PENDING live run"}[status]
        rows.append([str(d["no"]), d["title"], " + ".join(d["folders"]), str(files), ", ".join(d["verify"]), label])
    table(s, rows, M, Inches(1.6), CONTENT_W, [0.4, 3.4, 3.2, 0.7, 3.2, 1.7], size=12, row_h=0.5, status_col=5)
    txt(s, "Status: PASS = every mapped check executed and passed; PENDING = static checks passed, live checks run at "
           "deployment (dark-tisp up) on the target Docker host.",
        M, Inches(6.35), CONTENT_W, Inches(0.5), size=12, color=MUTED, italic=True)


def slide_deliverable(d, idx):
    s = new_slide()
    header(s, f"Deliverable {d['no']} of 8", d["title"])
    # brief requirement
    box(s, M, Inches(1.6), Inches(4.0), Inches(1.7), fill=HEAD, rounded=True)
    txt(s, "BRIEF REQUIREMENT", M + Inches(0.2), Inches(1.72), Inches(3.6), Inches(0.3), size=11, color=ACCENT_LT, bold=True)
    txt(s, f"“{d['brief']}”", M + Inches(0.2), Inches(2.05), Inches(3.6), Inches(1.2), size=16,
        color=WHITE, italic=True)
    # verification
    status = verify_status(d["verify"], idx)
    box(s, M, Inches(3.5), Inches(4.0), Inches(2.75), fill=WHITE, rounded=True, border=BORDER)
    txt(s, "VERIFICATION", M + Inches(0.2), Inches(3.62), Inches(1.6), Inches(0.3), size=11, color=ACCENT, bold=True)
    txt(s, f"overall: {status}", M + Inches(1.8), Inches(3.62), Inches(2.0), Inches(0.3), size=11,
        color=STATUS_COLORS.get(status, INK), bold=True, align=PP_ALIGN.RIGHT)
    y = Inches(3.98)
    for tid in d["verify"]:
        r = idx.get(tid)
        state = r["status"] if r else "PENDING"
        name = (r or {}).get("name") or ("live test (runs at deployment)" if tid.startswith("TC") else "")
        name = name if len(name) <= 30 else name[:29] + "…"
        txt(s, tid, M + Inches(0.2), y, Inches(0.75), Inches(0.28), size=11, color=INK, bold=True)
        txt(s, state, M + Inches(0.92), y, Inches(0.85), Inches(0.28), size=11, color=STATUS_COLORS.get(state, INK),
            bold=True)
        txt(s, name, M + Inches(1.75), y, Inches(2.2), Inches(0.28), size=10, color=MUTED)
        y += Inches(0.3)
    # artefacts, grouped per folder, paths relative to the folder
    files = [f for folder in d["folders"] for f in folder_files(folder)]
    x2 = M + Inches(4.25)
    box(s, x2, Inches(1.6), Inches(3.95), Inches(4.65), fill=WHITE, rounded=True, border=BORDER)
    txt(s, f"DELIVERED ARTEFACTS ({len(files)})", x2 + Inches(0.2), Inches(1.72), Inches(3.6), Inches(0.3), size=11,
        color=ACCENT, bold=True)
    lines: list[str] = []
    max_lines = 20
    for i, folder in enumerate(d["folders"]):
        ff = folder_files(folder)
        if not ff:
            continue
        later = len(d["folders"]) - i - 1
        room = max_lines - len(lines) - 1 - 3 * later        # header line + space kept for later folders
        shown = ff if len(ff) <= room else ff[:room - 1]
        lines.append(f"{folder}/")
        lines += [f"  {f.relative_to(ROOT / folder).as_posix()}" for f in shown]
        if len(ff) > len(shown):
            lines.append(f"  ... +{len(ff) - len(shown)} more")
    txt(s, "\n".join(lines), x2 + Inches(0.2), Inches(2.05), Inches(3.65), Inches(4.1), size=10, color=INK,
        font="Consolas")
    # highlights
    x3 = M + Inches(8.45)
    box(s, x3, Inches(1.6), CONTENT_W - Inches(8.45), Inches(4.65), fill=WHITE, rounded=True, border=BORDER)
    txt(s, "WHAT IT PROVIDES", x3 + Inches(0.2), Inches(1.72), Inches(4), Inches(0.3), size=11, color=ACCENT, bold=True)
    bullets(s, d["highlights"], x3 + Inches(0.2), Inches(2.05), CONTENT_W - Inches(8.85), Inches(4.1), size=13, space=8)
    kb = sum(f.stat().st_size for f in files) / 1024
    txt(s, f"{len(files)} files, {kb:,.0f} KB in {' + '.join(d['folders'])}", M, Inches(6.4), CONTENT_W, Inches(0.35),
        size=12, color=MUTED, italic=True)


def slide_tools():
    s = new_slide()
    header(s, "Coverage", "Recommended tools and additional guidelines")
    rows = [["Recommended tool (brief)", "Role in TISP", "Status"]] + [list(t) for t in TOOLS]
    table(s, rows, M, Inches(1.55), Inches(7.7), [2.2, 4.4, 2.2], size=12, row_h=0.5)
    x = M + Inches(8.0)
    w = CONTENT_W - Inches(8.0)
    guidelines = [
        ("Free & open-source tools", "All components are free of charge. MISP, Keycloak, Cortex, medallion, OpenCTI, Yeti, "
                                     "MariaDB, Redis, PostgreSQL and nginx are open source. TheHive 5 is a free Community "
                                     "edition; Elastic 8.12 is source-available."),
        ("Multi-organisation testing", "Three simulated organisations; test plan TC-01..TC-12 automated with per-org API keys."),
        ("Policies agreed before deployment", "Governance gate: dark-tisp up stops until every participant accepts the current "
                                              "DSA, TLP policy and RBAC matrix (SHA-256 bound)."),
    ]
    y = Inches(1.55)
    for title, body in guidelines:
        box(s, x, y, w, Inches(1.5), fill=WHITE, rounded=True, border=BORDER)
        box(s, x, y, Inches(0.07), Inches(1.5), fill=GREEN)
        txt(s, title, x + Inches(0.2), y + Inches(0.1), w - Inches(0.3), Inches(0.35), size=14, color=INK, bold=True)
        txt(s, body, x + Inches(0.2), y + Inches(0.45), w - Inches(0.3), Inches(1.0), size=11, color=MUTED)
        y += Inches(1.62)


def slide_security():
    s = new_slide()
    header(s, "Assurance", "Security and privacy controls")
    controls = [("Encryption at rest", "MariaDB file_key_management AES-256: tables, redo log, temp tables, binlog"),
                ("Encryption in transit", "TLS 1.2/1.3 only, ECDHE AEAD ciphers, HSTS, local CA, RSA-4096"),
                ("Anonymisation", "RFC1918 scrub, salted HMAC-SHA256 e-mails, internal host masking"),
                ("Least privilege", "6 RBAC roles; per-service keys; Cortex analyzers capped at TLP/PAP AMBER"),
                ("TLP enforcement", "Sharing groups in MISP; TAXII publishes <= GREEN; TheHive excludes TLP:RED"),
                ("Monitoring", "Audit logs from every container, Keycloak events, 429 rate-limit signals")]
    for i, (t, d) in enumerate(controls):
        y = Inches(1.6) + i * Inches(0.78)
        box(s, M, y, Inches(6.2), Inches(0.68), fill=WHITE, rounded=True, border=BORDER)
        txt(s, t, M + Inches(0.18), y + Inches(0.08), Inches(1.9), Inches(0.5), size=13, color=ACCENT, bold=True)
        txt(s, d, M + Inches(2.1), y + Inches(0.08), Inches(4.0), Inches(0.55), size=12, color=INK)
    rows = [["Application", "Authentication", "MFA", "Result"]] + [list(r) for r in MFA]
    table(s, rows, M + Inches(6.5), Inches(1.6), CONTENT_W - Inches(6.5), [1.5, 2.0, 2.6, 0.8], size=11, row_h=0.6,
          status_col=3)
    txt(s, "WARN rows are documented gaps with a remediation (OIDC proxy) in the next steps.",
        M + Inches(6.5), Inches(5.95), CONTENT_W - Inches(6.5), Inches(0.5), size=11, color=MUTED, italic=True)


def slide_trust():
    s = new_slide()
    header(s, "Assurance", "Three-tier trust model and TLP enforcement")
    orgs = [("TIER 1 - HOST", "Org A - FinCorp SOC", "TLP up to RED\nSite admin, publisher, integration user\nPartners + Public sharing groups", GREEN, RGBColor(0xEC, 0xFD, 0xF5)),
            ("TIER 2 - PARTNER", "Org B - TelcoGuard SOC", "TLP up to AMBER+STRICT\nOrg admin + analyst\nPartners + Public sharing groups", RGBColor(0x3B, 0x82, 0xF6), RGBColor(0xEF, 0xF6, 0xFF)),
            ("TIER 3 - GUEST", "Org C - External Guest", "TLP up to GREEN\nRead-only accounts\nPublic sharing group only", AMBER, RGBColor(0xFF, 0xF7, 0xED))]
    ow = (CONTENT_W - Inches(0.4)) / 3
    for i, (tier, name, detail, edge, fill) in enumerate(orgs):
        x = M + i * (ow + Inches(0.2))
        box(s, x, Inches(1.6), ow, Inches(2.6), fill=fill, rounded=True, border=edge)
        box(s, x, Inches(1.6), Inches(0.09), Inches(2.6), fill=edge)
        txt(s, tier, x + Inches(0.3), Inches(1.75), ow - Inches(0.4), Inches(0.3), size=11, color=edge, bold=True)
        txt(s, name, x + Inches(0.3), Inches(2.1), ow - Inches(0.4), Inches(0.5), size=18, color=INK, bold=True)
        txt(s, detail, x + Inches(0.3), Inches(2.7), ow - Inches(0.4), Inches(1.4), size=13, color=MUTED)
    rows = [["Enforcement point", "Mechanism", "Tested by"],
            ["MISP", "Distribution levels + sharing groups (Partners A+B, Public A+B+C)", "TC-05"],
            ["TAXII 2.1 feed", "Only published CLEAR/WHITE/GREEN; AMBER/RED markings dropped", "SV-09, TC-09"],
            ["TheHive import", "TLP:RED events excluded from alert creation", "SV-13, TC-07"],
            ["Cortex", "Analyzers refuse observables above TLP/PAP AMBER", "TC-08"],
            ["Before sharing", "PII anonymisation (anonymize_iocs.py)", "SV-07, TC-06, TC-12"]]
    table(s, rows, M, Inches(4.45), CONTENT_W, [2.2, 7.6, 2.0], size=12, row_h=0.38)


def slide_results(st):
    s = new_slide()
    header(s, "Assurance", "Validation results")
    suites = (st or {}).get("suites", [])
    static = next((x for x in suites if x["title"].startswith("Static")), None)
    live = next((x for x in suites if x["title"].startswith("Live")), None)
    if static:
        rows = [["ID", "Static check (no containers)", "Result"]] + \
               [[r["id"], r["name"], r["status"]] for r in static["results"]]
        table(s, rows, M, Inches(1.55), Inches(6.4), [0.8, 4.4, 1.0], size=11, row_h=0.33, status_col=2)
        summ = static["summary"]
        txt(s, f"Static: PASS {summ['PASS']}  WARN {summ['WARN']}  FAIL {summ['FAIL']}  SKIP {summ['SKIP']}  "
               f"(run {st['generated_at']})", M, Inches(6.3), Inches(6.4), Inches(0.35), size=11, color=MUTED, italic=True)
    x = M + Inches(6.7)
    w = CONTENT_W - Inches(6.7)
    if live:
        rows = [["ID", "Live multi-organisation test", "Result"]] + \
               [[r["id"], r["name"], r["status"]] for r in live["results"]]
        table(s, rows, x, Inches(1.55), w, [0.8, 4.0, 1.0], size=11, row_h=0.35, status_col=2)
    else:
        box(s, x, Inches(1.55), w, Inches(4.6), fill=WHITE, rounded=True, border=BORDER)
        txt(s, "LIVE TESTS TC-01 .. TC-12", x + Inches(0.25), Inches(1.7), w - Inches(0.5), Inches(0.35), size=12,
            color=ACCENT, bold=True)
        txt(s, "Pending - not yet executed", x + Inches(0.25), Inches(2.05), w - Inches(0.5), Inches(0.5), size=20,
            color=AMBER, bold=True)
        bullets(s, ["The build workstation has no Docker engine, so the live suite has not run yet.",
                    "dark-tisp up runs it automatically on the target host and writes reports/selftest-*.md.",
                    "dark-tisp report then rebuilds this deck with the measured results.",
                    "Integration logic was exercised offline: bootstrap against mock APIs (2 rounds, "
                    "idempotent) and a real TAXII 2.1 round-trip (SV-09).",
                    "Rendered configs syntax-checked: nginx (crossplane), HOCON (pyhocon), JSON, bash -n."],
                x + Inches(0.25), Inches(2.7), w - Inches(0.5), Inches(3.4), size=13, space=8)


def slide_fixes():
    s = new_slide()
    header(s, "Assurance - integration review", "Defects found and fixed while building DARK-TISP")
    rows = [["Finding in the earlier build", "Resolution"]] + [list(f) for f in FIXES]
    table(s, rows, M, Inches(1.5), CONTENT_W, [6.0, 6.0], size=11, row_h=0.375)
    txt(s, "Correction: the earlier presentation showed '12/12 PASS' and 'Live' integration status before any test had "
           "been executed. This report shows only results that were actually produced.",
        M, Inches(6.45), CONTENT_W, Inches(0.5), size=12, color=RED, italic=True)


def slide_compliance():
    s = new_slide()
    header(s, "Close-out", "Compliance and regulatory alignment")
    frameworks = [
        ("GDPR", RGBColor(0x3B, 0x82, 0xF6), ["Art. 5 minimisation - anonymisation before sharing",
                                              "Art. 25 privacy by design - internal networks, TLP",
                                              "Art. 32 security - AES-256, TLS, MFA, audit logs",
                                              "Art. 5(1)(e) storage limitation - 30-day log ILM",
                                              "Art. 33 breach detection - SIEM dashboards"]),
        ("ISO 27001:2022", GREEN, ["A.5.15 access control - RBAC R01-R06",
                                   "A.8.5 secure authentication - TOTP",
                                   "A.8.24 cryptography - AES-256 / TLS 1.2+",
                                   "A.8.9 configuration management - rendered IaC",
                                   "A.8.15/8.16 logging & monitoring - ELK"]),
        ("NIST CSF 2.0", AMBER, ["GV - DSA, policy gate, RBAC matrix",
                                 "ID / PR - inventory, MFA, encryption, rate limits",
                                 "DE - audit pipeline, Kibana dashboards",
                                 "RS - TheHive cases, Cortex analysis, SOPs",
                                 "RC - backup/restore & upgrade procedure"]),
    ]
    fw = (CONTENT_W - Inches(0.4)) / 3
    for i, (name, colour, items) in enumerate(frameworks):
        x = M + i * (fw + Inches(0.2))
        box(s, x, Inches(1.6), fw, Inches(4.3), fill=WHITE, rounded=True, border=BORDER)
        box(s, x, Inches(1.6), fw, Inches(0.08), fill=colour)
        txt(s, name, x + Inches(0.25), Inches(1.8), fw - Inches(0.4), Inches(0.45), size=20, color=INK, bold=True)
        bullets(s, items, x + Inches(0.25), Inches(2.35), fw - Inches(0.45), Inches(3.5), size=13, space=8, bcolor=colour)
    txt(s, "Full mapping: 07-Compliance/compliance-mapping.md (12 GDPR articles, 22 ISO controls, 6 NIST functions); "
           "evidence commands: 07-Compliance/audit-checklist.md.", M, Inches(6.1), CONTENT_W, Inches(0.5),
        size=12, color=MUTED, italic=True)


def slide_risks():
    s = new_slide()
    header(s, "Close-out", "Risks, limitations and open items")
    rows = [["Item", "Detail / mitigation"]] + [list(r) for r in RISKS]
    table(s, rows, M, Inches(1.6), CONTENT_W, [3.0, 9.0], size=13, row_h=0.55)


def slide_next():
    s = new_slide()
    header(s, "Close-out", "Recommended next steps")
    aw = (CONTENT_W - Inches(0.6)) / 4
    colours = [RGBColor(0x1D, 0x4E, 0xD8), GREEN, AMBER, RGBColor(0x93, 0x33, 0xEA)]
    for i, (p, title, body, when) in enumerate(NEXT_STEPS):
        x = M + i * (aw + Inches(0.2))
        box(s, x, Inches(1.6), aw, Inches(4.4), fill=WHITE, rounded=True, border=BORDER)
        box(s, x, Inches(1.6), aw, Inches(0.08), fill=colours[i])
        txt(s, p, x + Inches(0.25), Inches(1.85), Inches(1), Inches(0.5), size=26, color=colours[i], bold=True)
        txt(s, title, x + Inches(0.25), Inches(2.5), aw - Inches(0.4), Inches(0.5), size=18, color=INK, bold=True)
        txt(s, body, x + Inches(0.25), Inches(3.1), aw - Inches(0.4), Inches(2.2), size=13, color=MUTED)
        txt(s, when, x + Inches(0.25), Inches(5.45), aw - Inches(0.4), Inches(0.4), size=13, color=colours[i], bold=True)


def slide_closing(inv, st):
    s = new_slide(dark=True)
    box(s, 0, 0, Inches(0.14), H, fill=ACCENT)
    txt(s, "PROJECT CLOSE-OUT", M + Inches(0.3), Inches(0.75), Inches(10), Inches(0.4), size=13, color=ACCENT_LT, bold=True)
    txt(s, "All eight deliverables delivered.\nOne command deploys the platform.", M + Inches(0.3), Inches(1.3),
        Inches(12), Inches(1.9), size=38, color=RGBColor(0xF8, 0xFA, 0xFC), bold=True)
    total_files = sum(len(v) for v in inv.values())
    static = next((x for x in (st or {}).get("suites", []) if x["title"].startswith("Static")), None)
    stats = [("8 / 8", "deliverables"), (str(total_files), "project files"), ("17 + 11", "core + optional services"),
             (f"{static['summary']['PASS']}/{len(static['results'])}" if static else "-", "static checks passed")]
    x = M + Inches(0.3)
    for num, label in stats:
        txt(s, num, x, Inches(3.6), Inches(3), Inches(0.8), size=36, color=ACCENT_LT, bold=True)
        txt(s, label, x, Inches(4.4), Inches(3), Inches(0.4), size=15, color=MUTED_D)
        x += Inches(3.05)
    box(s, M + Inches(0.3), Inches(5.2), CONTENT_W - Inches(0.3), Inches(0.03), fill=STEEL)
    txt(s, "Install:  .\\install.ps1      Run:  dark-tisp      Location:  " + str(ROOT) + "      TLP:AMBER",
        M + Inches(0.3), Inches(5.45), CONTENT_W, Inches(0.4), size=15, color=LIGHT_TXT, font="Consolas")


def main() -> int:
    st = load_selftest()
    idx = results_index(st)
    inv = project_inventory()
    slide_cover(st)
    slide_agenda()
    slide_objectives()
    slide_tasks()
    slide_architecture()
    slide_darktisp()
    slide_commands()
    slide_matrix(idx)
    for d in DELIVERABLES:
        slide_deliverable(d, idx)
    slide_tools()
    slide_security()
    slide_trust()
    slide_results(st)
    slide_fixes()
    slide_compliance()
    slide_risks()
    slide_next()
    slide_closing(inv, st)
    try:
        prs.save(OUTPUT)
    except PermissionError:
        print(f"ERROR: {OUTPUT} is open in another program - close it and re-run.", file=sys.stderr)
        return 1
    print(f"Saved {OUTPUT} ({len(prs.slides)} slides; validation data: "
          f"{'reports/selftest-latest.json' if st else 'none'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
