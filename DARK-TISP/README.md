# DARK-TISP — one-command deployment, integration and validation for TISP

**Document reference:** TISP-09-01 · **Version:** 1.0.0 · **Applies to:** Platform Admin (R01), DevSecOps

DARK-TISP turns the TISP deliverable set (folders `01`–`08`) into a working,
multi-organisation Threat Intelligence Sharing Platform with a single command. It
integrates every component — MISP, Keycloak, TheHive, Cortex, the Elastic stack,
a TAXII 2.1 server and, optionally, OpenCTI and Yeti — and the project's own
analysis tools (anonymiser, IOC correlation, pattern detection, Suricata export).

---

## 1. Quick start

> End-user installation and usage instructions are in the project's main
> [README](../README.md). This document is the technical reference.

**Install once** (checks/installs Python and Docker Desktop, registers the
`dark-tisp` command, deploys the platform):

| Host | Command |
|------|---------|
| Windows | `powershell -ExecutionPolicy Bypass -File D:\CLAUDE\tisp-complete\install.ps1` (or double-click `install.cmd`) |
| Linux / macOS | `bash install.sh` |

**Then, from any new terminal:** `dark-tisp` (no arguments = `dark-tisp up`, the
complete setup). Without installing the command, the launchers in
`tisp-complete\` work the same way: `.\dark-tisp.ps1`, `dark-tisp.cmd`,
`./dark-tisp.sh`. Add the optional tools with `dark-tisp up --with opencti,yeti`.

**Prerequisites**

* Docker Desktop (Windows/macOS) or Docker Engine + Compose v2.20+ (Linux)
* Python 3.9+ (the launcher creates its own virtual environment in `DARK-TISP\.venv`)
* Docker memory: 10 GiB recommended for the core stack (8 GiB minimum),
  +6 GiB for OpenCTI, +2 GiB for Yeti; 4+ vCPU; ~25 GiB free disk for images
* Windows: Docker Desktop stores images on `C:` by default. If `C:` is short of
  space, move the disk image first (*Settings → Resources → Advanced → Disk image
  location*). `dark-tisp doctor` warns about this.

---

## 2. What `dark-tisp up` does

| # | Stage | Details |
|---|-------|---------|
| 1 | Pre-flight | Python packages, Docker CLI/daemon, Compose ≥ 2.20, memory/CPU/disk budget, ports 80/443/8443, `vm.max_map_count` (Linux) |
| 2 | Secrets | `.env` created from `.env.example`; every `__GENERATE__` value replaced with a CSPRNG secret (Keycloak/MISP password policy compliant); owner-only file permissions; JVM heaps tuned to Docker memory |
| 3 | Governance gate | Deployment proceeds only when all three organisations have accepted the current Data Sharing Agreement, TLP policy and RBAC matrix (acceptance bound to the documents' SHA-256) |
| 4 | PKI & keys | Local root CA + RSA-4096 gateway certificate (SAN: domain, localhost, 127.0.0.1, ::1); MariaDB AES-256 `file_key_management` key file |
| 5 | Render | Gateway, TheHive, Cortex, Keycloak realm (real client secrets and one-time seed passwords) and TAXII configs written to `01-Architecture\runtime\conf\` |
| 6 | Images | `docker compose pull` + build of the TAXII image |
| 7 | Start | `docker compose up -d` (core stack + selected profiles) |
| 8 | Health | Tiered waits (data → identity/analytics → CTI core → collaboration/exchange); fails fast with log tails if a container stops |
| 9 | Bootstrap | Elasticsearch (service password, ILM, template, roles) · Kibana (dashboards) · MISP (3 orgs, users, least-privilege keys, sharing groups, TOTP-required and logging settings, taxonomies, OSINT feeds) · Cortex (migrate, superadmin, org, connector key, analyzers) · TheHive (admin rotation, orgs, users, key) · TAXII (collection check, first sync) · OpenCTI / Yeti (if enabled) |
| 10 | Validate | Static validation SV-01…SV-13 + live multi-organisation tests TC-01…TC-12, report in `reports\` |
| 11 | Summary | URLs, credentials file, CA to trust, test results |

Every stage is idempotent: re-running `up` resumes and repairs, never duplicates.

---

## 3. Command reference

| Command | Purpose |
|---------|---------|
| `up [--with opencti,yeti] [--domain D] [--fetch-feeds] [--quick-tests] [--skip-tests] [--skip-pull] [-y]` | Full setup (default command) |
| `doctor [--with …]` | Pre-flight checks only |
| `render [--domain D]` | Generate secrets, certificates and configs without Docker |
| `status` | Container health, URLs and completed bootstrap steps |
| `logs [service] [-f] [--tail N]` | Container logs |
| `creds` | Print generated credentials (`runtime\credentials.txt`) |
| `bootstrap [--only misp,cortex,…]` | Re-run post-deployment configuration |
| `test [--static \| --live] [--quick] [--keep]` | Validation suites; results in `reports\selftest-*.md/json` |
| `analyze correlate [-- --days 30 --output-json]` | IOC correlation & confidence scoring (`04-Automated-Analysis\ioc_correlation.py`) |
| `analyze patterns [-- --days 60]` | Activity spikes, infrastructure clusters, campaigns (`pattern_detection.py`) |
| `anonymize -- --event-id 42 [--dry-run]` | PII anonymisation before sharing (`03-Configuration-Guides\anonymize_iocs.py`) |
| `export suricata [-- --tlp GREEN --days 7]` | Suricata 7 rules for IDS/IPS (`05-Integrations\export_suricata_rules.py`) |
| `export stix [--tlp GREEN] [--days 30]` | STIX 2.1 bundle of published, shareable intelligence |
| `taxii sync` / `taxii status` | Push MISP → TAXII now / count published STIX objects |
| `feeds [--fetch]` | Register / download the OSINT feeds |
| `policy status \| accept --org O --signatory S \| accept-simulation` | Governance gate records |
| `report [--live]` | Re-validate and rebuild `TISP-Final-Project-Report.pptx` |
| `down [--volumes]` | Stop the platform (optionally delete data) |
| `reset` | Remove containers + data volumes and clear bootstrap state |

---

## 4. Integration architecture

```
               HTTPS 443 / 8443 (TLS 1.2/1.3, HSTS, rate limits)
                                  |
                         +------- nginx -------+   tisp-proxy (only routable network)
                         |   |   |   |   |     |
           MISP <--------+   |   |   |   |     +--> /taxii  (GET only) --> medallion TAXII 2.1
           Keycloak /auth <--+   |   |   |                                      ^
           TheHive /thehive <----+   |   |                                      | taxii-sync (TLP <= GREEN)
           Cortex /cortex <----------+   |                                      |
           Kibana /kibana <--------------+                                     MISP
           OpenCTI /opencti, Yeti :8443 (optional profiles)

  tisp-app (internal)     TheHive <-> MISP (alerts, export) · TheHive -> Cortex (analysis)
                          OpenCTI connector <- MISP · taxii-sync <- MISP
  tisp-data (internal)    MariaDB (AES-256) · Redis · PostgreSQL · OpenCTI/Yeti stores
  tisp-elastic (internal) Filebeat -> Logstash -> Elasticsearch 8 -> Kibana
  tisp-cortex (internal)  Cortex -> Elasticsearch 7.17 (Cortex 3.x is ES-7 only)
```

Key integration decisions:

* **TAXII 2.1** — MISP does not ship a TAXII server. DARK-TISP deploys the OASIS
  reference server *medallion* and a publisher (`darktisp/taxii_sync.py`) that
  exports published MISP events tagged `tlp:clear/white/green` as STIX 2.1. AMBER
  and RED are never published, even if misconfigured (enforced twice: MISP query
  and STIX marking filter). External clients can only read (`limit_except GET HEAD`).
* **Least privilege** — services use a dedicated Org A "User" key
  (`MISP_INTEGRATION_KEY`), not the site-admin key. Self-tests use per-org keys so
  TLP enforcement is tested from each organisation's point of view.
* **MFA** — Keycloak realm flow `tisp-browser` makes TOTP REQUIRED (TheHive SSO);
  MISP enforces its native TOTP (`Security.otp_required`); password grants are
  disabled on every client so MFA cannot be bypassed via the API.
* **Cortex** — runs on a dedicated Elasticsearch 7.17 reachable only on
  `tisp-cortex`; analyzers are capped at TLP/PAP AMBER.

---

## 5. Files generated at runtime (never commit)

| Path | Content |
|------|---------|
| `01-Architecture\.env` | All secrets and API keys |
| `01-Architecture\runtime\certs\` | `tisp.crt` (leaf + CA chain), `tisp.key`, `tisp-ca.crt` |
| `01-Architecture\runtime\ca\tisp-ca.key` | CA private key (not mounted into any container) |
| `01-Architecture\runtime\mariadb\keyfile.enc` | AES-256 data-at-rest keys |
| `01-Architecture\runtime\conf\` | Rendered service configs |
| `01-Architecture\runtime\credentials.txt` | Human-readable credentials |
| `02-Governance\policy-acceptance.json` | Policy acceptance records |
| `reports\` | Self-test reports, STIX bundles, Suricata rules, analysis output |

**Back up `.env` and `runtime\mariadb\keyfile.enc` together** — the database
cannot be decrypted without the key file.

---

## 6. Troubleshooting

| Symptom | Action |
|---------|--------|
| `doctor`: Docker memory WARN/FAIL | Raise memory in Docker Desktop → Settings → Resources (or use fewer profiles) |
| `doctor`: Docker disk WARN on Windows | Move the Docker Desktop disk image to D: before pulling |
| MISP stays `starting` for >15 min | `dark-tisp logs misp` — first boot initialises the schema; slow disks take longer |
| Elasticsearch exits on Linux | `sudo sysctl -w vm.max_map_count=262144` |
| `Cortex analyzer catalogue unavailable` | Cortex needs Internet access to download the analyzer catalogue; re-run `dark-tisp bootstrap --only cortex` once online |
| Browser certificate warning | Import `runtime\certs\tisp-ca.crt` into the OS/browser trust store |
| `tisp.local` does not resolve | Run the launcher once elevated, or add `127.0.0.1 tisp.local` to the hosts file |
| Live test TC-07 fails | The MISP→TheHive connector polls every `THEHIVE_MISP_INTERVAL`; re-run `dark-tisp test --live` |

---

## 7. Development checks (no Docker required)

```powershell
.\dark-tisp.ps1 render            # secrets, PKI, rendered configs
.\dark-tisp.ps1 test --static     # SV-01..SV-13, incl. a real TAXII 2.1 round-trip
DARK-TISP\.venv\Scripts\python.exe DARK-TISP\tests\test_bootstrap_mock.py   # bootstrap logic vs mock APIs
```
