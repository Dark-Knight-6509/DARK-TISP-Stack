# DARK-TISP v1.0.0

**One command to install, deploy, configure, test and operate TISP — a
multi-organisation Threat Intelligence Sharing Platform.**

DARK-TISP deploys and wires together MISP, Keycloak (SSO + TOTP), TheHive,
Cortex, the Elastic Stack (Elasticsearch, Logstash, Kibana, Filebeat) and a
TAXII 2.1 server, with optional OpenCTI and Yeti. It generates every secret and
certificate, configures each service through its API, enforces TLP between three
simulated organisations, and validates the result with automated tests.

After installation the whole tool is one command:

```
dark-tisp
```

---

## 1. What is in this package

| Path | Contents |
|------|----------|
| `README.md` | This guide |
| `requirements.txt` | Python packages the tool needs (installed automatically) |
| `install.ps1`, `install.cmd` | One-command installer for Windows |
| `install.sh` | One-command installer for Linux / macOS |
| `dark-tisp.ps1`, `dark-tisp.cmd`, `dark-tisp.sh` | Launchers (used by the `dark-tisp` command) |
| `bin/dark-tisp.cmd` | The `dark-tisp` command registered on your PATH by the installer |
| `DARK-TISP/` | The tool: Python package `darktisp`, TAXII 2.1 server image, offline tests, technical manual |
| `01-Architecture/` | `docker-compose.yml` (the platform stack) and `.env.example` (settings template) |
| `02-Governance/` | Data Sharing Agreement, TLP policy and RBAC matrix — the documents every organisation must accept before deployment |
| `03-Configuration-Guides/` | Service configuration templates (nginx, MariaDB, Keycloak realm, TheHive, Cortex, Logstash) and the IOC anonymiser |
| `04-Automated-Analysis/` | IOC correlation and pattern-detection scripts |
| `05-Integrations/` | Suricata rule exporter |
| `06-Dashboards/` | Filebeat configuration and Kibana dashboards |

The numbered folders hold only what the tool deploys or runs. They keep the
folder names the tool expects, so do not rename or move them.

Nothing secret is shipped. Passwords, keys and certificates are generated on
your machine on first run.

---

## 2. Requirements

### System

| Item | Minimum | Recommended |
|------|---------|-------------|
| Operating system | Windows 10/11 64-bit with WSL 2, Linux (Ubuntu 22.04+), or macOS | Windows 11 / Ubuntu 24.04 |
| Docker | Docker Desktop, or Docker Engine 24+ with Compose v2.20+ | latest |
| Memory available to Docker | 8 GiB (core platform) | 10 GiB core · +6 GiB OpenCTI · +2 GiB Yeti |
| CPU | 4 cores | 8 cores |
| Free disk | 25 GiB | 50 GiB |
| Python | 3.9+ | 3.12+ |
| Internet | Needed for image downloads, OSINT feeds and Cortex analyzers | |

The Windows installer can install Python and Docker Desktop for you.

### Python packages (`requirements.txt`)

| Package | Used for |
|---------|----------|
| `requests >= 2.31` | REST calls to MISP, Keycloak, TheHive, Cortex, Kibana, TAXII |
| `cryptography >= 42.0` | Local certificate authority, RSA-4096 HTTPS certificate |
| `PyYAML >= 6.0` | Docker Compose validation |
| `pymisp >= 2.4.190` | Analysis scripts (correlation, patterns, anonymiser, Suricata export) |
| `python-pptx >= 0.6.23` | PowerPoint report builder (used only inside the full TISP project) |

The launcher creates a private virtual environment (`DARK-TISP/.venv`) and
installs these automatically. You never need to run `pip` yourself.

Optional developer extras (`DARK-TISP/requirements-dev.txt`): `medallion` and
`pyflakes`, for the offline TAXII round-trip test and the mock-API test.

---

## 3. Installation

### Windows — one command

Extract the zip, open PowerShell in the extracted folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

or double-click **`install.cmd`**.

The installer:

1. checks for `winget` and Python 3.9+ (installs Python 3.12 if missing);
2. creates the tool's Python environment and installs `requirements.txt`;
3. registers the **`dark-tisp`** command (adds this package's `bin` folder to your user PATH);
4. checks WSL 2 and Docker Desktop. If Docker Desktop is missing it installs it,
   placing the program **and its images/data on D:** when a D: drive exists, then
   starts it and waits for the engine;
5. runs the pre-flight checks;
6. deploys the platform (`dark-tisp up`).

| Option | Meaning |
|--------|---------|
| `-With opencti,yeti` | Also deploy OpenCTI and/or Yeti (`all` / `none` also accepted) |
| `-Domain tisp.corp.example` | Platform host name (default `tisp.local`) |
| `-NoStart` | Install and register only; deploy later with `dark-tisp` |
| `-SkipPrerequisites` | Only check Python/Docker/WSL, never install them |
| `-Yes` | Unattended (answer yes to every prompt) |
| `-DockerInstallDir`, `-DockerDataRoot` | Locations for a new Docker Desktop installation |
| `-Uninstall` | Remove the `dark-tisp` command from PATH |

Administrator (UAC) prompts appear when WSL 2 or Docker Desktop is installed. If
Windows asks for a reboot or sign-out, do it and run `install.ps1` again — it
resumes where it stopped.

### Linux / macOS — one command

```bash
bash install.sh            # options: --with opencti,yeti  --domain D  --no-start  -y  --uninstall
```

It checks/installs Python 3 + venv and Docker Engine (Linux), sets
`vm.max_map_count=262144` for Elasticsearch, creates the tool environment, links
`~/.local/bin/dark-tisp`, runs the pre-flight checks and deploys the platform.

### Without the installer

If Docker and Python are already installed:

```powershell
.\dark-tisp.ps1          # Windows
./dark-tisp.sh           # Linux / macOS
```

### Check the installation

Open a **new** terminal:

```
dark-tisp version
dark-tisp doctor
```

---

## 4. Usage

### Start everything

```
dark-tisp
```

This is the same as `dark-tisp up`. It runs:

1. Pre-flight checks.
2. Secret generation.
3. The policy-acceptance gate: you are asked once to record that the three organisations accept the sharing policies.
4. Certificate and encryption-key creation.
5. Configuration rendering.
6. Image download and container start.
7. Health checks.
8. Automatic configuration of every service.
9. Validation tests.
10. A summary of URLs and credentials.

The first run takes 20–40 minutes; later runs a few minutes. Re-running is
always safe.

| Service | URL (default domain) |
|---------|----------------------|
| MISP | https://tisp.local/ |
| Keycloak admin | https://tisp.local/auth/admin/ |
| TheHive | https://tisp.local/thehive/ |
| Cortex | https://tisp.local/cortex/ |
| Kibana | https://tisp.local/kibana/ |
| TAXII 2.1 | https://tisp.local/taxii/taxii2/ |
| OpenCTI (optional) | https://tisp.local/opencti/ |
| Yeti (optional) | https://tisp.local:8443/ |

### First login

1. Trust the generated certificate authority:
   ```powershell
   Import-Certificate -FilePath .\01-Architecture\runtime\certs\tisp-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
   ```
   (Linux: copy it to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`.)
2. Make sure `tisp.local` resolves. `dark-tisp up` adds it to the hosts file when
   it has administrator rights; otherwise add `127.0.0.1  tisp.local` yourself.
3. `dark-tisp creds` prints every generated account and password.
4. Enrol TOTP (authenticator app) at the first MISP / Keycloak login.

### Commands

| Command | What it does |
|---------|--------------|
| `dark-tisp` / `dark-tisp up [--with opencti,yeti] [--domain D] [--fetch-feeds] [--quick-tests] [-y]` | Full setup |
| `dark-tisp doctor` | Pre-flight checks |
| `dark-tisp status` | Service health, URLs, completed setup steps |
| `dark-tisp logs [service] [-f]` | Container logs |
| `dark-tisp creds` | Generated credentials |
| `dark-tisp render` | Generate secrets, certificates and configs only (no Docker needed) |
| `dark-tisp bootstrap [--only misp,cortex,...]` | Re-apply service configuration |
| `dark-tisp test [--static \| --live] [--quick]` | Validation suites |
| `dark-tisp analyze correlate \| patterns [-- options]` | IOC correlation / pattern detection |
| `dark-tisp anonymize -- --event-id N [--dry-run]` | Remove personal data before sharing |
| `dark-tisp export suricata [-- --tlp GREEN --days 7]` | Suricata IDS/IPS rules |
| `dark-tisp export stix [--tlp GREEN --days 30]` | STIX 2.1 bundle |
| `dark-tisp taxii sync \| status` | Publish / inspect the TAXII 2.1 feed |
| `dark-tisp feeds [--fetch]` | OSINT feeds into MISP |
| `dark-tisp policy status \| accept \| accept-simulation` | Policy-acceptance records |
| `dark-tisp down [--volumes]` | Stop (optionally delete all data) |
| `dark-tisp reset` | Delete platform data, keep secrets and certificates |
| `dark-tisp version` | Version |

Options after `--` go straight to the analysis scripts. Run
`dark-tisp <command> --help` for details.

### Examples

```
dark-tisp analyze correlate -- --days 30 --output-json
dark-tisp anonymize -- --event-id 42 --dry-run
dark-tisp export suricata -- --tlp GREEN --ssh admin@sensor01
dark-tisp up --with opencti
dark-tisp test --quick
```

Outputs (test reports, rules, STIX bundles) are written to `reports/`.

---

## 5. Testing

```
dark-tisp render          # once, if the platform has never been started
dark-tisp test --static   # 13 configuration checks - no Docker required
dark-tisp test            # + 12 live multi-organisation tests (platform running)
```

The live tests cover platform health, MFA, the three organisations, IOC
submission, TLP enforcement between organisations, anonymisation, MISP→TheHive
sync, Cortex analysis, STIX/TAXII, audit logging, rate limiting and GDPR checks.
Reports: `reports/selftest-<timestamp>.md` and `.json`.

---

## 6. Configuration

Settings are in `01-Architecture/.env`, created on first run from
`.env.example`. Edit a value and run `dark-tisp` again.

| Variable | Purpose |
|----------|---------|
| `DOMAIN` | Platform host name |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Enable these Cortex analyzers (`dark-tisp bootstrap --only cortex`) |
| `TAXII_MAX_TLP` | Highest TLP published to TAXII (`CLEAR` or `GREEN`) |
| `TAXII_SYNC_INTERVAL` | Seconds between MISP → TAXII publications |
| `THEHIVE_MISP_INTERVAL` | How often TheHive imports MISP events |
| `MISP_CORE_TAG`, `OPENCTI_TAG`, `YETI_TAG` | Image versions |

---

## 7. Troubleshooting

| Problem | Solution |
|---------|----------|
| `dark-tisp` not recognised | Open a new terminal, or run `.\dark-tisp.ps1` from the package folder |
| Docker FAIL in `doctor` | Install / start Docker Desktop and wait for *Engine running* |
| Docker memory WARN | Docker Desktop → Settings → Resources → 10 GiB+ |
| Docker disk WARN | Move Docker Desktop's disk image to a drive with space (Settings → Resources → Advanced) |
| Ports 80/443/8443 in use | Stop the program using them |
| Image pull fails (`toomanyrequests`) | `docker login`, then `dark-tisp` again |
| MISP slow to become healthy | First start builds the database (10–15 min): `dark-tisp logs misp -f` |
| Certificate warning | Trust `tisp-ca.crt` (section 4) |
| A live test fails | Read `reports/selftest-latest.md` and `dark-tisp logs <service>`, then `dark-tisp test --live` |

Technical manual: `DARK-TISP/README.md`.

---

## 8. Uninstall

```
dark-tisp down --volumes      # remove containers and all data
.\install.ps1 -Uninstall      # remove the dark-tisp command (Linux: bash install.sh --uninstall)
```

Then delete the package folder. Docker Desktop and Python remain installed.

---

## 9. Security notes

* `01-Architecture/.env` and `01-Architecture/runtime/` hold all secrets after
  the first run. They are created owner-only; never share or commit them.
* Back up `.env` together with `runtime/mariadb/keyfile.enc` — the MISP database
  cannot be decrypted without the key file.
* Only the HTTPS gateway (ports 80, 443, 8443) is exposed. Databases and
  Elasticsearch stay on internal Docker networks.
* For production, use a real certificate and DNS name, pin image versions, and
  put Kibana and Cortex behind an OIDC proxy (they have no built-in MFA).
