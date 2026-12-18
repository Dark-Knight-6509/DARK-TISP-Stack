# TISP — Threat Intelligence Sharing Platform (with DARK-TISP)

TISP is a multi-organisation cyber-threat-intelligence sharing platform built from
open-source tools — **MISP, Keycloak, TheHive, Cortex, the Elastic Stack and a
TAXII 2.1 server**, with optional **OpenCTI** and **Yeti** — secured with SSO + TOTP,
AES-256 encryption at rest, TLS 1.2/1.3, RBAC, TLP enforcement and PII anonymisation.

**DARK-TISP** is the tool that installs, configures, tests and operates the whole
platform. You only ever need one command: **`dark-tisp`**.

---

## Contents

1. [Quick start — one command](#1-quick-start--one-command)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Running the platform](#4-running-the-platform)
5. [First login](#5-first-login)
6. [Command reference](#6-command-reference)
7. [Everyday tasks](#7-everyday-tasks)
8. [Testing and reports](#8-testing-and-reports)
9. [Configuration](#9-configuration)
10. [Troubleshooting](#10-troubleshooting)
11. [Stopping, resetting and uninstalling](#11-stopping-resetting-and-uninstalling)
12. [Project layout](#12-project-layout)
13. [Security notes](#13-security-notes)

---

## 1. Quick start — one command

**Windows** — open PowerShell and run:

```powershell
powershell -ExecutionPolicy Bypass -File D:\CLAUDE\tisp-complete\install.ps1
```

(or double-click **`install.cmd`** in the project folder)

**Linux / macOS:**

```bash
bash install.sh
```

That single command checks and installs what is missing, registers the
`dark-tisp` command, and deploys the complete platform. From then on, open any
new terminal and run:

```
dark-tisp
```

`dark-tisp` with no arguments (re)starts and verifies the whole platform. Every
step is safe to repeat.

---

## 2. Requirements

| Item | Minimum | Recommended |
|------|---------|-------------|
| Operating system | Windows 10/11 (64-bit) with WSL 2, or Linux (Ubuntu 22.04+), or macOS | Windows 11 / Ubuntu 24.04 |
| Docker | Docker Desktop (Windows/macOS) or Docker Engine 24+ with Compose v2.20+ | latest |
| Memory available to Docker | 8 GiB (core platform) | 10 GiB core · +6 GiB OpenCTI · +2 GiB Yeti |
| CPU | 4 cores | 8 cores |
| Free disk | 25 GiB for images and data | 50 GiB |
| Python | 3.9 or newer | 3.12+ |
| Internet | Needed for image downloads, OSINT feeds and Cortex analyzers | |

> **Windows disk space:** Docker Desktop normally keeps all images on drive C:.
> The installer puts Docker Desktop **and its data on D:** when it installs it
> (`D:\DockerDesktop\`). If Docker Desktop is already installed on C: and C: is
> nearly full, move its data first: *Docker Desktop → Settings → Resources →
> Advanced → Disk image location*.

---

## 3. Installation

### 3.1 Automatic installation (recommended)

#### Windows

```powershell
cd D:\CLAUDE\tisp-complete
.\install.ps1
```

What `install.ps1` does, in order:

| Step | Action |
|------|--------|
| 1 | Checks for `winget` (Windows package manager) |
| 2 | Finds Python 3.9+; if missing, installs Python 3.12 to `D:\Python312` with winget |
| 3 | Creates the DARK-TISP Python environment (`DARK-TISP\.venv`) and installs its packages |
| 4 | Registers the **`dark-tisp`** command (adds `D:\CLAUDE\tisp-complete\bin` to your user PATH) |
| 5 | Checks WSL 2 and Docker Desktop; if Docker Desktop is missing, installs it with winget to `D:\DockerDesktop\app` with images/volumes in `D:\DockerDesktop\data`, then starts it and waits for the engine |
| 6 | Runs the pre-flight checks (`dark-tisp doctor`) |
| 7 | Deploys the platform (`dark-tisp up`) |

Installer options:

| Option | Meaning |
|--------|---------|
| `-With opencti,yeti` | Also deploy OpenCTI and/or Yeti (`all`, `none` also accepted) |
| `-Domain tisp.corp.example` | Platform host name (default `tisp.local`) |
| `-NoStart` | Install and register only; deploy later with `dark-tisp` |
| `-SkipPrerequisites` | Never install Python/Docker/WSL — only check them |
| `-Yes` | Answer yes to all prompts (unattended) |
| `-DockerInstallDir`, `-DockerDataRoot` | Where a *new* Docker Desktop installation goes (defaults on D:) |
| `-Uninstall` | Remove the `dark-tisp` command from PATH |

Notes:

* Installing WSL 2 or Docker Desktop shows a Windows administrator (UAC) prompt.
  If Windows asks you to reboot or sign out, do so and run `.\install.ps1` again —
  it continues where it stopped.
* The first time Docker Desktop starts it may show a welcome screen; accept it.

#### Linux / macOS

```bash
cd tisp-complete
bash install.sh                       # options: --with opencti,yeti  --domain D  --no-start  -y
```

`install.sh` checks/installs Python 3 + venv (apt), Docker Engine (official
script, Linux only), sets `vm.max_map_count=262144` for Elasticsearch, creates the
toolkit environment, links `~/.local/bin/dark-tisp`, runs the pre-flight checks
and deploys the platform. After installing Docker it asks you to log out and in
again (docker group) and re-run.

### 3.2 Manual installation (Windows)

Use this if you prefer to install the prerequisites yourself.

1. **WSL 2** (administrator PowerShell, then reboot):
   ```powershell
   wsl --install --no-distribution
   ```
2. **Docker Desktop** with program files and data on D: (administrator PowerShell):
   ```powershell
   winget install --exact --id Docker.DockerDesktop --override "install --quiet --accept-license --backend=wsl-2 --installation-dir=D:\DockerDesktop\app --wsl-default-data-root=D:\DockerDesktop\data"
   ```
   Start Docker Desktop and give it at least 10 GiB memory
   (*Settings → Resources*).
3. **Python 3.9+** from https://www.python.org/downloads/ (tick *Add python.exe to PATH*).
4. **Register the command and deploy:**
   ```powershell
   cd D:\CLAUDE\tisp-complete
   .\install.ps1 -SkipPrerequisites
   ```
   Or run the launcher without registering a command: `.\dark-tisp.ps1`

### 3.3 Verify the installation

Open a **new** terminal:

```powershell
dark-tisp version     # DARK-TISP 1.0.0
dark-tisp doctor      # every line should be PASS (WARN is advisory)
```

---

## 4. Running the platform

```powershell
dark-tisp                    # same as: dark-tisp up
dark-tisp up --with opencti  # include OpenCTI
```

What happens (first run 20–40 minutes, mainly image downloads and MISP's first
database initialisation; later runs take a few minutes):

1. **Pre-flight** — Docker, memory, disk, ports 80/443/8443.
2. **Secrets** — ~40 random passwords/keys written to `01-Architecture\.env`.
3. **Policy gate** — you are asked once to record that all three organisations
   accept the Data Sharing Agreement, TLP policy and RBAC matrix (required by the
   project brief before deployment). Answer **Y**.
4. **Certificates and keys** — a local certificate authority, the HTTPS
   certificate and the database encryption key.
5. **Configuration** — service configs generated for your domain.
6. **Deploy** — images pulled, containers started, health checked.
7. **Bootstrap** — every service configured automatically through its API
   (organisations, users, API keys, sharing groups, dashboards, analyzers, TAXII feed).
8. **Validation** — 13 configuration checks and 12 live multi-organisation tests.
9. **Summary** — URLs, where the credentials are, test results.

Service addresses (default domain):

| Service | URL |
|---------|-----|
| MISP (threat-intelligence sharing) | https://tisp.local/ |
| Keycloak (single sign-on admin) | https://tisp.local/auth/admin/ |
| TheHive (case management) | https://tisp.local/thehive/ |
| Cortex (automated analysis) | https://tisp.local/cortex/ |
| Kibana (dashboards) | https://tisp.local/kibana/ |
| TAXII 2.1 feed | https://tisp.local/taxii/taxii2/ |
| OpenCTI (optional) | https://tisp.local/opencti/ |
| Yeti (optional) | https://tisp.local:8443/ |

---

## 5. First login

1. **Trust the local certificate authority** so browsers accept HTTPS:
   ```powershell
   Import-Certificate -FilePath D:\CLAUDE\tisp-complete\01-Architecture\runtime\certs\tisp-ca.crt -CertStoreLocation Cert:\CurrentUser\Root
   ```
   (Linux: copy `tisp-ca.crt` to `/usr/local/share/ca-certificates/` and run
   `sudo update-ca-certificates`. Firefox: *Settings → Certificates → Import*.)
2. **Host name** — `dark-tisp up` adds `127.0.0.1  tisp.local` to the hosts file
   when it runs as administrator. Otherwise add it once from an administrator
   PowerShell:
   ```powershell
   Add-Content -Path C:\Windows\System32\drivers\etc\hosts -Value "127.0.0.1  tisp.local"
   ```
3. **Credentials:**
   ```powershell
   dark-tisp creds
   ```
4. **MFA** — MISP and the Keycloak single-sign-on login require a TOTP code. At the
   first login scan the QR code with an authenticator app (Microsoft
   Authenticator, Google Authenticator, FreeOTP). Keycloak seed users must also
   change their one-time password.

Simulated organisations and accounts:

| Organisation | Accounts | Access |
|--------------|----------|--------|
| Org A — FinCorp SOC (Tier 1, host) | `admin@tisp.local`, `analyst-a1@fincorp.example` | up to TLP:RED |
| Org B — TelcoGuard SOC (Tier 2, partner) | `admin-b@telcoguard.example`, `analyst-b@telcoguard.example` | up to TLP:AMBER+STRICT |
| Org C — External Guest (Tier 3) | `admin-c@extguest.example`, `analyst-c@extguest.example` | read-only, up to TLP:GREEN |

---

## 6. Command reference

Run `dark-tisp <command> --help` for every option.

| Command | What it does |
|---------|--------------|
| `dark-tisp` / `dark-tisp up` | Full setup: pre-flight, secrets, certificates, deploy, configure, test |
| `dark-tisp up --with opencti,yeti` | Include the optional tools (`all`, `none`) |
| `dark-tisp up --domain <name>` | Use another host name |
| `dark-tisp up --fetch-feeds` | Also download the OSINT feeds into MISP |
| `dark-tisp up --quick-tests` / `--skip-tests` | Faster validation / no validation |
| `dark-tisp up -y` | No prompts |
| `dark-tisp doctor` | Pre-flight checks only |
| `dark-tisp status` | Health of every service, URLs, completed setup steps |
| `dark-tisp logs [service] [-f] [--tail N]` | Show / follow container logs (e.g. `dark-tisp logs misp -f`) |
| `dark-tisp creds` | Print all generated credentials |
| `dark-tisp render` | Generate secrets, certificates and configs without starting anything |
| `dark-tisp bootstrap [--only misp,cortex,…]` | Re-apply service configuration |
| `dark-tisp test [--static \| --live] [--quick] [--keep]` | Run the validation suites |
| `dark-tisp analyze correlate` | IOC correlation and confidence scoring |
| `dark-tisp analyze patterns` | Activity spikes, infrastructure clusters, campaigns |
| `dark-tisp anonymize -- <options>` | Remove personal data from MISP events before sharing |
| `dark-tisp export suricata` | Suricata IDS/IPS rules from shared indicators |
| `dark-tisp export stix` | STIX 2.1 bundle of shareable intelligence |
| `dark-tisp taxii sync` / `taxii status` | Publish to / inspect the TAXII 2.1 feed |
| `dark-tisp feeds [--fetch]` | Register / download OSINT feeds |
| `dark-tisp policy status \| accept \| accept-simulation` | Data-sharing policy acceptance records |
| `dark-tisp report [--live]` | Re-validate and rebuild `TISP-Final-Project-Report.pptx` |
| `dark-tisp down [--volumes]` | Stop the platform (optionally delete all data) |
| `dark-tisp reset` | Delete containers and data, keep secrets/certificates |
| `dark-tisp version` | Show the version |

Options after `--` are passed straight to the analysis scripts.

---

## 7. Everyday tasks

### Check that everything is running
```powershell
dark-tisp status
```

### Analyse intelligence
```powershell
dark-tisp analyze correlate -- --days 30 --min-score 0.3 --output-json
dark-tisp analyze patterns  -- --days 60 --z-threshold 2.5
```

### Anonymise an event before sharing it
```powershell
dark-tisp anonymize -- --event-id 42 --dry-run     # preview
dark-tisp anonymize -- --event-id 42               # apply
dark-tisp anonymize -- --all-unpublished           # every unpublished event
```
Private IPs are scrubbed, e-mail addresses become salted HMAC-SHA256 hashes and
internal host names are masked.

### Feed your IDS / SIEM / partners
```powershell
dark-tisp export suricata -- --tlp GREEN --days 7              # -> reports\tisp-suricata-*.rules
dark-tisp export suricata -- --tlp GREEN --ssh admin@sensor01  # push to a Suricata sensor
dark-tisp export stix --tlp GREEN --days 30                    # -> reports\tisp-stix21-*.json
dark-tisp taxii sync                                           # publish to the TAXII feed now
dark-tisp taxii status                                         # count published objects
```
External tools (Microsoft Sentinel, Splunk, OpenCTI, …) subscribe to
`https://tisp.local/taxii/taxii2/` with the TAXII reader account from
`dark-tisp creds`. Only TLP:CLEAR/GREEN intelligence is ever published there.

### Load OSINT feeds
```powershell
dark-tisp feeds --fetch      # CIRCL, Botvrij, URLhaus, Feodo Tracker
```

### Add optional tools later
```powershell
dark-tisp up --with opencti        # graph correlation (fed by MISP)
dark-tisp up --with yeti           # Yeti repository on https://tisp.local:8443/
dark-tisp up --with none           # back to the core platform
```

### Read the user guides
Analyst procedures are in `08-User-Guides\`: IOC submission, search and TLP
tagging, and TheHive collaboration.

---

## 8. Testing and reports

```powershell
dark-tisp test --static    # 13 configuration checks - works without Docker
dark-tisp test             # + 12 live multi-organisation tests (platform running)
dark-tisp test --quick     # skips the slow TheHive alert-sync test
dark-tisp report --live    # tests, then rebuilds the PPTX report with the results
```

| Output | Location |
|--------|----------|
| Test reports (Markdown + JSON) | `reports\selftest-<timestamp>.md/.json`, latest copy `reports\selftest-latest.json` |
| Final project report | `TISP-Final-Project-Report.pptx` |
| Exports (STIX, Suricata) | `reports\` |

The live tests (TC-01…TC-12) cover platform health, MFA, the three organisations,
IOC submission, TLP enforcement between organisations, anonymisation, MISP→TheHive
sync, Cortex analysis, STIX/TAXII, audit logging, rate limiting and GDPR checks.
Details: `08-User-Guides\multiorg-simulation-test-plan.md`.

---

## 9. Configuration

Settings live in `01-Architecture\.env` (created on first run). Change a value,
then run `dark-tisp` again.

| Variable | Purpose |
|----------|---------|
| `DOMAIN` | Platform host name (or use `dark-tisp up --domain`) |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Enable these Cortex analyzers (then `dark-tisp bootstrap --only cortex`) |
| `TAXII_MAX_TLP` | Highest TLP published on the TAXII feed (`CLEAR` or `GREEN`) |
| `TAXII_SYNC_INTERVAL` | Seconds between MISP → TAXII publications (default 900) |
| `THEHIVE_MISP_INTERVAL` | How often TheHive imports MISP events (default `5 minutes`) |
| `ES_HEAP`, `THEHIVE_HEAP`, … | Memory sizes (set automatically from Docker memory) |
| `MISP_CORE_TAG`, `OPENCTI_TAG`, `YETI_TAG` | Image versions (pin them for production) |

Do not edit the generated files in `01-Architecture\runtime\` — they are
recreated from the templates in `03-Configuration-Guides\`.

---

## 10. Troubleshooting

| Problem | Solution |
|---------|----------|
| `dark-tisp` is not recognised | Open a **new** terminal (PATH is read at start-up), or run `D:\CLAUDE\tisp-complete\dark-tisp.ps1` |
| `doctor`: Docker CLI / daemon FAIL | Install or start Docker Desktop; wait until it shows *Engine running* |
| `doctor`: Docker memory WARN/FAIL | Docker Desktop → Settings → Resources → raise memory to 10 GiB+ |
| `doctor`: Docker disk WARN | Move the Docker Desktop disk image to D: (Settings → Resources → Advanced) |
| `doctor`: ports in use | Stop the program using port 80/443/8443 (IIS, Skype, another web server) |
| Image download fails (`toomanyrequests`) | Run `docker login`, then `dark-tisp` again |
| MISP stays *starting* for a long time | First start creates the database (10–15 min); watch with `dark-tisp logs misp -f` |
| Browser certificate warning | Trust `tisp-ca.crt` (section 5) |
| `tisp.local` does not open | Add the hosts entry (section 5) |
| Cortex has no analyzers | Cortex downloads its catalogue from the Internet; run `dark-tisp bootstrap --only cortex` when online |
| A live test fails | Read `reports\selftest-latest.md`, check `dark-tisp logs <service>`, re-run `dark-tisp test --live` |
| Anything else | `dark-tisp status`, then `dark-tisp logs <service>`; re-running `dark-tisp` repairs most problems |

On Linux, Elasticsearch needs `vm.max_map_count=262144` (`install.sh` sets it).

---

## 11. Stopping, resetting and uninstalling

```powershell
dark-tisp down              # stop everything, keep the data
dark-tisp                   # start again
dark-tisp reset             # delete all platform data; secrets and certificates are kept
dark-tisp down --volumes    # stop and delete all data
.\install.ps1 -Uninstall    # remove the dark-tisp command from PATH  (Linux: bash install.sh --uninstall)
```

To remove everything, run `dark-tisp down --volumes`, uninstall the command, then
delete the `tisp-complete` folder. Docker Desktop and Python stay installed.

---

## 12. Project layout

```
tisp-complete\
├── README.md                  this guide
├── install.ps1 / install.cmd  one-command installer (Windows)
├── install.sh                 one-command installer (Linux/macOS)
├── dark-tisp.ps1 / .cmd / .sh launchers (used by the 'dark-tisp' command)
├── bin\dark-tisp.cmd          the registered 'dark-tisp' command
├── DARK-TISP\                 the tool (Python package, TAXII image, report builder, tests)
├── 01-Architecture\           Docker Compose stack, diagrams, deployment guide
├── 02-Governance\             Data Sharing Agreement, TLP & trust model, RBAC matrix
├── 03-Configuration-Guides\   nginx, MariaDB, Keycloak, TheHive, Cortex, Logstash, anonymiser
├── 04-Automated-Analysis\     OSINT feeds, YARA, IOC correlation, pattern detection
├── 05-Integrations\           STIX/TAXII, TheHive, ELK/SIEM, Suricata export
├── 06-Dashboards\             Filebeat, Kibana dashboards, executive report template
├── 07-Compliance\             GDPR / ISO 27001 / NIST CSF mapping, audit checklist
├── 08-User-Guides\            analyst SOPs, multi-organisation test plan
├── reports\                   test results and exports (created on use)
└── TISP-Final-Project-Report.pptx
```

Technical details of the tool: `DARK-TISP\README.md`. Deployment details and
production hardening: `01-Architecture\deployment-guide.md`.

**Standalone tool package.** To share DARK-TISP on its own (tool, requirements,
README and the runtime files it deploys, with no project documentation and no
secrets):

```powershell
D:\CLAUDE\tisp-complete\DARK-TISP\.venv\Scripts\python.exe D:\CLAUDE\tisp-complete\DARK-TISP\packaging\build_package.py
# -> D:\CLAUDE\DARK-TISP-release\DARK-TISP-v1.0.0.zip
```

---

## 13. Security notes

* `01-Architecture\.env` and `01-Architecture\runtime\` contain every secret and
  key. They are readable only by your account and must never be committed or
  shared (`.gitignore` excludes them).
* **Back up `.env` and `runtime\mariadb\keyfile.enc` together** — the MISP database
  cannot be decrypted without the key file.
* Only the HTTPS gateway (ports 80, 443, 8443) is exposed; databases and
  Elasticsearch run on internal networks only.
* For production: use a real certificate and DNS name, pin image versions, and
  put Kibana and Cortex behind an OIDC proxy (they have no built-in MFA). See
  `01-Architecture\deployment-guide.md`, section 9.
