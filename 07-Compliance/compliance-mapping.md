# TISP Compliance Mapping

**Document Reference:** TISP-07-01  
**Frameworks:** GDPR (EU 2016/679), ISO/IEC 27001:2022, NIST CSF 2.0

---

## 1. GDPR Compliance Mapping

| GDPR Article | Requirement | TISP Control | Implementation Location |
|-------------|-------------|-------------|------------------------|
| Art. 5(1)(a) | Lawfulness, fairness, transparency | Data Sharing Agreement defines lawful basis; audit logs record all access | DSA §3; Logstash audit pipeline |
| Art. 5(1)(b) | Purpose limitation | DSA restricts use to defensive CTI sharing only; prohibited-use list enforced | DSA §7; Keycloak RBAC groups |
| Art. 5(1)(c) | Data minimisation | IOC anonymisation script removes PII (email hashing, internal IP masking) before submission | `anonymize_iocs.py` |
| Art. 5(1)(d) | Accuracy | 48-hour false positive reporting obligation; Admiralty Scale quality scoring | TLP/Trust Policy §5; `ioc_correlation.py` |
| Art. 5(1)(e) | Storage limitation | 24-month IOC retention; 30-day audit log retention (Elasticsearch ILM policy) | DSA §8; `tisp-30d-policy` ILM |
| Art. 5(1)(f) | Integrity and confidentiality | TLS 1.3 in transit; MariaDB AES-256 at rest; Keycloak MFA enforced | `nginx.conf`; MariaDB keyfile; `realm-tisp.json` |
| Art. 25 | Data protection by design | RBAC defaults to minimum privilege; R06=Read-Only for guest users | `realm-tisp.json`; RBAC matrix |
| Art. 32 | Security of processing | MFA (TOTP), rate limiting, encrypted storage, TLS, audit logging, HSTS | Multiple config files |
| Art. 33 | Breach notification | Incident notification template (Annex C of DSA); 72h reporting obligation | DSA Annex C |
| Art. 35 | DPIA | Required before onboarding new data categories; triggered by DSA amendment | DSA §3.2 |
| Art. 44–46 | International transfers | DSA §12 restricts sharing to jurisdictions with adequate protection | DSA §12 |

**PII Handling in TISP:**

```
Email addresses   → hmac-sha256(normalise(email), HMAC_SALT) → "hashed-email:<hex>"
Internal IPs      → Scrubbed; value replaced with CIDR: "SCRUBBED-RFC1918/10.0.0.0/8"
Internal hostnames→ sha256(hostname)[:12] → "INTERNAL-HOST/<hash>"
Personal names    → Not stored in MISP events; Keycloak user store only
```

---

## 2. ISO/IEC 27001:2022 Control Mapping

### Annex A Controls

| Control | Name | TISP Implementation |
|---------|------|---------------------|
| A.5.1 | Information security policies | DSA + TLP/Trust Policy + RBAC Matrix (this directory) |
| A.5.9 | Inventory of information and other assets | MISP event catalogue; Docker Compose service inventory |
| A.5.12 | Classification of information | TLP 2.0 labelling (WHITE/GREEN/AMBER/RED) enforced at Keycloak group level |
| A.5.14 | Information transfer | DSA governs all CTI transfer; TLS 1.3 for all in-transit data |
| A.5.16 | Identity management | Keycloak OIDC; unique accounts per user; no shared accounts |
| A.5.17 | Authentication information | TOTP MFA required (REQUIRED, not OPTIONAL); 12-char min password policy |
| A.5.18 | Access rights | Keycloak RBAC groups → MISP/TheHive/Kibana roles; quarterly access review |
| A.5.26 | Response to information security incidents | TheHive case management; DSA §10 suspension procedure |
| A.5.33 | Protection of records | Elasticsearch 30-day ILM + WORM-equivalent (no delete via UI by default) |
| A.6.3 | Information security awareness, education and training | User guides (this project `08-User-Guides`) |
| A.7.4 | Physical security monitoring | Out of scope (cloud/on-prem host responsibility) |
| A.8.2 | Privileged access rights | TISP-Platform-Admin (R01) scoped to platform management; no default root access |
| A.8.3 | Information access restriction | Sharing groups + TLP enforcement; Keycloak group attributes `tlp_max` |
| A.8.5 | Secure authentication | Keycloak browser flow with REQUIRED OTP + PKCE (no implicit flow) |
| A.8.6 | Capacity management | Elasticsearch ILM rollover; Docker resource limits in compose |
| A.8.7 | Protection against malware | YARA scanning via Cortex; Suricata rule export from TISP IOCs |
| A.8.9 | Configuration management | All configs under version control; deploy script is authoritative |
| A.8.12 | Data leakage prevention | TLP enforcement prevents over-sharing; Nginx headers block framing |
| A.8.15 | Logging | Filebeat → Logstash → ES; all auth/access/API events captured |
| A.8.16 | Monitoring activities | Kibana dashboards; Logstash tags HTTP errors / rate-limited / auth failures |
| A.8.20 | Networks security | 4 isolated Docker networks; `internal=true`; no direct DB exposure |
| A.8.21 | Security of network services | TLS 1.3; HSTS 1-year; CSP; X-Frame-Options DENY |
| A.8.24 | Use of cryptography | AES-256 (MariaDB); RSA-4096 TLS cert; TOTP HmacSHA1; PBKDF2-SHA256 passwords |
| A.8.28 | Secure coding | PyMISP scripts use env vars for secrets; no SQL queries; input validated before API calls |

---

## 3. NIST CSF 2.0 Mapping

### Govern (GV)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| GV.OC-01 | Organisational mission | DSA defines TISP purpose: collective cyber defence |
| GV.OC-04 | Stakeholder risk expectations | 3-tier trust model; DSA membership tiers |
| GV.PO-01 | Policy established | DSA + TLP/Trust Policy + RBAC Matrix |
| GV.RM-01 | Risk management processes | IOC confidence scoring; Admiralty Scale; false positive reporting |
| GV.SC-01 | Cyber supply chain risk | OSINT feed vetting; feed source trustworthiness assessment |

### Identify (ID)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| ID.AM-01 | Asset inventory | Docker Compose service manifest; MISP event catalogue |
| ID.AM-07 | Inventories of data | MISP event taxonomy; IOC attribute types catalogued |
| ID.RA-01 | Vulnerabilities identified | Cortex analyzers; MISP feed correlation |
| ID.RA-04 | Potential impacts analysed | Campaign intelligence reports; executive report template |

### Protect (PR)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| PR.AA-01 | Identities and credentials | Keycloak + TOTP MFA; password policy (PBKDF2-SHA256, 12 chars) |
| PR.AA-03 | Users, services, hardware authenticated | Keycloak OIDC for all users; service accounts with API keys |
| PR.AA-05 | Access permissions managed | Keycloak groups → RBAC roles; quarterly review |
| PR.AA-06 | Physical access controlled | Docker network segmentation; `internal=true` networks |
| PR.DS-01 | Data-at-rest protected | MariaDB AES-256; Elasticsearch at-rest encryption optional |
| PR.DS-02 | Data-in-transit protected | TLS 1.3 everywhere; HSTS; no HTTP (redirect 301) |
| PR.DS-10 | Data processed securely | PII anonymisation before MISP submission |
| PR.IR-01 | Networks and environments protected | 4 Docker networks; Nginx reverse proxy; rate limiting |
| PR.PS-01 | Configurations managed | Version-controlled config files; deploy scripts |

### Detect (DE)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| DE.AE-02 | Anomalies detected | `pattern_detection.py` z-score spike detection |
| DE.AE-03 | Event data aggregated | Filebeat → Logstash → Elasticsearch |
| DE.AE-06 | Information correlated | `ioc_correlation.py` multi-source corroboration |
| DE.CM-01 | Networks monitored | Nginx access logs → Logstash; Suricata rule export |
| DE.CM-03 | Personnel activity monitored | Keycloak event log → Logstash `tisp-login-*` |
| DE.CM-06 | External service provider activities monitored | MISP OSINT feed health monitoring |

### Respond (RS)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| RS.MA-01 | Incidents triaged | TheHive 5 alert → case workflow |
| RS.MA-02 | Incidents reported | DSA §10; 24h breach notification to all partners |
| RS.AN-03 | Analysis performed | Cortex automated analysis; Kibana dashboards |
| RS.CO-02 | Information shared | MISP event sharing; STIX 2.1 export; TheHive case sharing |
| RS.MI-01 | Incidents contained | Suricata rule push; TheHive task management |

### Recover (RC)

| Subcategory | Requirement | TISP Control |
|------------|-------------|-------------|
| RC.RP-01 | Recovery plan executed | Deployment guide backup/restore procedures |
| RC.CO-03 | Recovery activities communicated | DSA §10; TheHive case status updates |

---

## 4. Compliance Gap Analysis

| Gap | Standard | Severity | Remediation |
|-----|----------|----------|-------------|
| No DPIA document on file | GDPR Art. 35 | Medium | Complete DPIA template before production onboarding |
| Elasticsearch at-rest encryption optional | ISO A.8.24 | Medium | Enable Elasticsearch native encryption when moving to production hardware |
| No formal security awareness training programme | ISO A.6.3 | Low | Schedule annual training; use user guides as baseline material |
| OCSP stapling disabled (self-signed cert) | ISO A.8.21 | Low | Replace self-signed cert with Let's Encrypt or org CA before production |
| Backup/DR procedure not automated | ISO A.8.6 | Low | Add automated Docker volume backup cron job |
