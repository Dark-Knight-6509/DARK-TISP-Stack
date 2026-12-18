# RBAC Role Matrix
## Threat Intelligence Sharing Platform (TISP)

**Document Reference:** TISP-POL-003  
**Version:** 1.1  
**Owner:** Platform Operator  
**Effective Date:** [DD Month YYYY]

---

## 1. Overview

This document defines all roles, their permissions across each Platform component,
the mapping to Keycloak groups, and the MISP role IDs used in the multi-org simulation.

---

## 2. Role Definitions

| Role ID | Role Name | Description | Org Assignment |
|---------|-----------|-------------|----------------|
| R01 | **TISP-Platform-Admin** | Full administrative control of all platform components | Org A only |
| R02 | **TISP-Org-Admin** | Administrative control within their organisation only | Org A, Org B |
| R03 | **SOC-Lead** | Senior analyst; can publish events, manage sharing groups | Org A, Org B |
| R04 | **Threat-Analyst** | Standard analyst; create/edit events, IOC correlation | Org A, Org B |
| R05 | **IOC-Contributor** | Submit IOCs via API only; cannot access full UI | Org A, Org B |
| R06 | **Read-Only-Guest** | Read TLP:WHITE events only; no write access | Org C only |

---

## 3. MISP Permission Matrix

| Permission | R01 | R02 | R03 | R04 | R05 | R06 |
|------------|:---:|:---:|:---:|:---:|:---:|:---:|
| View TLP:WHITE events | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| View TLP:GREEN events | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ |
| View TLP:AMBER events (own SG) | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ |
| View TLP:AMBER events (all SGs) | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| View TLP:RED events | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Create events | ✓ | ✓ | ✓ | ✓ | API only | ✗ |
| Edit own events | ✓ | ✓ | ✓ | ✓ | API only | ✗ |
| Edit any event | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Delete own events | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ |
| Delete any event | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Publish events | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ |
| Submit YARA / Sigma rules | ✓ | ✓ | ✓ | ✓ | API only | ✗ |
| Manage sharing groups | ✓ | ✓ (own) | ✓ (own) | ✗ | ✗ | ✗ |
| Manage organisations | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Manage users | ✓ | ✓ (own org) | ✗ | ✗ | ✗ | ✗ |
| Sync/push to other servers | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Access REST API | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ |
| Export STIX 2.1 | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Manage feeds | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| View audit log | ✓ | ✓ (own org) | ✗ | ✗ | ✗ | ✗ |

---

## 4. TheHive Permission Matrix

| Permission | R01 | R02 | R03 | R04 | R05 | R06 |
|------------|:---:|:---:|:---:|:---:|:---:|:---:|
| View alerts | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Create alerts | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| View cases | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Create cases | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Edit own cases | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Edit any case | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| Close / resolve case | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ |
| Delete cases | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| Run Cortex analyzers | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| View Cortex reports | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Manage templates | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| Manage users | ✓ | ✓ (own org) | ✗ | ✗ | ✗ | ✗ |
| Manage organisations | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Access API | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |

---

## 5. Kibana / Elasticsearch Permission Matrix

| Permission | R01 | R02 | R03 | R04 | R05 | R06 |
|------------|:---:|:---:|:---:|:---:|:---:|:---:|
| View Security Audit dashboard | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| View Threat Trends dashboard | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| View Org Activity dashboard | ✓ | ✓ (own) | ✓ (own) | ✓ (own) | ✗ | ✗ |
| View all orgs' dashboards | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Export dashboard as PDF/CSV | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ |
| Create / edit dashboards | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Access raw Elasticsearch API | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Index management | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |

---

## 6. Keycloak Group-to-Role Mapping

### 6.1 Group Structure

```
Realm: tisp
│
├── tisp-admins                  → R01 (TISP-Platform-Admin)
│   └── Members: admin@tisp.local
│
├── fincorp-soc                  → R02/R03/R04 depending on sub-group
│   ├── fincorp-org-admins       → R02 (TISP-Org-Admin)
│   ├── fincorp-soc-leads        → R03 (SOC-Lead)
│   └── fincorp-analysts         → R04 (Threat-Analyst)
│
├── telcoguard-soc               → R02/R03/R04 depending on sub-group
│   ├── telcoguard-org-admins    → R02 (TISP-Org-Admin)
│   ├── telcoguard-soc-leads     → R03 (SOC-Lead)
│   └── telcoguard-analysts      → R04 (Threat-Analyst)
│
└── external-guest               → R06 (Read-Only-Guest)
    └── Members: analyst-c@extguest.example, admin-c@extguest.example
```

### 6.2 Keycloak Client Role Assignments

| Keycloak Group | MISP Client Role | TheHive Client Role | Kibana Space |
|----------------|:----------------:|:-------------------:|:------------:|
| tisp-admins | admin | admin | tisp-all |
| fincorp-org-admins | org_admin | orgAdmin | tisp-fincorp |
| fincorp-soc-leads | publisher | analyst | tisp-fincorp |
| fincorp-analysts | user | analyst | tisp-fincorp |
| telcoguard-org-admins | org_admin | orgAdmin | tisp-telcoguard |
| telcoguard-soc-leads | publisher | analyst | tisp-telcoguard |
| telcoguard-analysts | user | analyst | tisp-telcoguard |
| external-guest | read_only | (no access) | tisp-public |

### 6.3 MISP Role IDs (native)

| MISP Role ID | MISP Role Name | Mapped to TISP Role |
|:------------:|----------------|---------------------|
| 1 | Admin | R01 |
| 2 | Org Admin | R02 |
| 3 | User | R04 |
| 4 | Publisher | R03 |
| 5 | Sync User | (service account only) |
| 6 | Read Only | R06 |

---

## 7. Privileged Access Management

### 7.1 R01 (Platform Admin) Controls

- R01 accounts require a **dedicated admin account** separate from the analyst's day-to-day account
- R01 sessions are limited to **4 hours** (Keycloak session timeout)
- R01 logins generate a Kibana alert (`tisp-admin-login-watch`)
- All R01 API calls are logged to `tisp-audit-admin-*` Elasticsearch index
- R01 credentials must use a **hardware TOTP token** (not SMS)

### 7.2 Service Accounts

| Account | Purpose | Permissions | Credential Management |
|---------|---------|-------------|----------------------|
| `misp-sync@tisp.local` | MISP ↔ MISP server sync | MISP Role 5 (Sync) | Rotated every 90 days |
| `filebeat@tisp.local` | Filebeat ES write | ES: `tisp-beats-writer` | Stored in Docker secret |
| `logstash@tisp.local` | Logstash ES write | ES: `tisp-logstash-writer` | Stored in Docker secret |
| `kibana_system` | Kibana ↔ ES | ES built-in | Set by deploy script |
| `cortex-api` | TheHive → Cortex | Cortex org admin API key | Rotated every 90 days |

---

## 8. Access Review Schedule

| Review Type | Frequency | Responsible | Evidence |
|-------------|-----------|-------------|---------|
| Authorised User list reconciliation | Quarterly | Each Org Admin | Signed review in Annex B of DSA |
| R01 account review | Monthly | Platform Operator CISO | Kibana admin login report |
| Dormant account check (>60 days no login) | Monthly | Platform Operator | Keycloak last-login report |
| Service account credential rotation | Every 90 days | Platform Operator | Recorded in change log |
| Full RBAC policy review | Annually | Platform Operator | This document version bump |

---

## 9. Emergency Access Procedure

In the event that all R01 accounts are locked out:

1. Access the Keycloak container directly:
   ```bash
   docker exec -it tisp-keycloak \
     /opt/keycloak/bin/kc.sh add-user \
     --username emergency-admin \
     --password "<strong-temp-password>" \
     --realm master
   ```
2. Log in to the master realm, navigate to the `tisp` realm, and restore admin access.
3. Immediately disable the emergency-admin account after the incident.
4. Record the emergency access in the change log and notify all TISP members within 24 hours.

---

*Document Owner:* Platform Operator (Org A)  
*Last Reviewed:* [Date]  
*Next Review:* [Date + 12 months]
