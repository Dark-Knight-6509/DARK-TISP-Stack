# TLP and Trust Model Policy
## Threat Intelligence Sharing Platform (TISP)

**Document Reference:** TISP-POL-002  
**Version:** 1.2  
**Owner:** Platform Operator (Org A – FinCorp SOC)  
**Effective Date:** [DD Month YYYY]  
**Classification:** TLP:GREEN – TISP Members only

---

## 1. Purpose

This policy defines:

1. The Traffic Light Protocol (TLP) labels used on the TISP Platform, their meaning, and the obligations they impose.
2. The trust model that governs how organisations are onboarded, tiered, and their sharing rights determined.
3. The technical enforcement mechanisms that implement these rules inside MISP, Keycloak, and Nginx.

All TISP participants must read and accept this policy before receiving Platform access.

---

## 2. Traffic Light Protocol (TLP) Reference

TISP adopts **TLP version 2.0** as defined by FIRST (Forum of Incident Response and Security Teams).

### 2.1 TLP Label Definitions

#### TLP:WHITE (now formally TLP:CLEAR in TLP 2.0)

| Attribute | Value |
|-----------|-------|
| MISP distribution code | `0` (Your organisation) + explicit publish |
| Colour | White / Clear |
| Sharing scope | No restriction – public release permitted |
| MISP tag | `tlp:white` |
| Keycloak group access | All groups (including `external-guest`) |

**Analyst obligations:** No restrictions. May be shared publicly, included in blog posts, CVEs, threat reports, government advisories.

**Use for:** Generic IOCs confirmed malicious with no victim attribution; public CVEs; known malware hashes from public AV telemetry.

---

#### TLP:GREEN

| Attribute | Value |
|-----------|-------|
| MISP distribution code | `1` (This community only) |
| Colour | Green |
| Sharing scope | Community-wide; not for public release |
| MISP tag | `tlp:green` |
| Keycloak group access | `fincorp-soc`, `telcoguard-soc` (not `external-guest`) |

**Analyst obligations:** May be shared with peer organisations in the same sector community.  Must not be posted publicly or shared with organisations outside the TISP community.

**Use for:** Active C2 infrastructure with moderate confidence; phishing campaigns targeting a sector; IOCs with limited victim context.

---

#### TLP:AMBER

| Attribute | Value |
|-----------|-------|
| MISP distribution code | `4` (Sharing group) |
| Colour | Amber |
| Sharing scope | Sharing Group members only (Partners A+B) |
| MISP tag | `tlp:amber` |
| Keycloak group access | `fincorp-soc`, `telcoguard-soc` (Sharing Group: TISP Partners) |

**Analyst obligations:** Restrict to named sharing group.  May be shared internally within the recipient organisation on a need-to-know basis.  Must not be shared beyond the sharing group without explicit consent of the originating organisation.

**Use for:** Targeted attack IOCs with victim sector context; active intrusion data; threat actor profiling; zero-day exploitation evidence (pre-patch).

---

#### TLP:AMBER+STRICT

| Attribute | Value |
|-----------|-------|
| MISP distribution code | `4` (Sharing group) – single-org SG |
| Colour | Amber (strict) |
| Sharing scope | Recipient organisation only |
| MISP tag | `tlp:amber+strict` |
| Keycloak group access | Submitting org only |

**Analyst obligations:** Do not share beyond the directly named recipient organisation.  No internal sharing below need-to-know level.

**Use for:** Victim-specific compromise data; active negotiations; legal hold material.

---

#### TLP:RED

| Attribute | Value |
|-----------|-------|
| MISP distribution code | `0` (Your organisation only) |
| Colour | Red |
| Sharing scope | Named individuals only – not for Platform redistribution |
| MISP tag | `tlp:red` |
| Keycloak group access | `tisp-admins` only |

**Analyst obligations:** Do not share with **anyone** who is not explicitly named in the event.  Not for email, Slack, or any electronic distribution beyond direct verbal communication with named recipients.

**Use for:** Information about an ongoing breach at a specific named organisation; law enforcement referral material; attribution to a nation-state actor (pre-disclosure).

> **Platform Note:** TLP:RED Events are stored in MISP but are never served via TAXII, never distributed to Org B or Org C, and are not visible in Kibana dashboards accessible by non-admin roles.

---

### 2.2 TLP Decision Tree

```
Is the IOC confirmed malicious with no victim attribution? 
  ├─ Yes + public source (VirusTotal/OSINT) → TLP:WHITE
  └─ No → Continue

Is the IOC from active community-wide campaign data?
  ├─ Yes + no named victim → TLP:GREEN
  └─ No → Continue

Is the IOC associated with a targeted attack on a sector?
  ├─ Yes + sharing group members only → TLP:AMBER
  └─ No → Continue

Is the IOC associated with a specific named organisation?
  ├─ Yes + single org recipient → TLP:AMBER+STRICT
  └─ No → Continue

Is this active incident data with named individuals?
  └─ Yes → TLP:RED (do not submit to Platform in this form)
```

---

## 3. Trust Model

### 3.1 Trust Tiers

The TISP Trust Model uses three tiers, enforced via MISP organisation settings and Keycloak group membership.

| Tier | Name | MISP Trust Score | Keycloak Group | Description |
|------|------|:----------------:|----------------|-------------|
| T1 | **Host** | 5 (Maximum) | `tisp-admins`, `fincorp-soc` | Platform operator. Full administrative rights. Can manage all orgs, sharing groups, and feeds. |
| T2 | **Partner** | 3 (Established) | `telcoguard-soc` | Vetted sector partner. Can create/publish TLP:WHITE–AMBER events. Participates in partner sharing groups. |
| T3 | **Guest** | 1 (Minimal) | `external-guest` | Read-only consumer of TLP:WHITE events. Cannot create or publish events. Subject to 90-day membership review. |

### 3.2 Trust Scoring Criteria

The Platform Operator assigns trust scores based on:

| Criterion | Weight | Evidence Required |
|-----------|:------:|-------------------|
| Formal signed DSA on file | 25% | Executed DSA (Section 13 signed) |
| Organisation identity verified | 20% | Business registration, sector membership certificate |
| Security posture verified | 20% | ISO 27001 cert, SOC 2 Type II, or equivalent |
| Prior sharing track record | 15% | 90-day probation with ≥10 quality events submitted |
| Incident response capability | 10% | CSIRT designation or equivalent SLA |
| Legal jurisdiction compatibility | 10% | GDPR-adequate country or SCCs in place |

**Minimum score for T2 (Partner) tier: 70%**  
**T3 (Guest) tier: 25% minimum (DSA + identity verified)**

### 3.3 Onboarding Process

```
Step 1 – Application
  Prospective member submits:
  • Completed DSA (Annex B user register pre-populated)
  • Organisation profile (sector, country, contact CISO)
  • Technical contact for MISP sync account

Step 2 – Vetting (10 business days)
  Platform Operator verifies:
  • Business identity against company register
  • No prior data breach attributable to organisation
  • OSINT check for adverse news

Step 3 – Probation (90 days as T3 Guest)
  • Account created in Keycloak: group = external-guest
  • MISP org created: trust = 1
  • Read-only access to TLP:WHITE events

Step 4 – Partner Upgrade (T2)
  • Organisation submits ≥10 quality TLP:GREEN+ events
  • Zero TLP violations during probation
  • Platform Operator approves upgrade in writing
  • Keycloak group changed: telcoguard-soc (or equivalent)
  • MISP trust score: 3
```

### 3.4 Trust Demotion and Revocation

| Trigger | Action | Timeline |
|---------|--------|----------|
| TLP violation (first offence) | Written warning; 48-hour suspension | Immediate |
| TLP violation (second offence) | Demotion to T3 for 6 months | Within 24 hours |
| Data breach attributable to org | Immediate suspension pending investigation | Immediate |
| DSA expiry (not renewed) | Account disabled | At DSA expiry |
| Non-responsiveness (>30 days) | Demotion to T3; accounts disabled | After 30-day notice |

---

## 4. Technical Enforcement

### 4.1 MISP Distribution Controls

| MISP Distribution Code | Meaning | Allowed for Tier |
|:-----------------------:|---------|:----------------:|
| `0` | Your organisation only | T1, T2, T3 |
| `1` | This community only | T1, T2 |
| `2` | Connected communities | T1 only |
| `3` | All communities | T1 only (rarely used) |
| `4` | Sharing group | T1, T2 (must be in SG) |

### 4.2 Keycloak Role Mappings

```
Realm: tisp

Groups:
  tisp-admins
    └─ Client roles: misp:admin, thehive:admin, cortex:admin, kibana:superuser

  fincorp-soc
    └─ Client roles: misp:org-admin, thehive:analyst, cortex:analyst, kibana:editor
       Attribute: misp_org_id = "1", tlp_max = "red"

  telcoguard-soc
    └─ Client roles: misp:user, thehive:analyst, cortex:analyst, kibana:viewer
       Attribute: misp_org_id = "2", tlp_max = "amber"

  external-guest
    └─ Client roles: misp:read-only, kibana:viewer (read-only index)
       Attribute: misp_org_id = "3", tlp_max = "white"
```

### 4.3 Nginx Header Enforcement

Nginx forwards group membership to upstream applications via headers:

```nginx
# Injected after Keycloak JWT validation
proxy_set_header  X-User-Email       $jwt_email;
proxy_set_header  X-User-Groups      $jwt_groups;
proxy_set_header  X-User-Org-ID      $jwt_misp_org_id;
proxy_set_header  X-TLP-Max          $jwt_tlp_max;
```

MISP and TheHive consume these headers when SSO is enabled, automatically scoping the user's view to events they are authorised to access.

---

## 5. TLP Violation Response Procedure

### 5.1 Detection

Violations are detected via:
- **Automated:** Kibana alert rule `tisp-tlp-violation-watch` triggers when a TLP:AMBER+ event is accessed by an `external-guest` Keycloak role
- **Manual:** Analyst reports suspected violation via secure email to `operator-security@tisp.local`

### 5.2 Response Steps

```
T+0h   Alert triggered → Platform Operator acknowledges
T+1h   Identify: which event? which user/org? what action?
T+2h   Contain: suspend user account(s) involved
T+4h   Notify originating organisation (if not the Platform Operator)
T+24h  Formal incident report to all TISP Member organisations (TLP:AMBER)
T+72h  Root cause analysis complete; remediation plan published
T+30d  DSA breach meeting; determination on membership status
```

---

## 6. Policy Review

This policy is reviewed annually by the Platform Operator, or immediately following:

- A material TLP violation
- A significant change to the FIRST TLP standard
- Addition of a new membership tier
- Any applicable regulatory change (NIS2, DORA, UK GDPR amendments)

**Next scheduled review:** [DD Month YYYY + 12 months]

---

*Approved by:* ____________________________ *(CISO, [Org A Name])*  
*Date:* ____________________________
