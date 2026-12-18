# Data Sharing Agreement
## Threat Intelligence Sharing Platform (TISP)

**Agreement Reference:** TISP-DSA-[YEAR]-[ORG-CODE]  
**Version:** 2.0  
**Effective Date:** [DD Month YYYY]  
**Review Date:** [DD Month YYYY + 12 months]

---

## Parties

| Party | Role | Organisation |
|-------|------|-------------|
| **Platform Operator** | Data Controller / Host | [Org A Name] – e.g., FinCorp SOC |
| **Contributing Member** | Data Processor / Contributor | [Org B/C Name] |

This Agreement is entered into by and between the Platform Operator and the Contributing Member (each a "Party", collectively the "Parties").

---

## 1. Definitions

**"Platform"** means the Threat Intelligence Sharing Platform (TISP) operated by the Platform Operator, comprising MISP, TheHive, Cortex, Keycloak, and associated infrastructure.

**"Threat Intelligence" or "CTI"** means information about adversary tactics, techniques, procedures (TTPs), indicators of compromise (IOCs), malware samples, vulnerability data, and related security artefacts.

**"IOC" (Indicator of Compromise)** means any observable artefact (IP address, domain, URL, file hash, email address, registry key, etc.) associated with malicious activity.

**"Event"** means a MISP event record grouping one or more related IOCs and contextual attributes.

**"TLP"** means the Traffic Light Protocol as defined in Section 4 of this Agreement and the accompanying `TLP-and-Trust-Model-Policy.md`.

**"Personal Data"** has the meaning given in the UK GDPR / EU GDPR Article 4(1): any information relating to an identified or identifiable natural person.

**"Sharing Group"** means a named group of MISP organisations with a shared access control policy.

**"Authorised User"** means an employee or contractor of the Contributing Member who has been granted a named account on the Platform.

---

## 2. Purpose and Scope

### 2.1 Purpose

The purpose of this Agreement is to establish the terms under which Threat Intelligence may be:

(a) submitted to the Platform by the Contributing Member;  
(b) accessed and consumed from the Platform by the Contributing Member;  
(c) enriched, correlated, and redistributed by the Platform Operator in accordance with the applicable TLP marking.

### 2.2 Scope of Data

This Agreement covers:

- Network IOCs: IPv4/IPv6 addresses, domain names, URLs, hostnames
- File artefacts: hashes (MD5, SHA-1, SHA-256, SHA-512), filenames, file sizes
- Email artefacts: sender addresses (anonymized per Section 7), subject lines
- Registry and filesystem artefacts
- TTPs mapped to the MITRE ATT&CK framework
- YARA rules, Sigma rules, Snort/Suricata rules
- Vulnerability identifiers (CVEs, advisories)
- Threat actor profiles and campaign reports

### 2.3 Out of Scope

This Agreement does **not** cover:

- Personally identifiable end-user data (names, national IDs, financial account details)
- Customer data, unless fully anonymized prior to submission
- Classified government intelligence (not permitted on the Platform)
- Data subject to legal professional privilege

---

## 3. Membership Tier and Access Rights

| Tier | Description | Submitting | TLP:WHITE | TLP:GREEN | TLP:AMBER | TLP:RED |
|------|-------------|:----------:|:---------:|:---------:|:---------:|:-------:|
| **Host/Admin (Org A)** | Platform operator | ✓ | ✓ | ✓ | ✓ | ✓ |
| **Partner (Org B)**    | Trusted sector partner | ✓ | ✓ | ✓ | ✓ (via SG) | ✗ |
| **Guest (Org C)**      | Read-only consumer | ✗ | ✓ | ✗ | ✗ | ✗ |

The Contributing Member's tier is: **[INSERT TIER]**

Contributing Members may request tier upgrade by written notice to the Platform Operator, subject to a 30-day vetting period and approval at the Platform Operator's sole discretion.

---

## 4. Traffic Light Protocol Obligations

### 4.1 Submission Obligations

The Contributing Member **must** apply a TLP marking to every Event submitted to the Platform.  Where no marking is specified, the Platform defaults to **TLP:AMBER**.

### 4.2 Redistribution Obligations

| TLP Marking | Redistribution Rule | Action by Platform |
|-------------|--------------------|--------------------|
| TLP:WHITE   | Unrestricted public release permitted | Published to all sharing groups |
| TLP:GREEN   | Community-wide; not for public release | Distributed to all Member orgs; not exported publicly |
| TLP:AMBER   | Restricted to named sharing group members | Distributed only within the designated Sharing Group |
| TLP:AMBER+STRICT | Restricted to recipient org only | Distributed only to the submitting org's sharing group; no further distribution |
| TLP:RED     | Restricted to named individuals only | Retained by Host org only; never redistributed on Platform |

### 4.3 Downstream Obligations

The Contributing Member agrees to honour the TLP marking of any intelligence consumed from the Platform.  Violation of TLP obligations constitutes a material breach of this Agreement (see Section 10).

---

## 5. Data Quality and Accuracy

### 5.1 Quality Standards

The Contributing Member warrants that all submitted Threat Intelligence:

(a) has been reviewed by a qualified analyst prior to submission;  
(b) is tagged with an **Admiralty Scale** confidence rating (1–6) where available;  
(c) is free from known false positives, and false positives discovered post-submission will be reported within **48 hours** and the contributing organisation will retract the Event;  
(d) includes at minimum: a TLP tag, an event category, at least one MITRE ATT&CK technique tag, and a free-text description.

### 5.2 Timeliness

Time-sensitive IOCs (C2 infrastructure, active exploit payloads) must be submitted within **4 hours** of internal confirmation.  Post-incident reports may be submitted within **5 business days**.

### 5.3 Corrections

If the Contributing Member discovers that submitted data was inaccurate, they shall:

1. Immediately set the Event `published` flag to `false` via the MISP API
2. Notify the Platform Operator at [operator-security@tisp.local] within 2 hours
3. Provide a corrected Event within 24 hours or formally retract the submission

---

## 6. Access Controls and Authorised Use

### 6.1 Authorised Users

The Contributing Member shall maintain a register of Authorised Users and ensure that:

(a) each user has a unique, named account (no shared credentials);  
(b) accounts are deprovisioned within **24 hours** of an employee's departure;  
(c) multi-factor authentication (TOTP via Keycloak) is enforced for all accounts;  
(d) the Contributing Member notifies the Platform Operator of any account compromise immediately.

### 6.2 Permitted Use

Threat Intelligence obtained from the Platform may be used solely for:

- Defensive security operations within the Contributing Member's own organisation
- Blocking malicious activity in the Contributing Member's security tools (SIEM, firewall, EDR)
- Sharing with the Contributing Member's direct affiliates under the same or stricter TLP obligations
- Academic research (TLP:WHITE only), with attribution to "TISP Community Intelligence"

### 6.3 Prohibited Use

The Contributing Member must **not**:

(a) use Platform intelligence to target, track, or investigate individuals without lawful authority;  
(b) sell, license, or otherwise commercially exploit Platform intelligence;  
(c) submit intelligence obtained via unlawful interception, unauthorised access, or other illegal means;  
(d) attempt to reverse-engineer, re-identify, or de-anonymize intelligence that has been anonymized by the Platform;  
(e) use automated scrapers, bulk API consumers, or bots not approved by the Platform Operator;  
(f) share TLP:AMBER or higher intelligence outside the Platform in an identifiable form without written consent of the originating organisation.

---

## 7. Privacy, Anonymization, and Data Protection

### 7.1 Personal Data Minimisation

The Contributing Member acknowledges that IOC data may inadvertently contain Personal Data (e.g., email addresses of compromised users, victim IP addresses assignable to individuals).

Before submission, the Contributing Member must:

- Replace victim email addresses with SHA-256 hashes (format: `hashed-email:<sha256>`)
- Remove personal names from free-text fields
- Replace victim hostnames with generic labels (e.g., `victim-workstation-01`)

### 7.2 Platform Anonymization

The Platform automatically applies the `anonymize_iocs.py` script to all submitted Events, which:

- Strips RFC 1918, RFC 5737 (TEST-NET), link-local, and ULA IP addresses
- Hashes all email address attributes (preserving the hash for correlation)
- Flags potentially PII-containing attributes for analyst review

### 7.3 GDPR / UK GDPR Compliance

Each Party acts as an independent Data Controller for its own processing activities.  To the extent that Personal Data is processed under this Agreement:

(a) the Platform Operator acts as Data Processor on behalf of Contributing Members for data stored on the Platform;  
(b) the Platform Operator provides a Data Processing Agreement (DPA) as Annex A to this Agreement;  
(c) data retention: Events are retained for **24 months** from submission date, then purged;  
(d) the Contributing Member has the right to request deletion of its Events at any time, subject to any legal hold obligations.

---

## 8. Security Requirements

The Contributing Member agrees to implement and maintain:

| Control | Standard | Verification |
|---------|----------|-------------|
| Multi-factor authentication on Platform accounts | TOTP (RFC 6238) | Enforced by Keycloak |
| Encrypted transport for API calls | TLS 1.2+ | Enforced by Nginx |
| Access logging for Platform API calls | ISO 27001 A.12.4 | Kibana audit dashboard |
| Incident notification to Platform Operator | Within 4 hours of suspected breach | Via secure email to [operator-security@tisp.local] |
| Annual review of Authorised User accounts | ISO 27001 A.9.2.5 | Contributing Member self-attestation |

---

## 9. Intellectual Property

9.1 Each Party retains all intellectual property rights in the Threat Intelligence it submits.

9.2 By submitting Threat Intelligence to the Platform, the Contributing Member grants the Platform Operator a **non-exclusive, royalty-free licence** to store, process, correlate, anonymize, and redistribute the intelligence subject to the applicable TLP marking and the terms of this Agreement.

9.3 Automated correlation outputs generated by the Platform (Cortex analysis reports, pattern detection results) are owned jointly by the Platform Operator and are shared with all Member organisations according to the TLP of the contributing events.

---

## 10. Breach, Suspension, and Termination

### 10.1 Material Breach

The following constitute material breach:

- Violation of TLP redistribution obligations (Section 4)
- Submission of knowingly false intelligence (Section 5.1)
- Sharing credentials or permitting unauthorised access (Section 6.1)
- Use of intelligence for prohibited purposes (Section 6.3)

### 10.2 Suspension

Upon discovery of a material breach, the Platform Operator may **immediately suspend** the Contributing Member's access without prior notice.  The Platform Operator will notify the Contributing Member within 24 hours of suspension.

### 10.3 Termination

Either Party may terminate this Agreement with **30 days' written notice**.  Upon termination:

(a) the Contributing Member's accounts will be deprovisioned;  
(b) Events submitted by the Contributing Member will be retained for 90 days then deleted, unless a longer retention is required by law;  
(c) ongoing cases in TheHive relating to the Contributing Member's intelligence will be archived and transferred to the Platform Operator.

---

## 11. Limitation of Liability

11.1 The Platform Operator provides the Platform and Threat Intelligence on an **"as-is" basis** without warranty of accuracy, fitness for purpose, or completeness.

11.2 Neither Party shall be liable to the other for indirect, consequential, or punitive damages arising from the use of or reliance on Platform intelligence.

11.3 The Platform Operator's total aggregate liability under this Agreement shall not exceed **[£/€/$1,000]** in any 12-month period.

---

## 12. Governing Law and Dispute Resolution

12.1 This Agreement is governed by the laws of **[England and Wales / Germany / other]**.

12.2 Any dispute shall first be referred to the Parties' designated representatives for good-faith negotiation over a 30-day period.

12.3 If unresolved, disputes shall be referred to arbitration under the rules of **[LCIA / ICC / other]** in **[London / Frankfurt / other]**.

---

## 13. Signatures

| Platform Operator | Contributing Member |
|-------------------|---------------------|
| Name: _________________ | Name: _________________ |
| Title: _________________ | Title: _________________ |
| Organisation: FinCorp SOC | Organisation: _________________ |
| Date: _________________ | Date: _________________ |
| Signature: _________________ | Signature: _________________ |

---

## Annex A – Data Processing Agreement (DPA)

*(Attached separately per GDPR Article 28 requirements.  Template available from the Platform Operator on request.)*

## Annex B – Authorised User Register Template

| User ID | Full Name | Email | Role | Account Created | Last Reviewed | Account Status |
|---------|-----------|-------|------|----------------|--------------|----------------|
| TISP-ORG-001 | | | Analyst | | | Active |

## Annex C – Incident Notification Template

```
TO:      operator-security@tisp.local
SUBJECT: [TISP INCIDENT] [Brief description] – [Contributing Org Name]

Incident type:        [ ] Data breach  [ ] Account compromise  [ ] Misuse  [ ] Other
Date/time discovered: 
Affected accounts:    
Description:          
Immediate actions taken:
Platform Operator contact: 
```
