# SOP: Collaborative Incident Response in TheHive

**Document Reference:** TISP-08-03  
**Applies To:** SOC Leads (R03), Threat Analysts (R04)  
**Last Updated:** 2024-12-01

---

## 1. TheHive Workflow Overview

```
MISP Alert           TheHive Alert         TheHive Case         Closed
─────────────────────────────────────────────────────────────────────────
MISP publishes  ──→  Auto-synced    ──→  Analyst promotes ──→  Resolution
event               every 5 min         alert to case          + feedback
                                                               to MISP
```

---

## 2. Reviewing Incoming Alerts

Alerts are auto-created from MISP events. Navigate to **Alerts** in TheHive:

```
TheHive → Alerts
  Filter: Status = New
  Sort by: Severity (descending)
```

For each alert, review:
- **Source:** `misp` (auto-imported) or manual
- **Title:** Matches MISP event name
- **Severity:** 1=Low, 2=Medium, 3=High, 4=Critical
- **TLP:** Inherited from MISP event
- **Tags:** Shows IOC types, threat actors

### Triage Decision

| Scenario | Action |
|----------|--------|
| Alert matches a known threat with active indicators in your environment | Promote to Case (High priority) |
| Alert is informational, TLP:WHITE/GREEN, no immediate action needed | Mark as Ignored |
| Alert matches an existing open case | Merge into case |
| Duplicate alert from different feed | Mark as Duplicate |

---

## 3. Promoting an Alert to a Case

```
Alerts → (select alert) → "Create Case" button

Title:         Pre-filled from MISP event (edit if needed)
Description:   Add context: "Triggered by MISP event #42; IOC observed in
               FinCorp perimeter firewall logs at 14:32 UTC"
Severity:      High
TLP:           Amber
PAP:           Amber (Permissible Actions Protocol)
Tags:          ["misp-import", "emotet", "tlp:amber"]
Assignee:      (your username or leave unassigned for team)
```

**Via API:**
```bash
TH_URL="https://tisp.local/thehive"
TH_KEY="<your-apikey>"
ALERT_ID="~123456789"

curl -fsS -X POST "${TH_URL}/api/v1/alert/${ALERT_ID}/case" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Emotet C2 Activity – FinCorp Perimeter",
    "severity": 3,
    "tlp": 2,
    "pap": 2,
    "tags": ["misp-import", "emotet", "c2"]
  }'
```

---

## 4. Working a Case

### 4.1 Add Tasks

Each case should have structured tasks. Use this standard task template:

```
Task 1: Initial Triage
  - Confirm IOC is not false positive
  - Check if IOC appears in internal SIEM logs
  - Assign: (analyst)

Task 2: Scope Assessment
  - Identify affected systems/users
  - Determine earliest activity timestamp
  - Assign: (analyst)

Task 3: Containment
  - Block IOC at perimeter (Suricata/firewall)
  - Isolate affected hosts if needed
  - Assign: (SOC Lead)

Task 4: Evidence Collection
  - Collect relevant logs, memory, disk images
  - Upload to TheHive as attachments
  - Assign: (analyst)

Task 5: Reporting
  - Write closure summary
  - Update MISP event analysis status
  - Assign: (analyst)
```

**Add task via API:**
```bash
CASE_ID="~987654321"

curl -fsS -X POST "${TH_URL}/api/v1/case/${CASE_ID}/task" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Initial Triage",
    "description": "Confirm IOC validity and check internal SIEM for hits",
    "status": "Waiting",
    "flag": false
  }'
```

### 4.2 Add Observables

Add all IOCs associated with this case as observables:

```bash
# Add IP observable
curl -fsS -X POST "${TH_URL}/api/v1/case/${CASE_ID}/observable" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "dataType": "ip",
    "data": "185.220.101.47",
    "tlp": 2,
    "ioc": true,
    "sighted": true,
    "sightedAt": 1700000000000,
    "message": "Outbound connection from workstation WS-042 at 14:32 UTC",
    "tags": ["c2", "emotet"]
  }'

# Add file hash observable
curl -fsS -X POST "${TH_URL}/api/v1/case/${CASE_ID}/observable" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "dataType": "hash",
    "data": "d41d8cd98f00b204e9800998ecf8427e",
    "tlp": 2,
    "ioc": true,
    "message": "Malware dropper SHA256: d41d8cd9...",
    "tags": ["malware", "emotet"]
  }'
```

### 4.3 Run Cortex Analysis on Observables

Navigate to: **Case → Observables → (select observable) → Run Analyzers**

Or via API:
```bash
OBS_ID="~111222333"

# Run all applicable analyzers
curl -fsS -X POST "${TH_URL}/api/v1/connector/cortex/job" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"cortexId\": \"cortex\",
    \"analyzerId\": \"AbuseIPDB_1_0\",
    \"observableId\": \"${OBS_ID}\"
  }"
```

Cortex results appear automatically in the observable's **Analysis** tab.

### 4.4 Add Case Notes

Add structured notes as the investigation progresses:

```bash
curl -fsS -X POST "${TH_URL}/api/v1/case/${CASE_ID}/timeline/event" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "SIEM Hit Confirmed",
    "content": "Confirmed C2 comms from WS-042 to 185.220.101.47:443 between 14:30-14:45 UTC. Total 15 connections, 42KB exfiltrated. Host isolated at 15:02 UTC.",
    "date": 1700000000000
  }'
```

---

## 5. Cross-Org Collaboration

When a TLP:AMBER case involves a partner organisation:

1. Contact partner SOC via secure email (not TISP platform messaging)
2. Reference TheHive case ID and MISP event UUID
3. Partner creates a mirrored case in their TheHive instance
4. Share IOCs via MISP sharing group (not via TheHive cross-org sharing — that is not configured in this deployment)

---

## 6. Closing a Case

```
Case → Edit → Status: Resolved or FalsePositive

Resolution summary (required):
  - What happened
  - How it was detected
  - Containment actions taken
  - Indicators added/confirmed
  - Recommended long-term mitigation
```

**After closing, update MISP:**
```bash
# Set event analysis to "Completed" in MISP
curl -fsS -X POST "${MISP_URL}/events/edit/${MISP_EVENT_ID}" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"Event": {"analysis": "2"}}'  # 0=Initial, 1=Ongoing, 2=Completed
```
