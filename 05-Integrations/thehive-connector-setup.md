# TheHive 5 Connector Setup Guide

**Document Reference:** TISP-05-02  
**Component:** TheHive 5.3 — MISP alert ingestion, Cortex integration, Keycloak SSO

---

## 1. TheHive First-Time Setup

Navigate to `https://tisp.local/thehive` and log in with the local admin account (defined in `application.conf`):

```
Username: admin@thehive.local
Password: <THEHIVE_SECRET value from .env>
```

---

## 2. Create Organisations in TheHive

TheHive 5 uses organisations to separate case data. Create one per simulated org:

```bash
TH_URL="https://tisp.local/thehive"
TH_KEY="<thehive-admin-apikey>"

# Create FinCorp SOC organisation
curl -fsS -X POST "${TH_URL}/api/v1/organisation" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "FinCorp-SOC",
    "description": "FinCorp Financial Services SOC",
    "taskRule": "manualTaskAssignment",
    "observationRule": "restrictedObservation"
  }'

# Create TelcoGuard SOC organisation
curl -fsS -X POST "${TH_URL}/api/v1/organisation" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "TelcoGuard-SOC",
    "description": "TelcoGuard Telecommunications SOC",
    "taskRule": "manualTaskAssignment",
    "observationRule": "restrictedObservation"
  }'
```

---

## 3. Create Users in TheHive

```bash
# Create FinCorp SOC analyst (maps to Keycloak group fincorp-soc/analysts)
curl -fsS -X POST "${TH_URL}/api/v1/user" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "login": "analyst-a1@fincorp.example",
    "name": "Alex Hunter",
    "organisation": "FinCorp-SOC",
    "profile": "analyst",
    "email": "analyst-a1@fincorp.example"
  }'

# Create TelcoGuard SOC lead
curl -fsS -X POST "${TH_URL}/api/v1/user" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "login": "analyst-b1@telcoguard.example",
    "name": "Blake Reeves",
    "organisation": "TelcoGuard-SOC",
    "profile": "analyst",
    "email": "analyst-b1@telcoguard.example"
  }'
```

---

## 4. Configure MISP Connector in TheHive

TheHive's MISP connector is configured via `application.conf` (already written) and then verified here.

```bash
# Check MISP connector status
curl -fsS "${TH_URL}/api/v1/connector/misp" \
  -H "Authorization: Bearer ${TH_KEY}"

# Expected response:
# { "name": "misp", "status": "Ok", "syncedAt": "<timestamp>" }

# Manually trigger a MISP sync
curl -fsS -X POST "${TH_URL}/api/v1/connector/misp/sync" \
  -H "Authorization: Bearer ${TH_KEY}"
```

After sync, MISP events appear as **Alerts** in TheHive. Analysts can then promote alerts to cases.

---

## 5. Configure Cortex Connector

```bash
# Check Cortex connector
curl -fsS "${TH_URL}/api/v1/connector/cortex" \
  -H "Authorization: Bearer ${TH_KEY}"

# List available Cortex analyzers (from TheHive's perspective)
curl -fsS "${TH_URL}/api/v1/connector/cortex/analyzer" \
  -H "Authorization: Bearer ${TH_KEY}" \
  | python3 -c "
import sys, json
for a in json.load(sys.stdin):
    print(f\"{a['name']:<45} {a.get('dataTypeList','')}\")
" | head -20
```

---

## 6. Create a TheHive Case from MISP Alert

```bash
# List pending alerts (from MISP)
curl -fsS -X POST "${TH_URL}/api/v1/alert/_search" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"query": {"_name": "listAlert"}, "range": "0-10"}'

# Promote alert to case
ALERT_ID="<alert-id-from-above>"
curl -fsS -X POST "${TH_URL}/api/v1/alert/${ALERT_ID}/case" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "MISP Alert: Emotet Campaign Q4-2024",
    "severity": 2,
    "tlp": 2,
    "tags": ["misp-import", "emotet", "tlp:amber"]
  }'
```

---

## 7. Add Observable to Case and Run Cortex Analysis

```bash
CASE_ID="<case-id>"

# Add an IP observable
curl -fsS -X POST "${TH_URL}/api/v1/case/${CASE_ID}/observable" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "dataType": "ip",
    "data": "185.220.101.47",
    "tlp": 2,
    "ioc": true,
    "tags": ["c2", "emotet"]
  }'

# Run AbuseIPDB analyzer on that observable
OBS_ID="<observable-id-from-above>"
curl -fsS -X POST "${TH_URL}/api/v1/connector/cortex/job" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"cortexId\": \"cortex\",
    \"analyzerId\": \"AbuseIPDB_1_0\",
    \"observableId\": \"${OBS_ID}\"
  }"
```

---

## 8. MISP Alert Webhook (TheHive → MISP case feedback)

When a TheHive case is closed, optionally update the MISP event's analysis status:

```bash
# Update MISP event analysis status after TheHive case resolution
# (run this in a TheHive case closure notification handler)

MISP_EVENT_UUID="<uuid-from-thehive-alert-sourceRef>"
RESOLUTION="4"  # 4 = Completed in MISP analysis scale

curl -fsS -X POST "${MISP_URL}/events/edit/${MISP_EVENT_UUID}" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d "{\"Event\": {\"analysis\": \"${RESOLUTION}\"}}"
```

---

## 9. Health Check

```bash
echo "=== TheHive Connector Health ==="

# TheHive health
TH_STATUS=$(curl -fsS -o /dev/null -w "%{http_code}" "${TH_URL}/api/v1/status")
echo "TheHive HTTP status: ${TH_STATUS}  (expect 200)"

# MISP connector
TH_MISP=$(curl -fsS "${TH_URL}/api/v1/connector/misp" \
  -H "Authorization: Bearer ${TH_KEY}" 2>/dev/null | python3 -c \
  'import sys,json; d=json.load(sys.stdin); print(d.get("status","unknown"))' 2>/dev/null)
echo "MISP connector: ${TH_MISP}"

# Cortex connector
TH_CORTEX=$(curl -fsS "${TH_URL}/api/v1/connector/cortex" \
  -H "Authorization: Bearer ${TH_KEY}" 2>/dev/null | python3 -c \
  'import sys,json; d=json.load(sys.stdin); print(d.get("status","unknown"))' 2>/dev/null)
echo "Cortex connector: ${TH_CORTEX}"
```
