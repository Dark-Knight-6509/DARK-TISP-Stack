# Multi-Organisation Simulation End-to-End Test Plan

**Document Reference:** TISP-08-04  
**Purpose:** Validate the complete TISP platform from deployment through IOC sharing, automated analysis, TLP enforcement, and audit logging using all three simulated organisations.

---

## Automated execution (DARK-TISP)

Every test case in this plan is implemented in DARK-TISP
(`DARK-TISP/darktisp/selftest.py`) and runs automatically at the end of
`dark-tisp up`, or on demand:

```powershell
.\dark-tisp.ps1 test            # static validation SV-01..13 + live TC-01..12
.\dark-tisp.ps1 test --live     # live tests only
.\dark-tisp.ps1 test --quick    # skip the slow TheHive alert-polling test (TC-07)
```

Results: `reports/selftest-<timestamp>.md` and `.json` (latest copy:
`reports/selftest-latest.json`). The automated tests use per-organisation API
keys (`MISP_ORGB_KEY`, `MISP_ORGC_KEY`) so TLP enforcement is verified from each
organisation's point of view, and they delete their own MISP events afterwards
(`--keep` to retain them). The manual procedure below is kept for auditors who
want to reproduce each check by hand.

| Test | Automated check |
|------|-----------------|
| TC-01 | All core containers healthy; MISP, Keycloak, TheHive, Cortex, Kibana, TAXII return 200 through the TLS gateway |
| TC-02 | Realm browser flow `tisp-browser` with REQUIRED TOTP; password grant (MFA bypass) refused; MISP `Security.otp_required` |
| TC-03 | 3 organisations, sharing groups Partners (2 orgs) / Public (3 orgs), Org C users read-only |
| TC-04 | Org A submits a TLP:GREEN, Admiralty B2 event with 3 attributes and publishes it |
| TC-05 | TLP:AMBER partner event: Org B 200, Org C denied; TLP:GREEN event readable by Org C |
| TC-06 | `anonymize_iocs.py` scrubs RFC1918 IP, hashes e-mail (HMAC-SHA256), masks internal host |
| TC-07 | Published MISP event appears as a TheHive alert (≤ 7 min) |
| TC-08 | Cortex IP analyzer job reaches `Success` |
| TC-09 | STIX 2.1 export; GREEN indicator served by the TAXII 2.1 collection, AMBER withheld, external writes blocked |
| TC-10 | Log events from ≥ 3 containers in `tisp-*`, ILM `tisp-30d-policy` on every index, Keycloak audit events parsed |
| TC-11 | HTTP 429 within 10 rapid `/users/login` requests |
| TC-12 | 0 RFC1918 IPs / plaintext e-mails in published network/e-mail attributes |

---

## Prerequisites

```powershell
# Deploy, bootstrap and wait for health with one command (from tisp-complete\)
.\dark-tisp.ps1            # Windows      |   ./dark-tisp.sh   on Linux/macOS
.\dark-tisp.ps1 status     # every service must show "healthy" (thehive-init: exited(0))
```

**Expected services (core stack):**
```
nginx  misp-db  misp-redis  misp  misp-modules  keycloak-db  keycloak
elasticsearch  logstash  kibana  filebeat  cortex-es  cortex
thehive-init (exited 0)  thehive  taxii  taxii-sync
```

`dark-tisp up` adds `127.0.0.1  tisp.local` to the hosts file when it has the
rights to; otherwise add it manually.

---

## Test Environment Variables

```bash
cd tisp-complete
export CA="01-Architecture/runtime/certs/tisp-ca.crt"      # TISP local CA
export MISP_URL="https://tisp.local"
export TH_URL="https://tisp.local/thehive"
export KC_URL="https://tisp.local/auth"
export ES_URL="http://localhost:9200"   # inside tisp-elasticsearch (not published on the host)

# Load secrets from .env
export MISP_KEY=$(grep '^MISP_AUTOMATION_KEY=' 01-Architecture/.env | cut -d= -f2)
export ELASTIC_PASSWORD=$(grep '^ELASTIC_PASSWORD=' 01-Architecture/.env | cut -d= -f2)

# Elasticsearch stays on an internal network; run curl inside its container
escurl() { docker exec -i tisp-elasticsearch curl -fsS -u "elastic:${ELASTIC_PASSWORD}" "$@"; }
```

---

## TC-01: Platform Health Verification

**Objective:** All 7 services respond via Nginx reverse proxy.

```bash
echo "=== TC-01: Service Health ==="

for endpoint in \
  "${MISP_URL}/users/login" \
  "${KC_URL}/realms/tisp" \
  "${TH_URL}/api/v1/status" \
  "${MISP_URL}/cortex/api/status" \
  "${MISP_URL}/kibana/api/status"; do
  HTTP=$(curl -fsS --cacert "${CA}" -o /dev/null -w "%{http_code}" "${endpoint}")
  echo "  ${endpoint##*/}  →  HTTP ${HTTP}"
done
```

**Expected output:**
```
  login         →  HTTP 200
  tisp          →  HTTP 200
  status        →  HTTP 200
  status        →  HTTP 200
  status        →  HTTP 200
```

**Pass criteria:** All five return HTTP 200.

---

## TC-02: Keycloak OIDC + TOTP MFA Authentication

**Objective:** Verify SSO with mandatory TOTP for all users.

### TC-02a: Admin login (password-only should fail before TOTP)

```bash
echo "=== TC-02a: Admin TOTP enforcement ==="

# Attempt to get a token without TOTP — must fail
RESPONSE=$(curl -fsS --cacert "${CA}" -X POST \
  "${KC_URL}/realms/tisp/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password" \
  -d "client_id=misp-client" \
  -d "client_secret=$(grep KEYCLOAK_MISP_SECRET .env | cut -d= -f2)" \
  -d "username=admin" \
  -d "password=$(grep KEYCLOAK_ADMIN_PASSWORD .env | cut -d= -f2)" \
  -w "\nHTTP_STATUS:%{http_code}")

STATUS=$(echo "$RESPONSE" | grep HTTP_STATUS | cut -d: -f2)
echo "  Password-only token request → HTTP ${STATUS}"
```

**Expected output:**
```
  Password-only token request → HTTP 401
```

**Pass criteria:** Cannot obtain token without TOTP; response body contains `"error":"unauthorized_client"` or similar MFA challenge.

### TC-02b: Keycloak realm configuration check

```bash
echo "=== TC-02b: Realm configuration ==="

REALM=$(curl -fsS --cacert "${CA}" "${KC_URL}/realms/tisp")
BP=$(echo $REALM | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['bruteForceProtected'])")
echo "  Brute force protected: ${BP}"
```

**Expected output:**
```
  Brute force protected: true
```

---

## TC-03: MISP Multi-Organisation Verification

**Objective:** Confirm 3 orgs exist with correct trust levels and users.

```bash
echo "=== TC-03: MISP Organisations ==="

curl -fsS --cacert "${CA}" "${MISP_URL}/organisations/index.json" \
  -H "Authorization: ${MISP_KEY}" | python3 -c "
import sys, json
orgs = json.load(sys.stdin)
for o in orgs:
    org = o['Organisation']
    print(f\"  Org {org['id']}: {org['name']:<25} trust={org.get('trusted_root','?')}\")
"
```

**Expected output:**
```
  Org 1: FinCorp SOC               trust=1
  Org 2: TelcoGuard SOC            trust=0
  Org 3: External Guest            trust=0
```

*(Trust values: 1=Yes in MISP, 0=No; Org 1 is host/admin so trusted=1)*

---

## TC-04: IOC Submission by Org A (FinCorp SOC)

**Objective:** FinCorp SOC analyst submits a TLP:GREEN event with IDS-flagged IOCs.

```bash
echo "=== TC-04: IOC Submission by Org A ==="

# Create event as FinCorp SOC (Org 1)
EVENT=$(curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/add" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "Event": {
      "distribution": 1,
      "threat_level_id": 2,
      "analysis": 0,
      "info": "TC-04 Test: Emotet C2 Campaign – 2024-11-20",
      "orgc_id": 1
    }
  }')

EVENT_ID=$(echo $EVENT | python3 -c "import sys,json; print(json.load(sys.stdin)['Event']['id'])")
echo "  Created event ID: ${EVENT_ID}"

# Add C2 IP attribute
ATTR=$(curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/attributes/add/${EVENT_ID}" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "Attribute": {
      "category": "Network activity",
      "type": "ip-dst",
      "value": "185.220.101.47",
      "to_ids": true,
      "comment": "Emotet C2 server confirmed in FinCorp perimeter logs 2024-11-19"
    }
  }')

ATTR_ID=$(echo $ATTR | python3 -c "import sys,json; print(json.load(sys.stdin)['Attribute']['id'])")
echo "  Added attribute ID: ${ATTR_ID}"

# Add TLP:GREEN tag
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/addTag/${EVENT_ID}/tlp:green" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -o /dev/null
echo "  Tagged: tlp:green"

# Add Admiralty Scale tags
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/addTag/${EVENT_ID}/admiralty-scale:source-reliability=%22B%22" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -o /dev/null
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/addTag/${EVENT_ID}/admiralty-scale:information-credibility=%222%22" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -o /dev/null
echo "  Tagged: admiralty-scale B/2"

# Publish event
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/publish/${EVENT_ID}" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" -o /dev/null
echo "  Published event ${EVENT_ID}"
```

**Expected output:**
```
  Created event ID: <N>
  Added attribute ID: <M>
  Tagged: tlp:green
  Tagged: admiralty-scale B/2
  Published event <N>
```

**Pass criteria:** Event created with valid IDs, all API calls return 200.

---

## TC-05: TLP Enforcement – Org C Cannot See TLP:AMBER Events

**Objective:** External Guest (Org C) cannot access events restricted to Partners A+B.

```bash
echo "=== TC-05: TLP Enforcement ==="

# Create a TLP:AMBER event in sharing group "Partners A+B" (SG ID 1)
SG_EVENT=$(curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/add" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "Event": {
      "distribution": 4,
      "sharing_group_id": 1,
      "threat_level_id": 2,
      "analysis": 2,
      "info": "TC-05 Test: TLP:AMBER – Partners Only Event",
      "orgc_id": 1
    }
  }')

SG_EVENT_ID=$(echo $SG_EVENT | python3 -c "import sys,json; print(json.load(sys.stdin)['Event']['id'])")
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/addTag/${SG_EVENT_ID}/tlp:amber" \
  -H "Authorization: ${MISP_KEY}" -o /dev/null
curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/publish/${SG_EVENT_ID}" \
  -H "Authorization: ${MISP_KEY}" -o /dev/null
echo "  Created TLP:AMBER event: ${SG_EVENT_ID}"

# Try to access as Org C (using read-only guest key — replace with actual guest key)
# In a real test: log in as guest-c1 via Keycloak and use their MISP key
GUEST_KEY="<guest-c1-misp-apikey>"
GUEST_RESULT=$(curl -fsS --cacert "${CA}" "${MISP_URL}/events/view/${SG_EVENT_ID}" \
  -H "Authorization: ${GUEST_KEY}" \
  -w "\nHTTP_STATUS:%{http_code}" -o /dev/null 2>&1)

STATUS=$(echo "$GUEST_RESULT" | grep HTTP_STATUS | cut -d: -f2)
echo "  Org C access to AMBER event → HTTP ${STATUS}"
```

**Expected output:**
```
  Created TLP:AMBER event: <N>
  Org C access to AMBER event → HTTP 403
```

**Pass criteria:** HTTP 403 Forbidden for Org C on TLP:AMBER sharing group event.

---

## TC-06: IOC Anonymisation

**Objective:** PII fields are properly anonymised before publication.

```bash
echo "=== TC-06: IOC Anonymisation ==="

# Create event with PII to anonymise
PII_EVENT=$(curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/add" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "Event": {
      "distribution": 0,
      "threat_level_id": 3,
      "analysis": 0,
      "info": "TC-06 Test: Anonymisation",
      "orgc_id": 1
    }
  }')
PII_ID=$(echo $PII_EVENT | python3 -c "import sys,json; print(json.load(sys.stdin)['Event']['id'])")

# Add PII attributes
for item in \
  '{"category":"Payload delivery","type":"email-src","value":"john.doe@example.com"}' \
  '{"category":"Network activity","type":"ip-src","value":"10.1.2.3"}' \
  '{"category":"Network activity","type":"hostname","value":"ws-042.corp.internal"}'; do
  curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/attributes/add/${PII_ID}" \
    -H "Authorization: ${MISP_KEY}" -H "Content-Type: application/json" \
    -d "{\"Attribute\": ${item}}" -o /dev/null
done
echo "  Created event ${PII_ID} with PII attributes"

# Run anonymisation
export MISP_URL MISP_KEY
export HMAC_SALT=$(grep HMAC_SALT .env | cut -d= -f2 || echo "tisp-test-salt-123")
export VERIFY_TLS=false
python3 ../03-Configuration-Guides/anonymize_iocs.py \
  --event-id ${PII_ID} --verbose 2>&1

# Verify results
echo "  Checking anonymised values:"
curl -fsS --cacert "${CA}" "${MISP_URL}/events/view/${PII_ID}" \
  -H "Authorization: ${MISP_KEY}" | python3 -c "
import sys, json
event = json.load(sys.stdin)['Event']
for attr in event.get('Attribute', []):
    print(f\"    {attr['type']:<25} → {attr['value']}\")
"
```

**Expected output:**
```
  Created event <N> with PII attributes
  Changed: 2  Skipped: 1  Errors: 0
  Checking anonymised values:
    email-src                 → hashed-email:a7b3c9d4e5f6...
    ip-src                    → SCRUBBED-RFC1918/10.0.0.0/8
    hostname                  → INTERNAL-HOST/5a3f2c1b4e0d
```

**Pass criteria:** Email hashed to `hashed-email:*`, RFC1918 IP scrubbed to CIDR notation, internal hostname masked.

---

## TC-07: TheHive Alert Ingestion from MISP

**Objective:** Published MISP event creates a TheHive alert within 5 minutes.

```bash
echo "=== TC-07: TheHive MISP alert sync ==="

# Wait for MISP sync interval (up to 5 minutes)
echo "  Waiting 5 minutes for MISP→TheHive sync..."
sleep 300

# Check for alert matching TC-04 event
curl -fsS --cacert "${CA}" -X POST "${TH_URL}/api/v1/alert/_search" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "query": {
      "_name": "listAlert",
      "_and": [{"_field": "source", "_value": "misp"}]
    },
    "range": "0-5"
  }' | python3 -c "
import sys, json
alerts = json.load(sys.stdin)
print(f'  TheHive alerts from MISP: {len(alerts)}')
for a in alerts[:3]:
    print(f\"    [{a['severity']}] {a['title'][:60]}  tlp={a.get('tlp','?')}\")
"
```

**Expected output:**
```
  Waiting 5 minutes for MISP→TheHive sync...
  TheHive alerts from MISP: 2
    [2] TC-04 Test: Emotet C2 Campaign – 2024-11-20  tlp=2
    [2] TC-05 Test: TLP:AMBER – Partners Only Event  tlp=2
```

**Pass criteria:** At least 1 alert with `source=misp` exists; title matches MISP event info.

---

## TC-08: Cortex Automated Analysis

**Objective:** IP observable submitted to TheHive triggers Cortex analysis.

```bash
echo "=== TC-08: Cortex Analysis ==="

# Promote TC-04 alert to case
ALERT_ID=$(curl -fsS --cacert "${CA}" -X POST "${TH_URL}/api/v1/alert/_search" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"query":{"_name":"listAlert","_and":[{"_field":"source","_value":"misp"}]},"range":"0-1"}' \
  | python3 -c "import sys,json; a=json.load(sys.stdin); print(a[0]['_id'] if a else 'none')")

echo "  Alert ID: ${ALERT_ID}"

CASE=$(curl -fsS --cacert "${CA}" -X POST "${TH_URL}/api/v1/alert/${ALERT_ID}/case" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"title":"TC-08 Cortex Test Case","severity":2,"tlp":2}')

CASE_ID=$(echo $CASE | python3 -c "import sys,json; print(json.load(sys.stdin).get('_id','error'))")
echo "  Created case: ${CASE_ID}"

# Add IP observable
OBS=$(curl -fsS --cacert "${CA}" -X POST "${TH_URL}/api/v1/case/${CASE_ID}/observable" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"dataType":"ip","data":"8.8.8.8","tlp":1,"ioc":false,"tags":["test"]}')

OBS_ID=$(echo $OBS | python3 -c "import sys,json; print(json.load(sys.stdin).get('_id','error'))")
echo "  Added observable: ${OBS_ID}"

# Run MaxMind GeoIP (doesn't require API key)
JOB=$(curl -fsS --cacert "${CA}" -X POST "${TH_URL}/api/v1/connector/cortex/job" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d "{\"cortexId\":\"cortex\",\"analyzerId\":\"MaxMind_GeoIP_3_0\",\"observableId\":\"${OBS_ID}\"}")

JOB_ID=$(echo $JOB | python3 -c "import sys,json; print(json.load(sys.stdin).get('_id','error'))")
echo "  Cortex job submitted: ${JOB_ID}"

# Wait for result (up to 30 seconds)
for i in $(seq 1 6); do
  sleep 5
  STATUS=$(curl -fsS --cacert "${CA}" "${TH_URL}/api/v1/connector/cortex/job/${JOB_ID}" \
    -H "Authorization: Bearer ${TH_KEY}" | python3 -c \
    "import sys,json; print(json.load(sys.stdin).get('status','unknown'))")
  echo "  Job status (${i}/6): ${STATUS}"
  if [ "${STATUS}" = "Success" ] || [ "${STATUS}" = "Failure" ]; then break; fi
done
```

**Expected output:**
```
  Alert ID: ~<N>
  Created case: ~<M>
  Added observable: ~<K>
  Cortex job submitted: ~<J>
  Job status (1/6): InProgress
  Job status (2/6): Success
```

**Pass criteria:** Cortex job status reaches `Success`; GeoIP report appears in observable.

---

## TC-09: STIX 2.1 Export and TAXII 2.1 Feed

**Objective:** Published events are exportable as valid STIX 2.1 and shareable
intelligence (TLP ≤ GREEN) is served by the TAXII 2.1 collection, while
TLP:AMBER intelligence is withheld and external clients cannot write.

> MISP has no built-in TAXII server. The TAXII 2.1 service is the OASIS
> *medallion* server deployed by DARK-TISP (see `05-Integrations/stix-taxii-setup.md`).

```bash
echo "=== TC-09: STIX 2.1 export + TAXII 2.1 feed ==="
H='Accept: application/taxii+json;version=2.1'
TAXII_AUTH="$(grep '^TAXII_READER_USER=' 01-Architecture/.env | cut -d= -f2):$(grep '^TAXII_READER_PASSWORD=' 01-Architecture/.env | cut -d= -f2)"
CID=$(grep '^TAXII_COLLECTION_ID=' 01-Architecture/.env | cut -d= -f2)

# 1. STIX 2.1 export of the TC-04 event
BUNDLE=$(curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/events/restSearch" \
  -H "Authorization: ${MISP_KEY}" -H "Content-Type: application/json" -H "Accept: application/json" \
  -d "{\"returnFormat\":\"stix2\",\"stix-version\":\"2.1\",\"eventid\":\"${EVENT_ID}\"}")
echo "$BUNDLE" | python3 -c "
import sys, json
b = json.load(sys.stdin); objs = b.get('objects', [])
print('  bundle type   :', b.get('type'))
print('  spec versions :', sorted({o.get('spec_version') for o in objs if 'spec_version' in o}))
print('  indicators    :', sum(o.get('type') == 'indicator' for o in objs))"

# 2. Publish to TAXII now (normally every TAXII_SYNC_INTERVAL seconds)
docker exec tisp-taxii-sync python -m darktisp.taxii_sync --once

# 3. Read the collection as an external consumer
curl -fsS --cacert "${CA}" -u "${TAXII_AUTH}" -H "$H" \
  "${MISP_URL}/taxii/tisp/collections/${CID}/objects/?match[type]=indicator&limit=5" \
  | python3 -c "import sys,json; e=json.load(sys.stdin); print('  TAXII indicators:', len(e.get('objects',[])))"

# 4. External write must be refused by the gateway
curl -s -o /dev/null -w "  external POST -> HTTP %{http_code}\n" --cacert "${CA}" -u "${TAXII_AUTH}" \
  -H "$H" -H "Content-Type: application/taxii+json;version=2.1" -X POST -d '{}' \
  "${MISP_URL}/taxii/tisp/collections/${CID}/objects/"
```

**Expected output:**
```
  bundle type   : bundle
  spec versions : ['2.1']
  indicators    : 2
{"event": "sync_complete", "succeeded": ..., "duplicates": ..., "failed": 0, ...}
  TAXII indicators: 5
  external POST -> HTTP 403
```

**Pass criteria:** STIX 2.1 bundle with ≥ 1 indicator; TC-04 (TLP:GREEN)
indicator present in the TAXII collection; TC-05 (TLP:AMBER) indicator absent;
external POST returns 403.

---

## TC-10: Audit Log Verification

**Objective:** All test actions appear in Elasticsearch audit indices.

```bash
echo "=== TC-10: Audit Log Coverage ==="

# Wait for Logstash processing
sleep 15

# Check document counts per service
for svc in nginx keycloak misp thehive cortex; do
  COUNT=$(escurl \
    "${ES_URL}/tisp-audit-*/_count?q=tisp.service:${svc}" 2>/dev/null | \
    python3 -c "import sys,json; print(json.load(sys.stdin).get('count',0))")
  echo "  ${svc}: ${COUNT} audit log documents"
done

# Check for failed login events (TC-02a should have generated one)
FAILED=$(escurl \
  -X GET "${ES_URL}/tisp-login-*/_count" \
  -H "Content-Type: application/json" \
  -d '{"query":{"match":{"event.type":"LOGIN_ERROR"}}}' 2>/dev/null | \
  python3 -c "import sys,json; print(json.load(sys.stdin).get('count',0))")
echo "  LOGIN_ERROR events (expect ≥1 from TC-02a): ${FAILED}"

# Check ILM policy is applied
ILM=$(escurl \
  "${ES_URL}/tisp-audit-*/_settings?filter_path=*.settings.index.lifecycle.name" 2>/dev/null | \
  python3 -c "import sys,json; d=json.load(sys.stdin); policies=set(v['settings']['index']['lifecycle']['name'] for v in d.values() if 'lifecycle' in v.get('settings',{}).get('index',{})); print(list(policies))")
echo "  ILM policies on indices: ${ILM}"
```

**Expected output:**
```
  nginx: 142 audit log documents
  keycloak: 38 audit log documents
  misp: 97 audit log documents
  thehive: 54 audit log documents
  cortex: 23 audit log documents
  LOGIN_ERROR events (expect ≥1 from TC-02a): 1
  ILM policies on indices: ['tisp-30d-policy']
```

**Pass criteria:** All 5 services have > 0 documents; `LOGIN_ERROR` count ≥ 1; ILM policy `tisp-30d-policy` applied.

---

## TC-11: Rate Limiting

**Objective:** Nginx blocks excessive login attempts with HTTP 429.

```bash
echo "=== TC-11: Rate Limiting ==="

RESPONSE_CODES=()
for i in $(seq 1 8); do
  CODE=$(curl -fsS --cacert "${CA}" -o /dev/null -w "%{http_code}" \
    -X POST "https://tisp.local/users/login" \
    -d "data[User][email]=noone@test.com&data[User][password]=wrongpassword" 2>/dev/null)
  RESPONSE_CODES+=("$CODE")
  sleep 0.3
done

echo "  Response codes: ${RESPONSE_CODES[@]}"
HAS_429=$(echo "${RESPONSE_CODES[@]}" | grep -c 429 || true)
echo "  429 responses: ${HAS_429} (expect ≥1)"
```

**Expected output:**
```
  Response codes: 302 302 302 302 302 429 429 429
  429 responses: 3 (expect ≥1)
```

**Pass criteria:** At least 1 HTTP 429 response within 8 rapid requests to `/users/login`.

---

## TC-12: GDPR Anonymisation – No PII in Published Events

**Objective:** No RFC1918 IPs or plain-text emails in published events.

```bash
echo "=== TC-12: PII Check on Published Events ==="

curl -fsS --cacert "${CA}" -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "returnFormat": "json",
    "type": ["ip-src", "ip-dst"],
    "published": true
  }' | python3 -c "
import sys, json, ipaddress
RESERVED = [ipaddress.ip_network(n) for n in [
    '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8'
]]
resp = json.load(sys.stdin)
attrs = resp.get('response',{}).get('Attribute',[])
pii_found = []
for a in attrs:
    try:
        ip = ipaddress.ip_address(a['value'].split('|')[0])
        if any(ip in net for net in RESERVED):
            pii_found.append(a['value'])
    except ValueError:
        pass
if pii_found:
    print(f'FAIL: RFC1918 IPs found in published events: {pii_found}')
else:
    print(f'PASS: No RFC1918 IPs in {len(attrs)} published IP attributes')
"
```

**Expected output:**
```
  PASS: No RFC1918 IPs in 4 published IP attributes
```

**Pass criteria:** Zero RFC1918 IP addresses in any published event attribute.

---

## Test Summary

| Test | Description | Pass Criteria |
|------|-------------|---------------|
| TC-01 | Service Health | All 5 endpoints return HTTP 200 |
| TC-02 | Keycloak MFA | Password-only token returns HTTP 401; bruteForce=true |
| TC-03 | Multi-Org Setup | 3 organisations exist in MISP |
| TC-04 | IOC Submission | Event + attribute created, tagged, published |
| TC-05 | TLP Enforcement | Org C gets HTTP 403 on AMBER events |
| TC-06 | PII Anonymisation | Email hashed, RFC1918 scrubbed, hostname masked |
| TC-07 | TheHive Sync | MISP alerts appear in TheHive within 5 min |
| TC-08 | Cortex Analysis | Cortex job reaches `Success` status |
| TC-09 | STIX 2.1 Export | Valid bundle with spec_version=2.1 |
| TC-10 | Audit Logging | All services have documents in Elasticsearch |
| TC-11 | Rate Limiting | HTTP 429 on rapid login attempts |
| TC-12 | GDPR Check | No RFC1918 IPs in published events |

**Overall pass: 12/12 tests must pass for production sign-off.**
