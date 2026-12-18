# Cortex Analyzers Configuration Guide

**Document Reference:** TISP-04-02  
**Component:** Cortex 3.1 – Automated Analysis Engine

---

## 1. First-Time Setup

After Cortex starts, navigate to `https://tisp.local/cortex` and complete the initial setup:

1. Click **Update & Create Database** – waits for Elasticsearch initialisation
2. Create **super admin** account: `admin / <strong-password>`
3. Navigate to **Organisations → Add Organisation** → name it `TISP`
4. Navigate to **Users → Add User**:
   - Login: `thehive-service`
   - Roles: `orgAdmin`
   - Organisation: `TISP`
5. Click **Renew API key** → copy key → save to `.env` as `CORTEX_API_KEY`
6. Restart TheHive: `docker compose restart tisp-thehive`

---

## 2. Enabling Analyzers

Cortex downloads analyzer definitions from TheHive Project. Enable individual analyzers under **Organization → Analyzers**.

### 2.1 Recommended Free Analyzers (no API key required)

| Analyzer | Type | Capability |
|----------|------|------------|
| `File_Info_1_0` | file | Extract metadata from malware samples |
| `HybridAnalysis_GetReport_1_0` | file, hash | HA sandbox report lookup |
| `MaxMind_GeoIP_3_0` | ip | GeoIP lookup (uses local DB) |
| `Yara_2_0` | file, hash | YARA rule matching |
| `String_Extraction_1_0` | file | Extract strings from binaries |
| `Volatility_2_0` | file | Memory forensics |
| `URLhaus_2_0` | url, domain | URLhaus threat lookup |
| `Phishtank_2_0` | url | Phishing URL check |

### 2.2 Analyzers Requiring Free API Keys

| Analyzer | Required Key | Register At |
|----------|-------------|-------------|
| `VirusTotal_GetReport_3_0` | `VT_KEY` | virustotal.com (free tier) |
| `AbuseIPDB_1_0` | `ABUSEIPDB_KEY` | abuseipdb.com (free tier) |
| `Shodan_Host_1_0` | `SHODAN_KEY` | shodan.io (free) |
| `URLScan_io_Scan_0_1_0` | `URLSCAN_KEY` | urlscan.io (free) |
| `OTXQuery_2_0` | `OTX_KEY` | otx.alienvault.com (free) |
| `MalwareBazaar_1_0` | `(none)` | bazaar.abuse.ch (free, no key) |

### 2.3 Enable Analyzer via Cortex API

```bash
CORTEX_URL="https://tisp.local/cortex"
CORTEX_KEY="<your-cortex-api-key>"

# List available analyzers
curl -fsS "${CORTEX_URL}/api/analyzer" \
  -H "Authorization: Bearer ${CORTEX_KEY}" \
  | python3 -c "
import sys, json
for a in json.load(sys.stdin):
    print(f\"{a['id']:<50} {a.get('version','?')}\")
"

# Enable VirusTotal analyzer (replace VT_API_KEY with your key)
curl -fsS -X POST "${CORTEX_URL}/api/analyzer" \
  -H "Authorization: Bearer ${CORTEX_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "VirusTotal_GetReport_3_0",
    "configuration": {
      "key": "YOUR_VT_API_KEY_HERE",
      "polling_interval": 60,
      "auto_extract_artifacts": true
    },
    "jobTimeout": 30,
    "rate": 4,
    "rateUnit": "Day"
  }'

# Enable AbuseIPDB analyzer
curl -fsS -X POST "${CORTEX_URL}/api/analyzer" \
  -H "Authorization: Bearer ${CORTEX_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "AbuseIPDB_1_0",
    "configuration": {
      "key": "YOUR_ABUSEIPDB_KEY_HERE",
      "max_age_in_days": 90,
      "abuse_confidence_score_threshold": 25
    },
    "jobTimeout": 20,
    "rate": 1000,
    "rateUnit": "Day"
  }'

# Enable MaxMind GeoIP (no API key, uses local DB)
curl -fsS -X POST "${CORTEX_URL}/api/analyzer" \
  -H "Authorization: Bearer ${CORTEX_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "MaxMind_GeoIP_3_0",
    "configuration": {
      "path": "/opt/cortex/data/GeoLite2-City.mmdb"
    },
    "jobTimeout": 5
  }'
```

---

## 3. Run Analysis via TheHive

When an observable is added to a TheHive case, analysts can run analyzers directly:

```bash
TH_URL="https://tisp.local/thehive"
TH_KEY="<thehive-jwt-or-apikey>"

# Run all relevant analyzers on an IP observable
curl -fsS -X POST "${TH_URL}/api/v1/connector/cortex/job" \
  -H "Authorization: Bearer ${TH_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "cortexId": "cortex",
    "analyzerId": "AbuseIPDB_1_0",
    "observableId": "<observable-id-from-thehive>"
  }'
```

---

## 4. Auto-analysis Rules

Configure TheHive to automatically analyse new observables. In TheHive → Organisation → Automation:

```json
{
  "trigger": "ObservableCreated",
  "condition": "observable.tlp < 3",
  "action": "RunAnalyzer",
  "analyzerList": [
    "AbuseIPDB_1_0",
    "MaxMind_GeoIP_3_0",
    "VirusTotal_GetReport_3_0",
    "URLhaus_2_0"
  ]
}
```
