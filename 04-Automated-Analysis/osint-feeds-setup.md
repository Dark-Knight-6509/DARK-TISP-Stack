# MISP OSINT Feed Setup Guide

**Document Reference:** TISP-04-01  
**Component:** MISP Feeds (automated IOC ingestion from public OSINT sources)

---

## 1. Available Free OSINT Feeds

The following feeds are configured via **MISP Administration → Feeds**. All are free and require no API keys.

| Feed Name | Provider | Format | URL | Update Frequency |
|-----------|----------|--------|-----|-----------------|
| CIRCL OSINT | CIRCL.lu | MISP | https://www.circl.lu/doc/misp/feed-osint | Hourly |
| Botvrij.eu | Botvrij | MISP | https://www.botvrij.eu/data/feed-osint | Daily |
| MISP Warning Lists | MISP Project | JSON | https://github.com/MISP/misp-warninglists | Weekly |
| Abuse.ch URLhaus | Abuse.ch | CSV | https://urlhaus.abuse.ch/downloads/csv_recent/ | 5 min |
| Abuse.ch MalwareBazaar | Abuse.ch | CSV | https://bazaar.abuse.ch/export/csv/recent/ | Daily |
| PhishTank | PhishTank | CSV | https://data.phishtank.com/data/online-valid.csv | Hourly |
| Feodo Tracker | Abuse.ch | CSV | https://feodotracker.abuse.ch/downloads/ipblocklist.csv | 5 min |
| SSLBL (Aggressive) | Abuse.ch | CSV | https://sslbl.abuse.ch/blacklist/sslipblacklist_aggressive.csv | 5 min |

---

## 2. Add Feeds via MISP UI

### 2.1 CIRCL OSINT Feed (MISP format)

```
Administration → Feeds → Add Feed

Name:              CIRCL OSINT Feed
Provider:          CIRCL
URL:               https://www.circl.lu/doc/misp/feed-osint
Input Source:      Network
Source Format:     MISP
Distribution:      This community only
Default Tag:       tlp:green
Caching enabled:   ✓
Publish:           ✗ (review before publish)
```

### 2.2 Add Feed via REST API (automated)

```bash
# Set your MISP automation key
MISP_URL="https://tisp.local"
MISP_KEY="<your-40-char-key>"

# Add Abuse.ch URLhaus feed
curl -fsS \
  -X POST "${MISP_URL}/feeds/add" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{
    "Feed": {
      "name": "Abuse.ch URLhaus",
      "provider": "Abuse.ch",
      "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
      "enabled": true,
      "distribution": 1,
      "source_format": "csv",
      "separator": ",",
      "header": "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
      "value": "url",
      "tag_id": 0,
      "default": true,
      "caching_enabled": true,
      "fixed_event": true,
      "publish": false,
      "override_ids": false,
      "delta_merge": true,
      "input_source": "network",
      "delete_local_file": false,
      "lookup_visible": true,
      "force_to_ids": true,
      "orgc_id": 1
    }
  }'

# Add Feodo Tracker C2 IP feed
curl -fsS \
  -X POST "${MISP_URL}/feeds/add" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{
    "Feed": {
      "name": "Feodo Tracker C2 IPs",
      "provider": "Abuse.ch",
      "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
      "enabled": true,
      "distribution": 1,
      "source_format": "csv",
      "separator": ",",
      "value": "ip_address",
      "tag_id": 0,
      "default": true,
      "caching_enabled": true,
      "fixed_event": true,
      "publish": false,
      "override_ids": true,
      "input_source": "network",
      "force_to_ids": true,
      "orgc_id": 1
    }
  }'
```

---

## 3. Configure Automatic Feed Fetching

MISP fetches feeds via its background worker scheduler. Enable this via:

```bash
# Enable feed caching cron
docker exec tisp-misp \
  /var/www/MISP/app/Console/cake Admin setSetting "MISP.enableFeedCorrelation" 1

docker exec tisp-misp \
  /var/www/MISP/app/Console/cake Admin setSetting "MISP.fetch_feeds_as_user" 1

# Trigger a manual feed pull now
docker exec tisp-misp \
  /var/www/MISP/app/Console/cake Server fetchFeeds --jobId 0

# Check background worker status
docker exec tisp-misp \
  /var/www/MISP/app/Console/cake Admin listWorkers
```

The cron expression inside the container at `/etc/cron.d/misp-cron` runs:
```
*/15 * * * *  www-data  /var/www/MISP/app/Console/cake Server fetchFeeds
```

---

## 4. Warning Lists (False Positive Reduction)

MISP Warning Lists flag commonly benign attributes (CDN IPs, trusted mailers) to prevent false IOC tagging.

```bash
# Enable all warning lists
curl -fsS \
  -X POST "${MISP_URL}/warninglists/toggleEnable" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"id": 0, "value": true}'

# Update from GitHub
curl -fsS \
  -X POST "${MISP_URL}/warninglists/update" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"
```

---

## 5. Feed Health Monitoring

```bash
# List all feeds with last fetch time
curl -fsS \
  "${MISP_URL}/feeds/index.json" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  | python3 -c "
import sys, json
feeds = json.load(sys.stdin)
for f in feeds:
    fd = f['Feed']
    print(f\"{fd['name']:<35} enabled={fd['enabled']}  last_fetched={fd.get('last_fetched','never')}\")
"
```
