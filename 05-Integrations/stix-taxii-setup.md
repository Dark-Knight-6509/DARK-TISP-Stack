# STIX 2.1 / TAXII 2.1 Integration Guide

**Document Reference:** TISP-05-01 (rev. 2 — DARK-TISP)
**Components:** MISP STIX 2.1 export · OASIS *medallion* TAXII 2.1 server · DARK-TISP `taxii-sync` publisher

> **Correction to revision 1.** Revision 1 of this guide stated that MISP exposes a
> built-in `/taxii2/` server. It does not. MISP exports STIX 2.1 (`restSearch`,
> `returnFormat=stix2`) and can *push* to external TAXII servers, but standards-based
> consumers need a separate TAXII 2.1 server. Revision 2 adds one.

---

## 1. Architecture

```
SIEM / SOAR / TIP           nginx :443 (TLS)                     tisp-app (internal)
(Splunk, Sentinel,   GET    /taxii/taxii2/      ---> medallion   <--- POST objects --- taxii-sync
 OpenCTI, MISP ...)  ---->  /taxii/tisp/...          (TAXII 2.1)                          |
                            POST/PUT/DELETE: 403                                         | restSearch stix2
                                                                                          v
                                                                                        MISP
```

| Element | Value |
|---------|-------|
| Discovery URL | `https://<DOMAIN>/taxii/taxii2/` |
| API root | `https://<DOMAIN>/taxii/tisp/` |
| Collection | `TISP Shared Indicators` — id = `TAXII_COLLECTION_ID` in `.env` |
| Media types | `application/taxii+json;version=2.1`, `application/stix+json;version=2.1` |
| Consumer account | `TAXII_READER_USER` / `TAXII_READER_PASSWORD` (HTTP Basic, read-only via gateway) |
| Publisher account | `TAXII_ADMIN_USER` — used only inside `tisp-app` by `taxii-sync` |
| Publication rule | Published MISP events tagged `tlp:clear`, `tlp:white` or `tlp:green`, last `TAXII_LOOKBACK_DAYS` (90) days, warning-listed values excluded |
| Sync interval | `TAXII_SYNC_INTERVAL` seconds (900) + on demand |

TLP enforcement is applied twice: in the MISP query (only CLEAR/WHITE/GREEN tags)
and again on the STIX output (any object carrying a TLP:AMBER, AMBER+STRICT or RED
marking is dropped). `TAXII_MAX_TLP` above GREEN is capped at GREEN.

---

## 2. Deployment

The TAXII server and publisher are part of the core stack and are configured by
DARK-TISP — no manual steps:

```powershell
.\dark-tisp.ps1                 # full setup, includes TAXII
.\dark-tisp.ps1 taxii status    # count published STIX objects
.\dark-tisp.ps1 taxii sync      # publish now (instead of waiting for the interval)
```

Rendered files: `01-Architecture/runtime/conf/medallion.json` (users, backend) and
`medallion-data.json` (discovery, API root, collection). The image is built from
`DARK-TISP/taxii/Dockerfile` (medallion 3.0.0 under gunicorn, non-root user).

Medallion's memory backend is a projection of MISP: after a restart the publisher
repopulates it on the next cycle (re-sends are de-duplicated by object id + version).

---

## 3. Consuming the feed

### 3.1 Discovery and collections

```bash
DOMAIN=tisp.local
AUTH="taxii-reader:<TAXII_READER_PASSWORD>"
H='Accept: application/taxii+json;version=2.1'

curl -s --cacert 01-Architecture/runtime/certs/tisp-ca.crt -u "$AUTH" -H "$H" \
  "https://$DOMAIN/taxii/taxii2/"

curl -s --cacert 01-Architecture/runtime/certs/tisp-ca.crt -u "$AUTH" -H "$H" \
  "https://$DOMAIN/taxii/tisp/collections/"
```

Expected discovery response:

```json
{
  "title": "TISP TAXII 2.1 Server",
  "default": "https://tisp.local/taxii/tisp/",
  "api_roots": ["https://tisp.local/taxii/tisp/"]
}
```

### 3.2 Polling objects (incremental)

```bash
CID=<TAXII_COLLECTION_ID>
curl -s --cacert 01-Architecture/runtime/certs/tisp-ca.crt -u "$AUTH" -H "$H" \
  "https://$DOMAIN/taxii/tisp/collections/$CID/objects/?limit=100&match[type]=indicator&added_after=2026-01-01T00:00:00Z"
```

Page with the returned `next` value while `"more": true`.

### 3.3 Python consumer (taxii2-client)

```python
from taxii2client.v21 import Server, as_pages

server = Server("https://tisp.local/taxii/taxii2/", user="taxii-reader",
                password="<TAXII_READER_PASSWORD>", verify="01-Architecture/runtime/certs/tisp-ca.crt")
collection = server.default.collections[0]
for envelope in as_pages(collection.get_objects, per_request=100):
    for obj in envelope.get("objects", []):
        if obj["type"] == "indicator":
            print(obj["pattern"])
```

### 3.4 SIEM / SOAR connectors

| Product | Connector | Settings |
|---------|-----------|----------|
| Microsoft Sentinel | Threat Intelligence – TAXII | API root `https://<DOMAIN>/taxii/tisp/`, collection id, reader credentials |
| Splunk ES | Threat Intelligence Management – TAXII 2.1 | Discovery URL + collection |
| OpenCTI | TAXII2 connector (or the built-in MISP connector, profile `opencti`) | Discovery URL, version 2.1 |
| Elastic Security | Threat Intel – TAXII via Filebeat `threatintel` module | Discovery URL + collection |

The consumer host must trust `tisp-ca.crt` (or the CA that signs your production certificate).

---

## 4. STIX 2.1 export directly from MISP

```powershell
.\dark-tisp.ps1 export stix --tlp GREEN --days 30   # -> reports\tisp-stix21-<timestamp>.json
```

Equivalent REST call:

```bash
curl -s --cacert 01-Architecture/runtime/certs/tisp-ca.crt \
  -H "Authorization: <MISP key>" -H "Accept: application/json" -H "Content-Type: application/json" \
  -X POST "https://$DOMAIN/events/restSearch" \
  -d '{"returnFormat":"stix2","stix-version":"2.1","published":true,"tags":["tlp:clear","tlp:white","tlp:green"],"publish_timestamp":"30d"}'
```

---

## 5. Verification checklist

| # | Check | How | Expected |
|---|-------|-----|----------|
| 1 | Discovery requires authentication | `curl -H "$H" https://$DOMAIN/taxii/taxii2/` | HTTP 401 |
| 2 | Reader can list collections | §3.1 | `TISP Shared Indicators` |
| 3 | External writes blocked | `curl -X POST -u "$AUTH" .../objects/` | HTTP 403 |
| 4 | GREEN indicator published | self-test TC-09 | indicator id present |
| 5 | AMBER indicator withheld | self-test TC-09 | not present |
| 6 | STIX objects are 2.1 | `spec_version` | `2.1` |

All six are automated in `dark-tisp test` (SV-09 offline, TC-09 live).
