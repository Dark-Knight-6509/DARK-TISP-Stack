# SOP: Searching IOCs and TLP Tagging

**Document Reference:** TISP-08-02  
**Applies To:** All analysts (R03–R06)  
**Last Updated:** 2024-12-01

---

## 1. Searching in MISP

### 1.1 UI Quick Search

The top search bar in MISP searches across event titles and attribute values:
```
🔍  185.220.101.47       → finds all events containing this IP
🔍  emotet               → finds events with "emotet" in title or attributes
🔍  domain:malware.site  → finds specific domain attributes
```

### 1.2 Attribute Search (Advanced)

```
Search → Attribute Search (or /attributes/index)

Value:          <exact value or wildcard>
Type:           ip-src / domain / url / md5 / sha256 / (all)
Category:       Network activity / Payload delivery / (all)
Tags:           tlp:green (to scope to shareable IOCs)
To IDS:         Yes (to find actionable detection IOCs only)
Published:      Yes
Date from/to:   (scope to recent events)
```

### 1.3 REST API Search Examples

```bash
MISP_URL="https://tisp.local"
MISP_KEY="<your-key>"

# Search for a specific IP across all events
curl -fsS -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "returnFormat": "json",
    "value": "185.220.101.47",
    "type": ["ip-src", "ip-dst"],
    "to_ids": true
  }' | python3 -m json.tool

# Search for all C2 IPs from last 7 days
curl -fsS -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "returnFormat": "json",
    "type": ["ip-src", "ip-dst"],
    "category": "Network activity",
    "to_ids": true,
    "date_from": "2024-11-13",
    "published": true,
    "tags": ["tlp:green", "tlp:amber"]
  }' | python3 -c "
import sys, json
resp = json.load(sys.stdin)
attrs = resp.get('response', {}).get('Attribute', [])
print(f'Results: {len(attrs)}')
for a in attrs[:20]:
    print(f'  {a[\"type\"]:<20}  {a[\"value\"]:<40}  event:{a[\"event_id\"]}')
"

# Search by threat actor galaxy tag
curl -fsS -X POST "${MISP_URL}/events/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "returnFormat": "json",
    "tags": ["misp-galaxy:threat-actor=\"TA542\""],
    "published": true
  }'

# Full-text search across all event metadata
curl -fsS \
  "${MISP_URL}/events/index?searchall=cobalt+strike&limit=20" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"
```

---

## 2. TLP Tagging Rules

### 2.1 Tagging a New Event

Tags are applied from two levels:
- **Event-level tags** apply to the entire event and all its attributes
- **Attribute-level tags** can restrict individual IOCs more tightly than the event

The effective TLP for an attribute is the **more restrictive** of event and attribute tags.

```
Example:
  Event TLP: GREEN       → Attribute without its own TLP tag: effective = GREEN
  Event TLP: GREEN       → Attribute tagged TLP:AMBER: effective = AMBER
  Event TLP: AMBER       → Attribute tagged TLP:GREEN: effective = AMBER (event wins)
```

### 2.2 Adding Tags via UI

```
Event view → Tags row → (pencil icon) → search "tlp:"
```

Required tags per TISP policy:
- One `tlp:*` tag at event level
- One `admiralty-scale:source-reliability=*` tag
- One `admiralty-scale:information-credibility=*` tag

Optional but strongly recommended:
- `misp-galaxy:threat-actor="<name>"`
- `misp-galaxy:malware="<name>"`
- `mitre-attack:enterprise-attack:technique:T<xxxx>`

### 2.3 Adding Tags via API

```bash
# Add TLP:GREEN tag to event ID 42
curl -fsS -X POST "${MISP_URL}/events/addTag/42/tlp:green" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"

# Add Admiralty Scale tags
curl -fsS -X POST "${MISP_URL}/events/addTag/42/admiralty-scale:source-reliability=\"B\"" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"

curl -fsS -X POST "${MISP_URL}/events/addTag/42/admiralty-scale:information-credibility=\"2\"" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"

# Remove a tag
curl -fsS -X POST "${MISP_URL}/events/removeTag/42/tlp:white" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json"
```

---

## 3. Using Sharing Groups

Sharing groups control which organisations see TLP:AMBER events.

### 3.1 Available Sharing Groups

| Group Name | Members | Use For |
|-----------|---------|---------|
| Partners A+B | FinCorp SOC, TelcoGuard SOC | TLP:AMBER: partner-to-partner intel |
| Public A+B+C | All three orgs | TLP:WHITE/GREEN intel visible to all |

### 3.2 Apply Sharing Group to Event

```
Event → Edit → Distribution: Sharing group → Select: "Partners A+B"
```

Or via API:
```bash
# Get sharing group IDs
curl -fsS "${MISP_URL}/sharing_groups/index.json" \
  -H "Authorization: ${MISP_KEY}" | python3 -c \
  "import sys,json; [print(sg['SharingGroup']['id'], sg['SharingGroup']['name']) for sg in json.load(sys.stdin)]"

# Update event to use sharing group (replace 42 with event ID, 1 with SG ID)
curl -fsS -X POST "${MISP_URL}/events/edit/42" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"Event": {"distribution": "4", "sharing_group_id": "1"}}'
```

---

## 4. Verifying Your Search Permissions

Your Keycloak group controls what TLP levels you can see. If you receive 0 results for an expected IOC:

```bash
# Check your user's TLP access
curl -fsS "${MISP_URL}/users/view/me.json" \
  -H "Authorization: ${MISP_KEY}" | python3 -c \
  "import sys,json; u=json.load(sys.stdin)['User']; print(f\"Org: {u['org_id']}  Role: {u['role_id']}\")"
```

| Role ID | Role Name | MISP Access |
|---------|-----------|-------------|
| 1 | Admin | All events including RED |
| 2 | Org Admin | All events in own org + sharing groups |
| 3 | User | Shared events matching your distribution access |
| 4 | Publisher | Same as User + can publish |
| 6 | Read Only | Only published TLP:WHITE/GREEN events |
