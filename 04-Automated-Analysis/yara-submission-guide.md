# YARA Rule Submission and Automated Correlation Guide

**Document Reference:** TISP-04-03  
**Component:** MISP YARA rules + Cortex YARA analyzer

---

## 1. YARA Rule Format for MISP

MISP stores YARA rules as attributes of type `yara` within events. Each rule must:
- Compile cleanly with YARA 4.x
- Include author, date, description, and TLP metadata fields
- Reference specific threat actors or campaigns where known

### 1.1 Standard TISP YARA Template

```yara
/*
 * Rule: TISP_<CAMPAIGN>_<INDICATOR>
 * Author: <Analyst Name> (<Org Name>)
 * Date: YYYY-MM-DD
 * Description: Detects <malware/campaign> based on <what it matches>
 * TLP: GREEN
 * Reference: <URL or internal case ID>
 * MITRE ATT&CK: T<xxxx>.<xxx>
 * Version: 1.0
 */

rule TISP_Emotet_NetworkComm_2024 {
    meta:
        description  = "Detects Emotet C2 HTTP beacon pattern"
        author       = "Alex Hunter - FinCorp SOC"
        date         = "2024-11-20"
        tlp          = "GREEN"
        reference    = "https://any.run/report/abc123"
        mitre_attack = "T1071.001"
        version      = "1.0"
        confidence   = "80"

    strings:
        $ua1    = "Mozilla/4.0 (compatible; MSIE 7.0;" ascii
        $ua2    = "Mozilla/5.0 (Windows NT" ascii
        $cookie = /Cookie: [A-Za-z0-9+\/=]{20,100}\r\n/ wide ascii
        $post   = "POST /" ascii
        $hex1   = { 50 4F 53 54 20 2F [2-30] 48 54 54 50 2F }

    condition:
        uint16(0) == 0x4550 and  // PE file
        filesize < 2MB and
        (($ua1 or $ua2) and $cookie and $post) or
        $hex1
}

rule TISP_Cobalt_Beacon_Config {
    meta:
        description  = "Detects Cobalt Strike beacon configuration block"
        author       = "Blake Reeves - TelcoGuard SOC"
        date         = "2024-10-15"
        tlp          = "AMBER"
        reference    = "Internal Case TG-2024-089"
        mitre_attack = "T1055.001"
        version      = "2.1"
        confidence   = "95"

    strings:
        $magic1  = { 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 }
        $xorkey  = { 69 68 6F 69 68 6F 69 }
        $beacon1 = "MZ" ascii
        $cfg1    = { 2E 2E 2E [1-3] 00 00 00 }

    condition:
        all of them and filesize < 500KB
}
```

---

## 2. Submit YARA Rule to MISP

### 2.1 Via MISP UI

```
Events → Add Event → Add Attribute
  Category: Payload delivery
  Type:      yara
  Value:     [paste YARA rule]
  IDS:       ✓ (auto-detection)
  Comment:   Campaign: Emotet, Confidence: 80%
  Tags:      tlp:green, misp-galaxy:threat-actor="TA542"
```

### 2.2 Via REST API

```bash
MISP_URL="https://tisp.local"
MISP_KEY="<automation-key>"
EVENT_ID=42

# Read YARA rule from file
YARA_CONTENT=$(cat << 'EOF'
rule TISP_Test_Rule {
    meta:
        description = "Test YARA rule"
        tlp = "GREEN"
    strings:
        $test = "malicious_string" ascii wide
    condition:
        any of them
}
EOF
)

curl -fsS \
  -X POST "${MISP_URL}/attributes/add/${EVENT_ID}" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d "$(jq -n \
    --arg val "$YARA_CONTENT" \
    '{
      "Attribute": {
        "category": "Payload delivery",
        "type": "yara",
        "value": $val,
        "to_ids": true,
        "comment": "TISP YARA rule v1.0",
        "distribution": 1
      }
    }'
  )"
```

---

## 3. Export YARA Rules from MISP

```bash
# Export all YARA attributes as a combined rules file
curl -fsS \
  -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{
    "returnFormat": "yara",
    "type": "yara",
    "to_ids": 1,
    "published": 1
  }' \
  -o /tmp/tisp-rules.yar

# Verify rules compile
yara --compile-rules /tmp/tisp-rules.yar /dev/null && echo "All rules valid."
```

---

## 4. Automated YARA Correlation in Cortex

When a file observable is uploaded to TheHive, Cortex's `Yara_2_0` analyzer runs all enabled rules against it automatically.

```bash
# Download YARA rules from MISP into Cortex
docker exec tisp-cortex sh -c "
  curl -fsS \
    -X POST http://tisp-misp/attributes/restSearch \
    -H 'Authorization: ${MISP_AUTOMATION_KEY}' \
    -H 'Accept: application/json' \
    -H 'Content-Type: application/json' \
    -d '{\"returnFormat\":\"yara\",\"type\":\"yara\",\"to_ids\":1,\"published\":1}' \
    -o /opt/cortex/data/tisp-rules.yar
"

# Verify rule count
docker exec tisp-cortex grep -c '^rule ' /opt/cortex/data/tisp-rules.yar
```

---

## 5. Automated Correlation Script

```bash
#!/usr/bin/env bash
# yara_correlate.sh – Run TISP YARA rules against a sample and create a TheHive case

SAMPLE="$1"
RULES="/tmp/tisp-rules.yar"
TH_URL="https://tisp.local/thehive"
TH_KEY="<thehive-key>"

# Pull fresh rules from MISP
curl -fsS -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"returnFormat":"yara","type":"yara","to_ids":1}' -o "$RULES"

# Run YARA
HITS=$(yara -s "$RULES" "$SAMPLE" 2>/dev/null)

if [[ -n "$HITS" ]]; then
  RULE_NAMES=$(echo "$HITS" | awk '{print $1}' | sort -u | tr '\n' ',')
  echo "YARA matches: $RULE_NAMES"

  # Create TheHive alert
  curl -fsS -X POST "${TH_URL}/api/v1/alert" \
    -H "Authorization: Bearer ${TH_KEY}" \
    -H "Content-Type: application/json" \
    -d "$(jq -n \
      --arg title "YARA Hit on $(basename $SAMPLE)" \
      --arg desc "Rules matched: $RULE_NAMES" \
      '{
        "type": "tisp-yara",
        "source": "yara_correlate",
        "sourceRef": "yara-auto",
        "title": $title,
        "description": $desc,
        "severity": 2,
        "tlp": 2,
        "tags": ["yara", "automated"]
      }'
    )"
fi
```
