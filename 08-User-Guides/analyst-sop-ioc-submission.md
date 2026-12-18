# SOP: IOC Submission to TISP

**Document Reference:** TISP-08-01  
**Applies To:** Threat Analysts (R04), IOC Contributors (R05)  
**Last Updated:** 2024-12-01

---

## 1. Purpose

This SOP defines the end-to-end process for submitting Indicators of Compromise (IOCs) to the TISP platform. Following this process ensures IOCs are correctly classified, TLP-labelled, anonymised where required, and of sufficient quality for other organisations to operationalise.

---

## 2. Pre-Submission Checklist

Before creating a MISP event, verify:

- [ ] The IOC was observed in your environment (not copied from public feeds without verification)
- [ ] The IOC has not already been submitted (search MISP first — see Section 3)
- [ ] PII has been removed or anonymised (email addresses, internal hostnames, RFC1918 IPs)
- [ ] You have selected the correct TLP level (see Section 4)
- [ ] You have an Admiralty Scale reliability and credibility rating ready

---

## 3. Search Before Submitting

Always search to avoid duplicate events:

**Via MISP UI:**
```
Search → Attribute Search
  Value: <your IOC value>
  Type:  (leave blank for all types)
```

**Via API:**
```bash
curl -fsS -X POST "${MISP_URL}/attributes/restSearch" \
  -H "Authorization: ${MISP_KEY}" \
  -H "Content-Type: application/json" \
  -d "{
    \"returnFormat\": \"json\",
    \"value\": \"185.220.101.47\",
    \"type\": \"ip-src\"
  }"
```

If a matching event exists, **add your corroborating attribute to the existing event** rather than creating a new one. This increases the multi-source confidence score.

---

## 4. TLP Selection Guide

| Scenario | TLP Level | MISP Distribution |
|----------|-----------|------------------|
| Publicly known IOC, safe to share broadly | WHITE | 0 – This community only |
| Share with TISP members, not publicly | GREEN | 1 – This community only |
| Share within TISP but do not redistribute | AMBER | 4 – Sharing group only |
| Share only with named partner (not External Guest) | AMBER+STRICT | 4 – specific SG |
| Host organisation only, do not share | RED | 0 – Your org only |

**When in doubt:** Choose AMBER. It can be downgraded after review; upgrading causes re-notification overhead.

---

## 5. Create a MISP Event

### 5.1 Via MISP UI

```
Events → Add Event

Distribution:   (see Section 4)
Threat Level:   High / Medium / Low / Undefined
Analysis:       Initial / Ongoing / Completed
Event Info:     [Campaign Name] – [Threat Type] – [Date]
                Example: "Emotet Campaign – Phishing – 2024-11-20"

Tags (required):
  - tlp:green (or appropriate level)
  - misp-galaxy:threat-actor="<actor name>" (if known)
  - admiralty-scale:source-reliability=B (adjust per below)
  - admiralty-scale:information-credibility=2 (adjust per below)
```

**Admiralty Scale reference:**

| Source Reliability (letter) | Meaning |
|----------------------------|---------|
| A | Completely reliable — multiple independent confirmations |
| B | Usually reliable — observed in your own environment |
| C | Fairly reliable — from a trusted peer |
| D | Not usually reliable — from an unknown source |
| E | Unreliable — suspected deception or error |
| F | Cannot be judged |

| Information Credibility (number) | Meaning |
|----------------------------------|---------|
| 1 | Confirmed by other sources |
| 2 | Probably true |
| 3 | Possibly true |
| 4 | Doubtful |
| 5 | Improbable |
| 6 | Cannot be judged |

### 5.2 Add Attributes

For each IOC, click **Add Attribute**:

```
Category:  Network activity  (for IPs/domains/URLs)
           Payload delivery  (for hashes/YARA)
           External analysis (for sandbox reports)

Type:      ip-src / ip-dst / domain / url / md5 / sha256 / yara / ja3-fingerprint-md5

Value:     <IOC value>

IDS flag:  ✓ (check this for network/host-based detection IOCs)

Comment:   Context: C2 server for Emotet, confirmed in network logs 2024-11-19
```

### 5.3 Mandatory Event Fields

Every MISP event must have:
1. TLP tag
2. At least one Admiralty Scale tag (reliability + credibility)
3. `Event Info` field following naming convention
4. At least one attribute with IDS flag set

---

## 6. PII Removal

Before publishing, run the anonymisation script if your event contains:
- Email addresses (`domain|ip`, `email-src`, `email-dst`, `target-email`)
- Internal IP addresses (RFC1918 ranges)
- Internal hostnames (`.local`, `.corp`, `.internal`, etc.)

```bash
# Run on a specific event (replace 42 with your event ID)
export MISP_URL="https://tisp.local"
export MISP_KEY="<your-key>"
export HMAC_SALT="<your-salt-from-env>"

# Dry run first — shows what would change
python3 anonymize_iocs.py --event-id 42 --dry-run --verbose

# Apply if satisfied
python3 anonymize_iocs.py --event-id 42 --verbose
```

---

## 7. Publish the Event

**Do not publish immediately.** Events go through a brief internal review:

1. Submit event (unpublished, Analysis = "Initial")
2. Add comment: `@reviewer: Ready for TLP/quality check`
3. Wait for reviewer (R03 SOC Lead) to change Analysis to "Ongoing" or "Completed"
4. Reviewer or Publisher (R04/R05) clicks **Publish**

Automation: Once published, MISP automatically:
- Syncs to sharing groups
- Creates a TheHive alert (via MISP connector, 5-min sync)
- Runs correlation against existing events

---

## 8. After Publishing

- Monitor for false positive reports from partner orgs (within 48h per DSA §5)
- If false positive is confirmed: change `IDS` flag to unchecked, add comment, do NOT delete the attribute (audit trail)
- Respond to TheHive alert if case is opened by another analyst
