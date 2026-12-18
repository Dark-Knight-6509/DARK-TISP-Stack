# TISP Executive Intelligence Report

**Classification:** TLP:AMBER – Restricted to participating organisations  
**Report Period:** `{{REPORT_PERIOD_START}}` to `{{REPORT_PERIOD_END}}`  
**Prepared by:** `{{ANALYST_NAME}}` (`{{ORG_NAME}}`)  
**Report ID:** TISP-EXR-`{{YYYYMM}}`-`{{SEQ_NUMBER}}`  
**Issued:** `{{ISSUE_DATE}}`  
**Next report:** `{{NEXT_REPORT_DATE}}`

---

## Executive Summary

> _2–4 sentences. Headline threat picture this period. Most significant campaign, sector, or geographic focus. What changed vs last period._

During `{{REPORT_PERIOD}}`, the TISP platform observed **`{{TOTAL_EVENTS}}`** shared threat intelligence events across `{{ACTIVE_ORG_COUNT}}` participating organisations, yielding **`{{HIGH_CONF_IOCS}}`** high-confidence indicators of compromise (confidence score ≥ 0.7). The dominant threat vector was **`{{TOP_THREAT_VECTOR}}`**, with `{{CAMPAIGN_NAME}}` representing the highest-impact campaign observed this period.

Recommended immediate action: `{{TOP_RECOMMENDATION}}`.

---

## 1. Threat Landscape Overview

### 1.1 Event Volume Trend

| Period | Events Shared | High-Conf IOCs | Orgs Contributing | New Threat Actors |
|--------|--------------|----------------|-------------------|------------------|
| `{{PERIOD_MINUS_3}}` | `{{VOL_M3}}` | `{{HC_M3}}` | `{{ORGS_M3}}` | `{{TA_M3}}` |
| `{{PERIOD_MINUS_2}}` | `{{VOL_M2}}` | `{{HC_M2}}` | `{{ORGS_M2}}` | `{{TA_M2}}` |
| `{{PERIOD_MINUS_1}}` | `{{VOL_M1}}` | `{{HC_M1}}` | `{{ORGS_M1}}` | `{{TA_M1}}` |
| **`{{CURRENT_PERIOD}}`** | **`{{VOL_NOW}}`** | **`{{HC_NOW}}`** | **`{{ORGS_NOW}}`** | **`{{TA_NOW}}`** |

> **Trend interpretation:** `{{VOLUME_TREND_COMMENTARY}}`

### 1.2 Top Threat Categories

| Rank | Threat Category | IOC Count | % of Total | Change vs Prior Period |
|------|----------------|-----------|-----------|----------------------|
| 1 | `{{CAT_1}}` | `{{CAT1_COUNT}}` | `{{CAT1_PCT}}%` | `{{CAT1_DELTA}}` |
| 2 | `{{CAT_2}}` | `{{CAT2_COUNT}}` | `{{CAT2_PCT}}%` | `{{CAT2_DELTA}}` |
| 3 | `{{CAT_3}}` | `{{CAT3_COUNT}}` | `{{CAT3_PCT}}%` | `{{CAT3_DELTA}}` |
| 4 | `{{CAT_4}}` | `{{CAT4_COUNT}}` | `{{CAT4_PCT}}%` | `{{CAT4_DELTA}}` |
| 5 | `{{CAT_5}}` | `{{CAT5_COUNT}}` | `{{CAT5_PCT}}%` | `{{CAT5_DELTA}}` |

---

## 2. Campaign Intelligence

### 2.1 Priority 1 Campaign: `{{CAMPAIGN_NAME}}`

| Field | Value |
|-------|-------|
| **Campaign ID** | `{{CAMPAIGN_ID}}` |
| **Threat Actor** | `{{THREAT_ACTOR}}` (Confidence: `{{TA_CONFIDENCE}}`) |
| **Active Since** | `{{CAMPAIGN_START_DATE}}` |
| **Targeted Sectors** | `{{TARGET_SECTORS}}` |
| **Primary TTP** | `{{MITRE_TACTIC}}` / `{{MITRE_TECHNIQUE}}` |
| **TLP** | `{{CAMPAIGN_TLP}}` |
| **Contributing Orgs** | `{{CONTRIBUTING_ORGS}}` |

**Campaign Description:**

`{{CAMPAIGN_NARRATIVE}}`

**Key IOCs (high-confidence only):**

| IOC Value | Type | Confidence | First Seen | MISP Event |
|-----------|------|-----------|------------|-----------|
| `{{IOC_1_VALUE}}` | `{{IOC_1_TYPE}}` | `{{IOC_1_CONF}}` | `{{IOC_1_DATE}}` | `{{IOC_1_EVENT}}` |
| `{{IOC_2_VALUE}}` | `{{IOC_2_TYPE}}` | `{{IOC_2_CONF}}` | `{{IOC_2_DATE}}` | `{{IOC_2_EVENT}}` |
| `{{IOC_3_VALUE}}` | `{{IOC_3_TYPE}}` | `{{IOC_3_CONF}}` | `{{IOC_3_DATE}}` | `{{IOC_3_EVENT}}` |

**MITRE ATT&CK Techniques Observed:**

| Tactic | Technique | Description |
|--------|-----------|-------------|
| `{{TACTIC_1}}` | `{{TECHNIQUE_1}}` | `{{TECHNIQUE_1_DESC}}` |
| `{{TACTIC_2}}` | `{{TECHNIQUE_2}}` | `{{TECHNIQUE_2_DESC}}` |
| `{{TACTIC_3}}` | `{{TECHNIQUE_3}}` | `{{TECHNIQUE_3_DESC}}` |

**Recommended Defensive Actions:**

1. `{{ACTION_1}}`
2. `{{ACTION_2}}`
3. `{{ACTION_3}}`

---

### 2.2 Priority 2 Campaign: `{{CAMPAIGN_2_NAME}}`

> _Repeat structure from 2.1 for second-priority campaign._

---

## 3. Geographic Distribution

| Region | IOC Count | Primary Threat Type | Notable Countries |
|--------|-----------|-------------------|-------------------|
| `{{GEO_1}}` | `{{GEO1_COUNT}}` | `{{GEO1_TYPE}}` | `{{GEO1_COUNTRIES}}` |
| `{{GEO_2}}` | `{{GEO2_COUNT}}` | `{{GEO2_TYPE}}` | `{{GEO2_COUNTRIES}}` |
| `{{GEO_3}}` | `{{GEO3_COUNT}}` | `{{GEO3_TYPE}}` | `{{GEO3_COUNTRIES}}` |

---

## 4. Platform Health Metrics

| Metric | Value | Target | Status |
|--------|-------|--------|--------|
| Events submitted | `{{EVENTS_SUBMITTED}}` | ≥ 10/week | `{{STATUS_1}}` |
| Average IOC quality score | `{{AVG_SCORE}}` | ≥ 0.65 | `{{STATUS_2}}` |
| False positive rate | `{{FP_RATE}}%` | ≤ 2% | `{{STATUS_3}}` |
| Mean time to share after detection | `{{MTTS}}` hours | ≤ 4h | `{{STATUS_4}}` |
| Active Cortex analyses this period | `{{CORTEX_COUNT}}` | — | — |
| TheHive cases opened | `{{TH_CASES}}` | — | — |
| TheHive cases closed | `{{TH_CLOSED}}` | — | — |
| Suricata rules active | `{{SURICATE_RULES}}` | — | — |

---

## 5. Organisation Contribution Summary

| Organisation | Tier | Events Submitted | IOCs Shared | Avg Quality | Alerts Received |
|-------------|------|-----------------|-------------|-------------|----------------|
| FinCorp SOC | T1 (Host) | `{{FC_EVENTS}}` | `{{FC_IOCS}}` | `{{FC_QUAL}}` | `{{FC_ALERTS}}` |
| TelcoGuard SOC | T2 (Partner) | `{{TG_EVENTS}}` | `{{TG_IOCS}}` | `{{TG_QUAL}}` | `{{TG_ALERTS}}` |
| External Guest | T3 (Guest) | `{{EG_EVENTS}}` | `{{EG_IOCS}}` | — | `{{EG_ALERTS}}` |

---

## 6. Recommendations

### 6.1 Immediate Actions (0–72 hours)

| Priority | Action | Responsible | Due |
|----------|--------|-------------|-----|
| P1 | `{{IMM_ACTION_1}}` | `{{IMM_RESP_1}}` | `{{IMM_DUE_1}}` |
| P1 | `{{IMM_ACTION_2}}` | `{{IMM_RESP_2}}` | `{{IMM_DUE_2}}` |
| P2 | `{{IMM_ACTION_3}}` | `{{IMM_RESP_3}}` | `{{IMM_DUE_3}}` |

### 6.2 Short-term Actions (1–2 weeks)

1. `{{SHORT_ACTION_1}}`
2. `{{SHORT_ACTION_2}}`
3. `{{SHORT_ACTION_3}}`

### 6.3 Strategic Recommendations (1–3 months)

1. `{{STRAT_REC_1}}`
2. `{{STRAT_REC_2}}`

---

## 7. Appendix: Methodology

### 7.1 Confidence Scoring

IOC confidence scores are computed as:

```
Final Score = Corroboration(org_count, event_count)
            × TimeDecay(last_seen, half_life=14 days)
            × AdmiraltyReliability(tags)
```

| Score Range | Interpretation |
|------------|----------------|
| 0.80 – 1.00 | High – Block/alert immediately |
| 0.60 – 0.79 | Medium-High – Alert with investigation |
| 0.40 – 0.59 | Medium – Monitor and correlate |
| 0.20 – 0.39 | Low – Informational only |
| < 0.20 | Very Low – Do not operationalise |

### 7.2 Data Sources

- MISP platform (tisp.local): primary IOC repository
- OSINT feeds: CIRCL, Abuse.ch URLhaus/Feodo/SSLBL, PhishTank
- TheHive 5: incident case correlation
- Cortex: automated enrichment (VirusTotal, AbuseIPDB, MaxMind, URLhaus)

### 7.3 TLP Handling

This report is classified **TLP:AMBER**. Recipients may share with their own organisation but not externally. IOC values marked TLP:RED in the appendix are redacted.

---

## Distribution List

| Organisation | Contact | Method |
|-------------|---------|--------|
| FinCorp SOC | `{{FC_CONTACT}}` | Secure email |
| TelcoGuard SOC | `{{TG_CONTACT}}` | Secure email |
| TISP Platform Admin | `{{ADMIN_CONTACT}}` | Internal |

---

*This report was generated from the TISP platform. All IOCs were validated against MISP warning lists before inclusion. For questions contact: `{{ANALYST_EMAIL}}`*
