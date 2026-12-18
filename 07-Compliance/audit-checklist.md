# TISP Platform Audit Checklist

**Document Reference:** TISP-07-02  
**Review Frequency:** Quarterly (automated items monthly)  
**Checklist Owner:** TISP Platform Admin (R01)

---

## Section 1 – Infrastructure Security

### 1.1 TLS / Network

- [ ] `curl -fsS -o /dev/null -w "%{http_code}" http://tisp.local/` returns `301` (HTTP→HTTPS redirect)
- [ ] `curl -v https://tisp.local/ 2>&1 | grep "TLSv1\."` shows only `TLSv1.3` or `TLSv1.2`
- [ ] `curl -v https://tisp.local/ 2>&1 | grep "Strict-Transport"` shows `max-age=31536000`
- [ ] `curl -v https://tisp.local/ 2>&1 | grep "X-Frame-Options"` shows `DENY`
- [ ] `curl -v https://tisp.local/ 2>&1 | grep "Content-Security-Policy"` is present
- [ ] `curl -v https://tisp.local/ 2>&1 | grep "X-Content-Type-Options"` shows `nosniff`
- [ ] No services except Nginx (443) are exposed on host network: `docker compose ps --format '{{.Ports}}'`
- [ ] MariaDB port 3306 is NOT exposed: check compose file or `netstat -an | grep 3306`

### 1.2 Encryption

- [ ] MariaDB encryption active:
  ```sql
  -- Run inside tisp-misp-db:
  SELECT TABLE_SCHEMA, TABLE_NAME, CREATE_OPTIONS
  FROM information_schema.TABLES
  WHERE CREATE_OPTIONS LIKE '%ENCRYPTED%';
  ```
  Expect: `misp` database tables show `ENCRYPTED=YES`

- [ ] MariaDB encryption threads running:
  ```sql
  SHOW STATUS LIKE 'innodb_num_pages_encrypted';
  ```
  Expect: value > 0

- [ ] Keyfile permissions are 600:
  ```bash
  docker exec tisp-misp-db stat -c "%a" /etc/mysql/encryption/keyfile.enc
  ```
  Expect: `600`

---

## Section 2 – Identity and Access Management

### 2.1 Keycloak Configuration

- [ ] Brute force protection enabled:
  ```bash
  curl -fsS "https://tisp.local/auth/admin/realms/tisp" \
    -H "Authorization: Bearer ${KC_TOKEN}" | python3 -c \
    "import sys,json; d=json.load(sys.stdin); print('brute_force:', d['bruteForceProtected'])"
  ```
  Expect: `brute_force: True`

- [ ] MFA is REQUIRED (not Optional) in tisp-browser auth flow:
  ```bash
  curl -fsS "https://tisp.local/auth/admin/realms/tisp/authentication/flows/tisp-browser/executions" \
    -H "Authorization: Bearer ${KC_TOKEN}" | python3 -c \
    "import sys,json; [print(e['providerId'], e['requirement']) for e in json.load(sys.stdin)]"
  ```
  Expect: `auth-otp-form REQUIRED`

- [ ] Password policy enforced (length ≥ 12, upper, lower, digit, special):
  ```bash
  curl -fsS "https://tisp.local/auth/admin/realms/tisp" \
    -H "Authorization: Bearer ${KC_TOKEN}" | python3 -c \
    "import sys,json; print(json.load(sys.stdin)['passwordPolicy'])"
  ```

- [ ] No user has the `tisp-platform-admin` role except intended admins:
  ```bash
  curl -fsS "https://tisp.local/auth/admin/realms/tisp/roles/tisp-platform-admin/users" \
    -H "Authorization: Bearer ${KC_TOKEN}" | python3 -c \
    "import sys,json; [print(u['username']) for u in json.load(sys.stdin)]"
  ```

### 2.2 RBAC Verification

- [ ] Guest user (Org C) cannot access TLP:AMBER events:
  ```bash
  # Log in as guest-c1 and attempt to fetch AMBER events
  # Expect: 403 Forbidden or empty result set
  ```

- [ ] No accounts older than 90 days have not logged in (stale accounts):
  ```bash
  curl -fsS "https://tisp.local/auth/admin/realms/tisp/users?max=200" \
    -H "Authorization: Bearer ${KC_TOKEN}" | python3 -c "
  import sys, json
  from datetime import datetime, timezone
  users = json.load(sys.stdin)
  stale_cutoff = int(datetime.now(timezone.utc).timestamp() * 1000) - (90 * 86400 * 1000)
  for u in users:
      last = u.get('notBefore', u.get('createdTimestamp', 0))
      if last < stale_cutoff and u.get('enabled', True):
          print(f'STALE: {u[\"username\"]}  created={u[\"createdTimestamp\"]}')
  "
  ```

---

## Section 3 – Data Quality and Sharing

### 3.1 TLP Enforcement

- [ ] All published MISP events have at least one TLP tag:
  ```bash
  curl -fsS -X POST "${MISP_URL}/events/restSearch" \
    -H "Authorization: ${MISP_KEY}" \
    -H "Content-Type: application/json" \
    -d '{"returnFormat":"json","published":true,"tags":["!tlp:white","!tlp:green","!tlp:amber","!tlp:red"],"limit":5}' \
    | python3 -c "import sys,json; e=json.load(sys.stdin).get('response',[]); print(f'Events without TLP tag: {len(e)}')"
  ```
  Expect: 0 events without TLP tag

- [ ] No TLP:RED events have distribution > 0 (host-only):
  ```bash
  curl -fsS -X POST "${MISP_URL}/events/restSearch" \
    -H "Authorization: ${MISP_KEY}" \
    -H "Content-Type: application/json" \
    -d '{"returnFormat":"json","tags":["tlp:red"],"distribution":"1"}' \
    | python3 -c "import sys,json; e=json.load(sys.stdin).get('response',[]); print(f'TLP:RED events with distribution>0: {len(e)}')"
  ```
  Expect: 0

### 3.2 IOC Quality

- [ ] IOC anonymisation script ran without errors in last 24h:
  ```bash
  # Check script log in Kibana:
  # tisp.service: "misp-scripts" and event.outcome: "failure" | last 24h
  ```

- [ ] Warning lists are enabled and up-to-date:
  ```bash
  curl -fsS "${MISP_URL}/warninglists/index.json" \
    -H "Authorization: ${MISP_KEY}" | python3 -c \
    "import sys,json; wl=json.load(sys.stdin); print(f'Lists: {len(wl)}, enabled: {sum(1 for w in wl if w[\"Warninglist\"][\"enabled\"])}')"
  ```
  Expect: enabled count matches total count

---

## Section 4 – Logging and Monitoring

### 4.1 Audit Log Coverage

- [ ] Elasticsearch has recent logs from all services:
  ```bash
  ES_URL="http://localhost:9200"   # as seen inside tisp-elasticsearch
  for svc in nginx keycloak misp thehive cortex; do
    COUNT=$(curl -fsS -u "elastic:${ELASTIC_PASSWORD}" \
      "${ES_URL}/tisp-audit-*/_count?q=tisp.service:${svc}" | python3 -c \
      "import sys,json; print(json.load(sys.stdin)['count'])")
    echo "${svc}: ${COUNT} docs"
  done
  ```
  Expect: all services have > 0 docs

- [ ] No audit gaps longer than 15 minutes in last 24h:
  ```
  Kibana KQL: tisp.service: * | date_histogram(@timestamp, 15m) | where count == 0
  ```

### 4.2 Alert Verification

- [ ] Rate limiting is functioning:
  ```bash
  # Trigger 10 rapid login attempts; check for 429 in logs
  for i in $(seq 1 10); do
    curl -fsS -o /dev/null -w "%{http_code}\n" \
      -X POST https://tisp.local/users/login \
      -d "data[User][email]=test@test.com&data[User][password]=wrong"
  done
  # Expect: at least one 429 response
  ```

---

## Section 5 – Incident Response Readiness

- [ ] TheHive has at least one active playbook/template defined
- [ ] Cortex has at least 3 analyzers enabled and operational:
  ```bash
  curl -fsS "https://tisp.local/cortex/api/analyzer" \
    -H "Authorization: Bearer ${CORTEX_API_KEY}" | python3 -c \
    "import sys,json; a=json.load(sys.stdin); print(f'Enabled analyzers: {len([x for x in a if x.get(\"status\")==\"Success\"])}')"
  ```
- [ ] Contact list in DSA §14 is current (verify annually)
- [ ] Incident notification template (DSA Annex C) is accessible to all R01/R02 users
- [ ] Last full platform backup was performed within 7 days

---

## Section 6 – Quarterly Access Review

| User | Org | Current Role | Last Login | Action Required |
|------|-----|-------------|------------|----------------|
| admin | TISP | R01 | `{{date}}` | Review |
| analyst-a1 | FinCorp | R04 | `{{date}}` | Review |
| analyst-b1 | TelcoGuard | R04 | `{{date}}` | Review |
| guest-c1 | External | R06 | `{{date}}` | Review |

**Reviewer:** `____________________`  
**Date:** `____________________`  
**Signature:** `____________________`

---

## Checklist Completion Summary

| Section | Items | Pass | Fail | N/A |
|---------|-------|------|------|-----|
| 1 – Infrastructure | 10 | | | |
| 2 – IAM | 8 | | | |
| 3 – Data Quality | 4 | | | |
| 4 – Logging | 4 | | | |
| 5 – IR Readiness | 5 | | | |
| **Total** | **31** | | | |

**Overall result:**  
- [ ] PASS (0 failures)  
- [ ] CONDITIONAL PASS (failures with accepted risk and remediation date)  
- [ ] FAIL (critical failures requiring immediate remediation)

**Next review date:** `____________________`
