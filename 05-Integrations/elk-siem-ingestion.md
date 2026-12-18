# ELK / SIEM Ingestion Configuration Guide

**Document Reference:** TISP-05-04  
**Component:** Elasticsearch 8.12 + Logstash 8.12 + Filebeat 8.12 + Kibana 8.12

---

## 1. Architecture Overview

```
Containers                 Filebeat           Logstash         Elasticsearch
─────────────────────────────────────────────────────────────────────────────
tisp-nginx   (stdout) ──┐
tisp-keycloak (stdout) ──┤
tisp-misp    (stdout) ──┼─→  Autodiscover ──→  tisp.conf  ──→  tisp-audit-*
tisp-thehive (stdout) ──┤    docker labels      pipeline        tisp-login-*
tisp-cortex  (stdout) ──┘                                       tisp-nginx-*
                                                                tisp-errors-*
```

---

## 2. Verify Elasticsearch is Running

```bash
ES_URL="http://localhost:9200"   # as seen inside tisp-elasticsearch
ES_PASS="${ELASTIC_PASSWORD}"

# Health check
escurl \
  "${ES_URL}/_cluster/health?pretty"

# Expected:
# "status" : "yellow" (single-node, no replicas — expected)
# "number_of_nodes" : 1
```

---

## 3. Set Kibana System Password (post-deploy)

The deploy script already handles this, but to do it manually:

```bash
escurl \
  -X POST "${ES_URL}/_security/user/kibana_system/_password" \
  -H "Content-Type: application/json" \
  -d "{\"password\": \"${KIBANA_SYSTEM_PASSWORD}\"}"
```

---

## 4. Create ILM Policy for 30-day Retention

```bash
escurl \
  -X PUT "${ES_URL}/_ilm/policy/tisp-30d-policy" \
  -H "Content-Type: application/json" \
  -d '{
    "policy": {
      "phases": {
        "hot": {
          "min_age": "0ms",
          "actions": {
            "rollover": {
              "max_size": "5gb",
              "max_age": "1d"
            }
          }
        },
        "warm": {
          "min_age": "2d",
          "actions": {
            "forcemerge": { "max_num_segments": 1 },
            "shrink": { "number_of_shards": 1 },
            "allocate": { "require": { "data": "warm" } }
          }
        },
        "delete": {
          "min_age": "30d",
          "actions": {
            "delete": {}
          }
        }
      }
    }
  }'

echo "ILM policy created."
```

---

## 5. Create Index Templates

```bash
# Template for TISP audit logs
escurl \
  -X PUT "${ES_URL}/_index_template/tisp-audit-template" \
  -H "Content-Type: application/json" \
  -d '{
    "index_patterns": ["tisp-audit-*", "tisp-login-*", "tisp-nginx-*", "tisp-errors-*"],
    "template": {
      "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "index.lifecycle.name": "tisp-30d-policy",
        "index.lifecycle.rollover_alias": "tisp-audit"
      },
      "mappings": {
        "properties": {
          "@timestamp":    { "type": "date" },
          "source.ip":     { "type": "ip" },
          "destination.ip":{ "type": "ip" },
          "event.outcome": { "type": "keyword" },
          "event.type":    { "type": "keyword" },
          "user.name":     { "type": "keyword" },
          "user.email":    { "type": "keyword" },
          "http.response.status_code": { "type": "integer" },
          "url.path":      { "type": "keyword" },
          "geo.country_iso_code": { "type": "keyword" },
          "tisp.tlp":      { "type": "keyword" },
          "tisp.org":      { "type": "keyword" },
          "tisp.action":   { "type": "keyword" }
        }
      }
    },
    "composed_of": [],
    "priority": 100
  }'
```

---

## 6. Bootstrap Index Aliases

```bash
# Create initial audit index with alias
escurl \
  -X PUT "${ES_URL}/tisp-audit-000001" \
  -H "Content-Type: application/json" \
  -d '{
    "aliases": {
      "tisp-audit": {
        "is_write_index": true
      }
    }
  }'

escurl \
  -X PUT "${ES_URL}/tisp-login-000001" \
  -H "Content-Type: application/json" \
  -d '{
    "aliases": {
      "tisp-login": { "is_write_index": true }
    }
  }'
```

---

## 7. Verify Logstash is Receiving Logs

```bash
# Check Logstash pipeline stats
curl -fsS http://localhost:9600/_node/stats/pipelines/main \
  | python3 -c "
import sys, json
stats = json.load(sys.stdin)
pipe  = stats.get('pipelines', {}).get('main', {})
inp   = pipe.get('plugins', {}).get('inputs', [{}])[0].get('events', {})
out   = pipe.get('plugins', {}).get('outputs', [{}])[0].get('events', {})
print(f'Input  in:   {inp.get(\"in\", 0)}')
print(f'Output out:  {out.get(\"out\", 0)}')
print(f'Filtered out:{pipe.get(\"events\", {}).get(\"filtered\", 0)}')
"
```

---

## 8. Verify Indices in Elasticsearch

```bash
# List all TISP indices with doc counts
escurl \
  "${ES_URL}/_cat/indices/tisp-*?v&h=index,docs.count,store.size,health" \
  | sort

# Sample doc from audit index
escurl \
  -X GET "${ES_URL}/tisp-audit-*/_search?size=1&pretty" \
  -H "Content-Type: application/json" \
  -d '{"sort": [{"@timestamp": {"order": "desc"}}]}'
```

---

## 9. Create Kibana Data View

```bash
KB_URL="https://tisp.local/kibana"
KB_PASS="${ELASTIC_PASSWORD}"

# Create data view via Kibana saved objects API
curl -fsS -u "elastic:${KB_PASS}" \
  -X POST "${KB_URL}/api/saved_objects/index-pattern" \
  -H "kbn-xsrf: true" \
  -H "Content-Type: application/json" \
  -d '{
    "attributes": {
      "title": "tisp-*",
      "timeFieldName": "@timestamp"
    }
  }'
```

---

## 10. Sample Kibana KQL Queries

```
# All failed logins
event.type: "LOGIN_ERROR"

# Rate-limited requests
tags: "rate-limited"

# MISP API calls by org
tisp.org: "FinCorp-SOC" and url.path: /events/*

# All TLP:AMBER+ events submitted
tisp.tlp: "AMBER" or tisp.tlp: "RED"

# Auth failures from non-whitelisted IPs in last 1h
event.type: "LOGIN_ERROR" and @timestamp > now-1h

# Keycloak brute force candidates (>5 failures)
(event.outcome: "failure") | stats count by user.name | where count > 5
```
