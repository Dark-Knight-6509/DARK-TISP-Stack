# TISP Data Flow Diagrams

## Flow 1 – Analyst Authentication (OIDC + TOTP MFA)

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Analyst<br/>(any org)
    participant Browser
    participant Nginx as Nginx<br/>TLS 1.3
    participant KC as Keycloak<br/>OIDC Provider
    participant MISP as MISP Core

    Analyst->>Browser: Navigate to https://tisp.local/
    Browser->>Nginx: GET https://tisp.local/  (TLS 1.3 handshake)
    Nginx->>MISP: Proxy → check session cookie
    MISP-->>Nginx: 302 Redirect /auth/realms/tisp/…
    Nginx-->>Browser: 302 Redirect to Keycloak

    Browser->>Nginx: GET /auth/realms/tisp/protocol/openid-connect/auth
    Nginx->>KC: Proxy request
    KC-->>Browser: Render login form (username + password)

    Analyst->>Browser: Enter username & password
    Browser->>KC: POST credentials
    KC->>KC: Validate credential hash (bcrypt)
    KC-->>Browser: Render TOTP challenge

    Analyst->>Browser: Enter 6-digit TOTP code
    Browser->>KC: POST TOTP code
    KC->>KC: Validate TOTP (RFC 6238, 30s window)
    KC-->>Browser: Issue authorization code

    Browser->>KC: Exchange code for tokens (PKCE)
    KC-->>Browser: id_token + access_token (JWT, 15 min) + refresh_token (8 h)

    Browser->>Nginx: GET / with Bearer access_token
    Nginx->>MISP: Forward request + X-User-Email, X-User-Roles headers
    MISP->>MISP: Create/update session for org-mapped user
    MISP-->>Browser: 200 OK – Dashboard
```

## Flow 2 – IOC Submission and Distribution

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Analyst A<br/>(FinCorp SOC)
    participant MISP as MISP Core
    participant DB as MariaDB<br/>(AES-256)
    participant Redis as Redis<br/>Worker Queue
    participant Script as anonymize_iocs.py<br/>(PyMISP)
    participant STIX as STIX 2.1<br/>Export
    participant TH as TheHive 5

    Analyst->>MISP: POST /events/add  {IOC, TLP:AMBER, SG=Partners A+B}
    MISP->>MISP: Validate TLP tag ≤ org's max sharing level
    MISP->>MISP: Validate distribution ∈ allowed set for Org A
    MISP->>DB: INSERT event + attributes  (InnoDB AES-256 CBC)
    DB-->>MISP: event_id = 42

    MISP->>Redis: LPUSH misp:job:export  {event_id:42, format:stix2}
    Redis-->>MISP: OK

    Note over Redis,Script: Background worker picks up job
    Redis->>Script: BRPOP misp:job:export
    Script->>MISP: GET /events/42  (via PyMISP)
    Script->>Script: anonymize_iocs(): scrub RFC1918 IPs,<br/>hash PII emails, strip internal hostnames
    Script->>MISP: PUT /events/42  (update anonymized attrs)
    Script->>STIX: render_stix2(): export bundle to /tmp/42.stix.json

    MISP->>MISP: Evaluate sharing group members
    MISP->>MISP: Trigger webhook: severity≥HIGH → TheHive

    MISP->>TH: POST /api/alert  {title, description, severity, artifacts[]}
    TH->>TH: Create Alert #A-2024-042  (Org A workspace)
    TH-->>MISP: 201 Created  {alertId: A-2024-042}
    MISP-->>Analyst: 200 OK  {event_id: 42}

    Note over TH: Org B analyst promotes alert to Case
    TH->>TH: escalate_to_case()  → Case #C-2024-018
```

## Flow 3 – Automated Cortex Analysis

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Analyst B<br/>(TelcoGuard SOC)
    participant TH as TheHive 5
    participant Cortex as Cortex 3
    participant ES as Elasticsearch
    participant Analyzer as Cortex Analyzer<br/>(Docker container)

    Analyst->>TH: Add observable: 185.220.101.47 (IP, type=ip)
    TH->>Cortex: POST /api/analyzer/run  {dataType:ip, data:185.220.101.47}
    Cortex->>Cortex: Select analyzers: AbuseIPDB, Shodan, VirusTotal_IP

    par AbuseIPDB lookup
        Cortex->>Analyzer: docker run thehiveproject/cortex-analyzers:abuseipdb
        Analyzer-->>Cortex: {score:95, categories:[brute-force,scanning]}
    and Shodan lookup
        Cortex->>Analyzer: docker run thehiveproject/cortex-analyzers:shodan
        Analyzer-->>Cortex: {ports:[22,80,443], org:Tor Exit Node}
    end

    Cortex->>ES: POST /cortex_jobs/_doc  {results, timestamp}
    Cortex->>TH: Webhook: analysis complete  {report, level:malicious}

    TH->>TH: Auto-tag observable: malicious, tor-exit-node
    TH->>TH: Trigger responder: Block_IP_on_Firewall (if enabled)
    TH-->>Analyst: Notify: analysis complete – verdict MALICIOUS
```

## Flow 4 – Audit Log Pipeline (Filebeat → Kibana)

```mermaid
flowchart LR
    subgraph Containers["Docker Containers"]
        MISP_LOG["MISP\n/var/log/apache2/\naccess.log\nerror.log"]
        KC_LOG["Keycloak\nstdout JSON\nlogin events\ntoken events"]
        TH_LOG["TheHive\nstdout JSON\naudit events"]
        CX_LOG["Cortex\nstdout JSON\njob events"]
        NGINX_LOG["Nginx\naccess.log\nerror.log"]
    end

    subgraph Filebeat["Filebeat 8.12"]
        FB_INPUT["autodiscover\n(Docker labels)"]
        FB_PROC["processors:\nadd_docker_metadata\nadd_host_metadata\ndrop_fields"]
    end

    subgraph Logstash["Logstash 8.12  :5044"]
        LS_INPUT["beats input"]
        LS_FILTER["filter:\ngrok MISP nginx\njson KC/TH/CX\ngeoip remote_ip\nuseragent\nenrich TLP tags"]
        LS_OUTPUT["elasticsearch output\nindex: tisp-audit-%%{+YYYY.MM.dd}"]
    end

    subgraph ES_KIBANA["Elasticsearch + Kibana"]
        ES_IDX[("tisp-audit-*\ntisp-threat-*\ntisp-login-*")]
        KIB_DASH["Kibana Dashboards\n• Security Audit\n• Threat Trends\n• Org Activity\n• TLP Distribution"]
    end

    MISP_LOG & KC_LOG & TH_LOG & CX_LOG & NGINX_LOG --> FB_INPUT
    FB_INPUT --> FB_PROC --> LS_INPUT --> LS_FILTER --> LS_OUTPUT --> ES_IDX --> KIB_DASH
```
