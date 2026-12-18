# TISP Architecture Diagram

**Document reference:** TISP-01-01 · **Revision:** 2 (DARK-TISP integrated stack)

## 1. System Architecture – Component View

```mermaid
graph TB
    %% -- Participants ----------------------------------------------------
    subgraph Org_A["Org A – FinCorp SOC (Tier 1, host)"]
        UA1["SOC lead / analyst"]
        UAdmin["Platform admin"]
    end
    subgraph Org_B["Org B – TelcoGuard SOC (Tier 2, partner)"]
        UB1["Analyst / org admin"]
    end
    subgraph Org_C["Org C – External Guest (Tier 3, consumer)"]
        UC1["Read-only analyst"]
    end
    EXT["External SIEM / SOAR / TIP\n(TAXII 2.1 consumers)"]

    %% -- Gateway ---------------------------------------------------------
    subgraph DMZ["Gateway – tisp-proxy (only routable network)"]
        NGINX["Nginx 1.25\nTLS 1.2/1.3 · HSTS\nrate limits 5/120/300 r/min\n:443 · :8443"]
    end

    %% -- Identity --------------------------------------------------------
    subgraph Auth["Identity"]
        KC["Keycloak 23 (/auth)\nOIDC SSO · REQUIRED TOTP\nRBAC groups · brute-force lock"]
        KC_DB[("PostgreSQL 15")]
    end

    %% -- CTI core & collaboration ---------------------------------------------
    subgraph App["CTI core & collaboration – tisp-app (internal)"]
        MISP["MISP core\nmulti-org events · sharing groups\nTLP / Admiralty / PAP · STIX 2.1 export\nnative TOTP"]
        MODULES["misp-modules\nenrichment / import / export"]
        TH["TheHive 5.3\ncases · alerts · tasks\nBerkeleyDB + Lucene"]
        CORTEX["Cortex 3.1.8\nDocker-run analyzers\nTLP/PAP ≤ AMBER"]
        TAXII["medallion TAXII 2.1\ncollection: TISP Shared Indicators"]
        SYNC["taxii-sync\nMISP → STIX 2.1 → TAXII\nTLP ≤ GREEN only"]
        OCTI["OpenCTI 6.2 (profile)\n+ worker + MISP connector"]
        YETI["Yeti (profile)\napi · tasks · frontend"]
    end

    %% -- Data ----------------------------------------------------------------
    subgraph Data["Data – tisp-data (internal)"]
        MARIA[("MariaDB 10.11\nAES-256 tables, redo log,\ntemp tables, binlog")]
        REDIS[("Redis 7.2")]
        OSTORE[("OpenCTI Redis / MinIO / RabbitMQ\nYeti ArangoDB / Redis")]
    end

    %% -- SIEM ----------------------------------------------------------------
    subgraph Elastic["SIEM – tisp-elastic (internal)"]
        FILEBEAT["Filebeat 8.12"]
        LOGSTASH["Logstash 8.12\ngrok · JSON · key=value · GeoIP"]
        ES["Elasticsearch 8.12\ntisp-audit / tisp-login / tisp-misc\nILM: delete after 30 d"]
        KIBANA["Kibana 8.12\n4 TISP dashboards"]
    end

    subgraph CortexNet["tisp-cortex (internal)"]
        CES[("Elasticsearch 7.17\nCortex store")]
    end

    UA1 & UAdmin & UB1 & UC1 -->|HTTPS| NGINX
    EXT -->|"GET /taxii (read-only)"| NGINX

    NGINX -->|"/auth"| KC
    NGINX -->|"/  UI + REST"| MISP
    NGINX -->|"/thehive"| TH
    NGINX -->|"/cortex"| CORTEX
    NGINX -->|"/kibana"| KIBANA
    NGINX -->|"/taxii"| TAXII
    NGINX -.->|"/opencti · :8443"| OCTI & YETI

    KC --- KC_DB
    TH -->|"OIDC code flow"| KC
    MISP --- MARIA
    MISP --- REDIS
    MISP --> MODULES
    TH -->|"MISP connector: import alerts / export cases"| MISP
    TH -->|"analyse observables"| CORTEX
    CORTEX --- CES
    SYNC -->|"restSearch stix2"| MISP
    SYNC -->|"POST objects"| TAXII
    OCTI -->|"connector-misp"| MISP
    OCTI --- OSTORE
    YETI --- OSTORE
    OCTI --- ES

    FILEBEAT -->|"container logs"| LOGSTASH --> ES
    KIBANA --> ES
```

## 2. Network Segmentation

```mermaid
graph LR
    Internet((":443 / :8443")) --> N

    subgraph tisp-proxy["tisp-proxy 172.20.0.0/24 (routable)"]
        N[nginx]
        P1[misp] & P2[keycloak] & P3[thehive] & P4[cortex] & P5[kibana] & P6[taxii] & P7[misp-modules]
    end
    subgraph tisp-app["tisp-app 172.20.1.0/24 (internal)"]
        A1[misp] & A2[keycloak] & A3[thehive] & A4[cortex] & A5[taxii] & A6[taxii-sync] & A7[misp-modules] & A8[opencti*] & A9[yeti*]
    end
    subgraph tisp-data["tisp-data 172.20.2.0/24 (internal)"]
        D1[(misp-db)] & D2[(misp-redis)] & D3[(keycloak-db)] & D4[(opencti / yeti stores*)]
    end
    subgraph tisp-elastic["tisp-elastic 172.20.3.0/24 (internal)"]
        E1[elasticsearch] & E2[logstash] & E3[filebeat] & E4[kibana] & E5[opencti*]
    end
    subgraph tisp-cortex["tisp-cortex 172.20.4.0/24 (internal)"]
        C1[cortex] & C2[(cortex-es)]
    end
```

`*` optional profiles (`dark-tisp up --with opencti,yeti`).

| Rule | Enforcement |
|------|-------------|
| Only nginx publishes host ports (80, 443, 8443) | `docker-compose.yml`; verified by self-test SV-01 |
| Databases and Elasticsearch never join `tisp-proxy` | SV-01 |
| Cortex's Elasticsearch 7 is reachable only from Cortex | `tisp-cortex` network; SV-01 |
| Egress to the Internet only for services on `tisp-proxy` (feeds, analyzers, enrichment) | Docker `internal: true` on all other networks |

## 3. Service Inventory

| Tier | Service | Image | Purpose |
|------|---------|-------|---------|
| Gateway | nginx | nginx:1.25-alpine | TLS, headers, rate limits, routing |
| Identity | keycloak, keycloak-db | keycloak 23.0.7, postgres 15 | SSO, MFA, RBAC |
| CTI core | misp, misp-modules, misp-db, misp-redis | MISP official images, mariadb 10.11, redis 7.2 | Sharing hub |
| Collaboration | thehive (+ thehive-init) | strangebee/thehive 5.3 | Case management |
| Analysis | cortex, cortex-es | thehiveproject/cortex 3.1.8, elasticsearch 7.17 | Automated analyzers |
| Exchange | taxii, taxii-sync | DARK-TISP image (medallion 3.0.0) | STIX 2.1 / TAXII 2.1 |
| SIEM | elasticsearch, logstash, kibana, filebeat | Elastic 8.12.2 | Monitoring, reporting |
| Optional | opencti (+ worker, connector, redis, minio, rabbitmq) | OpenCTI 6.2.6 | Graph correlation |
| Optional | yeti-api, yeti-tasks, yeti-frontend, yeti-arangodb, yeti-redis | Yeti | Repository |
