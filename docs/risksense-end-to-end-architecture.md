# RiskSense: proposed end-to-end technical architecture

Status: reference architecture for validation, 9 December 2026. This is a design, not an implemented system. Product choices and scoring weights require a proof of concept and security review.

## Architecture diagram

```mermaid
flowchart LR
  subgraph Sources[Organization data sources]
    DEV[Firewalls, IDS, VPN, DNS, proxy]
    HOST[Windows, Linux, endpoints, EDR]
    CLOUD[Cloud audit, IAM, SaaS, applications]
    SCAN[Vulnerability scanners, CSPM, SAST, SCA]
    ASSET[CMDB, cloud inventory, packages, SBOM]
  end
  subgraph Edge[Customer environment / trusted collection boundary]
    COL[Collectors and connector adapters<br/>Syslog TLS, agent, API, webhook, file, cloud queue]
    BUF[Local durable buffer<br/>authentication, rate limits, retries]
    DEV --> COL
    HOST --> COL
    CLOUD --> COL
    SCAN --> COL
    ASSET --> COL
    COL --> BUF
  end
  subgraph Platform[RiskSense platform - tenant isolation and policy enforcement]
    ING[Ingestion gateway<br/>validate, tenant tag, deduplicate]
    BUS[Durable event bus<br/>partition, replay, dead-letter queue]
    RAW[(Encrypted raw evidence<br/>object storage)]
    NORM[Normalize to OCSF<br/>structured mappings + controlled fallback]
    QUALITY[Schema validation, quality metrics<br/>quarantine and analyst review]
    SEARCH[(Search and analytics store)]
    ID[Asset and identity resolution<br/>inventory, criticality, ownership]
    DET[Event detection and correlation<br/>rules, sequence, anomaly signals]
    MATCH[Vulnerability applicability<br/>scanner results + product / package versions]
    FIND[(Versioned findings and evidence)]
    RISK[Deterministic risk engine<br/>finding, asset, organization scores]
    EXPLAIN[Evidence-grounded explanation service<br/>templates + optional constrained LLM]
    API[Reporting and API<br/>dashboards, drill-down, exports, cases]
    BUF -->|mTLS| ING --> BUS
    BUS --> RAW
    BUS --> NORM --> QUALITY --> SEARCH --> DET
    QUALITY --> ID
    ID --> DET
    ID --> MATCH
    DET --> FIND
    MATCH --> FIND
    FIND --> RISK --> API
    FIND --> EXPLAIN --> API
    RAW -. evidence links .-> API
  end
  subgraph Intel[Versioned intelligence and policy]
    FEEDS[CVE / NVD, CISA KEV, EPSS,<br/>OSV, vendor advisories, CERT-In]
    KB[(Verified intelligence snapshots<br/>provenance, freshness, aliases)]
    RULES[Detection rules, mappings,<br/>risk policy and exceptions]
    FEEDS --> KB
  end
  KB --> MATCH
  KB --> EXPLAIN
  KB --> RISK
  RULES --> NORM
  RULES --> DET
  RULES --> RISK
  SOC[SOC analyst] -->|triage, feedback, approved exceptions| API
  API -->|case and remediation status| FIND
```

The logical agent is the coordinated detection, matching, risk and explanation services; an endpoint agent is only one optional collection method. The diagram depicts logical boundaries, not a prescribed deployment topology.

## Integrations to prioritize

| Priority | Sources and examples | Collection and value |
|---|---|---|
| 1 | Asset inventory / CMDB, cloud asset inventory; Qualys, Tenable, Rapid7 vulnerability scanners | Read-only APIs and scheduled exports; asset ownership, product versions and scanner evidence establish vulnerability applicability. |
| 1 | Windows Event / Sysmon, Linux audit logs, firewall and VPN logs | Local collectors and authenticated syslog; host, identity and network activity. Device capabilities vary. |
| 1 | Microsoft Defender, CrowdStrike or other EDR; Entra ID, Okta | Vendor APIs, webhooks or event streams; endpoint detections and identity events. |
| 2 | AWS CloudTrail, Azure activity logs, Google Cloud audit logs | Cloud queues or storage exports; identity and control-plane activity. |
| 2 | Application security, WAF, IDS, email security and existing SIEM | APIs or syslog; alert and event context. Prevent duplicate findings when the SIEM forwards a source already ingested. |
| 2 | SCA, SBOM, container and cloud posture tools; application logs | Package and configuration findings and application errors; evidence of vulnerable components and operational issues. |

Use a connector contract: capability discovery, authentication and scopes, schema/version, checkpoint cursor, pagination, time window, backoff, rate limits, replay and test fixtures. Support polling, push, files and message streams where vendors permit. “Any third party” means an adapter can be built when access, permissions, documentation and licensing exist; universal compatibility is not guaranteed. Prefer vendor-supported integrations and collect only required fields. A read-only service account is the default.

## Analysis and vulnerability validation

1. Preserve original event and source metadata in encrypted evidence storage. Generate stable tenant-scoped event IDs; track event time and ingestion time, source cursor, schema version and content hash. Partition queues by tenant and source; apply quotas, retries, backpressure, poison-message quarantine and replay. Treat delivery as at-least-once and make downstream processing idempotent.
2. Normalize structured JSON, CEF, LEEF, syslog and vendor formats through maintained adapters into [OCSF](https://ocsf.io/). Retain unknown fields and raw evidence. Monitor field completeness, parsing failures, time skew and schema drift. For unknown formats, use bounded pattern extraction or an LLM to propose mappings offline, validate with schemas and examples, and require review before deployment. Never silently infer missing fields; unsupported records stay searchable and are marked unnormalized.
3. Run curated, versioned detections over normalized events, including multi-event correlation, asset context and optional statistical anomalies. A matching rule creates an event finding, not proof of a vulnerability or compromise. Link source events, rule version, timestamps and confidence; deduplicate alerts and retain their separate provenance.
4. Join scanner findings and verified asset/package inventories to CVE, product/version applicability, vendor advisories and OSV package records. Normalize product identifiers carefully; use vendor-specific version comparison and consider backports and VEX. Mark ambiguous matches as suspected; confirm through scanner evidence, configuration or analyst verification. An error message or IP address alone is insufficient to assert a CVE.
5. Ingest versioned [NVD](https://www.nist.gov/itl/nvd), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/), vendor advisories and [CERT-In advisories](https://www.cert-in.org.in/). Record publication, ingestion, version, attribution and source links; monitor stale feeds and retain last-known-good snapshots. Gartner research may inform policies when contractually licensed; do not assume it is a machine-readable CVE feed or an authoritative scoring standard.
6. Build explanations from the finding and retrieved authoritative evidence. Show observation, affected assets, applicability status, confidence, sources, mitigation and uncertainty. Template-based descriptions are the baseline; an optional LLM may summarize bounded, redacted evidence with citations, structured output and validation. Treat logs and retrieved text as untrusted input; never permit them to issue instructions, change scores or trigger remediation. Analyst approval is required for consequential actions.

## Scoring and report design

Use 0–100 where higher means greater risk, displayed with timestamp, score version and coverage. A score is a prioritization index, not a probability or an industry-certified rating. Maintain distinct finding categories: confirmed vulnerability, suspected vulnerability, security detection, misconfiguration and operational issue. CVSS is severity, KEV indicates known exploitation, and EPSS estimates observed exploitation activity in the next 30 days; none independently represents organization risk.

For an initial, explicitly illustrative model, compute each finding score from versioned, normalized factors: severity 30%, exploitation signal 25%, asset criticality 20%, exposure 15%, and verified control effectiveness 10%. Set factors on a documented 0–100 scale; absent inputs are unknown, not zero. Keep confidence separate and show missing factors; do not silently lower risk for unknown controls. Apply separate policies to event detections and vulnerabilities, with a maximum or policy floor for verified critical active incidents. Calibrate weights and thresholds with SOC-reviewed historical cases before production.

For rollup, deduplicate by asset and issue (e.g., asset + CVE + affected component), then group related detections into incidents. Calculate asset scores using a capped combination of the highest-severity findings and bounded contributions from additional independent findings. Calculate the organization score from criticality-weighted asset scores, while separately displaying the highest critical asset score and active critical incidents so an average cannot conceal them. Publish the exact formula and per-factor contributions once calibrated; do not sum component scores as if they were percentages. Version scores, inputs, exceptions and recalculation time. Demonstrate monotonicity, deduplication, missing-data handling and resilience to log volume in tests.

Each report should include executive score and trend, coverage/freshness, critical incidents, affected business services, prioritized remediation, owners and due dates; each finding should drill down to raw evidence, detection or scanner source, CVE applicability, feed citations, risk factors, confidence, history and verification status. Show unknown or stale coverage prominently; an absence of alerts is not evidence of safety.

## Platform choice and deployment

Recommended proof of concept: OpenTelemetry-compatible collectors and purpose-built vendor adapters; Kafka-compatible durable event bus; object storage for raw evidence; OpenSearch and its Security Analytics for search and initial rule-based detection; relational database for findings, configuration and audit; independent RiskSense services for correlation, scoring and reporting. OpenSearch Security Analytics includes detection and Sigma-based rule support, but rule coverage, mappings and performance need testing against representative data ([documentation](https://docs.opensearch.org/latest/security-analytics/)). Use OCSF as the canonical contract and map to engine-specific fields at the boundary.

Elastic Stack / Elastic Security is a strong alternative when supported integrations, operational support and mature detection workflows justify its licensing and operating cost; compare the exact deployment and features under current license terms ([Elastic overview](https://www.elastic.co/docs/solutions/security)). Wazuh is another candidate for host telemetry and security monitoring; evaluate its integrations and architecture independently rather than assuming interchangeability with OpenSearch Security Analytics. Existing SIEM customers may forward findings and selected evidence instead of duplicating their entire data estate. ELK or OpenSearch provides storage, search and detection primitives; neither alone establishes vulnerability applicability or organizational risk.

Deploy collectors near sources, use outbound mTLS, a secrets manager, least-privilege identities, encryption at rest, tenant-scoped authorization and audited access. Set retention and residency per contract and applicable requirements; minimize and redact sensitive data before external AI services. Separate tenants at ingestion, storage, query, cache and reporting; use stronger physical isolation where required. Replicate queues and stores across failure domains, define RPO/RTO based on business needs, exercise restore and replay, and monitor lag, dropped events, cost, feed freshness, collector health and tenant quotas. Size and retention must follow measured event rates, payload sizes, burst factors and investigation needs, not assumed defaults.

## Delivery and acceptance

1. **Discovery and data contracts:** select representative customers, asset inventory and 3–5 sources; measure volume, access, ownership and desired retention. Establish a labeled sample corpus and threat scenarios.
2. **Foundation:** implement collector, queue, raw evidence, tenant isolation, OCSF normalization, quality dashboards, replay and asset identity. Test outages, duplicate delivery, malformed records and source schema changes.
3. **Detection and intelligence:** integrate one scanner, CVE/NVD, KEV and EPSS; add vendor advisories and reviewed rules. Validate applicability against known installed and patched versions, including false matches and backports.
4. **Risk and reporting:** implement explainable versioned scoring, analyst review, drill-down and report export. Compare rankings and detection precision with SOC judgments; document false positives, recall on seeded cases, coverage and scoring stability.
5. **Scale and harden:** load and burst test with realistic traffic, verify tenant isolation and authorization, restore backups, test replay, assess source permissions and review security before onboarding production tenants. Set acceptance thresholds and SLOs with stakeholders based on measured workload.
