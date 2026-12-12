import json
import os
import sys
import time
import urllib.error
import urllib.request
from getpass import getpass

OWNER = "verve-ai-labs"
REPO = "VerveAIRiskSensePlatform"
API_BASE = f"https://api.github.com/repos/{OWNER}/{REPO}"

TOKEN = os.environ.get("GITHUB_TOKEN") or getpass("Enter GitHub Token (repo/issues write): ").strip()
if not TOKEN:
    print("Error: GITHUB_TOKEN is required.")
    sys.exit(1)

HEADERS = {
    "Accept": "application/vnd.github+json",
    "Authorization": f"Bearer {TOKEN}",
    "X-GitHub-Api-Version": "2022-11-28",
    "Content-Type": "application/json",
    "User-Agent": "RiskSense-Backlog-Importer",
}


def gh_request(method: str, path: str, payload=None):
    url = f"{API_BASE}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=HEADERS, method=method)
    try:
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8")
        return e.code, json.loads(err_body) if err_body else {"message": str(e)}


def ensure_milestones():
    milestones_spec = [
        {"title": "Sprint 1 (Weeks 1-2): Foundation, OCSF & Open KB", "description": "Core infra, immutable raw storage, OCSF normalization, and open vulnerability/IOC feeds."},
        {"title": "Sprint 2 (Weeks 3-4): Asset Context, Detections & Risk Engine", "description": "Asset criticality profiles, OpenSearch Security Analytics, Trivy matching, and deterministic 0-100 risk engine."},
        {"title": "Sprint 3 (Weeks 5-6): Explainability, UI & Demo Readiness", "description": "Evidence-grounded templates, REST API, executive & double-click UI, commercial slots, and E2E simulator."},
    ]
    _, existing = gh_request("GET", "/milestones?state=all&per_page=100")
    existing_map = {m["title"]: m["number"] for m in existing} if isinstance(existing, list) else {}

    for ms in milestones_spec:
        if ms["title"] not in existing_map:
            code, res = gh_request("POST", "/milestones", ms)
            if code in (200, 201):
                existing_map[ms["title"]] = res["number"]
                print(f"[+] Created milestone: {ms['title']}")
            else:
                print(f"[!] Failed creating milestone {ms['title']}: {code} {res}")
    return existing_map


def ensure_labels():
    labels = [
        ("epic:infra", "1D76DB", "Infrastructure & Ingestion"),
        ("epic:norm-search", "0E8A16", "OCSF Normalization & Search"),
        ("epic:kb-intel", "5319E7", "Knowledge Base & Threat Intel"),
        ("epic:correlation", "FBCA04", "Asset Resolution, Detection & Matching"),
        ("epic:scoring", "D93F0B", "Deterministic Risk Scoring & Explainability"),
        ("epic:ui-api", "C2E0C6", "API, Dashboard UI & Demo"),
        ("P0-blocker", "B60205", "Critical MVP Blocker"),
        ("P1-high", "D93F0B", "High Priority MVP"),
        ("P2-medium", "FBCA04", "Medium Priority / Plug-in Slot"),
        ("role:data-eng", "BFDADC", "Data / Pipeline Engineer"),
        ("role:sec-eng", "F9D0C4", "Security / Detection Engineer"),
        ("role:backend", "C5DEF5", "Backend Engineer"),
        ("role:frontend", "FEF2C0", "Frontend Engineer"),
    ]
    for name, color, desc in labels:
        code, _ = gh_request("POST", "/labels", {"name": name, "color": color, "description": desc})
        if code in (200, 201):
            print(f"[+] Created label: {name}")


S1 = "Sprint 1 (Weeks 1-2): Foundation, OCSF & Open KB"
S2 = "Sprint 2 (Weeks 3-4): Asset Context, Detections & Risk Engine"
S3 = "Sprint 3 (Weeks 5-6): Explainability, UI & Demo Readiness"

ISSUES = [
    # --- SPRINT 1 ---
    {
        "title": "[RS-101] MVP Local & Staging Infrastructure Stack (Docker Compose)",
        "milestone": S1,
        "labels": ["epic:infra", "P0-blocker", "role:data-eng"],
        "body": """**Story Points:** 3 | **Depends on:** None

### Requirements
- Provision a single-command Docker Compose (and `.env.example`) running:
  - **Redpanda** (single broker + Console)
  - **MinIO** (S3 API + Console)
  - **OpenSearch + OpenSearch Dashboards** (Security Analytics plugin enabled)
  - **PostgreSQL 16**
- Configure persistent Docker volumes, internal service networking, health checks, and default encrypted MinIO buckets (`risksense-raw`, `risksense-quarantine`).

### Acceptance Criteria
- [ ] `docker compose up -d` brings all 4 datastores to `healthy` status in < 2 minutes on an 8 vCPU / 32 GB RAM Linux VM.
- [ ] Kafka CLI / Python producer can publish and consume a test message on Redpanda.
- [ ] MinIO bucket enforces server-side encryption; PostgreSQL accepts authenticated connections."""
    },
    {
        "title": "[RS-102] Edge Collectors & Local Buffering Setup (COL/BUF)",
        "milestone": S1,
        "labels": ["epic:infra", "P0-blocker", "role:data-eng"],
        "body": """**Story Points:** 5 | **Depends on:** RS-103

### Requirements
- Configure **OpenTelemetry Collector / Fluent Bit** templates to ingest 4 open-source MVP telemetry streams:
  1. **pfSense** firewall syslog (RFC 5424 / UDP/TCP-TLS)
  2. **Wazuh / ClamAV** host & malware alert logs (`alerts.json` / syslog)
  3. **Custom Application** structured JSON logs (file tailing + log file path metadata)
  4. **Trivy** JSON scan output via scheduled push script
- Enable local disk-backed retry queue (`BUF`) and outbound TLS/API-key authentication to `ING`.

### Acceptance Criteria
- [ ] Disconnecting `ING` for 5 minutes buffers events on disk at the edge; reconnecting drains 100% of buffered logs without loss.
- [ ] Every forwarded event preserves `source_type`, `source_host`, and `log_file_path` metadata."""
    },
    {
        "title": "[RS-103] Ingestion Gateway Service (ING)",
        "milestone": S1,
        "labels": ["epic:infra", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-101

### Requirements
- Build a **FastAPI** service exposing `POST /v1/ingest/{source_type}` (single and batch JSON/NDJSON).
- Validate tenant API key/token, assign deterministic `event_id`, `tenant_id`, `ingested_at` (UTC), and `sha256` payload hash.
- Deduplicate identical payloads within a configurable window and publish valid envelopes to Redpanda topic `raw.events.{tenant_id}`.
- Return HTTP `429` on tenant quota breach and `400` on invalid auth/envelope.

### Acceptance Criteria
- [ ] Sustained ingestion of >= 500 events/sec on staging VM with < 50ms p95 latency.
- [ ] Submitting the exact same event payload twice results in idempotent handling without duplicate downstream findings."""
    },
    {
        "title": "[RS-104] Immutable Raw Evidence Archiver (RAW) & Replay CLI",
        "milestone": S1,
        "labels": ["epic:infra", "P1-high", "role:data-eng"],
        "body": """**Story Points:** 3 | **Depends on:** RS-101, RS-103

### Requirements
- Consumer group reading `raw.events.*` from Redpanda and writing gzipped Parquet/NDJSON batches partitioned by `tenant_id/source_type/YYYY/MM/DD/HH/` into MinIO (`risksense-raw`).
- Store an index pointer (`event_id` -> `s3_uri`, `sha256`) so findings can deep-link back to exact raw evidence.
- Build a CLI script (`replay.py --tenant X --from ... --to ...`) to re-publish raw events back into Redpanda.

### Acceptance Criteria
- [ ] Raw payload retrieved from MinIO matches the original ingested `sha256` hash byte-for-byte.
- [ ] Running `replay.py` over a 1-hour window successfully re-processes events without creating duplicate findings."""
    },
    {
        "title": "[RS-201] OCSF Normalization Workers (NORM)",
        "milestone": S1,
        "labels": ["epic:norm-search", "P0-blocker", "role:data-eng"],
        "body": """**Story Points:** 8 | **Depends on:** RS-103

### Requirements
- Build Python normalization consumers mapping raw events into **OCSF v1.x** schemas:
  - pfSense -> OCSF Network Activity (`4001`)
  - Wazuh/ClamAV -> OCSF Security Finding (`2001`) / Process/File Activity
  - Custom App JSON -> OCSF Application Activity (`6001`) / HTTP Activity (`4002`)
- Preserve unmapped vendor attributes inside OCSF `unmapped` JSON object (never silently drop data).
- Normalize timestamps to UTC and track time skew (`ingested_at - event_time`).

### Acceptance Criteria
- [ ] Unit test fixtures for all 3 log sources pass OCSF schema validation with >= 95% required core fields populated.
- [ ] Unknown fields remain accessible under `unmapped` in the output JSON."""
    },
    {
        "title": "[RS-202] Schema Quality Gate & Quarantine (QUALITY)",
        "milestone": S1,
        "labels": ["epic:norm-search", "P1-high", "role:data-eng"],
        "body": """**Story Points:** 3 | **Depends on:** RS-201

### Requirements
- Validate every normalized record against the target OCSF JSON schema before indexing.
- Route malformed/unparseable messages to Redpanda DLQ (`dlq.events`) and MinIO `risksense-quarantine` with failure reason.
- Emit per-source quality metrics to Postgres every 1 minute (`total_received`, `parsed_ok`, `quarantined_count`, `parse_success_rate`, `avg_time_skew_sec`).

### Acceptance Criteria
- [ ] Injecting 100 corrupted log lines does not crash the worker; all 100 appear in `risksense-quarantine` with exact error reasons and decrement `parse_success_rate` in metrics."""
    },
    {
        "title": "[RS-203] OpenSearch Indexing & Lifecycle Configuration (SEARCH)",
        "milestone": S1,
        "labels": ["epic:norm-search", "P0-blocker", "role:sec-eng"],
        "body": """**Story Points:** 3 | **Depends on:** RS-101, RS-201

### Requirements
- Create OCSF-compatible OpenSearch index templates (`ocsf-network-*`, `ocsf-finding-*`, `ocsf-app-*`) with Index State Management (ISM) retention policies (e.g., 30 days hot in OpenSearch; 180 days raw in MinIO).
- Consumer writes validated OCSF events from `normalized.events` topic into OpenSearch in bulk batches.

### Acceptance Criteria
- [ ] Normalized pfSense, Wazuh, and app events are searchable in OpenSearch Dashboards within 5 seconds of ingestion."""
    },
    {
        "title": "[RS-301] Knowledge Base (KB) Schema & IntelFeedAdapter Abstraction",
        "milestone": S1,
        "labels": ["epic:kb-intel", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 3 | **Depends on:** RS-101

### Requirements
- Design PostgreSQL tables for `kb_vulnerabilities`, `kb_aliases` (CVE <-> GHSA <-> OSV <-> CERT-In), `kb_iocs` (IP/domain/URL/hash), and `kb_feed_sync_runs` (provenance, snapshot version, `last_success_at`, status, record count).
- Implement an abstract Python interface `IntelFeedAdapter` (`fetch()`, `normalize()`, `get_freshness()`) so commercial and open feeds share one contract.

### Acceptance Criteria
- [ ] Failed feed sync never deletes or overwrites the last-known-good snapshot; `kb_feed_sync_runs` logs `STALE` status with error details."""
    },
    {
        "title": "[RS-302] Open Vulnerability Feed Syncers (NVD, CISA KEV, FIRST EPSS, OSV)",
        "milestone": S1,
        "labels": ["epic:kb-intel", "P0-blocker", "role:sec-eng"],
        "body": """**Story Points:** 5 | **Depends on:** RS-301

### Requirements
- Implement adapters + scheduled jobs for:
  - **NVD API 2.0:** Incremental sync using `lastModStartDate`, storing CVE ID, CVSS v3.1/v4.0 base score, vector, CPEs.
  - **CISA KEV:** Daily JSON sync setting `is_kev = true`, `kev_date_added`, `ransomware_use`.
  - **FIRST EPSS:** Daily sync storing `epss_score` (0-1) and `epss_percentile`.
  - **OSV:** Sync for PyPI, npm, Maven, Go ecosystems mapped to CVE aliases.

### Acceptance Criteria
- [ ] Initial seed completes cleanly; querying a current KEV CVE in `KB` returns CVSS, `is_kev = true`, EPSS score, and OSV package mapping in < 10ms."""
    },
    {
        "title": "[RS-303] CERT-In Advisories & abuse.ch IOC Syncers",
        "milestone": S1,
        "labels": ["epic:kb-intel", "P1-high", "role:sec-eng"],
        "body": """**Story Points:** 3 | **Depends on:** RS-301

### Requirements
- Implement **CERT-In** scheduled parser fetching latest vulnerability notes (`CIVN-*`), extracting referenced CVE IDs, severity, and advisory URL into `kb_aliases` / `kb_vulnerabilities`.
- Implement **abuse.ch** adapters (**ThreatFox**, **URLhaus**, **Feodo Tracker**) storing active malicious IPs, domains, URLs, and hashes in `kb_iocs`, and pushing STIX2/IOC lists into OpenSearch Security Analytics.

### Acceptance Criteria
- [ ] `KB` flags CVEs listed in recent CERT-In advisories with `cert_in_advisory_id` and source link.
- [ ] Malicious C2 IPs from ThreatFox/Feodo Tracker are queryable in `kb_iocs` and synced to OpenSearch threat intel feed."""
    },

    # --- SPRINT 2 ---
    {
        "title": "[RS-401] Asset Profile Registry & Identity Resolution (ID)",
        "milestone": S2,
        "labels": ["epic:correlation", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-101

### Requirements
- Build PostgreSQL `assets` and `asset_identifiers` tables supporting: `asset_name`, `sector` (Banking, Healthcare, Manufacturing, etc.), `criticality_tier` (Tier-0 `99.999%`, Tier-1, Tier-2, Dev/Test), `criticality_score` (0-100), `exposure` (`internet_facing`, `internal`, `isolated`), `data_sensitivity` (PCI/PII/PHI), `owner`, and `compliance_tags` (CERT-In, RBI).
- Build CRUD API + seed CSV/JSON importer (`POST /v1/assets/import`).
- Build Identity Resolver mapping `ip`, `hostname`, `mac`, or `app_id` from incoming events/scans to a canonical `asset_id` (creating an `Unclassified` asset record if unknown, never dropping the event).

### Acceptance Criteria
- [ ] Events from IP `10.10.1.50` and hostname `core-bank-api-01` both resolve to the same `asset_id` with `criticality_score = 95` and `exposure = internet_facing`.
- [ ] Unknown IPs auto-create an `unclassified` asset flagged as `criticality = unknown`."""
    },
    {
        "title": "[RS-402] OpenSearch Security Analytics Detectors & IOC Correlation (DET)",
        "milestone": S2,
        "labels": ["epic:correlation", "P0-blocker", "role:sec-eng"],
        "body": """**Story Points:** 5 | **Depends on:** RS-203, RS-303, RS-401

### Requirements
- Configure **OpenSearch Security Analytics** detectors over OCSF indices:
  - Enable curated open-source **Sigma rules** for network port scans/brute force (pfSense), malware/suspicious execution (Wazuh/ClamAV), and web/app anomalies.
  - Enable **Threat Intel IOC detector** matching pfSense/app destination IPs and domains against `abuse.ch` ThreatFox/Feodo IOCs.
- Add an **allowlist filter** for known shared hyperscaler/CDN IPs (e.g., Google/Cloudflare) requiring multi-signal confirmation before high-severity alerting.
- Sync Security Analytics alerts into `FIND` tagged strictly as `category = security_detection`.

### Acceptance Criteria
- [ ] Replaying a pfSense log communicating with a ThreatFox C2 IP generates a `security_detection` finding within 60 seconds linked to the resolved `asset_id` and raw `event_id`."""
    },
    {
        "title": "[RS-403] Trivy Scanner Ingestion & Vulnerability Applicability Engine (MATCH)",
        "milestone": S2,
        "labels": ["epic:correlation", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 8 | **Depends on:** RS-302, RS-303, RS-401

### Requirements
- Build an ingestion endpoint/worker for **Trivy JSON** reports (OS packages, container images, app dependencies/SBOMs).
- Join discovered `(package_name, installed_version, fixed_version, cve_id)` against `KB` (NVD + KEV + EPSS + OSV + CERT-In).
- Implement applicability classification:
  - Exact vulnerable package + version verified by Trivy -> `confirmed_vulnerability`
  - Ambiguous version / backport uncertainty -> `suspected_vulnerability`
  - Fixed version installed or VEX `not_affected` -> suppress / mark `remediated`.

### Acceptance Criteria
- [ ] Ingesting a Trivy scan containing a known KEV CVE creates a `confirmed_vulnerability` finding enriched with CVSS, KEV status, EPSS percentile, and CERT-In ID (if present).
- [ ] Re-scanning after upgrading the package automatically transitions the finding status to `remediated`."""
    },
    {
        "title": "[RS-404] Versioned Findings Store & Deduplication (FIND)",
        "milestone": S2,
        "labels": ["epic:correlation", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 3 | **Depends on:** RS-402, RS-403

### Requirements
- Create PostgreSQL `findings` and `finding_events` tables storing distinct categories: `confirmed_vulnerability`, `suspected_vulnerability`, `security_detection`, `misconfiguration`, `operational_issue`.
- Deduplicate vulnerabilities by `(tenant_id, asset_id, cve_id, component_name)` and correlate repeated detections within a window into a single finding with `occurrence_count`, `first_seen`, `last_seen`, and linked raw `event_ids`.
- Support analyst status transitions (`open`, `in_progress`, `accepted_risk`, `false_positive`, `remediated`) with audit trail.

### Acceptance Criteria
- [ ] Running the same Trivy scan 3 times updates `last_seen` on the existing finding instead of creating 3 duplicate findings."""
    },
    {
        "title": "[RS-501] Deterministic Risk Scoring Engine (RISK)",
        "milestone": S2,
        "labels": ["epic:scoring", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-404

### Requirements
- Implement versioned scoring service (`score_version = "v1.0"`) computing a **0-100 Finding Score**:
  - `0.30 * Severity`
  - `0.25 * Exploitation` (CISA KEV = 100, else scaled EPSS / active malware signal)
  - `0.20 * Asset Criticality` (if missing -> mark `unknown` & use conservative default, never 0)
  - `0.15 * Exposure` (Internet-facing = 100, Internal = 50, Isolated = 20)
  - `0.10 * Control Gap`
- Enforce **Policy Floor**: active `confirmed` KEV exploit + malware detection on Tier-0/1 asset forces score >= 85.
- Implement **Asset Rollup** (capped max + diminishing-returns bonus, never > 100) and **Org Rollup** (criticality-weighted avg + separate `peak_critical_asset_score` and `active_critical_incidents`).
- Compute non-additive **Category Sub-Scores** (Malware, Vulnerability, App/Bug, Network) normalized 0-100 for UI drill-down.

### Acceptance Criteria
- [ ] Automated pytest suite verifies: scores strictly bounded `[0, 100]`, monotonicity, missing criticality flags low confidence instead of lowering risk, and every score stores exact factor breakdown JSON."""
    },
    {
        "title": "[RS-502] Telemetry Coverage & Feed Freshness Service",
        "milestone": S2,
        "labels": ["epic:scoring", "P1-high", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-202, RS-301, RS-501

### Requirements
- Compute per-tenant **Telemetry Coverage %** across 4 expected pillars (Network/Firewall, Endpoint/AV, Vulnerability Scanner, Custom App/Inventory) based on heartbeat events in the last 24h and `QUALITY` parse rates.
- Compute **KB Freshness Status** (`HEALTHY`, `STALE`, `FAILED`) across all configured feeds.

### Acceptance Criteria
- [ ] Disabling the pfSense collector drops Coverage % (e.g., 100% -> 75%) and surfaces a `Missing Network Telemetry` warning in the API response."""
    },

    # --- SPRINT 3 ---
    {
        "title": "[RS-304] Commercial Threat Intel Adapter Slots (FortiGuard / VirusTotal / Talos)",
        "milestone": S3,
        "labels": ["epic:kb-intel", "P2-medium", "role:backend"],
        "body": """**Story Points:** 3 | **Depends on:** RS-301

### Requirements
- Add `tenant_intel_connectors` table (encrypted API key storage) and stubbed `IntelFeedAdapter` implementations + config schemas for **FortiGuard**, **VirusTotal**, and **Cisco Talos**.
- Expose `GET /v1/intel/connectors` and `POST /v1/intel/connectors/{provider}/test` so the UI displays active Open Feeds alongside ready-to-activate commercial slots.

### Acceptance Criteria
- [ ] UI/API lists Open Feeds as `Active` and Commercial Feeds as `Not Configured (Customer Key Required)`, and tests connectivity cleanly when supplied a key."""
    },
    {
        "title": "[RS-503] Evidence-Grounded Explanation Service (EXPLAIN)",
        "milestone": S3,
        "labels": ["epic:scoring", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-104, RS-501

### Requirements
- Build deterministic Jinja2 template generator producing structured explanations for every finding:
  - **Observation** & **Affected Asset** (host, criticality tier, exposure, owner)
  - **Applicability & Confidence** (confirmed vs. suspected, missing factors)
  - **Intelligence Citations** (NVD, KEV, EPSS, CERT-In, ThreatFox references + URLs)
  - **Raw Evidence Links** (MinIO `s3_uri` + redacted raw log snippet)
  - **Recommended Mitigation** (patch version / firewall rule recommendation requiring analyst approval)

### Acceptance Criteria
- [ ] Every finding returned by the API includes a non-empty `explanation` object with >= 1 verifiable citation or raw event reference; zero fabricated CVEs."""
    },
    {
        "title": "[RS-601] Backend Reporting, Drill-Down & Triage REST API (API)",
        "milestone": S3,
        "labels": ["epic:ui-api", "P0-blocker", "role:backend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-501, RS-502, RS-503

### Requirements
- Implement FastAPI endpoints with OpenAPI docs:
  - `GET /v1/dashboard/summary`
  - `GET /v1/assets` & `GET /v1/assets/{id}`
  - `GET /v1/findings` & `GET /v1/findings/{id}`
  - `PATCH /v1/findings/{id}/status` (analyst triage, exception/accepted-risk with reason + expiry, triggers score recalculation)
  - `GET /v1/reports/export` (CSV / JSON executive summary export)

### Acceptance Criteria
- [ ] Marking a finding as `false_positive` or `remediated` via `PATCH` recalculates asset and org risk scores within 2 seconds and logs an audit entry."""
    },
    {
        "title": "[RS-602] Executive & Asset Risk Dashboard UI",
        "milestone": S3,
        "labels": ["epic:ui-api", "P0-blocker", "role:frontend"],
        "body": """**Story Points:** 8 | **Depends on:** RS-601

### Requirements
- Build Next.js / React dashboard featuring:
  - **Top KPI Row:** Org Risk Score (0-100 gauge), **Telemetry Coverage %** badge, Peak Critical Asset Score, Active Critical Incidents, MTTD/MTTR tracker.
  - **Asset Risk Leaderboard:** Sortable table showing Asset Name, Sector/Tier (`99.999% Banking`), Exposure, Risk Score, Confidence, Open Findings count.
  - **Asset Profile Drawer/Modal:** Edit asset criticality, exposure, owner.
  - **Feed Health & Connectors Tab:** Live status/timestamps of open feeds + plug-in slots for FortiGuard/VirusTotal/Talos.

### Acceptance Criteria
- [ ] Dashboard renders live data from `RS-601` with zero hardcoded mock numbers; missing telemetry displays a visible warning banner rather than a green safe badge."""
    },
    {
        "title": "[RS-603] Double-Click Category Breakdown & Finding Evidence Drawer UI",
        "milestone": S3,
        "labels": ["epic:ui-api", "P0-blocker", "role:frontend"],
        "body": """**Story Points:** 5 | **Depends on:** RS-601, RS-602

### Requirements
- Implement **"Double-Click" Asset Drill-Down**: clicking an asset opens its 4 category contribution cards (**Malware**, **Vulnerability**, **App/Code Bug**, **Network Threat**) plus the **Factor Waterfall** (`Severity 30%`, `Exploitation 25%`, `Criticality 20%`, `Exposure 15%`, `Control Gap 10%`) capped at 100.
- Implement **Finding Evidence Drawer**: shows raw MinIO log JSON, Sigma rule or Trivy match details, clickable NVD/CISA KEV/CERT-In citations, and analyst triage buttons.

### Acceptance Criteria
- [ ] Clicking any high-risk asset lets a presenter trace `Org Score -> Asset Score -> Category Breakdown -> Finding Math -> Raw Log Line & CERT-In/NVD Link` in 3 clicks."""
    },
    {
        "title": "[RS-604] Customer Demo Attack/Vulnerability Simulator & E2E Acceptance Tests",
        "milestone": S3,
        "labels": ["epic:ui-api", "P0-blocker", "role:sec-eng"],
        "body": """**Story Points:** 3 | **Depends on:** RS-602, RS-603

### Requirements
- Create repeatable `demo_scenario.py` script replaying realistic telemetry for a fictitious customer ("Apex FinServe — Tier-0 Online Banking"):
  1. Baseline healthy traffic (pfSense + App logs -> Asset Score ~18)
  2. Trivy scan finding a real **CISA KEV + CERT-In flagged CVE** in an internet-facing service
  3. pfSense log hitting an active **abuse.ch ThreatFox C2 IP** + **Wazuh/ClamAV** malware alert
  4. Corrupted log burst testing `QUALITY` quarantine.

### Acceptance Criteria
- [ ] Running `python demo_scenario.py` resets/seeds the demo tenant cleanly and produces the full end-to-end risk escalation on the live UI in < 30 seconds."""
    },
]


def main():
    print(f"Target repository: {OWNER}/{REPO}")
    milestones = ensure_milestones()
    ensure_labels()

    _, existing_issues = gh_request("GET", "/issues?state=all&per_page=100")
    existing_titles = {i["title"] for i in existing_issues} if isinstance(existing_issues, list) else set()

    created_count = 0
    for issue in ISSUES:
        if issue["title"] in existing_titles:
            print(f"[=] Skipping existing: {issue['title']}")
            continue

        payload = {
            "title": issue["title"],
            "body": issue["body"],
            "labels": issue["labels"],
        }
        ms_num = milestones.get(issue["milestone"])
        if ms_num:
            payload["milestone"] = ms_num

        code, res = gh_request("POST", "/issues", payload)
        if code in (200, 201):
            created_count += 1
            print(f"[+] Created #{res['number']}: {issue['title']}")
        else:
            print(f"[!] Error creating {issue['title']}: {code} {res}")
        time.sleep(0.4)  # avoid secondary rate limits

    print(f"\nDone! Created {created_count} new issues in https://github.com/{OWNER}/{REPO}/issues")


if __name__ == "__main__":
    main()