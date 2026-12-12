import type {
  AssetProfile,
  DashboardSummary,
  FindingRecord,
  FindingStatus,
  IntelConnector,
  TelemetryPillar,
} from '../types.js';
import { SCORE_VERSION, scoreAll } from './riskEngine.js';

function minutesAgo(mins: number): string {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

function hoursAgo(hrs: number): string {
  return new Date(Date.now() - hrs * 3_600_000).toISOString();
}

function createInitialAssets(): AssetProfile[] {
  return [
    {
      id: 'asset-core-bank-01',
      name: 'Core Banking API Gateway',
      hostname: 'core-bank-api-01.apexfin.in',
      ip: '10.10.1.50',
      sector: 'Banking',
      criticalityTier: 'Tier-0 (99.999%)',
      criticalityScore: 95,
      exposure: 'internet_facing',
      dataSensitivity: ['PCI-DSS', 'PII'],
      owner: 'Priya Nair (Core Payments)',
      complianceTags: ['RBI', 'CERT-In'],
      businessService: 'Online Banking & UPI Settlement',
    },
    {
      id: 'asset-auth-idp-02',
      name: 'Customer Identity Provider',
      hostname: 'idp-prod-02.apexfin.in',
      ip: '10.10.2.18',
      sector: 'Banking',
      criticalityTier: 'Tier-0 (99.999%)',
      criticalityScore: 92,
      exposure: 'internet_facing',
      dataSensitivity: ['PII', 'Credentials'],
      owner: 'Rohan Kulkarni (IAM)',
      complianceTags: ['RBI', 'CERT-In'],
      businessService: 'Customer Authentication',
    },
    {
      id: 'asset-ledger-db-01',
      name: 'Settlement Ledger Primary DB',
      hostname: 'ledger-pg-01.internal',
      ip: '10.20.4.12',
      sector: 'Banking',
      criticalityTier: 'Tier-1',
      criticalityScore: 88,
      exposure: 'internal',
      dataSensitivity: ['PCI-DSS', 'Financial'],
      owner: 'Ananya Deshmukh (Data Infra)',
      complianceTags: ['RBI'],
      businessService: 'Core Ledger',
    },
    {
      id: 'asset-portal-app-03',
      name: 'Merchant Onboarding Portal',
      hostname: 'merchant-web-03.apexfin.in',
      ip: '10.10.5.77',
      sector: 'Banking',
      criticalityTier: 'Tier-1',
      criticalityScore: 76,
      exposure: 'internet_facing',
      dataSensitivity: ['PII', 'KYC'],
      owner: 'Vikram Menon (Merchant Ops)',
      complianceTags: ['CERT-In'],
      businessService: 'Merchant KYC',
    },
    {
      id: 'asset-unclassified-99',
      name: 'Unclassified Host (10.42.8.204)',
      hostname: 'unknown-10-42-8-204',
      ip: '10.42.8.204',
      sector: 'Unknown',
      criticalityTier: 'Unclassified',
      criticalityScore: null,
      exposure: 'internal',
      dataSensitivity: [],
      owner: 'Unassigned (Auto-discovered)',
      complianceTags: [],
      businessService: 'Unmapped',
    },
  ];
}

function createInitialFindings(): FindingRecord[] {
  return [
    {
      id: 'find-1001',
      assetId: 'asset-core-bank-01',
      title: 'OpenSSH regreSSHion Remote Unauthenticated Code Execution (CVE-2024-6387)',
      category: 'confirmed_vulnerability',
      domain: 'vulnerability',
      status: 'open',
      sourceTool: 'Trivy Scanner',
      cveId: 'CVE-2024-6387',
      certInId: 'CIVN-2024-0212',
      componentName: 'openssh-server',
      installedVersion: '9.6p1-3ubuntu13.2',
      fixedVersion: '9.6p1-3ubuntu13.3',
      cvssScore: 8.1,
      isKev: true,
      epssScore: 0.42,
      epssPercentile: 97.4,
      isActiveMalwareSignal: false,
      severityInput: 81,
      exploitationInput: 100,
      controlGapInput: 75,
      occurrenceCount: 3,
      firstSeen: hoursAgo(14),
      lastSeen: minutesAgo(12),
      rawEventId: 'evt-trivy-9a81f2c',
      s3Uri: 's3://risksense-raw/apex-finserve/trivy/2026/12/12/08/evt-trivy-9a81f2c.json.gz',
      sha256: '4b92e1a6c0f8d1227b61a9e77a3f09d5e214bc991a0e8173c4102fe8917d0a3e',
      rawLog: {
        schema: 'OCSF 1.3.0 Security Finding (2001)',
        scanner: 'trivy-0.57.1',
        target: 'core-bank-api-01.apexfin.in (ubuntu 24.04)',
        pkg_name: 'openssh-server',
        installed_version: '9.6p1-3ubuntu13.2',
        fixed_version: '9.6p1-3ubuntu13.3',
        vulnerability_id: 'CVE-2024-6387',
        cvss_v3: 8.1,
        kev_catalog: true,
        cert_in_advisory: 'CIVN-2024-0212',
      },
      ruleOrMatchDetail:
        'Trivy OS package match verified against OSV Ubuntu advisory and NVD CPE range; backport status checked (vulnerable build confirmed).',
      observation:
        'Internet-facing Tier-0 Core Banking API Gateway is running a vulnerable openssh-server package (9.6p1-3ubuntu13.2) affected by CVE-2024-6387, listed in CISA KEV and CERT-In CIVN-2024-0212.',
      recommendedMitigation:
        'Upgrade openssh-server to 9.6p1-3ubuntu13.3 or later via approved change window, and restrict TCP/22 management access to bastion CIDR only (requires analyst approval).',
      citations: [
        {
          source: 'NVD',
          id: 'CVE-2024-6387',
          label: 'NVD — CVE-2024-6387 (CVSS 8.1)',
          url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-6387',
        },
        {
          source: 'CISA KEV',
          id: 'CVE-2024-6387',
          label: 'CISA Known Exploited Vulnerabilities Catalog',
          url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        },
        {
          source: 'CERT-In',
          id: 'CIVN-2024-0212',
          label: 'CERT-In Vulnerability Note CIVN-2024-0212',
          url: 'https://www.cert-in.org.in/',
        },
        {
          source: 'FIRST EPSS',
          id: 'EPSS-97.4%',
          label: 'FIRST EPSS Score 0.42 (97.4th percentile)',
          url: 'https://www.first.org/epss/',
        },
      ],
      auditTrail: [],
    },
    {
      id: 'find-1002',
      assetId: 'asset-auth-idp-02',
      title: 'Suspicious OAuth Token Replay & Credential Stuffing Burst',
      category: 'security_detection',
      domain: 'network',
      status: 'open',
      sourceTool: 'OpenSearch Security Analytics (pfSense)',
      cvssScore: undefined,
      isKev: false,
      isActiveMalwareSignal: false,
      severityInput: 74,
      exploitationInput: 78,
      controlGapInput: 55,
      occurrenceCount: 19,
      firstSeen: hoursAgo(6),
      lastSeen: minutesAgo(8),
      rawEventId: 'evt-pfsense-4d7c10a',
      s3Uri: 's3://risksense-raw/apex-finserve/pfsense/2026/12/12/09/evt-pfsense-4d7c10a.ndjson.gz',
      sha256: 'e31a7f092c1189d5f4a8b72219c01e41fa882d71c039ab518229d41e90ac1b11',
      rawLog: {
        ocsf_class_uid: 4001,
        ocsf_class: 'Network Activity',
        source_type: 'pfsense-syslog',
        src_endpoint_ip: '185.220.101.47',
        dst_endpoint_ip: '10.10.2.18',
        dst_port: 443,
        failed_auth_count_5m: 412,
        sigma_rule: 'sigma_idp_credential_stuffing_burst_v2',
      },
      ruleOrMatchDetail:
        'Sigma correlation rule sigma_idp_credential_stuffing_burst_v2 matched >250 failed token requests within 5 minutes (CDN allowlist check passed: source ASN is non-CDN).',
      observation:
        '19 correlated bursts totaling 412 failed OAuth token requests targeted Customer Identity Provider from external IP 185.220.101.47.',
      recommendedMitigation:
        'Review rate-limiting thresholds on IdP edge WAF and block source IP 185.220.101.47 after verifying no corporate NAT overlap.',
      citations: [
        {
          source: 'Sigma Rule',
          id: 'sigma_idp_credential_stuffing_burst_v2',
          label: 'OpenSearch Security Analytics — Credential Stuffing Sigma Rule',
          url: 'https://docs.opensearch.org/latest/security-analytics/',
        },
      ],
      auditTrail: [],
    },
    {
      id: 'find-1003',
      assetId: 'asset-portal-app-03',
      title: 'Unhandled SQL Serialization Exception Exposing Stack Trace in KYC API',
      category: 'operational_issue',
      domain: 'app_bug',
      status: 'open',
      sourceTool: 'Custom Application Logs',
      componentName: 'kyc-document-service',
      installedVersion: '2.14.0',
      fixedVersion: '2.14.2',
      isKev: false,
      isActiveMalwareSignal: false,
      severityInput: 58,
      exploitationInput: 35,
      controlGapInput: 50,
      occurrenceCount: 11,
      firstSeen: hoursAgo(22),
      lastSeen: minutesAgo(35),
      rawEventId: 'evt-app-81f003b',
      s3Uri: 's3://risksense-raw/apex-finserve/custom-app/2026/12/12/08/evt-app-81f003b.json.gz',
      sha256: '91ab0023c4e5f1a829c31029f1a7b0e20193d4e81239c112ab98210345ff7c21',
      rawLog: {
        ocsf_class_uid: 6001,
        ocsf_class: 'Application Activity',
        service: 'kyc-document-service',
        log_file_path: '/var/log/kyc/api-error.jsonl',
        http_status: 500,
        exception: 'PrismaClientKnownRequestError: Serialization failure',
        stack_trace_returned: true,
      },
      ruleOrMatchDetail:
        'OCSF Application Activity rule detected HTTP 500 responses returning verbose backend stack traces to external callers.',
      observation:
        'Merchant Onboarding Portal logged 11 unhandled serialization exceptions returning stack trace details on /api/v2/kyc/upload.',
      recommendedMitigation:
        'Disable verbose error serialization in production response middleware and upgrade kyc-document-service to 2.14.2.',
      citations: [
        {
          source: 'OSV',
          id: 'APP-SEC-6001',
          label: 'OCSF Application Activity Schema Reference (6001)',
          url: 'https://ocsf.io/',
        },
      ],
      auditTrail: [],
    },
    {
      id: 'find-1004',
      assetId: 'asset-ledger-db-01',
      title: 'PostgreSQL Extension Version Ambiguity (Suspected CVE-2024-10979)',
      category: 'suspected_vulnerability',
      domain: 'vulnerability',
      status: 'open',
      sourceTool: 'Trivy Scanner',
      cveId: 'CVE-2024-10979',
      componentName: 'postgresql-plperl-16',
      installedVersion: '16.4-1.pgdg24.04+1',
      fixedVersion: '16.5-1.pgdg24.04+1',
      cvssScore: 7.5,
      isKev: false,
      epssScore: 0.08,
      epssPercentile: 74.2,
      isActiveMalwareSignal: false,
      severityInput: 75,
      exploitationInput: 32,
      controlGapInput: null,
      occurrenceCount: 1,
      firstSeen: hoursAgo(30),
      lastSeen: hoursAgo(2),
      rawEventId: 'evt-trivy-6c21d4e',
      s3Uri: 's3://risksense-raw/apex-finserve/trivy/2026/12/12/06/evt-trivy-6c21d4e.json.gz',
      sha256: 'c7120e3310fa9b2189c144e1d02983b1a74099e2100f88921a3c9e0182b33f10',
      rawLog: {
        schema: 'OCSF 1.3.0 Security Finding (2001)',
        scanner: 'trivy-0.57.1',
        pkg_name: 'postgresql-plperl-16',
        installed_version: '16.4-1.pgdg24.04+1',
        applicability: 'suspected_extension_enabled_unknown',
      },
      ruleOrMatchDetail:
        'Package installed on host, but plperl runtime activation in active databases could not be confirmed from read-only scan; marked suspected per RS-403.',
      observation:
        'Settlement Ledger Primary DB has postgresql-plperl-16 installed; applicability of CVE-2024-10979 depends on whether PL/Perl untrusted roles are enabled.',
      recommendedMitigation:
        'Verify pg_extension catalog for plperl usage and schedule minor patch upgrade to PostgreSQL 16.5.',
      citations: [
        {
          source: 'NVD',
          id: 'CVE-2024-10979',
          label: 'NVD — CVE-2024-10979 (CVSS 7.5)',
          url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-10979',
        },
        {
          source: 'Trivy',
          id: 'TRIVY-PG-16',
          label: 'Trivy Applicability Match Record',
          url: 'https://osv.dev/',
        },
      ],
      auditTrail: [],
    },
    {
      id: 'find-1005',
      assetId: 'asset-unclassified-99',
      title: 'Lateral SMB Port Sweep Detected from Unclassified Host',
      category: 'security_detection',
      domain: 'network',
      status: 'open',
      sourceTool: 'OpenSearch Security Analytics (pfSense)',
      isKev: false,
      isActiveMalwareSignal: false,
      severityInput: 66,
      exploitationInput: 55,
      controlGapInput: null,
      occurrenceCount: 4,
      firstSeen: hoursAgo(3),
      lastSeen: minutesAgo(18),
      rawEventId: 'evt-pfsense-11b902f',
      s3Uri: 's3://risksense-raw/apex-finserve/pfsense/2026/12/12/09/evt-pfsense-11b902f.ndjson.gz',
      sha256: '7190a4e8f2c11b0839d2219e84c0f91a21b90844e0a3c7129f1a0e8b32110d44',
      rawLog: {
        ocsf_class_uid: 4001,
        src_ip: '10.42.8.204',
        dst_port: 445,
        unique_dst_hosts_60s: 34,
        asset_resolution: 'auto_created_unclassified',
      },
      ruleOrMatchDetail:
        'Identity Resolver auto-created unclassified asset for 10.42.8.204; conservative criticality default (70) applied with Low confidence flag.',
      observation:
        'Unclassified internal host 10.42.8.204 attempted TCP/445 SMB connections to 34 internal hosts within 60 seconds.',
      recommendedMitigation:
        'Classify asset owner and criticality tier in Asset Registry, and inspect host 10.42.8.204 for unauthorized scanning tools.',
      citations: [
        {
          source: 'Sigma Rule',
          id: 'sigma_net_smb_lateral_sweep',
          label: 'Sigma — Internal SMB Lateral Port Sweep',
          url: 'https://docs.opensearch.org/latest/security-analytics/',
        },
      ],
      auditTrail: [],
    },
  ];
}

function createInitialPillars(): TelemetryPillar[] {
  return [
    {
      id: 'network',
      name: 'Network & Firewall',
      collector: 'pfSense Syslog (OCSF 4001)',
      active: true,
      lastHeartbeat: minutesAgo(1),
      eventsLast24h: 148_420,
      parseSuccessRate: 99.4,
      quarantinedCount: 14,
      avgTimeSkewSec: 0.4,
    },
    {
      id: 'endpoint',
      name: 'Endpoint & Malware',
      collector: 'Wazuh / ClamAV (OCSF 2001)',
      active: true,
      lastHeartbeat: minutesAgo(2),
      eventsLast24h: 62_110,
      parseSuccessRate: 98.9,
      quarantinedCount: 8,
      avgTimeSkewSec: 0.9,
    },
    {
      id: 'scanner',
      name: 'Vulnerability Scanner',
      collector: 'Trivy JSON Push (MATCH)',
      active: true,
      lastHeartbeat: minutesAgo(14),
      eventsLast24h: 1_280,
      parseSuccessRate: 100,
      quarantinedCount: 0,
      avgTimeSkewSec: 0.2,
    },
    {
      id: 'application',
      name: 'Custom App & Inventory',
      collector: 'Fluent Bit JSON (OCSF 6001)',
      active: true,
      lastHeartbeat: minutesAgo(1),
      eventsLast24h: 94_350,
      parseSuccessRate: 99.1,
      quarantinedCount: 19,
      avgTimeSkewSec: 0.6,
    },
  ];
}

function createInitialConnectors(): IntelConnector[] {
  return [
    {
      id: 'nvd',
      name: 'NVD API 2.0',
      type: 'open',
      category: 'CVE & CVSS',
      status: 'HEALTHY',
      lastSuccessAt: minutesAgo(18),
      snapshotVersion: '2026.12.12-0900Z',
      recordCount: 268_412,
      description: 'Incremental CVE, CVSS v3.1/v4.0 base scores, vectors, and CPE applicability.',
      requiresKey: false,
    },
    {
      id: 'cisa-kev',
      name: 'CISA KEV Catalog',
      type: 'open',
      category: 'Known Exploitation',
      status: 'HEALTHY',
      lastSuccessAt: minutesAgo(42),
      snapshotVersion: '2026.12.12',
      recordCount: 1_248,
      description: 'Authoritative catalog of actively exploited vulnerabilities and ransomware usage.',
      requiresKey: false,
    },
    {
      id: 'first-epss',
      name: 'FIRST EPSS',
      type: 'open',
      category: 'Exploit Probability',
      status: 'HEALTHY',
      lastSuccessAt: hoursAgo(3),
      snapshotVersion: 'v3-2026-12-12',
      recordCount: 261_900,
      description: '30-day observed exploitation activity probabilities and percentiles.',
      requiresKey: false,
    },
    {
      id: 'osv',
      name: 'OSV Package Advisories',
      type: 'open',
      category: 'Ecosystem Packages',
      status: 'HEALTHY',
      lastSuccessAt: minutesAgo(31),
      snapshotVersion: '2026.12.12-0845Z',
      recordCount: 89_540,
      description: 'PyPI, npm, Maven, Go, and Linux distro package advisory aliases.',
      requiresKey: false,
    },
    {
      id: 'cert-in',
      name: 'CERT-In Advisories',
      type: 'open',
      category: 'National Advisory',
      status: 'HEALTHY',
      lastSuccessAt: hoursAgo(1),
      snapshotVersion: 'CIVN-2026-12',
      recordCount: 1_842,
      description: 'Indian Computer Emergency Response Team vulnerability notes (CIVN-*) mapped to CVEs.',
      requiresKey: false,
    },
    {
      id: 'abuse-ch',
      name: 'abuse.ch (ThreatFox / URLhaus / Feodo)',
      type: 'open',
      category: 'Threat Intel IOCs',
      status: 'HEALTHY',
      lastSuccessAt: minutesAgo(9),
      snapshotVersion: '2026.12.12-0925Z',
      recordCount: 44_710,
      description: 'Active C2 IPs, malicious domains, URLs, and malware hashes synced to OpenSearch.',
      requiresKey: false,
    },
    {
      id: 'fortiguard',
      name: 'FortiGuard Threat Intelligence',
      type: 'commercial',
      category: 'Commercial IOC & IPS',
      status: 'NOT_CONFIGURED',
      lastSuccessAt: null,
      snapshotVersion: null,
      recordCount: 0,
      description: 'Commercial plug-in slot (IntelFeedAdapter). Supply customer API key to activate.',
      requiresKey: true,
    },
    {
      id: 'virustotal',
      name: 'VirusTotal Enterprise',
      type: 'commercial',
      category: 'File & Hash Reputation',
      status: 'NOT_CONFIGURED',
      lastSuccessAt: null,
      snapshotVersion: null,
      recordCount: 0,
      description: 'Commercial plug-in slot for multi-engine hash, domain, and IP reputation enrichment.',
      requiresKey: true,
    },
    {
      id: 'cisco-talos',
      name: 'Cisco Talos Intelligence',
      type: 'commercial',
      category: 'Network Reputation',
      status: 'NOT_CONFIGURED',
      lastSuccessAt: null,
      snapshotVersion: null,
      recordCount: 0,
      description: 'Commercial plug-in slot for Talos IP/domain telemetry and Snort correlation.',
      requiresKey: true,
    },
  ];
}

class RiskSenseStore {
  private assets: AssetProfile[] = createInitialAssets();
  private findings: FindingRecord[] = createInitialFindings();
  private pillars: TelemetryPillar[] = createInitialPillars();
  private connectors: IntelConnector[] = createInitialConnectors();
  private simulatorStage = 2; // Initial state reflects Stage 2 (baseline + KEV CVE finding)
  private trendPoints: Array<{ label: string; score: number }> = [
    { label: '04:00', score: 22 },
    { label: '05:00', score: 24 },
    { label: '06:00', score: 31 },
    { label: '07:00', score: 48 },
    { label: '08:00', score: 54 },
  ];

  private computeSnapshot() {
    return scoreAll(this.assets, this.findings);
  }

  getDashboardSummary(): DashboardSummary {
    const snap = this.computeSnapshot();
    const activePillars = this.pillars.filter((p) => p.active);
    const missingPillars = this.pillars.filter((p) => !p.active).map((p) => p.name);
    const coverageRaw =
      this.pillars.length === 0
        ? 0
        : (activePillars.reduce((acc, p) => acc + p.parseSuccessRate / 100, 0) /
            this.pillars.length) *
          100;
    const telemetryCoveragePct = Math.round(coverageRaw);
    const quarantinedEventsTotal = this.pillars.reduce((acc, p) => acc + p.quarantinedCount, 0);
    const openFeeds = this.connectors.filter((c) => c.type === 'open');
    const kbHealthyCount = openFeeds.filter((c) => c.status === 'HEALTHY').length;

    const currentTrend = [
      ...this.trendPoints.slice(-5),
      { label: 'Now', score: snap.orgRiskScore },
    ];

    return {
      tenantName: 'Apex FinServe (Demo Tenant)',
      scoreVersion: SCORE_VERSION,
      calculatedAt: snap.calculatedAt,
      orgRiskScore: snap.orgRiskScore,
      peakCriticalAssetScore: snap.peakCriticalAssetScore,
      peakCriticalAssetName: snap.peakCriticalAssetName,
      peakCriticalAssetId: snap.peakCriticalAssetId,
      activeCriticalIncidents: snap.activeCriticalIncidents,
      openFindingsTotal: snap.scoredFindings.filter(
        (f) => f.status === 'open' || f.status === 'in_progress'
      ).length,
      telemetryCoveragePct,
      missingPillars,
      quarantinedEventsTotal,
      mttdMinutes: this.simulatorStage >= 3 ? 4.2 : 6.8,
      mttrHours: 3.4,
      simulatorStage: this.simulatorStage,
      pillars: this.pillars,
      kbHealthyCount,
      kbTotalOpenCount: openFeeds.length,
      trendPoints: currentTrend,
    };
  }

  getAssets() {
    return this.computeSnapshot().scoredAssets;
  }

  getAssetById(id: string) {
    const snap = this.computeSnapshot();
    const asset = snap.scoredAssets.find((a) => a.id === id);
    if (!asset) return null;
    const findings = snap.scoredFindings.filter((f) => f.assetId === id);
    return { asset, findings };
  }

  updateAsset(
    id: string,
    patch: Partial<
      Pick<AssetProfile, 'criticalityTier' | 'criticalityScore' | 'exposure' | 'owner' | 'sector'>
    >
  ) {
    const idx = this.assets.findIndex((a) => a.id === id);
    if (idx === -1) return null;
    this.assets[idx] = {
      ...this.assets[idx],
      ...patch,
    };
    return this.getAssetById(id);
  }

  getFindings(filters?: { assetId?: string; status?: string; domain?: string }) {
    let list = this.computeSnapshot().scoredFindings;
    if (filters?.assetId) {
      list = list.filter((f) => f.assetId === filters.assetId);
    }
    if (filters?.status && filters.status !== 'all') {
      list = list.filter((f) => f.status === filters.status);
    }
    if (filters?.domain && filters.domain !== 'all') {
      list = list.filter((f) => f.domain === filters.domain);
    }
    return list;
  }

  getFindingById(id: string) {
    return this.computeSnapshot().scoredFindings.find((f) => f.id === id) ?? null;
  }

  updateFindingStatus(
    id: string,
    newStatus: FindingStatus,
    reason: string,
    actor = 'SOC Analyst',
    expiresAt?: string
  ) {
    const finding = this.findings.find((f) => f.id === id);
    if (!finding) return null;
    const prevStatus = finding.status;
    finding.status = newStatus;
    finding.auditTrail.unshift({
      timestamp: new Date().toISOString(),
      actor,
      fromStatus: prevStatus,
      toStatus: newStatus,
      reason: reason.trim() || `Status changed to ${newStatus}`,
      expiresAt,
    });
    return {
      finding: this.getFindingById(id),
      summary: this.getDashboardSummary(),
    };
  }

  getConnectors() {
    return this.connectors;
  }

  testCommercialConnector(providerId: string, apiKey: string) {
    const conn = this.connectors.find((c) => c.id === providerId);
    if (!conn) return null;
    if (conn.type === 'commercial') {
      if (!apiKey || apiKey.trim().length < 8) {
        return {
          ok: false,
          message: 'Provide a valid API key (minimum 8 characters) to test connectivity.',
          connector: conn,
        };
      }
      conn.status = 'HEALTHY';
      conn.lastSuccessAt = new Date().toISOString();
      conn.snapshotVersion = `sync-${new Date().toISOString().slice(0, 10)}`;
      conn.recordCount = conn.id === 'fortiguard' ? 18_420 : conn.id === 'virustotal' ? 52_100 : 31_650;
      conn.configuredKeyHint = `••••${apiKey.trim().slice(-4)}`;
      return {
        ok: true,
        message: `${conn.name} connectivity verified. Adapter registered in active KB pool.`,
        connector: conn,
      };
    }
    // Open feed refresh
    conn.status = 'HEALTHY';
    conn.lastSuccessAt = new Date().toISOString();
    return {
      ok: true,
      message: `${conn.name} snapshot refreshed cleanly.`,
      connector: conn,
    };
  }

  togglePillar(pillarId: TelemetryPillar['id']) {
    const pillar = this.pillars.find((p) => p.id === pillarId);
    if (!pillar) return null;
    pillar.active = !pillar.active;
    if (pillar.active) {
      pillar.lastHeartbeat = new Date().toISOString();
    }
    return this.getDashboardSummary();
  }

  // RS-604 4-stage Apex FinServe Demo Simulator
  runSimulatorStage(stage: number) {
    if (stage <= 1) {
      // Stage 1: Baseline healthy traffic (Asset Score ~18 on Core Banking API Gateway)
      this.assets = createInitialAssets();
      this.findings = [];
      this.pillars = createInitialPillars();
      this.simulatorStage = 1;
      this.trendPoints = [
        { label: '06:00', score: 15 },
        { label: '07:00', score: 16 },
        { label: '08:00', score: 16 },
        { label: '09:00', score: 15 },
      ];
      return {
        stage: 1,
        message:
          'Stage 1 applied: Baseline healthy pfSense + custom application traffic. Core Banking API Gateway sits at residual score 18 with 100% telemetry coverage.',
        summary: this.getDashboardSummary(),
      };
    }

    if (stage === 2) {
      // Stage 2: Trivy scan discovers real CISA KEV + CERT-In flagged CVE
      this.assets = createInitialAssets();
      this.findings = createInitialFindings();
      this.pillars = createInitialPillars();
      this.simulatorStage = 2;
      this.trendPoints = [
        { label: '06:00', score: 16 },
        { label: '07:00', score: 22 },
        { label: '08:00', score: 45 },
        { label: '09:00', score: 58 },
      ];
      return {
        stage: 2,
        message:
          'Stage 2 applied: Trivy JSON scan ingested CVE-2024-6387 (CISA KEV + CERT-In CIVN-2024-0212) on Core Banking API Gateway.',
        summary: this.getDashboardSummary(),
      };
    }

    if (stage === 3) {
      // Stage 3: pfSense ThreatFox C2 IP + Wazuh/ClamAV malware alert -> Policy Floor >= 85
      if (this.findings.length === 0) {
        this.findings = createInitialFindings();
      }
      const existingC2 = this.findings.find((f) => f.id === 'find-sim-c2');
      if (!existingC2) {
        this.findings.push({
          id: 'find-sim-c2',
          assetId: 'asset-core-bank-01',
          title: 'Active C2 Beacon to abuse.ch ThreatFox IP & Wazuh/ClamAV ELF Dropper',
          category: 'security_detection',
          domain: 'malware',
          status: 'open',
          sourceTool: 'Wazuh / ClamAV + pfSense ThreatFox IOC',
          isKev: false,
          isActiveMalwareSignal: true,
          severityInput: 92,
          exploitationInput: 96,
          controlGapInput: 80,
          occurrenceCount: 7,
          firstSeen: minutesAgo(4),
          lastSeen: minutesAgo(0),
          rawEventId: 'evt-wazuh-c2-991e',
          s3Uri: 's3://risksense-raw/apex-finserve/wazuh/2026/12/12/09/evt-wazuh-c2-991e.json.gz',
          sha256: 'f82c1093d8a71b2209f144c3a7e11209b4410082fa9e112c38440091ab3e7102',
          rawLog: {
            ocsf_class_uid: 2001,
            ocsf_class: 'Security Finding',
            agent: 'wazuh-4.9.1',
            clamav_signature: 'Unix.Trojan.Mirai-9941201-0',
            file_path: '/tmp/.kworker_upd',
            correlated_pfsense_dst_ip: '91.92.240.118',
            threatfox_ioc_id: 'TF-1348921',
            malware_family: 'CobaltStrike / Sliver C2',
          },
          ruleOrMatchDetail:
            'Correlated Wazuh/ClamAV malware alert (/tmp/.kworker_upd) with pfSense outbound TLS session to active abuse.ch ThreatFox C2 IP 91.92.240.118.',
          observation:
            'Tier-0 Core Banking API Gateway triggered both a ClamAV trojan detection and outbound C2 beaconing to ThreatFox-flagged IP 91.92.240.118 while hosting an unpatched CISA KEV vulnerability. RS-501 Policy Floor activated (>= 85).',
          recommendedMitigation:
            'Isolate host core-bank-api-01 from egress traffic immediately, preserve volatile memory snapshot, block 91.92.240.118 at pfSense perimeter, and initiate Tier-0 incident response (requires SOC lead approval).',
          citations: [
            {
              source: 'abuse.ch ThreatFox',
              id: 'TF-1348921',
              label: 'abuse.ch ThreatFox IOC — 91.92.240.118',
              url: 'https://threatfox.abuse.ch/',
            },
            {
              source: 'Sigma Rule',
              id: 'sigma_linux_tmp_exec_c2',
              label: 'OpenSearch Security Analytics — Malware + C2 Correlation',
              url: 'https://docs.opensearch.org/latest/security-analytics/',
            },
          ],
          auditTrail: [],
        });
      }
      this.simulatorStage = 3;
      this.trendPoints = [
        { label: '06:00', score: 18 },
        { label: '07:00', score: 34 },
        { label: '08:00', score: 62 },
        { label: '09:00', score: 78 },
      ];
      return {
        stage: 3,
        message:
          'Stage 3 applied: ThreatFox C2 + Wazuh/ClamAV malware alert correlated on Tier-0 asset. RS-501 Policy Floor (>= 85) enforced.',
        summary: this.getDashboardSummary(),
      };
    }

    // Stage 4: Corrupted log burst testing QUALITY quarantine + collector drop
    const appPillar = this.pillars.find((p) => p.id === 'application');
    if (appPillar) {
      appPillar.quarantinedCount += 100;
      appPillar.parseSuccessRate = 84.2;
      appPillar.avgTimeSkewSec = 4.7;
    }
    const netPillar = this.pillars.find((p) => p.id === 'network');
    if (netPillar) {
      netPillar.active = false;
    }
    this.simulatorStage = 4;
    return {
      stage: 4,
      message:
        'Stage 4 applied: 100 malformed application logs quarantined to risksense-quarantine (parse rate dropped to 84.2%) and pfSense heartbeat paused to verify Telemetry Coverage warning.',
      summary: this.getDashboardSummary(),
    };
  }

  exportReportCsv(): string {
    const snap = this.computeSnapshot();
    const header = [
      'Finding ID',
      'Asset Name',
      'Criticality Tier',
      'Exposure',
      'Category',
      'Domain',
      'Status',
      'Risk Score',
      'Confidence',
      'CVE / Advisory',
      'Policy Floor',
      'Owner',
    ];
    const assetById = new Map(this.assets.map((a) => [a.id, a]));
    const rows = snap.scoredFindings.map((f) => {
      const a = assetById.get(f.assetId);
      const advisory = [f.cveId, f.certInId].filter(Boolean).join(' / ') || 'N/A';
      return [
        f.id,
        `"${f.assetName.replace(/"/g, '""')}"`,
        `"${f.assetCriticalityTier}"`,
        f.assetExposure,
        f.category,
        f.domain,
        f.status,
        String(f.score),
        f.confidence,
        `"${advisory}"`,
        f.policyFloorApplied ? 'Yes' : 'No',
        `"${(a?.owner ?? '').replace(/"/g, '""')}"`,
      ].join(',');
    });
    return [header.join(','), ...rows].join('\n');
  }
}

export const store = new RiskSenseStore();
