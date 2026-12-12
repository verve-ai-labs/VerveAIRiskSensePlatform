export type CriticalityTier = 'Tier-0 (99.999%)' | 'Tier-1' | 'Tier-2' | 'Dev/Test' | 'Unclassified';
export type ExposureLevel = 'internet_facing' | 'internal' | 'isolated';
export type FindingCategory =
  | 'confirmed_vulnerability'
  | 'suspected_vulnerability'
  | 'security_detection'
  | 'misconfiguration'
  | 'operational_issue';
export type SubScoreDomain = 'malware' | 'vulnerability' | 'app_bug' | 'network';
export type FindingStatus = 'open' | 'in_progress' | 'accepted_risk' | 'false_positive' | 'remediated';
export type ConfidenceLevel = 'High' | 'Medium' | 'Low';
export type FeedStatus = 'HEALTHY' | 'STALE' | 'FAILED' | 'NOT_CONFIGURED';

export interface AssetProfile {
  id: string;
  name: string;
  hostname: string;
  ip: string;
  sector: string;
  criticalityTier: CriticalityTier;
  criticalityScore: number | null; // null represents unclassified/unknown
  exposure: ExposureLevel;
  dataSensitivity: string[];
  owner: string;
  complianceTags: string[];
  businessService: string;
}

export interface Citation {
  source: 'NVD' | 'CISA KEV' | 'FIRST EPSS' | 'OSV' | 'CERT-In' | 'abuse.ch ThreatFox' | 'Sigma Rule' | 'Trivy';
  id: string;
  label: string;
  url: string;
}

export interface AuditEntry {
  timestamp: string;
  actor: string;
  fromStatus: FindingStatus;
  toStatus: FindingStatus;
  reason: string;
  expiresAt?: string;
}

export interface FindingRecord {
  id: string;
  assetId: string;
  title: string;
  category: FindingCategory;
  domain: SubScoreDomain;
  status: FindingStatus;
  sourceTool: string;
  cveId?: string;
  certInId?: string;
  componentName?: string;
  installedVersion?: string;
  fixedVersion?: string;
  cvssScore?: number;
  isKev: boolean;
  epssScore?: number; // 0 to 1
  epssPercentile?: number; // 0 to 100
  isActiveMalwareSignal: boolean;
  severityInput: number; // 0-100
  exploitationInput: number; // 0-100
  controlGapInput: number | null; // 0-100 or null if unverified
  occurrenceCount: number;
  firstSeen: string;
  lastSeen: string;
  rawEventId: string;
  s3Uri: string;
  sha256: string;
  rawLog: Record<string, unknown>;
  ruleOrMatchDetail: string;
  observation: string;
  recommendedMitigation: string;
  citations: Citation[];
  auditTrail: AuditEntry[];
}

export interface FactorBreakdown {
  key: 'severity' | 'exploitation' | 'criticality' | 'exposure' | 'controlGap';
  label: string;
  weight: number; // e.g. 0.30
  rawInput: number | null;
  effectiveValue: number;
  weightedContribution: number;
  isUnknown: boolean;
  note: string;
}

export interface ScoredFinding extends FindingRecord {
  assetName: string;
  assetCriticalityTier: CriticalityTier;
  assetExposure: ExposureLevel;
  score: number;
  baseWeightedScore: number;
  policyFloorApplied: boolean;
  policyFloorReason?: string;
  scoreVersion: string;
  confidence: ConfidenceLevel;
  missingFactors: string[];
  factors: FactorBreakdown[];
  explanation: {
    observation: string;
    affectedAssetSummary: string;
    applicabilityStatus: string;
    confidenceSummary: string;
    recommendedMitigation: string;
  };
}

export interface AssetCategoryScores {
  malware: number;
  vulnerability: number;
  app_bug: number;
  network: number;
}

export interface ScoredAsset extends AssetProfile {
  riskScore: number;
  confidence: ConfidenceLevel;
  missingFactors: string[];
  openFindingsCount: number;
  criticalFindingsCount: number;
  policyFloorActive: boolean;
  categoryScores: AssetCategoryScores;
  scoreVersion: string;
  calculatedAt: string;
}

export interface TelemetryPillar {
  id: 'network' | 'endpoint' | 'scanner' | 'application';
  name: string;
  collector: string;
  active: boolean;
  lastHeartbeat: string;
  eventsLast24h: number;
  parseSuccessRate: number; // 0-100
  quarantinedCount: number;
  avgTimeSkewSec: number;
}

export interface IntelConnector {
  id: string;
  name: string;
  type: 'open' | 'commercial';
  category: string;
  status: FeedStatus;
  lastSuccessAt: string | null;
  snapshotVersion: string | null;
  recordCount: number;
  description: string;
  requiresKey: boolean;
  configuredKeyHint?: string;
}

export interface DashboardSummary {
  tenantName: string;
  scoreVersion: string;
  calculatedAt: string;
  orgRiskScore: number;
  peakCriticalAssetScore: number;
  peakCriticalAssetName: string;
  peakCriticalAssetId: string;
  activeCriticalIncidents: number;
  openFindingsTotal: number;
  telemetryCoveragePct: number;
  missingPillars: string[];
  quarantinedEventsTotal: number;
  mttdMinutes: number;
  mttrHours: number;
  simulatorStage: number;
  pillars: TelemetryPillar[];
  kbHealthyCount: number;
  kbTotalOpenCount: number;
  trendPoints: Array<{ label: string; score: number }>;
}

export interface BacklogIssue {
  code: string;
  title: string;
  milestone: string;
  sprint: 'Sprint 1' | 'Sprint 2' | 'Sprint 3';
  storyPoints: number;
  dependsOn: string[];
  epic: string;
  priority: 'P0-blocker' | 'P1-high' | 'P2-medium';
  role: string;
  labels: string[];
  requirements: string[];
  acceptanceCriteria: string[];
  body: string;
}
