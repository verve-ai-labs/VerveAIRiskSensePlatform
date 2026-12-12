import type {
  AssetCategoryScores,
  AssetProfile,
  ConfidenceLevel,
  ExposureLevel,
  FactorBreakdown,
  FindingRecord,
  ScoredAsset,
  ScoredFinding,
  SubScoreDomain,
} from '../types.js';

export const SCORE_VERSION = 'v1.0';

const WEIGHTS = {
  severity: 0.3,
  exploitation: 0.25,
  criticality: 0.2,
  exposure: 0.15,
  controlGap: 0.1,
} as const;

const CONSERVATIVE_CRITICALITY_DEFAULT = 70;
const CONSERVATIVE_CONTROL_GAP_DEFAULT = 65;

export function exposureToScore(exposure: ExposureLevel): number {
  switch (exposure) {
    case 'internet_facing':
      return 100;
    case 'internal':
      return 50;
    case 'isolated':
      return 20;
  }
}

export function exposureLabel(exposure: ExposureLevel): string {
  switch (exposure) {
    case 'internet_facing':
      return 'Internet-facing';
    case 'internal':
      return 'Internal network';
    case 'isolated':
      return 'Isolated segment';
  }
}

export function isActiveFinding(status: FindingRecord['status']): boolean {
  return status === 'open' || status === 'in_progress';
}

export function scoreFinding(
  finding: FindingRecord,
  asset: AssetProfile,
  assetHasCorrelatedKevAndMalware: boolean
): ScoredFinding {
  const missingFactors: string[] = [];

  const severityVal = Math.max(0, Math.min(100, finding.severityInput));
  const exploitationVal = finding.isKev
    ? 100
    : Math.max(0, Math.min(100, finding.exploitationInput));

  const criticalityUnknown = asset.criticalityScore === null;
  const criticalityVal = criticalityUnknown
    ? CONSERVATIVE_CRITICALITY_DEFAULT
    : Math.max(0, Math.min(100, asset.criticalityScore!));
  if (criticalityUnknown) {
    missingFactors.push(
      `Asset criticality unclassified (conservative default ${CONSERVATIVE_CRITICALITY_DEFAULT} used, never 0)`
    );
  }

  const exposureVal = exposureToScore(asset.exposure);

  const controlGapUnknown = finding.controlGapInput === null;
  const controlGapVal = controlGapUnknown
    ? CONSERVATIVE_CONTROL_GAP_DEFAULT
    : Math.max(0, Math.min(100, finding.controlGapInput!));
  if (controlGapUnknown) {
    missingFactors.push(
      `Control effectiveness unverified (conservative default ${CONSERVATIVE_CONTROL_GAP_DEFAULT} used)`
    );
  }

  const factors: FactorBreakdown[] = [
    {
      key: 'severity',
      label: 'Severity',
      weight: WEIGHTS.severity,
      rawInput: severityVal,
      effectiveValue: severityVal,
      weightedContribution: Number((severityVal * WEIGHTS.severity).toFixed(1)),
      isUnknown: false,
      note: finding.cvssScore
        ? `CVSS ${finding.cvssScore.toFixed(1)} scaled to 0-100`
        : 'Detection rule impact rating',
    },
    {
      key: 'exploitation',
      label: 'Exploitation signal',
      weight: WEIGHTS.exploitation,
      rawInput: exploitationVal,
      effectiveValue: exploitationVal,
      weightedContribution: Number((exploitationVal * WEIGHTS.exploitation).toFixed(1)),
      isUnknown: false,
      note: finding.isKev
        ? 'Listed in CISA KEV catalog (forced 100)'
        : finding.isActiveMalwareSignal
          ? 'Active C2 / malware execution signal'
          : finding.epssPercentile !== undefined
            ? `EPSS ${finding.epssPercentile.toFixed(1)}th percentile`
            : 'No known active exploitation',
    },
    {
      key: 'criticality',
      label: 'Asset criticality',
      weight: WEIGHTS.criticality,
      rawInput: asset.criticalityScore,
      effectiveValue: criticalityVal,
      weightedContribution: Number((criticalityVal * WEIGHTS.criticality).toFixed(1)),
      isUnknown: criticalityUnknown,
      note: criticalityUnknown
        ? 'Unclassified asset — conservative default applied'
        : `${asset.criticalityTier} (${asset.sector})`,
    },
    {
      key: 'exposure',
      label: 'Exposure',
      weight: WEIGHTS.exposure,
      rawInput: exposureVal,
      effectiveValue: exposureVal,
      weightedContribution: Number((exposureVal * WEIGHTS.exposure).toFixed(1)),
      isUnknown: false,
      note: exposureLabel(asset.exposure),
    },
    {
      key: 'controlGap',
      label: 'Control gap',
      weight: WEIGHTS.controlGap,
      rawInput: finding.controlGapInput,
      effectiveValue: controlGapVal,
      weightedContribution: Number((controlGapVal * WEIGHTS.controlGap).toFixed(1)),
      isUnknown: controlGapUnknown,
      note: controlGapUnknown
        ? 'Compensating controls unverified'
        : 'Verified compensating control posture',
    },
  ];

  const baseWeightedScore = Math.round(
    factors.reduce((sum, f) => sum + f.weightedContribution, 0)
  );

  let finalScore = Math.max(0, Math.min(100, baseWeightedScore));
  let policyFloorApplied = false;
  let policyFloorReason: string | undefined;

  const isHighTier =
    asset.criticalityTier === 'Tier-0 (99.999%)' || asset.criticalityTier === 'Tier-1';

  if (
    isActiveFinding(finding.status) &&
    isHighTier &&
    ((finding.isKev && finding.category === 'confirmed_vulnerability' && assetHasCorrelatedKevAndMalware) ||
      (finding.isActiveMalwareSignal && assetHasCorrelatedKevAndMalware))
  ) {
    if (finalScore < 85) {
      finalScore = 85;
    }
    policyFloorApplied = true;
    policyFloorReason =
      'Policy Floor (>= 85): Confirmed CISA KEV vulnerability combined with active malware/C2 signal on a Tier-0/1 asset.';
  }

  let confidence: ConfidenceLevel = 'High';
  if (missingFactors.length >= 2 || finding.category === 'suspected_vulnerability') {
    confidence = 'Low';
  } else if (missingFactors.length === 1) {
    confidence = 'Medium';
  }

  const applicabilityStatus =
    finding.category === 'confirmed_vulnerability'
      ? `Confirmed vulnerability (${finding.componentName ?? 'package'} ${finding.installedVersion ?? ''} verified by ${finding.sourceTool})`
      : finding.category === 'suspected_vulnerability'
        ? 'Suspected vulnerability (version or backport requires analyst verification)'
        : finding.category === 'security_detection'
          ? `Security detection (${finding.sourceTool} alert correlated to asset)`
          : finding.category === 'misconfiguration'
            ? 'Configuration posture issue'
            : 'Operational telemetry issue';

  return {
    ...finding,
    assetName: asset.name,
    assetCriticalityTier: asset.criticalityTier,
    assetExposure: asset.exposure,
    score: finalScore,
    baseWeightedScore,
    policyFloorApplied,
    policyFloorReason,
    scoreVersion: SCORE_VERSION,
    confidence,
    missingFactors,
    factors,
    explanation: {
      observation: finding.observation,
      affectedAssetSummary: `${asset.name} (${asset.hostname} / ${asset.ip}) · ${asset.criticalityTier} · ${exposureLabel(asset.exposure)} · Owner: ${asset.owner}`,
      applicabilityStatus,
      confidenceSummary:
        missingFactors.length === 0
          ? `${confidence} confidence — all 5 scoring factors verified from authoritative feeds and asset registry.`
          : `${confidence} confidence — ${missingFactors.join('; ')}.`,
      recommendedMitigation: finding.recommendedMitigation,
    },
  };
}

function rollupScores(scores: number[]): number {
  if (scores.length === 0) return 0;
  const sorted = [...scores].sort((a, b) => b - a);
  const maxScore = sorted[0];
  let diminishingBonus = 0;
  for (let i = 1; i < sorted.length; i++) {
    diminishingBonus += (sorted[i] * 0.14) / (i + 1);
  }
  const cappedBonus = Math.min(15, diminishingBonus);
  return Math.min(100, Math.round(maxScore + cappedBonus));
}

export function scoreAll(assets: AssetProfile[], findings: FindingRecord[]) {
  const calculatedAt = new Date().toISOString();
  const assetMap = new Map<string, AssetProfile>(assets.map((a) => [a.id, a]));

  // Check per-asset correlation for RS-501 Policy Floor (active confirmed KEV + active malware on Tier-0/1)
  const assetCorrelatedFloor = new Set<string>();
  for (const asset of assets) {
    const activeForAsset = findings.filter(
      (f) => f.assetId === asset.id && isActiveFinding(f.status)
    );
    const hasKev = activeForAsset.some(
      (f) => f.isKev && f.category === 'confirmed_vulnerability'
    );
    const hasMalware = activeForAsset.some((f) => f.isActiveMalwareSignal);
    if (hasKev && hasMalware) {
      assetCorrelatedFloor.add(asset.id);
    }
  }

  const scoredFindings: ScoredFinding[] = findings
    .map((f) => {
      const asset = assetMap.get(f.assetId);
      if (!asset) return null;
      return scoreFinding(f, asset, assetCorrelatedFloor.has(asset.id));
    })
    .filter((f): f is ScoredFinding => f !== null)
    .sort((a, b) => b.score - a.score);

  const scoredAssets: ScoredAsset[] = assets.map((asset) => {
    const assetFindings = scoredFindings.filter((f) => f.assetId === asset.id);
    const activeFindings = assetFindings.filter((f) => isActiveFinding(f.status));

    const domains: SubScoreDomain[] = ['malware', 'vulnerability', 'app_bug', 'network'];
    const categoryScores: AssetCategoryScores = {
      malware: 0,
      vulnerability: 0,
      app_bug: 0,
      network: 0,
    };

    for (const domain of domains) {
      const domainScores = activeFindings
        .filter((f) => f.domain === domain)
        .map((f) => f.score);
      categoryScores[domain] = rollupScores(domainScores);
    }

    let riskScore = rollupScores(activeFindings.map((f) => f.score));
    const policyFloorActive = activeFindings.some((f) => f.policyFloorApplied);
    if (policyFloorActive && riskScore < 85) {
      riskScore = 85;
    }
    // Baseline residual operational hygiene score if healthy with zero active findings
    if (activeFindings.length === 0) {
      riskScore = asset.exposure === 'internet_facing' ? 18 : asset.exposure === 'internal' ? 12 : 8;
    }

    const missingSet = new Set<string>();
    if (asset.criticalityScore === null) {
      missingSet.add('Asset criticality unclassified');
    }
    for (const f of activeFindings) {
      for (const mf of f.missingFactors) {
        missingSet.add(mf);
      }
    }
    const missingFactors = Array.from(missingSet);
    const confidence: ConfidenceLevel =
      asset.criticalityScore === null
        ? 'Low'
        : missingFactors.length > 0
          ? 'Medium'
          : 'High';

    return {
      ...asset,
      riskScore,
      confidence,
      missingFactors,
      openFindingsCount: activeFindings.length,
      criticalFindingsCount: activeFindings.filter((f) => f.score >= 80).length,
      policyFloorActive,
      categoryScores,
      scoreVersion: SCORE_VERSION,
      calculatedAt,
    };
  });

  scoredAssets.sort((a, b) => b.riskScore - a.riskScore);

  // Criticality-weighted Org Rollup
  let weightedSum = 0;
  let totalWeight = 0;
  for (const a of scoredAssets) {
    const weight = a.criticalityScore ?? CONSERVATIVE_CRITICALITY_DEFAULT;
    weightedSum += a.riskScore * weight;
    totalWeight += weight;
  }
  const orgRiskScore = totalWeight > 0 ? Math.round(weightedSum / totalWeight) : 0;

  const peakAsset = scoredAssets[0];
  const activeCriticalIncidents = scoredFindings.filter(
    (f) => isActiveFinding(f.status) && f.score >= 80
  ).length;

  return {
    calculatedAt,
    scoredAssets,
    scoredFindings,
    orgRiskScore,
    peakCriticalAssetScore: peakAsset ? peakAsset.riskScore : 0,
    peakCriticalAssetName: peakAsset ? peakAsset.name : 'None',
    peakCriticalAssetId: peakAsset ? peakAsset.id : '',
    activeCriticalIncidents,
  };
}
