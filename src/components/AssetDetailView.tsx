import { useState } from 'react';
import { ArrowLeft, ChevronRight, SlidersHorizontal } from 'lucide-react';
import { api, formatCategory, formatRelativeTime, formatStatus, riskTone } from '../api';
import type { CriticalityTier, ExposureLevel, ScoredAsset, ScoredFinding } from '../types';

interface AssetDetailViewProps {
  asset: ScoredAsset;
  findings: ScoredFinding[];
  onBack: () => void;
  onSelectFinding: (finding: ScoredFinding) => void;
  onAssetUpdated: () => void;
}

const TIERS: CriticalityTier[] = [
  'Tier-0 (99.999%)',
  'Tier-1',
  'Tier-2',
  'Dev/Test',
  'Unclassified',
];

export function AssetDetailView({
  asset,
  findings,
  onBack,
  onSelectFinding,
  onAssetUpdated,
}: AssetDetailViewProps) {
  const [editing, setEditing] = useState(false);
  const [tier, setTier] = useState<CriticalityTier>(asset.criticalityTier);
  const [critScore, setCritScore] = useState<string>(
    asset.criticalityScore === null ? '' : String(asset.criticalityScore)
  );
  const [exposure, setExposure] = useState<ExposureLevel>(asset.exposure);
  const [owner, setOwner] = useState(asset.owner);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);

  const tone = riskTone(asset.riskScore);

  const categories = [
    { key: 'malware' as const, title: 'Malware', desc: 'Wazuh / ClamAV & C2 signals' },
    { key: 'vulnerability' as const, title: 'Vulnerability', desc: 'Trivy + NVD / KEV / CERT-In' },
    { key: 'app_bug' as const, title: 'App / Code Bug', desc: 'Custom app & runtime exceptions' },
    { key: 'network' as const, title: 'Network Threat', desc: 'pfSense Sigma & IOC detections' },
  ];

  async function handleProfileSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaveMsg(null);
    try {
      const parsedScore =
        tier === 'Unclassified' || critScore.trim() === ''
          ? null
          : Math.max(0, Math.min(100, Number(critScore)));
      await api.updateAsset(asset.id, {
        criticalityTier: tier,
        criticalityScore: Number.isNaN(parsedScore) ? null : parsedScore,
        exposure,
        owner,
      });
      setEditing(false);
      setSaveMsg('Asset profile updated and scores recalculated.');
      onAssetUpdated();
    } catch (err) {
      setSaveMsg(err instanceof Error ? err.message : 'Failed to save asset profile');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Overview
        </button>
        <button
          type="button"
          onClick={() => setEditing(!editing)}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          {editing ? 'Cancel Edit' : 'Edit Asset Profile'}
        </button>
      </div>

      {/* Asset Header Summary */}
      <section className="rounded-md border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-start justify-between gap-6">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="font-mono text-slate-700">{asset.hostname}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{asset.ip}</span>
              <span aria-hidden="true">·</span>
              <span>{asset.businessService}</span>
            </div>
            <h1 className="mt-1.5 text-xl font-semibold text-slate-900">{asset.name}</h1>
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-600">
              <span>{asset.criticalityTier}</span>
              <span aria-hidden="true">·</span>
              <span>
                Exposure:{' '}
                {asset.exposure === 'internet_facing'
                  ? 'Internet-facing'
                  : asset.exposure === 'internal'
                    ? 'Internal'
                    : 'Isolated'}
              </span>
              <span aria-hidden="true">·</span>
              <span>Owner: {asset.owner}</span>
              {asset.complianceTags.length > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Compliance: {asset.complianceTags.join(', ')}</span>
                </>
              )}
            </div>
            {asset.missingFactors.length > 0 && (
              <p className="mt-2 text-xs text-[#D97706]">
                Confidence {asset.confidence}: {asset.missingFactors.join(' · ')}
              </p>
            )}
          </div>

          <div className="text-right">
            <p className="text-xs font-medium text-slate-500">Asset Risk Score</p>
            <div className="mt-1 flex items-baseline justify-end gap-1.5">
              <span className={`font-mono text-4xl font-semibold tabular-nums ${tone.text}`}>
                {asset.riskScore}
              </span>
              <span className="font-mono text-sm text-slate-400">/ 100</span>
            </div>
            <p className={`mt-1 text-xs font-medium ${tone.text}`}>
              {tone.label}
              {asset.policyFloorActive ? ' · Policy Floor Active' : ''}
            </p>
          </div>
        </div>

        {saveMsg && <p className="mt-3 text-xs text-[#0E6685]">{saveMsg}</p>}

        {/* Inline Asset Profile Editor (RS-602) */}
        {editing && (
          <form
            onSubmit={handleProfileSave}
            className="mt-5 grid grid-cols-1 gap-4 border-t border-slate-200 pt-5 sm:grid-cols-2 lg:grid-cols-4"
          >
            <div>
              <label htmlFor="asset-tier" className="block text-xs font-medium text-slate-700">
                Criticality tier
              </label>
              <select
                id="asset-tier"
                value={tier}
                onChange={(e) => {
                  const next = e.target.value as CriticalityTier;
                  setTier(next);
                  if (next === 'Unclassified') setCritScore('');
                  else if (next === 'Tier-0 (99.999%)') setCritScore('95');
                  else if (next === 'Tier-1') setCritScore('80');
                  else if (next === 'Tier-2') setCritScore('55');
                  else setCritScore('25');
                }}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              >
                {TIERS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="asset-crit" className="block text-xs font-medium text-slate-700">
                Criticality score (0-100)
              </label>
              <input
                id="asset-crit"
                type="number"
                min={0}
                max={100}
                disabled={tier === 'Unclassified'}
                value={critScore}
                onChange={(e) => setCritScore(e.target.value)}
                placeholder="Unknown"
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs font-mono text-slate-900 disabled:bg-slate-100"
              />
            </div>

            <div>
              <label htmlFor="asset-exp" className="block text-xs font-medium text-slate-700">
                Network exposure
              </label>
              <select
                id="asset-exp"
                value={exposure}
                onChange={(e) => setExposure(e.target.value as ExposureLevel)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              >
                <option value="internet_facing">Internet-facing (100)</option>
                <option value="internal">Internal (50)</option>
                <option value="isolated">Isolated (20)</option>
              </select>
            </div>

            <div>
              <label htmlFor="asset-owner" className="block text-xs font-medium text-slate-700">
                Asset owner
              </label>
              <input
                id="asset-owner"
                type="text"
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              />
            </div>

            <div className="sm:col-span-2 lg:col-span-4 flex justify-end">
              <button
                type="submit"
                disabled={saving}
                className="rounded-md bg-[#0E6685] px-4 py-2 text-xs font-medium text-white hover:bg-[#0b526b] disabled:opacity-50"
              >
                {saving ? 'Recalculating...' : 'Save & Recalculate Risk'}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* RS-603 4-Category Non-Additive Contribution Breakdown */}
      <section aria-label="Category risk sub-scores">
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-sm font-semibold text-slate-900">
            Category Contribution Sub-Scores (0-100, non-additive)
          </h2>
          <span className="text-xs text-slate-500">
            Each domain is independently normalized and capped at 100
          </span>
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {categories.map((cat) => {
            const val = asset.categoryScores[cat.key];
            const cTone = riskTone(val);
            return (
              <div key={cat.key} className="rounded-md border border-slate-200 bg-white p-4">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-medium text-slate-900">{cat.title}</h3>
                  <span className={`font-mono text-xl font-semibold tabular-nums ${cTone.text}`}>
                    {val}
                  </span>
                </div>
                <div className="mt-2.5 h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                  <div className={`h-full ${cTone.bar}`} style={{ width: `${val}%` }} />
                </div>
                <p className="mt-2 text-xs text-slate-500">{cat.desc}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Asset Findings Table */}
      <section className="rounded-md border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-900">
            Asset Findings ({findings.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Click any finding to inspect its 5-factor waterfall, NVD/CERT-In citations, raw MinIO
            evidence JSON, and triage controls.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Finding</th>
                <th className="px-3 py-3">Category</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Last Seen</th>
                <th className="py-3 pl-3 pr-5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {findings.map((f) => {
                const fTone = riskTone(f.score);
                return (
                  <tr
                    key={f.id}
                    onClick={() => onSelectFinding(f)}
                    className="cursor-pointer hover:bg-slate-50 transition-colors"
                  >
                    <td className="py-3.5 pl-5 pr-3">
                      <div className="font-medium text-slate-900">{f.title}</div>
                      <div className="mt-0.5 text-xs text-slate-500">
                        <span className="font-mono">{f.id}</span> · {f.sourceTool}
                        {f.isKev && ' · CISA KEV'}
                        {f.certInId && ` · ${f.certInId}`}
                      </div>
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-700">
                      {formatCategory(f.category)}
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-700">{formatStatus(f.status)}</td>
                    <td className="px-3 py-3.5 text-xs font-mono text-slate-500 tabular-nums">
                      {formatRelativeTime(f.lastSeen)}
                    </td>
                    <td className="py-3.5 pl-3 pr-5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <span className={`font-mono font-semibold tabular-nums ${fTone.text}`}>
                          {f.score}
                        </span>
                        <ChevronRight className="h-4 w-4 text-slate-400" />
                      </div>
                    </td>
                  </tr>
                );
              })}
              {findings.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-5 py-8 text-center text-sm text-slate-500">
                    No active or historical findings recorded for this asset in the current
                    telemetry window.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
