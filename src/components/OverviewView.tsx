import { useMemo, useState } from 'react';
import { AlertTriangle, ArrowUpDown, ChevronRight, Play, RotateCcw } from 'lucide-react';
import { riskTone } from '../api';
import type { DashboardSummary, ScoredAsset } from '../types';

interface OverviewViewProps {
  summary: DashboardSummary;
  assets: ScoredAsset[];
  simulating: boolean;
  simNotice: string | null;
  onRunStage: (stage: number) => void;
  onSelectAsset: (assetId: string) => void;
  onOpenIntelligence: () => void;
}

type SortKey = 'riskScore' | 'name' | 'openFindingsCount' | 'criticalityScore';

const SIM_STAGES = [
  { stage: 1, label: '1. Baseline Healthy' },
  { stage: 2, label: '2. Trivy KEV Scan' },
  { stage: 3, label: '3. C2 + Malware Floor' },
  { stage: 4, label: '4. Quarantine & Gap' },
];

export function OverviewView({
  summary,
  assets,
  simulating,
  simNotice,
  onRunStage,
  onSelectAsset,
  onOpenIntelligence,
}: OverviewViewProps) {
  const [sortKey, setSortKey] = useState<SortKey>('riskScore');
  const [sortAsc, setSortAsc] = useState(false);
  const [search, setSearch] = useState('');

  const orgTone = riskTone(summary.orgRiskScore);
  const peakTone = riskTone(summary.peakCriticalAssetScore);

  const filteredAssets = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? assets.filter(
          (a) =>
            a.name.toLowerCase().includes(q) ||
            a.hostname.toLowerCase().includes(q) ||
            a.ip.includes(q) ||
            a.owner.toLowerCase().includes(q)
        )
      : assets;

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'name') {
        cmp = a.name.localeCompare(b.name);
      } else if (sortKey === 'criticalityScore') {
        cmp = (a.criticalityScore ?? -1) - (b.criticalityScore ?? -1);
      } else {
        cmp = a[sortKey] - b[sortKey];
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [assets, search, sortKey, sortAsc]);

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortAsc(!sortAsc);
    } else {
      setSortKey(key);
      setSortAsc(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Coverage Warning Banner (RS-502 & RS-602: Missing telemetry must never appear safe) */}
      {(summary.missingPillars.length > 0 || summary.telemetryCoveragePct < 95) && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-[#D97706]/40 bg-amber-50 px-4 py-3 text-sm text-amber-950"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#D97706]" />
            <div>
              <p className="font-medium">
                Incomplete Telemetry Coverage ({summary.telemetryCoveragePct}%) — Absence of alerts
                is not evidence of safety.
              </p>
              <p className="mt-0.5 text-xs text-amber-900">
                {summary.missingPillars.length > 0
                  ? `Offline collectors: ${summary.missingPillars.join(', ')}. `
                  : ''}
                {summary.quarantinedEventsTotal} malformed events currently held in quarantine.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenIntelligence}
            className="text-xs font-medium text-amber-950 underline underline-offset-2 hover:text-amber-800 whitespace-nowrap"
          >
            Inspect Collectors
          </button>
        </div>
      )}

      {/* Top KPI Row (RS-602) */}
      <section aria-label="Organization risk KPIs" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-md border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Organization Risk Index</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span className={`font-mono text-3xl font-semibold tabular-nums ${orgTone.text}`}>
              {summary.orgRiskScore}
            </span>
            <span className="text-xs font-mono text-slate-400">/ 100</span>
            <span className={`text-xs font-medium ${orgTone.text}`}>{orgTone.label}</span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Criticality-weighted index · Model {summary.scoreVersion}
          </p>
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Peak Critical Asset</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span className={`font-mono text-3xl font-semibold tabular-nums ${peakTone.text}`}>
              {summary.peakCriticalAssetScore}
            </span>
            <span className="text-xs font-mono text-slate-400">/ 100</span>
          </div>
          <button
            type="button"
            onClick={() => summary.peakCriticalAssetId && onSelectAsset(summary.peakCriticalAssetId)}
            className="mt-2 block max-w-full truncate text-left text-xs font-medium text-[#0E6685] hover:underline"
          >
            {summary.peakCriticalAssetName}
          </button>
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Telemetry Coverage</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`font-mono text-3xl font-semibold tabular-nums ${
                summary.telemetryCoveragePct < 90 ? 'text-[#D97706]' : 'text-[#16A34A]'
              }`}
            >
              {summary.telemetryCoveragePct}%
            </span>
            <span className="text-xs text-slate-500">
              {summary.pillars.filter((p) => p.active).length}/{summary.pillars.length} pillars
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500 font-mono tabular-nums">
            {summary.quarantinedEventsTotal} quarantined · KB {summary.kbHealthyCount}/
            {summary.kbTotalOpenCount} healthy
          </p>
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-5">
          <p className="text-xs font-medium text-slate-500">Active Critical Incidents</p>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`font-mono text-3xl font-semibold tabular-nums ${
                summary.activeCriticalIncidents > 0 ? 'text-[#DC2626]' : 'text-slate-900'
              }`}
            >
              {summary.activeCriticalIncidents}
            </span>
            <span className="text-xs text-slate-500">
              of {summary.openFindingsTotal} open findings
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500 font-mono tabular-nums">
            MTTD {summary.mttdMinutes}m · MTTR {summary.mttrHours}h
          </p>
        </div>
      </section>

      {/* RS-604 Demo Scenario Simulator Bar */}
      <section className="rounded-md border border-slate-200 bg-white p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Apex FinServe Telemetry Replay Simulator (RS-604)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Step through baseline traffic, Trivy KEV ingestion, ThreatFox C2 + malware Policy
              Floor escalation, and malformed log quarantine.
            </p>
          </div>
          <button
            type="button"
            disabled={simulating}
            onClick={() => onRunStage(1)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset to Baseline
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          {SIM_STAGES.map((s) => {
            const isActive = summary.simulatorStage === s.stage;
            return (
              <button
                key={s.stage}
                type="button"
                disabled={simulating}
                onClick={() => onRunStage(s.stage)}
                className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-[#0E6685] text-white'
                    : 'border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                }`}
              >
                <Play className="h-3 w-3" />
                {s.label}
              </button>
            );
          })}
        </div>

        {simNotice && <p className="mt-3 text-xs text-slate-600">{simNotice}</p>}
      </section>

      {/* Asset Risk Leaderboard (RS-602 -> Click to open RS-603 Double-Click Drill-Down) */}
      <section className="rounded-md border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Asset Risk Leaderboard</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Select any asset to inspect its 4-category breakdown, factor math, and raw evidence.
            </p>
          </div>
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter assets by name, IP, or owner..."
            className="w-full sm:w-72 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[#0E6685] focus:outline-none"
          />
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('name')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    Asset & Hostname
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-3 py-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('criticalityScore')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    Tier & Sector
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-3 py-3">Exposure</th>
                <th className="px-3 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('openFindingsCount')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    Open Findings
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="px-3 py-3">Confidence</th>
                <th className="py-3 pl-3 pr-5 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('riskScore')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    Risk Score
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filteredAssets.map((asset) => {
                const tone = riskTone(asset.riskScore);
                return (
                  <tr
                    key={asset.id}
                    onClick={() => onSelectAsset(asset.id)}
                    className="cursor-pointer hover:bg-slate-50 transition-colors"
                  >
                    <td className="py-3.5 pl-5 pr-3">
                      <div className="font-medium text-slate-900">{asset.name}</div>
                      <div className="mt-0.5 text-xs font-mono text-slate-500">
                        {asset.hostname} · {asset.ip}
                      </div>
                    </td>
                    <td className="px-3 py-3.5">
                      <div className="text-slate-800">{asset.criticalityTier}</div>
                      <div className="mt-0.5 text-xs text-slate-500">
                        {asset.sector} · {asset.owner}
                      </div>
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-700">
                      {asset.exposure === 'internet_facing'
                        ? 'Internet-facing'
                        : asset.exposure === 'internal'
                          ? 'Internal'
                          : 'Isolated'}
                    </td>
                    <td className="px-3 py-3.5 text-right font-mono tabular-nums text-slate-800">
                      {asset.openFindingsCount}
                      {asset.policyFloorActive && (
                        <span className="ml-1.5 text-xs font-sans font-medium text-[#DC2626]">
                          Floor
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-3.5 text-xs">
                      <span
                        className={
                          asset.confidence === 'Low'
                            ? 'font-medium text-[#D97706]'
                            : 'text-slate-600'
                        }
                      >
                        {asset.confidence}
                      </span>
                    </td>
                    <td className="py-3.5 pl-3 pr-5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <span className={`font-mono text-base font-semibold tabular-nums ${tone.text}`}>
                          {asset.riskScore}
                        </span>
                        <span className="text-xs text-slate-400">{tone.label}</span>
                        <ChevronRight className="h-4 w-4 text-slate-400" />
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filteredAssets.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-sm text-slate-500">
                    No assets match your filter.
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
