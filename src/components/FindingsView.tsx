import { useMemo, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import { formatCategory, formatRelativeTime, formatStatus, riskTone } from '../api';
import type { ScoredFinding } from '../types';

interface FindingsViewProps {
  findings: ScoredFinding[];
  onSelectFinding: (finding: ScoredFinding) => void;
}

const STATUS_TABS = [
  { id: 'all', label: 'All' },
  { id: 'open', label: 'Open' },
  { id: 'in_progress', label: 'In progress' },
  { id: 'remediated', label: 'Remediated' },
  { id: 'false_positive', label: 'False positive' },
  { id: 'accepted_risk', label: 'Accepted risk' },
];

export function FindingsView({ findings, onSelectFinding }: FindingsViewProps) {
  const [statusFilter, setStatusFilter] = useState('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.assetName.toLowerCase().includes(q) ||
        (f.cveId?.toLowerCase().includes(q) ?? false) ||
        f.sourceTool.toLowerCase().includes(q)
      );
    });
  }, [findings, statusFilter, query]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 rounded-md border border-slate-200 bg-white p-1">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                statusFilter === tab.id
                  ? 'bg-[#0E6685] text-white'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search CVE, asset, or source..."
          className="w-full sm:w-72 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[#0E6685] focus:outline-none"
        />
      </div>

      <section className="rounded-md border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Finding & Identifiers</th>
                <th className="px-3 py-3">Asset</th>
                <th className="px-3 py-3">Category</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Confidence</th>
                <th className="py-3 pl-3 pr-5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filtered.map((f) => {
                const tone = riskTone(f.score);
                return (
                  <tr
                    key={f.id}
                    onClick={() => onSelectFinding(f)}
                    className="cursor-pointer hover:bg-slate-50 transition-colors"
                  >
                    <td className="py-3.5 pl-5 pr-3">
                      <div className="font-medium text-slate-900">{f.title}</div>
                      <div className="mt-0.5 text-xs text-slate-500">
                        <span className="font-mono">{f.id}</span> · {f.sourceTool} ·{' '}
                        {formatRelativeTime(f.lastSeen)}
                        {f.isKev && ' · CISA KEV'}
                      </div>
                    </td>
                    <td className="px-3 py-3.5">
                      <div className="text-slate-800">{f.assetName}</div>
                      <div className="mt-0.5 text-xs text-slate-500">{f.assetCriticalityTier}</div>
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-700">
                      {formatCategory(f.category)}
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-700">{formatStatus(f.status)}</td>
                    <td className="px-3 py-3.5 text-xs text-slate-600">{f.confidence}</td>
                    <td className="py-3.5 pl-3 pr-5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <span className={`font-mono text-base font-semibold tabular-nums ${tone.text}`}>
                          {f.score}
                        </span>
                        <ChevronRight className="h-4 w-4 text-slate-400" />
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                    No findings match the current filter. Run Stage 2 or Stage 3 of the simulator on
                    the Overview tab to ingest sample telemetry.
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
