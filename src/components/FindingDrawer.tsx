import { useState } from 'react';
import { ExternalLink, X } from 'lucide-react';
import { api, formatCategory, formatRelativeTime, formatStatus, riskTone } from '../api';
import type { FindingStatus, ScoredFinding } from '../types';

interface FindingDrawerProps {
  finding: ScoredFinding | null;
  onClose: () => void;
  onUpdated: (finding: ScoredFinding) => void;
}

const STATUS_OPTIONS: Array<{ value: FindingStatus; label: string }> = [
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'remediated', label: 'Remediated' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'accepted_risk', label: 'Accepted risk' },
];

export function FindingDrawer({ finding, onClose, onUpdated }: FindingDrawerProps) {
  const [selectedStatus, setSelectedStatus] = useState<FindingStatus>(finding?.status ?? 'open');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  if (!finding) return null;

  const tone = riskTone(finding.score);

  async function handleTriageSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!finding) return;
    setSaving(true);
    setFeedback(null);
    try {
      const res = await api.updateFindingStatus(
        finding.id,
        selectedStatus,
        reason || `Triaged to ${formatStatus(selectedStatus)}`
      );
      setReason('');
      setFeedback(`Updated to ${formatStatus(selectedStatus)} and recalculated risk scores.`);
      onUpdated(res.finding);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Unable to update finding status');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/35"
      role="dialog"
      aria-modal="true"
      aria-label="Finding evidence drawer"
    >
      <div className="flex h-full w-full max-w-2xl flex-col bg-white border-l border-slate-200 overflow-hidden">
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className="font-mono text-slate-700">{finding.id}</span>
              <span aria-hidden="true">·</span>
              <span>{formatCategory(finding.category)}</span>
              <span aria-hidden="true">·</span>
              <span>{finding.sourceTool}</span>
              {finding.cveId && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-slate-800">{finding.cveId}</span>
                </>
              )}
            </div>
            <h2 className="mt-1.5 text-lg font-semibold text-slate-900 leading-snug">
              {finding.title}
            </h2>
            <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-600">
              <span>
                Score:{' '}
                <strong className={`font-mono tabular-nums ${tone.text}`}>
                  {finding.score}/100 ({tone.label})
                </strong>
              </span>
              <span aria-hidden="true">·</span>
              <span>Status: {formatStatus(finding.status)}</span>
              <span aria-hidden="true">·</span>
              <span>Confidence: {finding.confidence}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Seen {finding.occurrenceCount}x ({formatRelativeTime(finding.lastSeen)})
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="shrink-0 rounded-md p-2 text-slate-500 hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-[#0E6685]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Content */}
        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-7">
          {finding.policyFloorApplied && finding.policyFloorReason && (
            <div className="rounded-md border border-[#DC2626]/30 bg-red-50/70 px-4 py-3 text-sm text-[#991B1B]">
              <p className="font-medium">Policy Floor Enforced ({finding.score}/100)</p>
              <p className="mt-0.5 text-xs text-[#991B1B]/90">{finding.policyFloorReason}</p>
            </div>
          )}

          {/* Factor Waterfall (RS-501 / RS-603) */}
          <section>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                Deterministic Factor Waterfall
              </h3>
              <span className="text-xs font-mono text-slate-500 tabular-nums">
                Model {finding.scoreVersion} · Base {finding.baseWeightedScore}/100
              </span>
            </div>
            <div className="mt-3 divide-y divide-slate-100 border border-slate-200 rounded-md">
              {finding.factors.map((factor) => (
                <div key={factor.key} className="px-4 py-3">
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-slate-900">{factor.label}</span>
                      <span className="font-mono text-slate-500 tabular-nums">
                        ({Math.round(factor.weight * 100)}%)
                      </span>
                      {factor.isUnknown && (
                        <span className="text-[#D97706] font-medium">Unknown input</span>
                      )}
                    </div>
                    <div className="font-mono tabular-nums text-slate-700">
                      {factor.rawInput === null ? 'Default' : factor.rawInput} →{' '}
                      <strong className="text-slate-900">+{factor.weightedContribution}</strong>
                    </div>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                    <div
                      className={`h-full ${factor.isUnknown ? 'bg-[#D97706]' : 'bg-[#0E6685]'}`}
                      style={{ width: `${Math.min(100, factor.effectiveValue)}%` }}
                    />
                  </div>
                  <p className="mt-1 text-xs text-slate-500">{factor.note}</p>
                </div>
              ))}
            </div>
          </section>

          {/* Evidence-Grounded Explanation (RS-503) */}
          <section className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Evidence-Grounded Explanation
            </h3>
            <dl className="divide-y divide-slate-100 border border-slate-200 rounded-md text-sm">
              <div className="px-4 py-3">
                <dt className="text-xs font-medium text-slate-500">Observation</dt>
                <dd className="mt-1 text-slate-800">{finding.explanation.observation}</dd>
              </div>
              <div className="px-4 py-3">
                <dt className="text-xs font-medium text-slate-500">Affected asset</dt>
                <dd className="mt-1 text-slate-800">{finding.explanation.affectedAssetSummary}</dd>
              </div>
              <div className="px-4 py-3">
                <dt className="text-xs font-medium text-slate-500">Applicability & match detail</dt>
                <dd className="mt-1 text-slate-800">{finding.explanation.applicabilityStatus}</dd>
                <dd className="mt-1 text-xs text-slate-600">{finding.ruleOrMatchDetail}</dd>
              </div>
              <div className="px-4 py-3">
                <dt className="text-xs font-medium text-slate-500">Confidence & missing inputs</dt>
                <dd className="mt-1 text-slate-800">{finding.explanation.confidenceSummary}</dd>
              </div>
              <div className="px-4 py-3">
                <dt className="text-xs font-medium text-slate-500">
                  Recommended mitigation (analyst approval required)
                </dt>
                <dd className="mt-1 text-slate-800">{finding.explanation.recommendedMitigation}</dd>
              </div>
            </dl>
          </section>

          {/* Authoritative Intelligence Citations */}
          <section>
            <h3 className="text-sm font-semibold text-slate-900">Intelligence Citations</h3>
            <ul className="mt-2 divide-y divide-slate-100 border border-slate-200 rounded-md">
              {finding.citations.map((c) => (
                <li
                  key={`${c.source}-${c.id}`}
                  className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm"
                >
                  <div className="min-w-0">
                    <span className="text-xs font-medium text-slate-500">{c.source}</span>
                    <span className="mx-2 text-slate-300">/</span>
                    <span className="text-slate-900">{c.label}</span>
                  </div>
                  <a
                    href={c.url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-[#0E6685] hover:underline whitespace-nowrap"
                  >
                    Reference
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </li>
              ))}
            </ul>
          </section>

          {/* Immutable Raw Evidence (MinIO Pointer & Redacted JSON) */}
          <section>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">Raw Evidence Record</h3>
              <span className="text-xs font-mono text-slate-500">{finding.rawEventId}</span>
            </div>
            <div className="mt-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs font-mono text-slate-700 space-y-1.5">
              <div className="truncate">
                <span className="text-slate-500">URI: </span>
                {finding.s3Uri}
              </div>
              <div className="truncate">
                <span className="text-slate-500">SHA-256: </span>
                {finding.sha256}
              </div>
              <pre className="mt-2 overflow-x-auto rounded border border-slate-200 bg-white p-3 text-[12px] leading-relaxed text-slate-800">
                {JSON.stringify(finding.rawLog, null, 2)}
              </pre>
            </div>
          </section>

          {/* Analyst Triage Form (RS-404 / RS-601) */}
          <section className="border-t border-slate-200 pt-5">
            <h3 className="text-sm font-semibold text-slate-900">Analyst Triage & Audit</h3>
            <p className="mt-1 text-xs text-slate-500">
              Marking a finding remediated, false positive, or accepted risk recalculates asset and
              organization risk scores immediately.
            </p>
            <form onSubmit={handleTriageSubmit} className="mt-3 space-y-3">
              <div className="flex flex-wrap gap-1.5">
                {STATUS_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setSelectedStatus(opt.value)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                      selectedStatus === opt.value
                        ? 'border-[#0E6685] bg-[#0E6685] text-white'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <div>
                <label htmlFor="triage-reason" className="block text-xs font-medium text-slate-700">
                  Triage rationale
                </label>
                <input
                  id="triage-reason"
                  type="text"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Document verification evidence, change ticket ID, or exception reason"
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-[#0E6685] focus:outline-none"
                />
              </div>
              <div className="flex items-center justify-between gap-3">
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-md bg-[#0E6685] px-4 py-2 text-xs font-medium text-white hover:bg-[#0b526b] disabled:opacity-50 whitespace-nowrap"
                >
                  {saving ? 'Updating...' : 'Save Triage Decision'}
                </button>
                {feedback && <span className="text-xs text-slate-600">{feedback}</span>}
              </div>
            </form>

            {finding.auditTrail.length > 0 && (
              <div className="mt-4 border-t border-slate-100 pt-3">
                <h4 className="text-xs font-medium text-slate-500">Audit trail</h4>
                <ul className="mt-2 space-y-1.5 text-xs text-slate-600">
                  {finding.auditTrail.map((entry, idx) => (
                    <li key={`${entry.timestamp}-${idx}`} className="flex justify-between gap-4">
                      <span>
                        {entry.actor}: {formatStatus(entry.fromStatus)} →{' '}
                        <strong className="text-slate-900">{formatStatus(entry.toStatus)}</strong> (
                        {entry.reason})
                      </span>
                      <span className="font-mono text-slate-400 shrink-0 tabular-nums">
                        {formatRelativeTime(entry.timestamp)}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
