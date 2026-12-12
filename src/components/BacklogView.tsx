import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Download } from 'lucide-react';
import type { BacklogIssue } from '../types';

interface BacklogViewProps {
  repository: string;
  milestones: Array<{ sprint: string; title: string; description: string }>;
  issues: BacklogIssue[];
  totalStoryPoints: number;
}

const SPRINT_FILTERS = ['All', 'Sprint 1', 'Sprint 2', 'Sprint 3'] as const;

export function BacklogView({
  repository,
  milestones,
  issues,
  totalStoryPoints,
}: BacklogViewProps) {
  const [sprintFilter, setSprintFilter] = useState<(typeof SPRINT_FILTERS)[number]>('All');
  const [roleFilter, setRoleFilter] = useState('all');
  const [expandedCode, setExpandedCode] = useState<string | null>('RS-501');

  const roles = useMemo(() => {
    return Array.from(new Set(issues.map((i) => i.role))).sort();
  }, [issues]);

  const filtered = useMemo(() => {
    return issues.filter((i) => {
      if (sprintFilter !== 'All' && i.sprint !== sprintFilter) return false;
      if (roleFilter !== 'all' && i.role !== roleFilter) return false;
      return true;
    });
  }, [issues, sprintFilter, roleFilter]);

  const filteredPoints = filtered.reduce((sum, i) => sum + i.storyPoints, 0);

  function handleDownloadJson() {
    const blob = new Blob(
      [JSON.stringify({ repository, milestones, issues }, null, 2)],
      { type: 'application/json' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'risksense-mvp-backlog.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      {/* Sprint Milestones Summary */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {milestones.map((m) => {
          const sprintIssues = issues.filter((i) => i.sprint === m.sprint);
          const pts = sprintIssues.reduce((s, i) => s + i.storyPoints, 0);
          return (
            <div key={m.sprint} className="rounded-md border border-slate-200 bg-white p-5">
              <div className="flex items-baseline justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900">{m.sprint}</h2>
                <span className="font-mono text-xs text-slate-500 tabular-nums">
                  {sprintIssues.length} stories · {pts} pts
                </span>
              </div>
              <p className="mt-1 text-xs font-medium text-[#0E6685]">{m.title}</p>
              <p className="mt-2 text-xs text-slate-500 leading-relaxed">{m.description}</p>
            </div>
          );
        })}
      </section>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 rounded-md border border-slate-200 bg-white p-1">
            {SPRINT_FILTERS.map((sf) => (
              <button
                key={sf}
                type="button"
                onClick={() => setSprintFilter(sf)}
                className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  sprintFilter === sf
                    ? 'bg-[#0E6685] text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                {sf}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by role"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-700"
          >
            <option value="all">All roles</option>
            {roles.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-3">
          <span className="font-mono text-xs text-slate-500 tabular-nums">
            Showing {filtered.length}/{issues.length} ({filteredPoints}/{totalStoryPoints} pts)
          </span>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Export Backlog JSON
          </button>
        </div>
      </div>

      {/* Expandable Issue List */}
      <section className="rounded-md border border-slate-200 bg-white divide-y divide-slate-100">
        {filtered.map((issue) => {
          const isOpen = expandedCode === issue.code;
          return (
            <div key={issue.code}>
              <button
                type="button"
                onClick={() => setExpandedCode(isOpen ? null : issue.code)}
                className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left hover:bg-slate-50 transition-colors"
              >
                <div className="flex items-start gap-3 min-w-0">
                  {isOpen ? (
                    <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  ) : (
                    <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  )}
                  <div className="min-w-0">
                    <div className="font-medium text-sm text-slate-900">{issue.title}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                      <span>{issue.sprint}</span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={
                          issue.priority === 'P0-blocker'
                            ? 'font-medium text-[#DC2626]'
                            : issue.priority === 'P1-high'
                              ? 'font-medium text-[#D97706]'
                              : 'text-slate-600'
                        }
                      >
                        {issue.priority}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{issue.epic}</span>
                      <span aria-hidden="true">·</span>
                      <span>{issue.role}</span>
                      {issue.dependsOn.length > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">Depends: {issue.dependsOn.join(', ')}</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-700">
                  {issue.storyPoints} pts
                </span>
              </button>

              {isOpen && (
                <div className="border-t border-slate-100 bg-slate-50/50 px-12 py-4 space-y-4 text-xs">
                  <div>
                    <h4 className="font-semibold text-slate-800">Requirements</h4>
                    <ul className="mt-1.5 list-disc pl-4 space-y-1 text-slate-600">
                      {issue.requirements.map((req, idx) => (
                        <li key={idx}>{req}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4 className="font-semibold text-slate-800">Acceptance Criteria</h4>
                    <ul className="mt-1.5 list-disc pl-4 space-y-1 text-slate-600">
                      {issue.acceptanceCriteria.map((ac, idx) => (
                        <li key={idx}>{ac}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </section>
    </div>
  );
}
