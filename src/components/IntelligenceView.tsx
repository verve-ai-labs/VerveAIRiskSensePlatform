import { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api, formatRelativeTime } from '../api';
import type { DashboardSummary, IntelConnector, TelemetryPillar } from '../types';

interface IntelligenceViewProps {
  summary: DashboardSummary;
  connectors: IntelConnector[];
  onRefreshData: () => void;
}

export function IntelligenceView({
  summary,
  connectors,
  onRefreshData,
}: IntelligenceViewProps) {
  const [keyInputs, setKeyInputs] = useState<Record<string, string>>({});
  const [messages, setMessages] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const openFeeds = connectors.filter((c) => c.type === 'open');
  const commercialSlots = connectors.filter((c) => c.type === 'commercial');

  async function handleTogglePillar(id: TelemetryPillar['id']) {
    setBusyId(id);
    try {
      await api.togglePillar(id);
      onRefreshData();
    } finally {
      setBusyId(null);
    }
  }

  async function handleTestConnector(conn: IntelConnector) {
    setBusyId(conn.id);
    setMessages((prev) => ({ ...prev, [conn.id]: '' }));
    try {
      const res = await api.testConnector(conn.id, keyInputs[conn.id] ?? '');
      setMessages((prev) => ({ ...prev, [conn.id]: res.message }));
      onRefreshData();
    } catch (err) {
      setMessages((prev) => ({
        ...prev,
        [conn.id]: err instanceof Error ? err.message : 'Connectivity check failed',
      }));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-7">
      {/* RS-502 Telemetry Coverage & Quality Gate Pillars */}
      <section className="rounded-md border border-slate-200 bg-white">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Telemetry Pillars & Quality Gate (RS-502)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Toggle any collector offline to verify that Telemetry Coverage % drops and triggers a
              warning banner rather than showing a green safe state.
            </p>
          </div>
          <span className="font-mono text-sm font-semibold tabular-nums text-slate-900">
            Coverage: {summary.telemetryCoveragePct}%
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Pillar & Collector</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3 text-right">Events (24h)</th>
                <th className="px-3 py-3 text-right">Parse Rate</th>
                <th className="px-3 py-3 text-right">Quarantined</th>
                <th className="py-3 pl-3 pr-5 text-right">Collector Control</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {summary.pillars.map((p) => (
                <tr key={p.id}>
                  <td className="py-3.5 pl-5 pr-3">
                    <div className="font-medium text-slate-900">{p.name}</div>
                    <div className="mt-0.5 text-xs text-slate-500">
                      {p.collector} · Heartbeat {formatRelativeTime(p.lastHeartbeat)}
                    </div>
                  </td>
                  <td className="px-3 py-3.5 text-xs font-medium">
                    <span className={p.active ? 'text-[#16A34A]' : 'text-[#DC2626]'}>
                      {p.active ? 'Active' : 'Offline (Missing telemetry)'}
                    </span>
                  </td>
                  <td className="px-3 py-3.5 text-right font-mono tabular-nums text-slate-700">
                    {p.eventsLast24h.toLocaleString()}
                  </td>
                  <td className="px-3 py-3.5 text-right font-mono tabular-nums text-slate-700">
                    {p.parseSuccessRate.toFixed(1)}%
                  </td>
                  <td className="px-3 py-3.5 text-right font-mono tabular-nums text-slate-700">
                    {p.quarantinedCount}
                  </td>
                  <td className="py-3.5 pl-3 pr-5 text-right">
                    <button
                      type="button"
                      disabled={busyId === p.id}
                      onClick={() => handleTogglePillar(p.id)}
                      className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                    >
                      {p.active ? 'Simulate Outage' : 'Restore Collector'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Open Knowledge Base Feeds (RS-302 / RS-303) */}
      <section className="rounded-md border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-900">
            Open Vulnerability & Threat Intelligence Feeds (RS-302 / RS-303)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Versioned snapshots retain last-known-good records if an upstream feed sync fails.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Feed</th>
                <th className="px-3 py-3">Status</th>
                <th className="px-3 py-3">Snapshot Version</th>
                <th className="px-3 py-3 text-right">Records</th>
                <th className="px-3 py-3">Last Sync</th>
                <th className="py-3 pl-3 pr-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {openFeeds.map((feed) => (
                <tr key={feed.id}>
                  <td className="py-3.5 pl-5 pr-3">
                    <div className="font-medium text-slate-900">{feed.name}</div>
                    <div className="mt-0.5 text-xs text-slate-500">{feed.description}</div>
                  </td>
                  <td className="px-3 py-3.5 text-xs font-medium text-[#16A34A]">
                    {feed.status === 'HEALTHY' ? 'Healthy' : feed.status}
                  </td>
                  <td className="px-3 py-3.5 text-xs font-mono text-slate-600">
                    {feed.snapshotVersion ?? '—'}
                  </td>
                  <td className="px-3 py-3.5 text-right font-mono tabular-nums text-slate-800">
                    {feed.recordCount.toLocaleString()}
                  </td>
                  <td className="px-3 py-3.5 text-xs font-mono text-slate-500 tabular-nums">
                    {formatRelativeTime(feed.lastSuccessAt)}
                  </td>
                  <td className="py-3.5 pl-3 pr-5 text-right">
                    <button
                      type="button"
                      disabled={busyId === feed.id}
                      onClick={() => handleTestConnector(feed)}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                    >
                      <RefreshCw className="h-3 w-3" />
                      Sync
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* RS-304 Commercial Threat Intel Plug-in Slots */}
      <section className="rounded-md border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-900">
            Commercial Threat Intel Adapter Slots (RS-304)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Ready-to-activate IntelFeedAdapter connectors requiring customer-supplied API keys.
          </p>
        </div>

        <div className="divide-y divide-slate-100">
          {commercialSlots.map((slot) => (
            <div
              key={slot.id}
              className="flex flex-wrap items-center justify-between gap-4 px-5 py-4"
            >
              <div className="max-w-xl">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-medium text-slate-900">{slot.name}</h3>
                  <span className="text-xs text-slate-400">·</span>
                  <span
                    className={`text-xs font-medium ${
                      slot.status === 'HEALTHY' ? 'text-[#16A34A]' : 'text-slate-500'
                    }`}
                  >
                    {slot.status === 'HEALTHY'
                      ? `Active (${slot.configuredKeyHint ?? 'Key verified'})`
                      : 'Not Configured (Customer Key Required)'}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-500">{slot.description}</p>
                {messages[slot.id] && (
                  <p className="mt-1.5 text-xs text-[#0E6685]">{messages[slot.id]}</p>
                )}
              </div>

              <div className="flex items-center gap-2">
                <input
                  type="password"
                  value={keyInputs[slot.id] ?? ''}
                  onChange={(e) =>
                    setKeyInputs((prev) => ({ ...prev, [slot.id]: e.target.value }))
                  }
                  placeholder="Enter customer API key"
                  className="w-52 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-[#0E6685] focus:outline-none"
                />
                <button
                  type="button"
                  disabled={busyId === slot.id}
                  onClick={() => handleTestConnector(slot)}
                  className="rounded-md bg-[#0E6685] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#0b526b] disabled:opacity-50 whitespace-nowrap"
                >
                  Test & Activate
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
