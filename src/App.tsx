import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Download,
  FileCode2,
  LayoutDashboard,
  ListChecks,
  ShieldAlert,
} from 'lucide-react';
import { api } from './api';
import { ArchitectureView } from './components/ArchitectureView';
import { AssetDetailView } from './components/AssetDetailView';
import { BacklogView } from './components/BacklogView';
import { FindingDrawer } from './components/FindingDrawer';
import { FindingsView } from './components/FindingsView';
import { IntelligenceView } from './components/IntelligenceView';
import { OverviewView } from './components/OverviewView';
import type {
  BacklogIssue,
  DashboardSummary,
  IntelConnector,
  ScoredAsset,
  ScoredFinding,
} from './types';

type NavTab = 'overview' | 'findings' | 'intelligence' | 'architecture' | 'backlog';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'intelligence', label: 'Intelligence', icon: Activity },
  { id: 'architecture', label: 'Architecture', icon: FileCode2 },
  { id: 'backlog', label: 'MVP Backlog', icon: ListChecks },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<ScoredFinding | null>(null);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [assets, setAssets] = useState<ScoredAsset[]>([]);
  const [findings, setFindings] = useState<ScoredFinding[]>([]);
  const [connectors, setConnectors] = useState<IntelConnector[]>([]);
  const [backlog, setBacklog] = useState<{
    repository: string;
    milestones: Array<{ sprint: string; title: string; description: string }>;
    issues: BacklogIssue[];
    totalStoryPoints: number;
  } | null>(null);
  const [architecture, setArchitecture] = useState<{
    markdown: string;
    diagramSvgUrl: string;
  } | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [simulating, setSimulating] = useState(false);
  const [simNotice, setSimNotice] = useState<string | null>(null);

  const loadCoreData = useCallback(async () => {
    try {
      const [sumRes, assetsRes, findingsRes, connRes] = await Promise.all([
        api.getDashboardSummary(),
        api.getAssets(),
        api.getFindings(),
        api.getConnectors(),
      ]);
      setSummary(sumRes);
      setAssets(assetsRes.assets);
      setFindings(findingsRes.findings);
      setConnectors(connRes.connectors);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach RiskSense API');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCoreData();
    api.getBacklog().then(setBacklog).catch(() => {});
    api.getArchitecture().then(setArchitecture).catch(() => {});
  }, [loadCoreData]);

  async function handleRunStage(stage: number) {
    setSimulating(true);
    try {
      const res = await api.runSimulatorStage(stage);
      setSimNotice(res.message);
      await loadCoreData();
    } catch (err) {
      setSimNotice(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setSimulating(false);
    }
  }

  function handleFindingUpdated(updated: ScoredFinding) {
    setSelectedFinding(updated);
    loadCoreData();
  }

  const selectedAsset = selectedAssetId
    ? assets.find((a) => a.id === selectedAssetId) ?? null
    : null;
  const selectedAssetFindings = selectedAsset
    ? findings.filter((f) => f.assetId === selectedAsset.id)
    : [];

  const breadcrumbTrail = (() => {
    if (activeTab === 'overview' && selectedAsset) {
      return `RiskSense / Overview / ${selectedAsset.name}`;
    }
    const label = NAV_ITEMS.find((i) => i.id === activeTab)?.label ?? 'Overview';
    return `RiskSense / ${label}`;
  })();

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-[#0F172A]">
      {/* Sidebar Navigation (256px) */}
      <aside className="hidden md:flex md:w-64 md:flex-col border-r border-slate-200 bg-white shrink-0">
        <div className="flex h-14 items-center border-b border-slate-200 px-6">
          <span className="font-display text-base font-bold tracking-tight text-[#102F48] whitespace-nowrap">
            RiskSense
          </span>
        </div>

        <nav aria-label="Primary workspace navigation" className="flex-1 px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  if (item.id !== 'overview') setSelectedAssetId(null);
                }}
                className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-[#0E6685]/10 text-[#0E6685]'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-500">
          <div className="font-medium text-slate-700">Apex FinServe</div>
          <div className="mt-0.5">Tier-0 Online Banking</div>
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex flex-1 flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left + 1 Primary Action on right */}
        <header className="flex h-14 items-center justify-between gap-6 border-b border-slate-200 bg-white px-6 shrink-0">
          <div className="flex items-center gap-4 min-w-0">
            <span className="md:hidden font-display text-base font-bold text-[#102F48] whitespace-nowrap">
              RiskSense
            </span>
            <p className="truncate text-sm font-medium text-slate-700">{breadcrumbTrail}</p>
          </div>

          <a
            href="/api/v1/reports/export?format=csv"
            download="risksense-executive-report.csv"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-[#0E6685] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#0b526b] transition-colors whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </a>
        </header>

        {/* Mobile Navigation Strip */}
        <div className="flex md:hidden items-center gap-1 overflow-x-auto border-b border-slate-200 bg-white px-4 py-2">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveTab(item.id);
                if (item.id !== 'overview') setSelectedAssetId(null);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                activeTab === item.id ? 'bg-[#0E6685] text-white' : 'text-slate-600'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <main className="flex-1 px-6 py-6 max-w-[1320px] w-full mx-auto">
          {loading && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <div
                    key={i}
                    className="h-28 rounded-md border border-slate-200 bg-white animate-pulse"
                  />
                ))}
              </div>
              <div className="h-64 rounded-md border border-slate-200 bg-white animate-pulse" />
            </div>
          )}

          {!loading && error && (
            <div className="rounded-md border border-[#DC2626]/30 bg-red-50 p-5 text-sm text-[#991B1B]">
              <p className="font-semibold">Unable to load RiskSense telemetry</p>
              <p className="mt-1 text-xs">{error}</p>
              <button
                type="button"
                onClick={loadCoreData}
                className="mt-3 rounded-md bg-[#DC2626] px-3 py-1.5 text-xs font-medium text-white"
              >
                Retry
              </button>
            </div>
          )}

          {!loading && !error && summary && (
            <>
              {activeTab === 'overview' && !selectedAsset && (
                <OverviewView
                  summary={summary}
                  assets={assets}
                  simulating={simulating}
                  simNotice={simNotice}
                  onRunStage={handleRunStage}
                  onSelectAsset={(id) => setSelectedAssetId(id)}
                  onOpenIntelligence={() => setActiveTab('intelligence')}
                />
              )}

              {activeTab === 'overview' && selectedAsset && (
                <AssetDetailView
                  asset={selectedAsset}
                  findings={selectedAssetFindings}
                  onBack={() => setSelectedAssetId(null)}
                  onSelectFinding={(f) => setSelectedFinding(f)}
                  onAssetUpdated={loadCoreData}
                />
              )}

              {activeTab === 'findings' && (
                <FindingsView
                  findings={findings}
                  onSelectFinding={(f) => setSelectedFinding(f)}
                />
              )}

              {activeTab === 'intelligence' && (
                <IntelligenceView
                  summary={summary}
                  connectors={connectors}
                  onRefreshData={loadCoreData}
                />
              )}

              {activeTab === 'architecture' && architecture && (
                <ArchitectureView
                  diagramSvgUrl={architecture.diagramSvgUrl}
                  markdown={architecture.markdown}
                />
              )}

              {activeTab === 'backlog' && backlog && (
                <BacklogView
                  repository={backlog.repository}
                  milestones={backlog.milestones}
                  issues={backlog.issues}
                  totalStoryPoints={backlog.totalStoryPoints}
                />
              )}
            </>
          )}
        </main>
      </div>

      {/* RS-603 Evidence Drawer */}
      <FindingDrawer
        key={selectedFinding?.id ?? 'closed'}
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onUpdated={handleFindingUpdated}
      />
    </div>
  );
}
