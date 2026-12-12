import type {
  BacklogIssue,
  DashboardSummary,
  FindingStatus,
  IntelConnector,
  ScoredAsset,
  ScoredFinding,
  TelemetryPillar,
} from './types';

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(body.error || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getDashboardSummary: () => fetchJson<DashboardSummary>('/api/v1/dashboard/summary'),
  getAssets: () => fetchJson<{ assets: ScoredAsset[] }>('/api/v1/assets'),
  getAssetDetail: (id: string) =>
    fetchJson<{ asset: ScoredAsset; findings: ScoredFinding[] }>(`/api/v1/assets/${id}`),
  updateAsset: (
    id: string,
    patch: {
      criticalityTier?: string;
      criticalityScore?: number | null;
      exposure?: string;
      owner?: string;
      sector?: string;
    }
  ) =>
    fetchJson<{ asset: ScoredAsset; findings: ScoredFinding[]; summary: DashboardSummary }>(
      `/api/v1/assets/${id}`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      }
    ),
  getFindings: (params?: { assetId?: string; status?: string; domain?: string }) => {
    const sp = new URLSearchParams();
    if (params?.assetId) sp.set('assetId', params.assetId);
    if (params?.status) sp.set('status', params.status);
    if (params?.domain) sp.set('domain', params.domain);
    const qs = sp.toString();
    return fetchJson<{ findings: ScoredFinding[] }>(`/api/v1/findings${qs ? `?${qs}` : ''}`);
  },
  updateFindingStatus: (id: string, status: FindingStatus, reason: string, expiresAt?: string) =>
    fetchJson<{ finding: ScoredFinding; summary: DashboardSummary }>(
      `/api/v1/findings/${id}/status`,
      {
        method: 'PATCH',
        body: JSON.stringify({ status, reason, expiresAt }),
      }
    ),
  getConnectors: () => fetchJson<{ connectors: IntelConnector[] }>('/api/v1/intel/connectors'),
  testConnector: (providerId: string, apiKey: string) =>
    fetchJson<{ ok: boolean; message: string; connector: IntelConnector }>(
      `/api/v1/intel/connectors/${providerId}/test`,
      {
        method: 'POST',
        body: JSON.stringify({ apiKey }),
      }
    ),
  togglePillar: (id: TelemetryPillar['id']) =>
    fetchJson<{ summary: DashboardSummary }>(`/api/v1/telemetry/pillars/${id}/toggle`, {
      method: 'POST',
    }),
  runSimulatorStage: (stage: number) =>
    fetchJson<{ stage: number; message: string; summary: DashboardSummary }>(
      '/api/v1/simulator/stage',
      {
        method: 'POST',
        body: JSON.stringify({ stage }),
      }
    ),
  getBacklog: () =>
    fetchJson<{
      repository: string;
      milestones: Array<{ sprint: string; title: string; description: string }>;
      issues: BacklogIssue[];
      totalStoryPoints: number;
    }>('/api/v1/backlog'),
  getArchitecture: () =>
    fetchJson<{ markdown: string; mermaid: string; diagramSvgUrl: string }>(
      '/api/v1/architecture'
    ),
};

export function riskTone(score: number): { text: string; bar: string; label: string } {
  if (score >= 80) return { text: 'text-[#DC2626]', bar: 'bg-[#DC2626]', label: 'Critical' };
  if (score >= 55) return { text: 'text-[#D97706]', bar: 'bg-[#D97706]', label: 'High' };
  if (score >= 30) return { text: 'text-[#0E6685]', bar: 'bg-[#0E6685]', label: 'Moderate' };
  return { text: 'text-[#16A34A]', bar: 'bg-[#16A34A]', label: 'Low' };
}

export function formatCategory(cat: string): string {
  switch (cat) {
    case 'confirmed_vulnerability':
      return 'Confirmed vulnerability';
    case 'suspected_vulnerability':
      return 'Suspected vulnerability';
    case 'security_detection':
      return 'Security detection';
    case 'misconfiguration':
      return 'Misconfiguration';
    case 'operational_issue':
      return 'Operational issue';
    default:
      return cat;
  }
}

export function formatStatus(status: FindingStatus): string {
  switch (status) {
    case 'open':
      return 'Open';
    case 'in_progress':
      return 'In progress';
    case 'accepted_risk':
      return 'Accepted risk';
    case 'false_positive':
      return 'False positive';
    case 'remediated':
      return 'Remediated';
  }
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.max(0, Math.floor(diffMs / 60_000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
