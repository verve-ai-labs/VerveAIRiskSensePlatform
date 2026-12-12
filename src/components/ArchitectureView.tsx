import { useState } from 'react';

interface ArchitectureViewProps {
  diagramSvgUrl: string;
  markdown: string;
}

const PRIORITIZED_INTEGRATIONS = [
  {
    priority: 'Priority 1',
    sources: 'Asset inventory / CMDB, cloud asset inventory; Qualys, Tenable, Rapid7, Trivy',
    value:
      'Read-only APIs and scheduled exports establishing asset ownership, package versions, and vulnerability applicability.',
  },
  {
    priority: 'Priority 1',
    sources: 'Windows Event / Sysmon, Linux audit logs, pfSense firewall and VPN logs',
    value: 'Local collectors and authenticated syslog for host, identity, and network telemetry.',
  },
  {
    priority: 'Priority 1',
    sources: 'Microsoft Defender, CrowdStrike, Wazuh / ClamAV; Entra ID, Okta',
    value: 'Vendor APIs, webhooks, or event streams for endpoint malware and identity detections.',
  },
  {
    priority: 'Priority 2',
    sources: 'AWS CloudTrail, Azure activity logs, Google Cloud audit logs',
    value: 'Cloud queues or storage exports tracking identity and control-plane activity.',
  },
  {
    priority: 'Priority 2',
    sources: 'Application security, WAF, IDS, email security, and existing SIEM',
    value: 'Alert context with deduplication when SIEM forwards already-ingested sources.',
  },
  {
    priority: 'Priority 2',
    sources: 'SCA, SBOM, container/cloud posture tools, custom application logs',
    value: 'Package, configuration, and runtime evidence of vulnerable components.',
  },
];

export function ArchitectureView({ diagramSvgUrl, markdown }: ArchitectureViewProps) {
  const [showRawDoc, setShowRawDoc] = useState(false);

  return (
    <div className="space-y-6">
      {/* Repository SVG Technical Architecture Diagram */}
      <section className="rounded-md border border-slate-200 bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              RiskSense End-to-End Technical Architecture
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Loaded directly from docs/risk-sense-technical-architecture.svg and
              docs/risksense-end-to-end-architecture.md.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowRawDoc(!showRawDoc)}
            className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            {showRawDoc ? 'Hide Full Specification' : 'View Full Specification'}
          </button>
        </div>

        <div className="bg-[#f5f8fb] p-4 sm:p-6">
          <img
            src={diagramSvgUrl}
            alt="RiskSense technical architecture diagram showing signal sources flowing into the RiskSense agent, intelligence enrichment, and 1-100 risk score breakdown"
            className="mx-auto w-full max-w-5xl rounded border border-slate-200 bg-white"
          />
        </div>
      </section>

      {/* Scoring & Platform Architecture Highlights */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-md border border-slate-200 bg-white p-5">
          <h3 className="text-sm font-semibold text-slate-900">
            Deterministic Scoring Weights (v1.0)
          </h3>
          <p className="mt-1 text-xs text-slate-500">
            0-100 prioritization index with explicit missing-factor flags (unknown inputs are never
            treated as zero).
          </p>
          <dl className="mt-4 divide-y divide-slate-100 text-sm">
            {[
              ['Severity', '30%', 'CVSS / detection impact rating'],
              ['Exploitation signal', '25%', 'CISA KEV (100), EPSS, active C2/malware'],
              ['Asset criticality', '20%', 'Tier-0 99.999% through Dev/Test'],
              ['Exposure', '15%', 'Internet-facing (100), Internal (50), Isolated (20)'],
              ['Control effectiveness gap', '10%', 'Verified compensating controls'],
            ].map(([name, weight, desc]) => (
              <div key={name} className="flex items-baseline justify-between gap-4 py-2.5">
                <div>
                  <dt className="font-medium text-slate-900">{name}</dt>
                  <dd className="text-xs text-slate-500">{desc}</dd>
                </div>
                <span className="font-mono text-sm font-semibold tabular-nums text-[#0E6685]">
                  {weight}
                </span>
              </div>
            ))}
          </dl>
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-5">
          <h3 className="text-sm font-semibold text-slate-900">Recommended MVP Stack</h3>
          <p className="mt-1 text-xs text-slate-500">
            Open-source reference PoC using OCSF as the canonical normalization contract.
          </p>
          <dl className="mt-4 divide-y divide-slate-100 text-sm">
            {[
              ['Edge Collection', 'OpenTelemetry Collector / Fluent Bit + disk retry buffer'],
              ['Event Bus', 'Redpanda / Kafka-compatible partitioned queues + DLQ'],
              ['Immutable Evidence', 'MinIO S3 encrypted buckets (raw + quarantine) + SHA-256'],
              ['Search & Detection', 'OpenSearch + Security Analytics (Sigma & Threat Intel)'],
              ['Findings & Risk Store', 'PostgreSQL 16 + Deterministic Risk & Explanation API'],
            ].map(([layer, tech]) => (
              <div key={layer} className="py-2.5">
                <dt className="text-xs font-medium text-slate-500">{layer}</dt>
                <dd className="mt-0.5 text-slate-800">{tech}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      {/* Prioritized Integrations Table */}
      <section className="rounded-md border border-slate-200 bg-white overflow-hidden">
        <div className="border-b border-slate-200 px-5 py-4">
          <h3 className="text-sm font-semibold text-slate-900">Prioritized Telemetry Integrations</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Priority</th>
                <th className="px-3 py-3">Sources & Examples</th>
                <th className="py-3 pl-3 pr-5">Collection & Analytical Value</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {PRIORITIZED_INTEGRATIONS.map((row, idx) => (
                <tr key={idx}>
                  <td className="py-3 pl-5 pr-3 font-mono text-xs font-medium text-[#0E6685] whitespace-nowrap">
                    {row.priority}
                  </td>
                  <td className="px-3 py-3 font-medium text-slate-800">{row.sources}</td>
                  <td className="py-3 pl-3 pr-5 text-slate-600">{row.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {showRawDoc && markdown && (
        <section className="rounded-md border border-slate-200 bg-white p-5">
          <h3 className="text-sm font-semibold text-slate-900">
            Full Reference Architecture Document
          </h3>
          <pre className="mt-3 max-h-[520px] overflow-auto whitespace-pre-wrap rounded border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800">
            {markdown}
          </pre>
        </section>
      )}
    </div>
  );
}
