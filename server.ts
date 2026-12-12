import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { BACKLOG_ISSUES, MILESTONES } from './src/server/backlogData.js';
import { store } from './src/server/store.js';
import type { FindingStatus, TelemetryPillar } from './src/types.js';

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const IS_PROD = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = express();
  app.use(express.json());

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'risksense-platform', timestamp: new Date().toISOString() });
  });

  // RS-601: Dashboard Summary
  app.get('/api/v1/dashboard/summary', (_req, res) => {
    res.json(store.getDashboardSummary());
  });

  // RS-601 & RS-401: Assets
  app.get('/api/v1/assets', (_req, res) => {
    res.json({ assets: store.getAssets() });
  });

  app.get('/api/v1/assets/:id', (req, res) => {
    const result = store.getAssetById(req.params.id);
    if (!result) {
      res.status(404).json({ error: 'Asset not found' });
      return;
    }
    res.json(result);
  });

  app.patch('/api/v1/assets/:id', (req, res) => {
    const { criticalityTier, criticalityScore, exposure, owner, sector } = req.body ?? {};
    const updated = store.updateAsset(req.params.id, {
      ...(criticalityTier !== undefined ? { criticalityTier } : {}),
      ...(criticalityScore !== undefined ? { criticalityScore } : {}),
      ...(exposure !== undefined ? { exposure } : {}),
      ...(owner !== undefined ? { owner } : {}),
      ...(sector !== undefined ? { sector } : {}),
    });
    if (!updated) {
      res.status(404).json({ error: 'Asset not found' });
      return;
    }
    res.json({
      ...updated,
      summary: store.getDashboardSummary(),
    });
  });

  // RS-601 & RS-404: Findings & Analyst Triage
  app.get('/api/v1/findings', (req, res) => {
    const assetId = typeof req.query.assetId === 'string' ? req.query.assetId : undefined;
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const domain = typeof req.query.domain === 'string' ? req.query.domain : undefined;
    res.json({ findings: store.getFindings({ assetId, status, domain }) });
  });

  app.get('/api/v1/findings/:id', (req, res) => {
    const finding = store.getFindingById(req.params.id);
    if (!finding) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    res.json({ finding });
  });

  app.patch('/api/v1/findings/:id/status', (req, res) => {
    const allowedStatuses: FindingStatus[] = [
      'open',
      'in_progress',
      'accepted_risk',
      'false_positive',
      'remediated',
    ];
    const status = req.body?.status as FindingStatus;
    if (!allowedStatuses.includes(status)) {
      res.status(400).json({ error: 'Invalid finding status' });
      return;
    }
    const reason = typeof req.body?.reason === 'string' ? req.body.reason : '';
    const actor = typeof req.body?.actor === 'string' ? req.body.actor : 'SOC Analyst';
    const expiresAt = typeof req.body?.expiresAt === 'string' ? req.body.expiresAt : undefined;

    const updated = store.updateFindingStatus(req.params.id, status, reason, actor, expiresAt);
    if (!updated) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    res.json(updated);
  });

  // RS-304 & RS-502: Intel Connectors & Telemetry Pillars
  app.get('/api/v1/intel/connectors', (_req, res) => {
    res.json({ connectors: store.getConnectors() });
  });

  app.post('/api/v1/intel/connectors/:provider/test', (req, res) => {
    const apiKey = typeof req.body?.apiKey === 'string' ? req.body.apiKey : '';
    const result = store.testCommercialConnector(req.params.provider, apiKey);
    if (!result) {
      res.status(404).json({ error: 'Connector not found' });
      return;
    }
    res.status(result.ok ? 200 : 400).json(result);
  });

  app.post('/api/v1/telemetry/pillars/:id/toggle', (req, res) => {
    const id = req.params.id as TelemetryPillar['id'];
    const summary = store.togglePillar(id);
    if (!summary) {
      res.status(404).json({ error: 'Telemetry pillar not found' });
      return;
    }
    res.json({ summary });
  });

  // RS-604: Demo Attack / Vulnerability Simulator
  app.post('/api/v1/simulator/stage', (req, res) => {
    const stage = Number(req.body?.stage);
    if (!Number.isFinite(stage) || stage < 1 || stage > 4) {
      res.status(400).json({ error: 'Stage must be 1, 2, 3, or 4' });
      return;
    }
    res.json(store.runSimulatorStage(stage));
  });

  // RS-601: Executive Report Export (CSV or JSON)
  app.get('/api/v1/reports/export', (req, res) => {
    const format = req.query.format === 'json' ? 'json' : 'csv';
    if (format === 'json') {
      res.setHeader('Content-Disposition', 'attachment; filename="risksense-executive-report.json"');
      res.json({
        summary: store.getDashboardSummary(),
        assets: store.getAssets(),
        findings: store.getFindings(),
      });
      return;
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="risksense-executive-report.csv"');
    res.send(store.exportReportCsv());
  });

  // Migrated from create_risksense_issues.py: MVP Backlog & Milestones
  app.get('/api/v1/backlog', (_req, res) => {
    res.json({
      repository: 'verve-ai-labs/VerveAIRiskSensePlatform',
      milestones: MILESTONES,
      issues: BACKLOG_ISSUES,
      totalStoryPoints: BACKLOG_ISSUES.reduce((s, i) => s + i.storyPoints, 0),
    });
  });

  // Serve actual repository architecture docs from /docs
  app.get('/api/v1/architecture', async (_req, res) => {
    try {
      const mdPath = path.resolve(process.cwd(), 'docs', 'risksense-end-to-end-architecture.md');
      const mmdPath = path.resolve(process.cwd(), 'docs', 'risk-sense-technical-architecture.mmd');
      const [markdown, mermaid] = await Promise.all([
        fs.readFile(mdPath, 'utf-8').catch(() => ''),
        fs.readFile(mmdPath, 'utf-8').catch(() => ''),
      ]);
      res.json({
        markdown,
        mermaid,
        diagramSvgUrl: '/api/v1/architecture/diagram.svg',
      });
    } catch {
      res.status(500).json({ error: 'Unable to load architecture documentation' });
    }
  });

  app.get('/api/v1/architecture/diagram.svg', async (_req, res) => {
    try {
      const svgPath = path.resolve(process.cwd(), 'docs', 'risk-sense-technical-architecture.svg');
      const svg = await fs.readFile(svgPath, 'utf-8');
      res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
      res.send(svg);
    } catch {
      res.status(404).send('Diagram not found');
    }
  });

  if (IS_PROD) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`RiskSense Platform listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start RiskSense server:', err);
  process.exit(1);
});
