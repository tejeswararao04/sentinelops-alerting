import { Router } from 'express';
import { asyncHandler, HttpError, fingerprintFor } from '../utils.js';
import { config } from '../config.js';

const lastRun = new Map();
const WALKTHROUGH_TITLE = 'Network outage: BGP session down';
const WALKTHROUGH_SERVICE = 'network-core';
const WALKTHROUGH_CATEGORY = 'network';

function demoGuard() {
  if (!config.demoMode) throw new HttpError(403, 'demo mode is disabled');
}

async function walkthroughIncident(repo, tenant, source, incidentId) {
  if (incidentId) {
    const incident = await repo.getIncident(incidentId);
    if (incident && incident.tenant_id === tenant.id && incident.source === source) return incident;
  }
  const fingerprint = fingerprintFor(tenant.id, {
    source,
    service: WALKTHROUGH_SERVICE,
    category: WALKTHROUGH_CATEGORY,
    title: WALKTHROUGH_TITLE
  });
  return repo.findActiveIncident(tenant.id, fingerprint);
}

function walkthroughSource(run) {
  const clean = String(run || '').toLowerCase();
  if (!/^[a-z0-9]{3,10}$/.test(clean)) throw new HttpError(422, 'run must be 3-10 lowercase letters or digits');
  return `core-router-${clean}`;
}

function buildTitles(count) {
  const titles = ['BGP session down', 'Interface flapping', 'Packet loss above threshold', 'Link down'];
  return titles[count % titles.length];
}

function normalAlerts(count, tenantId, stamp) {
  const titlePool = ['HTTP 5xx rate elevated', 'Latency above SLO', 'Queue depth warning', 'CPU saturation', 'Disk usage high'];
  return Array.from({ length: count }, (_, index) => ({
    id: `${tenantId}-sim-normal-${stamp}-${index}`,
    title: titlePool[index % titlePool.length],
    message: `Synthetic baseline alert #${index + 1} for workload health`,
    severity: index % 41 === 0 ? 'high' : index % 7 === 0 ? 'low' : 'medium',
    source: `svc-${index % 10}`,
    service: 'application',
    category: 'application',
    labels: { simulation: 'baseline' }
  }));
}

function burstAlerts(count, tenantId, stamp) {
  const alerts = [];
  for (let index = 0; index < count; index += 1) {
    if (index > 0 && index % 500 === 0) {
      alerts.push({
        id: `${tenantId}-sim-critical-${stamp}-${index}`,
        title: 'Database cluster unreachable',
        message: 'Primary database cluster is failing health checks',
        severity: 'critical',
        source: 'db-core-1',
        service: 'database',
        category: 'availability',
        labels: { simulation: 'burst-critical' }
      });
      continue;
    }
    const source = `router-${String(index % 50).padStart(2, '0')}`;
    const roll = index % 100;
    const severity = roll < 92 ? 'medium' : roll < 98 ? 'high' : 'low';
    alerts.push({
      id: `${tenantId}-sim-burst-${stamp}-${index}`,
      title: buildTitles(index),
      message: `Synthetic network outage burst on ${source}`,
      severity,
      source,
      service: 'network',
      category: 'network',
      labels: { simulation: 'burst', device: source, site: `site-${index % 12}` }
    });
  }
  return alerts;
}

function securityAlerts(stamp) {
  const bruteSource = '203.0.113.77';
  const alerts = Array.from({ length: 25 }, (_, index) => ({
    id: `t_acme-sim-brute-${stamp}-${index}`,
    title: 'Failed login for admin account',
    message: `Failed SSH login attempt ${index + 1} from ${bruteSource}`,
    severity: 'high',
    source: bruteSource,
    service: 'auth-gateway',
    category: 'authentication',
    labels: { src_ip: bruteSource, user: 'admin' }
  }));
  alerts.push(
    {
      id: `t_acme-sim-ioc-${stamp}`,
      title: 'Login observed from Tor exit node 185.220.101.1',
      message: 'Session originated from a known malicious Tor exit node',
      severity: 'critical',
      source: '185.220.101.1',
      service: 'identity',
      category: 'authentication',
      labels: { src_ip: '185.220.101.1' }
    },
    {
      id: `t_acme-sim-injection-${stamp}`,
      title: '<script>alert(1)</script> union select password from users',
      message: 'WAF observed a crafted request containing SQL and script injection payloads',
      severity: 'high',
      source: 'app-edge-1',
      service: 'waf',
      category: 'web',
      labels: { route: '/login' }
    },
    {
      id: `t_acme-sim-malware-${stamp}`,
      title: 'Malware beacon observed to evil-c2.example',
      message: 'Endpoint telemetry shows beaconing to a known command-and-control domain',
      severity: 'critical',
      source: 'endpoint-42',
      service: 'endpoint',
      category: 'malware',
      labels: { dest_domain: 'evil-c2.example' }
    }
  );
  return alerts;
}

async function sendInChunks(ingestion, tenant, alerts) {
  const summaries = [];
  for (let index = 0; index < alerts.length; index += 1000) {
    summaries.push(await ingestion.ingest(tenant, alerts.slice(index, index + 1000)));
  }
  return summaries.reduce(
    (total, summary) => {
      total.accepted += summary.accepted;
      total.duplicates += summary.duplicates;
      total.criticalAccepted += summary.criticalAccepted;
      total.rejected += summary.rejected.length;
      total.notifications += summary.processing.notifications || 0;
      total.suppressed += summary.processing.suppressed || 0;
      total.groups += summary.processing.groups || 0;
      for (const delivery of summary.processing.criticalDeliveries || []) total.criticalDeliveries.push(delivery);
      return total;
    },
    { accepted: 0, duplicates: 0, criticalAccepted: 0, rejected: 0, notifications: 0, suppressed: 0, groups: 0, criticalDeliveries: [] }
  );
}

export function createDemoRouter() {
  const router = Router();

  router.post('/demo/reset', asyncHandler(async (req, res) => {
    demoGuard();
    await req.services.repo.resetDemoData();
    res.json({ ok: true, message: 'Demo alert, incident, notification, threat, and audit data cleared. Tenants and engineers were kept.' });
  }));

  router.post('/demo/walkthrough/start', asyncHandler(async (req, res) => {
    if (!config.demoMode) throw new HttpError(403, 'demo mode is disabled');
    const repo = req.services.repo;
    const tenant = await repo.getTenantById('t_acme');
    if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
    const run = Math.random().toString(36).slice(2, 7);
    const source = walkthroughSource(run);
    const alert = {
      id: `t_acme-walk-${run}-seed`,
      title: WALKTHROUGH_TITLE,
      message: `Major outage detected: BGP session down on ${source}; multiple customer links are failing`,
      severity: 'critical',
      source,
      service: WALKTHROUGH_SERVICE,
      category: WALKTHROUGH_CATEGORY,
      labels: { walkthrough: 'true', run, site: 'dc-east-1', device: source }
    };
    const summary = await req.services.ingestion.ingest(tenant, [alert]);
    let incident = await walkthroughIncident(repo, tenant, source, summary.processing.criticalDeliveries?.[0]?.incidentId);
    if (!incident) {
      const fingerprint = fingerprintFor(tenant.id, {
        source,
        service: WALKTHROUGH_SERVICE,
        category: WALKTHROUGH_CATEGORY,
        title: WALKTHROUGH_TITLE
      });
      incident = await repo.findActiveIncident(tenant.id, fingerprint);
    }
    if (!incident) throw new HttpError(500, 'walkthrough incident was not created');
    res.status(202).json({
      ok: true,
      walkthrough: {
        run,
        tenantId: tenant.id,
        tenantName: tenant.name,
        source,
        title: WALKTHROUGH_TITLE,
        service: WALKTHROUGH_SERVICE,
        category: WALKTHROUGH_CATEGORY,
        incidentId: incident.id
      },
      incident,
      delivery: summary.processing.criticalDeliveries?.[0] || null,
      summary
    });
  }));

  router.post('/demo/walkthrough/burst', asyncHandler(async (req, res) => {
    if (!config.demoMode) throw new HttpError(403, 'demo mode is disabled');
    const repo = req.services.repo;
    const tenant = await repo.getTenantById('t_acme');
    if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
    const source = walkthroughSource(req.body?.run);
    const incident = await walkthroughIncident(repo, tenant, source, req.body?.incidentId);
    if (!incident) throw new HttpError(404, 'walkthrough incident not found; start the walkthrough first');
    const count = Math.min(5000, Math.max(1, Number(req.body?.count) || 250));
    const stamp = Date.now();
    const alerts = Array.from({ length: count }, (_, index) => ({
      id: `t_acme-walk-${source.split('-').pop()}-${stamp}-${index}`,
      title: WALKTHROUGH_TITLE,
      message: `Outage still active on ${source}: probe failure #${index + 1}`,
      severity: index % 25 === 0 ? 'high' : 'medium',
      source,
      service: WALKTHROUGH_SERVICE,
      category: WALKTHROUGH_CATEGORY,
      labels: { walkthrough: 'true', run: source.split('-').pop(), sequence: String(index + 1) }
    }));
    const summary = await sendInChunks(req.services.ingestion, tenant, alerts);
    const updated = await repo.getIncident(incident.id);
    res.status(202).json({ ok: true, summary, incident: updated, added: count });
  }));

  router.post('/demo/walkthrough/spike', asyncHandler(async (req, res) => {
    if (!config.demoMode) throw new HttpError(403, 'demo mode is disabled');
    const repo = req.services.repo;
    const tenant = await repo.getTenantById('t_acme');
    if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
    const source = walkthroughSource(req.body?.run);
    const incident = await walkthroughIncident(repo, tenant, source, req.body?.incidentId);
    if (!incident) throw new HttpError(404, 'walkthrough incident not found; start the walkthrough first');
    const stamp = Date.now();
    const alerts = Array.from({ length: 3 }, (_, index) => ({
      id: `t_acme-walk-spike-${source.split('-').pop()}-${stamp}-${index}`,
      title: WALKTHROUGH_TITLE,
      message: `CRITICAL escalation on ${source}: core links remain down (probe ${index + 1})`,
      severity: 'critical',
      source,
      service: WALKTHROUGH_SERVICE,
      category: WALKTHROUGH_CATEGORY,
      labels: { walkthrough: 'true', run: source.split('-').pop(), spike: 'true' }
    }));
    const summary = await sendInChunks(req.services.ingestion, tenant, alerts);
    const updated = await repo.getIncident(incident.id);
    res.status(202).json({ ok: true, summary, incident: updated, added: alerts.length });
  }));

  router.post('/demo/simulate', asyncHandler(async (req, res) => {
    if (!config.demoMode) throw new HttpError(403, 'demo mode is disabled');
    const ip = req.services.auth.clientIp(req);
    const now = Date.now();
    const last = lastRun.get(ip) || 0;
    if (now - last < config.limits.demoCooldownMs) {
      throw new HttpError(429, 'demo simulation is cooling down', { retryAfterMs: config.limits.demoCooldownMs - (now - last) });
    }
    lastRun.set(ip, now);

    const profile = String(req.body?.profile || 'burst');
    const requested = Math.min(config.limits.demoMaxAlerts, Math.max(1, Number(req.body?.count) || 0));
    const repo = req.services.repo;
    const ingestion = req.services.ingestion;
    const stamp = `${now}-${Math.random().toString(36).slice(2, 8)}`;
    const results = [];

    if (!['critical', 'baseline', 'burst', 'security', 'multi'].includes(profile)) {
      throw new HttpError(422, 'profile must be one of critical, baseline, burst, security, multi');
    }

    if (profile === 'critical') {
      const tenant = await repo.getTenantById('t_acme');
      if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
      const summary = await sendInChunks(ingestion, tenant, [{
        id: `t_acme-sim-critical-${stamp}`,
        title: 'Payment API database primary is unreachable',
        message: 'All health probes failed for the primary database of the payment API',
        severity: 'critical',
        source: 'payments-db-1',
        service: 'payments',
        category: 'availability',
        labels: { simulation: 'critical' }
      }]);
      results.push({ tenant: tenant.name, ...summary });
    }

    if (profile === 'baseline') {
      const tenant = await repo.getTenantById('t_globex');
      if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
      const count = requested || 1000;
      const summary = await sendInChunks(ingestion, tenant, normalAlerts(count, tenant.id, stamp));
      results.push({ tenant: tenant.name, ...summary });
    }

    if (profile === 'burst') {
      const tenant = await repo.getTenantById('t_acme');
      if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
      const count = requested || 5000;
      const summary = await sendInChunks(ingestion, tenant, burstAlerts(count, tenant.id, stamp));
      results.push({ tenant: tenant.name, ...summary });
    }

    if (profile === 'security') {
      const tenant = await repo.getTenantById('t_acme');
      if (!tenant) throw new HttpError(409, 'demo tenants are not seeded');
      const summary = await sendInChunks(ingestion, tenant, securityAlerts(stamp));
      results.push({ tenant: tenant.name, ...summary });
    }

    if (profile === 'multi') {
      const ids = ['t_acme', 't_globex', 't_initech'];
      const count = Math.max(30, Math.floor((requested || 300) / ids.length));
      for (const id of ids) {
        const tenant = await repo.getTenantById(id);
        if (!tenant) continue;
        const summary = await sendInChunks(ingestion, tenant, normalAlerts(count, tenant.id, stamp));
        results.push({ tenant: tenant.name, ...summary });
      }
    }

    await req.services.maintenance.run({ budgetMs: 120, drain: true });
    res.status(202).json({
      ok: true,
      profile,
      results,
      accepted: results.reduce((sum, item) => sum + item.accepted, 0),
      notifications: results.reduce((sum, item) => sum + item.notifications, 0),
      criticalDeliveries: results.flatMap((item) => item.criticalDeliveries || [])
    });
  }));

  return router;
}
