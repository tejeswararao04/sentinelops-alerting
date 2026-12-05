import { Router } from 'express';
import { asyncHandler } from '../utils.js';
import { config } from '../config.js';

export function createIncidentsRouter() {
  const router = Router();

  router.get('/incidents', asyncHandler(async (req, res) => {
    const incidents = await req.services.repo.listIncidents({
      status: req.query.status || null,
      tenantId: req.query.tenantId || null,
      limit: req.query.limit
    });
    res.json({ incidents });
  }));

  router.get('/incidents/:id', asyncHandler(async (req, res) => {
    const incident = await req.services.repo.getIncident(req.params.id);
    if (!incident) return res.status(404).json({ error: 'incident not found' });
    const [alerts, notifications, activity] = await Promise.all([
      req.services.repo.getIncidentAlerts(incident.id, 25),
      req.services.repo.getIncidentNotifications(incident.id, 50),
      req.services.repo.listIncidentEvents(incident.id, 200)
    ]);
    const postmortem = incident.postmortem ? JSON.parse(incident.postmortem) : null;
    return res.json({ incident: { ...incident, postmortem }, alerts, notifications, activity });
  }));

  router.post('/incidents/:id/ack', asyncHandler(async (req, res) => {
    const now = Date.now();
    const by = String(req.body?.by || 'on-call engineer');
    const ok = await req.services.repo.ackIncident(req.params.id, by, now);
    if (!ok) return res.status(409).json({ error: 'incident is already resolved or does not exist' });
    const incident = await req.services.repo.getIncident(req.params.id);
    await req.services.bus.publish('incident.acknowledged', { incident, by });
    return res.json({ ok: true, incident });
  }));

  router.post('/incidents/:id/resolve', asyncHandler(async (req, res) => {
    const now = Date.now();
    const incident = await req.services.repo.getIncident(req.params.id);
    if (!incident) return res.status(404).json({ error: 'incident not found' });
    if (incident.resolved_at) return res.status(409).json({ error: 'incident already resolved' });
    const by = String(req.body?.by || 'on-call engineer');
    const note = String(req.body?.note || '').slice(0, 1000);
    const previous = await req.services.repo.recurrenceCount(
      incident.tenant_id,
      incident.fingerprint,
      now - config.threat.recurrenceWindowMs
    );
    const postmortem = {
      autoResolved: false,
      resolvedAt: now,
      resolvedBy: by,
      note,
      durationMs: now - Number(incident.first_seen),
      alertCount: Number(incident.alert_count),
      suppressed: Number(incident.suppressed_count),
      notifications: Number(incident.notification_count),
      severity: incident.severity,
      recurrencePrior: previous,
      timeline: [
        { at: Number(incident.first_seen), event: 'first alert received' },
        incident.acknowledged_at ? { at: Number(incident.acknowledged_at), event: `acknowledged by ${incident.acknowledged_by}` } : null,
        { at: now, event: `resolved by ${by}` }
      ].filter(Boolean),
      recommendations: previous >= 1
        ? ['Recurring fingerprint: create a permanent fix and link the runbook', 'Review change management around this service', 'Add proactive monitoring for the leading indicator']
        : ['Attach a runbook to this alert fingerprint', 'Review dedupe and suppression coverage', 'Add a synthetic check for early detection']
    };
    const ok = await req.services.repo.resolveIncident({ id: incident.id, by, postmortem, now });
    if (!ok) return res.status(409).json({ error: 'incident could not be resolved' });
    await req.services.threats.checkRecurrence({ ...incident, resolved_at: now });
    await req.services.bus.publish('incident.resolved', {
      incident: { ...incident, resolved_at: now },
      auto: false,
      by,
      note
    });
    const updated = await req.services.repo.getIncident(incident.id);
    return res.json({ ok: true, incident: { ...updated, postmortem } });
  }));

  router.get('/notifications', asyncHandler(async (req, res) => {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 30));
    const notifications = await req.services.repo.notificationFeed(limit);
    res.json({ notifications });
  }));

  router.get('/threats', asyncHandler(async (req, res) => {
    const threats = await req.services.repo.listThreats(req.query.limit, req.query.status || null);
    res.json({ threats });
  }));

  router.get('/threats/forecast', asyncHandler(async (req, res) => {
    const forecast = await req.services.threats.forecast(Math.min(20, Math.max(1, Number(req.query.limit) || 6)));
    res.json({ forecast, generatedAt: Date.now() });
  }));

  return router;
}
