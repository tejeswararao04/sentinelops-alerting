export function createLiveCounters() {
  return {
    startedAt: Date.now(),
    ingested: 0,
    processed: 0,
    notificationsSent: 0,
    notificationsFailed: 0,
    threatsDetected: 0,
    suppressed: 0,
    incidentEvents: 0
  };
}

export function registerObservers({ bus, repo, counters }) {
  const lastCoalescedAt = new Map();
  const lastSuppressedAt = new Map();
  const COALESCE_WRITE_MS = 4000;
  const SUPPRESS_WRITE_MS = 4000;

  function throttle(map, incidentId, windowMs, now) {
    const last = map.get(incidentId) || 0;
    if (now - last < windowMs) return false;
    map.set(incidentId, now);
    if (map.size > 2000) map.delete(map.keys().next().value);
    return true;
  }

  bus.on('incident.created', async (payload) => {
    const incident = payload.incident;
    if (!incident) return;
    await repo.addIncidentEvent({
      incidentId: incident.id,
      tenantId: incident.tenant_id,
      type: 'incident.opened',
      actor: 'ingestion-pipeline',
      message: `Incident opened — ${incident.severity.toUpperCase()} ${incident.title} from ${incident.source}`,
      detail: {
        severity: incident.severity,
        source: incident.source,
        category: incident.category,
        firstSeen: incident.first_seen
      }
    });
  });

  bus.on('incident.updated', async (payload) => {
    const incident = payload.incident;
    if (!incident) return;
    const now = Date.now();
    if (!throttle(lastCoalescedAt, incident.id, COALESCE_WRITE_MS, now)) return;
    await repo.addIncidentEvent({
      incidentId: incident.id,
      tenantId: incident.tenant_id,
      type: 'alerts.coalesced',
      actor: 'dedupe-engine',
      message: `Coalesced ${Number(payload.alerts || 0).toLocaleString()} new alerts into this incident — total ${Number(incident.alert_count).toLocaleString()}`,
      detail: {
        addedAlerts: Number(payload.alerts || 0),
        totalAlerts: Number(incident.alert_count),
        fingerprint: incident.fingerprint
      }
    });
  });

  bus.on('incident.acknowledged', async (payload) => {
    const incident = payload.incident;
    if (!incident) return;
    await repo.addIncidentEvent({
      incidentId: incident.id,
      tenantId: incident.tenant_id,
      type: 'incident.acknowledged',
      actor: payload.by || incident.acknowledged_by || 'on-call',
      message: `Acknowledged by ${payload.by || incident.acknowledged_by || 'on-call'} — paging for this incident stopped; alert coalescing continues`,
      detail: { acknowledgedAt: incident.acknowledged_at, status: incident.status }
    });
  });

  bus.on('incident.resolved', async (payload) => {
    const incident = payload.incident;
    if (!incident) return;
    await repo.addIncidentEvent({
      incidentId: incident.id,
      tenantId: incident.tenant_id,
      type: 'incident.resolved',
      actor: payload.by || (payload.auto ? 'system' : 'operator'),
      message: payload.auto
        ? 'Incident auto-resolved after the inactivity window; postmortem generated'
        : `Incident resolved by ${payload.by || 'operator'}${payload.note ? ` — ${payload.note}` : ''}; postmortem generated`,
      detail: { auto: Boolean(payload.auto), note: payload.note || null, alertCount: incident.alert_count }
    });
  });

  bus.on('incident.escalated', async (payload) => {
    await repo.addIncidentEvent({
      incidentId: payload.incidentId,
      tenantId: payload.tenantId,
      type: 'incident.escalated',
      actor: 'escalation-policy',
      message: 'Critical incident still unacknowledged — escalated to the secondary on-call engineer',
      detail: { escalationPolicy: 'tier-2 after 2m without acknowledgement' }
    });
  });

  bus.on('notification.sent', async (payload) => {
    if (!payload.incidentId || payload.kind === 'digest') return;
    await repo.addIncidentEvent({
      incidentId: payload.incidentId,
      tenantId: payload.tenantId,
      type: 'notification.sent',
      actor: 'notification-service',
      message: `${labelForKind(payload.kind)} delivered via ${payload.channel} to ${payload.target || 'on-call'} in ${Number(payload.latencyMs || 0)}ms`,
      detail: { channel: payload.channel, kind: payload.kind, latencyMs: payload.latencyMs, target: payload.target }
    });
  });

  bus.on('notification.failed', async (payload) => {
    if (!payload.incidentId) return;
    await repo.addIncidentEvent({
      incidentId: payload.incidentId,
      tenantId: payload.tenantId,
      type: 'notification.failed',
      actor: 'notification-service',
      message: `Delivery attempt ${payload.attempts} failed on ${payload.channel}: ${payload.error}${payload.fallbackDelivered ? ' — in-app fallback delivered' : ' — retrying with backoff'}`,
      detail: {
        channel: payload.channel,
        attempts: payload.attempts,
        error: payload.error,
        fallbackDelivered: Boolean(payload.fallbackDelivered)
      }
    });
  });

  bus.on('notification.suppressed', async (payload) => {
    if (!payload.incidentId) return;
    const now = Date.now();
    if (payload.reason !== 'acknowledged' && !throttle(lastSuppressedAt, payload.incidentId, SUPPRESS_WRITE_MS, now)) return;
    await repo.addIncidentEvent({
      incidentId: payload.incidentId,
      tenantId: payload.tenantId,
      type: 'notification.suppressed',
      actor: 'flood-guard',
      message: `Page suppressed (${labelForReason(payload.reason)}) — ${Number(payload.alerts || 0).toLocaleString()} alerts coalesced without paging`,
      detail: { reason: payload.reason, addedAlerts: Number(payload.alerts || 0) }
    });
  });

  bus.on('alerts.ingested', (payload) => {
    counters.ingested += Number(payload.accepted || 0);
  });

  bus.on('alerts.processed', (payload) => {
    counters.processed += Number(payload.count || 0);
    counters.suppressed += Number(payload.suppressed || 0);
  });

  bus.on('incident.created', async (payload) => {
    counters.incidentEvents += 1;
    await repo.addAudit({
      actor: 'pipeline',
      action: 'incident.created',
      detail: {
        incidentId: payload.incident?.id,
        tenantId: payload.tenantId,
        severity: payload.incident?.severity,
        title: payload.incident?.title
      }
    });
  });

  bus.on('incident.resolved', async (payload) => {
    counters.incidentEvents += 1;
    await repo.addAudit({
      actor: payload.auto ? 'system' : 'operator',
      action: 'incident.resolved',
      detail: { incidentId: payload.incident?.id, tenantId: payload.incident?.tenant_id, auto: Boolean(payload.auto) }
    });
  });

  bus.on('incident.escalated', async (payload) => {
    await repo.addAudit({
      actor: 'notifier',
      action: 'incident.escalated',
      detail: { incidentId: payload.incidentId, tenantId: payload.tenantId }
    });
  });

  bus.on('notification.sent', async (payload) => {
    counters.notificationsSent += 1;
    await repo.addAudit({
      actor: 'notifier',
      action: 'notification.sent',
      detail: {
        notificationId: payload.id,
        incidentId: payload.incidentId,
        channel: payload.channel,
        kind: payload.kind,
        latencyMs: payload.latencyMs
      }
    });
  });

  bus.on('notification.failed', async (payload) => {
    counters.notificationsFailed += 1;
    await repo.addAudit({
      actor: 'notifier',
      action: 'notification.failed',
      detail: {
        notificationId: payload.id,
        incidentId: payload.incidentId,
        channel: payload.channel,
        attempts: payload.attempts,
        error: payload.error,
        fallbackDelivered: payload.fallbackDelivered
      }
    });
  });

  bus.on('threat.detected', async (payload) => {
    counters.threatsDetected += 1;
    await repo.addAudit({
      actor: 'security-engine',
      action: 'threat.detected',
      detail: {
        threatId: payload.threat?.id,
        tenantId: payload.tenantId,
        type: payload.threat?.type,
        severity: payload.threat?.severity,
        title: payload.threat?.title
      }
    });
  });
}

function labelForKind(kind) {
  switch (kind) {
    case 'alert':
      return 'Initial page';
    case 'alert_update':
      return 'Incident update';
    case 'alert_escalation':
      return 'Severity-escalation page';
    case 'escalation':
      return 'On-call escalation';
    case 'fallback':
      return 'Fallback page';
    case 'security':
      return 'Security notification';
    default:
      return 'Notification';
  }
}

function labelForReason(reason) {
  switch (reason) {
    case 'cooldown':
      return 'update cooldown active';
    case 'flood_mode':
      return 'tenant flood mode active';
    case 'engineer_budget':
      return 'engineer notification budget reached';
    default:
      return reason || 'anti-flood guard';
  }
}
