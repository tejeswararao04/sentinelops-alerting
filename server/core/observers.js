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
