import { config } from '../config.js';
import { backoffMs, nowMs, randomId } from '../utils.js';

export function createNotificationService({ repo, strategies, bus, config }) {
  async function deliverNotification(notification, context) {
    const strategy = strategies.resolve(notification.channel);
    try {
      const result = await strategy.send({
        notification,
        tenant: context.tenant,
        incident: context.incident,
        engineer: context.engineer
      });
      const sentAt = nowMs();
      const latencyMs = notification.source_ingested_at ? Math.max(0, sentAt - Number(notification.source_ingested_at)) : 0;
      await repo.markNotificationSent(notification.id, { target: result.target, sentAt, latencyMs });
      await bus.publish('notification.sent', {
        id: notification.id,
        tenantId: notification.tenant_id,
        incidentId: notification.incident_id,
        kind: notification.kind,
        channel: notification.channel,
        priority: notification.priority,
        latencyMs,
        target: result.target
      });
      return { ok: true, channel: notification.channel, latencyMs, target: result.target };
    } catch (error) {
      const attempts = Number(notification.attempts || 0) + 1;
      let fallback = null;
      if (notification.channel !== 'inapp' && Number(notification.priority) <= 1 && Number(notification.attempts || 0) === 0) {
        fallback = await notify({
          tenant: context.tenant,
          incident: context.incident,
          engineer: context.engineer,
          kind: 'fallback',
          priority: notification.priority,
          summary: `[fallback] ${notification.summary}`,
          sourceIngestedAt: notification.source_ingested_at,
          threat: context.threat || null,
          channel: 'inapp'
        });
      }
      const nextAttemptAt = Date.now() + backoffMs(attempts, config.notify.retryBaseMs);
      if (attempts >= config.notify.maxAttempts) {
        await repo.markNotificationDead(notification.id, { error: error.message });
      } else {
        await repo.markNotificationFailed(notification.id, { error: error.message, nextAttemptAt });
      }
      if (Number(notification.priority) === 0 && !fallback?.ok) {
        await repo.setSloBreached(notification.incident_id);
      }
      await bus.publish('notification.failed', {
        id: notification.id,
        tenantId: notification.tenant_id,
        incidentId: notification.incident_id,
        kind: notification.kind,
        channel: notification.channel,
        priority: notification.priority,
        attempts,
        error: error.message,
        fallbackDelivered: Boolean(fallback?.ok)
      });
      return { ok: false, channel: notification.channel, latencyMs: null, error: error.message, fallback };
    }
  }

  async function notify({
    tenant,
    incident = null,
    engineer = null,
    kind = 'alert',
    priority = null,
    summary,
    sourceIngestedAt = null,
    threat = null,
    channel = null
  }) {
    const createdAt = nowMs();
    const resolvedChannel = channel || (tenant.notification_channel === 'webhook' && tenant.webhook_url ? 'webhook' : 'inapp');
    const row = {
      id: randomId('ntf'),
      tenant_id: tenant.id,
      incident_id: incident?.id || null,
      threat_id: threat?.id || null,
      engineer_id: engineer?.id || null,
      kind,
      channel: resolvedChannel,
      target: engineer?.email || engineer?.name || tenant.name,
      summary,
      status: 'pending',
      attempts: 0,
      priority: priority ?? incident?.priority ?? 3,
      source_ingested_at: sourceIngestedAt || createdAt,
      created_at: createdAt,
      next_attempt_at: createdAt
    };
    await repo.insertNotification(row);
    return deliverNotification(row, { tenant, incident, engineer, threat });
  }

  async function notifySecurity({ tenant = null, threat, summary = null }) {
    const engineer = await repo.pickSocEngineer();
    let scopeTenant = tenant;
    if (!scopeTenant && threat.tenant_id) scopeTenant = await repo.getTenantById(threat.tenant_id);
    if (!scopeTenant) scopeTenant = { id: 'platform', name: 'SentinelOps Platform', notification_channel: 'inapp' };
    const priority = threat.severity === 'critical' ? 0 : 2;
    return notify({
      tenant: scopeTenant,
      engineer,
      threat,
      kind: 'security',
      priority,
      summary: summary || `[SECURITY] ${threat.title}${threat.tenant_id ? '' : ' (platform)'}`,
      sourceIngestedAt: threat.detected_at,
      channel: 'inapp'
    });
  }

  async function retryPending(now = nowMs(), limit = 20) {
    const pending = await repo.listPendingNotifications(now, limit);
    let retried = 0;
    for (const row of pending) {
      const tenant = {
        id: row.tenant_id,
        name: row.tenant_name || row.tenant_id,
        webhook_url: row.webhook_url,
        webhook_secret: row.webhook_secret,
        notification_channel: row.notification_channel,
        severity_floor: row.severity_floor
      };
      const engineer = row.engineer_id
        ? { id: row.engineer_id, name: row.engineer_name, email: row.engineer_email, role: row.engineer_role }
        : null;
      const incident = row.incident_id
        ? { id: row.incident_id, title: row.incident_title, priority: row.incident_priority, status: row.incident_status }
        : null;
      await deliverNotification({ ...row, attempts: Number(row.attempts || 0) }, { tenant, incident, engineer, threat: null });
      retried += 1;
    }
    return retried;
  }

  async function escalateCriticals(now = nowMs(), limit = 10) {
    const candidates = await repo.listEscalationCandidates(now - config.sla.escalationAfterMs, limit);
    let escalated = 0;
    for (const incident of candidates) {
      const claimed = await repo.claimEscalation(incident.id);
      if (!claimed) continue;
      const tenant = await repo.getTenantById(incident.tenant_id);
      if (!tenant) continue;
      const secondary = (await repo.pickEngineerForTenant(tenant.id, 2)) || (await repo.pickSocEngineer());
      const ageSeconds = Math.max(0, Math.round((now - Number(incident.first_seen)) / 1000));
      const summary = `[ESCALATED] ${incident.severity.toUpperCase()}: ${incident.title} (${tenant.name}) unacknowledged after ${ageSeconds}s — ${incident.alert_count} alerts`;
      await notify({
        tenant,
        incident,
        engineer: secondary,
        kind: 'escalation',
        priority: 2,
        summary,
        sourceIngestedAt: incident.first_seen
      });
      await bus.publish('incident.escalated', { incidentId: incident.id, tenantId: tenant.id });
      escalated += 1;
    }
    return escalated;
  }

  async function flushDigests(now = nowMs()) {
    const engineers = await repo.listEngineers();
    let digests = 0;
    for (const engineer of engineers) {
      if (engineer.role === 'soc') continue;
      const claimed = await repo.claimEngineerDigest(engineer.id, now, config.notify.digestIntervalMs);
      if (!claimed) continue;
      const incidents = await repo.listDigestCandidates(engineer.id, 30);
      if (!incidents.length) continue;
      const byTenant = new Map();
      for (const incident of incidents) {
        if (!byTenant.has(incident.tenant_id)) byTenant.set(incident.tenant_id, []);
        byTenant.get(incident.tenant_id).push(incident);
      }
      for (const [tenantId, tenantIncidents] of byTenant) {
        const tenant = await repo.getTenantById(tenantId);
        if (!tenant) continue;
        const high = tenantIncidents.filter((incident) => Number(incident.priority) === 1).length;
        const totalAlerts = tenantIncidents.reduce((sum, incident) => sum + Number(incident.alert_count || 0), 0);
        const top = tenantIncidents.slice(0, 3).map((incident) => incident.title).join('; ');
        const summary = `Digest • ${tenantIncidents.length} open incident(s) (${high} high) • ${totalAlerts} coalesced alerts${top ? ` • top: ${top}` : ''}`;
        await notify({ tenant, engineer, kind: 'digest', priority: 3, summary, sourceIngestedAt: now });
        await repo.markIncidentsDigested(tenantIncidents.map((incident) => incident.id), now);
        digests += 1;
      }
    }
    return digests;
  }

  return { notify, notifySecurity, retryPending, escalateCriticals, flushDigests, deliverNotification };
}
