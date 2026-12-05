import { config } from '../config.js';

export function createProcessor({ repo, bus, notifier, config }) {
  async function processRows(tenant, rows) {
    const fresh = rows.filter((row) => row.status === 'received');
    const empty = { processed: 0, groups: 0, notifications: 0, suppressed: 0, criticalDeliveries: [] };
    if (!fresh.length) return empty;

    const now = Date.now();
    const groupsMap = new Map();
    for (const row of fresh) {
      let group = groupsMap.get(row.fingerprint);
      if (!group) {
        group = {
          fingerprint: row.fingerprint,
          alertIds: [],
          severity: row.severity,
          priority: Number(row.priority),
          title: row.title,
          source: row.source,
          service: row.service,
          category: row.category,
          firstSeen: Number(row.ingested_at),
          lastSeen: Number(row.ingested_at),
          alertCount: 0,
          quarantined: false
        };
        groupsMap.set(row.fingerprint, group);
      }
      group.alertCount += 1;
      group.alertIds.push(row.id);
      group.firstSeen = Math.min(group.firstSeen, Number(row.ingested_at));
      group.lastSeen = Math.max(group.lastSeen, Number(row.ingested_at));
      if (Number(row.priority) < group.priority) {
        group.priority = Number(row.priority);
        group.severity = row.severity;
        group.title = row.title;
        group.source = row.source;
        group.service = row.service;
        group.category = row.category;
      }
      if (Number(row.quarantined) === 1) group.quarantined = true;
    }

    const groups = [...groupsMap.values()];
    const applied = await repo.applyAlertGroups(tenant.id, groups, now);
    const engineer = await repo.pickEngineerForTenant(tenant.id, 1);
    const suppressedIds = [];
    const criticalDeliveries = [];
    let notificationsCreated = 0;
    let suppressed = 0;

    for (const item of applied) {
      const { group, incident, isNew } = item;
      if (!incident) continue;
      await bus.publish(isNew ? 'incident.created' : 'incident.updated', {
        incident,
        tenantId: tenant.id,
        fingerprint: group.fingerprint,
        alerts: group.alertCount
      });
      if (group.quarantined) continue;
      if (incident.status !== 'open') {
        bus.publish('notification.suppressed', {
          incidentId: incident.id,
          tenantId: tenant.id,
          reason: 'acknowledged',
          alerts: group.alertCount,
          total: incident.alert_count
        });
        continue;
      }
      const decision = await decide({ tenant, incident, engineer, now });
      if (!decision.notify) {
        if (decision.suppress) {
          suppressed += 1;
          suppressedIds.push(incident.id);
          bus.publish('notification.suppressed', {
            incidentId: incident.id,
            tenantId: tenant.id,
            reason: decision.reason || 'cooldown',
            alerts: group.alertCount,
            total: incident.alert_count
          });
        }
        continue;
      }
      const summary = summarize({ kind: decision.kind, incident, tenant });
      const delivered = await notifier.notify({
        tenant,
        incident,
        engineer,
        kind: decision.kind,
        priority: Number(incident.priority),
        summary,
        sourceIngestedAt: group.lastSeen
      });
      notificationsCreated += 1;
      if (Number(incident.priority) === 0) {
        criticalDeliveries.push({
          incidentId: incident.id,
          latencyMs: delivered?.latencyMs ?? null,
          channel: delivered?.channel || null,
          delivered: Boolean(delivered?.ok)
        });
      }
    }

    if (suppressedIds.length) await repo.incrementSuppressed(suppressedIds);
    await bus.publish('alerts.processed', {
      tenantId: tenant.id,
      count: fresh.length,
      groups: groups.length,
      notifications: notificationsCreated,
      suppressed
    });

    return {
      processed: fresh.length,
      groups: groups.length,
      notifications: notificationsCreated,
      suppressed,
      criticalDeliveries
    };
  }

  async function decide({ tenant, incident, engineer, now }) {
    const priority = Number(incident.priority);
    if (priority > 1) return { notify: false, suppress: false };
    if (priority === 1) {
      if (Number(tenant.flood_until) > now) return { notify: false, suppress: true, reason: 'flood_mode' };
      if (engineer) {
        const recent = await repo.countEngineerNotificationsSince(engineer.id, now - 60000);
        if (recent >= config.notify.highPriorityBudgetPerMin) {
          return { notify: false, suppress: true, reason: 'engineer_budget' };
        }
      }
    }
    const kind = Number(incident.notification_count) === 0
      ? 'alert'
      : Number(priority) < Number(incident.notified_priority)
        ? 'alert_escalation'
        : 'alert_update';
    const claimed = await repo.claimIncidentNotification(incident.id, priority, now, config.notify.updateCooldownMs);
    if (!claimed) return { notify: false, suppress: true, reason: 'cooldown' };
    return { notify: true, kind };
  }

  function summarize({ kind, incident, tenant }) {
    const label = String(incident.severity || '').toUpperCase();
    if (kind === 'alert') return `[${label}] ${incident.title} on ${incident.source} (${tenant.name})`;
    if (kind === 'alert_escalation') {
      return `[${label}] SEVERITY ESCALATED: ${incident.title} on ${incident.source} (${tenant.name}) — ${incident.alert_count} alerts`;
    }
    if (kind === 'alert_update') {
      return `[${label}] Update: ${incident.title} on ${incident.source} (${tenant.name}) — ${incident.alert_count} coalesced alerts`;
    }
    return `[${label}] ${incident.title} (${tenant.name})`;
  }

  return { processRows };
}
