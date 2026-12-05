import { config } from '../config.js';
import { nowMs } from '../utils.js';

export function createMaintenanceService({ repo, processor, notifier, threats, bus, config }) {
  let running = false;

  async function run({ budgetMs = config.maintenance.requestBudgetMs, drain = true, tenantId = null } = {}) {
    if (running) return { skipped: true };
    running = true;
    const started = nowMs();
    const deadline = started + Math.max(50, Number(budgetMs) || config.maintenance.requestBudgetMs);
    const summary = { drained: 0, retried: 0, escalations: 0, digests: 0, threats: 0, resolved: 0 };
    try {
      if (drain) summary.drained = await drainPending(deadline, tenantId);
      if (nowMs() < deadline + 200) summary.retried = await notifier.retryPending(nowMs(), 20);
      if (nowMs() < deadline + 200) summary.escalations = await notifier.escalateCriticals(nowMs(), 10);
      if (nowMs() < deadline + 200) summary.digests = await notifier.flushDigests(nowMs());
      if (nowMs() < deadline + 200) summary.threats = await threats.sampleRates(nowMs());
      if (nowMs() < deadline + 200) summary.resolved = await autoResolve(deadline);
    } catch (error) {
      console.error('[maintenance] run failed:', error?.message || error);
    } finally {
      running = false;
    }
    return summary;
  }

  async function drainPending(deadline, onlyTenant) {
    let processed = 0;
    while (nowMs() < deadline) {
      const pendingTenants = onlyTenant ? [{ tenant_id: onlyTenant }] : await repo.fetchPendingTenantIds(30);
      if (!pendingTenants.length) break;
      let progressed = false;
      for (const entry of pendingTenants) {
        if (nowMs() >= deadline) break;
        const tenant = await repo.getTenantById(entry.tenant_id);
        if (!tenant) continue;
        const rows = await repo.fetchPendingForTenant(tenant.id, 80);
        if (!rows.length) continue;
        try {
          const result = await processor.processRows(tenant, rows);
          processed += result.processed;
          progressed = true;
        } catch (error) {
          await repo.bumpAlertAttempts(rows.map((row) => row.id), error.message);
        }
      }
      if (!progressed) break;
    }
    return processed;
  }

  async function autoResolve(deadline) {
    const now = nowMs();
    const cutoff = now - config.incident.autoResolveAfterMs;
    const candidates = await repo.listStaleActiveIncidents(cutoff, 10);
    let resolved = 0;
    for (const incident of candidates) {
      if (nowMs() >= deadline + 300) break;
      const postmortem = {
        autoResolved: true,
        resolvedAt: now,
        resolvedBy: 'system',
        reason: 'No new alerts within the inactivity window',
        durationMs: now - Number(incident.first_seen),
        alertCount: Number(incident.alert_count),
        suppressed: Number(incident.suppressed_count),
        recommendations: [
          'Verify service recovery and close the loop with the tenant',
          'Attach a runbook to this alert fingerprint',
          'Review dedupe, suppression, and notification coverage'
        ]
      };
      const resolvedOk = await repo.resolveIncident({ id: incident.id, by: 'system', postmortem, now });
      if (!resolvedOk) continue;
      resolved += 1;
      await threats.checkRecurrence(incident);
      await bus.publish('incident.resolved', { incident, auto: true });
    }
    return resolved;
  }

  return { run };
}
