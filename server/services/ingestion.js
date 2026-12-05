import { config } from '../config.js';
import { HttpError } from '../utils.js';
import { normalizeAlertPayload } from '../core/validation.js';

export function createIngestionService({ repo, threats, processor, bus, config }) {
  async function ingest(tenant, rawAlerts) {
    if (!Array.isArray(rawAlerts)) throw new HttpError(422, 'alerts must be an array');
    const accepted = [];
    const rejected = [];
    const now = Date.now();
    rawAlerts.forEach((raw, index) => {
      const normalized = normalizeAlertPayload(raw, tenant, { ingestedAt: now });
      if (normalized.ok) accepted.push(normalized.alert);
      else rejected.push({ index, reason: normalized.reason });
    });
    const base = {
      received: rawAlerts.length,
      accepted: 0,
      duplicates: 0,
      rejected,
      criticalAccepted: 0,
      processing: { processed: 0, groups: 0, notifications: 0, suppressed: 0, criticalDeliveries: [] }
    };
    if (!accepted.length) return base;

    const limit = Number(tenant.hard_limit_per_min) || config.limits.tenantHardLimitPerMin;
    const recent = await repo.countTenantAlertsSince(tenant.id, now - 60000);
    if (recent + accepted.length > limit) {
      throw new HttpError(429, 'tenant ingestion limit exceeded; retry with exponential backoff', {
        limitPerMinute: limit,
        recent,
        attempted: accepted.length
      });
    }

    const scan = await threats.scanBatch(tenant, accepted);
    if (scan.quarantineIndexes.size) {
      for (const index of scan.quarantineIndexes) accepted[index].quarantined = 1;
    }

    const inserted = await repo.insertAlerts(accepted);
    const ids = accepted.map((alert) => alert.id);
    const rows = (await repo.getAlertsByIds(ids)).filter(
      (row) => row.status === 'received' && row.tenant_id === tenant.id
    );

    let processing = base.processing;
    if (rows.length) {
      try {
        processing = await processor.processRows(tenant, rows);
      } catch (error) {
        await repo.bumpAlertAttempts(rows.map((row) => row.id), error.message);
        processing = {
          processed: 0,
          groups: 0,
          notifications: 0,
          suppressed: 0,
          criticalDeliveries: [],
          deferred: true,
          error: error.message
        };
      }
    }

    const result = {
      received: rawAlerts.length,
      accepted: accepted.length,
      duplicates: Math.max(0, accepted.length - inserted),
      rejected,
      criticalAccepted: accepted.filter((alert) => alert.priority === 0).length,
      processing
    };

    await bus.publish('alerts.ingested', {
      tenantId: tenant.id,
      received: result.received,
      accepted: result.accepted,
      duplicates: result.duplicates,
      rejected: rejected.length,
      quarantined: scan.quarantineIndexes.size,
      threats: scan.threats.length,
      processing
    });

    return result;
  }

  return { ingest };
}
