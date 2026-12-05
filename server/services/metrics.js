import { config } from '../config.js';
import { percentile } from '../utils.js';

export function createMetricsService({ repo, threats, counters, config }) {
  async function snapshot() {
    const now = Date.now();
    const sinceMinute = now - 60000;
    const data = await repo.readDashboard({ sinceMinute, latencyLimit: 500 });
    const latencies = (data.criticalLatencies || [])
      .map((row) => Number(row.latency_ms))
      .filter((value) => Number.isFinite(value));
    const alertsTotal = Number(data.alertsTotal?.[0]?.n || 0);
    const alertsPending = Number(data.alertsPending?.[0]?.n || 0);
    const alertsFailed = Number(data.alertsFailed?.[0]?.n || 0);
    const alertsQuarantined = Number(data.alertsQuarantined?.[0]?.n || 0);
    const alertsLastMinute = Number(data.alertsLastMinute?.[0]?.n || 0);
    const incidents = data.incidents?.[0] || {};
    const notifications = data.notifications?.[0] || {};
    const threatsRow = data.threats?.[0] || {};
    const oldestPendingTs = data.oldestPending?.[0]?.ts;
    const oldestPendingAt = oldestPendingTs === null || oldestPendingTs === undefined ? null : Number(oldestPendingTs);
    const incidentsTotal = Number(incidents.total || 0);
    const dedupeRatioPct = alertsTotal > 0 ? Math.max(0, 1 - incidentsTotal / alertsTotal) * 100 : 0;
    const suppressed = Number(incidents.suppressed || 0);
    const notified = Number(notifications.sent || 0);
    const noiseReductionPct = suppressed + notified > 0 ? (suppressed / (suppressed + notified)) * 100 : 0;
    const p50 = percentile(latencies, 50);
    const p95 = percentile(latencies, 95);
    const sloOk = latencies.filter((ms) => ms <= config.sla.criticalDeliveryMs).length;
    const forecast = await threats.forecast(6);

    return {
      generatedAt: now,
      metrics: {
        alertsPerMinute: alertsLastMinute,
        alertsTotal,
        queueDepth: alertsPending,
        oldestPendingAgeMs: oldestPendingAt ? Math.max(0, now - oldestPendingAt) : 0,
        incidentsOpen: Number(incidents.open || 0),
        incidentsAcknowledged: Number(incidents.acknowledged || 0),
        activeIncidents: Number(incidents.active || 0),
        incidentsTotal,
        chronicIncidents: Number(incidents.chronic || 0),
        notificationsSent: notified,
        notificationsPending: Number(notifications.pending || 0),
        notificationsFailed: Number(notifications.failed || 0),
        notificationsLastMinute: Number(data.notificationsLastMinute?.[0]?.n || 0),
        suppressedNotifications: suppressed,
        dedupeRatioPct: Math.round(dedupeRatioPct * 100) / 100,
        floodReductionPct: Math.round(noiseReductionPct * 100) / 100,
        criticalLatencyP50Ms: p50,
        criticalLatencyP95Ms: p95,
        criticalLatencyMaxMs: latencies.length ? Math.max(...latencies) : null,
        criticalSamples: latencies.length,
        criticalSlaTargetMs: config.sla.criticalDeliveryMs,
        criticalSlaCompliancePct: latencies.length ? Math.round((sloOk / latencies.length) * 10000) / 100 : 100,
        criticalSloBreaches: Number(data.criticalSloBreaches?.[0]?.n || 0),
        threatsOpen: Number(threatsRow.open || 0),
        threatsTotal: Number(threatsRow.total || 0),
        quarantinedAlerts: alertsQuarantined,
        failedAlerts: alertsFailed
      },
      tenants: data.tenants || [],
      incidents: data.recentIncidents || [],
      notifications: data.recentNotifications || [],
      threats: data.recentThreats || [],
      forecast,
      live: {
        ...counters,
        uptimeMs: Math.max(0, Date.now() - counters.startedAt)
      }
    };
  }

  return { snapshot };
}
