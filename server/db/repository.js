import crypto from 'node:crypto';
import { normalizeSeverity, PRIORITY, config } from '../config.js';
import { chunk, randomId, randomToken, sha256, slugify } from '../utils.js';

const ALERT_COLUMNS = `id, tenant_id, source, service, category, severity, priority, title, message, labels, raw, fingerprint, status, duplicate, quarantined, ingested_at`;
const ALERT_ROW_SQL = `(${Array.from({ length: 16 }, () => '?').join(', ')})`;

const UPSERT_INCIDENT = `INSERT INTO incidents (
  id, tenant_id, fingerprint, source, service, category, title, severity, priority, status,
  first_seen, last_seen, alert_count, notification_count, suppressed_count, last_notified_at,
  notified_priority, escalation_count, slo_breached, chronic, updated_at, acknowledged_at,
  acknowledged_by, resolved_at, postmortem
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 0, 0, 0, 99, 0, 0, 0, ?, NULL, NULL, NULL, NULL)
ON CONFLICT(tenant_id, fingerprint) WHERE resolved_at IS NULL DO UPDATE SET
  alert_count = incidents.alert_count + excluded.alert_count,
  last_seen = MAX(incidents.last_seen, excluded.last_seen),
  priority = MIN(incidents.priority, excluded.priority),
  severity = CASE WHEN excluded.priority < incidents.priority THEN excluded.severity ELSE incidents.severity END,
  title = CASE WHEN excluded.priority < incidents.priority THEN excluded.title ELSE incidents.title END,
  source = CASE WHEN excluded.priority < incidents.priority THEN excluded.source ELSE incidents.source END,
  service = CASE WHEN excluded.priority < incidents.priority THEN excluded.service ELSE incidents.service END,
  category = CASE WHEN excluded.priority < incidents.priority THEN excluded.category ELSE incidents.category END,
  updated_at = excluded.updated_at
RETURNING *`;

const INCIDENT_FIELDS = `id, tenant_id, fingerprint, source, service, category, title, severity, priority, status, first_seen, last_seen, alert_count, notification_count, suppressed_count, last_notified_at, notified_priority, acknowledged_at, acknowledged_by, resolved_at, escalation_count, slo_breached, chronic, postmortem, updated_at`;

function plainRows(result) {
  return result.rows.map((row) => ({ ...row }));
}

export function createRepository(db) {
  const execute = (sql, args = []) => db.execute({ sql, args });
  const batch = (statements, mode = 'write') => db.batch(statements.map((statement) => ({ sql: statement.sql, args: statement.args || [] })), mode);
  const one = async (sql, args = []) => plainRows(await execute(sql, args))[0] || null;
  const many = async (sql, args = []) => plainRows(await execute(sql, args));

  async function insertAlerts(alerts) {
    if (!alerts.length) return 0;
    const statements = chunk(alerts, 80).map((group) => ({
      sql: `INSERT OR IGNORE INTO alerts (${ALERT_COLUMNS}) VALUES ${group.map(() => ALERT_ROW_SQL).join(', ')}`,
      args: group.flatMap((alert) => [
        alert.id,
        alert.tenantId,
        alert.source,
        alert.service,
        alert.category,
        alert.severity,
        alert.priority,
        alert.title,
        alert.message,
        alert.labelsJson,
        alert.rawJson,
        alert.fingerprint,
        'received',
        0,
        alert.quarantined || 0,
        alert.ingestedAt
      ])
    }));
    const results = await batch(statements);
    return results.reduce((sum, result) => sum + Number(result.rowsAffected || 0), 0);
  }

  async function getAlertsByIds(ids) {
    if (!ids.length) return [];
    const statements = chunk(ids, 80).map((part) => ({
      sql: `SELECT * FROM alerts WHERE id IN (${part.map(() => '?').join(', ')})`,
      args: part
    }));
    const results = await batch(statements);
    return results.flatMap(plainRows);
  }

  async function applyAlertGroups(tenantId, groups, now) {
    if (!groups.length) return [];
    const statements = [];
    const slots = [];
    for (const group of groups) {
      const candidateId = randomId('inc');
      slots.push({ group, candidateId, resultIndex: statements.length });
      statements.push({
        sql: UPSERT_INCIDENT,
        args: [
          candidateId,
          tenantId,
          group.fingerprint,
          group.source,
          group.service,
          group.category,
          group.title,
          group.severity,
          group.priority,
          group.firstSeen,
          group.lastSeen,
          group.alertCount,
          now
        ]
      });
      for (const ids of chunk(group.alertIds, 80)) {
        statements.push({
          sql: `UPDATE alerts
            SET status = 'processed', processed_at = ?,
                incident_id = (SELECT id FROM incidents WHERE tenant_id = ? AND fingerprint = ? AND resolved_at IS NULL)
            WHERE tenant_id = ? AND status = 'received' AND id IN (${ids.map(() => '?').join(', ')})`,
          args: [now, tenantId, group.fingerprint, tenantId, ...ids]
        });
      }
    }
    const results = await batch(statements);
    return slots.map((slot) => {
      const result = results[slot.resultIndex];
      const incident = result.rows?.[0] ? { ...result.rows[0] } : null;
      return { group: slot.group, incident, isNew: Boolean(incident && incident.id === slot.candidateId) };
    });
  }

  async function claimIncidentNotification(incidentId, priority, now, cooldownMs) {
    const result = await execute(
      `UPDATE incidents
       SET notification_count = notification_count + 1, last_notified_at = ?, notified_priority = ?, updated_at = updated_at
       WHERE id = ? AND resolved_at IS NULL AND status = 'open'
         AND (notification_count = 0 OR last_notified_at <= ? OR ? < notified_priority)`,
      [now, priority, incidentId, now - cooldownMs, priority]
    );
    return Number(result.rowsAffected) === 1;
  }

  async function incrementSuppressed(incidentIds) {
    if (!incidentIds.length) return;
    const statements = chunk(incidentIds, 100).map((ids) => ({
      sql: `UPDATE incidents SET suppressed_count = suppressed_count + 1 WHERE id IN (${ids.map(() => '?').join(', ')})`,
      args: ids
    }));
    await batch(statements);
  }

  async function bumpAlertAttempts(ids, error) {
    if (!ids.length) return;
    const statements = chunk(ids, 100).map((part) => ({
      sql: `UPDATE alerts
        SET attempts = attempts + 1, last_error = ?,
            status = CASE WHEN attempts + 1 >= 8 THEN 'failed' ELSE status END
        WHERE status = 'received' AND id IN (${part.map(() => '?').join(', ')})`,
      args: [String(error || 'processing failed').slice(0, 500), ...part]
    }));
    await batch(statements);
  }

  async function countTenantAlertsSince(tenantId, since) {
    const row = await one('SELECT COUNT(*) AS n FROM alerts WHERE tenant_id = ? AND ingested_at >= ?', [tenantId, since]);
    return Number(row?.n || 0);
  }

  async function countRecentAlertsBySource(tenantId, source, since) {
    const row = await one('SELECT COUNT(*) AS n FROM alerts WHERE tenant_id = ? AND source = ? AND ingested_at >= ?', [tenantId, source, since]);
    return Number(row?.n || 0);
  }

  async function fetchPendingTenantIds(limit) {
    return many(
      `SELECT tenant_id, COUNT(*) AS pending, MIN(ingested_at) AS oldest
       FROM alerts WHERE status = 'received'
       GROUP BY tenant_id ORDER BY oldest ASC LIMIT ?`,
      [limit]
    );
  }

  async function fetchPendingForTenant(tenantId, limit) {
    return many(
      `SELECT * FROM alerts WHERE tenant_id = ? AND status = 'received'
       ORDER BY priority ASC, ingested_at ASC LIMIT ?`,
      [tenantId, limit]
    );
  }

  async function alertStatsForTenant(tenantId, since) {
    const row = await one(
      `SELECT
         COUNT(*) AS total,
         SUM(CASE WHEN status = 'received' THEN 1 ELSE 0 END) AS pending,
         SUM(CASE WHEN status = 'processed' THEN 1 ELSE 0 END) AS processed,
         SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
         SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END) AS quarantined,
         SUM(CASE WHEN ingested_at >= ? THEN 1 ELSE 0 END) AS last_minute,
         MIN(CASE WHEN status = 'received' THEN ingested_at END) AS oldest_pending_at
       FROM alerts WHERE tenant_id = ?`,
      [since, tenantId]
    );
    return {
      total: Number(row?.total || 0),
      pending: Number(row?.pending || 0),
      processed: Number(row?.processed || 0),
      failed: Number(row?.failed || 0),
      quarantined: Number(row?.quarantined || 0),
      lastMinute: Number(row?.last_minute || 0),
      oldestPendingAt: row?.oldest_pending_at ? Number(row.oldest_pending_at) : null
    };
  }

  async function getTenantByApiKeyHash(hash) {
    return one('SELECT * FROM tenants WHERE api_key_hash = ? LIMIT 1', [hash]);
  }

  async function getTenantById(id) {
    return one('SELECT * FROM tenants WHERE id = ? LIMIT 1', [id]);
  }

  async function listTenants() {
    return many(
      `SELECT t.id, t.name, t.api_key_prefix, t.notification_channel, t.severity_floor,
              CASE WHEN t.webhook_url IS NULL THEN 0 ELSE 1 END AS webhook_enabled,
              t.hard_limit_per_min, t.flood_until, t.created_at,
              (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id = t.id AND a.status = 'received') AS pending,
              (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id = t.id AND a.ingested_at >= ?) AS last_minute
       FROM tenants t ORDER BY t.name ASC`,
      [Date.now() - 60000]
    );
  }

  async function createTenant({ name, webhookUrl = null, notificationChannel = 'inapp', severityFloor = 'low', hardLimitPerMin = null }) {
    const cleanName = typeof name === 'string' ? name.trim() : '';
    if (cleanName.length < 2 || cleanName.length > 80) throw new Error('tenant name must be between 2 and 80 characters');
    const channel = notificationChannel === 'webhook' ? 'webhook' : 'inapp';
    if (channel === 'webhook' && !/^https?:\/\//i.test(String(webhookUrl || ''))) throw new Error('webhookUrl must be an http(s) URL when notificationChannel is webhook');
    const severity = normalizeSeverity(severityFloor) || 'low';
    const id = `t_${slugify(cleanName)}_${crypto.randomBytes(3).toString('hex')}`;
    const apiKey = `sk_${randomToken(24)}`;
    const webhookSecret = channel === 'webhook' ? randomToken(24) : null;
    const now = Date.now();
    const statements = [
      {
        sql: `INSERT INTO tenants (id, name, api_key_hash, api_key_prefix, webhook_url, webhook_secret, notification_channel, severity_floor, hard_limit_per_min, flood_until, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
        args: [id, cleanName, sha256(apiKey), apiKey.slice(0, 8), webhookUrl || null, webhookSecret, channel, severity, Number(hardLimitPerMin) || config.limits.tenantHardLimitPerMin, now]
      },
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_priya', 1)`, args: [id] },
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_arjun', 2)`, args: [id] },
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_soc', 3)`, args: [id] },
      { sql: `INSERT INTO audit_log (id, ts, actor, action, detail) VALUES (?, ?, 'admin', 'tenant.created', ?)`, args: [randomId('audit'), now, JSON.stringify({ tenantId: id, name: cleanName, channel })] }
    ];
    await batch(statements);
    const tenant = await getTenantById(id);
    return { tenant, apiKey };
  }

  async function createTenantsBulk(count, prefix = 'load') {
    const safeCount = Math.max(1, Math.min(500, Number(count) || 1));
    const stamp = Date.now().toString(36);
    const tenants = [];
    for (let index = 0; index < safeCount; index += 1) {
      const id = `t_${slugify(prefix)}_${stamp}_${index}`;
      const apiKey = `sk_${randomToken(24)}`;
      tenants.push({ id, name: `${prefix} ${index + 1}`, apiKey });
    }
    const now = Date.now();
    const statements = [];
    for (const tenant of tenants) {
      statements.push({
        sql: `INSERT INTO tenants (id, name, api_key_hash, api_key_prefix, webhook_url, webhook_secret, notification_channel, severity_floor, hard_limit_per_min, flood_until, created_at)
              VALUES (?, ?, ?, ?, NULL, NULL, 'inapp', 'low', ?, 0, ?)`,
        args: [tenant.id, tenant.name, sha256(tenant.apiKey), tenant.apiKey.slice(0, 8), config.limits.tenantHardLimitPerMin, now]
      });
      for (const [engineerId, tier] of [['eng_priya', 1], ['eng_arjun', 2], ['eng_soc', 3]]) {
        statements.push({
          sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, ?, ?)`,
          args: [tenant.id, engineerId, tier]
        });
      }
    }
    statements.push({
      sql: `INSERT INTO audit_log (id, ts, actor, action, detail) VALUES (?, ?, 'admin', 'tenant.bulk_created', ?)`,
      args: [randomId('audit'), now, JSON.stringify({ count: safeCount, prefix })]
    });
    await batch(statements);
    return tenants.map(({ id, name, apiKey }) => ({ id, name, apiKey }));
  }

  async function updateTenantFloodUntil(tenantId, until) {
    await execute('UPDATE tenants SET flood_until = MAX(flood_until, ?) WHERE id = ?', [until, tenantId]);
  }

  async function listEngineers() {
    return many(`SELECT * FROM engineers WHERE active = 1 ORDER BY created_at ASC`);
  }

  async function getEngineer(id) {
    return one('SELECT * FROM engineers WHERE id = ? LIMIT 1', [id]);
  }

  async function pickEngineerForTenant(tenantId, tier = 1) {
    const assigned = await one(
      `SELECT e.* FROM tenant_engineers te JOIN engineers e ON e.id = te.engineer_id
       WHERE te.tenant_id = ? AND te.tier = ? AND e.active = 1 LIMIT 1`,
      [tenantId, tier]
    );
    if (assigned) return assigned;
    return one(`SELECT * FROM engineers WHERE role = 'oncall' AND active = 1 ORDER BY created_at ASC LIMIT 1`);
  }

  async function pickSocEngineer() {
    return (await one(`SELECT * FROM engineers WHERE role = 'soc' AND active = 1 ORDER BY created_at ASC LIMIT 1`)) ||
      (await one(`SELECT * FROM engineers WHERE active = 1 ORDER BY created_at ASC LIMIT 1`));
  }

  async function claimEngineerDigest(engineerId, now, intervalMs) {
    const result = await execute(
      `UPDATE engineers SET last_digest_at = ? WHERE id = ? AND last_digest_at <= ?`,
      [now, engineerId, now - intervalMs]
    );
    return Number(result.rowsAffected) === 1;
  }

  async function insertNotification(notification) {
    await execute(
      `INSERT INTO notifications (id, tenant_id, incident_id, threat_id, engineer_id, kind, channel, target, summary, status, attempts, priority, source_ingested_at, created_at, sent_at, latency_ms, next_attempt_at, last_error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL)`,
      [
        notification.id,
        notification.tenant_id,
        notification.incident_id || null,
        notification.threat_id || null,
        notification.engineer_id || null,
        notification.kind,
        notification.channel,
        notification.target || null,
        notification.summary,
        notification.status || 'pending',
        notification.attempts || 0,
        notification.priority ?? 3,
        notification.source_ingested_at || null,
        notification.created_at,
        notification.next_attempt_at || notification.created_at
      ]
    );
    return notification;
  }

  async function markNotificationSent(id, { target, sentAt, latencyMs }) {
    await execute(
      `UPDATE notifications SET status = 'sent', target = ?, sent_at = ?, latency_ms = ?, last_error = NULL WHERE id = ?`,
      [target || null, sentAt, latencyMs ?? null, id]
    );
  }

  async function markNotificationFailed(id, { error, nextAttemptAt }) {
    await execute(
      `UPDATE notifications SET status = 'pending', attempts = attempts + 1, next_attempt_at = ?, last_error = ? WHERE id = ?`,
      [nextAttemptAt, String(error || 'delivery failed').slice(0, 500), id]
    );
  }

  async function markNotificationDead(id, { error }) {
    await execute(
      `UPDATE notifications SET status = 'failed', attempts = attempts + 1, last_error = ? WHERE id = ?`,
      [String(error || 'delivery failed').slice(0, 500), id]
    );
  }

  async function listPendingNotifications(now, limit) {
    return many(
      `SELECT n.*, t.name AS tenant_name, t.webhook_url, t.webhook_secret, t.notification_channel, t.severity_floor,
              e.name AS engineer_name, e.email AS engineer_email, e.role AS engineer_role,
              i.title AS incident_title, i.priority AS incident_priority, i.status AS incident_status
       FROM notifications n
       LEFT JOIN tenants t ON t.id = n.tenant_id
       LEFT JOIN engineers e ON e.id = n.engineer_id
       LEFT JOIN incidents i ON i.id = n.incident_id
       WHERE n.status = 'pending' AND n.next_attempt_at <= ?
       ORDER BY n.priority ASC, n.created_at ASC LIMIT ?`,
      [now, limit]
    );
  }

  async function notificationFeed(limit) {
    return many(
      `SELECT n.id, n.tenant_id, n.incident_id, n.threat_id, n.engineer_id, n.kind, n.channel, n.target, n.summary,
              n.status, n.attempts, n.priority, n.created_at, n.sent_at, n.latency_ms,
              t.name AS tenant_name, e.name AS engineer_name
       FROM notifications n
       LEFT JOIN tenants t ON t.id = n.tenant_id
       LEFT JOIN engineers e ON e.id = n.engineer_id
       ORDER BY n.created_at DESC LIMIT ?`,
      [limit]
    );
  }

  async function criticalLatencies(limit) {
    return many(
      `SELECT latency_ms, channel, created_at FROM notifications
       WHERE priority = 0 AND latency_ms IS NOT NULL ORDER BY created_at DESC LIMIT ?`,
      [limit]
    );
  }

  async function countEngineerNotificationsSince(engineerId, since) {
    const row = await one(
      `SELECT COUNT(*) AS n FROM notifications
       WHERE engineer_id = ? AND priority = 1 AND kind IN ('alert', 'alert_update', 'alert_escalation') AND created_at >= ?`,
      [engineerId, since]
    );
    return Number(row?.n || 0);
  }

  async function listIncidents({ status = null, tenantId = null, limit = 50 } = {}) {
    const where = [];
    const args = [];
    if (status) {
      where.push('i.status = ?');
      args.push(status);
    }
    if (tenantId) {
      where.push('i.tenant_id = ?');
      args.push(tenantId);
    }
    args.push(Math.min(200, Math.max(1, Number(limit) || 50)));
    return many(
      `SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id
       ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
       ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, i.priority ASC, i.last_seen DESC
       LIMIT ?`,
      args
    );
  }

  async function getIncident(id) {
    return one(`SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id WHERE i.id = ? LIMIT 1`, [id]);
  }

  async function findActiveIncident(tenantId, fingerprint) {
    return one(
      `SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id
       WHERE i.tenant_id = ? AND i.fingerprint = ? AND i.resolved_at IS NULL
       ORDER BY i.first_seen DESC LIMIT 1`,
      [tenantId, fingerprint]
    );
  }

  async function addIncidentEvent({ incidentId, tenantId, type, actor = 'system', message, detail = null, ts = Date.now() }) {
    await execute(
      `INSERT INTO incident_events (id, incident_id, tenant_id, ts, type, actor, message, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [randomId('evt'), incidentId, tenantId || null, ts, type, actor, message, detail ? JSON.stringify(detail) : null]
    );
  }

  async function listIncidentEvents(incidentId, limit = 200) {
    return many(
      `SELECT * FROM incident_events WHERE incident_id = ? ORDER BY ts ASC, rowid ASC LIMIT ?`,
      [incidentId, Math.min(500, Math.max(1, Number(limit) || 200))]
    );
  }

  async function getIncidentAlerts(incidentId, limit = 20) {
    return many(
      `SELECT id, tenant_id, source, service, category, severity, title, message, labels, status, quarantined, ingested_at, processed_at
       FROM alerts WHERE incident_id = ? ORDER BY ingested_at DESC LIMIT ?`,
      [incidentId, limit]
    );
  }

  async function getIncidentNotifications(incidentId, limit = 20) {
    return many(
      `SELECT id, kind, channel, target, summary, status, attempts, created_at, sent_at, latency_ms
       FROM notifications WHERE incident_id = ? ORDER BY created_at DESC LIMIT ?`,
      [incidentId, limit]
    );
  }

  async function ackIncident(id, by, now) {
    const result = await execute(
      `UPDATE incidents SET status = 'acknowledged', acknowledged_at = COALESCE(acknowledged_at, ?), acknowledged_by = ? WHERE id = ? AND resolved_at IS NULL`,
      [now, String(by || 'on-call').slice(0, 120), id]
    );
    return Number(result.rowsAffected) === 1;
  }

  async function resolveIncident({ id, by, postmortem, now }) {
    const result = await execute(
      `UPDATE incidents SET status = 'resolved', resolved_at = ?, postmortem = ? WHERE id = ? AND resolved_at IS NULL`,
      [now, postmortem ? JSON.stringify(postmortem) : null, id]
    );
    return Number(result.rowsAffected) === 1;
  }

  async function markIncidentChronic(id) {
    await execute('UPDATE incidents SET chronic = 1 WHERE id = ?', [id]);
  }

  async function setSloBreached(id) {
    await execute('UPDATE incidents SET slo_breached = 1 WHERE id = ?', [id]);
  }

  async function recurrenceCount(tenantId, fingerprint, since) {
    const row = await one(
      `SELECT COUNT(*) AS n FROM incidents WHERE tenant_id = ? AND fingerprint = ? AND resolved_at IS NOT NULL AND resolved_at >= ?`,
      [tenantId, fingerprint, since]
    );
    return Number(row?.n || 0);
  }

  async function listDigestCandidates(engineerId, limit = 30) {
    return many(
      `SELECT i.*, t.name AS tenant_name
       FROM incidents i
       JOIN tenants t ON t.id = i.tenant_id
       JOIN tenant_engineers te ON te.tenant_id = i.tenant_id AND te.engineer_id = ? AND te.tier = 1
       WHERE i.status = 'open' AND i.resolved_at IS NULL AND i.priority >= 1
         AND i.updated_at > i.last_notified_at
       ORDER BY i.priority ASC, i.last_seen DESC LIMIT ?`,
      [engineerId, limit]
    );
  }

  async function markIncidentsDigested(incidentIds, now) {
    if (!incidentIds.length) return;
    const statements = chunk(incidentIds, 100).map((ids) => ({
      sql: `UPDATE incidents SET last_notified_at = ?, notification_count = notification_count + 1 WHERE id IN (${ids.map(() => '?').join(', ')})`,
      args: [now, ...ids]
    }));
    await batch(statements);
  }

  async function listEscalationCandidates(cutoff, limit = 20) {
    return many(
      `SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id
       WHERE i.priority = 0 AND i.status = 'open' AND i.resolved_at IS NULL AND i.acknowledged_at IS NULL
         AND i.escalation_count = 0 AND i.notification_count > 0 AND i.first_seen <= ?
       ORDER BY i.first_seen ASC LIMIT ?`,
      [cutoff, limit]
    );
  }

  async function claimEscalation(id) {
    const result = await execute(
      `UPDATE incidents SET escalation_count = escalation_count + 1 WHERE id = ? AND escalation_count = 0 AND resolved_at IS NULL AND status = 'open' AND acknowledged_at IS NULL`,
      [id]
    );
    return Number(result.rowsAffected) === 1;
  }

  async function listStaleActiveIncidents(cutoff, limit = 20) {
    return many(
      `SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id
       WHERE i.resolved_at IS NULL AND i.last_seen < ? ORDER BY i.last_seen ASC LIMIT ?`,
      [cutoff, limit]
    );
  }

  async function insertThreat(threat) {
    await execute(
      `INSERT INTO threats (id, tenant_id, type, severity, title, description, evidence, actions, status, detected_at, resolved_at, cooldown_key)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, NULL, ?)`,
      [
        threat.id,
        threat.tenant_id || null,
        threat.type,
        threat.severity,
        threat.title,
        threat.description,
        threat.evidence ? JSON.stringify(threat.evidence) : null,
        threat.actions ? JSON.stringify(threat.actions) : null,
        threat.detected_at,
        threat.cooldown_key || null
      ]
    );
    return threat;
  }

  async function listThreats(limit = 50, status = null) {
    const args = [];
    let where = '';
    if (status) {
      where = 'WHERE th.status = ?';
      args.push(status);
    }
    args.push(Math.min(200, Math.max(1, Number(limit) || 50)));
    return many(
      `SELECT th.*, t.name AS tenant_name FROM threats th LEFT JOIN tenants t ON t.id = th.tenant_id
       ${where} ORDER BY th.detected_at DESC LIMIT ?`,
      args
    );
  }

  async function addBlocklist({ tenantId, indicator, reason }) {
    await execute(
      `INSERT INTO blocklist (id, tenant_id, indicator, reason, created_at) VALUES (?, ?, ?, ?, ?)`,
      [randomId('blk'), tenantId || null, indicator, reason || null, Date.now()]
    );
  }

  async function listBlocklist(limit = 50) {
    return many(`SELECT * FROM blocklist ORDER BY created_at DESC LIMIT ?`, [limit]);
  }

  async function claimFinding(key, until, now) {
    const result = await execute(
      `INSERT INTO finding_cooldowns (key, until) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET until = excluded.until WHERE finding_cooldowns.until <= ?
       RETURNING key`,
      [key, until, now]
    );
    return result.rows.length > 0;
  }

  async function getRateState(tenantId) {
    return one('SELECT * FROM tenant_rate_state WHERE tenant_id = ? LIMIT 1', [tenantId]);
  }

  async function saveRateState(state) {
    await execute(
      `INSERT INTO tenant_rate_state (tenant_id, sample_count, ewma, ewma_sq, history, last_sample_at, last_storm_at, last_prediction_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(tenant_id) DO UPDATE SET
         sample_count = excluded.sample_count, ewma = excluded.ewma, ewma_sq = excluded.ewma_sq,
         history = excluded.history, last_sample_at = excluded.last_sample_at,
         last_storm_at = excluded.last_storm_at, last_prediction_at = excluded.last_prediction_at`,
      [state.tenant_id, state.sample_count, state.ewma, state.ewma_sq, state.history, state.last_sample_at, state.last_storm_at, state.last_prediction_at]
    );
  }

  async function tenantsWithRecentAlerts(since, limit = 100) {
    return many(
      `SELECT a.tenant_id, t.name AS tenant_name, COUNT(*) AS recent
       FROM alerts a JOIN tenants t ON t.id = a.tenant_id
       WHERE a.ingested_at >= ?
       GROUP BY a.tenant_id ORDER BY recent DESC LIMIT ?`,
      [since, limit]
    );
  }

  async function addAudit({ actor = 'system', action, detail = null }) {
    await execute(
      `INSERT INTO audit_log (id, ts, actor, action, detail) VALUES (?, ?, ?, ?, ?)`,
      [randomId('audit'), Date.now(), actor, action, typeof detail === 'string' ? detail : JSON.stringify(detail ?? {})]
    );
  }

  async function listAudit(limit = 50) {
    return many(`SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?`, [limit]);
  }

  async function readDashboard({ sinceMinute, latencyLimit = 500 }) {
    const queries = [
      { key: 'alertsTotal', sql: `SELECT COUNT(*) AS n FROM alerts` },
      { key: 'alertsPending', sql: `SELECT COUNT(*) AS n FROM alerts WHERE status = 'received'` },
      { key: 'alertsFailed', sql: `SELECT COUNT(*) AS n FROM alerts WHERE status = 'failed'` },
      { key: 'alertsQuarantined', sql: `SELECT COUNT(*) AS n FROM alerts WHERE quarantined = 1` },
      { key: 'alertsLastMinute', sql: `SELECT COUNT(*) AS n FROM alerts WHERE ingested_at >= ?`, args: [sinceMinute] },
      { key: 'oldestPending', sql: `SELECT MIN(ingested_at) AS ts FROM alerts WHERE status = 'received'` },
      { key: 'incidents', sql: `SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN resolved_at IS NULL THEN 1 ELSE 0 END), 0) AS active, COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0) AS open, COALESCE(SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END), 0) AS acknowledged, COALESCE(SUM(slo_breached), 0) AS slo_breached, COALESCE(SUM(chronic), 0) AS chronic, COALESCE(SUM(suppressed_count), 0) AS suppressed FROM incidents` },
      { key: 'notifications', sql: `SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END), 0) AS sent, COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending, COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed FROM notifications` },
      { key: 'threats', sql: `SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0) AS open FROM threats` },
      { key: 'criticalLatencies', sql: `SELECT latency_ms, channel, created_at FROM notifications WHERE priority = 0 AND latency_ms IS NOT NULL ORDER BY created_at DESC LIMIT ?`, args: [latencyLimit] },
      { key: 'criticalSloBreaches', sql: `SELECT COUNT(*) AS n FROM incidents WHERE priority = 0 AND slo_breached = 1` },
      { key: 'tenants', sql: `SELECT a.tenant_id, t.name AS tenant_name, COUNT(*) AS alerts FROM alerts a JOIN tenants t ON t.id = a.tenant_id WHERE a.ingested_at >= ? GROUP BY a.tenant_id ORDER BY alerts DESC LIMIT 8`, args: [sinceMinute] },
      { key: 'recentIncidents', sql: `SELECT i.*, t.name AS tenant_name FROM incidents i JOIN tenants t ON t.id = i.tenant_id ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, i.priority ASC, i.last_seen DESC LIMIT 12` },
      { key: 'recentNotifications', sql: `SELECT n.*, t.name AS tenant_name, e.name AS engineer_name FROM notifications n LEFT JOIN tenants t ON t.id = n.tenant_id LEFT JOIN engineers e ON e.id = n.engineer_id ORDER BY n.created_at DESC LIMIT 12` },
      { key: 'recentThreats', sql: `SELECT th.*, t.name AS tenant_name FROM threats th LEFT JOIN tenants t ON t.id = th.tenant_id ORDER BY th.detected_at DESC LIMIT 8` },
      { key: 'notificationsLastMinute', sql: `SELECT COUNT(*) AS n FROM notifications WHERE created_at >= ?`, args: [sinceMinute] }
    ];
    const results = await batch(queries.map((query) => ({ sql: query.sql, args: query.args || [] })), 'read');
    const data = {};
    queries.forEach((query, index) => {
      data[query.key] = results[index]?.rows ? plainRows(results[index]) : [];
    });
    return data;
  }

  async function listRateStates(limit = 100) {
    return many(`SELECT * FROM tenant_rate_state ORDER BY last_sample_at DESC LIMIT ?`, [limit]);
  }

  async function resetDemoData() {
    const tables = [
      'incident_events',
      'notifications',
      'threats',
      'blocklist',
      'tenant_rate_state',
      'finding_cooldowns',
      'audit_log',
      'alerts',
      'incidents'
    ];
    await batch(tables.map((table) => ({ sql: `DELETE FROM ${table}` })));
    return true;
  }

  return {
    getTenantByApiKeyHash,
    getTenantById,
    listTenants,
    createTenant,
    createTenantsBulk,
    updateTenantFloodUntil,
    listEngineers,
    getEngineer,
    pickEngineerForTenant,
    pickSocEngineer,
    claimEngineerDigest,
    insertAlerts,
    getAlertsByIds,
    applyAlertGroups,
    claimIncidentNotification,
    incrementSuppressed,
    bumpAlertAttempts,
    countTenantAlertsSince,
    countRecentAlertsBySource,
    fetchPendingTenantIds,
    fetchPendingForTenant,
    alertStatsForTenant,
    insertNotification,
    markNotificationSent,
    markNotificationFailed,
    markNotificationDead,
    listPendingNotifications,
    notificationFeed,
    criticalLatencies,
    countEngineerNotificationsSince,
    listIncidents,
    getIncident,
    findActiveIncident,
    addIncidentEvent,
    listIncidentEvents,
    getIncidentAlerts,
    getIncidentNotifications,
    ackIncident,
    resolveIncident,
    markIncidentChronic,
    setSloBreached,
    recurrenceCount,
    listDigestCandidates,
    markIncidentsDigested,
    listEscalationCandidates,
    claimEscalation,
    listStaleActiveIncidents,
    insertThreat,
    listThreats,
    addBlocklist,
    listBlocklist,
    claimFinding,
    getRateState,
    saveRateState,
    tenantsWithRecentAlerts,
    addAudit,
    listAudit,
    readDashboard,
    listRateStates,
    resetDemoData
  };
}
