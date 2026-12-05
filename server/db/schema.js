import { config } from '../config.js';
import { sha256 } from '../utils.js';

const DDL = [
  `CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    api_key_hash TEXT NOT NULL UNIQUE,
    api_key_prefix TEXT NOT NULL,
    webhook_url TEXT,
    webhook_secret TEXT,
    notification_channel TEXT NOT NULL DEFAULT 'inapp',
    severity_floor TEXT NOT NULL DEFAULT 'low',
    hard_limit_per_min INTEGER NOT NULL DEFAULT 600000,
    flood_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS engineers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT,
    role TEXT NOT NULL DEFAULT 'oncall',
    active INTEGER NOT NULL DEFAULT 1,
    last_digest_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS tenant_engineers (
    tenant_id TEXT NOT NULL,
    engineer_id TEXT NOT NULL,
    tier INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, engineer_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_tenant_engineers_tenant ON tenant_engineers(tenant_id, tier)`,
  `CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    priority INTEGER NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    labels TEXT NOT NULL,
    raw TEXT,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'received',
    incident_id TEXT,
    duplicate INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0,
    ingested_at INTEGER NOT NULL,
    processed_at INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_pending ON alerts(status, priority, ingested_at)`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_tenant_pending ON alerts(tenant_id, status, priority, ingested_at)`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_ingested ON alerts(ingested_at)`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id)`,
  `CREATE INDEX IF NOT EXISTS idx_alerts_tenant_source_time ON alerts(tenant_id, source, ingested_at)`,
  `CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    service TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    priority INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 0,
    notification_count INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    last_notified_at INTEGER NOT NULL DEFAULT 0,
    notified_priority INTEGER NOT NULL DEFAULT 99,
    acknowledged_at INTEGER,
    acknowledged_by TEXT,
    resolved_at INTEGER,
    escalation_count INTEGER NOT NULL DEFAULT 0,
    slo_breached INTEGER NOT NULL DEFAULT 0,
    chronic INTEGER NOT NULL DEFAULT 0,
    postmortem TEXT,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_active_key ON incidents(tenant_id, fingerprint) WHERE resolved_at IS NULL`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_tenant_status ON incidents(tenant_id, status, priority, last_seen)`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_active ON incidents(status, priority, last_seen)`,
  `CREATE INDEX IF NOT EXISTS idx_incidents_first_seen ON incidents(first_seen)`,
  `CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    incident_id TEXT,
    threat_id TEXT,
    engineer_id TEXT,
    kind TEXT NOT NULL,
    channel TEXT NOT NULL,
    target TEXT,
    summary TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    priority INTEGER NOT NULL DEFAULT 3,
    source_ingested_at INTEGER,
    created_at INTEGER NOT NULL,
    sent_at INTEGER,
    latency_ms INTEGER,
    next_attempt_at INTEGER NOT NULL,
    last_error TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_notifications_pending ON notifications(status, next_attempt_at)`,
  `CREATE INDEX IF NOT EXISTS idx_notifications_feed ON notifications(created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_notifications_incident ON notifications(incident_id)`,
  `CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT,
    actions TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    detected_at INTEGER NOT NULL,
    resolved_at INTEGER,
    cooldown_key TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_threats_feed ON threats(detected_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status, detected_at)`,
  `CREATE TABLE IF NOT EXISTS finding_cooldowns (
    key TEXT PRIMARY KEY,
    until INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS blocklist (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    indicator TEXT NOT NULL,
    reason TEXT,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_blocklist_indicator ON blocklist(indicator)`,
  `CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    detail TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC)`,
  `CREATE TABLE IF NOT EXISTS incident_events (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    tenant_id TEXT,
    ts INTEGER NOT NULL,
    type TEXT NOT NULL,
    actor TEXT,
    message TEXT NOT NULL,
    detail TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_incident_events_incident ON incident_events(incident_id, ts)`,
  `CREATE TABLE IF NOT EXISTS tenant_rate_state (
    tenant_id TEXT PRIMARY KEY,
    sample_count INTEGER NOT NULL DEFAULT 0,
    ewma REAL NOT NULL DEFAULT 0,
    ewma_sq REAL NOT NULL DEFAULT 0,
    history TEXT NOT NULL DEFAULT '[]',
    last_sample_at INTEGER NOT NULL DEFAULT 0,
    last_storm_at INTEGER NOT NULL DEFAULT 0,
    last_prediction_at INTEGER NOT NULL DEFAULT 0
  )`
];

const DEMO_TENANTS = [
  { id: 't_acme', name: 'Acme Corp', key: config.demoKeys.acme },
  { id: 't_globex', name: 'Globex Industries', key: config.demoKeys.globex },
  { id: 't_initech', name: 'Initech Cloud', key: config.demoKeys.initech }
];

const DEMO_ENGINEERS = [
  { id: 'eng_priya', name: 'Priya Raman', email: 'priya@sentinelops.dev', role: 'oncall' },
  { id: 'eng_arjun', name: 'Arjun Mehta', email: 'arjun@sentinelops.dev', role: 'secondary' },
  { id: 'eng_soc', name: 'SOC Analyst', email: 'soc@sentinelops.dev', role: 'soc' }
];

async function seedDemo(db) {
  if (!config.seedDemo) return;
  const now = Date.now();
  const statements = [];
  for (const tenant of DEMO_TENANTS) {
    statements.push({
      sql: `INSERT OR IGNORE INTO tenants
        (id, name, api_key_hash, api_key_prefix, webhook_url, webhook_secret, notification_channel, severity_floor, hard_limit_per_min, flood_until, created_at)
        VALUES (?, ?, ?, ?, NULL, NULL, 'inapp', 'low', ?, 0, ?)`,
      args: [tenant.id, tenant.name, sha256(tenant.key), tenant.key.slice(0, 8), config.limits.tenantHardLimitPerMin, now]
    });
  }
  for (const engineer of DEMO_ENGINEERS) {
    statements.push({
      sql: `INSERT OR IGNORE INTO engineers (id, name, email, role, active, last_digest_at, created_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)`,
      args: [engineer.id, engineer.name, engineer.email, engineer.role, now, now]
    });
  }
  for (const tenant of DEMO_TENANTS) {
    statements.push(
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_priya', 1)`, args: [tenant.id] },
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_arjun', 2)`, args: [tenant.id] },
      { sql: `INSERT OR IGNORE INTO tenant_engineers (tenant_id, engineer_id, tier) VALUES (?, 'eng_soc', 3)`, args: [tenant.id] }
    );
  }
  statements.push({
    sql: `INSERT INTO audit_log (id, ts, actor, action, detail) VALUES (?, ?, 'system', 'database.seeded', ?)`,
    args: [`audit_${now}_seed`, now, JSON.stringify({ tenants: DEMO_TENANTS.length, engineers: DEMO_ENGINEERS.length })]
  });
  await db.batch(statements, 'write');
}

export async function initDatabase(db) {
  if (config.db.url.startsWith('file:')) {
    await db.execute('PRAGMA journal_mode = WAL');
    await db.execute('PRAGMA synchronous = NORMAL');
    await db.execute('PRAGMA busy_timeout = 5000');
  }
  await db.batch(DDL.map((sql) => ({ sql })), 'write');
  await seedDemo(db);
  return { storage: config.isVercel && config.db.url.startsWith('file:') ? 'ephemeral-vercel-sqlite' : config.db.url.startsWith('file:') ? 'sqlite-file' : 'libsql-remote' };
}
