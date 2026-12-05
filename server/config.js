const toInt = (value, fallback) => {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
};

const toFloat = (value, fallback) => {
  const n = Number.parseFloat(value);
  return Number.isFinite(n) ? n : fallback;
};

export const SEVERITY_ORDER = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
export const PRIORITY = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3, info: 4 });
export const SEVERITY_ALIASES = Object.freeze({
  sev0: 'critical',
  sev1: 'critical',
  sev2: 'high',
  sev3: 'medium',
  sev4: 'low',
  sev5: 'info',
  page: 'critical',
  fatal: 'critical',
  error: 'high',
  warning: 'medium',
  warn: 'medium',
  notice: 'low',
  debug: 'info',
  informational: 'info'
});

export function normalizeSeverity(value) {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  if (SEVERITY_ORDER.includes(normalized)) return normalized;
  return SEVERITY_ALIASES[normalized] || null;
}

export function severityPriority(value) {
  const severity = normalizeSeverity(value);
  return severity === null ? PRIORITY.info : PRIORITY[severity];
}

export function prioritySeverity(priority) {
  return SEVERITY_ORDER[priority] || 'info';
}

const DEFAULT_DB_URL = 'file:data/sentinelops.db';

export const config = Object.freeze({
  version: '1.0.0',
  port: toInt(process.env.PORT, 4000),
  env: process.env.NODE_ENV || 'development',
  isVercel: Boolean(process.env.VERCEL),
  demoMode: process.env.DEMO_MODE !== 'false',
  seedDemo: process.env.SEED_DEMO !== 'false',
  adminToken: process.env.ADMIN_TOKEN || 'dev-admin-token',
  cronSecret: process.env.CRON_SECRET || '',
  db: Object.freeze({
    url: process.env.TURSO_DATABASE_URL || process.env.LIBSQL_URL || DEFAULT_DB_URL,
    authToken: process.env.TURSO_AUTH_TOKEN || undefined
  }),
  limits: Object.freeze({
    maxBatch: toInt(process.env.MAX_BATCH_SIZE, 1000),
    bodyLimit: process.env.BODY_LIMIT || '3mb',
    tenantHardLimitPerMin: toInt(process.env.INGEST_HARD_LIMIT_PER_MIN, 600000),
    invalidKeyThreshold: toInt(process.env.INVALID_KEY_THRESHOLD, 20),
    invalidKeyBlockMs: toInt(process.env.INVALID_KEY_BLOCK_MS, 60000),
    demoMaxAlerts: toInt(process.env.DEMO_MAX_ALERTS, 20000),
    demoCooldownMs: toInt(process.env.DEMO_COOLDOWN_MS, 8000)
  }),
  sla: Object.freeze({
    criticalDeliveryMs: toInt(process.env.CRITICAL_SLA_MS, 30000),
    escalationAfterMs: toInt(process.env.ESCALATION_AFTER_MS, 120000)
  }),
  notify: Object.freeze({
    updateCooldownMs: toInt(process.env.INCIDENT_UPDATE_COOLDOWN_MS, 120000),
    digestIntervalMs: toInt(process.env.DIGEST_INTERVAL_MS, 60000),
    highPriorityBudgetPerMin: toInt(process.env.HIGH_NOTIFY_BUDGET_PER_MIN, 6),
    maxAttempts: toInt(process.env.NOTIFY_MAX_ATTEMPTS, 5),
    retryBaseMs: toInt(process.env.NOTIFY_RETRY_BASE_MS, 5000),
    webhookTimeoutMs: toInt(process.env.WEBHOOK_TIMEOUT_MS, 2500)
  }),
  maintenance: Object.freeze({
    localIntervalMs: toInt(process.env.MAINTENANCE_INTERVAL_MS, 3000),
    localBudgetMs: toInt(process.env.MAINTENANCE_BUDGET_MS, 250),
    requestBudgetMs: toInt(process.env.REQUEST_MAINTENANCE_BUDGET_MS, 200),
    drainBudgetMs: toInt(process.env.DRAIN_BUDGET_MS, 3000)
  }),
  incident: Object.freeze({
    autoResolveAfterMs: toInt(process.env.AUTO_RESOLVE_AFTER_MS, 30 * 60 * 1000)
  }),
  threat: Object.freeze({
    bruteForceThreshold: toInt(process.env.BRUTE_FORCE_THRESHOLD, 20),
    bruteForceWindowMs: toInt(process.env.BRUTE_FORCE_WINDOW_MS, 60000),
    stormRatePerMin: toInt(process.env.STORM_RATE_PER_MIN, 120),
    stormImmediateRatePerMin: toInt(process.env.STORM_IMMEDIATE_RATE_PER_MIN, 5000),
    stormMultiplier: toFloat(process.env.STORM_MULTIPLIER, 6),
    stormZ: toFloat(process.env.STORM_Z, 4),
    sampleIntervalMs: toInt(process.env.RATE_SAMPLE_INTERVAL_MS, 30000),
    stormCooldownMs: toInt(process.env.STORM_COOLDOWN_MS, 600000),
    predictionCooldownMs: toInt(process.env.PREDICTION_COOLDOWN_MS, 900000),
    floodModeMs: toInt(process.env.FLOOD_MODE_MS, 900000),
    cooldownMs: toInt(process.env.THREAT_COOLDOWN_MS, 300000),
    recurrenceThreshold: toInt(process.env.RECURRENCE_THRESHOLD, 2),
    recurrenceWindowMs: toInt(process.env.RECURRENCE_WINDOW_MS, 7 * 24 * 60 * 60 * 1000)
  }),
  demoKeys: Object.freeze({
    acme: 'sk_demo_acme_4f8c1e2b',
    globex: 'sk_demo_globex_7a2d9c4e',
    initech: 'sk_demo_initech_9b3e5d1f'
  })
});
