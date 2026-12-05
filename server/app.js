import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';
import { getDb } from './db/client.js';
import { initDatabase } from './db/schema.js';
import { createRepository } from './db/repository.js';
import { EventBus } from './patterns/eventBus.js';
import { InAppStrategy, StrategyRegistry, WebhookStrategy } from './patterns/notificationStrategy.js';
import { createAuthService } from './core/auth.js';
import { createLiveCounters, registerObservers } from './core/observers.js';
import { createNotificationService } from './services/notifications.js';
import { createThreatService } from './services/threats.js';
import { createProcessor } from './services/processor.js';
import { createIngestionService } from './services/ingestion.js';
import { createMaintenanceService } from './services/maintenance.js';
import { createMetricsService } from './services/metrics.js';
import { createIngestRouter } from './routes/ingest.js';
import { createIncidentsRouter } from './routes/incidents.js';
import { createDashboardRouter } from './routes/dashboard.js';
import { createAdminRouter } from './routes/admin.js';
import { createDemoRouter } from './routes/demo.js';
import { HttpError } from './utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
let servicesPromise = null;

async function bootstrap() {
  const db = getDb();
  const storage = await initDatabase(db);
  const repo = createRepository(db);
  const bus = new EventBus();
  const counters = createLiveCounters();
  const auth = createAuthService({ repo, bus });
  const strategies = new StrategyRegistry([
    new InAppStrategy(),
    new WebhookStrategy({ timeoutMs: config.notify.webhookTimeoutMs })
  ]);
  const notifier = createNotificationService({ repo, strategies, bus, config });
  const threats = createThreatService({ repo, notifier, bus, config });
  const processor = createProcessor({ repo, bus, notifier, config });
  const ingestion = createIngestionService({ repo, threats, processor, bus, config });
  const maintenance = createMaintenanceService({ repo, processor, notifier, threats, bus, config });
  const metrics = createMetricsService({ repo, threats, counters, config });
  registerObservers({ bus, repo, counters });
  return {
    db,
    storage: storage.storage,
    repo,
    bus,
    counters,
    auth,
    strategies,
    notifier,
    threats,
    processor,
    ingestion,
    maintenance,
    metrics,
    config
  };
}

export function ensureServices() {
  if (!servicesPromise) servicesPromise = bootstrap();
  return servicesPromise;
}

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: config.limits.bodyLimit }));
  app.use('/api', (req, res, next) => {
    res.set('cache-control', 'no-store');
    next();
  });
  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.use((req, res, next) => {
    ensureServices()
      .then((services) => {
        req.services = services;
        next();
      })
      .catch(next);
  });

  const api = express.Router();

  api.get('/health', (req, res) => {
    const { services } = req;
    res.json({
      ok: true,
      version: config.version,
      storage: services.storage,
      vercel: config.isVercel,
      demoMode: config.demoMode,
      notificationChannels: services.strategies.channels(),
      designPatterns: ['observer', 'strategy'],
      uptimeMs: Date.now() - services.counters.startedAt,
      eventsPublished: services.bus.published,
      time: new Date().toISOString()
    });
  });

  api.use(createIngestRouter());
  api.use(createIncidentsRouter());
  api.use(createDashboardRouter());
  api.use(createAdminRouter());
  api.use(createDemoRouter());

  app.use('/api/v1', api);
  app.use('/api', (req, res) => {
    res.status(404).json({ error: 'not found' });
  });

  app.use((req, res) => {
    res.status(404).json({ error: 'not found' });
  });

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error instanceof HttpError) {
      const retryAfterMs = Number(error.details?.retryAfterMs || 0);
      if (retryAfterMs > 0) res.set('retry-after', String(Math.ceil(retryAfterMs / 1000)));
      return res.status(error.status).json({ error: error.message, details: error.details || undefined });
    }
    if (error?.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid JSON body' });
    if (error?.type === 'entity.too.large') return res.status(413).json({ error: 'request body too large' });
    console.error('[api] unhandled error:', error);
    return res.status(500).json({ error: 'internal server error' });
  });

  return app;
}
