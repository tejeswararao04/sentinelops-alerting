import { Router } from 'express';
import { asyncHandler } from '../utils.js';
import { config } from '../config.js';

export function createIngestRouter() {
  const router = Router();
  const tenantGuard = (req, res, next) => req.services.auth.tenantMiddleware(req, res, next);

  router.post('/alerts', tenantGuard, asyncHandler(async (req, res) => {
    const payload = req.body?.alerts ?? req.body;
    const alerts = Array.isArray(payload) ? payload : [payload];
    if (alerts.length > config.limits.maxBatch) {
      return res.status(413).json({ error: `at most ${config.limits.maxBatch} alerts per request` });
    }
    const result = await req.services.ingestion.ingest(req.tenant, alerts);
    return res.status(202).json(result);
  }));

  router.post('/alerts/batch', tenantGuard, asyncHandler(async (req, res) => {
    const alerts = req.body?.alerts;
    if (!Array.isArray(alerts)) return res.status(422).json({ error: 'body must be { "alerts": [...] }' });
    if (!alerts.length) return res.status(422).json({ error: 'alerts must not be empty' });
    if (alerts.length > config.limits.maxBatch) {
      return res.status(413).json({ error: `at most ${config.limits.maxBatch} alerts per batch` });
    }
    const result = await req.services.ingestion.ingest(req.tenant, alerts);
    return res.status(202).json(result);
  }));

  return router;
}
