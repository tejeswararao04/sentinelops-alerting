import { Router } from 'express';
import { asyncHandler } from '../utils.js';
import { config } from '../config.js';

export function createDashboardRouter() {
  const router = Router();

  router.get('/dashboard/snapshot', asyncHandler(async (req, res) => {
    await req.services.maintenance.run({
      budgetMs: config.maintenance.requestBudgetMs,
      drain: true
    });
    const snapshot = await req.services.metrics.snapshot();
    snapshot.storage = req.services.storage;
    res.set('cache-control', 'no-store');
    res.json(snapshot);
  }));

  router.get('/metrics', asyncHandler(async (req, res) => {
    const snapshot = await req.services.metrics.snapshot();
    snapshot.storage = req.services.storage;
    res.set('cache-control', 'no-store');
    res.json(snapshot);
  }));

  return router;
}
