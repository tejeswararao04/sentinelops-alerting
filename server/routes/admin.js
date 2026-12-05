import { Router } from 'express';
import { asyncHandler, HttpError } from '../utils.js';
import { config } from '../config.js';

export function createAdminRouter() {
  const router = Router();
  const adminGuard = (req, res, next) => req.services.auth.adminMiddleware(req, res, next);

  router.get('/admin/tenants', adminGuard, asyncHandler(async (req, res) => {
    const tenants = await req.services.repo.listTenants();
    res.json({ tenants });
  }));

  router.post('/admin/tenants', adminGuard, asyncHandler(async (req, res) => {
    try {
      const result = await req.services.repo.createTenant({
        name: req.body?.name,
        webhookUrl: req.body?.webhookUrl,
        notificationChannel: req.body?.notificationChannel,
        severityFloor: req.body?.severityFloor,
        hardLimitPerMin: req.body?.hardLimitPerMin
      });
      res.status(201).json({
        tenant: { id: result.tenant.id, name: result.tenant.name, notification_channel: result.tenant.notification_channel },
        apiKey: result.apiKey,
        warning: 'Store this API key now; only its hash is kept.'
      });
    } catch (error) {
      throw new HttpError(400, error.message);
    }
  }));

  router.post('/admin/tenants/bulk', adminGuard, asyncHandler(async (req, res) => {
    const tenants = await req.services.repo.createTenantsBulk(req.body?.count, req.body?.prefix || 'load');
    res.status(201).json({ count: tenants.length, tenants });
  }));

  router.get('/admin/tenants/:id/stats', adminGuard, asyncHandler(async (req, res) => {
    const tenant = await req.services.repo.getTenantById(req.params.id);
    if (!tenant) return res.status(404).json({ error: 'tenant not found' });
    const stats = await req.services.repo.alertStatsForTenant(tenant.id, Date.now() - 60000);
    return res.json({
      tenant: { id: tenant.id, name: tenant.name, flood_until: tenant.flood_until },
      stats
    });
  }));

  router.get('/admin/audit', adminGuard, asyncHandler(async (req, res) => {
    const audit = await req.services.repo.listAudit(Math.min(200, Number(req.query.limit) || 50));
    res.json({ audit });
  }));

  router.get('/admin/blocklist', adminGuard, asyncHandler(async (req, res) => {
    const blocklist = await req.services.repo.listBlocklist(Math.min(200, Number(req.query.limit) || 50));
    res.json({ blocklist });
  }));

  router.post('/internal/drain', adminGuard, asyncHandler(async (req, res) => {
    const summary = await req.services.maintenance.run({
      budgetMs: Math.min(10000, Number(req.body?.budgetMs) || config.maintenance.drainBudgetMs),
      drain: true
    });
    res.json({ ok: true, summary, ranAt: Date.now() });
  }));

  return router;
}
