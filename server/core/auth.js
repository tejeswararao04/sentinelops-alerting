import { HttpError, sha256, safeEqual } from '../utils.js';
import { config } from '../config.js';

function bearerToken(req) {
  const header = req.get?.('authorization') || req.headers?.authorization || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : '';
}

function clientIp(req) {
  const forwarded = String(req.headers?.['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || req.ip || req.socket?.remoteAddress || 'unknown';
}

export function createAuthService({ repo, bus }) {
  const failures = new Map();
  const blocked = new Map();

  function prune(now) {
    for (const [ip, entry] of failures) if (entry.resetAt <= now) failures.delete(ip);
    for (const [ip, until] of blocked) if (until <= now) blocked.delete(ip);
  }

  function assertNotBlocked(ip) {
    const until = blocked.get(ip);
    if (until && until > Date.now()) {
      throw new HttpError(429, 'too many invalid API keys from this address', { retryAfterMs: until - Date.now() });
    }
    if (until) blocked.delete(ip);
  }

  function recordInvalidKey(ip) {
    const now = Date.now();
    const entry = failures.get(ip);
    const next = entry && entry.resetAt > now ? { count: entry.count + 1, resetAt: entry.resetAt } : { count: 1, resetAt: now + 60000 };
    failures.set(ip, next);
    if (next.count === config.limits.invalidKeyThreshold) {
      blocked.set(ip, now + config.limits.invalidKeyBlockMs);
      bus.publish('security.api_abuse', { ip, attempts: next.count }).catch(() => {});
    }
    if (failures.size > 5000) prune(now);
  }

  function readApiKey(req) {
    const fromHeader = req.get?.('x-api-key') || req.headers?.['x-api-key'];
    if (fromHeader) return String(fromHeader).trim();
    return bearerToken(req);
  }

  async function requireTenant(req) {
    const ip = clientIp(req);
    assertNotBlocked(ip);
    const apiKey = readApiKey(req);
    if (!apiKey) {
      recordInvalidKey(ip);
      throw new HttpError(401, 'missing API key (send x-api-key)', { header: 'x-api-key' });
    }
    const tenant = await repo.getTenantByApiKeyHash(sha256(apiKey));
    if (!tenant) {
      recordInvalidKey(ip);
      throw new HttpError(401, 'invalid API key');
    }
    return tenant;
  }

  function requireAdmin(req) {
    const token = req.get?.('x-admin-token') || bearerToken(req);
    const adminValid = token && safeEqual(token, config.adminToken);
    const cronValid = Boolean(token && config.cronSecret && safeEqual(token, config.cronSecret));
    if (!adminValid && !cronValid) throw new HttpError(401, 'admin token required');
    return true;
  }

  function tenantMiddleware(req, res, next) {
    requireTenant(req).then((tenant) => {
      req.tenant = tenant;
      next();
    }).catch(next);
  }

  function adminMiddleware(req, res, next) {
    try {
      requireAdmin(req);
      next();
    } catch (error) {
      next(error);
    }
  }

  return { requireTenant, requireAdmin, tenantMiddleware, adminMiddleware, clientIp };
}
