import { hmacSha256 } from '../utils.js';

export class InAppStrategy {
  constructor() {
    this.channel = 'inapp';
  }

  async send({ notification, engineer }) {
    return {
      ok: true,
      target: engineer?.email || engineer?.name || notification.target || 'operations-inbox',
      memo: 'delivered to in-app operations inbox'
    };
  }
}

export class WebhookStrategy {
  constructor({ timeoutMs = 2500 } = {}) {
    this.channel = 'webhook';
    this.timeoutMs = timeoutMs;
  }

  async send({ tenant, notification, incident, engineer }) {
    if (!tenant?.webhook_url) throw new Error('tenant webhook is not configured');
    const body = JSON.stringify({
      event: notification.kind,
      notificationId: notification.id,
      tenant: { id: tenant.id, name: tenant.name },
      incident: incident
        ? {
            id: incident.id,
            title: incident.title,
            severity: incident.severity,
            status: incident.status,
            alertCount: incident.alert_count,
            firstSeen: incident.first_seen,
            lastSeen: incident.last_seen
          }
        : null,
      engineer: engineer ? { id: engineer.id, name: engineer.name, email: engineer.email } : null,
      summary: notification.summary,
      sentAt: new Date().toISOString()
    });
    const signature = hmacSha256(tenant.webhook_secret || tenant.id, body);
    const response = await fetch(tenant.webhook_url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-sentinel-event': notification.kind,
        'x-sentinel-signature': `sha256=${signature}`
      },
      body,
      signal: AbortSignal.timeout(this.timeoutMs)
    });
    if (!response.ok) throw new Error(`webhook returned HTTP ${response.status}`);
    return { ok: true, target: tenant.webhook_url, memo: 'signed webhook delivered' };
  }
}

export class StrategyRegistry {
  constructor(strategies = []) {
    this.strategies = new Map();
    for (const strategy of strategies) this.register(strategy);
  }

  register(strategy) {
    if (!strategy?.channel || typeof strategy.send !== 'function') {
      throw new TypeError('notification strategy must expose channel and send()');
    }
    this.strategies.set(strategy.channel, strategy);
    return this;
  }

  resolve(channel) {
    return this.strategies.get(channel) || this.strategies.get('inapp');
  }

  channels() {
    return [...this.strategies.keys()];
  }
}
