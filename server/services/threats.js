import { config } from '../config.js';
import { alertScanText } from '../core/validation.js';
import { jsonParse, nowMs, randomId } from '../utils.js';

const IOCS = [
  { indicator: '185.220.101.1', label: 'Known Tor exit node used in credential attacks' },
  { indicator: '45.155.205.233', label: 'Known command-and-control server (threat intel feed)' },
  { indicator: 'evil-c2.example', label: 'Known malicious domain' },
  { indicator: 'malware-cdn.example', label: 'Known malware distribution host' }
];

const INJECTION_PATTERNS = [
  { name: 'sql_injection', pattern: /(\bunion\s+(all\s+)?select\b)|(\bdrop\s+table\b)|(\bor\s+1=1\b)/i },
  { name: 'script_injection', pattern: /<\s*script\b|javascript\s*:|onerror\s*=/i },
  { name: 'command_injection', pattern: /(\bcmd\.exe\b|\/bin\/sh\b|;\s*curl\s|\$\([^)]*\))/i },
  { name: 'path_traversal', pattern: /(\.\.\/){2,}|(\/etc\/passwd)/i }
];

const AUTH_FAILURE = /(failed|failure|invalid|denied|unauthori[sz]ed|locked)[^.]{0,60}(login|logon|auth|password|credential|access)|(login|logon|auth|password|credential)[^.]{0,60}(failed|failure|invalid|denied|locked)/i;

function historyOf(value) {
  const parsed = jsonParse(value, []);
  return Array.isArray(parsed) ? parsed.map(Number).filter(Number.isFinite) : [];
}

function calculateSlope(values) {
  if (values.length < 2) return 0;
  const xMean = (values.length - 1) / 2;
  const yMean = values.reduce((sum, value) => sum + value, 0) / values.length;
  let numerator = 0;
  let denominator = 0;
  values.forEach((value, index) => {
    numerator += (index - xMean) * (value - yMean);
    denominator += (index - xMean) ** 2;
  });
  return denominator === 0 ? 0 : numerator / denominator;
}

function titleFor(finding, tenantName) {
  const scope = tenantName ? ` for ${tenantName}` : '';
  switch (finding) {
    case 'known_ioc':
      return `Known malicious indicator detected${scope}`;
    case 'malicious_payload':
      return `Malicious payload pattern observed in alert${scope}`;
    case 'brute_force':
      return `Brute-force pattern detected${scope}`;
    case 'api_abuse':
      return 'API key abuse / unauthorized access attempts';
    case 'alert_storm':
      return `Alert storm detected${scope}`;
    case 'predicted_storm':
      return `Predicted alert storm${scope}`;
    case 'recurring_incident':
      return `Recurring incident detected${scope}`;
    default:
      return `Security finding${scope}`;
  }
}

function actionsFor(finding) {
  switch (finding) {
    case 'known_ioc':
      return ['blocklist', 'quarantine', 'notify_soc'];
    case 'malicious_payload':
      return ['quarantine', 'audit', 'notify_soc'];
    case 'brute_force':
      return ['blocklist', 'rate_limit_source', 'notify_soc'];
    case 'api_abuse':
      return ['rate_limit_source', 'notify_soc'];
    case 'alert_storm':
      return ['flood_mode', 'protect_oncall', 'notify_soc'];
    case 'predicted_storm':
      return ['prewarm_incident_channel', 'notify_soc'];
    case 'recurring_incident':
      return ['create_problem_ticket', 'attach_runbook', 'permanent_fix_review'];
    default:
      return ['audit'];
  }
}

export function createThreatService({ repo, notifier, bus, config }) {
  async function raiseFinding({ tenant = null, finding, severity, evidence = {}, cooldownKey = null, cooldownMs = config.threat.cooldownMs, notify = true }) {
    const now = nowMs();
    const tenantName = tenant?.name || null;
    const key = cooldownKey || `finding:${tenant?.id || 'platform'}:${finding}`;
    const claimed = await repo.claimFinding(key, now + cooldownMs, now);
    if (!claimed) return null;
    const threat = {
      id: randomId('thr'),
      tenant_id: tenant?.id || null,
      type: finding,
      severity,
      title: titleFor(finding, tenantName),
      description: describe(finding, tenantName, evidence),
      evidence,
      actions: actionsFor(finding),
      detected_at: now,
      cooldown_key: key
    };
    await repo.insertThreat(threat);
    if (threat.actions.includes('blocklist') && evidence.indicator) {
      await repo.addBlocklist({ tenantId: tenant?.id || null, indicator: evidence.indicator, reason: threat.title });
    }
    if (threat.actions.includes('flood_mode') && tenant) {
      await repo.updateTenantFloodUntil(tenant.id, now + config.threat.floodModeMs);
    }
    if (notify) await notifier.notifySecurity({ tenant, threat });
    await bus.publish('threat.detected', { threat, tenantId: tenant?.id || null });
    return threat;
  }

  function describe(finding, tenantName, evidence) {
    const scope = tenantName ? `Tenant ${tenantName}.` : 'Platform level.';
    switch (finding) {
      case 'known_ioc':
        return `${scope} Alert content matched threat intelligence indicator ${evidence.indicator}. The alert was quarantined from on-call routing and the indicator was blocklisted.`;
      case 'malicious_payload':
        return `${scope} Alert content matched ${evidence.pattern} signatures. The payload was quarantined for security review instead of paging on-call.`;
      case 'brute_force':
        return `${scope} ${evidence.attempts} authentication failures from ${evidence.source} in the last window. Source was blocklisted and the SOC was notified.`;
      case 'api_abuse':
        return `Repeated invalid API key attempts (${evidence.attempts}) from ${evidence.ip}. The source was temporarily blocked and the SOC was notified.`;
      case 'alert_storm':
        return `${scope} Ingest rate reached ${evidence.ratePerMin}/min against a baseline of ${evidence.baseline}/min. Flood mode was enabled so dedupe and digests absorb the burst while critical paging continues.`;
      case 'predicted_storm':
        return `${scope} Alert rate is trending up (${evidence.currentRatePerMin}/min → projected ${evidence.projectedRatePerMin}/min in ${evidence.horizonMinutes} minutes). Pre-warming incident channels and notifying the SOC before the spike.`;
      case 'recurring_incident':
        return `${scope} Fingerprint ${evidence.fingerprint} has recurred ${evidence.priorOccurrences} times in ${evidence.windowDays} days. A problem ticket and permanent-fix review were recommended.`;
      default:
        return `${scope} Security finding detected.`;
    }
  }

  async function scanBatch(tenant, alerts) {
    const quarantineIndexes = new Set();
    const findings = [];
    const authSources = new Map();
    for (let index = 0; index < alerts.length; index += 1) {
      const alert = alerts[index];
      const text = alertScanText(alert);
      const lower = text.toLowerCase();
      let quarantined = false;
      const ioc = IOCS.find((entry) => lower.includes(entry.indicator.toLowerCase()));
      if (ioc) {
        quarantined = true;
        findings.push({
          finding: 'known_ioc',
          severity: 'critical',
          evidence: { indicator: ioc.indicator, intel: ioc.label, alertId: alert.id, source: alert.source },
          cooldownKey: `ioc:${tenant.id}:${ioc.indicator}`,
          cooldownMs: 86400000
        });
      }
      for (const injection of INJECTION_PATTERNS) {
        if (injection.pattern.test(text)) {
          quarantined = true;
          findings.push({
            finding: 'malicious_payload',
            severity: 'high',
            evidence: { pattern: injection.name, sample: text.slice(0, 160), alertId: alert.id },
            cooldownKey: `payload:${tenant.id}:${injection.name}`,
            cooldownMs: 3600000
          });
          break;
        }
      }
      if (!quarantined && AUTH_FAILURE.test(text)) {
        const source = alert.labels?.src_ip || alert.labels?.ip || alert.source;
        authSources.set(source, (authSources.get(source) || 0) + 1);
      }
      if (quarantined) quarantineIndexes.add(index);
    }
    for (const [source, count] of authSources) {
      if (count < 3) continue;
      const recent = await repo.countRecentAlertsBySource(tenant.id, source, nowMs() - config.threat.bruteForceWindowMs);
      if (count + recent >= config.threat.bruteForceThreshold) {
        findings.push({
          finding: 'brute_force',
          severity: 'high',
          evidence: { source, attempts: count + recent, windowMs: config.threat.bruteForceWindowMs },
          cooldownKey: `brute:${tenant.id}:${source}`,
          cooldownMs: 600000
        });
      }
    }
    const raised = [];
    for (const item of findings) {
      const threat = await raiseFinding({
        tenant,
        finding: item.finding,
        severity: item.severity,
        evidence: item.evidence,
        cooldownKey: item.cooldownKey,
        cooldownMs: item.cooldownMs
      });
      if (threat) raised.push(threat);
    }
    return { quarantineIndexes, threats: raised };
  }

  async function sampleRates(now = nowMs()) {
    const activeTenants = await repo.tenantsWithRecentAlerts(now - 60000, 100);
    let created = 0;
    for (const entry of activeTenants) {
      const state = (await repo.getRateState(entry.tenant_id)) || {
        tenant_id: entry.tenant_id,
        sample_count: 0,
        ewma: 0,
        ewma_sq: 0,
        history: '[]',
        last_sample_at: 0,
        last_storm_at: 0,
        last_prediction_at: 0
      };
      if (now - Number(state.last_sample_at) < config.threat.sampleIntervalMs) continue;
      const rate = Number(entry.recent);
      const previousEwma = Number(state.ewma);
      const previousSq = Number(state.ewma_sq);
      const alpha = 0.25;
      const ewma = Number(state.sample_count) === 0 ? rate : previousEwma * (1 - alpha) + rate * alpha;
      const ewmaSq = Number(state.sample_count) === 0 ? rate * rate : previousSq * (1 - alpha) + rate * rate * alpha;
      const variance = Math.max(0, ewmaSq - ewma * ewma);
      const std = Math.sqrt(variance);
      const history = [...historyOf(state.history), rate].slice(-8);
      const tenant = await repo.getTenantById(entry.tenant_id);
      const stormNow =
        rate >= config.threat.stormImmediateRatePerMin ||
        (Number(state.sample_count) >= 5 &&
          rate > config.threat.stormRatePerMin &&
          rate > previousEwma * config.threat.stormMultiplier &&
          rate > previousEwma + config.threat.stormZ * Math.max(std, 1));

      let lastStormAt = Number(state.last_storm_at);
      if (stormNow && tenant && now - lastStormAt > config.threat.stormCooldownMs) {
        lastStormAt = now;
        const threat = await raiseFinding({
          tenant,
          finding: 'alert_storm',
          severity: 'high',
          evidence: {
            ratePerMin: rate,
            baseline: Math.round(previousEwma),
            std: Math.round(std),
            sampleWindowMs: 60000
          },
          cooldownKey: `storm:${tenant.id}`,
          cooldownMs: config.threat.stormCooldownMs
        });
        if (threat) created += 1;
      }

      let lastPredictionAt = Number(state.last_prediction_at);
      if (!stormNow && tenant && history.length >= 3) {
        const slope = calculateSlope(history);
        const projected = Math.max(0, Math.round(rate + slope * 20));
        const baseline = Math.max(previousEwma, 1);
        if (
          slope > 0 &&
          projected > Math.max(300, baseline * 3) &&
          now - lastPredictionAt > config.threat.predictionCooldownMs
        ) {
          lastPredictionAt = now;
          const threat = await raiseFinding({
            tenant,
            finding: 'predicted_storm',
            severity: 'medium',
            evidence: {
              currentRatePerMin: rate,
              projectedRatePerMin: projected,
              slope: Math.round(slope * 100) / 100,
              horizonMinutes: 10
            },
            cooldownKey: `predict:${tenant.id}`,
            cooldownMs: config.threat.predictionCooldownMs
          });
          if (threat) created += 1;
        }
      }

      await repo.saveRateState({
        tenant_id: entry.tenant_id,
        sample_count: Number(state.sample_count) + 1,
        ewma,
        ewma_sq: ewmaSq,
        history: JSON.stringify(history),
        last_sample_at: now,
        last_storm_at: lastStormAt,
        last_prediction_at: lastPredictionAt
      });
    }
    return created;
  }

  async function checkRecurrence(incident) {
    if (!incident?.fingerprint || !incident?.tenant_id) return null;
    const since = nowMs() - config.threat.recurrenceWindowMs;
    const previous = await repo.recurrenceCount(incident.tenant_id, incident.fingerprint, since);
    if (previous < config.threat.recurrenceThreshold) return null;
    const tenant = await repo.getTenantById(incident.tenant_id);
    if (!tenant) return null;
    await repo.markIncidentChronic(incident.id);
    return raiseFinding({
      tenant,
      finding: 'recurring_incident',
      severity: 'medium',
      evidence: {
        fingerprint: incident.fingerprint,
        priorOccurrences: previous,
        windowDays: Math.round(config.threat.recurrenceWindowMs / 86400000),
        incidentId: incident.id,
        title: incident.title
      },
      cooldownKey: `recur:${incident.tenant_id}:${incident.fingerprint}`,
      cooldownMs: 86400000
    });
  }

  async function forecast(limit = 6) {
    const states = await repo.listRateStates(limit);
    const tenants = await repo.listTenants();
    const tenantMap = new Map(tenants.map((tenant) => [tenant.id, tenant]));
    return states.map((state) => {
      const history = historyOf(state.history);
      const current = history.length ? history[history.length - 1] : 0;
      const slope = calculateSlope(history.slice(-6));
      const projected = Math.max(0, Math.round(current + slope * 20));
      const baseline = Math.max(1, Number(state.ewma));
      return {
        tenantId: state.tenant_id,
        tenantName: tenantMap.get(state.tenant_id)?.name || state.tenant_id,
        currentRatePerMin: Math.round(current),
        baselineRatePerMin: Math.round(Number(state.ewma)),
        projectedRatePerMin: projected,
        trend: slope > 1 ? 'rising' : slope < -1 ? 'falling' : 'stable',
        risk: projected > Math.max(600, baseline * 4) ? 'high' : projected > 300 ? 'elevated' : 'normal',
        lastSampleAt: Number(state.last_sample_at),
        lastStormAt: Number(state.last_storm_at)
      };
    });
  }

  bus.on('security.api_abuse', async ({ ip, attempts }) => {
    await raiseFinding({
      tenant: null,
      finding: 'api_abuse',
      severity: 'medium',
      evidence: { ip, attempts },
      cooldownKey: `apiabuse:${ip}`,
      cooldownMs: 3600000
    });
  });

  return { scanBatch, sampleRates, forecast, checkRecurrence, raiseFinding };
}
