import crypto from 'node:crypto';
import { PRIORITY, normalizeSeverity } from '../config.js';
import { fingerprintFor } from '../utils.js';

const CLIENT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$/;
const BLOCKED_LABEL_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const LIMITS = Object.freeze({
  title: 200,
  message: 4000,
  source: 120,
  service: 120,
  category: 80,
  labels: 20,
  labelValue: 200
});

function shortText(value, fallback, max) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const text = String(value).trim();
  if (!text) return fallback;
  if (text.length > max) return null;
  return text;
}

function normalizeLabels(input) {
  if (input === undefined || input === null) return { ok: true, labels: {} };
  if (typeof input !== 'object' || Array.isArray(input)) return { ok: false, reason: 'labels must be a JSON object' };
  const entries = Object.entries(input);
  if (entries.length > LIMITS.labels) return { ok: false, reason: `labels must contain at most ${LIMITS.labels} entries` };
  const labels = {};
  for (const [key, value] of entries) {
    if (BLOCKED_LABEL_KEYS.has(key)) return { ok: false, reason: `label key "${key}" is not allowed` };
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
      return { ok: false, reason: `label "${key}" must be a string, number, or boolean` };
    }
    const text = String(value).trim();
    if (text.length > LIMITS.labelValue) return { ok: false, reason: `label "${key}" exceeds ${LIMITS.labelValue} characters` };
    labels[key] = text;
  }
  return { ok: true, labels };
}

export function normalizeAlertPayload(input, tenant, options = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, reason: 'alert must be a JSON object' };
  }
  const title = shortText(input.title, typeof input.message === 'string' ? input.message.slice(0, LIMITS.title).trim() : '', LIMITS.title);
  if (title === null) return { ok: false, reason: `title exceeds ${LIMITS.title} characters` };
  if (!title) return { ok: false, reason: 'title is required' };
  const message = shortText(input.message, '', LIMITS.message);
  if (message === null) return { ok: false, reason: `message exceeds ${LIMITS.message} characters` };
  const source = shortText(input.source, 'unknown', LIMITS.source);
  if (source === null) return { ok: false, reason: `source exceeds ${LIMITS.source} characters` };
  const service = shortText(input.service, 'general', LIMITS.service);
  if (service === null) return { ok: false, reason: `service exceeds ${LIMITS.service} characters` };
  const category = shortText(input.category, 'generic', LIMITS.category);
  if (category === null) return { ok: false, reason: `category exceeds ${LIMITS.category} characters` };
  const severity = normalizeSeverity(input.severity);
  if (!severity) return { ok: false, reason: 'severity must be one of critical, high, medium, low, info (or common aliases)' };

  const labelResult = normalizeLabels(input.labels);
  if (!labelResult.ok) return labelResult;

  let clientId = null;
  if (input.id !== undefined && input.id !== null) {
    if (typeof input.id !== 'string' && typeof input.id !== 'number') return { ok: false, reason: 'id must be a string' };
    clientId = String(input.id);
    if (!CLIENT_ID_PATTERN.test(clientId)) return { ok: false, reason: 'id must be 1-120 characters of letters, digits, dot, underscore, colon, or dash' };
  }

  const ingestedAt = options.ingestedAt || Date.now();
  const id = `${tenant.id}:${clientId || crypto.randomUUID()}`;
  const alert = {
    id,
    tenantId: tenant.id,
    source,
    service,
    category,
    severity,
    priority: PRIORITY[severity],
    title,
    message,
    labels: labelResult.labels,
    labelsJson: JSON.stringify(labelResult.labels),
    rawJson: JSON.stringify(input),
    fingerprint: fingerprintFor(tenant.id, { source, service, category, title }),
    ingestedAt,
    clientId,
    quarantined: 0
  };
  return { ok: true, alert };
}

export function alertScanText(alert) {
  return [alert.title, alert.message, alert.source, alert.service, alert.category, JSON.stringify(alert.labels)].join(' ');
}
