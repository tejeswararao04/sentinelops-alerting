const REFRESH_MS = 2000;
const $ = (id) => document.getElementById(id);

let refreshing = false;
let lastSnapshot = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function ago(timestamp) {
  if (!timestamp) return 'now';
  const seconds = Math.max(0, Math.round((Date.now() - Number(timestamp)) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  return `${Math.round(seconds / 3600)}h ago`;
}

function duration(ms) {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 60000) return `${Math.round(ms / 100) / 10}s`;
  return `${Math.round(ms / 6000) / 10}m`;
}

function showToast(message, bad = false, holdMs = 4200) {
  const toast = $('toast');
  toast.textContent = message;
  toast.classList.toggle('bad', bad);
  toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('show'), holdMs);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { 'content-type': 'application/json', ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function renderKpis(metrics) {
  $('kpi-rate').textContent = metrics.alertsPerMinute.toLocaleString();
  $('kpi-total').textContent = `${metrics.alertsTotal.toLocaleString()} total ingested`;
  $('kpi-queue').textContent = metrics.queueDepth.toLocaleString();
  $('kpi-queue-age').textContent = metrics.queueDepth > 0
    ? `oldest ${duration(metrics.oldestPendingAgeMs)}`
    : 'no backlog';
  $('kpi-incidents').textContent = metrics.incidentsOpen.toLocaleString();
  $('kpi-dedupe').textContent = `${metrics.dedupeRatioPct}% noise collapsed`;
  $('kpi-p95').textContent = metrics.criticalLatencyP95Ms === null ? '—' : duration(metrics.criticalLatencyP95Ms);
  $('kpi-slo').textContent = `${metrics.criticalSlaCompliancePct}% within ${metrics.criticalSlaTargetMs / 1000}s`;
  $('kpi-suppressed').textContent = metrics.suppressedNotifications.toLocaleString();
  $('kpi-reduction').textContent = `${metrics.floodReductionPct}% fewer pages`;
  $('kpi-threats').textContent = metrics.threatsOpen.toLocaleString();
  $('kpi-quarantine').textContent = `${metrics.quarantinedAlerts.toLocaleString()} quarantined`;
  $('incident-count').textContent = `${metrics.incidentsOpen.toLocaleString()} open`;
}

function renderIncidents(incidents) {
  const root = $('incidents');
  root.replaceChildren();
  if (!incidents.length) {
    root.append(el('div', 'empty', 'No active incidents. Send a critical probe to see the pipeline.'));
    return;
  }
  for (const incident of incidents) {
    const card = el('div', `incident ${incident.severity}`);
    const top = el('div', 'incident-top');
    const left = el('div', 'incident-title');
    left.append(el('span', `sev ${incident.severity}`, incident.severity));
    left.append(document.createTextNode(` ${incident.title}`));
    top.append(left);
    top.append(el('span', 'incident-meta', incident.status.toUpperCase()));
    card.append(top);
    const meta = el('div', 'incident-meta');
    meta.append(el('span', '', incident.tenant_name || incident.tenant_id));
    meta.append(el('span', '', `${Number(incident.alert_count).toLocaleString()} alerts coalesced`));
    meta.append(el('span', '', `last ${ago(incident.last_seen)}`));
    meta.append(el('span', '', `${incident.notification_count} notifications`));
    if (Number(incident.suppressed_count) > 0) meta.append(el('span', '', `${incident.suppressed_count} suppressed`));
    card.append(meta);
    const actions = el('div', 'incident-actions');
    if (incident.status === 'open') {
      const ack = el('button', 'mini-btn', 'Acknowledge');
      ack.dataset.action = 'ack';
      ack.dataset.id = incident.id;
      actions.append(ack);
    }
    if (incident.status !== 'resolved') {
      const resolve = el('button', 'mini-btn', 'Resolve');
      resolve.dataset.action = 'resolve';
      resolve.dataset.id = incident.id;
      actions.append(resolve);
    }
    card.append(actions);
    root.append(card);
  }
}

function renderNotifications(items) {
  const root = $('notifications');
  root.replaceChildren();
  $('notification-count').textContent = `${items.length}`;
  if (!items.length) {
    root.append(el('div', 'empty', 'No notifications yet.'));
    return;
  }
  for (const item of items) {
    const wrap = el('div', 'feed-item');
    wrap.append(el('div', 'feed-title', item.summary));
    const meta = el('div', 'feed-meta');
    const left = el('span');
    left.append(el('span', `badge ${item.status === 'sent' ? 'ok' : item.status === 'failed' ? 'bad' : ''}`, item.channel));
    left.append(document.createTextNode(` ${item.kind}`));
    meta.append(left);
    const right = el('span');
    right.textContent = item.latency_ms !== null ? `${duration(item.latency_ms)} · ${ago(item.created_at)}` : ago(item.created_at);
    meta.append(right);
    wrap.append(meta);
    root.append(wrap);
  }
}

function renderThreats(items) {
  const root = $('threats');
  root.replaceChildren();
  $('threat-count').textContent = `${items.length}`;
  if (!items.length) {
    root.append(el('div', 'empty', 'No threat findings yet.'));
    return;
  }
  for (const item of items) {
    const wrap = el('div', 'feed-item');
    wrap.append(el('div', 'feed-title', item.title));
    const desc = el('div', 'feed-meta');
    desc.append(el('span', '', String(item.description || '').slice(0, 160)));
    wrap.append(desc);
    const meta = el('div', 'feed-meta');
    meta.append(el('span', `badge ${item.severity === 'critical' ? 'bad' : ''}`, item.severity));
    meta.append(el('span', '', `${item.tenant_name || 'platform'} · ${ago(item.detected_at)}`));
    wrap.append(meta);
    root.append(wrap);
  }
}

function renderForecast(rows) {
  const root = $('forecast');
  root.replaceChildren();
  if (!rows.length) {
    root.append(el('div', 'empty', 'Forecast appears after a rate sample (about 30s of traffic).'));
    return;
  }
  for (const row of rows) {
    const line = el('div', 'forecast-row');
    line.append(el('div', 'tenant-name', row.tenantName));
    line.append(el('div', '', `${row.currentRatePerMin}/min`));
    line.append(el('div', '', `→ ${row.projectedRatePerMin}/min`));
    line.append(el('div', `risk ${row.risk}`, row.risk));
    root.append(line);
  }
}

function renderTenants(rows) {
  const root = $('tenants');
  root.replaceChildren();
  if (!rows.length) {
    root.append(el('div', 'empty', 'No tenant traffic in the last minute.'));
    return;
  }
  const max = Math.max(...rows.map((row) => Number(row.alerts)), 1);
  for (const row of rows) {
    const line = el('div', 'tenant-row');
    line.append(el('div', 'tenant-name', row.tenant_name || row.tenant_id));
    const bar = el('div', 'bar-track');
    const fill = el('div', 'bar-fill');
    fill.style.width = `${Math.max(4, Math.round((Number(row.alerts) / max) * 100))}%`;
    bar.append(fill);
    line.append(bar);
    line.append(el('div', '', `${Number(row.alerts).toLocaleString()}/min`));
    root.append(line);
  }
}

function renderStatus(ok, snapshot) {
  const chip = $('storage-chip');
  if (snapshot) chip.textContent = snapshot.metrics ? 'sqlite · turso ready' : 'connected';
  $('live-label').textContent = ok ? 'live' : 'offline';
  document.querySelector('.chip-live .dot')?.classList.toggle('offline', !ok);
  $('footer-status').textContent = ok
    ? `Updated ${new Date().toLocaleTimeString()} · Observer + Strategy · durable before ACK`
    : 'Dashboard polling failed — retrying';
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const snapshot = await api('/api/v1/dashboard/snapshot');
    lastSnapshot = snapshot;
    renderKpis(snapshot.metrics);
    renderIncidents(snapshot.incidents);
    renderNotifications(snapshot.notifications);
    renderThreats(snapshot.threats);
    renderForecast(snapshot.forecast);
    renderTenants(snapshot.tenants);
    renderStatus(true, snapshot);
  } catch (error) {
    renderStatus(false);
  } finally {
    refreshing = false;
  }
}

async function handleIncidentAction(event) {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const id = button.dataset.id;
  const action = button.dataset.action;
  button.disabled = true;
  try {
    await api(`/api/v1/incidents/${id}/${action}`, {
      method: 'POST',
      body: JSON.stringify({ by: 'ops-console', note: 'handled from dashboard' })
    });
    showToast(`Incident ${action === 'ack' ? 'acknowledged' : 'resolved'}.`);
    await refresh();
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
  }
}

async function simulate(profile, count) {
  const buttons = [...document.querySelectorAll('[data-profile]')];
  buttons.forEach((button) => { button.disabled = true; });
  try {
    const payload = { profile };
    if (count) payload.count = Number(count);
    const result = await api('/api/v1/demo/simulate', { method: 'POST', body: JSON.stringify(payload) });
    const latency = result.criticalDeliveries?.map((item) => item.latencyMs).filter((value) => value !== null);
    showToast(
      `Simulated ${result.accepted.toLocaleString()} alerts · ${result.notifications} notifications${latency?.length ? ` · critical p95 ${duration(latency[latency.length - 1])}` : ''}`
    );
    await refresh();
  } catch (error) {
    showToast(error.message, true);
  } finally {
    buttons.forEach((button) => { button.disabled = false; });
  }
}

document.addEventListener('click', (event) => {
  const sim = event.target.closest('[data-profile]');
  if (sim) {
    simulate(sim.dataset.profile, sim.dataset.count);
    return;
  }
  handleIncidentAction(event);
});

refresh();
setInterval(refresh, REFRESH_MS);
