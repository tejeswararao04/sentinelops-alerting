const REFRESH_MS = 2000;
const $ = (id) => document.getElementById(id);

let refreshing = false;
let drawerRefreshing = false;
let selectedIncidentId = null;
let walkthrough = readWalkthrough();
let cardClickGuardUntil = 0;

function readWalkthrough() {
  try {
    const raw = sessionStorage.getItem('sentinelops.walkthrough');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function saveWalkthrough(value) {
  walkthrough = value;
  try {
    if (value) sessionStorage.setItem('sentinelops.walkthrough', JSON.stringify(value));
    else sessionStorage.removeItem('sentinelops.walkthrough');
  } catch {
    walkthrough = value;
  }
}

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

function timeOf(timestamp) {
  return new Date(Number(timestamp)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function showToast(message, bad = false, holdMs = 4600) {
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
  $('kpi-queue-age').textContent = metrics.queueDepth > 0 ? `oldest ${duration(metrics.oldestPendingAgeMs)}` : 'no backlog';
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
    root.append(el('div', 'empty', 'No active incidents. Start the outage walkthrough to watch one incident end to end.'));
    return;
  }
  for (const incident of incidents) {
    const card = el('div', `incident clickable ${incident.severity}`);
    card.dataset.incidentId = incident.id;
    card.title = 'Open incident details and action timeline';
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
    actions.append(el('span', 'mini-btn', 'View timeline'));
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
  if (snapshot) {
    chip.textContent = snapshot.storage === 'ephemeral-vercel-sqlite'
      ? 'ephemeral /tmp'
      : snapshot.storage === 'libsql-remote'
        ? 'turso remote'
        : 'sqlite file';
  }
  $('live-label').textContent = ok ? 'live' : 'offline';
  document.querySelector('.chip-live .dot')?.classList.toggle('offline', !ok);
  $('footer-status').textContent = ok
    ? `Updated ${new Date().toLocaleTimeString()} · Observer + Strategy · durable before ACK`
    : 'Dashboard polling failed — retrying';
}

function timelineClass(type) {
  if (type === 'notification.sent' || type === 'incident.resolved') return 'good';
  if (type === 'notification.failed') return 'bad';
  if (type === 'notification.suppressed' || type === 'incident.escalated') return 'warn';
  return '';
}

function renderTimeline(events) {
  const root = $('drawer-activity');
  root.replaceChildren();
  $('drawer-activity-count').textContent = `${events.length} event${events.length === 1 ? '' : 's'}`;
  if (!events.length) {
    root.append(el('div', 'empty', 'No activity recorded yet.'));
    return;
  }
  for (const event of events) {
    const item = el('div', `timeline-item ${timelineClass(event.type)}`);
    item.append(el('div', 'timeline-msg', event.message));
    const meta = el('div', 'timeline-meta');
    meta.append(el('span', '', timeOf(event.ts)));
    meta.append(el('span', 'actor', event.actor || 'system'));
    meta.append(el('span', '', event.type));
    item.append(meta);
    root.append(item);
  }
  root.scrollTop = root.scrollHeight;
}

function renderDrawerNotifications(items) {
  const root = $('drawer-notifications');
  root.replaceChildren();
  if (!items.length) {
    root.append(el('div', 'empty', 'No notifications yet.'));
    return;
  }
  for (const item of items) {
    const wrap = el('div', 'feed-item');
    wrap.append(el('div', 'feed-title', `${item.kind} · ${item.channel} · ${item.status}`));
    const meta = el('div', 'feed-meta');
    meta.append(el('span', '', item.target || 'on-call'));
    meta.append(el('span', '', item.latency_ms !== null && item.latency_ms !== undefined ? `${duration(item.latency_ms)} · ${timeOf(item.created_at)}` : ago(item.created_at)));
    wrap.append(meta);
    root.append(wrap);
  }
}

function renderPostmortem(postmortem) {
  const wrap = $('drawer-postmortem-wrap');
  const root = $('drawer-postmortem');
  root.replaceChildren();
  if (!postmortem) {
    wrap.hidden = true;
    return;
  }
  wrap.hidden = false;
  const rows = [
    ['Resolved at', postmortem.resolvedAt ? timeOf(postmortem.resolvedAt) : '—'],
    ['Resolved by', postmortem.resolvedBy || 'system'],
    ['Duration', duration(postmortem.durationMs)],
    ['Alerts', Number(postmortem.alertCount || 0).toLocaleString()],
    ['Suppressed pages', Number(postmortem.suppressed || 0).toLocaleString()],
    ['Recurrence', postmortem.recurrencePrior || 0]
  ];
  for (const [label, value] of rows) {
    const row = el('div', 'postmortem-row');
    row.append(el('span', '', label));
    row.append(el('strong', '', value));
    root.append(row);
  }
  if (postmortem.note) {
    const row = el('div', 'postmortem-row');
    row.append(el('span', '', 'Note'));
    row.append(el('strong', '', postmortem.note));
    root.append(row);
  }
  if (Array.isArray(postmortem.recommendations) && postmortem.recommendations.length) {
    const title = el('div', 'postmortem-row');
    title.append(el('span', '', 'Prevention actions'));
    root.append(title);
    const list = el('ul');
    for (const recommendation of postmortem.recommendations) list.append(el('li', '', recommendation));
    root.append(list);
  }
}

function renderDrawer(data) {
  const incident = data.incident;
  if (!incident || incident.id !== selectedIncidentId) return;

  const sev = $('drawer-sev');
  sev.textContent = incident.severity;
  sev.className = `sev ${incident.severity}`;
  const badge = $('drawer-status');
  badge.textContent = incident.status;
  badge.className = `badge ${incident.status === 'resolved' ? 'ok' : incident.status === 'acknowledged' ? '' : 'bad'}`;
  $('drawer-title').textContent = incident.title;
  $('drawer-meta').textContent = `${incident.tenant_name || incident.tenant_id} · source ${incident.source} · ${incident.category} · first alert ${ago(incident.first_seen)} · last alert ${ago(incident.last_seen)}`;
  $('drawer-alerts').textContent = Number(incident.alert_count).toLocaleString();
  $('drawer-notifications-count').textContent = Number(incident.notification_count).toLocaleString();
  $('drawer-suppressed').textContent = Number(incident.suppressed_count).toLocaleString();
  $('drawer-status-text').textContent = incident.status;

  $('drawer-ack').hidden = incident.status !== 'open';
  $('drawer-resolve').hidden = Boolean(incident.resolved_at);
  $('drawer-action-hint').textContent = incident.resolved_at
    ? 'Resolved — review the postmortem and timeline below.'
    : incident.status === 'acknowledged'
      ? 'Acknowledged — paging stopped; new alerts still coalesce.'
      : 'Acknowledge stops paging; alerts still coalesce into this incident.';

  const isWalkthroughIncident = Boolean(walkthrough && walkthrough.incidentId === incident.id && !incident.resolved_at);
  $('walkthrough-panel').hidden = !isWalkthroughIncident;

  renderTimeline(data.activity || []);
  renderDrawerNotifications(data.notifications || []);
  renderPostmortem(incident.postmortem || null);
}

async function loadDrawer() {
  if (!selectedIncidentId || drawerRefreshing) return;
  drawerRefreshing = true;
  try {
    const data = await api(`/api/v1/incidents/${selectedIncidentId}`);
    if (selectedIncidentId === data.incident.id) renderDrawer(data);
  } catch (error) {
    showToast(`Could not load incident: ${error.message}`, true);
  } finally {
    drawerRefreshing = false;
  }
}

function openIncident(id) {
  selectedIncidentId = id;
  $('drawer-backdrop').hidden = false;
  $('incident-drawer').hidden = false;
  document.body.classList.add('drawer-open');
  loadDrawer();
}

function closeDrawer() {
  selectedIncidentId = null;
  $('drawer-backdrop').hidden = true;
  $('incident-drawer').hidden = true;
  document.body.classList.remove('drawer-open');
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const snapshot = await api('/api/v1/dashboard/snapshot');
    renderKpis(snapshot.metrics);
    renderIncidents(snapshot.incidents);
    renderNotifications(snapshot.notifications);
    renderThreats(snapshot.threats);
    renderForecast(snapshot.forecast);
    renderTenants(snapshot.tenants);
    renderStatus(true, snapshot);
    if (selectedIncidentId) await loadDrawer();
  } catch (error) {
    renderStatus(false);
  } finally {
    refreshing = false;
  }
}

async function incidentAction(id, action, button) {
  button.disabled = true;
  try {
    await api(`/api/v1/incidents/${id}/${action}`, {
      method: 'POST',
      body: JSON.stringify({
        by: 'ops-console',
        note: action === 'resolve' ? 'Resolved from walkthrough console' : 'Acknowledged from walkthrough console'
      })
    });
    showToast(action === 'ack'
      ? 'Acknowledged — paging stopped. Timeline updated; alerts still coalesce.'
      : 'Resolved — postmortem generated. Timeline updated.');
    if (selectedIncidentId === id) await loadDrawer();
    await refresh();
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
  }
}

async function startWalkthrough() {
  try {
    const data = await api('/api/v1/demo/walkthrough/start', { method: 'POST' });
    saveWalkthrough(data.walkthrough);
    cardClickGuardUntil = Date.now() + 1500;
    openIncident(data.walkthrough.incidentId);
    const latency = data.delivery?.latencyMs;
    showToast(`Outage incident opened for ${data.walkthrough.tenantName} — critical page delivered${latency !== undefined ? ` in ${duration(latency)}` : ''}. Add alerts from the drawer.`, false, 6500);
    await refresh();
  } catch (error) {
    showToast(error.message, true);
  }
}

async function walkAction(mode, count) {
  if (!walkthrough) {
    showToast('Start the outage walkthrough first.', true);
    return;
  }
  try {
    const path = mode === 'spike' ? '/api/v1/demo/walkthrough/spike' : '/api/v1/demo/walkthrough/burst';
    const body = { run: walkthrough.run, incidentId: walkthrough.incidentId };
    if (count) body.count = Number(count);
    const data = await api(path, { method: 'POST', body: JSON.stringify(body) });
    if (data.incident) selectedIncidentId = data.incident.id;
    await loadDrawer();
    await refresh();
    showToast(mode === 'spike'
      ? 'Critical spike sent — check the suppression event and notification cooldown in the timeline.'
      : `Added ${Number(data.added || 0).toLocaleString()} alerts — deduped into the same incident; no new paging.`);
  } catch (error) {
    showToast(error.message, true);
  }
}

async function resetDemo() {
  try {
    await api('/api/v1/demo/reset', { method: 'POST', body: '{}' });
    saveWalkthrough(null);
    closeDrawer();
    showToast('Demo data cleared — tenants and engineers kept. Start a fresh walkthrough.');
    await refresh();
  } catch (error) {
    showToast(error.message, true);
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
  if (event.target.closest('#drawer-close') || event.target.id === 'drawer-backdrop') {
    closeDrawer();
    return;
  }
  if (event.target.closest('[data-walkthrough="start"]')) {
    startWalkthrough();
    return;
  }
  if (event.target.closest('[data-demo="reset"]')) {
    resetDemo();
    return;
  }
  const walkButton = event.target.closest('[data-walk]');
  if (walkButton) {
    walkAction(walkButton.dataset.walk, walkButton.dataset.count);
    return;
  }
  const sim = event.target.closest('[data-profile]');
  if (sim) {
    simulate(sim.dataset.profile, sim.dataset.count);
    return;
  }
  const action = event.target.closest('button[data-action]');
  if (action) {
    incidentAction(action.dataset.id, action.dataset.action, action);
    return;
  }
  const card = event.target.closest('[data-incident-id]');
  if (card && Date.now() > cardClickGuardUntil && !event.target.closest('button')) openIncident(card.dataset.incidentId);
});

$('drawer-close')?.addEventListener('click', closeDrawer);
$('drawer-ack')?.addEventListener('click', (event) => {
  if (selectedIncidentId) incidentAction(selectedIncidentId, 'ack', event.currentTarget);
});
$('drawer-resolve')?.addEventListener('click', (event) => {
  if (selectedIncidentId) incidentAction(selectedIncidentId, 'resolve', event.currentTarget);
});

refresh();
setInterval(refresh, REFRESH_MS);
