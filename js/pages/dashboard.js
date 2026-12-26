import {
  bindChartHover,
  renderAreaTrendChart,
  renderDonutChart,
  renderHorizontalBarList,
} from '../components/charts.js';
import { esc, icon } from '../dom.js';
import { store } from '../state.js';

const PRESETS = [
  'SOC Overview',
  'Threat Intelligence',
  'Network Operations',
  'Analytics & ML',
  'Custom Dashboard',
];

function computeDashboardStats() {
  const { records, alerts, devices, flows } = store;
  const totalBytes = records.reduce((s, r) => s + r.packetSize, 0);
  const activeAlerts = alerts.filter((a) => a.status !== 'Resolved' && a.status !== 'False Positive');
  const critCount = activeAlerts.filter((a) => a.severity === 'Critical').length;
  const highCount = activeAlerts.filter((a) => a.severity === 'High').length;
  const medCount = activeAlerts.filter((a) => a.severity === 'Medium').length;
  const lowCount = activeAlerts.filter((a) => a.severity === 'Low').length;
  const onlineDevices = devices.filter((d) => d.status === 'Online').length;
  const suspiciousDevices = devices.filter((d) => d.status === 'Suspicious').length;

  const bucketCount = 10;
  const step = Math.max(1, Math.ceil(records.length / bucketCount));
  const rateSeries = (store.liveRateHistory || []).map((pt) => ({
    label: pt.label,
    value: pt.value,
  }));
  const bwSeries = [];
  for (let i = 0; i < bucketCount; i++) {
    const slice = records.slice(i * step, (i + 1) * step);
    const inBytes = slice
      .filter((r) => r.direction === 'Inbound' || r.direction === 'Internal')
      .reduce((s, r) => s + r.packetSize, 0);
    const outBytes = slice
      .filter((r) => r.direction === 'Outbound')
      .reduce((s, r) => s + r.packetSize, 0);
    bwSeries.push({ label: `T-${bucketCount - i}`, value: inBytes, secondary: outBytes });
  }

  const protoMap = new Map();
  const srcCounts = new Map();
  for (const r of records) {
    protoMap.set(r.protocol, (protoMap.get(r.protocol) ?? 0) + 1);
    srcCounts.set(r.sourceIp, (srcCounts.get(r.sourceIp) ?? 0) + 1);
  }
  const palette = ['#0284c7', '#06b6d4', '#10b981', '#f59e0b', '#f43f5e', '#64748b'];
  const protoSlices = Array.from(protoMap.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([label, value], i) => ({ label, value, strokeHex: palette[i % palette.length] }));

  const attackMap = new Map();
  const engineHits = new Map();
  const suspIps = new Map();
  for (const a of alerts) {
    attackMap.set(a.scenario, (attackMap.get(a.scenario) ?? 0) + 1);
    suspIps.set(a.sourceIp, (suspIps.get(a.sourceIp) ?? 0) + a.priorityScore);
    for (const e of a.engines) {
      engineHits.set(e, (engineHits.get(e) ?? 0) + 1);
    }
  }

  return {
    totalBytes,
    activeAlertsCount: activeAlerts.length,
    critCount,
    highCount,
    medCount,
    lowCount,
    onlineDevices,
    suspiciousDevices,
    offlineDevices: devices.filter((d) => d.status === 'Offline').length,
    activeFlows: flows.filter((f) => f.state !== 'Closed').length,
    rateSeries,
    bwSeries,
    protoSlices,
    attackBars: Array.from(attackMap.entries()).map(([label, value]) => ({ label, value, tone: 'rose' })),
    suspIpBars: Array.from(suspIps.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([label, value]) => ({ label, value, tone: 'amber', subtext: 'prio' })),
    topIpBars: Array.from(srcCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([label, value]) => ({ label, value, tone: 'sky' })),
    engineBars: ['RuleEngine', 'ZScoreEngine', 'IsolationForest'].map((e) => ({
      label: e === 'ZScoreEngine' ? 'Z-Score Statistical' : e === 'IsolationForest' ? 'Isolation Forest ML' : 'Rule Engine',
      value: engineHits.get(e) ?? 0,
      tone: 'emerald',
    })),
  };
}

function renderWidgetBody(id, stats) {
  const { packetQueueStats, networkHealth, alerts, flows, records, simState, lastZScoreResult } = store;

  switch (id) {
    case 'packet-rate':
      return renderAreaTrendChart({
        data: stats.rateSeries,
        primaryLabel: 'Live pkt/s',
        unit: 'pkt/s',
        chartId: 'dash-rate',
      });
    case 'bandwidth':
      return renderAreaTrendChart({
        data: stats.bwSeries,
        primaryLabel: 'Inbound/Internal',
        secondaryLabel: 'Outbound',
        unit: 'B',
        chartId: 'dash-bw',
      });
    case 'suspicious-ips':
      return renderHorizontalBarList({ items: stats.suspIpBars });
    case 'critical-counter':
      return `
        <div class="grid-2-tight text-xs">
          <div class="sev-stat-cell">
            <span class="text-rose">Critical</span>
            <div class="sev-stat-val">${stats.critCount}</div>
          </div>
          <div class="sev-stat-cell">
            <span class="text-amber">High</span>
            <div class="sev-stat-val">${stats.highCount}</div>
          </div>
          <div>
            <span class="text-sky">Medium</span>
            <div class="sev-stat-val">${stats.medCount}</div>
          </div>
          <div>
            <span class="text-subtle">Low</span>
            <div class="sev-stat-val">${stats.lowCount}</div>
          </div>
        </div>`;
    case 'device-health':
      return `
        <div class="stack-sm">
          <div class="health-triad">
            <div>
              <div class="font-mono text-2xl font-bold text-emerald tabular-nums">${stats.onlineDevices}</div>
              <div class="text-11 text-subtle">Online</div>
            </div>
            <div>
              <div class="font-mono text-2xl font-bold text-amber tabular-nums">${stats.suspiciousDevices}</div>
              <div class="text-11 text-subtle">Suspicious</div>
            </div>
            <div>
              <div class="font-mono text-2xl font-bold text-rose tabular-nums">${stats.offlineDevices}</div>
              <div class="text-11 text-subtle">Offline</div>
            </div>
          </div>
          <p class="text-11 text-subtle">Availability factor: ${networkHealth.factors.deviceAvailability}%</p>
        </div>`;
    case 'protocol-dist':
      return renderDonutChart({
        slices: stats.protoSlices,
        centerLabel: 'Protocols',
        centerValue: stats.protoSlices.length,
      });
    case 'attack-dist':
      return stats.attackBars.length > 0
        ? renderHorizontalBarList({ items: stats.attackBars, unit: 'alerts' })
        : `<p class="text-xs text-subtle" style="padding:16px 0">No anomalies triggered yet. Run a Simulation Lab scenario to test layered engines.</p>`;
    case 'network-health':
      return `
        <div class="stack-sm">
          <div class="flex-between">
            <span class="font-mono text-3xl font-bold text-primary tabular-nums">${networkHealth.score}</span>
            <span class="text-xs font-semibold text-sky">${esc(networkHealth.category)}</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${Math.min(100, Math.max(0, networkHealth.score))}%"></div>
          </div>
          <p class="text-xs text-subtle">${esc(networkHealth.explanation)}</p>
        </div>`;
    case 'engine-perf':
      return renderHorizontalBarList({ items: stats.engineBars, unit: 'hits' });
    case 'recent-events':
      return alerts.length === 0
        ? `<p class="text-xs text-subtle" style="padding:16px 0">Queue clear. Seed baseline packets show normal dual-stack traffic.</p>`
        : `
          <div class="table-wrap">
            <table class="ng-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Scenario</th>
                  <th>Source IP</th>
                  <th>Engines</th>
                  <th class="text-right">Status</th>
                </tr>
              </thead>
              <tbody>
                ${alerts
                  .slice(0, 5)
                  .map((a) => {
                    const tone =
                      a.severity === 'Critical' ? 'text-rose' : a.severity === 'High' ? 'text-amber' : 'text-sky';
                    return `
                      <tr class="clickable" data-action="open-alert" data-alert-id="${esc(a.id)}">
                        <td class="font-mono ${tone}">${esc(a.severity)}</td>
                        <td class="font-semibold text-primary">${esc(a.scenario)}</td>
                        <td class="font-mono text-muted">${esc(a.sourceIp)}</td>
                        <td class="font-mono text-subtle">${esc(a.engines.join(', '))}</td>
                        <td class="text-right text-subtle">${esc(a.status)}</td>
                      </tr>`;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>`;
    case 'top-ips':
      return renderHorizontalBarList({ items: stats.topIpBars, unit: 'pkts' });
    case 'system-mem':
      return `
        <div>
          <div class="kv-row">
            <span class="text-subtle">Ring Buffer</span>
            <span class="text-primary">${packetQueueStats.size} / ${packetQueueStats.capacity}</span>
          </div>
          <div class="kv-row">
            <span class="text-subtle">Overwritten</span>
            <span class="text-primary">${packetQueueStats.overwritten}</span>
          </div>
          <div class="kv-row">
            <span class="text-subtle">Tracked Flows</span>
            <span class="text-primary">${flows.length} (${records.length} pkts)</span>
          </div>
          <div class="kv-row">
            <span class="text-subtle">Simulator</span>
            <span class="text-primary">${esc(simState)}</span>
          </div>
          <div class="kv-row">
            <span class="text-subtle">Latest Z-Score</span>
            <span class="text-primary">${lastZScoreResult.zScore} (${esc(lastZScoreResult.status)})</span>
          </div>
        </div>`;
    default:
      return '';
  }
}

export function renderDashboardPage() {
  const stats = computeDashboardStats();
  const {
    dashboardPreset,
    refreshIntervalSec,
    widgets,
    records,
    alerts,
    devices,
    networkHealth,
    liveFeedEnabled,
    spikeAlert,
    spikeAudioEnabled,
    selectedSpikeScenario,
    currentPps,
    totalBytesIngested,
    currentNetStats,
  } = store;
  const paused = store.ui.dashPaused;
  const customizeOpen = store.ui.dashCustomizeOpen;
  const visibleWidgets = [...widgets].filter((w) => w.visible).sort((a, b) => a.order - b.order);
  const allSorted = [...widgets].sort((a, b) => a.order - b.order);
  const isLive = liveFeedEnabled && !paused;
  const liveLabel = spikeAlert ? `SPIKE ACTIVE (${currentPps} pkt/s)` : isLive ? `LIVE STREAM (${currentPps} pkt/s)` : 'PAUSED';
  const dotCls = spikeAlert ? 'spike' : isLive ? '' : 'paused';
  const cumulativeMb = (Math.max(stats.totalBytes, totalBytesIngested || 0) / 1024).toFixed(1);

  const canSimulate = store.can('run_simulation');
  const dashRole = store.currentUser?.role || 'Viewer';
  const dashRoleKey = dashRole === 'Admin' ? 'admin' : dashRole === 'Analyst' ? 'analyst' : 'viewer';

  return `
    <div class="stack">
      <div class="live-control-bar ${spikeAlert ? 'is-spiking' : ''}">
        <div class="inline-row" style="gap:14px">
          <span class="live-pulse-status">
            <span class="live-pulse-dot ${dotCls}"></span>
            <span>${esc(liveLabel)}</span>
          </span>
          <span class="role-chip role-chip-${dashRoleKey}">
            ${icon(dashRole === 'Admin' ? 'shieldCheck' : dashRole === 'Analyst' ? 'shield' : 'eye', 'ng-icon ng-icon-xs')}
            <span>${esc(dashRole === 'Viewer' ? 'Viewer · Read-Only' : `${dashRole} Controls`)}</span>
          </span>
          <div class="live-metric-strip">
            <span class="live-metric-item">Current Net RTT: <strong>${currentNetStats.rttMs !== null ? `${currentNetStats.rttMs} ms` : '--'}</strong></span>
            <span class="live-metric-item">Requests: <strong>${currentNetStats.resources.length}</strong></span>
            <span class="live-metric-item">Fleet: <strong>${devices.length} devices</strong></span>
          </div>
        </div>
        <div class="toolbar-group">
          <select id="ng-dash-spike-kind" class="select" style="width:auto" aria-label="Traffic spike type" ${canSimulate ? '' : 'disabled'}>
            ${['SYN Flood', 'DDoS Spike', 'Port Scan', 'Abnormal Rate']
              .map((s) => `<option value="${esc(s)}" ${selectedSpikeScenario === s ? 'selected' : ''}>${esc(s)}</option>`)
              .join('')}
          </select>
          ${
            spikeAlert
              ? `<button type="button" class="btn btn-amber" data-action="dash-calm-spike" ${canSimulate ? '' : 'disabled'}>${icon('check', 'ng-icon ng-icon-sm')}<span>Calm Spike</span></button>`
              : `<button type="button" class="btn btn-spike-trigger" data-action="dash-trigger-spike" ${canSimulate ? '' : 'disabled title="Admin or Analyst account required to trigger simulated spikes"'}>${icon(canSimulate ? 'zap' : 'lock', 'ng-icon ng-icon-sm')}<span>${canSimulate ? 'Trigger Traffic Spike' : 'Spike (Admin Only)'}</span></button>`
          }
          <button type="button" class="btn" data-action="dash-audio" title="Toggle optional spike alert chime">
            ${icon('bell', 'ng-icon ng-icon-sm')}
            <span>${spikeAudioEnabled ? 'Sound: On' : 'Sound: Off'}</span>
          </button>
          <button type="button" class="btn" data-action="dash-open-net">
            ${icon('radio', 'ng-icon ng-icon-sm')}
            <span>Current Net</span>
          </button>
          <button type="button" class="btn btn-outline-sky" data-action="dash-open-speedtest">
            ${icon('gauge', 'ng-icon ng-icon-sm')}
            <span>Speed Test</span>
          </button>
        </div>
      </div>

      <div class="toolbar">
        <div class="seg-tabs">
          ${PRESETS.map(
            (p) => `
            <button
              type="button"
              class="seg-tab ${dashboardPreset === p ? 'active' : ''}"
              data-action="dash-preset"
              data-preset="${esc(p)}"
            >${esc(p)}</button>`
          ).join('')}
        </div>

        <div class="toolbar-group">
          <select id="ng-dash-refresh" class="select" style="width:auto" aria-label="Refresh rate">
            <option value="1" ${refreshIntervalSec === 1 ? 'selected' : ''}>Refresh: 1s</option>
            <option value="2" ${refreshIntervalSec === 2 ? 'selected' : ''}>Refresh: 2s</option>
            <option value="5" ${refreshIntervalSec === 5 ? 'selected' : ''}>Refresh: 5s</option>
          </select>

          <button type="button" class="btn" data-action="dash-pause">
            ${icon('refresh', 'ng-icon ng-icon-sm')}
            <span>${paused ? 'Resume' : 'Pause'}</span>
          </button>

          <button type="button" class="btn" data-action="dash-customize">
            ${icon('sliders', 'ng-icon ng-icon-sm')}
            <span>Customize Widgets</span>
          </button>
        </div>
      </div>

      ${
        customizeOpen
          ? `
        <div class="card">
          <h3 class="section-title" style="font-size:14px;margin-bottom:12px">Show/Hide &amp; Reorder Dashboard Widgets</h3>
          <div class="grid-3">
            ${allSorted
              .map(
                (w) => `
              <div class="widget-cust-item">
                <label class="checkbox-row">
                  <input type="checkbox" ${w.visible ? 'checked' : ''} data-action="widget-toggle" data-widget-id="${esc(w.id)}" />
                  <span>${esc(w.title)}</span>
                </label>
                <div class="inline-row-nowrap">
                  <button type="button" class="btn-ghost-icon" data-action="widget-move" data-widget-id="${esc(w.id)}" data-dir="-1" aria-label="Move ${esc(w.title)} up">
                    ${icon('arrowUp', 'ng-icon ng-icon-sm')}
                  </button>
                  <button type="button" class="btn-ghost-icon" data-action="widget-move" data-widget-id="${esc(w.id)}" data-dir="1" aria-label="Move ${esc(w.title)} down">
                    ${icon('arrowDown', 'ng-icon ng-icon-sm')}
                  </button>
                </div>
              </div>`
              )
              .join('')}
          </div>
        </div>`
          : ''
      }

      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Total Packets</div>
          <div class="kpi-value">${records.length.toLocaleString()}</div>
          <div class="kpi-sub">${cumulativeMb} KB cumulative · ${currentPps} pkt/s</div>
        </div>
        <div class="card">
          <div class="kpi-label">Active Flows</div>
          <div class="kpi-value">${stats.activeFlows}</div>
          <div class="kpi-sub">5-tuple bidirectional</div>
        </div>
        <div class="card">
          <div class="kpi-label">Active Alerts</div>
          <div class="kpi-value">${stats.activeAlertsCount}</div>
          <div class="kpi-sub">${stats.critCount} critical · ${alerts.length} total</div>
        </div>
        <div class="card">
          <div class="kpi-label">Devices Tracked</div>
          <div class="kpi-value">${devices.length}</div>
          <div class="kpi-sub">${stats.onlineDevices} online · ${stats.suspiciousDevices} suspicious</div>
        </div>
        <div class="card kpi-card-last">
          <div class="kpi-label">Network Health</div>
          <div class="kpi-value">${networkHealth.score}</div>
          <div class="kpi-sub">${esc(networkHealth.category)} posture</div>
        </div>
      </div>

      <div class="widgets-grid">
        ${visibleWidgets
          .map(
            (w) => `
          <div class="card ${w.span === 2 ? 'widget-span-2' : ''}">
            <div class="card-head">
              <h3 class="card-title">${esc(w.title)}</h3>
              <button type="button" class="btn-ghost-icon" data-action="widget-toggle" data-widget-id="${esc(w.id)}" title="Hide widget" aria-label="Hide ${esc(w.title)}">
                ${icon('eyeOff', 'ng-icon ng-icon-sm')}
              </button>
            </div>
            ${renderWidgetBody(w.id, stats)}
          </div>`
          )
          .join('')}
      </div>
    </div>
  `;
}

export function bindDashboardPage(root) {
  root.querySelectorAll('[data-action="dash-preset"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-preset');
      if (preset) store.applyDashboardPreset(preset);
    });
  });

  const refreshSelect = root.querySelector('#ng-dash-refresh');
  if (refreshSelect) {
    refreshSelect.addEventListener('change', () => {
      store.setRefreshInterval(Number(refreshSelect.value) || 2);
    });
  }

  const spikeSelect = root.querySelector('#ng-dash-spike-kind');
  if (spikeSelect) {
    spikeSelect.addEventListener('change', () => {
      store.selectedSpikeScenario = spikeSelect.value;
    });
  }

  root.querySelector('[data-action="dash-trigger-spike"]')?.addEventListener('click', () => {
    store.triggerTrafficSpike(store.selectedSpikeScenario || 'SYN Flood');
  });

  root.querySelector('[data-action="dash-calm-spike"]')?.addEventListener('click', () => {
    store.calmTrafficSpike();
  });

  root.querySelector('[data-action="dash-audio"]')?.addEventListener('click', () => {
    store.toggleSpikeAudio();
  });

  root.querySelector('[data-action="dash-open-net"]')?.addEventListener('click', () => {
    store.ui.liveTab = 'network';
    store.setActivePage('live-monitoring');
    void store.probeCurrentNetworkNow();
  });

  root.querySelector('[data-action="dash-open-speedtest"]')?.addEventListener('click', () => {
    store.setActivePage('speed-test');
  });

  const pauseBtn = root.querySelector('[data-action="dash-pause"]');
  if (pauseBtn) {
    pauseBtn.addEventListener('click', () => {
      store.ui.dashPaused = !store.ui.dashPaused;
      store.notify();
    });
  }

  const custBtn = root.querySelector('[data-action="dash-customize"]');
  if (custBtn) {
    custBtn.addEventListener('click', () => {
      store.ui.dashCustomizeOpen = !store.ui.dashCustomizeOpen;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="widget-toggle"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-widget-id');
      if (id) store.toggleWidgetVisibility(id);
    });
    if (el.tagName === 'BUTTON') {
      el.addEventListener('click', () => {
        const id = el.getAttribute('data-widget-id');
        if (id) store.toggleWidgetVisibility(id);
      });
    }
  });

  root.querySelectorAll('[data-action="widget-move"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-widget-id');
      const dir = Number(btn.getAttribute('data-dir')) || 0;
      if (id && dir) store.moveWidgetOrder(id, dir);
    });
  });

  root.querySelectorAll('[data-action="open-alert"]').forEach((row) => {
    row.addEventListener('click', () => {
      const id = row.getAttribute('data-alert-id');
      if (id) store.selectedAlertId = id;
      store.ui.alertsTab = 'alerts';
      store.setActivePage('alerts-center');
    });
  });

  bindChartHover(root);
}
