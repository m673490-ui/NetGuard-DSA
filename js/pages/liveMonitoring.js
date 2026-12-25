import { exportTrafficToCsv } from '../core/csv.js';
import { downloadBinaryFile, exportTrafficToPcap, parsePcapBuffer } from '../core/pcap.js';
import { DEFAULT_SIMULATION_CONFIGS } from '../core/simulator.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

function renderRttSparkline(history) {
  if (!Array.isArray(history) || history.length === 0) {
    return `<div class="inset-box text-xs text-subtle text-center" style="padding:24px">Waiting for first live RTT probe...</div>`;
  }
  const w = 520;
  const h = 92;
  const pad = 10;
  const vals = history.map((x) => x.rttMs);
  const maxVal = Math.max(10, ...vals);
  const minVal = 0;
  const stepX = history.length > 1 ? (w - pad * 2) / (history.length - 1) : 0;
  const pts = history.map((p, i) => {
    const x = history.length > 1 ? pad + i * stepX : w / 2;
    const y = h - pad - ((p.rttMs - minVal) / Math.max(1, maxVal - minVal)) * (h - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const areaPts = history.length > 1
    ? `${pad},${h - pad} ${pts.join(' ')} ${(pad + (history.length - 1) * stepX).toFixed(1)},${h - pad}`
    : `${pad},${h - pad} ${w - pad},${h - pad}`;

  return `
    <svg viewBox="0 0 ${w} ${h}" class="net-spark-svg" role="img" aria-label="Real-time server latency sparkline">
      <polygon points="${areaPts}" fill="rgba(14, 165, 233, 0.16)" />
      <polyline points="${pts.join(' ')}" fill="none" stroke="#0ea5e9" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
      ${history
        .map((p, i) => {
          const x = history.length > 1 ? pad + i * stepX : w / 2;
          const y = h - pad - ((p.rttMs - minVal) / Math.max(1, maxVal - minVal)) * (h - pad * 2);
          return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.6" fill="#0ea5e9"><title>${p.rttMs} ms</title></circle>`;
        })
        .join('')}
    </svg>`;
}

function renderCurrentNetworkTab() {
  const net = store.currentNetStats;
  const connLabel = net.effectiveType !== 'unknown' ? net.effectiveType.toUpperCase() : 'Browser Managed';
  const lastAt = net.lastProbeAt ? new Date(net.lastProbeAt).toLocaleTimeString() : 'Pending';
  const kbTotal = (net.totalResourceBytes / 1024).toFixed(1);

  return `
    <div class="stack">
      <div class="card flex-between">
        <div class="inline-row" style="align-items:flex-start;flex:1;min-width:220px">
          ${icon('radio', 'ng-icon text-emerald')}
          <div>
            <div class="text-sm font-semibold text-primary">Current Network Activity (Real Browser Telemetry)</div>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Measured directly from your active network link and this browser tab using <code>navigator.connection</code>, live server HTTP RTT probes, and <code>PerformanceResourceTiming</code>.
              Raw Layer-2 packet capture across other LAN devices requires OS drivers (SharpPcap/Npcap) in the C# <strong>NetGuard.PacketCapture</strong> desktop library.
            </p>
          </div>
        </div>
        <div class="toolbar-group">
          <button type="button" class="btn btn-primary" data-action="live-probe-now">
            ${icon('refresh', 'ng-icon ng-icon-sm')}
            <span>Probe Now</span>
          </button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Live Server RTT</div>
          <div class="kpi-value">${net.rttMs !== null ? `${net.rttMs} ms` : '--'}</div>
          <div class="kpi-sub">${net.probeOk ? `Avg ${net.avgRttMs ?? '--'} ms · Updated ${esc(lastAt)}` : 'Waiting for probe'}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Connection Profile</div>
          <div class="kpi-value" style="font-size:20px">${esc(connLabel)}</div>
          <div class="kpi-sub">${net.connectionType !== 'unknown' ? `Link: ${esc(net.connectionType)}` : 'Standard browser network'}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Est. Downlink</div>
          <div class="kpi-value">${net.downlinkMbps !== null ? `${net.downlinkMbps} Mb/s` : 'N/A'}</div>
          <div class="kpi-sub">${net.saveData ? 'Data Saver ON' : 'Reported by browser API'}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Observed Requests</div>
          <div class="kpi-value">${net.resources.length}</div>
          <div class="kpi-sub">${kbTotal} KB transferred in tab</div>
        </div>
        <div class="card kpi-card-last">
          <div class="kpi-label">RTT Range</div>
          <div class="kpi-value" style="font-size:20px">${net.minRttMs !== null ? `${net.minRttMs}-${net.maxRttMs} ms` : '--'}</div>
          <div class="kpi-sub">${net.probeCount} live probes completed</div>
        </div>
      </div>

      <div class="card stack-sm">
        <div class="flex-between">
          <h3 class="card-title">Real-Time Latency to NetGuard Server (Last ${net.rttHistory.length} Probes)</h3>
          <span class="font-mono text-11 text-subtle">Probing every 4s</span>
        </div>
        ${renderRttSparkline(net.rttHistory)}
      </div>

      <div class="card stack-sm">
        <div class="flex-between">
          <div class="inline-row" style="align-items:flex-start;flex:1;min-width:220px">
            ${icon('gauge', 'ng-icon text-sky')}
            <div>
              <div class="text-sm font-semibold text-primary">Current Network Throughput &amp; Speed Test</div>
              <p class="text-xs text-subtle" style="margin-top:2px">
                Executes real HTTP probes against <code>/api/network/speedtest</code> (256 KB download, 128 KB upload, 4 RTT samples) to measure real throughput, jitter, and loss.
              </p>
            </div>
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn" data-action="live-open-speedtest">
              <span>Full WiFi Speedometer</span>
            </button>
            <button type="button" class="btn btn-primary" data-action="live-run-speedtest" ${store.speedTest.running ? 'disabled' : ''}>
              ${icon('gauge', 'ng-icon ng-icon-sm')}
              <span>${store.speedTest.running ? 'Testing...' : 'Run Speed Test'}</span>
            </button>
          </div>
        </div>

        ${store.speedTest.error ? `<div class="alert-error" style="margin-bottom:0">${esc(store.speedTest.error)}</div>` : ''}

        <div class="speed-stat-grid">
          <div class="inset-box">
            <div class="kpi-label">Download</div>
            <div class="font-mono text-2xl font-bold text-sky tabular-nums" style="font-size:21px;margin-top:2px">${store.speedTest.downloadMbps !== null ? `${store.speedTest.downloadMbps}` : '--'}</div>
            <div class="text-11 font-mono text-subtle">Mbps</div>
          </div>
          <div class="inset-box">
            <div class="kpi-label">Upload</div>
            <div class="font-mono text-2xl font-bold text-emerald tabular-nums" style="font-size:21px;margin-top:2px">${store.speedTest.uploadMbps !== null ? `${store.speedTest.uploadMbps}` : '--'}</div>
            <div class="text-11 font-mono text-subtle">Mbps</div>
          </div>
          <div class="inset-box">
            <div class="kpi-label">Avg RTT</div>
            <div class="font-mono text-2xl font-bold text-primary tabular-nums" style="font-size:21px;margin-top:2px">${store.speedTest.avgRttMs !== null ? `${store.speedTest.avgRttMs}` : '--'}</div>
            <div class="text-11 font-mono text-subtle">ms</div>
          </div>
          <div class="inset-box">
            <div class="kpi-label">Jitter</div>
            <div class="font-mono text-2xl font-bold text-amber tabular-nums" style="font-size:21px;margin-top:2px">${store.speedTest.jitterMs !== null ? `${store.speedTest.jitterMs}` : '--'}</div>
            <div class="text-11 font-mono text-subtle">ms</div>
          </div>
          <div class="inset-box">
            <div class="kpi-label">Packet Loss</div>
            <div class="font-mono text-2xl font-bold tabular-nums ${store.speedTest.lossPct > 0 ? 'text-rose' : 'text-emerald'}" style="font-size:21px;margin-top:2px">${store.speedTest.lossPct !== null ? `${store.speedTest.lossPct}%` : '--'}</div>
            <div class="text-11 font-mono text-subtle">8 probes</div>
          </div>
        </div>

        ${
          store.speedTest.history && store.speedTest.history.length > 0
            ? `<div class="table-wrap">
                <table class="ng-table compact">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th class="text-right">Download</th>
                      <th class="text-right">Upload</th>
                      <th class="text-right">RTT</th>
                      <th class="text-right">Jitter</th>
                      <th class="text-right">Loss</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${store.speedTest.history
                      .map(
                        (h) => `
                      <tr>
                        <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(h.timestamp).toLocaleTimeString())}</td>
                        <td class="font-mono text-right text-sky">${h.downloadMbps} Mbps</td>
                        <td class="font-mono text-right text-emerald">${h.uploadMbps} Mbps</td>
                        <td class="font-mono text-right">${h.avgRttMs ?? '--'} ms</td>
                        <td class="font-mono text-right">${h.jitterMs} ms</td>
                        <td class="font-mono text-right ${h.lossPct > 0 ? 'text-rose' : 'text-emerald'}">${h.lossPct}%</td>
                      </tr>`
                      )
                      .join('')}
                  </tbody>
                </table>
              </div>`
            : ''
        }
      </div>

      <div class="card" style="padding:0;overflow:hidden">
        <div class="flex-between" style="padding:14px 16px;border-bottom:1px solid var(--border)">
          <h3 class="card-title">Recent Live HTTP/HTTPS Requests from This Browser</h3>
          <span class="font-mono text-11 text-subtle">${net.resources.length} entries</span>
        </div>
        <div class="table-wrap table-scroll-lg" style="max-height:420px">
          <table class="ng-table padded">
            <thead style="position:sticky;top:0;background:var(--bg-surface-muted);z-index:2">
              <tr>
                <th>Resource / Endpoint</th>
                <th>Type</th>
                <th>Protocol</th>
                <th class="text-right">Size</th>
                <th class="text-right">Duration</th>
              </tr>
            </thead>
            <tbody>
              ${
                net.resources.length === 0
                  ? `<tr><td colspan="5" class="text-center text-subtle" style="padding:24px">No resource entries recorded yet. Click Probe Now.</td></tr>`
                  : net.resources
                      .map(
                        (r) => `
                    <tr>
                      <td class="font-mono text-primary" title="${esc(r.fullUrl)}">${esc(r.name)}</td>
                      <td class="text-subtle">${esc(r.initiatorType)}</td>
                      <td class="font-mono text-sky">${esc(r.protocol || '-')}</td>
                      <td class="text-right font-mono text-muted tabular-nums">${r.transferSize > 0 ? `${r.transferSize.toLocaleString()} B` : 'cached'}</td>
                      <td class="text-right font-mono text-muted tabular-nums">${r.duration} ms</td>
                    </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

export function renderLiveMonitoringPage() {
  const {
    records,
    watchlist,
    simState,
    authModeSource,
    captureSaveNotice,
    liveFeedEnabled,
    spikeAlert,
    currentPps,
    currentNetStats,
    selectedSpikeScenario,
  } = store;
  const activeTab = store.ui.liveTab === 'network' ? 'network' : 'stream';

  const tabBar = `
    <div class="toolbar">
      <div class="seg-tabs" role="tablist" aria-label="Monitoring modes">
        <button type="button" role="tab" aria-selected="${activeTab === 'stream'}" class="seg-tab ${activeTab === 'stream' ? 'active' : ''}" data-action="live-tab" data-tab="stream">
          Live Traffic &amp; Spike Stream
        </button>
        <button type="button" role="tab" aria-selected="${activeTab === 'network'}" class="seg-tab ${activeTab === 'network' ? 'active' : ''}" data-action="live-tab" data-tab="network">
          Current Network (Browser Telemetry)
        </button>
      </div>
      <div class="live-metric-strip">
        <span class="live-metric-item">Rate: <strong>${currentPps} pkt/s</strong></span>
        <span class="live-metric-item">RTT: <strong>${currentNetStats.rttMs !== null ? `${currentNetStats.rttMs} ms` : '--'}</strong></span>
        <span class="live-metric-item">Queue: <strong>${records.length} pkts</strong></span>
      </div>
    </div>`;

  if (activeTab === 'network') {
    return `<div class="stack">${tabBar}${renderCurrentNetworkTab()}</div>`;
  }

  const search = store.ui.liveSearch || '';
  const protoFilter = store.ui.liveProtocol || 'ALL';
  const ipVerFilter = store.ui.liveIpVer || 'ALL';
  const watchlistOnly = Boolean(store.ui.liveWatchlistOnly);
  const mode = store.ui.liveStreamMode || 'Standard';
  const paused = store.ui.livePaused;
  const expandedId = store.ui.liveExpandedId;

  const watchlistIps = new Set(watchlist.map((w) => w.ip));
  const protocols = Array.from(new Set(records.map((r) => r.protocol))).sort();
  const q = search.trim().toLowerCase();

  const filtered = [...records]
    .reverse()
    .filter((r) => {
      if (protoFilter !== 'ALL' && r.protocol !== protoFilter) return false;
      if (ipVerFilter !== 'ALL' && r.ipVersion !== ipVerFilter) return false;
      if (watchlistOnly && !watchlistIps.has(r.sourceIp) && !watchlistIps.has(r.destinationIp)) return false;
      if (q) {
        return (
          r.sourceIp.toLowerCase().includes(q) ||
          r.destinationIp.toLowerCase().includes(q) ||
          r.protocol.toLowerCase().includes(q) ||
          String(r.destinationPort).includes(q) ||
          (r.label ?? '').toLowerCase().includes(q)
        );
      }
      return true;
    })
    .slice(0, 150);

  const chip = (label, active, action, value) => `
    <button
      type="button"
      class="quick-chip ${active ? 'active' : ''}"
      data-action="${action}"
      data-val="${esc(value)}"
    >${esc(label)}</button>`;

  return `
    <div class="stack">
      ${tabBar}

      <div class="card flex-between">
        <div class="inline-row" style="align-items:flex-start;flex:1;min-width:220px">
          ${icon('activity', `ng-icon ${spikeAlert ? 'text-rose' : liveFeedEnabled ? 'text-emerald' : 'text-amber'}`)}
          <div>
            <div class="text-sm font-semibold text-primary">Live Artificial Traffic Stream &amp; Class Demo Spike Generator</div>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Continuously emits live traffic across <strong>28 campus dual-stack devices</strong> for real-time presentation.
              Raw OS NIC capture (SharpPcap/Npcap) lives in C# <strong>NetGuard.PacketCapture</strong> for Windows Desktop.
            </p>
          </div>
        </div>
        <div class="toolbar-group">
          <select id="ng-live-spike-kind" class="select" style="width:auto" aria-label="Spike scenario">
            ${['SYN Flood', 'DDoS Spike', 'Port Scan', 'Abnormal Rate']
              .map((s) => `<option value="${esc(s)}" ${selectedSpikeScenario === s ? 'selected' : ''}>${esc(s)}</option>`)
              .join('')}
          </select>
          ${
            spikeAlert
              ? `<button type="button" class="btn btn-amber" data-action="live-calm-spike">${icon('check', 'ng-icon ng-icon-sm')}<span>Calm Spike</span></button>`
              : `<button type="button" class="btn btn-spike-trigger" data-action="live-trigger-spike">${icon('zap', 'ng-icon ng-icon-sm')}<span>Trigger Traffic Spike</span></button>`
          }
          <button type="button" class="btn" data-action="live-toggle-ambient">
            ${icon(liveFeedEnabled ? 'pause' : 'play', 'ng-icon ng-icon-sm')}
            <span>${liveFeedEnabled ? 'Pause Ambient' : 'Resume Ambient'}</span>
          </button>
          ${
            authModeSource !== 'sandbox'
              ? `<button type="button" class="btn" data-action="live-save-sql">
                  ${icon('database', 'ng-icon ng-icon-sm')}
                  <span>Save Snapshot to SQL</span>
                </button>`
              : ''
          }
          ${
            simState === 'running'
              ? `<button type="button" class="btn btn-amber" data-action="live-pause-sim">${icon('pause', 'ng-icon ng-icon-sm')}<span>Pause Burst</span></button>`
              : `<button type="button" class="btn btn-primary" data-action="live-gen-sim">${icon('play', 'ng-icon ng-icon-sm')}<span>Generate Normal Burst</span></button>`
          }
        </div>
      </div>

      ${captureSaveNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(captureSaveNotice)}</div>` : ''}
      ${store.pcapNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(store.pcapNotice)}</div>` : ''}

      <div class="card stack-sm">
        <div class="toolbar">
          <div class="input-icon-wrap" style="flex:1;min-width:200px">
            <span class="input-icon">${icon('search', 'ng-icon ng-icon-sm')}</span>
            <input
              id="ng-live-search"
              class="input"
              type="text"
              placeholder="Filter by IP, port, protocol, or label..."
              value="${esc(search)}"
            />
          </div>

          <div class="toolbar-group">
            <select id="ng-live-proto" class="select" style="width:auto">
              <option value="ALL" ${protoFilter === 'ALL' ? 'selected' : ''}>All Protocols</option>
              ${protocols.map((p) => `<option value="${esc(p)}" ${protoFilter === p ? 'selected' : ''}>${esc(p)}</option>`).join('')}
            </select>

            <select id="ng-live-ipver" class="select" style="width:auto">
              <option value="ALL" ${ipVerFilter === 'ALL' ? 'selected' : ''}>IPv4 + IPv6</option>
              <option value="4" ${String(ipVerFilter) === '4' ? 'selected' : ''}>IPv4 Only</option>
              <option value="6" ${String(ipVerFilter) === '6' ? 'selected' : ''}>IPv6 Only</option>
            </select>

            <div class="seg-tabs" style="padding:2px">
              ${['Compact', 'Standard', 'Detailed']
                .map(
                  (m) => `
                <button type="button" class="seg-tab ${mode === m ? 'active' : ''}" data-action="live-mode" data-mode="${m}">${m}</button>`
                )
                .join('')}
            </div>

            <button type="button" class="btn" data-action="live-freeze">${paused ? 'Resume View' : 'Freeze View'}</button>

            <button type="button" class="btn" data-action="live-export">
              ${icon('download', 'ng-icon ng-icon-sm')}
              <span>Export CSV</span>
            </button>

            <button type="button" class="btn" data-action="live-export-pcap">
              ${icon('download', 'ng-icon ng-icon-sm')}
              <span>Export PCAP</span>
            </button>

            <label class="btn" style="cursor:pointer">
              ${icon('upload', 'ng-icon ng-icon-sm')}
              <span>Import .pcap</span>
              <input id="ng-live-pcap-file" type="file" accept=".pcap" class="sr-only" />
            </label>
          </div>
        </div>

        <div class="quick-chips" role="group" aria-label="Quick packet filters">
          ${chip('All Traffic', protoFilter === 'ALL' && ipVerFilter === 'ALL' && !watchlistOnly, 'live-chip-reset', 'ALL')}
          ${chip('TCP', protoFilter === 'TCP', 'live-chip-proto', 'TCP')}
          ${chip('UDP', protoFilter === 'UDP', 'live-chip-proto', 'UDP')}
          ${chip('DNS', protoFilter === 'DNS', 'live-chip-proto', 'DNS')}
          ${chip('HTTPS', protoFilter === 'HTTPS', 'live-chip-proto', 'HTTPS')}
          ${chip('IPv6', String(ipVerFilter) === '6', 'live-chip-ipver', '6')}
          ${chip('Watchlist Only', watchlistOnly, 'live-chip-watch', 'TOGGLE')}
          <span class="text-xs font-mono text-subtle" style="margin-left:auto">${filtered.length} shown</span>
        </div>
      </div>

      <div class="card" style="padding:0;overflow:hidden">
        <div class="table-wrap table-scroll-lg" style="max-height:560px">
          <table class="ng-table padded ${mode === 'Compact' ? 'compact' : ''}">
            <thead style="position:sticky;top:0;background:var(--bg-surface-muted);z-index:2">
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto</th>
                <th>Size</th>
                ${mode !== 'Compact' ? '<th>Direction</th><th>Source Type</th>' : ''}
                ${mode === 'Detailed' ? '<th>Flags</th><th>Label</th>' : ''}
              </tr>
            </thead>
            <tbody>
              ${
                filtered.length === 0
                  ? `<tr><td colspan="9" class="text-center text-subtle" style="padding:28px">No packets match the current filters.</td></tr>`
                  : filtered
                      .map((r) => {
                        const isExp = expandedId === r.id;
                        const onWatch = watchlistIps.has(r.sourceIp) || watchlistIps.has(r.destinationIp);
                        const isAnom = r.label === 'Anomalous';
                        const colSpan = mode === 'Detailed' ? 9 : mode === 'Standard' ? 7 : 5;
                        return `
                          <tr class="clickable ${onWatch || isAnom ? 'watchlist-row' : ''}" data-action="live-expand" data-rec-id="${esc(r.id)}">
                            <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(r.timestamp).toLocaleTimeString())}</td>
                            <td class="font-mono text-primary whitespace-nowrap">${esc(r.sourceIp)}:${r.sourcePort}</td>
                            <td class="font-mono text-primary whitespace-nowrap">${esc(r.destinationIp)}:${r.destinationPort}</td>
                            <td class="font-mono font-semibold text-sky">${esc(r.protocol)}</td>
                            <td class="font-mono text-muted tabular-nums">${r.packetSize} B</td>
                            ${
                              mode !== 'Compact'
                                ? `<td class="text-subtle">${esc(r.direction)}</td><td class="font-mono text-subtle">${esc(r.sourceType)}</td>`
                                : ''
                            }
                            ${
                              mode === 'Detailed'
                                ? `<td class="font-mono text-subtle">${esc(
                                    Array.isArray(r.tcpFlags)
                                      ? r.tcpFlags.join(',') || '-'
                                      : Object.entries(r.tcpFlags || {})
                                          .filter(([, v]) => Boolean(v))
                                          .map(([k]) => k.toUpperCase())
                                          .join(',') || '-'
                                  )}</td><td class="${isAnom ? 'text-rose font-semibold' : 'text-subtle'}">${esc(r.label ?? '-')}</td>`
                                : ''
                            }
                          </tr>
                          ${
                            isExp
                              ? `
                            <tr class="expanded-row">
                              <td colspan="${colSpan}">
                                <div class="grid-4" style="gap:10px">
                                  <div><span class="text-subtle">Packet ID:</span> ${esc(r.id)}</div>
                                  <div><span class="text-subtle">IP Version:</span> IPv${esc(r.ipVersion)}</div>
                                  <div><span class="text-subtle">VLAN ID:</span> ${esc(r.vlanId ?? 'None')}</div>
                                  <div><span class="text-subtle">Payload Policy:</span> Metadata Only (no raw capture)</div>
                                </div>
                              </td>
                            </tr>`
                              : ''
                          }`;
                      })
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

export function bindLiveMonitoringPage(root) {
  root.querySelectorAll('[data-action="live-tab"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.liveTab = btn.getAttribute('data-tab') || 'stream';
      if (store.ui.liveTab === 'network') void store.probeCurrentNetworkNow();
      store.notify();
    });
  });

  root.querySelector('[data-action="live-probe-now"]')?.addEventListener('click', () => {
    void store.probeCurrentNetworkNow();
  });

  root.querySelector('[data-action="live-run-speedtest"]')?.addEventListener('click', () => {
    void store.runCurrentNetworkSpeedTest();
  });

  root.querySelector('[data-action="live-open-speedtest"]')?.addEventListener('click', () => {
    store.setActivePage('speed-test');
  });

  const spikeSelect = root.querySelector('#ng-live-spike-kind');
  if (spikeSelect) {
    spikeSelect.addEventListener('change', () => {
      store.selectedSpikeScenario = spikeSelect.value;
    });
  }

  root.querySelector('[data-action="live-trigger-spike"]')?.addEventListener('click', () => {
    store.triggerTrafficSpike(store.selectedSpikeScenario || 'SYN Flood');
  });

  root.querySelector('[data-action="live-calm-spike"]')?.addEventListener('click', () => {
    store.calmTrafficSpike();
  });

  root.querySelector('[data-action="live-toggle-ambient"]')?.addEventListener('click', () => {
    store.toggleLiveFeed();
  });

  const searchEl = root.querySelector('#ng-live-search');
  if (searchEl) {
    searchEl.addEventListener('input', () => {
      store.ui.liveSearch = searchEl.value;
      store.notify();
    });
  }

  const protoEl = root.querySelector('#ng-live-proto');
  if (protoEl) {
    protoEl.addEventListener('change', () => {
      store.ui.liveProtocol = protoEl.value;
      store.notify();
    });
  }

  const ipVerEl = root.querySelector('#ng-live-ipver');
  if (ipVerEl) {
    ipVerEl.addEventListener('change', () => {
      store.ui.liveIpVer = ipVerEl.value === 'ALL' ? 'ALL' : Number(ipVerEl.value);
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="live-chip-reset"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.liveProtocol = 'ALL';
      store.ui.liveIpVer = 'ALL';
      store.ui.liveWatchlistOnly = false;
      store.ui.liveSearch = '';
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="live-chip-proto"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const val = btn.getAttribute('data-val') || 'ALL';
      store.ui.liveProtocol = store.ui.liveProtocol === val ? 'ALL' : val;
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="live-chip-ipver"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const val = Number(btn.getAttribute('data-val')) || 'ALL';
      store.ui.liveIpVer = store.ui.liveIpVer === val ? 'ALL' : val;
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="live-chip-watch"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.liveWatchlistOnly = !store.ui.liveWatchlistOnly;
      store.notify();
    });
  });

  const saveSqlBtn = root.querySelector('[data-action="live-save-sql"]');
  if (saveSqlBtn) {
    saveSqlBtn.addEventListener('click', async () => {
      saveSqlBtn.disabled = true;
      const label = `Live Stream (${store.ui.liveProtocol}/${store.ui.liveIpVer})`;
      const res = await store.saveSnapshotToDatabase('LiveCapture', label, store.records.slice(-150));
      if (!res.ok) {
        store.captureSaveNotice = res.error ?? 'Could not save snapshot.';
      }
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="live-mode"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.liveStreamMode = btn.getAttribute('data-mode') || 'Standard';
      store.notify();
    });
  });

  const freezeBtn = root.querySelector('[data-action="live-freeze"]');
  if (freezeBtn) {
    freezeBtn.addEventListener('click', () => {
      store.ui.livePaused = !store.ui.livePaused;
      store.notify();
    });
  }

  const pauseSim = root.querySelector('[data-action="live-pause-sim"]');
  if (pauseSim) {
    pauseSim.addEventListener('click', () => store.pauseSimulation());
  }

  const genSim = root.querySelector('[data-action="live-gen-sim"]');
  if (genSim) {
    genSim.addEventListener('click', () => store.startSimulation(DEFAULT_SIMULATION_CONFIGS['Normal']));
  }

  const expBtn = root.querySelector('[data-action="live-export"]');
  if (expBtn) {
    expBtn.addEventListener('click', () => {
      downloadTextFile(exportTrafficToCsv(store.records), 'netguard-live-traffic.csv', 'text/csv;charset=utf-8;');
    });
  }

  root.querySelector('[data-action="live-export-pcap"]')?.addEventListener('click', () => {
    downloadBinaryFile(exportTrafficToPcap(store.records), 'netguard-live-traffic.pcap');
  });

  const pcapInput = root.querySelector('#ng-live-pcap-file');
  if (pcapInput) {
    pcapInput.addEventListener('change', async () => {
      const f = pcapInput.files?.[0];
      if (!f) return;
      try {
        const buf = await f.arrayBuffer();
        const res = parsePcapBuffer(buf);
        if (!res.ok) {
          store.pcapNotice = `PCAP import failed: ${res.error}`;
          store.notify();
          return;
        }
        store.ingestRecords(res.records, `PCAP:${f.name}`);
        store.pcapNotice = `Imported ${res.records.length} packet(s) from ${f.name}${res.skipped ? ` (${res.skipped} skipped)` : ''}.`;
        store.notify();
      } catch {
        store.pcapNotice = 'Could not read the selected .pcap file.';
        store.notify();
      }
    });
  }

  root.querySelectorAll('[data-action="live-expand"]').forEach((row) => {
    row.addEventListener('click', () => {
      const id = row.getAttribute('data-rec-id');
      store.ui.liveExpandedId = store.ui.liveExpandedId === id ? null : id;
      store.notify();
    });
  });
}
