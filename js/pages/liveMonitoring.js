import { exportTrafficToCsv } from '../core/csv.js';
import { DEFAULT_SIMULATION_CONFIGS } from '../core/simulator.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

export function renderLiveMonitoringPage() {
  const { records, watchlist, simState, authModeSource, captureSaveNotice } = store;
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
      <div class="card flex-between">
        <div class="inline-row" style="align-items:flex-start;flex:1;min-width:220px">
          ${icon('shieldAlert', 'ng-icon text-amber')}
          <div>
            <div class="text-sm font-semibold text-primary">Browser Live Monitoring: Simulated &amp; Imported Packet Stream</div>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Direct OS raw-socket packet capture (SharpPcap/Npcap) lives in the C# <strong>NetGuard.PacketCapture</strong> library.
              This console streams real ingested records and lets you archive snapshots straight to SQL.
            </p>
          </div>
        </div>
        <div class="toolbar-group">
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
              ? `<button type="button" class="btn btn-amber" data-action="live-pause-sim">${icon('pause', 'ng-icon ng-icon-sm')}<span>Pause Stream</span></button>`
              : `<button type="button" class="btn btn-primary" data-action="live-gen-sim">${icon('play', 'ng-icon ng-icon-sm')}<span>Generate Live Traffic</span></button>`
          }
        </div>
      </div>

      ${captureSaveNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(captureSaveNotice)}</div>` : ''}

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
              <option value="IPv4" ${ipVerFilter === 'IPv4' ? 'selected' : ''}>IPv4 Only</option>
              <option value="IPv6" ${ipVerFilter === 'IPv6' ? 'selected' : ''}>IPv6 Only</option>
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
          </div>
        </div>

        <div class="quick-chips" role="group" aria-label="Quick packet filters">
          ${chip('All Traffic', protoFilter === 'ALL' && ipVerFilter === 'ALL' && !watchlistOnly, 'live-chip-reset', 'ALL')}
          ${chip('TCP', protoFilter === 'TCP', 'live-chip-proto', 'TCP')}
          ${chip('UDP', protoFilter === 'UDP', 'live-chip-proto', 'UDP')}
          ${chip('DNS', protoFilter === 'DNS', 'live-chip-proto', 'DNS')}
          ${chip('HTTPS', protoFilter === 'HTTPS', 'live-chip-proto', 'HTTPS')}
          ${chip('IPv6', ipVerFilter === 'IPv6', 'live-chip-ipver', 'IPv6')}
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
                        const colSpan = mode === 'Detailed' ? 9 : mode === 'Standard' ? 7 : 5;
                        return `
                          <tr class="clickable ${onWatch ? 'watchlist-row' : ''}" data-action="live-expand" data-rec-id="${esc(r.id)}">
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
                                  )}</td><td class="text-subtle">${esc(r.label ?? '-')}</td>`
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
                                  <div><span class="text-subtle">IP Version:</span> ${esc(r.ipVersion)}</div>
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
      store.ui.liveIpVer = ipVerEl.value;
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
      const val = btn.getAttribute('data-val') || 'ALL';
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
    genSim.addEventListener('click', () => store.startSimulation(DEFAULT_SIMULATION_CONFIGS['Normal Traffic']));
  }

  const expBtn = root.querySelector('[data-action="live-export"]');
  if (expBtn) {
    expBtn.addEventListener('click', () => {
      downloadTextFile(exportTrafficToCsv(store.records), 'netguard-live-traffic.csv', 'text/csv;charset=utf-8;');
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
