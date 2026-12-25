import { esc, icon } from '../dom.js';
import { store } from '../state.js';

const WEIGHT_FIELDS = [
  ['trafficVolume', 'Traffic Volume'],
  ['networkCentrality', 'Network Centrality'],
  ['communicationFrequency', 'Comm Frequency'],
  ['deviceRole', 'Device Role'],
  ['adminCriticality', 'Admin Criticality'],
  ['historicalBehavior', 'Historical Behavior'],
];

export function renderDevicesIntelligencePage() {
  const { devices, networkHealth, importanceWeights, watchlist } = store;
  const search = store.ui.devSearch || '';
  const roleFilter = store.ui.devRoleFilter || 'ALL';
  const q = search.trim().toLowerCase();
  const filtered = devices.filter((d) => {
    if (roleFilter !== 'ALL' && d.category !== roleFilter) return false;
    return (
      !q ||
      d.ipAddress.toLowerCase().includes(q) ||
      d.hostname.toLowerCase().includes(q) ||
      d.category.toLowerCase().includes(q)
    );
  });
  const selected = devices.find((d) => d.ipAddress === store.ui.devSelectedIp) ?? filtered[0] ?? null;
  const newIp = store.ui.wlIp || '';
  const newClass = store.ui.wlClass || 'Suspicious';
  const newNotes = store.ui.wlNotes || '';

  return `
    <div class="stack">
      <div class="card card-lg">
        <div class="flex-between" style="margin-bottom:14px">
          <div>
            <h3 class="section-title">Network Health Score: ${networkHealth.score} / 100 (${esc(networkHealth.category)})</h3>
            <p class="text-xs text-subtle">${esc(networkHealth.explanation)}</p>
          </div>
        </div>
        <div class="grid-3" style="gap:10px">
          ${Object.entries(networkHealth.factors)
            .map(
              ([k, v]) => `
            <div class="inset-box">
              <div class="text-subtle">${esc(k.replace(/([A-Z])/g, ' $1'))}</div>
              <div class="font-mono text-sm font-semibold text-primary" style="margin-top:4px">${v}%</div>
            </div>`
            )
            .join('')}
        </div>
      </div>

      <div class="grid-12">
        <div class="col-lg-7 card">
          <div class="card-head" style="flex-wrap:wrap">
            <h3 class="card-title">Live Device Inventory (${filtered.length} / ${devices.length})</h3>
            <div class="input-icon-wrap" style="width:200px">
              ${icon('search', 'ng-icon ng-icon-sm input-icon')}
              <input id="ng-dev-search" class="input" type="text" placeholder="Search IP or host..." value="${esc(search)}" />
            </div>
          </div>
          <div class="quick-chips" style="margin-bottom:10px" role="group" aria-label="Filter devices by role">
            ${['ALL', 'Gateway', 'Firewall', 'Server', 'Workstation', 'IoT', 'Unknown']
              .map(
                (r) => `
              <button type="button" class="quick-chip ${roleFilter === r ? 'active' : ''}" data-action="dev-role-chip" data-role="${r}">
                ${r === 'ALL' ? 'All Roles' : esc(r)}
              </button>`
              )
              .join('')}
          </div>
          <div class="table-wrap table-scroll-lg">
            <table class="ng-table">
              <thead>
                <tr>
                  <th>Host / IP</th>
                  <th>Role</th>
                  <th class="text-right">Pkts</th>
                  <th class="text-right">Volume</th>
                  <th>Last Seen</th>
                  <th>Status</th>
                  <th class="text-right">Score</th>
                </tr>
              </thead>
              <tbody>
                ${filtered
                  .map((d) => {
                    const statusTone = d.status === 'Offline' ? 'text-rose' : d.status === 'Suspicious' ? 'text-amber' : 'text-emerald';
                    const pkts = (d.packetsSent || 0) + (d.packetsReceived || 0);
                    const volKb = ((d.bytesTransferred || 0) / 1024).toFixed(1);
                    const seen = d.lastSeen ? new Date(d.lastSeen).toLocaleTimeString([], { hour12: false }) : '--';
                    return `
                      <tr class="clickable ${selected?.ipAddress === d.ipAddress ? 'selected' : ''}" data-action="dev-select" data-ip="${esc(d.ipAddress)}">
                        <td>
                          <div class="font-semibold text-primary">${esc(d.hostname)}</div>
                          <div class="font-mono text-11 text-subtle">${esc(d.ipAddress)} (IPv${esc(d.ipVersion)})</div>
                        </td>
                        <td class="text-muted">${esc(d.category)}</td>
                        <td class="text-right font-mono text-primary tabular-nums">${pkts.toLocaleString()}</td>
                        <td class="text-right font-mono text-muted tabular-nums whitespace-nowrap">${volKb} KB</td>
                        <td class="font-mono text-11 text-subtle whitespace-nowrap">${esc(seen)}</td>
                        <td class="font-mono ${statusTone}">${esc(d.status)}</td>
                        <td class="text-right font-mono font-semibold text-sky tabular-nums">${d.importance.totalScore}</td>
                      </tr>`;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="col-lg-5 stack-sm">
          ${
            selected
              ? `
            <div class="card card-lg stack-sm">
              <div class="flex-between">
                <div>
                  <div class="font-mono text-xs text-sky">${esc(selected.ipAddress)}</div>
                  <h3 class="section-title">${esc(selected.hostname)}</h3>
                </div>
                <span class="font-mono text-2xl font-bold text-primary">${selected.importance.totalScore}</span>
              </div>

              <div class="grid-2-tight">
                <div class="field">
                  <label class="field-label">Manual Hostname</label>
                  <input id="ng-dev-host" class="input" type="text" value="${esc(selected.hostname)}" data-ip="${esc(selected.ipAddress)}" />
                </div>
                <div class="field">
                  <label class="field-label">Role Override</label>
                  <select id="ng-dev-role" class="select" data-ip="${esc(selected.ipAddress)}">
                    ${['Gateway', 'Server', 'Workstation', 'IoT', 'Firewall', 'Unknown']
                      .map((r) => `<option value="${r}" ${selected.category === r ? 'selected' : ''}>${r}</option>`)
                      .join('')}
                  </select>
                </div>
              </div>

              <div class="inset-box">
                <div class="text-subtle" style="margin-bottom:6px">Explainable Importance Breakdown</div>
                ${Object.entries(selected.importance.components)
                  .map(
                    ([k, v]) => `
                  <div class="kv-row">
                    <span class="text-muted">${esc(k.replace(/([A-Z])/g, ' $1'))}</span>
                    <span class="text-primary">${v}</span>
                  </div>`
                  )
                  .join('')}
                <p class="text-11 text-subtle" style="margin-top:8px">${esc(selected.importance.explanation)}</p>
              </div>

              <div class="text-xs text-subtle">
                Partners (${selected.partners.length}): ${esc(selected.partners.slice(0, 4).join(', ') || 'None')}
              </div>
            </div>`
              : ''
          }

          <div class="card stack-xs">
            <h3 class="card-title">Importance Engine Weights</h3>
            ${WEIGHT_FIELDS.map(
              ([key, label]) => `
              <div>
                <div class="flex-between text-xs">
                  <span class="text-muted">${label}</span>
                  <span class="font-mono text-subtle">${importanceWeights[key]}</span>
                </div>
                <input type="range" min="0" max="50" class="range-input" value="${importanceWeights[key]}" data-action="weight-slider" data-key="${key}" />
              </div>`
            ).join('')}
          </div>
        </div>
      </div>

      <div class="card card-lg stack-sm">
        <h3 class="section-title">Local IP Threat Intelligence Watchlist</h3>
        <form id="ng-wl-form" class="toolbar-group">
          <input id="ng-wl-ip" class="input font-mono" style="width:180px" type="text" placeholder="198.51.100.77" value="${esc(newIp)}" />
          <select id="ng-wl-class" class="select" style="width:auto">
            <option value="Trusted" ${newClass === 'Trusted' ? 'selected' : ''}>Trusted</option>
            <option value="Suspicious" ${newClass === 'Suspicious' ? 'selected' : ''}>Suspicious</option>
            <option value="Malicious" ${newClass === 'Malicious' ? 'selected' : ''}>Malicious</option>
          </select>
          <input id="ng-wl-notes" class="input flex-1" style="min-width:180px" type="text" placeholder="Notes / source..." value="${esc(newNotes)}" />
          <button type="submit" class="btn btn-primary">Add / Update IP</button>
        </form>
        <div class="table-wrap">
          <table class="ng-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Classification</th>
                <th>Source</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              ${watchlist
                .map((w) => {
                  const tone = w.classification === 'Malicious' ? 'text-rose' : w.classification === 'Suspicious' ? 'text-amber' : 'text-emerald';
                  return `
                    <tr>
                      <td class="font-mono text-primary">${esc(w.ip)}</td>
                      <td class="font-mono ${tone}">${esc(w.classification)}</td>
                      <td class="text-subtle">${esc(w.source)}</td>
                      <td class="text-subtle">${esc(w.notes)}</td>
                    </tr>`;
                })
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

export function bindDevicesIntelligencePage(root) {
  const searchEl = root.querySelector('#ng-dev-search');
  if (searchEl) {
    searchEl.addEventListener('input', () => {
      store.ui.devSearch = searchEl.value;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="dev-select"]').forEach((row) => {
    row.addEventListener('click', () => {
      store.ui.devSelectedIp = row.getAttribute('data-ip') || '';
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="dev-role-chip"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.devRoleFilter = btn.getAttribute('data-role') || 'ALL';
      store.notify();
    });
  });

  const hostEl = root.querySelector('#ng-dev-host');
  if (hostEl) {
    hostEl.addEventListener('change', () => {
      const ip = hostEl.getAttribute('data-ip');
      if (ip) store.updateDeviceOverride(ip, { hostname: hostEl.value });
    });
  }

  const roleEl = root.querySelector('#ng-dev-role');
  if (roleEl) {
    roleEl.addEventListener('change', () => {
      const ip = roleEl.getAttribute('data-ip');
      if (ip) store.updateDeviceOverride(ip, { category: roleEl.value });
    });
  }

  root.querySelectorAll('[data-action="weight-slider"]').forEach((sl) => {
    sl.addEventListener('change', () => {
      const key = sl.getAttribute('data-key');
      if (key) {
        store.setImportanceWeights({ ...store.importanceWeights, [key]: Number(sl.value) });
      }
    });
  });

  const wlIp = root.querySelector('#ng-wl-ip');
  const wlClass = root.querySelector('#ng-wl-class');
  const wlNotes = root.querySelector('#ng-wl-notes');
  if (wlIp) wlIp.addEventListener('input', () => (store.ui.wlIp = wlIp.value));
  if (wlClass) wlClass.addEventListener('change', () => (store.ui.wlClass = wlClass.value));
  if (wlNotes) wlNotes.addEventListener('input', () => (store.ui.wlNotes = wlNotes.value));

  const wlForm = root.querySelector('#ng-wl-form');
  if (wlForm) {
    wlForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const ip = (store.ui.wlIp || '').trim();
      if (!ip) return;
      store.upsertWatchlistEntry({
        ip,
        classification: store.ui.wlClass || 'Suspicious',
        source: 'Manual Analyst Entry',
        notes: (store.ui.wlNotes || '').trim() || 'Added via Device Intelligence',
        updatedAt: Date.now(),
      });
      store.ui.wlIp = '';
      store.ui.wlNotes = '';
      store.notify();
    });
  }
}
