import { renderRoleChip, renderRoleNoticeBar } from '../components/roleUi.js';
import { isOpsRole } from '../core/roles.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { buildClientFirewallCommands, store } from '../state.js';

function copyToClipboard(text, label) {
  if (!text) return;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard
      .writeText(text)
      .then(() => {
        store.ui.fwNotice = `Copied ${label} rule to clipboard.`;
        store.notify();
      })
      .catch(() => {
        store.ui.fwNotice = `Unable to access clipboard. Select and copy manually.`;
        store.notify();
      });
  } else {
    store.ui.fwNotice = `Clipboard unavailable in this browser. Use Download Script.`;
    store.notify();
  }
}

export function renderFirewallPage() {
  const { blockedIps, alerts, currentUser, authModeSource } = store;
  const canModify = isOpsRole(currentUser?.role);
  const isSandbox = authModeSource === 'sandbox';
  const tab = store.ui.fwExportTab || 'iptables';
  const notice = store.ui.fwNotice || null;
  const error = store.ui.fwError || null;

  const activeRules = blockedIps.filter((r) => r.active);
  const pausedRules = blockedIps.filter((r) => !r.active);
  const blockedSet = new Set(blockedIps.map((r) => r.ipOrCidr));

  // Suggest unique source IPs from active high/critical alerts not already blocked
  const suggestedSources = [];
  const seen = new Set();
  for (const a of alerts) {
    if (!a.sourceIp || blockedSet.has(a.sourceIp) || seen.has(a.sourceIp)) continue;
    seen.add(a.sourceIp);
    suggestedSources.push({ ip: a.sourceIp, severity: a.severity, scenario: a.scenario });
    if (suggestedSources.length >= 6) break;
  }

  const bulkScript = (() => {
    if (activeRules.length === 0) {
      if (tab === 'windows') return '# No active blocked IP rules yet.\n# Add a rule above or click "Block Source IP" from Alerts Center.';
      if (tab === 'pfsense') return '# No active blocked IP rules yet.\n# pfctl table netguard_block has 0 entries.';
      return '#!/usr/bin/env bash\n# No active blocked IP rules yet.';
    }
    const header =
      tab === 'windows'
        ? '# NetGuard Windows Firewall Blocklist (Run in Elevated PowerShell)'
        : tab === 'pfsense'
          ? '# NetGuard pfSense / pfctl Blocklist Table'
          : '#!/usr/bin/env bash\n# NetGuard Linux iptables / ip6tables Blocklist';
    const lines = activeRules
      .map((r) => {
        const cmds = r.commands || buildClientFirewallCommands(r.ipOrCidr, r.direction);
        return `# ${r.ipOrCidr} (${r.severity}) - ${r.reason}\n${cmds[tab] || ''}`;
      })
      .filter(Boolean);
    return [header, '', ...lines].join('\n');
  })();

  const exportFilename =
    tab === 'windows'
      ? 'netguard-blocklist.ps1'
      : tab === 'pfsense'
        ? 'netguard-pfsense-rules.txt'
        : 'netguard-iptables.sh';

  return `
    <div class="stack">
      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Active Blocks</div>
          <div class="kpi-value text-rose">${activeRules.length}</div>
          <div class="kpi-sub">${isSandbox ? 'Sandbox memory' : 'SQL persisted'}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Paused Rules</div>
          <div class="kpi-value text-amber">${pausedRules.length}</div>
          <div class="kpi-sub">Kept for audit</div>
        </div>
        <div class="card">
          <div class="kpi-label">Unblocked Alert IPs</div>
          <div class="kpi-value text-sky">${suggestedSources.length}</div>
          <div class="kpi-sub">From live detections</div>
        </div>
        <div class="card">
          <div class="kpi-label">Export Target</div>
          <div class="kpi-value text-emerald" style="font-size:18px;margin-top:10px">${esc(tab === 'windows' ? 'PowerShell' : tab === 'pfsense' ? 'pfSense' : 'iptables')}</div>
          <div class="kpi-sub">Copy or download</div>
        </div>
        <div class="card kpi-card-last">
          <div class="kpi-label">Access Mode</div>
          <div class="kpi-value ${canModify ? (currentUser?.role === 'Analyst' ? 'text-amber' : 'text-sky') : 'text-emerald'}" style="font-size:18px;margin-top:10px">${esc(canModify ? 'Read / Write' : 'Read / Export')}</div>
          <div class="kpi-sub">
            ${renderRoleChip(currentUser?.role)}
          </div>
        </div>
      </div>

      ${notice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(notice)}</div>` : ''}
      ${error ? `<div class="alert-error" role="alert" style="margin-bottom:0">${esc(error)}</div>` : ''}

      <div class="grid-12">
        <div class="col-lg-5 stack-sm">
          <div class="card card-lg stack-sm">
            <div class="flex-between">
              <div class="inline-row">
                ${icon('ban', 'ng-icon ng-icon-sm text-rose')}
                <h3 class="section-title">Block IP or CIDR Range</h3>
              </div>
              <button type="button" class="btn btn-sm" data-action="fw-refresh">
                ${icon('refresh', 'ng-icon ng-icon-xs')}
                <span>Refresh</span>
              </button>
            </div>
            ${
              !canModify
                ? renderRoleNoticeBar(
                    'Viewer',
                    '<strong>Viewer Read-Only:</strong> You can inspect blocked IPs and export firewall scripts, but only <strong>Admin</strong> or <strong>Analyst</strong> accounts can add, pause, or remove rules.',
                    { iconOverride: 'lock' }
                  )
                : ''
            }
            <form id="ng-fw-form" class="stack-xs">
              <div class="field">
                <label class="field-label" for="ng-fw-ip">Source IPv4, IPv6, or CIDR</label>
                <input
                  id="ng-fw-ip"
                  type="text"
                  class="input font-mono"
                  placeholder="e.g. 203.0.113.45 or 198.51.100.0/24"
                  value="${esc(store.ui.fwDraftIp || '')}"
                  ${canModify ? '' : 'disabled'}
                />
              </div>
              <div class="grid-2-tight">
                <div class="field">
                  <label class="field-label" for="ng-fw-dir">Direction</label>
                  <select id="ng-fw-dir" class="select" ${canModify ? '' : 'disabled'}>
                    ${['Inbound', 'Outbound', 'Both'].map((d) => `<option value="${d}" ${(store.ui.fwDraftDir || 'Inbound') === d ? 'selected' : ''}>${d}</option>`).join('')}
                  </select>
                </div>
                <div class="field">
                  <label class="field-label" for="ng-fw-sev">Severity</label>
                  <select id="ng-fw-sev" class="select" ${canModify ? '' : 'disabled'}>
                    ${['Critical', 'High', 'Medium', 'Low'].map((s) => `<option value="${s}" ${(store.ui.fwDraftSev || 'High') === s ? 'selected' : ''}>${s}</option>`).join('')}
                  </select>
                </div>
              </div>
              <div class="field">
                <label class="field-label" for="ng-fw-reason">Reason / Incident Reference</label>
                <input
                  id="ng-fw-reason"
                  type="text"
                  class="input"
                  placeholder="e.g. Repeated SYN flood detected"
                  value="${esc(store.ui.fwDraftReason || '')}"
                  ${canModify ? '' : 'disabled'}
                />
              </div>
              <button type="submit" class="btn btn-primary" ${canModify ? '' : 'disabled'}>
                ${icon('shield', 'ng-icon ng-icon-sm')}
                <span>Add Firewall Block Rule</span>
              </button>
            </form>
          </div>

          <div class="card card-lg stack-sm">
            <h3 class="section-title">Quick Suggestions from Alerts</h3>
            ${
              suggestedSources.length === 0
                ? `<p class="text-xs text-subtle">No unblocked suspicious alert sources right now. Run a scenario in Simulation Lab to detect attacker IPs.</p>`
                : `<div class="stack-xs">
                    ${suggestedSources
                      .map(
                        (s) => `
                      <div class="inset-box flex-between">
                        <div style="min-width:0">
                          <div class="font-mono text-primary font-semibold">${esc(s.ip)}</div>
                          <div class="text-11 text-subtle">${esc(s.severity)} · ${esc(s.scenario)}</div>
                        </div>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger-outline"
                          data-action="fw-quick-block"
                          data-ip="${esc(s.ip)}"
                          data-sev="${esc(s.severity)}"
                          data-reason="${esc(`Auto-blocked from ${s.scenario}`)}"
                          ${canModify ? '' : 'disabled'}
                        >Block</button>
                      </div>`
                      )
                      .join('')}
                  </div>`
            }
          </div>
        </div>

        <div class="col-lg-7 stack-sm">
          <div class="card card-lg stack-sm">
            <div class="flex-between">
              <h3 class="section-title">Blocked IP &amp; CIDR List (${blockedIps.length})</h3>
            </div>
            ${
              blockedIps.length === 0
                ? `<p class="text-xs text-subtle">No IPs blocked yet. Add a target IP on the left or click "Block Source IP" inside Alerts Center.</p>`
                : `
              <div class="table-wrap table-scroll">
                <table class="ng-table compact">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Dir</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Copy Rule</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${blockedIps
                      .map(
                        (r) => `
                      <tr>
                        <td>
                          <div class="font-mono text-primary font-semibold whitespace-nowrap">${esc(r.ipOrCidr)}</div>
                          <div class="text-11 text-subtle">${esc(r.reason)}</div>
                        </td>
                        <td class="text-muted whitespace-nowrap">${esc(r.direction)}</td>
                        <td class="${r.severity === 'Critical' ? 'text-rose' : r.severity === 'High' ? 'text-amber' : 'text-sky'} whitespace-nowrap">${esc(r.severity)}</td>
                        <td class="${r.active ? 'text-emerald' : 'text-faint'} whitespace-nowrap">${r.active ? 'Active' : 'Paused'}</td>
                        <td>
                          <div class="inline-row">
                            <button type="button" class="btn btn-sm" data-action="fw-copy-one" data-id="${esc(r.id)}" data-fmt="iptables" title="Copy iptables">ipt</button>
                            <button type="button" class="btn btn-sm" data-action="fw-copy-one" data-id="${esc(r.id)}" data-fmt="windows" title="Copy Windows PowerShell">PS</button>
                            <button type="button" class="btn btn-sm" data-action="fw-copy-one" data-id="${esc(r.id)}" data-fmt="pfsense" title="Copy pfSense">pf</button>
                          </div>
                        </td>
                        <td>
                          <div class="inline-row">
                            <button type="button" class="btn btn-sm" data-action="fw-toggle" data-id="${esc(r.id)}" data-next="${r.active ? '0' : '1'}" ${canModify ? '' : 'disabled'}>
                              ${r.active ? 'Pause' : 'Enable'}
                            </button>
                            <button type="button" class="btn btn-sm btn-danger-outline" data-action="fw-remove" data-id="${esc(r.id)}" ${canModify ? '' : 'disabled'} aria-label="Delete rule">
                              ${icon('trash', 'ng-icon ng-icon-xs')}
                            </button>
                          </div>
                        </td>
                      </tr>`
                      )
                      .join('')}
                  </tbody>
                </table>
              </div>`
            }
          </div>

          <div class="card card-lg stack-sm">
            <div class="flex-between">
              <h3 class="section-title">Bulk Firewall Script Generator</h3>
              <div class="seg-tabs">
                <button type="button" class="seg-tab ${tab === 'iptables' ? 'active' : ''}" data-action="fw-tab" data-tab="iptables">iptables / Linux</button>
                <button type="button" class="seg-tab ${tab === 'windows' ? 'active' : ''}" data-action="fw-tab" data-tab="windows">Windows Firewall</button>
                <button type="button" class="seg-tab ${tab === 'pfsense' ? 'active' : ''}" data-action="fw-tab" data-tab="pfsense">pfSense</button>
              </div>
            </div>
            <pre class="fw-rule-pre font-mono" id="ng-fw-script">${esc(bulkScript)}</pre>
            <div class="toolbar-group">
              <button type="button" class="btn btn-primary" data-action="fw-copy-bulk">
                ${icon('copy', 'ng-icon ng-icon-sm')}
                <span>Copy Full Script</span>
              </button>
              <button type="button" class="btn" data-action="fw-download-bulk" data-fname="${esc(exportFilename)}">
                ${icon('download', 'ng-icon ng-icon-sm')}
                <span>Download ${esc(exportFilename)}</span>
              </button>
            </div>
            <p class="text-11 text-subtle">Generated rules are strictly validated against IPv4, IPv6, and CIDR syntax to prevent command injection. Apply manually after reviewing against your allowlist.</p>
          </div>
        </div>
      </div>
    </div>
  `;
}

export function bindFirewallPage(root) {
  root.querySelector('[data-action="fw-refresh"]')?.addEventListener('click', () => {
    store.ui.fwNotice = null;
    store.ui.fwError = null;
    void store.loadBlockedIps();
  });

  const ipEl = root.querySelector('#ng-fw-ip');
  const dirEl = root.querySelector('#ng-fw-dir');
  const sevEl = root.querySelector('#ng-fw-sev');
  const reasonEl = root.querySelector('#ng-fw-reason');

  ipEl?.addEventListener('input', () => { store.ui.fwDraftIp = ipEl.value; });
  dirEl?.addEventListener('change', () => { store.ui.fwDraftDir = dirEl.value; });
  sevEl?.addEventListener('change', () => { store.ui.fwDraftSev = sevEl.value; });
  reasonEl?.addEventListener('input', () => { store.ui.fwDraftReason = reasonEl.value; });

  root.querySelector('#ng-fw-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    store.ui.fwError = null;
    store.ui.fwNotice = null;
    const res = await store.blockIp({
      ipOrCidr: ipEl?.value || '',
      direction: dirEl?.value || 'Inbound',
      severity: sevEl?.value || 'High',
      reason: reasonEl?.value || 'Manual firewall block rule',
    });
    if (!res.ok) {
      store.ui.fwError = res.error || 'Could not add block rule.';
      store.notify();
      return;
    }
    store.ui.fwDraftIp = '';
    store.ui.fwDraftReason = '';
    store.ui.fwNotice = `Blocked ${res.entry.ipOrCidr} and generated firewall rules.`;
    store.notify();
  });

  root.querySelectorAll('[data-action="fw-quick-block"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ip = btn.getAttribute('data-ip') || '';
      const sev = btn.getAttribute('data-sev') || 'High';
      const reason = btn.getAttribute('data-reason') || 'Flagged alert source';
      const res = await store.blockIp({ ipOrCidr: ip, direction: 'Inbound', severity: sev, reason });
      if (res.ok) {
        store.ui.fwError = null;
        store.ui.fwNotice = `Blocked ${ip} and updated export script.`;
      } else {
        store.ui.fwError = res.error || 'Could not block IP.';
      }
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="fw-toggle"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-id');
      const next = btn.getAttribute('data-next') === '1';
      if (id) void store.toggleBlockIp(id, next);
    });
  });

  root.querySelectorAll('[data-action="fw-remove"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-id');
      if (id) void store.removeBlockedIp(id);
    });
  });

  root.querySelectorAll('[data-action="fw-copy-one"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-id');
      const fmt = btn.getAttribute('data-fmt') || 'iptables';
      const row = store.blockedIps.find((r) => String(r.id) === String(id));
      if (!row) return;
      const cmds = row.commands || buildClientFirewallCommands(row.ipOrCidr, row.direction);
      copyToClipboard(cmds[fmt] || '', `${fmt} (${row.ipOrCidr})`);
    });
  });

  root.querySelectorAll('[data-action="fw-tab"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.fwExportTab = btn.getAttribute('data-tab') || 'iptables';
      store.notify();
    });
  });

  root.querySelector('[data-action="fw-copy-bulk"]')?.addEventListener('click', () => {
    const pre = root.querySelector('#ng-fw-script');
    copyToClipboard(pre?.textContent || '', `${store.ui.fwExportTab || 'iptables'} bulk script`);
  });

  root.querySelector('[data-action="fw-download-bulk"]')?.addEventListener('click', (e) => {
    const pre = root.querySelector('#ng-fw-script');
    const fname = e.currentTarget.getAttribute('data-fname') || 'netguard-rules.txt';
    downloadTextFile(pre?.textContent || '', fname, 'text/plain;charset=utf-8;');
    store.ui.fwNotice = `Downloaded ${fname}.`;
    store.notify();
  });
}
