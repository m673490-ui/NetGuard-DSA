import { renderRoleChip } from '../components/roleUi.js';
import { isOpsRole } from '../core/roles.js';
import { esc, icon } from '../dom.js';
import { store } from '../state.js';

const METRIC_LABELS = {
  source_pps: 'Source packets in burst window',
  syn_burst: 'Unacknowledged SYN packets',
  dst_ports: 'Distinct destination ports probed',
};

function formatRemaining(expiresAt) {
  const sec = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function renderAutoMitigationPage() {
  const canWrite = isOpsRole(store.currentUser?.role);
  const rules = store.mitigationRules || [];
  const pending = store.pendingMitigations || [];
  const activeBlocks = store.activeAutoBlocks || [];
  const logs = store.mitigationLog || [];

  return `
    <div class="stack">
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div>
            <h2 class="section-title">Auto-Mitigation Threshold Rules</h2>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Configure automated thresholds to either queue containment recommendations or apply temporary TTL firewall blocks during traffic surges.
            </p>
          </div>
          ${
            canWrite
              ? `<button type="button" class="btn btn-spike-trigger" data-action="mit-test-spike">
                  ${icon('zap', 'ng-icon ng-icon-sm')}
                  <span>Simulate Threshold Breach</span>
                </button>`
              : renderRoleChip('Viewer', { labelOverride: 'Viewer · Read-Only', iconOverride: 'lock' })
          }
        </div>

        <div class="grid-3">
          ${rules
            .map(
              (r) => `
            <div class="mit-rule-card ${r.enabled ? '' : 'disabled'}">
              <div class="flex-between" style="margin-bottom:8px">
                <div>
                  <div class="font-mono text-11 text-sky">${esc(r.id)} · ${esc(r.severity)}</div>
                  <div class="font-semibold text-primary text-sm">${esc(r.name)}</div>
                </div>
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    data-action="mit-toggle"
                    data-id="${esc(r.id)}"
                    ${r.enabled ? 'checked' : ''}
                    ${canWrite ? '' : 'disabled'}
                  />
                  <span>${r.enabled ? 'On' : 'Off'}</span>
                </label>
              </div>
              <p class="text-xs text-subtle" style="margin-bottom:10px">${esc(METRIC_LABELS[r.metric] || r.metric)}</p>
              <div class="grid-2-tight">
                <div class="field">
                  <label class="field-label">Threshold</label>
                  <input
                    type="number"
                    min="2"
                    max="500"
                    class="input font-mono"
                    data-action="mit-threshold"
                    data-id="${esc(r.id)}"
                    value="${Number(r.threshold) || 10}"
                    ${canWrite ? '' : 'disabled'}
                  />
                </div>
                <div class="field">
                  <label class="field-label">TTL (Minutes)</label>
                  <select class="select font-mono" data-action="mit-ttl" data-id="${esc(r.id)}" ${canWrite ? '' : 'disabled'}>
                    ${[5, 15, 30, 60]
                      .map((m) => `<option value="${m}" ${Number(r.ttlMinutes) === m ? 'selected' : ''}>${m}m</option>`)
                      .join('')}
                  </select>
                </div>
              </div>
              <div class="field" style="margin-top:8px">
                <label class="field-label">Response Mode</label>
                <select class="select" data-action="mit-mode" data-id="${esc(r.id)}" ${canWrite ? '' : 'disabled'}>
                  <option value="recommend" ${r.mode === 'recommend' ? 'selected' : ''}>Recommend (Require Approval)</option>
                  <option value="auto_block" ${r.mode === 'auto_block' ? 'selected' : ''}>Auto-Block (Temporary TTL)</option>
                </select>
              </div>
            </div>`
            )
            .join('')}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-sm">
          <div class="flex-between">
            <h3 class="card-title">Pending Approvals Queue (${pending.length})</h3>
            <span class="font-mono text-11 text-subtle">Triggered by Recommend rules</span>
          </div>
          ${
            pending.length === 0
              ? `<div class="inset-box text-xs text-subtle text-center" style="padding:20px">No pending mitigation recommendations. Trigger a traffic spike to test threshold detection.</div>`
              : `<div class="stack-xs">
                  ${pending
                    .map(
                      (p) => `
                    <div class="inset-box flex-between">
                      <div>
                        <div class="font-mono text-rose font-semibold">${esc(p.ip)} · ${esc(p.ruleName)}</div>
                        <div class="text-11 text-subtle" style="margin-top:2px">
                          Observed ${p.observed} &ge; threshold ${p.threshold} · Suggested block: ${p.ttlMinutes}m
                        </div>
                      </div>
                      <div class="toolbar-group">
                        ${
                          canWrite
                            ? `<button type="button" class="btn btn-sm btn-primary" data-action="mit-approve" data-pid="${esc(p.id)}">Approve &amp; Block</button>`
                            : ''
                        }
                        <button type="button" class="btn btn-sm" data-action="mit-dismiss" data-pid="${esc(p.id)}">Dismiss</button>
                      </div>
                    </div>`
                    )
                    .join('')}
                </div>`
          }
        </div>

        <div class="card stack-sm">
          <div class="flex-between">
            <h3 class="card-title">Active Temporary Auto-Blocks (${activeBlocks.length})</h3>
            <span class="font-mono text-11 text-subtle">Auto-expire on TTL</span>
          </div>
          ${
            activeBlocks.length === 0
              ? `<div class="inset-box text-xs text-subtle text-center" style="padding:20px">No temporary auto-blocks active right now.</div>`
              : `<div class="table-wrap">
                  <table class="ng-table compact">
                    <thead>
                      <tr>
                        <th>IP</th>
                        <th>Rule</th>
                        <th class="text-right">Remaining</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${activeBlocks
                        .map(
                          (b) => `
                        <tr>
                          <td class="font-mono text-rose font-semibold">${esc(b.ip)}</td>
                          <td class="text-muted">${esc(b.ruleName)}</td>
                          <td class="font-mono text-right text-amber tabular-nums">${formatRemaining(b.expiresAt)}</td>
                        </tr>`
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>`
          }
        </div>
      </div>

      <div class="card stack-sm">
        <h3 class="card-title">Mitigation Execution Log (${logs.length})</h3>
        ${
          logs.length === 0
            ? `<p class="text-xs text-subtle">No auto-mitigation actions logged yet in this session.</p>`
            : `<div class="table-wrap table-scroll">
                <table class="ng-table compact">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Action</th>
                      <th>IP Address</th>
                      <th>Rule / Context</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${logs
                      .map(
                        (l) => `
                      <tr>
                        <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(l.ts).toLocaleTimeString())}</td>
                        <td class="font-mono font-semibold text-sky whitespace-nowrap">${esc(l.action)}</td>
                        <td class="font-mono text-primary whitespace-nowrap">${esc(l.ip)}</td>
                        <td class="text-muted">${esc(l.rule)}</td>
                      </tr>`
                      )
                      .join('')}
                  </tbody>
                </table>
              </div>`
        }
      </div>
    </div>
  `;
}

export function bindAutoMitigationPage(root) {
  root.querySelector('[data-action="mit-test-spike"]')?.addEventListener('click', () => {
    store.triggerTrafficSpike('SYN Flood');
  });

  root.querySelectorAll('[data-action="mit-toggle"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-id');
      if (id) store.updateMitigationRule(id, { enabled: el.checked });
    });
  });

  root.querySelectorAll('[data-action="mit-threshold"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-id');
      const val = Math.max(2, Math.min(500, Number(el.value) || 10));
      if (id) store.updateMitigationRule(id, { threshold: val });
    });
  });

  root.querySelectorAll('[data-action="mit-ttl"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-id');
      const val = Number(el.value) || 15;
      if (id) store.updateMitigationRule(id, { ttlMinutes: val });
    });
  });

  root.querySelectorAll('[data-action="mit-mode"]').forEach((el) => {
    el.addEventListener('change', () => {
      const id = el.getAttribute('data-id');
      if (id) store.updateMitigationRule(id, { mode: el.value === 'auto_block' ? 'auto_block' : 'recommend' });
    });
  });

  root.querySelectorAll('[data-action="mit-approve"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const pid = btn.getAttribute('data-pid');
      if (pid) void store.approvePendingMitigation(pid);
    });
  });

  root.querySelectorAll('[data-action="mit-dismiss"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const pid = btn.getAttribute('data-pid');
      if (pid) store.dismissPendingMitigation(pid);
    });
  });
}
