import { renderRoleNoticeBar } from '../components/roleUi.js';
import { exportTrafficToCsv } from '../core/csv.js';
import { DEFAULT_SIMULATION_CONFIGS } from '../core/simulator.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

const SCENARIOS = [
  'Normal Traffic',
  'Port Scan',
  'SYN Flood',
  'Traffic Surge',
  'Suspicious Connections',
  'Repeated Failed Attempts',
  'High Bandwidth Consumption',
  'Mixed Scenario',
];

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function formatWhen(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export function renderSimulationLabPage() {
  const { simConfig, simState, simProgress, savedCaptures, captureSaveNotice, authModeSource } = store;
  const canRun = store.can('run_simulation');
  const isSandbox = authModeSource === 'sandbox';
  const pct = simProgress.total > 0 ? Math.min(100, Math.round((simProgress.emitted / simProgress.total) * 100)) : 0;

  return `
    <div class="stack">
      ${
        !canRun
          ? renderRoleNoticeBar(
              'Viewer',
              '<strong>Viewer Read-Only Mode:</strong> You can inspect saved simulation history and replay past runs, but only <strong>Admin</strong> or <strong>Analyst</strong> accounts can launch new synthetic traffic simulations.',
              { iconOverride: 'lock' }
            )
          : renderRoleNoticeBar(
              store.currentUser?.role,
              `<strong>Isolated Traffic Simulator (${esc(store.currentUser?.role || 'Admin')}):</strong> Emits safe synthetic records directly into the CircularQueue -&gt; FlowEngine -&gt; Detection Pipeline. Completed runs and triggered alerts are automatically saved to Cloud SQL.`,
              { iconOverride: 'shieldAlert' }
            )
      }

      <div class="card card-lg stack">
        <div>
          <h3 class="section-title">Scenario Presets</h3>
          <div class="grid-4" style="margin-top:12px">
            ${SCENARIOS.map(
              (s) => `
              <button
                type="button"
                class="scenario-btn ${simConfig.scenario === s ? 'active' : ''}"
                data-action="sim-preset"
                data-scenario="${esc(s)}"
                ${canRun ? '' : 'disabled'}
              >${esc(s)}</button>`
            ).join('')}
          </div>
        </div>

        <div class="grid-4" style="gap:12px">
          <div class="field">
            <label class="field-label" for="ng-sim-src">Source IP</label>
            <input id="ng-sim-src" class="input font-mono" type="text" value="${esc(simConfig.sourceIp)}" ${canRun ? '' : 'disabled'} />
          </div>
          <div class="field">
            <label class="field-label" for="ng-sim-tgt">Target IP</label>
            <input id="ng-sim-tgt" class="input font-mono" type="text" value="${esc(simConfig.targetIp)}" ${canRun ? '' : 'disabled'} />
          </div>
          <div class="field">
            <label class="field-label" for="ng-sim-cnt">Packet Count</label>
            <input id="ng-sim-cnt" class="input font-mono" type="number" min="10" max="300" value="${simConfig.packetCount}" ${canRun ? '' : 'disabled'} />
          </div>
          <div class="field">
            <label class="field-label" for="ng-sim-speed">Speed Profile</label>
            <select id="ng-sim-speed" class="select" ${canRun ? '' : 'disabled'}>
              <option value="Slow" ${simConfig.speedProfile === 'Slow' ? 'selected' : ''}>Slow</option>
              <option value="Normal" ${simConfig.speedProfile === 'Normal' ? 'selected' : ''}>Normal</option>
              <option value="Fast" ${simConfig.speedProfile === 'Fast' ? 'selected' : ''}>Fast</option>
            </select>
          </div>
        </div>

        <div class="toolbar-group">
          ${
            simState === 'idle'
              ? `<button type="button" class="btn btn-primary" data-action="sim-start" ${canRun ? '' : 'disabled'}>${icon(canRun ? 'play' : 'lock', 'ng-icon ng-icon-sm')}<span>${canRun ? 'Start Simulation' : 'Simulation Locked (Viewer)'}</span></button>`
              : simState === 'running'
                ? `<button type="button" class="btn btn-amber" data-action="sim-pause" ${canRun ? '' : 'disabled'}>${icon('pause', 'ng-icon ng-icon-sm')}<span>Pause</span></button>`
                : `<button type="button" class="btn btn-primary" data-action="sim-resume" ${canRun ? '' : 'disabled'}>${icon('play', 'ng-icon ng-icon-sm')}<span>Resume</span></button>`
          }
          <button type="button" class="btn" data-action="sim-stop" ${simState === 'idle' || !canRun ? 'disabled' : ''}>
            ${icon('square', 'ng-icon ng-icon-sm')}
            <span>Stop</span>
          </button>
          <button type="button" class="btn-link" data-action="sim-view-alerts">View Triggered Alerts -&gt;</button>
        </div>

        <div class="stack-xs">
          <div class="flex-between text-xs font-mono text-subtle">
            <span>State: ${esc(simState)}</span>
            <span>${simProgress.emitted} / ${simProgress.total} packets (${pct}%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${pct}%"></div>
          </div>
          ${captureSaveNotice ? `<div class="text-xs text-sky" role="status">${esc(captureSaveNotice)}</div>` : ''}
        </div>
      </div>

      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div class="inline-row">
            ${icon('database', 'ng-icon ng-icon-sm text-sky')}
            <h3 class="section-title">Saved Simulation &amp; Capture History (${savedCaptures.length})</h3>
          </div>
          ${
            isSandbox
              ? ''
              : `<button type="button" class="btn btn-sm" data-action="cap-refresh">
                  ${icon('refresh', 'ng-icon ng-icon-xs')}
                  <span>Refresh</span>
                </button>`
          }
        </div>
        ${
          isSandbox
            ? `<p class="text-xs text-subtle">Running in ephemeral Evaluation Sandbox. Sign in with Google or a SQL account to save, replay, and export simulation history.</p>`
            : savedCaptures.length === 0
              ? `<p class="text-xs text-subtle">No saved simulation or capture sessions yet. Start a simulation above to store packets in the SQL database.</p>`
              : `
            <div class="table-wrap">
              <table class="ng-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Started</th>
                    <th>Type</th>
                    <th>Scenario / Label</th>
                    <th>Owner</th>
                    <th class="text-right">Packets</th>
                    <th class="text-right">Volume</th>
                    <th class="text-right">Alerts</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  ${savedCaptures
                    .map(
                      (s) => `
                    <tr>
                      <td class="font-mono text-subtle">#${s.id}</td>
                      <td class="font-mono text-subtle whitespace-nowrap">${esc(formatWhen(s.startedAt))}</td>
                      <td class="font-mono text-sky">${esc(s.sourceType)}</td>
                      <td class="text-primary font-semibold">${esc(s.scenarioName)}</td>
                      <td class="font-mono text-muted">${esc(s.ownerUsername)}</td>
                      <td class="font-mono text-right tabular-nums">${s.packetCount}</td>
                      <td class="font-mono text-right tabular-nums whitespace-nowrap">${esc(formatBytes(s.byteCount))}</td>
                      <td class="font-mono text-right tabular-nums">${s.alertCount}</td>
                      <td class="${s.status === 'Completed' ? 'text-emerald' : s.status === 'Running' ? 'text-sky' : 'text-amber'}">${esc(s.status)}</td>
                      <td>
                        <div class="inline-row-nowrap">
                          <button type="button" class="btn btn-sm" data-action="cap-replay" data-sid="${s.id}" title="Replay packets into console">
                            ${icon('play', 'ng-icon ng-icon-xs')}
                            <span>Replay</span>
                          </button>
                          <button type="button" class="btn btn-sm" data-action="cap-csv" data-sid="${s.id}" title="Download CSV">
                            ${icon('download', 'ng-icon ng-icon-xs')}
                          </button>
                          <button type="button" class="btn btn-sm" data-action="cap-delete" data-sid="${s.id}" title="Delete session">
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
    </div>
  `;
}

export function bindSimulationLabPage(root) {
  root.querySelectorAll('[data-action="sim-preset"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const scenario = btn.getAttribute('data-scenario');
      if (scenario && DEFAULT_SIMULATION_CONFIGS[scenario]) {
        store.simConfig = { ...DEFAULT_SIMULATION_CONFIGS[scenario] };
        store.notify();
      }
    });
  });

  const srcEl = root.querySelector('#ng-sim-src');
  if (srcEl) srcEl.addEventListener('input', () => (store.simConfig = { ...store.simConfig, sourceIp: srcEl.value }));
  const tgtEl = root.querySelector('#ng-sim-tgt');
  if (tgtEl) tgtEl.addEventListener('input', () => (store.simConfig = { ...store.simConfig, targetIp: tgtEl.value }));
  const cntEl = root.querySelector('#ng-sim-cnt');
  if (cntEl) cntEl.addEventListener('input', () => (store.simConfig = { ...store.simConfig, packetCount: Math.max(10, Math.min(300, Number(cntEl.value) || 40)) }));
  const speedEl = root.querySelector('#ng-sim-speed');
  if (speedEl) {
    speedEl.addEventListener('change', () => {
      const sp = speedEl.value;
      store.simConfig = { ...store.simConfig, speedProfile: sp, packetsPerSecond: sp === 'Fast' ? 40 : sp === 'Slow' ? 8 : 18 };
      store.notify();
    });
  }

  const startBtn = root.querySelector('[data-action="sim-start"]');
  if (startBtn) startBtn.addEventListener('click', () => store.startSimulation(store.simConfig));
  const pauseBtn = root.querySelector('[data-action="sim-pause"]');
  if (pauseBtn) pauseBtn.addEventListener('click', () => store.pauseSimulation());
  const resumeBtn = root.querySelector('[data-action="sim-resume"]');
  if (resumeBtn) resumeBtn.addEventListener('click', () => store.resumeSimulation());
  const stopBtn = root.querySelector('[data-action="sim-stop"]');
  if (stopBtn) stopBtn.addEventListener('click', () => store.stopSimulation());
  const viewAlerts = root.querySelector('[data-action="sim-view-alerts"]');
  if (viewAlerts) viewAlerts.addEventListener('click', () => store.setActivePage('alerts-center'));

  const refBtn = root.querySelector('[data-action="cap-refresh"]');
  if (refBtn) refBtn.addEventListener('click', () => void store.loadSavedCaptures());

  root.querySelectorAll('[data-action="cap-replay"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = Number(btn.getAttribute('data-sid'));
      if (sid) await store.replayCaptureSession(sid);
    });
  });

  root.querySelectorAll('[data-action="cap-csv"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = Number(btn.getAttribute('data-sid'));
      if (!sid) return;
      const rows = await store.fetchCaptureRecords(sid);
      if (rows.length > 0) {
        downloadTextFile(exportTrafficToCsv(rows), `netguard-capture-${sid}.csv`, 'text/csv;charset=utf-8;');
      }
    });
  });

  root.querySelectorAll('[data-action="cap-delete"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = Number(btn.getAttribute('data-sid'));
      if (sid) await store.deleteCaptureSessionById(sid);
    });
  });
}
