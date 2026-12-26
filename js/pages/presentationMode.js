import { esc, icon, netGuardLogoSvg } from '../dom.js';
import { store } from '../state.js';

const STAGES = [
  {
    num: 1,
    title: 'Normal Baseline',
    tone: 'emerald',
    badge: 'Healthy',
    narrative: 'Campus dual-stack traffic flows steadily across 28 servers, workstations, APs, and IoT sensors within normal Z-Score bounds.',
    talkingPoint: 'Point out the steady packet rate, green health score, and calm animated topology flows.',
  },
  {
    num: 2,
    title: 'Port Scan Recon',
    tone: 'amber',
    badge: 'Suspicious',
    narrative: 'An external host (198.51.100.88) probes multiple sensitive destination ports looking for exposed SSH, DB, and web services.',
    talkingPoint: 'Highlight how sequential port sweeps raise rule-based alerts before a full attack begins.',
  },
  {
    num: 3,
    title: 'SYN Flood Spike',
    tone: 'rose',
    badge: 'Critical Surge',
    narrative: 'A high-volume SYN Flood burst slams core web server 10.0.1.10, triggering the Sudden Traffic Spike banner and pulsing red topology links.',
    talkingPoint: 'Show the audience the sudden Z-Score jump, red flow particles, and live spike alert banner.',
  },
  {
    num: 4,
    title: 'Auto Firewall Block',
    tone: 'sky',
    badge: 'Containment',
    narrative: 'NetGuard executes inbound containment against the offending IP (203.0.113.45) to cut attack packets before service outage.',
    talkingPoint: 'Verify the blocked IP appears in Firewall & Blocking with ready-to-copy iptables/Windows/pfSense rules.',
  },
  {
    num: 5,
    title: 'Recovery & Calm',
    tone: 'emerald',
    badge: 'Stabilized',
    narrative: 'With the malicious source contained, packet rate drops back to normal baseline and the campus network stabilizes cleanly.',
    talkingPoint: 'Close the demo by showing Auto-Mitigation logs, Alert Triage, or exporting a Wireshark .pcap report.',
  },
];

export function renderPresentationModePage() {
  const pm = store.presentation;
  const stage = STAGES[pm.stageIndex] || STAGES[0];
  const canWrite = store.currentUser?.role === 'Admin' || store.currentUser?.role === 'Analyst';
  const activeAlerts = store.alerts.filter((a) => a.status !== 'Resolved').length;

  return `
    <div class="stack">
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div class="brand-row" style="gap:12px">
            ${netGuardLogoSvg(40)}
            <div>
              <h2 class="section-title">NetGuard · Automated Multi-Stage Attack Demo</h2>
              <p class="text-xs text-subtle" style="margin-top:2px">
                Guided 5-stage classroom walkthrough showing baseline traffic, reconnaissance, sudden spike detection, containment, and recovery.
              </p>
            </div>
          </div>
          <div class="toolbar-group">
            <label class="inline-row-nowrap text-xs text-subtle">
              <span>Stage timer:</span>
              <select id="ng-pm-sec" class="select" style="width:auto">
                ${[5, 8, 12, 15]
                  .map((s) => `<option value="${s}" ${pm.autoAdvanceSec === s ? 'selected' : ''}>${s}s</option>`)
                  .join('')}
              </select>
            </label>
            <label class="checkbox-row" title="${canWrite ? 'Automatically block offending IP in Stage 4' : 'Read-only Viewer role recommends block instead of executing'}">
              <input id="ng-pm-autoblock" type="checkbox" ${pm.autoBlock ? 'checked' : ''} ${canWrite ? '' : 'disabled'} />
              <span>Auto-Block on Stage 4</span>
            </label>
          </div>
        </div>

        <div class="stage-stepper" role="list" aria-label="Presentation stages">
          ${STAGES.map((st, i) => {
            const stateCls = i === pm.stageIndex ? `current tone-${st.tone}` : i < pm.stageIndex && pm.active ? 'completed' : '';
            return `
              <button
                type="button"
                class="stage-pill ${stateCls}"
                data-action="pm-jump"
                data-stage="${i}"
                role="listitem"
              >
                <span class="stage-num">${st.num}</span>
                <span class="stage-title">${esc(st.title)}</span>
              </button>`;
          }).join('')}
        </div>
      </div>

      <div class="presentation-stage-card tone-${stage.tone}">
        <div class="flex-between">
          <div class="inline-row">
            <span class="stage-badge tone-${stage.tone}">Stage ${stage.num} of 5 · ${esc(stage.badge)}</span>
            ${
              pm.active
                ? `<span class="font-mono text-xs text-subtle">${pm.paused ? 'PAUSED' : `Next stage in ${pm.countdown}s`}</span>`
                : `<span class="font-mono text-xs text-subtle">Standby</span>`
            }
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn btn-sm" data-action="pm-open-page" data-page="network-topology">
              ${icon('network', 'ng-icon ng-icon-xs')}
              <span>Open Topology</span>
            </button>
            <button type="button" class="btn btn-sm" data-action="pm-open-page" data-page="live-monitoring">
              ${icon('activity', 'ng-icon ng-icon-xs')}
              <span>Open Live Stream</span>
            </button>
          </div>
        </div>

        <h3 class="presentation-headline">${esc(stage.title)}</h3>
        <p class="presentation-narrative">${esc(stage.narrative)}</p>
        <div class="inset-box text-xs">
          <strong class="text-primary">Presenter Tip:</strong>
          <span class="text-muted"> ${esc(stage.talkingPoint)}</span>
        </div>

        <div class="toolbar-group" style="margin-top:4px">
          ${
            !pm.active
              ? `<button type="button" class="btn btn-primary" data-action="pm-start">
                  ${icon('play', 'ng-icon ng-icon-sm')}
                  <span>Start Presentation</span>
                </button>`
              : `<button type="button" class="btn btn-amber" data-action="pm-pause">
                  ${icon(pm.paused ? 'play' : 'pause', 'ng-icon ng-icon-sm')}
                  <span>${pm.paused ? 'Resume' : 'Pause'}</span>
                </button>`
          }
          <button type="button" class="btn" data-action="pm-prev" ${pm.stageIndex <= 0 ? 'disabled' : ''}>
            ${icon('skipBack', 'ng-icon ng-icon-sm')}
            <span>Previous</span>
          </button>
          <button type="button" class="btn" data-action="pm-next" ${pm.stageIndex >= 4 ? 'disabled' : ''}>
            ${icon('skipForward', 'ng-icon ng-icon-sm')}
            <span>Next Stage</span>
          </button>
          <button type="button" class="btn btn-danger-outline" data-action="pm-stop">
            ${icon('square', 'ng-icon ng-icon-sm')}
            <span>Stop &amp; Reset</span>
          </button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Live Packet Rate</div>
          <div class="kpi-value ${store.spikeAlert ? 'text-rose' : ''}">${store.currentPps} pkt/s</div>
          <div class="kpi-sub">Baseline ${store.baselinePps.toFixed(1)} pkt/s</div>
        </div>
        <div class="card">
          <div class="kpi-label">Active Alerts</div>
          <div class="kpi-value ${activeAlerts > 0 ? 'text-amber' : 'text-emerald'}">${activeAlerts}</div>
          <div class="kpi-sub">${store.alerts.length} total tracked</div>
        </div>
        <div class="card">
          <div class="kpi-label">Health Score</div>
          <div class="kpi-value text-sky">${store.networkHealth.score}</div>
          <div class="kpi-sub">${esc(store.networkHealth.status)}</div>
        </div>
        <div class="card">
          <div class="kpi-label">Blocked IPs</div>
          <div class="kpi-value">${store.blockedIps.length + store.activeAutoBlocks.length}</div>
          <div class="kpi-sub">Firewall + temp blocks</div>
        </div>
        <div class="card kpi-card-last">
          <div class="kpi-label">Target / Actor IP</div>
          <div class="kpi-value" style="font-size:16px">${esc(pm.actedIp || '10.0.1.10')}</div>
          <div class="kpi-sub">Tracked demo host</div>
        </div>
      </div>

      <div class="card stack-sm">
        <h3 class="card-title">Presentation Event Log (${pm.log.length})</h3>
        ${
          pm.log.length === 0
            ? `<p class="text-xs text-subtle">Click <strong>Start Presentation</strong> to step through all 5 stages live in front of your audience.</p>`
            : `<div class="stack-xs">
                ${pm.log
                  .map(
                    (entry) => `
                  <div class="widget-cust-item font-mono">
                    <span class="text-primary">${esc(entry.msg)}</span>
                    <span class="text-subtle whitespace-nowrap">${esc(entry.ts)}</span>
                  </div>`
                  )
                  .join('')}
              </div>`
        }
      </div>
    </div>
  `;
}

export function bindPresentationModePage(root) {
  const secSel = root.querySelector('#ng-pm-sec');
  if (secSel) {
    secSel.addEventListener('change', () => {
      const val = [5, 8, 12, 15].includes(Number(secSel.value)) ? Number(secSel.value) : 8;
      store.presentation = { ...store.presentation, autoAdvanceSec: val };
      store.notify();
    });
  }

  const abChk = root.querySelector('#ng-pm-autoblock');
  if (abChk) {
    abChk.addEventListener('change', () => {
      store.presentation = { ...store.presentation, autoBlock: abChk.checked };
      store.notify();
    });
  }

  root.querySelector('[data-action="pm-start"]')?.addEventListener('click', () => store.startPresentation());
  root.querySelector('[data-action="pm-pause"]')?.addEventListener('click', () => store.pausePresentation());
  root.querySelector('[data-action="pm-prev"]')?.addEventListener('click', () => store.prevPresentationStage());
  root.querySelector('[data-action="pm-next"]')?.addEventListener('click', () => store.nextPresentationStage());
  root.querySelector('[data-action="pm-stop"]')?.addEventListener('click', () => store.stopPresentation());

  root.querySelectorAll('[data-action="pm-jump"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-stage'));
      if (!Number.isFinite(idx)) return;
      store._applyPresentationStage(idx);
    });
  });

  root.querySelectorAll('[data-action="pm-open-page"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const page = btn.getAttribute('data-page');
      if (page) store.setActivePage(page);
    });
  });
}
