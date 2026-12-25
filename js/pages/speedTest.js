import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

function getGaugeMaxMbps(value, dl, ul) {
  const peak = Math.max(Number(value) || 0, Number(dl) || 0, Number(ul) || 0, 10);
  if (peak <= 25) return 50;
  if (peak <= 80) return 100;
  if (peak <= 200) return 250;
  if (peak <= 450) return 500;
  return Math.ceil(peak / 250) * 250;
}

function renderSpeedGaugeSvg(st) {
  const activeVal = st.phase === 'upload'
    ? Number(st.liveMbps) || 0
    : st.phase === 'download'
      ? Number(st.liveMbps) || 0
      : st.phase === 'done'
        ? Number(st.downloadMbps) || 0
        : 0;
  const maxMbps = getGaugeMaxMbps(activeVal, st.downloadMbps, st.uploadMbps);
  const ratio = Math.max(0, Math.min(1, activeVal / maxMbps));

  // 240-degree sweep arc from 150deg to 390deg
  const cx = 150;
  const cy = 148;
  const r = 108;
  const startAngle = (150 * Math.PI) / 180;
  const endAngle = (390 * Math.PI) / 180;
  const valAngle = startAngle + ratio * (endAngle - startAngle);

  const pt = (angle, rad = r) => ({
    x: cx + Math.cos(angle) * rad,
    y: cy + Math.sin(angle) * rad,
  });

  const arcPath = (a0, a1) => {
    const p0 = pt(a0);
    const p1 = pt(a1);
    const large = a1 - a0 > Math.PI ? 1 : 0;
    return `M ${p0.x.toFixed(1)} ${p0.y.toFixed(1)} A ${r} ${r} 0 ${large} 1 ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  };

  const trackColor = st.phase === 'upload' ? '#10b981' : st.phase === 'ping' ? '#f59e0b' : '#0ea5e9';
  const needleTip = pt(valAngle, r - 18);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((t) => {
    const ang = startAngle + t * (endAngle - startAngle);
    const outer = pt(ang, r + 6);
    const inner = pt(ang, r - 6);
    const labelPt = pt(ang, r - 24);
    const labelVal = Math.round(maxMbps * t);
    return `
      <line x1="${inner.x.toFixed(1)}" y1="${inner.y.toFixed(1)}" x2="${outer.x.toFixed(1)}" y2="${outer.y.toFixed(1)}" stroke="var(--text-faint)" stroke-width="1.8" stroke-linecap="round" />
      <text x="${labelPt.x.toFixed(1)}" y="${(labelPt.y + 4).toFixed(1)}" text-anchor="middle" class="speed-tick-text">${labelVal}</text>`;
  }).join('');

  const phaseText = st.phase === 'ping'
    ? 'Measuring Ping & Jitter…'
    : st.phase === 'download'
      ? 'Testing Download…'
      : st.phase === 'upload'
        ? 'Testing Upload…'
        : st.phase === 'done'
          ? 'Test Complete (Download)'
          : st.phase === 'error'
            ? 'Test Error'
            : 'Ready to Measure';

  return `
    <div class="speed-gauge-wrap">
      <svg viewBox="0 0 300 245" class="speed-gauge-svg" role="img" aria-label="Live WiFi and network speed gauge">
        <path d="${arcPath(startAngle, endAngle)}" fill="none" stroke="var(--bar-track)" stroke-width="16" stroke-linecap="round" />
        ${ratio > 0.005 ? `<path d="${arcPath(startAngle, valAngle)}" fill="none" stroke="${trackColor}" stroke-width="16" stroke-linecap="round" />` : ''}
        ${ticks}
        ${activeVal > 0 ? `<line x1="${cx}" y1="${cy}" x2="${needleTip.x.toFixed(1)}" y2="${needleTip.y.toFixed(1)}" stroke="${trackColor}" stroke-width="3" stroke-linecap="round" opacity="0.7" />` : ''}
        <circle cx="${cx}" cy="${cy}" r="5" fill="${trackColor}" />
        <text x="${cx}" y="${cy + 34}" text-anchor="middle" class="speed-gauge-val">${activeVal > 0 ? activeVal.toFixed(1) : st.downloadMbps !== null ? Number(st.downloadMbps).toFixed(1) : '0.0'}</text>
        <text x="${cx}" y="${cy + 54}" text-anchor="middle" class="speed-gauge-unit">Mbps</text>
      </svg>
      <div class="speed-phase-label tone-${st.phase === 'upload' ? 'emerald' : st.phase === 'ping' ? 'amber' : st.phase === 'error' ? 'rose' : 'sky'}">${esc(phaseText)}</div>
      ${
        st.running
          ? `<div class="progress-track" style="max-width:260px;margin-top:4px"><div class="progress-fill" style="width:${st.progress}%;background:${trackColor}"></div></div>`
          : ''
      }
    </div>`;
}

function renderWaveformSvg(samples) {
  if (!Array.isArray(samples) || samples.length < 2) {
    return `<div class="inset-box text-xs text-subtle text-center" style="padding:28px">Start a speed test to stream live download &amp; upload throughput samples here.</div>`;
  }
  const w = 640;
  const h = 112;
  const pad = 12;
  const maxV = Math.max(10, ...samples.map((s) => s.mbps));
  const stepX = (w - pad * 2) / Math.max(1, samples.length - 1);

  const dlPts = [];
  const ulPts = [];
  samples.forEach((s, i) => {
    const x = (pad + i * stepX).toFixed(1);
    const y = (h - pad - (s.mbps / maxV) * (h - pad * 2)).toFixed(1);
    if (s.phase === 'download') dlPts.push(`${x},${y}`);
    else ulPts.push(`${x},${y}`);
  });

  return `
    <svg viewBox="0 0 ${w} ${h}" class="speed-wave-svg" role="img" aria-label="Live download and upload throughput waveform">
      <line x1="${pad}" y1="${pad}" x2="${w - pad}" y2="${pad}" class="chart-grid-line" />
      <line x1="${pad}" y1="${h / 2}" x2="${w - pad}" y2="${h / 2}" class="chart-grid-line" />
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" class="chart-grid-line" />
      <text x="${w - pad - 2}" y="${pad + 10}" text-anchor="end" class="chart-axis-text">${maxV.toFixed(0)} Mbps</text>
      ${dlPts.length > 1 ? `<polyline points="${dlPts.join(' ')}" fill="none" stroke="#0ea5e9" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round" />` : ''}
      ${ulPts.length > 1 ? `<polyline points="${ulPts.join(' ')}" fill="none" stroke="#10b981" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round" />` : ''}
    </svg>`;
}

function getQualityVerdict(st) {
  if (st.downloadMbps === null || st.avgRttMs === null) {
    return { title: 'Not Measured Yet', tone: 'subtle', detail: 'Run a live test to evaluate streaming, video calls, and gaming readiness.' };
  }
  const dl = Number(st.downloadMbps) || 0;
  const rtt = Number(st.avgRttMs) || 0;
  const loss = Number(st.lossPct) || 0;
  if (loss >= 15 || dl < 5 || rtt > 450) {
    return { title: 'Congested / Weak Link', tone: 'rose', detail: 'May struggle with HD video calls or large downloads. Move closer to WiFi AP or inspect background load.' };
  }
  if (dl >= 100 && rtt <= 80 && loss === 0) {
    return { title: 'Ultra-Fast Link (4K & Gaming Ready)', tone: 'emerald', detail: 'Ideal for simultaneous 4K streaming, cloud backups, and low-latency real-time demos.' };
  }
  if (dl >= 25 && rtt <= 200) {
    return { title: 'Fast & Reliable (HD Calls & Web)', tone: 'sky', detail: 'Handles HD conferencing, classroom streaming, and large transfers smoothly.' };
  }
  return { title: 'Moderate Connection', tone: 'amber', detail: 'Suitable for standard browsing and audio/SD calls; latency or throughput may fluctuate.' };
}

function readBrowserConnectionInfo() {
  if (typeof navigator === 'undefined') {
    return { online: true, type: 'unknown', effectiveType: 'unknown', downlink: null, rtt: null, saveData: false };
  }
  const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection || null;
  return {
    online: navigator.onLine !== false,
    type: c?.type || 'unknown',
    effectiveType: c?.effectiveType || 'unknown',
    downlink: typeof c?.downlink === 'number' ? c.downlink : null,
    rtt: typeof c?.rtt === 'number' ? c.rtt : null,
    saveData: Boolean(c?.saveData),
  };
}

export function renderSpeedTestPage() {
  const st = store.speedTest;
  const conn = readBrowserConnectionInfo();
  const verdict = getQualityVerdict(st);
  const connTypeLabel = conn.type !== 'unknown'
    ? conn.type.charAt(0).toUpperCase() + conn.type.slice(1)
    : conn.effectiveType !== 'unknown'
      ? `${conn.effectiveType.toUpperCase()} (Browser Reported)`
      : 'WiFi / Wired (Browser Managed)';

  return `
    <div class="stack">
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div>
            <h2 class="section-title">Live Network &amp; WiFi Speed Test</h2>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Measures real live Ping, Jitter, Packet Loss, Download, and Upload throughput directly between your device and the NetGuard server.
            </p>
          </div>
          <div class="toolbar-group">
            <select id="ng-st-profile" class="select" style="width:auto" aria-label="Speed test payload size" ${st.running ? 'disabled' : ''}>
              <option value="256k" ${st.profileSize === '256k' ? 'selected' : ''}>Quick (256 KB)</option>
              <option value="512k" ${st.profileSize === '512k' ? 'selected' : ''}>Standard (512 KB)</option>
              <option value="2m" ${st.profileSize === '2m' ? 'selected' : ''}>WiFi Stress (2 MB)</option>
            </select>
            <select id="ng-st-auto" class="select" style="width:auto" aria-label="Continuous live monitor interval">
              <option value="0" ${st.autoIntervalSec === 0 ? 'selected' : ''}>Auto-Repeat: Off</option>
              <option value="15" ${st.autoIntervalSec === 15 ? 'selected' : ''}>Repeat every 15s</option>
              <option value="30" ${st.autoIntervalSec === 30 ? 'selected' : ''}>Repeat every 30s</option>
              <option value="60" ${st.autoIntervalSec === 60 ? 'selected' : ''}>Repeat every 60s</option>
            </select>
            <button type="button" class="btn btn-primary" data-action="st-start" ${st.running ? 'disabled' : ''}>
              ${icon('gauge', 'ng-icon ng-icon-sm')}
              <span>${st.running ? 'Testing Live…' : 'Start Speed Test'}</span>
            </button>
          </div>
        </div>

        ${st.error ? `<div class="alert-error" style="margin-bottom:0">${esc(st.error)}</div>` : ''}

        <div class="speed-hero-grid">
          ${renderSpeedGaugeSvg(st)}

          <div class="stack-sm">
            <div class="speed-stat-grid">
              <div class="inset-box">
                <div class="kpi-label">Download</div>
                <div class="font-mono text-2xl font-bold text-sky tabular-nums" style="font-size:21px;margin-top:2px">${st.downloadMbps !== null ? `${st.downloadMbps}` : '--'}</div>
                <div class="text-11 font-mono text-subtle">Mbps</div>
              </div>
              <div class="inset-box">
                <div class="kpi-label">Upload</div>
                <div class="font-mono text-2xl font-bold text-emerald tabular-nums" style="font-size:21px;margin-top:2px">${st.uploadMbps !== null ? `${st.uploadMbps}` : '--'}</div>
                <div class="text-11 font-mono text-subtle">Mbps</div>
              </div>
              <div class="inset-box">
                <div class="kpi-label">Ping / RTT</div>
                <div class="font-mono text-2xl font-bold text-primary tabular-nums" style="font-size:21px;margin-top:2px">${st.avgRttMs !== null ? `${st.avgRttMs}` : '--'}</div>
                <div class="text-11 font-mono text-subtle">${st.minRttMs !== null ? `ms (${st.minRttMs}–${st.maxRttMs})` : 'ms'}</div>
              </div>
              <div class="inset-box">
                <div class="kpi-label">Jitter</div>
                <div class="font-mono text-2xl font-bold text-amber tabular-nums" style="font-size:21px;margin-top:2px">${st.jitterMs !== null ? `${st.jitterMs}` : '--'}</div>
                <div class="text-11 font-mono text-subtle">ms</div>
              </div>
              <div class="inset-box">
                <div class="kpi-label">Packet Loss</div>
                <div class="font-mono text-2xl font-bold tabular-nums ${st.lossPct > 0 ? 'text-rose' : 'text-emerald'}" style="font-size:21px;margin-top:2px">${st.lossPct !== null ? `${st.lossPct}%` : '--'}</div>
                <div class="text-11 font-mono text-subtle">8 probes</div>
              </div>
            </div>

            <div class="speed-quality-box tone-${verdict.tone}">
              <div class="font-semibold text-primary text-sm">${esc(verdict.title)}</div>
              <div class="text-xs text-muted" style="margin-top:2px">${esc(verdict.detail)}</div>
            </div>

            <div class="inset-box stack-xs">
              <div class="flex-between">
                <span class="font-semibold text-primary text-xs">Active WiFi / Connection Interface</span>
                <span class="font-mono text-11 ${conn.online ? 'text-emerald' : 'text-rose'}">${conn.online ? 'ONLINE' : 'OFFLINE'}</span>
              </div>
              <div class="grid-4" style="gap:8px;font-size:12px">
                <div><span class="text-subtle">Link:</span> <strong class="font-mono text-primary">${esc(connTypeLabel)}</strong></div>
                <div><span class="text-subtle">Effective:</span> <strong class="font-mono text-sky">${esc(conn.effectiveType.toUpperCase())}</strong></div>
                <div><span class="text-subtle">Est. Downlink:</span> <strong class="font-mono text-primary">${conn.downlink !== null ? `${conn.downlink} Mb/s` : 'N/A'}</strong></div>
                <div><span class="text-subtle">Data Saver:</span> <strong class="font-mono text-primary">${conn.saveData ? 'ON' : 'OFF'}</strong></div>
              </div>
              <p class="text-11 text-subtle">For privacy and browser security, web apps cannot read raw WiFi SSID names or radio signal dBm. Throughput and RTT are measured over real HTTP requests.</p>
            </div>
          </div>
        </div>
      </div>

      <div class="card stack-sm">
        <div class="flex-between">
          <h3 class="card-title">Live Throughput Waveform</h3>
          <div class="inline-row text-11 font-mono">
            <span class="inline-row-nowrap"><span class="topo-legend-swatch" style="background:#0ea5e9"></span>Download</span>
            <span class="inline-row-nowrap"><span class="topo-legend-swatch" style="background:#10b981"></span>Upload</span>
          </div>
        </div>
        ${renderWaveformSvg(st.samples)}
      </div>

      <div class="card stack-sm">
        <div class="flex-between">
          <h3 class="card-title">Speed Test History (${st.history.length})</h3>
          <div class="toolbar-group">
            <button type="button" class="btn btn-sm" data-action="st-export-csv" ${st.history.length === 0 ? 'disabled' : ''}>
              ${icon('download', 'ng-icon ng-icon-xs')}
              <span>Export CSV</span>
            </button>
            <button type="button" class="btn btn-sm" data-action="st-clear-hist" ${st.history.length === 0 ? 'disabled' : ''}>
              ${icon('trash', 'ng-icon ng-icon-xs')}
              <span>Clear</span>
            </button>
          </div>
        </div>
        ${
          st.history.length === 0
            ? `<p class="text-xs text-subtle">No speed tests recorded yet. Click <strong>Start Speed Test</strong> above to save real results here.</p>`
            : `<div class="table-wrap table-scroll">
                <table class="ng-table compact">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Link</th>
                      <th>Profile</th>
                      <th class="text-right">Download</th>
                      <th class="text-right">Upload</th>
                      <th class="text-right">Avg RTT</th>
                      <th class="text-right">Jitter</th>
                      <th class="text-right">Loss</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${st.history
                      .map(
                        (h) => `
                      <tr>
                        <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(h.timestamp).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }))}</td>
                        <td class="font-mono text-muted">${esc(h.connection || 'browser')}</td>
                        <td class="font-mono text-subtle">${esc((h.profile || '512k').toUpperCase())}</td>
                        <td class="font-mono text-right text-sky font-semibold">${h.downloadMbps} Mbps</td>
                        <td class="font-mono text-right text-emerald font-semibold">${h.uploadMbps} Mbps</td>
                        <td class="font-mono text-right">${h.avgRttMs ?? '--'} ms</td>
                        <td class="font-mono text-right">${h.jitterMs} ms</td>
                        <td class="font-mono text-right ${h.lossPct > 0 ? 'text-rose' : 'text-emerald'}">${h.lossPct}%</td>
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

export function bindSpeedTestPage(root) {
  root.querySelector('[data-action="st-start"]')?.addEventListener('click', () => {
    void store.runCurrentNetworkSpeedTest();
  });

  const profSel = root.querySelector('#ng-st-profile');
  if (profSel) {
    profSel.addEventListener('change', () => {
      store.setSpeedTestProfile(profSel.value);
    });
  }

  const autoSel = root.querySelector('#ng-st-auto');
  if (autoSel) {
    autoSel.addEventListener('change', () => {
      store.setSpeedTestAutoMonitor(Number(autoSel.value) || 0);
    });
  }

  root.querySelector('[data-action="st-clear-hist"]')?.addEventListener('click', () => {
    store.clearSpeedTestHistory();
  });

  root.querySelector('[data-action="st-export-csv"]')?.addEventListener('click', () => {
    const rows = ['timestamp,connection,profile,downloadMbps,uploadMbps,avgRttMs,jitterMs,lossPct'].concat(
      (store.speedTest.history || []).map((h) =>
        `"${new Date(h.timestamp).toISOString()}","${h.connection || 'browser'}","${h.profile || '512k'}",${h.downloadMbps},${h.uploadMbps},${h.avgRttMs ?? ''},${h.jitterMs},${h.lossPct}`
      )
    );
    downloadTextFile(rows.join('\n'), 'netguard-speedtest-history.csv', 'text/csv;charset=utf-8;');
  });
}
