import { exportTrafficToPcap, downloadBinaryFile } from '../core/pcap.js';
import { esc, icon } from '../dom.js';
import { store } from '../state.js';

function renderScrubberSparkline(records, activeIndex) {
  if (!records || records.length === 0) {
    return `<div class="inset-box text-xs text-subtle text-center" style="padding:20px">No packets loaded. Click "Snapshot Live Buffer" or pick a saved SQL capture.</div>`;
  }
  const w = 680;
  const h = 84;
  const pad = 8;
  const step = Math.max(1, Math.floor(records.length / 80));
  const sampled = [];
  for (let i = 0; i < records.length; i += step) {
    sampled.push({ idx: i, size: Number(records[i].packetSize) || 64, anom: records[i].label === 'Anomalous' });
  }
  if (sampled[sampled.length - 1]?.idx !== records.length - 1) {
    const last = records[records.length - 1];
    sampled.push({ idx: records.length - 1, size: Number(last.packetSize) || 64, anom: last.label === 'Anomalous' });
  }

  const maxSize = Math.max(200, ...sampled.map((s) => s.size));
  const barW = Math.max(2, ((w - pad * 2) / sampled.length) - 1.5);
  const bars = sampled
    .map((s, k) => {
      const x = pad + (k / sampled.length) * (w - pad * 2);
      const bh = Math.max(3, (s.size / maxSize) * (h - pad * 2));
      const y = h - pad - bh;
      const played = s.idx <= activeIndex;
      const fill = s.anom ? (played ? '#e11d48' : 'rgba(225,29,72,0.35)') : played ? '#0ea5e9' : 'rgba(148,163,184,0.35)';
      return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="1" fill="${fill}" />`;
    })
    .join('');

  const cursorX = records.length > 1
    ? pad + (activeIndex / (records.length - 1)) * (w - pad * 2)
    : pad;

  return `
    <svg viewBox="0 0 ${w} ${h}" class="playback-spark-svg" role="img" aria-label="Packet timeline scrubber sparkline">
      ${bars}
      <line x1="${cursorX.toFixed(1)}" y1="2" x2="${cursorX.toFixed(1)}" y2="${h - 2}" stroke="#f59e0b" stroke-width="2.2" />
      <circle cx="${cursorX.toFixed(1)}" cy="6" r="3.5" fill="#f59e0b" />
    </svg>`;
}

export function renderTrafficPlaybackPage() {
  const pb = store.playback;
  const recs = pb.records || [];
  const total = recs.length;
  const idx = total > 0 ? Math.max(0, Math.min(total - 1, pb.index)) : 0;
  const played = total > 0 ? recs.slice(0, idx + 1) : [];

  const totalBytes = played.reduce((s, r) => s + (Number(r.packetSize) || 0), 0);
  const anomCount = played.filter((r) => r.label === 'Anomalous').length;
  const protoCount = new Set(played.map((r) => r.protocol)).size;
  const curRec = total > 0 ? recs[idx] : null;
  const windowRows = played.slice(-30).reverse();

  return `
    <div class="stack">
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div>
            <h2 class="section-title">Traffic Playback &amp; Time-Scrubber</h2>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Replay a live buffer snapshot or archived Cloud SQL capture packet-by-packet to inspect attacks in slow motion.
            </p>
          </div>
          <div class="toolbar-group">
            <select id="ng-pb-source" class="select" style="width:auto;max-width:260px" aria-label="Playback source">
              <option value="buffer" ${pb.source === 'buffer' ? 'selected' : ''}>Live Capture Buffer (${store.records.length} pkts)</option>
              ${store.savedCaptures
                .map(
                  (c) => `<option value="sql:${c.id}" ${pb.source === `sql:${c.id}` ? 'selected' : ''}>SQL #${c.id} · ${esc(c.scenarioName)} (${c.packetCount} pkts)</option>`
                )
                .join('')}
            </select>
            <button type="button" class="btn" data-action="pb-reload-buffer">
              ${icon('refresh', 'ng-icon ng-icon-sm')}
              <span>Snapshot Live Buffer</span>
            </button>
            <button type="button" class="btn" data-action="pb-export-pcap" ${total === 0 ? 'disabled' : ''}>
              ${icon('download', 'ng-icon ng-icon-sm')}
              <span>Export .pcap</span>
            </button>
          </div>
        </div>

        <div class="inset-box flex-between" style="font-size:12px">
          <span class="font-mono text-primary">
            ${pb.loading ? 'Loading SQL capture session...' : esc(pb.sessionLabel)}
          </span>
          <span class="font-mono text-subtle tabular-nums">
            Packet ${total > 0 ? idx + 1 : 0} / ${total}
            ${curRec ? ` · ${esc(new Date(curRec.timestamp).toLocaleTimeString())}` : ''}
          </span>
        </div>

        ${renderScrubberSparkline(recs, idx)}

        <div class="scrubber-row">
          <input
            id="ng-pb-range"
            type="range"
            class="scrubber-range"
            min="0"
            max="${Math.max(0, total - 1)}"
            value="${idx}"
            ${total <= 1 ? 'disabled' : ''}
            aria-label="Playback position scrubber"
          />
        </div>

        <div class="flex-between">
          <div class="toolbar-group">
            <button type="button" class="btn" data-action="pb-reset" ${total === 0 ? 'disabled' : ''} title="Reset to start">
              ${icon('rotateCcw', 'ng-icon ng-icon-sm')}
              <span>Reset</span>
            </button>
            <button type="button" class="btn" data-action="pb-prev" ${idx <= 0 ? 'disabled' : ''} title="Step back 1 packet">
              ${icon('skipBack', 'ng-icon ng-icon-sm')}
              <span>Back</span>
            </button>
            <button type="button" class="btn btn-primary" data-action="pb-toggle" ${total === 0 ? 'disabled' : ''}>
              ${icon(pb.playing ? 'pause' : 'play', 'ng-icon ng-icon-sm')}
              <span>${pb.playing ? 'Pause' : 'Play'}</span>
            </button>
            <button type="button" class="btn" data-action="pb-next" ${idx >= total - 1 ? 'disabled' : ''} title="Step forward 1 packet">
              ${icon('skipForward', 'ng-icon ng-icon-sm')}
              <span>Step</span>
            </button>
          </div>

          <div class="toolbar-group">
            <span class="text-xs text-subtle">Speed:</span>
            <div class="seg-tabs" style="padding:2px">
              ${[1, 2, 5]
                .map(
                  (spd) => `<button type="button" class="seg-tab ${pb.speed === spd ? 'active' : ''}" data-action="pb-speed" data-speed="${spd}">${spd}x</button>`
                )
                .join('')}
            </div>
          </div>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-label">Packets Replayed</div>
          <div class="kpi-value">${played.length}</div>
          <div class="kpi-sub">of ${total} in timeline</div>
        </div>
        <div class="card">
          <div class="kpi-label">Cumulative Volume</div>
          <div class="kpi-value">${(totalBytes / 1024).toFixed(1)} KB</div>
          <div class="kpi-sub">${totalBytes.toLocaleString()} bytes</div>
        </div>
        <div class="card">
          <div class="kpi-label">Protocols Seen</div>
          <div class="kpi-value">${protoCount}</div>
          <div class="kpi-sub">up to current cursor</div>
        </div>
        <div class="card">
          <div class="kpi-label">Anomalous Packets</div>
          <div class="kpi-value ${anomCount > 0 ? 'text-rose' : 'text-emerald'}">${anomCount}</div>
          <div class="kpi-sub">${played.length > 0 ? ((anomCount / played.length) * 100).toFixed(1) : '0.0'}% of replayed</div>
        </div>
        <div class="card kpi-card-last">
          <div class="kpi-label">Active Packet</div>
          <div class="kpi-value" style="font-size:18px">${curRec ? esc(curRec.protocol) : '--'}</div>
          <div class="kpi-sub font-mono">${curRec ? `${curRec.packetSize} B · IPv${curRec.ipVersion}` : 'No packet'}</div>
        </div>
      </div>

      <div class="card" style="padding:0;overflow:hidden">
        <div class="flex-between" style="padding:14px 16px;border-bottom:1px solid var(--border)">
          <h3 class="card-title">Replayed Packet Window (Latest 30 up to Cursor)</h3>
          <span class="font-mono text-11 text-subtle">Current packet highlighted</span>
        </div>
        <div class="table-wrap table-scroll-lg" style="max-height:420px">
          <table class="ng-table padded compact">
            <thead style="position:sticky;top:0;background:var(--bg-surface-muted);z-index:2">
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto</th>
                <th>Size</th>
                <th>Dir</th>
                <th>Label</th>
              </tr>
            </thead>
            <tbody>
              ${
                windowRows.length === 0
                  ? `<tr><td colspan="7" class="text-center text-subtle" style="padding:24px">Load a live buffer snapshot or SQL capture session to begin playback.</td></tr>`
                  : windowRows
                      .map((r, i) => {
                        const isCur = i === 0;
                        const isAnom = r.label === 'Anomalous';
                        return `
                          <tr class="${isCur ? 'selected' : isAnom ? 'watchlist-row' : ''}">
                            <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(r.timestamp).toLocaleTimeString())}</td>
                            <td class="font-mono text-primary whitespace-nowrap">${esc(r.sourceIp)}:${r.sourcePort}</td>
                            <td class="font-mono text-primary whitespace-nowrap">${esc(r.destinationIp)}:${r.destinationPort}</td>
                            <td class="font-mono font-semibold text-sky">${esc(r.protocol)}</td>
                            <td class="font-mono text-muted tabular-nums">${r.packetSize} B</td>
                            <td class="text-subtle">${esc(r.direction)}</td>
                            <td class="${isAnom ? 'text-rose font-semibold' : 'text-subtle'}">${esc(r.label || 'Normal')}</td>
                          </tr>`;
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

export function bindTrafficPlaybackPage(root) {
  const srcSel = root.querySelector('#ng-pb-source');
  if (srcSel) {
    srcSel.addEventListener('change', () => {
      void store.loadPlaybackSource(srcSel.value);
    });
  }

  root.querySelector('[data-action="pb-reload-buffer"]')?.addEventListener('click', () => {
    void store.loadPlaybackSource('buffer');
  });

  root.querySelector('[data-action="pb-export-pcap"]')?.addEventListener('click', () => {
    if (store.playback.records.length === 0) return;
    const bytes = exportTrafficToPcap(store.playback.records);
    downloadBinaryFile(bytes, 'netguard-playback.pcap');
  });

  const rangeEl = root.querySelector('#ng-pb-range');
  if (rangeEl) {
    rangeEl.addEventListener('input', () => {
      store.setPlaybackIndex(Number(rangeEl.value));
    });
  }

  root.querySelector('[data-action="pb-reset"]')?.addEventListener('click', () => store.stopPlayback());
  root.querySelector('[data-action="pb-prev"]')?.addEventListener('click', () => store.stepPlayback(-1));
  root.querySelector('[data-action="pb-next"]')?.addEventListener('click', () => store.stepPlayback(1));
  root.querySelector('[data-action="pb-toggle"]')?.addEventListener('click', () => store.togglePlayback());

  root.querySelectorAll('[data-action="pb-speed"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.setPlaybackSpeed(Number(btn.getAttribute('data-speed')) || 1);
    });
  });
}
