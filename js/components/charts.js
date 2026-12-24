import { esc } from '../dom.js';

export function renderAreaTrendChart({ data, primaryLabel, secondaryLabel = '', unit = '', height = 160, chartId = '' }) {
  const w = 520;
  const h = height;
  const padL = 38;
  const padR = 12;
  const padT = 14;
  const padB = 24;

  const safeData = data && data.length > 0 ? data : [{ label: 'Now', value: 0, secondary: 0 }];
  const maxVal = Math.max(1, ...safeData.map((d) => Math.max(d.value, d.secondary ?? 0)));

  const xFor = (i) =>
    safeData.length === 1
      ? padL + (w - padL - padR) / 2
      : padL + (i / (safeData.length - 1)) * (w - padL - padR);
  const yFor = (v) => h - padB - (v / maxVal) * (h - padT - padB);

  const primaryPoints = safeData.map((d, i) => `${xFor(i)},${yFor(d.value)}`).join(' ');
  const primaryArea = `${padL},${h - padB} ${primaryPoints} ${xFor(safeData.length - 1)},${h - padB}`;
  const secondaryPoints = secondaryLabel
    ? safeData.map((d, i) => `${xFor(i)},${yFor(d.secondary ?? 0)}`).join(' ')
    : '';

  const gridLines = [0, 0.5, 1]
    .map((t) => {
      const y = h - padB - t * (h - padT - padB);
      return `
        <g>
          <line x1="${padL}" x2="${w - padR}" y1="${y}" y2="${y}" class="chart-grid-line" />
          <text x="${padL - 6}" y="${y + 3}" text-anchor="end" class="chart-axis-text">${Math.round(maxVal * t)}</text>
        </g>`;
    })
    .join('');

  const stride = Math.max(1, Math.floor(safeData.length / 4));
  const dotsAndLabels = safeData
    .map((d, i) => {
      const showLabel = i === 0 || i === safeData.length - 1 || i % stride === 0;
      const readout = `${d.label} — ${primaryLabel}: ${d.value.toLocaleString()} ${unit}${
        secondaryLabel ? ` · ${secondaryLabel}: ${(d.secondary ?? 0).toLocaleString()} ${unit}` : ''
      }`;
      return `
        <g>
          <circle cx="${xFor(i)}" cy="${yFor(d.value)}" r="2.5" class="chart-dot" data-chart-tip="${esc(readout)}" data-chart-id="${esc(chartId)}" />
          ${showLabel ? `<text x="${xFor(i)}" y="${h - 6}" text-anchor="middle" class="chart-axis-text">${esc(d.label)}</text>` : ''}
        </g>`;
    })
    .join('');

  return `
    <div style="position:relative;width:100%">
      <svg viewBox="0 0 ${w} ${h}" class="chart-svg" role="img" aria-label="${esc(primaryLabel)} trend chart">
        ${gridLines}
        <polygon points="${primaryArea}" class="chart-area" />
        <polyline points="${primaryPoints}" class="chart-line-primary" />
        ${secondaryLabel ? `<polyline points="${secondaryPoints}" class="chart-line-secondary" />` : ''}
        ${dotsAndLabels}
      </svg>
      <div class="chart-hover-readout hidden" data-readout-for="${esc(chartId)}"></div>
    </div>
  `;
}

export function renderDonutChart({ slices, centerLabel, centerValue }) {
  const total = Math.max(1, slices.reduce((acc, s) => acc + s.value, 0));
  const r = 48;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const circles = slices
    .map((s) => {
      const len = (s.value / total) * circ;
      const dash = `${len} ${circ - len}`;
      const dashOffset = -offset;
      offset += len;
      return `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${esc(s.strokeHex)}" stroke-width="14" stroke-dasharray="${dash}" stroke-dashoffset="${dashOffset}" />`;
    })
    .join('');

  const legend = slices
    .slice(0, 5)
    .map(
      (s) => `
      <div class="donut-legend-row">
        <div class="donut-legend-key">
          <span class="donut-swatch" style="background-color:${esc(s.strokeHex)}"></span>
          <span>${esc(s.label)}</span>
        </div>
        <span class="font-mono tabular-nums text-subtle">${s.value} (${Math.round((s.value / total) * 100)}%)</span>
      </div>`
    )
    .join('');

  return `
    <div class="donut-wrap">
      <div class="donut-box">
        <svg viewBox="0 0 120 120" class="donut-svg" role="img" aria-label="${esc(centerLabel)}">
          <circle cx="60" cy="60" r="${r}" fill="none" stroke-width="14" class="donut-track" />
          ${circles}
        </svg>
        <div class="donut-center">
          <span class="donut-val">${esc(centerValue)}</span>
          <span class="donut-lbl">${esc(centerLabel)}</span>
        </div>
      </div>
      <div class="donut-legend">${legend}</div>
    </div>
  `;
}

export function renderHorizontalBarList({ items, unit = '' }) {
  if (!items || items.length === 0) {
    return `<p class="text-xs text-subtle" style="padding:16px 0">No records in current window.</p>`;
  }
  const maxVal = Math.max(1, ...items.map((i) => i.value));
  return `
    <div class="bar-list">
      ${items
        .map((item) => {
          const pct = Math.max(4, Math.round((item.value / maxVal) * 100));
          const tone = item.tone ?? 'sky';
          return `
            <div>
              <div class="bar-item-head">
                <span class="bar-label">${esc(item.label)}</span>
                <span class="bar-meta">${item.value.toLocaleString()} ${esc(unit)}${item.subtext ? ` · ${esc(item.subtext)}` : ''}</span>
              </div>
              <div class="bar-track">
                <div class="bar-fill ${esc(tone)}" style="width:${pct}%"></div>
              </div>
            </div>`;
        })
        .join('')}
    </div>
  `;
}

export function bindChartHover(root) {
  root.querySelectorAll('[data-chart-tip]').forEach((dot) => {
    const chartId = dot.getAttribute('data-chart-id');
    const readout = chartId ? root.querySelector(`[data-readout-for="${chartId}"]`) : null;
    if (!readout) return;
    dot.addEventListener('mouseenter', () => {
      dot.setAttribute('r', '4.5');
      readout.textContent = dot.getAttribute('data-chart-tip') || '';
      readout.classList.remove('hidden');
    });
    dot.addEventListener('mouseleave', () => {
      dot.setAttribute('r', '2.5');
      readout.classList.add('hidden');
    });
  });
}
