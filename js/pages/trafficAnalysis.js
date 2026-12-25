import {
  bindChartHover,
  renderAreaTrendChart,
  renderDonutChart,
  renderHorizontalBarList,
} from '../components/charts.js';
import {
  autoDetectColumnMapping,
  exportTrafficToCsv,
  parseCsvText,
  SAMPLE_CSV_TEMPLATE,
  validateAndTransformCsvRows,
} from '../core/csv.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

const MAPPING_FIELDS = [
  ['timestamp', 'Timestamp'],
  ['sourceIp', 'Source IP'],
  ['destinationIp', 'Destination IP'],
  ['sourcePort', 'Source Port'],
  ['destinationPort', 'Destination Port'],
  ['protocol', 'Protocol'],
  ['packetSize', 'Packet Size'],
  ['tcpFlags', 'TCP Flags'],
  ['label', 'Label'],
];

const PORT_SERVICES = {
  22: 'SSH',
  53: 'DNS',
  80: 'HTTP',
  123: 'NTP',
  443: 'HTTPS',
  554: 'RTSP',
  3389: 'RDP',
  5432: 'PostgreSQL',
  8080: 'HTTP-Alt',
};

const HEATMAP_VLANS = [10, 20, 30, 40, 0];
const HEATMAP_PROTOS = ['HTTPS', 'TCP', 'UDP', 'DNS', 'ICMPv6', 'HTTP', 'OTHER'];

function computeAnalytics(records) {
  const portMap = new Map();
  const dirMap = new Map();
  const dirBytes = new Map();
  const talkerMap = new Map();
  const heatMap = new Map(); // "vlan|proto" -> { count, anom }

  const sizeBuckets = [
    { label: '0-128 B', value: 0 },
    { label: '129-512 B', value: 0 },
    { label: '513-1024 B', value: 0 },
    { label: '1025+ B', value: 0 },
  ];

  for (const r of records) {
    const portKey = String(r.destinationPort);
    portMap.set(portKey, (portMap.get(portKey) ?? 0) + 1);
    dirMap.set(r.direction, (dirMap.get(r.direction) ?? 0) + 1);
    dirBytes.set(r.direction, (dirBytes.get(r.direction) ?? 0) + (Number(r.packetSize) || 0));

    if (r.packetSize <= 128) sizeBuckets[0].value++;
    else if (r.packetSize <= 512) sizeBuckets[1].value++;
    else if (r.packetSize <= 1024) sizeBuckets[2].value++;
    else sizeBuckets[3].value++;

    // Top talkers
    const cur = talkerMap.get(r.sourceIp) || { ip: r.sourceIp, pkts: 0, bytes: 0, inBytes: 0, outBytes: 0, anom: 0 };
    const sz = Number(r.packetSize) || 0;
    cur.pkts++;
    cur.bytes += sz;
    if (r.direction === 'Inbound') cur.inBytes += sz;
    else cur.outBytes += sz;
    if (r.label === 'Anomalous') cur.anom++;
    talkerMap.set(r.sourceIp, cur);

    // VLAN x Protocol matrix
    const vlan = HEATMAP_VLANS.includes(Number(r.vlanId)) ? Number(r.vlanId) : 0;
    const rawProto = String(r.protocol || 'OTHER').toUpperCase();
    const proto = HEATMAP_PROTOS.find((p) => p.toUpperCase() === rawProto) || 'OTHER';
    const hk = `${vlan}|${proto}`;
    const cell = heatMap.get(hk) || { count: 0, anom: 0 };
    cell.count++;
    if (r.label === 'Anomalous') cell.anom++;
    heatMap.set(hk, cell);
  }

  const topPorts = Array.from(portMap.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([p, value]) => ({
      label: PORT_SERVICES[Number(p)] ? `${p} ${PORT_SERVICES[Number(p)]}` : `Port ${p}`,
      value,
      tone: 'sky',
    }));

  const dirSlices = Array.from(dirMap.entries()).map(([label, value], i) => ({
    label,
    value,
    strokeHex: ['#0284c7', '#06b6d4', '#10b981', '#f59e0b'][i % 4],
  }));

  const dirVolumeItems = ['Inbound', 'Outbound', 'Internal'].map((d) => ({
    label: d,
    value: Math.round((dirBytes.get(d) || 0) / 1024),
    tone: d === 'Inbound' ? 'amber' : d === 'Outbound' ? 'sky' : 'emerald',
  }));

  const topTalkers = Array.from(talkerMap.values())
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 6);

  const trend = records.slice(-16).map((r, i) => ({ label: `#${i + 1}`, value: r.packetSize }));
  return { topPorts, dirSlices, dirVolumeItems, topTalkers, heatMap, sizeBuckets, trend };
}

export function renderTrafficAnalysisPage() {
  const { records, csvHistory } = store;
  const analytics = computeAnalytics(records);
  const rawText = store.ui.csvRawText ?? SAMPLE_CSV_TEMPLATE;
  const fileName = store.ui.csvFileName || 'sample_traffic.csv';
  const parsed = parseCsvText(rawText);
  const mapping = store.ui.csvMapping || autoDetectColumnMapping(parsed.headers);
  const validation = store.ui.csvValidation;

  return `
    <div class="stack">
      <div class="grid-3">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px">Packet Size Distribution</h3>
          ${renderHorizontalBarList({ items: analytics.sizeBuckets.map((b) => ({ ...b, tone: 'emerald' })), unit: 'pkts' })}
        </div>
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px">Top Destination Ports</h3>
          ${renderHorizontalBarList({ items: analytics.topPorts, unit: 'pkts' })}
        </div>
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px">Traffic Direction Split</h3>
          ${renderDonutChart({ slices: analytics.dirSlices, centerLabel: 'Flows', centerValue: records.length })}
        </div>
      </div>

      <div class="grid-2">
        <div class="card stack-sm">
          <div class="flex-between">
            <h3 class="card-title">Top Talkers &amp; Bandwidth Spike Breakdown</h3>
            <span class="font-mono text-11 text-subtle">Top 6 Source IPs</span>
          </div>
          <div class="table-wrap">
            <table class="ng-table compact">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th class="text-right">Pkts</th>
                  <th class="text-right">Volume</th>
                  <th class="text-right">In / Out</th>
                  <th class="text-right">Status</th>
                </tr>
              </thead>
              <tbody>
                ${analytics.topTalkers
                  .map((t) => {
                    const isCulprit = (store.spikeAlert && store.spikeAlert.sourceIp === t.ip) || t.anom > 0;
                    const dev = store.devices.find((d) => d.ipAddress === t.ip);
                    return `
                      <tr class="${isCulprit ? 'watchlist-row' : ''}">
                        <td class="font-mono text-primary whitespace-nowrap" title="${esc(dev?.hostname || t.ip)}">${esc(t.ip)}</td>
                        <td class="font-mono text-right tabular-nums">${t.pkts}</td>
                        <td class="font-mono text-right tabular-nums text-sky">${(t.bytes / 1024).toFixed(1)} KB</td>
                        <td class="font-mono text-right tabular-nums text-subtle">${(t.inBytes / 1024).toFixed(1)}/${(t.outBytes / 1024).toFixed(1)}</td>
                        <td class="text-right ${isCulprit ? 'text-rose font-semibold' : 'text-emerald'}">${isCulprit ? `Spike (${t.anom})` : 'Normal'}</td>
                      </tr>`;
                  })
                  .join('')}
              </tbody>
            </table>
          </div>
          <div class="divider-top">
            <div class="sub-title" style="margin-bottom:8px">Inbound vs Outbound vs Internal Volume (KB)</div>
            ${renderHorizontalBarList({ items: analytics.dirVolumeItems, unit: 'KB' })}
          </div>
        </div>

        <div class="card stack-sm">
          <div class="flex-between">
            <h3 class="card-title">Protocol &amp; VLAN Anomaly Heatmap</h3>
            <span class="font-mono text-11 text-subtle">Red cell = anomalous hits</span>
          </div>
          <div class="table-wrap">
            <table class="heatmap-table">
              <thead>
                <tr>
                  <th style="text-align:left">VLAN</th>
                  ${HEATMAP_PROTOS.map((p) => `<th>${esc(p)}</th>`).join('')}
                </tr>
              </thead>
              <tbody>
                ${HEATMAP_VLANS.map(
                  (v) => `
                  <tr>
                    <th style="text-align:left;padding-right:8px">${v === 0 ? 'Ext/0' : `VLAN ${v}`}</th>
                    ${HEATMAP_PROTOS.map((p) => {
                      const cell = analytics.heatMap.get(`${v}|${p}`) || { count: 0, anom: 0 };
                      const cls = cell.anom > 0 ? 'heatmap-anom' : cell.count === 0 ? 'heat-zero' : cell.count > 12 ? 'heat-high' : 'heat-low';
                      return `<td class="${cls}" title="${v === 0 ? 'External/Default' : `VLAN ${v}`} · ${p}: ${cell.count} pkts, ${cell.anom} anomalous">${cell.count}${cell.anom > 0 ? '*' : ''}</td>`;
                    }).join('')}
                  </tr>`
                ).join('')}
              </tbody>
            </table>
          </div>
          <p class="text-11 text-subtle">Cells marked with <strong>*</strong> contain packets flagged anomalous by rule or statistical detection.</p>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3 class="card-title">Recent Packet Byte Volume</h3>
          <button type="button" class="btn" data-action="ta-export-csv">
            ${icon('download', 'ng-icon ng-icon-sm')}
            <span>Export Canonical CSV</span>
          </button>
        </div>
        ${renderAreaTrendChart({
          data: analytics.trend,
          primaryLabel: 'Bytes / packet',
          unit: 'B',
          height: 150,
          chartId: 'ta-bytes',
        })}
      </div>

      <div class="card stack-sm">
        <div class="flex-between">
          <div>
            <h3 class="section-title">CSV Import &amp; Column-Mapping Wizard</h3>
            <p class="text-xs text-subtle" style="margin-top:2px">
              Import Wireshark, Zeek, NetFlow, or custom CSV logs. Validates IPv4/IPv6 syntax, deduplicates rows, and supports rollback.
            </p>
          </div>
          <label class="btn" style="cursor:pointer">
            ${icon('upload', 'ng-icon ng-icon-sm')}
            <span>Choose CSV File</span>
            <input id="ng-csv-file" type="file" accept=".csv,text/csv" class="sr-only" />
          </label>
        </div>

        <textarea id="ng-csv-text" class="textarea font-mono" rows="5">${esc(rawText)}</textarea>

        <div class="grid-3" style="gap:10px">
          ${MAPPING_FIELDS.map(
            ([key, label]) => `
            <div class="field">
              <label class="field-label">${esc(label)}</label>
              <select class="select" data-action="csv-map" data-field="${key}">
                <option value="">(Unmapped)</option>
                ${parsed.headers.map((h) => `<option value="${esc(h)}" ${mapping[key] === h ? 'selected' : ''}>${esc(h)}</option>`).join('')}
              </select>
            </div>`
          ).join('')}
        </div>

        <div class="toolbar-group">
          <button type="button" class="btn" data-action="csv-validate">Validate Rows (${parsed.rows.length})</button>
          <button type="button" class="btn btn-primary" data-action="csv-import">Import Valid Records</button>
          <button type="button" class="btn" data-action="csv-reset-sample">Load Sample Dual-Stack CSV</button>
          <span class="font-mono text-11 text-subtle">File: ${esc(fileName)}</span>
        </div>

        ${
          validation
            ? `
          <div class="inset-box stack-xs">
            <div class="font-semibold text-primary">
              Validation Summary: ${validation.records.length} valid · ${validation.invalidRows.length} invalid · ${validation.duplicateCount} duplicates
            </div>
            ${
              validation.invalidRows.length > 0
                ? `<ul class="list-bullets text-rose">${validation.invalidRows
                    .slice(0, 5)
                    .map((e) => `<li>Row ${e.rowNumber}: ${esc(e.reason)}</li>`)
                    .join('')}</ul>`
                : ''
            }
          </div>`
            : ''
        }

        ${
          csvHistory.length > 0
            ? `
          <div class="divider-top">
            <h4 class="sub-title" style="margin-bottom:8px">Import History &amp; Rollback</h4>
            <div class="stack-xs">
              ${csvHistory
                .map(
                  (h) => `
                <div class="widget-cust-item">
                  <div class="font-mono text-xs">
                    <span class="font-semibold text-primary">${esc(h.fileName)}</span>
                    <span class="text-subtle"> · ${h.validRows} imported, ${h.invalidRows} invalid, ${h.duplicatesSkipped} dupes</span>
                  </div>
                  ${
                    h.rolledBack
                      ? `<span class="text-subtle text-xs">Rolled back</span>`
                      : `<button type="button" class="btn btn-sm" data-action="csv-rollback" data-import-id="${esc(h.id)}">${icon('rotateCcw', 'ng-icon ng-icon-xs')}<span>Rollback</span></button>`
                  }
                </div>`
                )
                .join('')}
            </div>
          </div>`
            : ''
        }
      </div>
    </div>
  `;
}

export function bindTrafficAnalysisPage(root) {
  bindChartHover(root);

  const expBtn = root.querySelector('[data-action="ta-export-csv"]');
  if (expBtn) {
    expBtn.addEventListener('click', () => {
      downloadTextFile(exportTrafficToCsv(store.records), 'netguard-traffic.csv', 'text/csv;charset=utf-8;');
    });
  }

  const fileInput = root.querySelector('#ng-csv-file');
  if (fileInput) {
    fileInput.addEventListener('change', () => {
      const f = fileInput.files?.[0];
      if (!f) return;
      store.ui.csvFileName = f.name;
      const reader = new FileReader();
      reader.onload = () => {
        const text = String(reader.result ?? '');
        store.ui.csvRawText = text;
        store.ui.csvMapping = autoDetectColumnMapping(parseCsvText(text).headers);
        store.ui.csvValidation = null;
        store.notify();
      };
      reader.readAsText(f);
    });
  }

  const textEl = root.querySelector('#ng-csv-text');
  if (textEl) {
    textEl.addEventListener('input', () => {
      store.ui.csvRawText = textEl.value;
      store.ui.csvMapping = autoDetectColumnMapping(parseCsvText(textEl.value).headers);
    });
  }

  root.querySelectorAll('[data-action="csv-map"]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const rawText = store.ui.csvRawText ?? SAMPLE_CSV_TEMPLATE;
      const current = store.ui.csvMapping || autoDetectColumnMapping(parseCsvText(rawText).headers);
      const field = sel.getAttribute('data-field');
      if (field) {
        store.ui.csvMapping = { ...current, [field]: sel.value || undefined };
      }
    });
  });

  const validateBtn = root.querySelector('[data-action="csv-validate"]');
  if (validateBtn) {
    validateBtn.addEventListener('click', () => {
      const rawText = store.ui.csvRawText ?? SAMPLE_CSV_TEMPLATE;
      const parsed = parseCsvText(rawText);
      const mapping = store.ui.csvMapping || autoDetectColumnMapping(parsed.headers);
      const existingSigs = new Set(
        store.records.map((r) => `${r.timestamp}|${r.sourceIp}|${r.destinationIp}|${r.sourcePort}|${r.destinationPort}|${r.protocol}`)
      );
      store.ui.csvValidation = validateAndTransformCsvRows(parsed.rows, mapping, existingSigs);
      store.notify();
    });
  }

  const importBtn = root.querySelector('[data-action="csv-import"]');
  if (importBtn) {
    importBtn.addEventListener('click', () => {
      const rawText = store.ui.csvRawText ?? SAMPLE_CSV_TEMPLATE;
      const parsed = parseCsvText(rawText);
      const mapping = store.ui.csvMapping || autoDetectColumnMapping(parsed.headers);
      const existingSigs = new Set(
        store.records.map((r) => `${r.timestamp}|${r.sourceIp}|${r.destinationIp}|${r.sourcePort}|${r.destinationPort}|${r.protocol}`)
      );
      const res = validateAndTransformCsvRows(parsed.rows, mapping, existingSigs);
      store.ui.csvValidation = res;
      if (res.records.length > 0) {
        const csvName = store.ui.csvFileName || 'upload.csv';
        store.ingestRecords(res.records, `CSV:${csvName}`);
        store.recordCsvImport({
          id: `imp-${Date.now()}`,
          fileName: csvName,
          timestamp: Date.now(),
          totalRows: res.totalRows,
          validRows: res.records.length,
          invalidRows: res.invalidRows.length,
          duplicatesSkipped: res.duplicateCount,
          importedRecordIds: res.records.map((r) => r.id),
          rolledBack: false,
        });
        if (store.authModeSource !== 'sandbox') {
          void store.saveSnapshotToDatabase('CsvImport', csvName, res.records);
        }
      } else {
        store.notify();
      }
    });
  }

  const resetBtn = root.querySelector('[data-action="csv-reset-sample"]');
  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      store.ui.csvRawText = SAMPLE_CSV_TEMPLATE;
      store.ui.csvFileName = 'sample_traffic.csv';
      store.ui.csvMapping = autoDetectColumnMapping(parseCsvText(SAMPLE_CSV_TEMPLATE).headers);
      store.ui.csvValidation = null;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="csv-rollback"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-import-id');
      if (id) store.rollbackCsvImport(id);
    });
  });
}
