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

function computeAnalytics(records) {
  const portMap = new Map();
  const dirMap = new Map();
  const sizeBuckets = [
    { label: '0-128 B', value: 0 },
    { label: '129-512 B', value: 0 },
    { label: '513-1024 B', value: 0 },
    { label: '1025+ B', value: 0 },
  ];
  for (const r of records) {
    portMap.set(String(r.destinationPort), (portMap.get(String(r.destinationPort)) ?? 0) + 1);
    dirMap.set(r.direction, (dirMap.get(r.direction) ?? 0) + 1);
    if (r.packetSize <= 128) sizeBuckets[0].value++;
    else if (r.packetSize <= 512) sizeBuckets[1].value++;
    else if (r.packetSize <= 1024) sizeBuckets[2].value++;
    else sizeBuckets[3].value++;
  }
  const topPorts = Array.from(portMap.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([p, value]) => ({ label: `Port ${p}`, value, tone: 'sky' }));

  const dirSlices = Array.from(dirMap.entries()).map(([label, value], i) => ({
    label,
    value,
    strokeHex: ['#0284c7', '#06b6d4', '#10b981', '#f59e0b'][i % 4],
  }));

  const trend = records.slice(-16).map((r, i) => ({ label: `#${i + 1}`, value: r.packetSize }));
  return { topPorts, dirSlices, sizeBuckets, trend };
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
