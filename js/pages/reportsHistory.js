import { exportTrafficToCsv } from '../core/csv.js';
import { downloadBinaryFile, exportTrafficToPcap, parsePcapBuffer } from '../core/pcap.js';
import { downloadTextFile, esc, icon } from '../dom.js';
import { store } from '../state.js';

export function renderReportsHistoryPage() {
  const { records, alerts, incidents, devices, auditLogs, csvHistory, networkHealth } = store;
  const catFilter = store.ui.auditCatFilter || 'ALL';
  const filteredLogs = auditLogs.filter((l) => catFilter === 'ALL' || l.category === catFilter);

  return `
    <div class="stack">
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div>
            <h3 class="section-title">Executive SOC &amp; Incident Reports</h3>
            <p class="text-xs text-subtle">Export traffic records, alerts, incidents, and audit history in CSV, JSON, or print-to-PDF format.</p>
          </div>
          <div class="toolbar-group">
            <button type="button" class="btn" data-action="rep-csv">${icon('download', 'ng-icon ng-icon-sm')}<span>Export Traffic CSV</span></button>
            <button type="button" class="btn" data-action="rep-pcap">${icon('download', 'ng-icon ng-icon-sm')}<span>Export Wireshark PCAP</span></button>
            <label class="btn" style="cursor:pointer">${icon('upload', 'ng-icon ng-icon-sm')}<span>Import .pcap</span><input id="ng-rep-pcap-file" type="file" accept=".pcap" class="sr-only" /></label>
            <button type="button" class="btn" data-action="rep-json">${icon('download', 'ng-icon ng-icon-sm')}<span>Export SOC JSON</span></button>
            <button type="button" class="btn btn-primary" data-action="rep-print">${icon('printer', 'ng-icon ng-icon-sm')}<span>Print / Save PDF</span></button>
          </div>
        </div>
        ${store.pcapNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(store.pcapNotice)}</div>` : ''}

        <div class="grid-4">
          <div class="inset-box"><div class="text-subtle">Tracked Packets</div><div class="font-mono text-2xl font-bold text-primary" style="margin-top:4px">${records.length}</div></div>
          <div class="inset-box"><div class="text-subtle">Active/Total Alerts</div><div class="font-mono text-2xl font-bold text-primary" style="margin-top:4px">${alerts.length}</div></div>
          <div class="inset-box"><div class="text-subtle">Incidents Logged</div><div class="font-mono text-2xl font-bold text-primary" style="margin-top:4px">${incidents.length}</div></div>
          <div class="inset-box"><div class="text-subtle">Health Score</div><div class="font-mono text-2xl font-bold text-sky" style="margin-top:4px">${networkHealth.score}</div></div>
        </div>
      </div>

      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <h3 class="section-title">Centralized Audit Trail (${filteredLogs.length})</h3>
          <div class="toolbar-group">
            <select id="ng-audit-cat" class="select" style="width:auto">
              ${['ALL', 'Auth', 'UserMgmt', 'RuleChange', 'Ingestion', 'Incident', 'Backup', 'Settings']
                .map((c) => `<option value="${c}" ${catFilter === c ? 'selected' : ''}>${c === 'ALL' ? 'All Categories' : c}</option>`)
                .join('')}
            </select>
            <button type="button" class="btn" data-action="rep-audit-csv">Export Audit CSV</button>
          </div>
        </div>
        <div class="table-wrap table-scroll-lg">
          <table class="ng-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor (Role)</th>
                <th>Category</th>
                <th>Action</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              ${filteredLogs
                .map(
                  (l) => `
                <tr>
                  <td class="font-mono text-subtle whitespace-nowrap">${esc(new Date(l.timestamp).toLocaleTimeString())}</td>
                  <td class="font-mono text-primary whitespace-nowrap">${esc(l.actor)} (${esc(l.actorRole)})</td>
                  <td class="font-mono text-sky">${esc(l.category)}</td>
                  <td class="font-semibold text-secondary">${esc(l.action)}</td>
                  <td class="text-subtle">${esc(l.details)}</td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card card-lg">
        <div class="flex-between" style="margin-bottom:10px">
          <h3 class="section-title">Saved SQL Simulations &amp; Captures (${store.savedCaptures.length})</h3>
          ${store.authModeSource !== 'sandbox' ? `<button type="button" class="btn btn-sm" data-action="rep-refresh-caps">${icon('refresh', 'ng-icon ng-icon-xs')}<span>Refresh</span></button>` : ''}
        </div>
        ${
          store.authModeSource === 'sandbox'
            ? `<p class="text-xs text-subtle">Running in ephemeral Evaluation Sandbox. Sign in with Google or a SQL account to view archived database sessions.</p>`
            : store.savedCaptures.length === 0
              ? `<p class="text-xs text-subtle">No saved simulation or capture sessions yet.</p>`
              : `<div class="table-wrap">
                  <table class="ng-table compact">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Type</th>
                        <th>Scenario / File</th>
                        <th class="text-right">Packets</th>
                        <th class="text-right">Alerts</th>
                        <th>Status</th>
                        <th>Export</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${store.savedCaptures
                        .map(
                          (s) => `
                        <tr>
                          <td class="font-mono text-subtle">#${s.id}</td>
                          <td class="font-mono text-sky">${esc(s.sourceType)}</td>
                          <td class="text-primary">${esc(s.scenarioName)}</td>
                          <td class="font-mono text-right tabular-nums">${s.packetCount}</td>
                          <td class="font-mono text-right tabular-nums">${s.alertCount}</td>
                          <td class="text-muted">${esc(s.status)}</td>
                          <td class="toolbar-group" style="gap:6px">
                            <button type="button" class="btn btn-sm" data-action="rep-cap-csv" data-sid="${s.id}">CSV</button>
                            <button type="button" class="btn btn-sm" data-action="rep-cap-pcap" data-sid="${s.id}">.pcap</button>
                          </td>
                        </tr>`
                        )
                        .join('')}
                    </tbody>
                  </table>
                </div>`
        }
      </div>

      <div class="card card-lg">
        <h3 class="section-title" style="margin-bottom:10px">CSV Ingestion Ledger (${csvHistory.length})</h3>
        ${
          csvHistory.length === 0
            ? `<p class="text-xs text-subtle">No CSV imports recorded in this session yet. Use Traffic Analysis to upload logs.</p>`
            : `<div class="stack-xs">
                ${csvHistory
                  .map(
                    (h) => `
                  <div class="widget-cust-item font-mono">
                    <span class="text-primary">${esc(h.fileName)} · ${h.validRows} valid / ${h.invalidRows} invalid / ${h.duplicatesSkipped} dupes</span>
                    <span class="text-subtle">${h.rolledBack ? 'Rolled Back' : 'Active'}</span>
                  </div>`
                  )
                  .join('')}
              </div>`
        }
      </div>
    </div>
  `;
}

export function bindReportsHistoryPage(root) {
  const csvBtn = root.querySelector('[data-action="rep-csv"]');
  if (csvBtn) {
    csvBtn.addEventListener('click', () => {
      downloadTextFile(exportTrafficToCsv(store.records), 'netguard-traffic-report.csv', 'text/csv;charset=utf-8;');
    });
  }

  root.querySelector('[data-action="rep-pcap"]')?.addEventListener('click', () => {
    downloadBinaryFile(exportTrafficToPcap(store.records), 'netguard-traffic-report.pcap');
  });

  const repPcapInput = root.querySelector('#ng-rep-pcap-file');
  if (repPcapInput) {
    repPcapInput.addEventListener('change', async () => {
      const f = repPcapInput.files?.[0];
      if (!f) return;
      try {
        const buf = await f.arrayBuffer();
        const res = parsePcapBuffer(buf);
        if (!res.ok) {
          store.pcapNotice = `PCAP import failed: ${res.error}`;
          store.notify();
          return;
        }
        store.ingestRecords(res.records, `PCAP:${f.name}`);
        store.pcapNotice = `Imported ${res.records.length} packet(s) from ${f.name}${res.skipped ? ` (${res.skipped} skipped)` : ''}.`;
        store.notify();
      } catch {
        store.pcapNotice = 'Could not read the selected .pcap file.';
        store.notify();
      }
    });
  }

  const jsonBtn = root.querySelector('[data-action="rep-json"]');
  if (jsonBtn) {
    jsonBtn.addEventListener('click', () => {
      const payload = {
        generatedAt: new Date().toISOString(),
        networkHealth: store.networkHealth,
        totals: {
          records: store.records.length,
          alerts: store.alerts.length,
          incidents: store.incidents.length,
          devices: store.devices.length,
        },
        alerts: store.alerts,
        incidents: store.incidents,
        devices: store.devices.map((d) => ({
          ip: d.ipAddress,
          hostname: d.hostname,
          category: d.category,
          status: d.status,
          importance: d.importance.totalScore,
        })),
      };
      downloadTextFile(JSON.stringify(payload, null, 2), 'netguard-soc-report.json', 'application/json');
    });
  }

  const printBtn = root.querySelector('[data-action="rep-print"]');
  if (printBtn) {
    printBtn.addEventListener('click', () => window.print());
  }

  const catSel = root.querySelector('#ng-audit-cat');
  if (catSel) {
    catSel.addEventListener('change', () => {
      store.ui.auditCatFilter = catSel.value;
      store.notify();
    });
  }

  const auditCsvBtn = root.querySelector('[data-action="rep-audit-csv"]');
  if (auditCsvBtn) {
    auditCsvBtn.addEventListener('click', () => {
      const catFilter = store.ui.auditCatFilter || 'ALL';
      const filteredLogs = store.auditLogs.filter((l) => catFilter === 'ALL' || l.category === catFilter);
      const rows = ['timestamp,actor,role,category,action,details'].concat(
        filteredLogs.map(
          (l) => `"${new Date(l.timestamp).toISOString()}","${l.actor}","${l.actorRole}","${l.category}","${l.action}","${String(l.details).replace(/"/g, '""')}"`
        )
      );
      downloadTextFile(rows.join('\n'), 'netguard-audit-trail.csv', 'text/csv;charset=utf-8;');
    });
  }

  const refCapsBtn = root.querySelector('[data-action="rep-refresh-caps"]');
  if (refCapsBtn) {
    refCapsBtn.addEventListener('click', () => void store.loadSavedCaptures());
  }

  root.querySelectorAll('[data-action="rep-cap-csv"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = Number(btn.getAttribute('data-sid'));
      if (!sid) return;
      const rows = await store.fetchCaptureRecords(sid);
      if (rows.length > 0) {
        downloadTextFile(exportTrafficToCsv(rows), `netguard-capture-${sid}.csv`, 'text/csv;charset=utf-8;');
      }
    });
  });

  root.querySelectorAll('[data-action="rep-cap-pcap"]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const sid = Number(btn.getAttribute('data-sid'));
      if (!sid) return;
      const rows = await store.fetchCaptureRecords(sid);
      if (rows.length > 0) {
        downloadBinaryFile(exportTrafficToPcap(rows), `netguard-capture-${sid}.pcap`);
      }
    });
  });
}
