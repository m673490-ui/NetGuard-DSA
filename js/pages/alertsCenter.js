import { esc, icon } from '../dom.js';
import { store } from '../state.js';

export function renderAlertsCenterPage() {
  const { alerts, incidents, devices, flows, persistedAlerts, alertCommentsByKey, currentUser, authModeSource } = store;
  const tab = store.ui.alertsTab || 'alerts';
  const search = store.ui.alertsSearch || '';
  const sevFilter = store.ui.alertsSev || 'ALL';
  const statusFilter = store.ui.alertsStatus || 'ALL';
  const canManageAlerts = store.can('manage_alerts');
  const canManageIncidents = store.can('manage_incidents');
  const isBlocked = (ip) => store.blockedIps.some((r) => r.ipOrCidr === ip && r.active);

  const q = search.trim().toLowerCase();
  const filteredAlerts = alerts
    .filter((a) => {
      if (sevFilter !== 'ALL' && a.severity !== sevFilter) return false;
      if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
      if (q) {
        return (
          a.scenario.toLowerCase().includes(q) ||
          a.sourceIp.toLowerCase().includes(q) ||
          a.destinationIp.toLowerCase().includes(q)
        );
      }
      return true;
    })
    .sort((a, b) => b.priorityScore - a.priorityScore);

  const selectedAlert =
    alerts.find((a) => a.id === store.selectedAlertId) ?? filteredAlerts[0] ?? null;

  const selectedIncident =
    incidents.find((i) => i.id === store.ui.selectedIncId) ?? incidents[0] ?? null;

  const resolvedIncCount = incidents.filter((i) => i.status === 'Resolved' || i.status === 'Closed').length;
  const avgRespMin = (() => {
    const responded = incidents.filter((i) => i.firstRespondedAt);
    if (responded.length === 0) return '-';
    const avgMs = responded.reduce((s, i) => s + ((i.firstRespondedAt ?? i.createdAt) - i.createdAt), 0) / responded.length;
    return `${(avgMs / 60_000).toFixed(1)} min`;
  })();

  let bodyHtml = '';

  if (tab === 'alerts') {
    const devMatch = selectedAlert ? devices.find((d) => d.ipAddress === selectedAlert.destinationIp) : null;
    const relFlows = selectedAlert
      ? flows.filter((f) => selectedAlert.relatedFlowKeys.includes(f.key)).slice(0, 4)
      : [];

    bodyHtml = `
      <div class="grid-12">
        <div class="col-lg-5 stack-sm">
          <div class="card stack-xs">
            <div class="input-icon-wrap">
              ${icon('search', 'ng-icon ng-icon-sm input-icon')}
              <input id="ng-alert-search" class="input" type="text" placeholder="Search alerts..." value="${esc(search)}" />
            </div>
            <div class="grid-2-tight">
              <select id="ng-alert-sev" class="select">
                <option value="ALL" ${sevFilter === 'ALL' ? 'selected' : ''}>All Severities</option>
                ${['Critical', 'High', 'Medium', 'Low'].map((s) => `<option value="${s}" ${sevFilter === s ? 'selected' : ''}>${s}</option>`).join('')}
              </select>
              <select id="ng-alert-status" class="select">
                <option value="ALL" ${statusFilter === 'ALL' ? 'selected' : ''}>All Statuses</option>
                ${['New', 'Acknowledged', 'Investigating', 'Resolved', 'False Positive'].map((s) => `<option value="${s}" ${statusFilter === s ? 'selected' : ''}>${s}</option>`).join('')}
              </select>
            </div>
          </div>

          <div class="stack-xs" style="max-height:540px;overflow-y:auto">
            ${
              filteredAlerts.length === 0
                ? `<div class="card text-xs text-subtle" style="text-align:center;padding:32px">No alerts match the current filters. Run a Simulation Lab scenario to trigger alerts.</div>`
                : filteredAlerts
                    .map((a) => {
                      const isSel = selectedAlert?.id === a.id;
                      const tone = a.severity === 'Critical' ? 'text-rose' : a.severity === 'High' ? 'text-amber' : 'text-sky';
                      return `
                        <button type="button" class="list-card ${isSel ? 'selected' : ''}" data-action="select-alert" data-alert-id="${esc(a.id)}">
                          <div class="flex-between">
                            <span class="font-mono text-xs font-semibold ${tone}">${esc(a.severity)} · Prio ${a.priorityScore}</span>
                            <span class="font-mono text-11 text-subtle">${esc(a.status)}</span>
                          </div>
                          <div class="text-sm font-semibold text-primary" style="margin-top:4px">${esc(a.scenario)}</div>
                          <div class="font-mono text-11 text-subtle" style="margin-top:2px">${esc(a.sourceIp)} -> ${esc(a.destinationIp)}</div>
                          <div class="font-mono text-11 text-faint" style="margin-top:4px">Engines: ${esc(a.engines.join(', '))}</div>
                        </button>`;
                    })
                    .join('')
            }
          </div>
        </div>

        <div class="col-lg-7">
          ${
            !selectedAlert
              ? `<div class="card text-xs text-subtle" style="text-align:center;padding:48px">Select an alert to open the investigation panel.</div>`
              : `
            <div class="card card-lg stack-sm">
              <div class="flex-between">
                <div>
                  <div class="font-mono text-xs text-subtle">${esc(selectedAlert.id)} · Priority ${selectedAlert.priorityScore}</div>
                  <h3 class="text-lg font-semibold text-primary">${esc(selectedAlert.scenario)}</h3>
                </div>
                <div class="toolbar-group">
                  <select class="select" style="width:auto" data-action="alert-status-change" data-alert-id="${esc(selectedAlert.id)}" ${canManageAlerts ? '' : 'disabled'}>
                    ${['New', 'Acknowledged', 'Investigating', 'Resolved', 'False Positive'].map((s) => `<option value="${s}" ${selectedAlert.status === s ? 'selected' : ''}>${s}</option>`).join('')}
                  </select>
                  <button
                    type="button"
                    class="btn ${isBlocked(selectedAlert.sourceIp) ? 'btn-outline-sky' : 'btn-danger-outline'}"
                    data-action="alert-block-ip"
                    data-ip="${esc(selectedAlert.sourceIp)}"
                    data-sev="${esc(selectedAlert.severity)}"
                    data-scenario="${esc(selectedAlert.scenario)}"
                    ${canManageAlerts ? '' : 'disabled'}
                  >
                    ${icon('ban', 'ng-icon ng-icon-xs')}
                    <span>${isBlocked(selectedAlert.sourceIp) ? 'Blocked' : 'Block IP'}</span>
                  </button>
                  ${
                    selectedAlert.linkedIncidentId
                      ? `<button type="button" class="btn btn-outline-sky" data-action="view-inc" data-inc-id="${esc(selectedAlert.linkedIncidentId)}">View ${esc(selectedAlert.linkedIncidentId)}</button>`
                      : `<button type="button" class="btn btn-primary" data-action="create-inc" data-alert-id="${esc(selectedAlert.id)}" ${canManageIncidents ? '' : 'disabled'}>${icon('filePlus', 'ng-icon ng-icon-sm')}<span>Create Incident</span></button>`
                  }
                </div>
              </div>

              <div class="inset-box flex-between">
                <div class="inline-row">
                  <span class="text-subtle">Assigned To:</span>
                  <input
                    id="ng-alert-assignee"
                    type="text"
                    class="input font-mono"
                    style="width:160px;padding:4px 8px"
                    placeholder="Unassigned"
                    value="${esc(selectedAlert.assignee || '')}"
                    ${canManageAlerts ? '' : 'disabled'}
                  />
                  <button type="button" class="btn btn-sm" data-action="alert-save-assignee" data-alert-id="${esc(selectedAlert.id)}" ${canManageAlerts ? '' : 'disabled'}>Save</button>
                </div>
                <span class="text-11 text-subtle">${authModeSource === 'sandbox' ? 'Sandbox mode' : 'Synced to SQL + live stream'}</span>
              </div>

              <div class="grid-2" style="gap:12px">
                <div class="inset-box">
                  <div class="text-subtle" style="margin-bottom:4px">Correlated Engine Evidence</div>
                  <ul class="list-bullets text-secondary">
                    ${(selectedAlert.evidences || []).map((ev) => `<li><strong>${esc(ev.engine || 'Engine')}:</strong> ${esc(ev.summary || ev)}</li>`).join('')}
                  </ul>
                </div>
                <div class="inset-box stack-xs">
                  <div class="text-subtle">Target Device &amp; Baseline</div>
                  <div class="font-mono text-primary">Source: ${esc(selectedAlert.sourceIp)}</div>
                  <div class="font-mono text-primary">Target: ${esc(selectedAlert.destinationIp)}</div>
                  <div class="text-muted">Device Importance: ${devMatch?.importance.totalScore ?? 'N/A'} (${esc(devMatch?.category ?? 'Unknown')})</div>
                  <div class="text-muted">Z-Score Status: ${esc(selectedAlert.zScoreContext?.status ?? store.lastZScoreResult?.status ?? 'N/A')}</div>
                </div>
              </div>

              <div class="inset-box">
                <div class="text-subtle" style="margin-bottom:6px">Related 5-Tuple Flows</div>
                ${
                  relFlows.length === 0
                    ? `<span class="text-subtle">No matching bidirectional flows found.</span>`
                    : relFlows
                        .map(
                          (f) => `
                      <div class="kv-row">
                        <span>${esc(f.initiatorIp)}:${f.initiatorPort} <-> ${esc(f.responderIp)}:${f.responderPort}</span>
                        <span class="text-subtle">${esc(f.protocol)} · ${esc(f.state)} · ${(f.forwardPackets ?? 0) + (f.reversePackets ?? 0)} pkts</span>
                      </div>`
                        )
                        .join('')
                }
              </div>

              <div class="stack-xs">
                <div class="flex-between">
                  <div class="inline-row">
                    ${icon('messageSquare', 'ng-icon ng-icon-xs text-sky')}
                    <div class="sub-title">Shared Investigation Comments (${(alertCommentsByKey[selectedAlert.id] || []).length})</div>
                  </div>
                  <button type="button" class="btn btn-sm" data-action="alert-refresh-comments" data-alert-id="${esc(selectedAlert.id)}">Refresh</button>
                </div>
                <div class="stack-xs" style="max-height:190px;overflow-y:auto">
                  ${
                    (alertCommentsByKey[selectedAlert.id] || []).length === 0 && selectedAlert.analystNotes.length === 0
                      ? `<div class="text-xs text-subtle">No comments yet. All team members (including Viewers) can post observations here.</div>`
                      : (alertCommentsByKey[selectedAlert.id] || [])
                          .map(
                            (c) => `
                          <div class="comment-item">
                            <div class="comment-meta">
                              <span><strong class="font-mono text-primary">${esc(c.author)}</strong> · ${esc(c.authorRole)}</span>
                              <span class="font-mono">${esc(new Date(c.createdAt).toLocaleString())}</span>
                            </div>
                            <div class="text-secondary">${esc(c.body)}</div>
                          </div>`
                          )
                          .join('') +
                        selectedAlert.analystNotes.map((n) => `<div class="inset-box font-mono text-muted">${esc(n)}</div>`).join('')
                  }
                </div>
                <form id="ng-alert-note-form" class="inline-row-nowrap" data-alert-id="${esc(selectedAlert.id)}">
                  <input id="ng-alert-note-input" type="text" class="input flex-1" placeholder="Add shared observation as ${esc(currentUser?.role || 'Viewer')}..." />
                  <button type="submit" class="btn btn-primary">Post</button>
                </form>
              </div>
            </div>`
          }
        </div>
      </div>`;
  } else if (tab === 'saved') {
    bodyHtml = `
      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <h3 class="section-title">Saved Alert Triage History (${persistedAlerts.length})</h3>
          <button type="button" class="btn btn-sm" data-action="persisted-refresh">
            ${icon('refresh', 'ng-icon ng-icon-xs')}
            <span>Refresh</span>
          </button>
        </div>
        ${
          authModeSource === 'sandbox'
            ? `<p class="text-xs text-subtle">Sign in with a Google or SQL account to browse cross-session saved alert triage history.</p>`
            : persistedAlerts.length === 0
              ? `<p class="text-xs text-subtle">No persisted alerts saved yet. Run a simulation or triage an alert to store it in the SQL database.</p>`
              : `
            <div class="table-wrap table-scroll-lg">
              <table class="ng-table compact">
                <thead>
                  <tr>
                    <th>Alert Key</th>
                    <th>Severity</th>
                    <th>Scenario</th>
                    <th>Source IP</th>
                    <th>Status</th>
                    <th>Assignee</th>
                    <th>Updated By</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  ${persistedAlerts
                    .map(
                      (a) => `
                    <tr>
                      <td class="font-mono text-primary whitespace-nowrap">${esc(a.alertKey)}</td>
                      <td class="${a.severity === 'Critical' ? 'text-rose' : a.severity === 'High' ? 'text-amber' : 'text-sky'}">${esc(a.severity)}</td>
                      <td class="text-secondary">${esc(a.scenario)}</td>
                      <td class="font-mono text-subtle whitespace-nowrap">${esc(a.sourceIp)}</td>
                      <td class="text-primary font-semibold whitespace-nowrap">${esc(a.status)}</td>
                      <td class="font-mono text-muted">${esc(a.assignee || '—')}</td>
                      <td class="font-mono text-subtle">${esc(a.updatedBy || '—')}</td>
                      <td class="font-mono text-sky">${a.commentCount ?? 0}</td>
                    </tr>`
                    )
                    .join('')}
                </tbody>
              </table>
            </div>`
        }
      </div>`;
  } else {
    bodyHtml = `
      <div class="grid-12">
        <div class="col-lg-4 stack-xs">
          ${
            incidents.length === 0
              ? `<div class="card text-xs text-subtle" style="text-align:center;padding:32px">No incidents created yet. Escalate an alert from the Alerts tab.</div>`
              : incidents
                  .map(
                    (inc) => `
                <button type="button" class="list-card ${selectedIncident?.id === inc.id ? 'selected' : ''}" data-action="select-inc" data-inc-id="${esc(inc.id)}">
                  <div class="flex-between">
                    <span class="font-mono text-xs text-sky">${esc(inc.id)}</span>
                    <span class="font-mono text-11 text-subtle">${esc(inc.status)}</span>
                  </div>
                  <div class="text-sm font-semibold text-primary" style="margin-top:4px">${esc(inc.title)}</div>
                  <div class="font-mono text-11 text-subtle" style="margin-top:4px">Risk Index: ${inc.riskScore}/100 · ${esc(inc.assignedAnalyst)}</div>
                </button>`
                  )
                  .join('')
          }
        </div>

        <div class="col-lg-8">
          ${
            !selectedIncident
              ? `<div class="card text-xs text-subtle" style="text-align:center;padding:48px">Select an incident to execute response playbooks and review SLA deadlines.</div>`
              : `
            <div class="card card-lg stack-sm">
              <div class="flex-between">
                <div>
                  <div class="font-mono text-xs text-sky">${esc(selectedIncident.id)} · ${esc(selectedIncident.playbookName)}</div>
                  <h3 class="text-lg font-semibold text-primary">${esc(selectedIncident.title)}</h3>
                </div>
                <select class="select" style="width:auto" data-action="inc-status-change" data-inc-id="${esc(selectedIncident.id)}" ${canManageIncidents ? '' : 'disabled'}>
                  ${['Open', 'Investigating', 'Contained', 'Resolved', 'Closed'].map((s) => `<option value="${s}" ${selectedIncident.status === s ? 'selected' : ''}>${s}</option>`).join('')}
                </select>
              </div>

              <div class="grid-3" style="gap:12px">
                <div class="inset-box">
                  <div class="text-subtle">Risk Index (not probability)</div>
                  <div class="font-mono text-2xl font-bold text-primary" style="margin-top:4px">${selectedIncident.riskScore} / 100</div>
                </div>
                <div class="inset-box">
                  <div class="text-subtle">SLA First Response Due</div>
                  <div class="font-mono text-xs font-semibold text-amber" style="margin-top:4px">${esc(new Date(selectedIncident.slaFirstResponseDue).toLocaleTimeString())}</div>
                </div>
                <div class="inset-box">
                  <div class="text-subtle">SLA Resolution Due</div>
                  <div class="font-mono text-xs font-semibold text-rose" style="margin-top:4px">${esc(new Date(selectedIncident.slaResolutionDue).toLocaleTimeString())}</div>
                </div>
              </div>

              <p class="text-xs text-subtle">${esc(selectedIncident.riskExplanation)}</p>

              <div class="stack-xs">
                <h4 class="sub-title">Response Playbook Checklist</h4>
                ${selectedIncident.playbookSteps
                  .map(
                    (step) => `
                  <button
                    type="button"
                    class="playbook-step"
                    data-action="toggle-step"
                    data-inc-id="${esc(selectedIncident.id)}"
                    data-step-id="${esc(step.id)}"
                    ${canManageIncidents ? '' : 'disabled'}
                  >
                    ${icon(step.completed ? 'checkSquare' : 'square', `ng-icon ${step.completed ? 'text-emerald' : 'text-faint'}`)}
                    <div class="flex-1">
                      <div class="font-semibold ${step.completed ? 'line-through text-subtle' : 'text-primary'}">${esc(step.title)}</div>
                      <div class="text-subtle" style="margin-top:2px">${esc(step.guidance)}</div>
                    </div>
                  </button>`
                  )
                  .join('')}
              </div>

              <div class="stack-xs">
                <h4 class="sub-title">Incident Notes &amp; Timeline</h4>
                <form id="ng-inc-note-form" class="inline-row-nowrap" data-inc-id="${esc(selectedIncident.id)}">
                  <input id="ng-inc-note-input" type="text" class="input flex-1" placeholder="Record containment action..." ${canManageIncidents ? '' : 'disabled'} />
                  <button type="submit" class="btn" ${canManageIncidents ? '' : 'disabled'}>Save</button>
                </form>
                <div class="stack-xs" style="max-height:140px;overflow-y:auto">
                  ${selectedIncident.timeline
                    .map(
                      (ev) => `
                    <div class="font-mono text-11 text-subtle">[${esc(new Date(ev.timestamp).toLocaleTimeString())}] ${esc(ev.actor)}: ${esc(ev.action)}</div>`
                    )
                    .join('')}
                </div>
              </div>
            </div>`
          }
        </div>
      </div>

      <div class="card grid-3 text-xs">
        <div><span class="text-subtle">Incidents Tracked:</span> <strong class="font-mono text-primary">${incidents.length}</strong></div>
        <div><span class="text-subtle">Resolved / Closed:</span> <strong class="font-mono text-emerald">${resolvedIncCount}</strong></div>
        <div><span class="text-subtle">Avg First Response:</span> <strong class="font-mono text-primary">${esc(avgRespMin)}</strong></div>
      </div>`;
  }

  return `
    <div class="stack">
      <div class="seg-tabs" style="align-self:flex-start">
        <button type="button" class="seg-tab ${tab === 'alerts' ? 'active' : ''}" data-action="alerts-tab" data-tab="alerts">Alerts &amp; Investigation (${alerts.length})</button>
        <button type="button" class="seg-tab ${tab === 'saved' ? 'active' : ''}" data-action="alerts-tab" data-tab="saved">Saved Triage History (${persistedAlerts.length})</button>
        <button type="button" class="seg-tab ${tab === 'incidents' ? 'active' : ''}" data-action="alerts-tab" data-tab="incidents">Incidents, Playbooks &amp; SLA (${incidents.length})</button>
      </div>
      ${bodyHtml}
    </div>
  `;
}

export function bindAlertsCenterPage(root) {
  root.querySelectorAll('[data-action="alerts-tab"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.alertsTab = btn.getAttribute('data-tab') || 'alerts';
      store.notify();
    });
  });

  const searchEl = root.querySelector('#ng-alert-search');
  if (searchEl) {
    searchEl.addEventListener('input', () => {
      store.ui.alertsSearch = searchEl.value;
      store.notify();
    });
  }
  const sevEl = root.querySelector('#ng-alert-sev');
  if (sevEl) {
    sevEl.addEventListener('change', () => {
      store.ui.alertsSev = sevEl.value;
      store.notify();
    });
  }
  const statusEl = root.querySelector('#ng-alert-status');
  if (statusEl) {
    statusEl.addEventListener('change', () => {
      store.ui.alertsStatus = statusEl.value;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="select-alert"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const aid = btn.getAttribute('data-alert-id');
      store.selectedAlertId = aid;
      if (aid) void store.loadAlertComments(aid);
      store.notify();
    });
  });

  root.querySelector('[data-action="persisted-refresh"]')?.addEventListener('click', () => {
    void store.loadPersistedAlerts();
  });

  root.querySelector('[data-action="alert-refresh-comments"]')?.addEventListener('click', (e) => {
    const aid = e.currentTarget.getAttribute('data-alert-id');
    if (aid) void store.loadAlertComments(aid);
  });

  root.querySelector('[data-action="alert-save-assignee"]')?.addEventListener('click', (e) => {
    const aid = e.currentTarget.getAttribute('data-alert-id');
    const inp = root.querySelector('#ng-alert-assignee');
    if (aid && inp) {
      void store.saveAlertTriage(aid, { assignee: inp.value.trim() || null });
    }
  });

  root.querySelector('[data-action="alert-block-ip"]')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ip = btn.getAttribute('data-ip') || '';
    const sev = btn.getAttribute('data-sev') || 'High';
    const scenario = btn.getAttribute('data-scenario') || 'Security Alert';
    const res = await store.blockIp({
      ipOrCidr: ip,
      direction: 'Inbound',
      severity: sev,
      reason: `Blocked from ${scenario}`,
    });
    if (res.ok) {
      store.ui.fwNotice = `Blocked ${ip} from Alerts Center.`;
      store.notify();
    }
  });

  const alertStatusSel = root.querySelector('[data-action="alert-status-change"]');
  if (alertStatusSel) {
    alertStatusSel.addEventListener('change', () => {
      const id = alertStatusSel.getAttribute('data-alert-id');
      if (id) store.updateAlertStatus(id, alertStatusSel.value);
    });
  }

  const createIncBtn = root.querySelector('[data-action="create-inc"]');
  if (createIncBtn) {
    createIncBtn.addEventListener('click', () => {
      const id = createIncBtn.getAttribute('data-alert-id');
      if (!id) return;
      const inc = store.createIncident(id);
      if (inc) {
        store.ui.selectedIncId = inc.id;
        store.ui.alertsTab = 'incidents';
        store.notify();
      }
    });
  }

  const viewIncBtn = root.querySelector('[data-action="view-inc"]');
  if (viewIncBtn) {
    viewIncBtn.addEventListener('click', () => {
      store.ui.selectedIncId = viewIncBtn.getAttribute('data-inc-id');
      store.ui.alertsTab = 'incidents';
      store.notify();
    });
  }

  const alertNoteForm = root.querySelector('#ng-alert-note-form');
  if (alertNoteForm) {
    alertNoteForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = root.querySelector('#ng-alert-note-input');
      const id = alertNoteForm.getAttribute('data-alert-id');
      if (id && input && input.value.trim()) {
        const text = input.value.trim();
        input.value = '';
        await store.postAlertComment(id, text);
      }
    });
  }

  root.querySelectorAll('[data-action="select-inc"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.selectedIncId = btn.getAttribute('data-inc-id');
      store.notify();
    });
  });

  const incStatusSel = root.querySelector('[data-action="inc-status-change"]');
  if (incStatusSel) {
    incStatusSel.addEventListener('change', () => {
      const id = incStatusSel.getAttribute('data-inc-id');
      if (id) store.updateIncidentStatus(id, incStatusSel.value);
    });
  }

  root.querySelectorAll('[data-action="toggle-step"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const incId = btn.getAttribute('data-inc-id');
      const stepId = btn.getAttribute('data-step-id');
      if (incId && stepId) store.togglePlaybookStep(incId, stepId);
    });
  });

  const incNoteForm = root.querySelector('#ng-inc-note-form');
  if (incNoteForm) {
    incNoteForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const input = root.querySelector('#ng-inc-note-input');
      const id = incNoteForm.getAttribute('data-inc-id');
      if (id && input && input.value.trim()) {
        store.addIncidentNote(id, input.value.trim());
      }
    });
  }
}
