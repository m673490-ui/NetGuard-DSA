import { renderAdminOnlyBadge, renderRoleChip, renderRoleNoticeBar } from '../components/roleUi.js';
import { RBAC_MATRIX_ROWS, formatPortalLabel, getRoleMeta, isAdminRole } from '../core/roles.js';
import { downloadTextFile, esc, icon, netGuardLogoSvg } from '../dom.js';
import { store } from '../state.js';

function formatShortTime(isoOrMs) {
  if (!isoOrMs) return '—';
  const d = new Date(isoOrMs);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatEventLabel(eventType) {
  const map = {
    initial_admin: 'Initial Admin Created',
    google_signin: 'Google Sign-In',
    password_signin: 'Password Sign-In',
    register: 'Account Registered',
    login_failed: 'Failed Sign-In',
    logout: 'Signed Out',
    user_approved: 'User Approved',
    user_unlocked: 'Account Unlocked',
    role_updated: 'Role Updated',
    user_rejected: 'Request Declined',
    portal_mismatch: 'Wrong Portal Blocked',
    staff_created: 'Staff Account Created',
  };
  return map[eventType] || String(eventType || 'Event').replace(/_/g, ' ');
}

export function renderSettingsPage() {
  const { theme, accentColor, retentionPolicy, accounts, authActivity, activeSessions, authModeSource, currentUser } = store;
  const canManageUsers = store.can('manage_users');
  const canBackup = store.can('manage_backups');
  const backupMsg = store.ui.backupMessage;
  const userNotice = store.ui.userActionNotice;
  const sessionNotice = store.ui.sessionNotice;
  const isSandbox = authModeSource === 'sandbox';
  const pendingUsers = accounts.filter((u) => !u.approved);
  const approvedUsers = accounts.filter((u) => u.approved);

  const roleMeta = getRoleMeta(currentUser?.role);
  const activeColClass = (colRole) => {
    if (colRole !== roleMeta.role) return '';
    return `rbac-active-${roleMeta.key}`;
  };

  const cellMarkup = (val, type = 'perm') => {
    if (type === 'text') {
      return `<span class="rbac-portal-text">${esc(val)}</span>`;
    }
    return val === 'yes'
      ? `<span class="rbac-yes" title="Allowed" aria-label="Allowed">${icon('check', 'ng-icon ng-icon-xs')}<span class="rbac-cell-text">Allowed</span></span>`
      : `<span class="rbac-no" title="Locked" aria-label="Locked">${icon('lock', 'ng-icon ng-icon-xs')}<span class="rbac-cell-text">Locked</span></span>`;
  };

  const staffErr = store.ui.staffCreateError;
  const staffBusy = Boolean(store.ui.staffCreateLoading);

  return `
    <div class="stack">
      ${renderRoleNoticeBar(
        currentUser?.role,
        `<strong>Signed in as ${esc(currentUser?.username || 'user')} (${esc(roleMeta.label)})</strong> — ${esc(roleMeta.description)}`,
        { roleAttr: 'status' }
      )}

      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <div>
            <h3 class="section-title">Admin vs Analyst vs Viewer Access Matrix</h3>
            <p class="text-xs text-subtle" style="margin-top:2px">Each role uses a dedicated sign-in portal and server-enforced permission set. Your active column is highlighted below.</p>
          </div>
          ${renderRoleChip(currentUser?.role, { labelOverride: `Your Role: ${roleMeta.label}` })}
        </div>
        <div class="table-wrap">
          <table class="ng-table compact rbac-matrix-table">
            <thead>
              <tr>
                <th>Capability</th>
                <th class="${activeColClass('Admin')}">Admin${roleMeta.role === 'Admin' ? '<span class="rbac-you"> (You)</span>' : ''}</th>
                <th class="${activeColClass('Analyst')}">Analyst${roleMeta.role === 'Analyst' ? '<span class="rbac-you"> (You)</span>' : ''}</th>
                <th class="${activeColClass('Viewer')}">Viewer${roleMeta.role === 'Viewer' ? '<span class="rbac-you"> (You)</span>' : ''}</th>
              </tr>
            </thead>
            <tbody>
              ${RBAC_MATRIX_ROWS.map(
                (row) => `
                <tr>
                  <td class="text-primary">${esc(row.label)}</td>
                  <td class="${activeColClass('Admin')}">${cellMarkup(row.admin, row.type)}</td>
                  <td class="${activeColClass('Analyst')}">${cellMarkup(row.analyst, row.type)}</td>
                  <td class="${activeColClass('Viewer')}">${cellMarkup(row.viewer, row.type)}</td>
                </tr>`
              ).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="grid-2">
        <div class="card card-lg stack-sm">
          <h3 class="section-title">Appearance &amp; Theme</h3>
          <div class="inline-row">
            <button type="button" class="btn" data-action="set-theme">
              ${icon(theme === 'dark' ? 'sun' : 'moon', 'ng-icon ng-icon-sm')}
              <span>Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode</span>
            </button>
          </div>
          <div class="field">
            <span class="field-label">Accent Color</span>
            <div class="inline-row">
              ${['sky', 'cyan', 'indigo', 'emerald']
                .map(
                  (c) => `
                <button
                  type="button"
                  class="btn ${accentColor === c ? 'btn-outline-sky' : ''}"
                  style="text-transform:capitalize"
                  data-action="set-accent"
                  data-accent="${c}"
                >${c}</button>`
                )
                .join('')}
            </div>
          </div>
        </div>

        <div class="card card-lg stack-sm">
          <div class="flex-between">
            <h3 class="section-title">Data Retention Policy (Days)</h3>
            ${!canManageUsers ? renderAdminOnlyBadge() : ''}
          </div>
          <div class="grid-2-tight">
            ${Object.entries(retentionPolicy)
              .map(
                ([k, v]) => `
              <div class="field">
                <label class="field-label">${esc(k.replace(/Days$/, '').replace(/([A-Z])/g, ' $1'))}</label>
                <input type="number" min="1" max="3650" class="input font-mono" value="${v}" data-action="retention-input" data-key="${k}" ${canManageUsers ? '' : 'disabled'} />
              </div>`
              )
              .join('')}
          </div>
        </div>
      </div>

      ${
        !isSandbox && canManageUsers
          ? `
        <div class="card card-lg stack-sm ${pendingUsers.length > 0 ? 'pending-card-highlight' : ''}" id="ng-pending-requests-card">
          <div class="flex-between">
            <div class="inline-row">
              ${icon('shieldAlert', `ng-icon ng-icon-sm ${pendingUsers.length > 0 ? 'text-amber' : 'text-subtle'}`)}
              <h3 class="section-title">Pending Viewer &amp; Access Requests (${pendingUsers.length})</h3>
            </div>
            <button type="button" class="btn btn-sm" data-action="users-refresh">
              ${icon('refresh', 'ng-icon ng-icon-xs')}
              <span>Refresh</span>
            </button>
          </div>
          ${userNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(userNotice)}</div>` : ''}
          ${
            pendingUsers.length === 0
              ? `<p class="text-xs text-subtle">No pending viewer access requests right now. New password registrations will appear here for approval.</p>`
              : `
            <div class="table-wrap">
              <table class="ng-table">
                <thead>
                  <tr>
                    <th>Username</th>
                    <th>Email</th>
                    <th>Method</th>
                    <th>Requested</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  ${pendingUsers
                    .map((u) => {
                      const providerLabel = u.provider === 'google' ? 'Google' : 'Password';
                      return `
                        <tr>
                          <td class="font-mono text-primary font-semibold">${esc(u.username)}</td>
                          <td class="text-subtle">${esc(u.email)}</td>
                          <td class="text-muted">${esc(providerLabel)}</td>
                          <td class="font-mono text-subtle whitespace-nowrap">${esc(formatShortTime(u.createdAt))}</td>
                          <td>
                            <div class="inline-row">
                              <button type="button" class="btn btn-primary btn-sm" data-action="user-approve-viewer" data-uid="${esc(u.id)}">
                                ${icon('check', 'ng-icon ng-icon-xs')}
                                <span>Accept Viewer</span>
                              </button>
                              <button type="button" class="btn btn-sm" data-action="user-approve-analyst" data-uid="${esc(u.id)}">
                                Accept Analyst
                              </button>
                              <button type="button" class="btn btn-sm btn-danger-outline" data-action="user-reject" data-uid="${esc(u.id)}" data-uname="${esc(u.username)}">
                                ${icon('x', 'ng-icon ng-icon-xs')}
                                <span>Decline</span>
                              </button>
                            </div>
                          </td>
                        </tr>`;
                    })
                    .join('')}
                </tbody>
              </table>
            </div>`
          }
        </div>
        <div class="card card-lg stack-sm" id="ng-create-staff-card">
          <div class="flex-between">
            <div>
              <div class="inline-row">
                ${icon('userPlus', 'ng-icon ng-icon-sm text-amber')}
                <h3 class="section-title">Provision Analyst or Staff Account</h3>
              </div>
              <p class="text-xs text-subtle" style="margin-top:2px">Create separate credentials for an Analyst (signs in at <code>#/analyst-login</code>), Admin (<code>#/admin-login</code>), or Viewer (<code>#/viewer-login</code>).</p>
            </div>
            ${renderAdminOnlyBadge()}
          </div>
          ${staffErr ? `<div class="alert-error" role="alert" style="margin-bottom:0">${esc(staffErr)}</div>` : ''}
          <form id="ng-create-staff-form" class="grid-2-tight" novalidate>
            <div class="field">
              <label class="field-label" for="ng-staff-username">Username</label>
              <input id="ng-staff-username" name="username" type="text" class="input font-mono" placeholder="e.g. analyst.soc" autocomplete="off" required ${staffBusy ? 'disabled' : ''} />
            </div>
            <div class="field">
              <label class="field-label" for="ng-staff-display">Display Name</label>
              <input id="ng-staff-display" name="displayName" type="text" class="input" placeholder="e.g. SOC Analyst" autocomplete="off" ${staffBusy ? 'disabled' : ''} />
            </div>
            <div class="field">
              <label class="field-label" for="ng-staff-email">Email Address</label>
              <input id="ng-staff-email" name="email" type="email" class="input" placeholder="analyst@company.com" autocomplete="off" required ${staffBusy ? 'disabled' : ''} />
            </div>
            <div class="field">
              <label class="field-label" for="ng-staff-role">Role &amp; Dedicated Portal</label>
              <select id="ng-staff-role" name="role" class="select" ${staffBusy ? 'disabled' : ''}>
                <option value="Analyst" selected>Analyst (#/analyst-login)</option>
                <option value="Admin">Admin (#/admin-login)</option>
                <option value="Viewer">Viewer (#/viewer-login)</option>
              </select>
            </div>
            <div class="field" style="grid-column:1 / -1">
              <label class="field-label" for="ng-staff-password">Initial Password (10+ chars, upper, lower, number, symbol)</label>
              <input id="ng-staff-password" name="password" type="password" class="input" placeholder="Create a strong password" autocomplete="new-password" required ${staffBusy ? 'disabled' : ''} />
            </div>
            <div class="inline-row" style="grid-column:1 / -1">
              <button type="submit" class="btn btn-analyst-cta" ${staffBusy ? 'disabled' : ''}>
                ${icon('userPlus', 'ng-icon ng-icon-xs')}
                <span>${staffBusy ? 'Creating Account...' : 'Create Approved Account'}</span>
              </button>
            </div>
          </form>
        </div>`
          : ''
      }

      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <h3 class="section-title">Approved Users &amp; RBAC Management${!isSandbox && canManageUsers ? ` (${approvedUsers.length})` : ''}</h3>
          ${
            !isSandbox && canManageUsers
              ? `<button type="button" class="btn btn-sm" data-action="users-refresh">
                  ${icon('refresh', 'ng-icon ng-icon-xs')}
                  <span>Refresh</span>
                </button>`
              : ''
          }
        </div>
        ${
          isSandbox
            ? `<p class="text-xs text-subtle">Running in ephemeral Evaluation Sandbox. Sign out and sign in with Google or a SQL account to manage real persisted users.</p>`
            : !canManageUsers
              ? renderRoleNoticeBar('Admin', '<strong>Admin Only:</strong> Viewing and managing registered accounts, approvals, and role assignments requires an Administrator account.', { iconOverride: 'lock' })
              : approvedUsers.length === 0
                ? `<p class="text-xs text-subtle">No approved user accounts found yet.</p>`
                : `
              <div class="table-wrap">
                <table class="ng-table">
                  <thead>
                    <tr>
                      <th>User</th>
                      <th>Email</th>
                      <th>Method</th>
                      <th>Role</th>
                      <th>Last Device</th>
                      <th>Lockout</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${approvedUsers
                      .map((u) => {
                        const lockedMs = u.lockedUntil ? new Date(u.lockedUntil).getTime() : 0;
                        const isLocked = Boolean(lockedMs && Date.now() < lockedMs);
                        const providerLabel = u.provider === 'google' ? 'Google' : 'Password';
                        return `
                          <tr>
                            <td class="font-mono text-primary">${esc(u.username)}</td>
                            <td class="text-subtle">${esc(u.email)}</td>
                            <td class="text-muted">${esc(providerLabel)}</td>
                            <td>
                              <div class="inline-row" style="gap:6px">
                                ${renderRoleChip(u.role)}
                                <select class="select" style="width:auto" data-action="user-role" data-uid="${esc(u.id)}" aria-label="Role for ${esc(u.username)}" ${canManageUsers ? '' : 'disabled'}>
                                  <option value="Admin" ${u.role === 'Admin' ? 'selected' : ''}>Admin</option>
                                  <option value="Analyst" ${u.role === 'Analyst' ? 'selected' : ''}>Analyst</option>
                                  <option value="Viewer" ${u.role === 'Viewer' ? 'selected' : ''}>Viewer</option>
                                </select>
                              </div>
                            </td>
                            <td class="text-subtle whitespace-nowrap">${esc(u.lastLoginDevice || '—')}</td>
                            <td class="${isLocked ? 'text-rose' : 'text-subtle'}">${isLocked ? 'Locked' : 'OK'}</td>
                            <td>
                              <div class="inline-row">
                                ${isLocked ? `<button type="button" class="btn btn-sm" data-action="user-unlock" data-uid="${esc(u.id)}" ${canManageUsers ? '' : 'disabled'}>Unlock</button>` : '<span class="text-xs text-subtle">—</span>'}
                              </div>
                            </td>
                          </tr>`;
                      })
                      .join('')}
                  </tbody>
                </table>
              </div>`
        }
      </div>

      <div class="card card-lg stack-sm" id="ng-active-sessions-card">
        <div class="flex-between">
          <div class="inline-row">
            ${icon('monitor', 'ng-icon ng-icon-sm text-sky')}
            <h3 class="section-title">Active Session Manager (${activeSessions.length})</h3>
          </div>
          ${
            !isSandbox
              ? `<button type="button" class="btn btn-sm" data-action="sessions-refresh">
                  ${icon('refresh', 'ng-icon ng-icon-xs')}
                  <span>Refresh</span>
                </button>`
              : ''
          }
        </div>
        <p class="text-xs text-subtle">${
          isAdminRole(currentUser?.role)
            ? 'Administrators can view and revoke any active device session immediately.'
            : 'View and revoke your own active browser or mobile device sessions.'
        }</p>
        ${sessionNotice ? `<div class="alert-success" role="status" style="margin-bottom:0">${esc(sessionNotice)}</div>` : ''}
        ${
          activeSessions.length === 0
            ? `<p class="text-xs text-subtle">No active database sessions found (Google Sign-In tokens are managed directly by your Google session).</p>`
            : `
          <div class="table-wrap table-scroll-sm">
            <table class="ng-table compact">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Role</th>
                  <th>Device / Browser</th>
                  <th>Started</th>
                  <th>Expires</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${activeSessions
                  .map(
                    (s) => `
                  <tr>
                    <td class="font-mono text-primary whitespace-nowrap">${esc(s.username)}</td>
                    <td class="text-muted">${esc(s.role)}</td>
                    <td class="text-secondary whitespace-nowrap">
                      ${esc(s.deviceLabel)}
                      ${s.isCurrent ? `<span class="session-current-label" style="margin-left:6px">Current Device</span>` : ''}
                    </td>
                    <td class="font-mono text-subtle whitespace-nowrap">${esc(formatShortTime(s.createdAt))}</td>
                    <td class="font-mono text-subtle whitespace-nowrap">${esc(formatShortTime(s.expiresAt))}</td>
                    <td>
                      <button
                        type="button"
                        class="btn btn-sm btn-danger-outline"
                        data-action="session-revoke"
                        data-sid="${esc(s.id)}"
                      >Revoke</button>
                    </td>
                  </tr>`
                  )
                  .join('')}
              </tbody>
            </table>
          </div>`
        }
      </div>

      ${
        !isSandbox
          ? `
        <div class="card card-lg stack-sm">
          <div class="flex-between">
            <h3 class="section-title">Recent Sign-In Activity</h3>
            <button type="button" class="btn btn-sm" data-action="activity-refresh">
              ${icon('refresh', 'ng-icon ng-icon-xs')}
              <span>Refresh</span>
            </button>
          </div>
          ${
            !authActivity || authActivity.length === 0
              ? `<p class="text-xs text-subtle">No recorded sign-in events yet.</p>`
              : `
            <div class="table-wrap table-scroll-sm">
              <table class="ng-table compact">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Account</th>
                    <th>Portal</th>
                    <th>Event</th>
                    <th>Device</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  ${authActivity
                    .map(
                      (ev) => `
                    <tr>
                      <td class="font-mono text-subtle whitespace-nowrap">${esc(formatShortTime(ev.createdAt))}</td>
                      <td class="font-mono text-primary">${esc(ev.actor)}</td>
                      <td class="text-xs text-secondary whitespace-nowrap">${esc(formatPortalLabel(ev.portal))}</td>
                      <td class="text-secondary whitespace-nowrap">${esc(formatEventLabel(ev.eventType))}</td>
                      <td class="text-subtle whitespace-nowrap">${esc(ev.deviceInfo || '—')}</td>
                      <td class="text-muted">${esc(ev.details || '')}</td>
                    </tr>`
                    )
                    .join('')}
                </tbody>
              </table>
            </div>`
          }
        </div>`
          : ''
      }

      <div class="card card-lg stack-sm">
        <div class="flex-between">
          <h3 class="section-title">SHA-256 Verified Backup &amp; Restore</h3>
          ${!canBackup ? renderAdminOnlyBadge() : ''}
        </div>
        <div class="toolbar-group">
          <button type="button" class="btn btn-primary" data-action="backup-export" ${canBackup ? '' : 'disabled'}>
            ${icon('download', 'ng-icon ng-icon-sm')}
            <span>Export Signed Backup JSON</span>
          </button>
          <label class="btn" style="cursor:${canBackup ? 'pointer' : 'not-allowed'};opacity:${canBackup ? '1' : '0.55'}">
            ${icon('upload', 'ng-icon ng-icon-sm')}
            <span>Restore Backup JSON</span>
            <input id="ng-backup-file" type="file" accept=".json,application/json" class="sr-only" ${canBackup ? '' : 'disabled'} />
          </label>
        </div>
        ${backupMsg ? `<div class="inset-box font-mono text-muted">${esc(backupMsg)}</div>` : ''}
      </div>

      <div class="card card-lg stack-xs text-xs text-subtle">
        <div class="brand-row" style="margin-bottom:6px">
          ${netGuardLogoSvg(32)}
          <div class="brand-stack">
            <h3 class="section-title">NetGuard · Environment Capability &amp; Architecture Status</h3>
            <span class="brand-sub">Scientific Network Monitoring &amp; Threat Detection</span>
          </div>
        </div>
        <p><strong class="text-secondary">Web Runtime:</strong> Pure HTML, CSS3, and vanilla JavaScript ES Modules frontend served by a pure JavaScript Express API host (<code>server.js</code>) with Server-Sent Events (<code>/api/events</code>).</p>
        <p><strong class="text-secondary">Authentication &amp; Database:</strong> Hosted Cloud SQL (PostgreSQL) stores users, active sessions, audit events, capture sessions, packets, alert triage &amp; shared comments, and blocked IP rules, paired with Google Sign-In and salted server-side scrypt password hashing.</p>
        <p><strong class="text-secondary">C# .NET 8 Solution:</strong> Layered backend under <code>/NetGuard</code> including ASP.NET Core <code>NetGuard.Web</code> host (with SSE, alert triage/notes, firewall generator, and session APIs), WPF desktop client, Microsoft SQL Server T-SQL schema (<code>/NetGuard/Database/SqlServer_Schema.sql</code>) and repository adapters, EF Core SQLite traffic persistence, SharpPcap adapter, WiX MSI script, and xUnit/BenchmarkDotNet projects.</p>
        <p><strong class="text-secondary">Honest Limitation:</strong> Cloud SQL in this hosted environment provides PostgreSQL (not Microsoft SQL Server), and AI Studio's preview host runs <code>server.js</code> on port 3000. The .NET 8.0.428 SDK is installed and all cross-platform C# projects compile cleanly; only the Windows-only WPF desktop target (<code>net8.0-windows</code>), Npcap live NIC driver, and WiX MSI installer require Windows.</p>
      </div>
    </div>
  `;
}

export function bindSettingsPage(root) {
  const themeBtn = root.querySelector('[data-action="set-theme"]');
  if (themeBtn) themeBtn.addEventListener('click', () => store.toggleTheme());

  root.querySelectorAll('[data-action="set-accent"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const a = btn.getAttribute('data-accent');
      if (a) store.setAccentColor(a);
    });
  });

  root.querySelectorAll('[data-action="retention-input"]').forEach((inp) => {
    inp.addEventListener('change', () => {
      const key = inp.getAttribute('data-key');
      if (key) {
        store.setRetentionPolicy({ ...store.retentionPolicy, [key]: Number(inp.value) || 30 });
      }
    });
  });

  root.querySelectorAll('[data-action="users-refresh"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void store.loadAdminUsers();
    });
  });

  root.querySelectorAll('[data-action="sessions-refresh"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.sessionNotice = null;
      void store.loadActiveSessions();
    });
  });

  root.querySelectorAll('[data-action="session-revoke"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sid = btn.getAttribute('data-sid');
      if (sid) void store.revokeActiveSession(sid);
    });
  });

  const refreshActBtn = root.querySelector('[data-action="activity-refresh"]');
  if (refreshActBtn) {
    refreshActBtn.addEventListener('click', () => {
      void store.loadAuthActivity();
    });
  }

  root.querySelectorAll('[data-action="user-role"]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const uid = Number(sel.getAttribute('data-uid'));
      if (uid) void store.changeUserRole(uid, sel.value);
    });
  });

  root.querySelectorAll('[data-action="user-approve-viewer"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const uid = Number(btn.getAttribute('data-uid'));
      if (uid) void store.approveUser(uid, 'Viewer');
    });
  });

  root.querySelectorAll('[data-action="user-approve-analyst"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const uid = Number(btn.getAttribute('data-uid'));
      if (uid) void store.approveUser(uid, 'Analyst');
    });
  });

  root.querySelectorAll('[data-action="user-reject"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const uid = Number(btn.getAttribute('data-uid'));
      const uname = btn.getAttribute('data-uname') || '';
      if (uid) void store.rejectUser(uid, uname);
    });
  });

  root.querySelectorAll('[data-action="user-unlock"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const uid = Number(btn.getAttribute('data-uid'));
      if (uid) void store.unlockUser(uid);
    });
  });

  const staffForm = root.querySelector('#ng-create-staff-form');
  if (staffForm) {
    staffForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(staffForm);
      const username = String(fd.get('username') || '').trim();
      const displayName = String(fd.get('displayName') || '').trim();
      const email = String(fd.get('email') || '').trim();
      const role = String(fd.get('role') || 'Analyst');
      const password = String(fd.get('password') || '');
      store.ui.staffCreateError = null;
      store.ui.staffCreateLoading = true;
      store.notify();
      try {
        const res = await store.createStaffAccount({ username, displayName, email, password, role });
        if (!res.ok) {
          store.ui.staffCreateError = res.error || 'Could not create account.';
        } else {
          store.ui.staffCreateError = null;
        }
      } finally {
        store.ui.staffCreateLoading = false;
        store.notify();
      }
    });
  }

  const expBtn = root.querySelector('[data-action="backup-export"]');
  if (expBtn) {
    expBtn.addEventListener('click', async () => {
      const json = await store.exportFullBackupJson();
      downloadTextFile(json, 'netguard-backup.json', 'application/json');
      store.ui.backupMessage = 'Exported backup JSON with SHA-256 integrity checksum.';
      store.notify();
    });
  }

  const fileEl = root.querySelector('#ng-backup-file');
  if (fileEl) {
    fileEl.addEventListener('change', () => {
      const f = fileEl.files?.[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = async () => {
        const res = await store.restoreFullBackupJson(String(reader.result ?? ''));
        store.ui.backupMessage = res.ok
          ? 'Backup checksum verified and state restored.'
          : res.error ?? 'Backup restore failed.';
        store.notify();
      };
      reader.readAsText(f);
    });
  }
}
