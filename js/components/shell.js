import { esc, icon, netGuardLogoSvg } from '../dom.js';
import { store } from '../state.js';

export const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
  { id: 'live-monitoring', label: 'Live Monitoring', icon: 'activity' },
  { id: 'speed-test', label: 'WiFi & Speed Test', icon: 'gauge' },
  { id: 'traffic-analysis', label: 'Traffic Analysis', icon: 'chart' },
  { id: 'traffic-playback', label: 'Traffic Playback', icon: 'film' },
  { id: 'presentation-mode', label: 'Presentation Mode', icon: 'monitor' },
  { id: 'threat-detection', label: 'Threat Detection', icon: 'cpu' },
  { id: 'alerts-center', label: 'Alerts Center', icon: 'alert' },
  { id: 'firewall', label: 'Firewall & Blocking', icon: 'shield' },
  { id: 'auto-mitigation', label: 'Auto-Mitigation', icon: 'shieldZap' },
  { id: 'network-topology', label: 'Network Topology', icon: 'network' },
  { id: 'devices-intelligence', label: 'Devices & Intelligence', icon: 'server' },
  { id: 'reports-history', label: 'Reports & History', icon: 'file' },
  { id: 'simulation-lab', label: 'Simulation Lab', icon: 'flask' },
  { id: 'settings', label: 'Settings', icon: 'settings' },
];

const MOBILE_BOTTOM_TABS = [
  { id: 'dashboard', label: 'Home', icon: 'dashboard' },
  { id: 'live-monitoring', label: 'Live', icon: 'activity' },
  { id: 'alerts-center', label: 'Alerts', icon: 'alert' },
  { id: 'simulation-lab', label: 'Sim Lab', icon: 'flask' },
];

function renderNavButtons(activePage, activeAlertsCount, pendingUsersCount, isCollapsed) {
  return NAV_ITEMS.map((item) => {
    const isActive = activePage === item.id;
    let badge = '';
    if (!isCollapsed) {
      if (item.id === 'alerts-center' && activeAlertsCount > 0) {
        badge = `<span class="nav-badge">${activeAlertsCount}</span>`;
      } else if (item.id === 'auto-mitigation' && store.pendingMitigations.length > 0) {
        badge = `<span class="nav-badge nav-badge-amber" title="${store.pendingMitigations.length} pending mitigation(s)">${store.pendingMitigations.length}</span>`;
      } else if (item.id === 'settings' && pendingUsersCount > 0) {
        badge = `<span class="nav-badge nav-badge-amber" title="${pendingUsersCount} pending access request(s)">${pendingUsersCount}</span>`;
      }
    }
    return `
      <button
        type="button"
        class="nav-item ${isActive ? 'active' : ''}"
        data-action="navigate"
        data-page="${item.id}"
        title="${esc(item.label)}"
      >
        <span class="nav-item-main">
          ${icon(item.icon, 'ng-icon')}
          ${isCollapsed ? '' : `<span class="nav-item-label">${esc(item.label)}</span>`}
        </span>
        ${badge}
      </button>`;
  }).join('');
}

function renderCommandPalette() {
  if (!store.ui.commandPaletteOpen) return '';
  const q = String(store.ui.commandQuery || '').trim().toLowerCase();
  const quickActions = [
    ...NAV_ITEMS.map((n) => ({
      kind: 'page',
      id: n.id,
      label: `Go to ${n.label}`,
      hint: 'Navigate',
      iconName: n.icon,
    })),
    { kind: 'action', id: 'theme', label: `Switch to ${store.theme === 'dark' ? 'Light' : 'Dark'} Mode`, hint: 'Theme', iconName: store.theme === 'dark' ? 'sun' : 'moon' },
    { kind: 'action', id: 'shortcuts', label: 'View Keyboard Shortcuts', hint: 'Help', iconName: 'keyboard' },
    { kind: 'action', id: 'logout', label: 'Sign Out', hint: 'Session', iconName: 'logout' },
  ].filter((item) => !q || item.label.toLowerCase().includes(q) || item.hint.toLowerCase().includes(q));

  return `
    <div class="ng-modal-backdrop" data-action="cmd-close" role="dialog" aria-modal="true" aria-label="Quick command palette">
      <div class="ng-modal cmd-modal" data-stop-prop="1">
        <div class="cmd-input-row">
          ${icon('search', 'ng-icon text-subtle')}
          <input
            id="ng-cmd-input"
            type="text"
            class="cmd-input"
            placeholder="Jump to a page or run an action..."
            value="${esc(store.ui.commandQuery || '')}"
            autocomplete="off"
          />
          <button type="button" class="btn-ghost-icon" data-action="cmd-close" aria-label="Close command palette">
            ${icon('x', 'ng-icon ng-icon-sm')}
          </button>
        </div>
        <div class="cmd-list">
          ${
            quickActions.length === 0
              ? `<p class="text-xs text-subtle" style="padding:16px;text-align:center">No matching pages or actions.</p>`
              : quickActions
                  .map(
                    (it) => `
                <button
                  type="button"
                  class="cmd-item"
                  data-action="cmd-run"
                  data-kind="${it.kind}"
                  data-id="${it.id}"
                >
                  <span class="inline-row-nowrap">
                    ${icon(it.iconName, 'ng-icon ng-icon-sm text-sky')}
                    <span>${esc(it.label)}</span>
                  </span>
                  <span class="text-11 font-mono text-faint">${esc(it.hint)}</span>
                </button>`
                  )
                  .join('')
          }
        </div>
      </div>
    </div>`;
}

function renderShortcutsModal() {
  if (!store.ui.shortcutsOpen) return '';
  const rows = [
    ['Ctrl + K / ⌘K', 'Open Quick Jump palette'],
    ['?', 'Toggle keyboard shortcuts help'],
    ['Esc', 'Close open menus & dialogs'],
    ['g then d', 'Jump to Dashboard'],
    ['g then l', 'Jump to Live Monitoring'],
    ['g then a', 'Jump to Alerts Center'],
    ['g then f', 'Jump to Firewall & Blocking'],
    ['g then s', 'Jump to Simulation Lab'],
    ['g then p', 'Jump to Presentation Mode'],
    ['g then r', 'Jump to Traffic Playback'],
    ['g then m', 'Jump to Auto-Mitigation'],
    ['g then t', 'Jump to WiFi & Speed Test'],
  ];
  return `
    <div class="ng-modal-backdrop" data-action="shortcuts-close" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts">
      <div class="ng-modal" data-stop-prop="1">
        <div class="flex-between" style="margin-bottom:12px">
          <h3 class="section-title">Keyboard Shortcuts</h3>
          <button type="button" class="btn-ghost-icon" data-action="shortcuts-close" aria-label="Close shortcuts">
            ${icon('x', 'ng-icon')}
          </button>
        </div>
        <div class="stack-xs">
          ${rows
            .map(
              ([k, d]) => `
            <div class="kv-row">
              <span class="text-primary font-semibold">${esc(k)}</span>
              <span class="text-subtle">${esc(d)}</span>
            </div>`
            )
            .join('')}
        </div>
      </div>
    </div>`;
}

function renderSpikeBanner() {
  const sp = store.spikeAlert;
  if (!sp) return '';
  const canBlock = store.currentUser?.role === 'Admin' || store.currentUser?.role === 'Analyst';
  return `
    <div class="spike-banner-wrap" role="alert" aria-live="assertive">
      <div class="spike-banner">
        <div class="spike-banner-main">
          <span class="spike-banner-icon">${icon('alert', 'ng-icon')}</span>
          <div class="spike-banner-text">
            <div class="spike-banner-title">Sudden Traffic Spike Detected: ${esc(sp.kind)}</div>
            <div class="spike-banner-meta font-mono">
              ${esc(sp.sourceIp)} &rarr; ${esc(sp.targetIp)} · ${sp.observedPps} pkt/s (baseline ${sp.baselinePps}) · Z-Score ${sp.zScore}
            </div>
          </div>
        </div>
        <div class="spike-banner-actions">
          <button type="button" class="btn btn-sm spike-btn-inspect" data-action="spike-view-alerts">Inspect Alert</button>
          ${
            canBlock
              ? `<button type="button" class="btn btn-sm spike-btn-block" data-action="spike-block-ip" data-ip="${esc(sp.sourceIp)}" data-kind="${esc(sp.kind)}">Block IP</button>`
              : ''
          }
          <button type="button" class="btn btn-sm spike-btn-calm" data-action="spike-calm">Calm &amp; Dismiss</button>
        </div>
      </div>
    </div>`;
}

export function renderShell(innerHtml) {
  const activePage = store.activePage;
  const collapsed = store.sidebarCollapsed;
  const user = store.currentUser;
  const activeAlertsCount = store.alerts.filter((a) => a.status !== 'Resolved').length;
  const pendingUsers =
    user?.role === 'Admin' && store.authModeSource !== 'sandbox'
      ? store.accounts.filter((u) => !u.approved)
      : [];
  const pendingUsersCount = pendingUsers.length;
  const unreadNotifs = store.notifications.filter((n) => !n.read).length + pendingUsersCount;
  const pageMeta = NAV_ITEMS.find((n) => n.id === activePage) || NAV_ITEMS[0];

  const pendingNotifHtml =
    pendingUsersCount > 0
      ? pendingUsers
          .slice(0, 5)
          .map(
            (u) => `
          <button
            type="button"
            class="notif-item notif-item-pending"
            data-action="notif-pending-jump"
          >
            <div class="font-semibold text-amber">Pending Viewer Request</div>
            <div class="font-mono text-primary" style="margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(u.username)} · ${esc(u.email)}</div>
          </button>`
          )
          .join('')
      : '';

  const notifListHtml =
    pendingNotifHtml === '' && store.notifications.length === 0
      ? `<p class="text-xs text-subtle" style="padding:16px 0;text-align:center">No recent critical/high alerts or pending requests.</p>`
      : pendingNotifHtml +
        store.notifications
          .slice(0, 8)
          .map(
            (n) => `
          <button
            type="button"
            class="notif-item ${n.read ? 'read' : ''}"
            data-action="notif-jump"
            data-alert-id="${esc(n.alertId || '')}"
          >
            <div class="font-semibold text-primary">${esc(n.title)}</div>
            <div class="font-mono text-subtle" style="margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(n.message)}</div>
          </button>`
          )
          .join('');

  return `
    <div class="app-shell">
      <aside class="sidebar ${collapsed ? 'collapsed' : ''}" aria-label="Primary navigation">
        <div class="sidebar-head">
          <div class="brand-row">
            ${netGuardLogoSvg(28)}
            ${collapsed ? '' : `<span class="brand-name">NetGuard</span>`}
          </div>
          <button
            type="button"
            class="btn-ghost-icon"
            data-action="toggle-sidebar"
            aria-label="${collapsed ? 'Expand sidebar' : 'Collapse sidebar'}"
          >
            ${icon(collapsed ? 'chevronRight' : 'chevronLeft', 'ng-icon')}
          </button>
        </div>

        <nav class="sidebar-nav">
          ${renderNavButtons(activePage, activeAlertsCount, pendingUsersCount, collapsed)}
        </nav>

        <div class="sidebar-foot">
          ${
            !collapsed && user
              ? `
            <div class="sidebar-user">
              <div class="sidebar-user-name">${esc(user.username)}</div>
              <div class="sidebar-user-meta">${esc(user.role)} · ${esc(user.email)}</div>
            </div>`
              : ''
          }
          <button type="button" class="btn" style="width:100%" data-action="logout">
            ${icon('logout', 'ng-icon ng-icon-sm')}
            ${collapsed ? '' : '<span>Sign Out</span>'}
          </button>
        </div>
      </aside>

      ${
        store.mobileMenuOpen
          ? `
        <div class="mobile-drawer-wrap" role="dialog" aria-modal="true" aria-label="Mobile navigation">
          <div class="mobile-drawer-backdrop" data-action="close-mobile-menu"></div>
          <aside class="mobile-drawer">
            <div class="sidebar-head">
              <div class="brand-row">
                ${netGuardLogoSvg(28)}
                <span class="brand-name">NetGuard</span>
              </div>
              <button type="button" class="btn-ghost-icon" data-action="close-mobile-menu" aria-label="Close navigation menu">
                ${icon('x', 'ng-icon ng-icon-lg')}
              </button>
            </div>
            <nav class="sidebar-nav">
              ${renderNavButtons(activePage, activeAlertsCount, pendingUsersCount, false)}
            </nav>
            <div class="sidebar-foot">
              ${
                user
                  ? `
                <div class="sidebar-user">
                  <div class="sidebar-user-name">${esc(user.username)}</div>
                  <div class="sidebar-user-meta">${esc(user.role)} · ${esc(user.email)}</div>
                </div>`
                  : ''
              }
              <button type="button" class="btn btn-touch" style="width:100%" data-action="logout">
                ${icon('logout', 'ng-icon ng-icon-sm')}
                <span>Sign Out</span>
              </button>
            </div>
          </aside>
        </div>`
          : ''
      }

      <div class="main-col">
        <header class="topbar">
          <div class="topbar-left">
            <button
              type="button"
              class="btn-icon mobile-menu-btn"
              data-action="open-mobile-menu"
              aria-label="Open navigation menu"
            >
              ${icon('menu', 'ng-icon')}
            </button>
            <span class="topbar-crumb">NetGuard</span>
            <span class="topbar-crumb">/</span>
            <h1 class="topbar-title">${esc(pageMeta.label)}</h1>
          </div>

          <div class="topbar-right">
            <span class="sse-indicator desktop-only-btn" title="Real-time update stream">
              <span class="sse-dot ${store.sseStatus === 'live' ? 'live' : ''}"></span>
              <span>${store.sseStatus === 'live' ? 'Live' : 'Sync'}</span>
            </span>
            <button
              type="button"
              class="btn-icon"
              data-action="cmd-open"
              aria-label="Quick jump search"
              title="Quick Jump (Ctrl+K)"
            >
              ${icon('search', 'ng-icon')}
            </button>

            <button
              type="button"
              class="btn-icon desktop-only-btn"
              data-action="shortcuts-open"
              aria-label="Keyboard shortcuts"
              title="Keyboard Shortcuts (?)"
            >
              ${icon('keyboard', 'ng-icon')}
            </button>

            <div class="notif-wrap">
              <button type="button" class="btn-icon" data-action="toggle-notif" aria-label="Notifications">
                ${icon('bell', 'ng-icon')}
                ${unreadNotifs > 0 ? `<span class="notif-dot">${unreadNotifs}</span>` : ''}
              </button>
              ${
                store.notifOpen
                  ? `
                <div class="notif-popover">
                  <div class="notif-head">
                    <span>Notifications (${store.notifications.length + pendingUsersCount})</span>
                    <button type="button" class="btn-link" data-action="mark-notifs-read">Mark all read</button>
                  </div>
                  <div class="notif-list">${notifListHtml}</div>
                </div>`
                  : ''
              }
            </div>

            <button
              type="button"
              class="btn-icon"
              data-action="toggle-theme"
              aria-label="Toggle color theme"
              title="Switch to ${store.theme === 'dark' ? 'light' : 'dark'} theme"
            >
              ${icon(store.theme === 'dark' ? 'sun' : 'moon', 'ng-icon')}
            </button>

            <button type="button" class="btn btn-primary desktop-cta" data-action="navigate" data-page="simulation-lab">
              Open Simulation Lab
            </button>
          </div>
        </header>

        ${renderSpikeBanner()}
        <main class="page-main" id="ng-page-main">
          ${innerHtml}
        </main>

        <nav class="mobile-bottom-nav" aria-label="Quick mobile navigation">
          ${MOBILE_BOTTOM_TABS.map((t) => {
            const isActive = activePage === t.id;
            const dot = t.id === 'alerts-center' && activeAlertsCount > 0 ? `<span class="mbn-badge">${activeAlertsCount}</span>` : '';
            return `
              <button type="button" class="mbn-item ${isActive ? 'active' : ''}" data-action="navigate" data-page="${t.id}">
                <span class="mbn-icon-wrap">${icon(t.icon, 'ng-icon')}${dot}</span>
                <span>${esc(t.label)}</span>
              </button>`;
          }).join('')}
          <button type="button" class="mbn-item" data-action="open-mobile-menu">
            <span class="mbn-icon-wrap">${icon('menu', 'ng-icon')}</span>
            <span>More</span>
          </button>
        </nav>
      </div>

      ${
        store.liveToast
          ? `<div class="live-toast-wrap" role="status" aria-live="polite">
              <div class="live-toast">
                <span class="inline-row-nowrap">
                  ${icon('radio', 'ng-icon ng-icon-xs text-emerald')}
                  <span>${esc(store.liveToast)}</span>
                </span>
                <button type="button" class="btn-ghost-icon" data-action="dismiss-toast" aria-label="Dismiss notification">
                  ${icon('x', 'ng-icon ng-icon-xs')}
                </button>
              </div>
            </div>`
          : ''
      }
      ${renderCommandPalette()}
      ${renderShortcutsModal()}
    </div>
  `;
}

export function bindShell(root) {
  root.querySelectorAll('[data-action="navigate"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const page = btn.getAttribute('data-page');
      if (page) store.setActivePage(page);
    });
  });

  const collapseBtn = root.querySelector('[data-action="toggle-sidebar"]');
  if (collapseBtn) {
    collapseBtn.addEventListener('click', () => store.setSidebarCollapsed(!store.sidebarCollapsed));
  }

  root.querySelectorAll('[data-action="open-mobile-menu"]').forEach((btn) => {
    btn.addEventListener('click', () => store.setMobileMenuOpen(true));
  });

  root.querySelectorAll('[data-action="close-mobile-menu"]').forEach((el) => {
    el.addEventListener('click', () => store.setMobileMenuOpen(false));
  });

  root.querySelectorAll('[data-action="logout"]').forEach((btn) => {
    btn.addEventListener('click', () => void store.logout());
  });

  const notifBtn = root.querySelector('[data-action="toggle-notif"]');
  if (notifBtn) {
    notifBtn.addEventListener('click', () => store.setNotifOpen(!store.notifOpen));
  }

  const markRead = root.querySelector('[data-action="mark-notifs-read"]');
  if (markRead) {
    markRead.addEventListener('click', () => store.markAllNotificationsRead());
  }

  root.querySelectorAll('[data-action="notif-pending-jump"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.notifOpen = false;
      store.setActivePage('settings');
      void store.loadAdminUsers();
    });
  });

  root.querySelectorAll('[data-action="notif-jump"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const alertId = btn.getAttribute('data-alert-id');
      if (alertId) store.selectedAlertId = alertId;
      store.ui.alertsTab = 'alerts';
      store.setActivePage('alerts-center');
    });
  });

  root.querySelectorAll('[data-action="toggle-theme"]').forEach((btn) => {
    btn.addEventListener('click', () => store.toggleTheme());
  });

  root.querySelectorAll('[data-action="cmd-open"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.commandPaletteOpen = true;
      store.ui.commandQuery = '';
      store.ui.shortcutsOpen = false;
      store.notify();
      const inp = document.getElementById('ng-cmd-input');
      if (inp) inp.focus();
    });
  });

  root.querySelectorAll('[data-action="cmd-close"]').forEach((el) => {
    el.addEventListener('click', () => {
      store.ui.commandPaletteOpen = false;
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="shortcuts-open"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      store.ui.shortcutsOpen = true;
      store.ui.commandPaletteOpen = false;
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="shortcuts-close"]').forEach((el) => {
    el.addEventListener('click', () => {
      store.ui.shortcutsOpen = false;
      store.notify();
    });
  });

  root.querySelectorAll('[data-stop-prop="1"]').forEach((el) => {
    el.addEventListener('click', (e) => e.stopPropagation());
  });

  const cmdInput = root.querySelector('#ng-cmd-input');
  if (cmdInput) {
    cmdInput.addEventListener('input', () => {
      store.ui.commandQuery = cmdInput.value;
      store.notify();
    });
  }

  root.querySelector('[data-action="dismiss-toast"]')?.addEventListener('click', () => {
    store.liveToast = null;
    store.notify();
  });

  root.querySelector('[data-action="spike-view-alerts"]')?.addEventListener('click', () => {
    store.ui.alertsTab = 'alerts';
    store.setActivePage('alerts-center');
  });

  root.querySelector('[data-action="spike-calm"]')?.addEventListener('click', () => {
    store.calmTrafficSpike();
  });

  root.querySelector('[data-action="spike-block-ip"]')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ip = btn.getAttribute('data-ip');
    const kind = btn.getAttribute('data-kind') || 'Traffic Spike';
    if (!ip) return;
    btn.disabled = true;
    const res = await store.blockIp({
      ipOrCidr: ip,
      direction: 'Inbound',
      severity: 'Critical',
      reason: `Auto-block from live spike banner (${kind})`,
    });
    if (res.ok) {
      store._showLiveToast(`Blocked ${ip} in Firewall & Blocking`);
      store.calmTrafficSpike();
    } else {
      btn.disabled = false;
      store._showLiveToast(res.error || 'Could not block IP');
    }
  });

  root.querySelectorAll('[data-action="cmd-run"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const kind = btn.getAttribute('data-kind');
      const id = btn.getAttribute('data-id');
      store.ui.commandPaletteOpen = false;
      if (kind === 'page' && id) store.setActivePage(id);
      else if (id === 'theme') store.toggleTheme();
      else if (id === 'shortcuts') {
        store.ui.shortcutsOpen = true;
        store.notify();
      } else if (id === 'logout') void store.logout();
    });
  });
}
