import { bindLoginView, cleanupLoginView, renderLoginView } from './components/loginView.js';
import { bindShell, renderShell } from './components/shell.js';
import { bindAlertsCenterPage, renderAlertsCenterPage } from './pages/alertsCenter.js';
import { bindDashboardPage, renderDashboardPage } from './pages/dashboard.js';
import { bindAutoMitigationPage, renderAutoMitigationPage } from './pages/autoMitigation.js';
import { bindDevicesIntelligencePage, renderDevicesIntelligencePage } from './pages/devicesIntelligence.js';
import { bindFirewallPage, renderFirewallPage } from './pages/firewallPage.js';
import { bindLiveMonitoringPage, renderLiveMonitoringPage } from './pages/liveMonitoring.js';
import { bindNetworkTopologyPage, renderNetworkTopologyPage } from './pages/networkTopology.js';
import { bindPresentationModePage, renderPresentationModePage } from './pages/presentationMode.js';
import { bindReportsHistoryPage, renderReportsHistoryPage } from './pages/reportsHistory.js';
import { bindSettingsPage, renderSettingsPage } from './pages/settings.js';
import { bindSimulationLabPage, renderSimulationLabPage } from './pages/simulationLab.js';
import { bindSpeedTestPage, renderSpeedTestPage } from './pages/speedTest.js';
import { bindThreatDetectionPage, renderThreatDetectionPage } from './pages/threatDetection.js';
import { bindTrafficAnalysisPage, renderTrafficAnalysisPage } from './pages/trafficAnalysis.js';
import { bindTrafficPlaybackPage, renderTrafficPlaybackPage } from './pages/trafficPlayback.js';
import { store } from './state.js';

const PAGE_REGISTRY = {
  dashboard: { render: renderDashboardPage, bind: bindDashboardPage },
  'live-monitoring': { render: renderLiveMonitoringPage, bind: bindLiveMonitoringPage },
  'speed-test': { render: renderSpeedTestPage, bind: bindSpeedTestPage },
  'traffic-analysis': { render: renderTrafficAnalysisPage, bind: bindTrafficAnalysisPage },
  'traffic-playback': { render: renderTrafficPlaybackPage, bind: bindTrafficPlaybackPage },
  'presentation-mode': { render: renderPresentationModePage, bind: bindPresentationModePage },
  'threat-detection': { render: renderThreatDetectionPage, bind: bindThreatDetectionPage },
  'alerts-center': { render: renderAlertsCenterPage, bind: bindAlertsCenterPage },
  firewall: { render: renderFirewallPage, bind: bindFirewallPage },
  'auto-mitigation': { render: renderAutoMitigationPage, bind: bindAutoMitigationPage },
  'network-topology': { render: renderNetworkTopologyPage, bind: bindNetworkTopologyPage },
  'devices-intelligence': { render: renderDevicesIntelligencePage, bind: bindDevicesIntelligencePage },
  'reports-history': { render: renderReportsHistoryPage, bind: bindReportsHistoryPage },
  'simulation-lab': { render: renderSimulationLabPage, bind: bindSimulationLabPage },
  settings: { render: renderSettingsPage, bind: bindSettingsPage },
};

const rootEl = document.getElementById('root');

function captureFocus() {
  const el = document.activeElement;
  if (!el || !el.id) return null;
  if (el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA' && el.tagName !== 'SELECT') return null;
  return {
    id: el.id,
    start: typeof el.selectionStart === 'number' ? el.selectionStart : null,
    end: typeof el.selectionEnd === 'number' ? el.selectionEnd : null,
  };
}

function restoreFocus(snapshot) {
  if (!snapshot) return;
  const el = document.getElementById(snapshot.id);
  if (!el) return;
  el.focus({ preventScroll: true });
  if (snapshot.start !== null && typeof el.setSelectionRange === 'function') {
    try {
      el.setSelectionRange(snapshot.start, snapshot.end ?? snapshot.start);
    } catch {}
  }
}

function renderApp() {
  if (!rootEl) return;
  const focusSnap = captureFocus();

  if (!store.currentUser) {
    rootEl.innerHTML = renderLoginView();
    bindLoginView(rootEl);
    restoreFocus(focusSnap);
    return;
  }

  cleanupLoginView();
  const page = PAGE_REGISTRY[store.activePage] || PAGE_REGISTRY.dashboard;
  rootEl.innerHTML = renderShell(page.render());
  bindShell(rootEl);
  const pageMain = rootEl.querySelector('#ng-page-main');
  if (pageMain) page.bind(pageMain);
  restoreFocus(focusSnap);
}

function resolvePortalFromLocation() {
  const hash = String(window.location.hash || '').toLowerCase();
  const path = String(window.location.pathname || '').toLowerCase();
  if (hash === '#/admin-login' || hash === '#admin-login' || path === '/admin-login') return 'admin';
  if (hash === '#/viewer-login' || hash === '#viewer-login' || path === '/viewer-login') return 'viewer';
  return 'choose';
}

store.ui.loginPortal = resolvePortalFromLocation();
window.addEventListener('hashchange', () => {
  if (!store.currentUser) {
    store.setLoginPortal(resolvePortalFromLocation(), { updateHash: false });
  }
});

store.subscribe(renderApp);
renderApp();
void store.checkBootstrapStatus();

// Global keyboard shortcuts (Ctrl+K palette, ? help, Esc close, g+d/l/a/s navigation)
let pendingG = false;
let pendingGTimer = null;
window.addEventListener('keydown', (e) => {
  if (!store.currentUser) return;
  const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
  const typing = tag === 'input' || tag === 'textarea' || tag === 'select';

  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    store.ui.commandPaletteOpen = !store.ui.commandPaletteOpen;
    store.ui.commandQuery = '';
    store.ui.shortcutsOpen = false;
    store.notify();
    setTimeout(() => document.getElementById('ng-cmd-input')?.focus(), 10);
    return;
  }

  if (e.key === 'Escape') {
    if (store.ui.commandPaletteOpen || store.ui.shortcutsOpen || store.mobileMenuOpen || store.notifOpen) {
      store.ui.commandPaletteOpen = false;
      store.ui.shortcutsOpen = false;
      store.mobileMenuOpen = false;
      store.notifOpen = false;
      store.notify();
    }
    return;
  }

  if (typing) return;

  if (e.key === '?') {
    store.ui.shortcutsOpen = !store.ui.shortcutsOpen;
    store.ui.commandPaletteOpen = false;
    store.notify();
    return;
  }

  const k = e.key.toLowerCase();
  if (pendingG) {
    pendingG = false;
    if (pendingGTimer) clearTimeout(pendingGTimer);
    const map = {
      d: 'dashboard',
      l: 'live-monitoring',
      a: 'alerts-center',
      f: 'firewall',
      s: 'simulation-lab',
      p: 'presentation-mode',
      r: 'traffic-playback',
      m: 'auto-mitigation',
      t: 'speed-test',
    };
    if (map[k]) store.setActivePage(map[k]);
    return;
  }
  if (k === 'g') {
    pendingG = true;
    pendingGTimer = setTimeout(() => { pendingG = false; }, 900);
  }
});

