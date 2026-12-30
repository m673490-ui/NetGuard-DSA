import { createDefaultRules, createRuleSnapshot, IsolationForestEngine, runDetectionPipeline } from './core/detection.js';
import { CircularQueue, CustomLinkedList } from './core/dsa.js';
import { FlowEngine } from './core/flows.js';
import {
  buildNetworkIntelligence,
  createIncidentFromAlert,
  DEFAULT_IMPORTANCE_WEIGHTS,
  DEFAULT_SLA_POLICIES,
  INITIAL_WATCHLIST,
} from './core/intelligence.js';
import { isOpsRole, normalizePortal, portalHashFor } from './core/roles.js';
import {
  assertPermission,
  authenticateAccount,
  computeSha256Hex,
  createAuditEntry,
  generateSaltHex,
  hasPermission,
  hashPasswordPbkdf2,
  validatePasswordStrength,
} from './core/security.js';
import {
  createSeededBaselineRecords,
  DEFAULT_SIMULATION_CONFIGS,
  generateAmbientPacketBatch,
  generateSimulationPacket,
} from './core/simulator.js';
import {
  apiUrl,
  formatAuthConnectionError,
  isNetlifyStaticOrigin,
  readJsonSafe,
} from './api.js';
import { getFreshGoogleToken, signInWithGooglePopup, signOutGoogle } from './firebaseClient.js';

export function isValidIpOrCidrClient(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length > 64) return false;
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  const mask = parts[1];
  const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
  const isV6 = ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip) && !ip.includes(':::');
  if (!isV4 && !isV6) return false;
  if (mask !== undefined) {
    if (!/^\d{1,3}$/.test(mask)) return false;
    const m = Number(mask);
    if (isV4 && (m < 0 || m > 32)) return false;
    if (isV6 && (m < 0 || m > 128)) return false;
  }
  return true;
}

export function buildClientFirewallCommands(ipOrCidr, direction = 'Inbound') {
  const ip = String(ipOrCidr || '').trim();
  if (!isValidIpOrCidrClient(ip)) return { iptables: '', windows: '', pfsense: '' };
  const dir = direction === 'Outbound' || direction === 'Both' ? direction : 'Inbound';
  const iptBin = ip.includes(':') ? 'ip6tables' : 'iptables';
  const safeName = `NetGuard-Block-${ip.replace(/[^a-zA-Z0-9]/g, '-')}`;
  const ipt = [];
  if (dir === 'Inbound' || dir === 'Both') ipt.push(`sudo ${iptBin} -A INPUT -s ${ip} -j DROP`);
  if (dir === 'Outbound' || dir === 'Both') ipt.push(`sudo ${iptBin} -A OUTPUT -d ${ip} -j DROP`);
  const win = [];
  if (dir === 'Inbound' || dir === 'Both') {
    win.push(`New-NetFirewallRule -DisplayName "${safeName}-In" -Direction Inbound -Action Block -RemoteAddress ${ip}`);
  }
  if (dir === 'Outbound' || dir === 'Both') {
    win.push(`New-NetFirewallRule -DisplayName "${safeName}-Out" -Direction Outbound -Action Block -RemoteAddress ${ip}`);
  }
  return { iptables: ipt.join('\n'), windows: win.join('\n'), pfsense: `pfctl -t netguard_block -T add ${ip}` };
}

export const DEFAULT_WIDGETS = [
  { id: 'packet-rate', title: 'Live Packet Rate', visible: true, span: 2, order: 1 },
  { id: 'bandwidth', title: 'Bandwidth Utilization (In vs Out)', visible: true, span: 2, order: 2 },
  { id: 'suspicious-ips', title: 'Suspicious IP Leaderboard', visible: true, span: 1, order: 3 },
  { id: 'critical-counter', title: 'Alert Severity Breakdown', visible: true, span: 1, order: 4 },
  { id: 'device-health', title: 'Device Health Overview', visible: true, span: 1, order: 5 },
  { id: 'protocol-dist', title: 'Protocol Distribution', visible: true, span: 1, order: 6 },
  { id: 'attack-dist', title: 'Attack-Type Distribution', visible: true, span: 1, order: 7 },
  { id: 'network-health', title: 'Network Health Score', visible: true, span: 1, order: 8 },
  { id: 'engine-perf', title: 'Detection Engine Hits', visible: true, span: 1, order: 9 },
  { id: 'recent-events', title: 'Recent Security Events', visible: true, span: 2, order: 10 },
  { id: 'top-ips', title: 'Top Source & Destination IPs', visible: true, span: 1, order: 11 },
  { id: 'system-mem', title: 'Pipeline Queue & Runtime Telemetry', visible: true, span: 1, order: 12 },
];

export const PRESET_VISIBILITY = {
  'SOC Overview': DEFAULT_WIDGETS.map((w) => w.id),
  'Threat Intelligence': ['suspicious-ips', 'critical-counter', 'attack-dist', 'engine-perf', 'recent-events', 'top-ips'],
  'Network Operations': ['packet-rate', 'bandwidth', 'device-health', 'protocol-dist', 'network-health', 'top-ips', 'system-mem'],
  'Analytics & ML': ['packet-rate', 'protocol-dist', 'attack-dist', 'engine-perf', 'network-health', 'system-mem'],
  'Custom Dashboard': DEFAULT_WIDGETS.map((w) => w.id),
};

const STORAGE_KEYS = {
  theme: 'netguard_theme_v1',
  accent: 'netguard_accent_v1',
  rememberedUser: 'netguard_last_user_v1',
  watchlist: 'netguard_watchlist_v1',
  retention: 'netguard_retention_v1',
  widgets: 'netguard_widgets_v1',
};

function readJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {}
}

class NetGuardStore {
  constructor() {
    this.listeners = new Set();

    // Engines
    this.packetQueue = new CircularQueue(4000);
    this.flowEngine = new FlowEngine();
    this.auditList = new CustomLinkedList(500);
    this.ifEngine = new IsolationForestEngine();
    this.baselineCounts = [5, 6, 7, 5, 6, 7, 6, 5];

    const seed = createSeededBaselineRecords();
    for (const r of seed) {
      this.packetQueue.enqueue(r);
      this.flowEngine.ingest(r);
    }
    this.auditList.prepend(
      createAuditEntry('system', 'System', 'Ingestion', 'SeededBaselineLoaded', `Loaded ${seed.length} deterministic dual-stack baseline packets across 28 campus devices.`)
    );

    // State
    this.activePage = 'dashboard';
    this.theme = 'dark';
    try {
      this.theme = localStorage.getItem(STORAGE_KEYS.theme) === 'light' ? 'light' : 'dark';
    } catch {}
    this.accentColor = 'sky';
    try {
      const saved = localStorage.getItem(STORAGE_KEYS.accent);
      if (saved === 'cyan' || saved === 'indigo' || saved === 'emerald') this.accentColor = saved;
    } catch {}

    this.sidebarCollapsed = false;
    this.mobileMenuOpen = false;
    this.notifOpen = false;

    this.accounts = [];
    this.authActivity = [];
    this.activeSessions = [];
    this.blockedIps = [];
    this.persistedAlerts = [];
    this.alertCommentsByKey = {};
    this.sseStatus = 'off';
    this.liveToast = null;
    this._sseSource = null;
    this._toastTimer = null;
    this.savedCaptures = [];
    this.captureSaveNotice = null;
    this._activeDbSessionId = null;
    this._pendingDbPackets = [];
    this._flushBusy = false;
    this.sessionToken = null; // Held strictly in memory — never written to localStorage
    this.authModeSource = null; // 'sql' | 'google'
    this.dbNeedsInitialAdmin = false;
    this.dbBootstrapLoaded = false;
    this.apiErrorNotice = null;
    this.currentUser = null;

    this.records = this.packetQueue.toArray();
    this.flows = this.flowEngine.getAllFlows();
    this.auditLogs = this.auditList.toArray();

    this.ruleProfile = 'Balanced';
    this.rules = createDefaultRules('Balanced');
    this.ruleHistory = [];
    this.zScoreConfig = { enabled: true, sensitivityThreshold: 2.5, minSamples: 4, windowSize: 10 };
    this.ifConfig = this.ifEngine.getConfig();
    this.ifEvaluation = this.ifEngine.lastEvaluation;
    this.lastZScoreResult = {
      observed: 6, mean: 6, stdDev: 1.2, zScore: 0, sampleCount: 6,
      isAnomaly: false, status: 'Computed',
      explanation: 'Baseline traffic steady within expected envelope.',
    };

    const savedWatchlist = readJson(STORAGE_KEYS.watchlist, null);
    this.watchlist = Array.isArray(savedWatchlist) ? savedWatchlist : [...INITIAL_WATCHLIST];
    this.alerts = [];
    this.selectedAlertId = null;
    this.incidents = [];
    this.notifications = [];
    this.csvHistory = [];

    this.importanceWeights = { ...DEFAULT_IMPORTANCE_WEIGHTS };
    this.deviceOverrides = new Map();

    this.retentionPolicy = readJson(STORAGE_KEYS.retention, {
      trafficDays: 30, alertsDays: 180, auditLogsDays: 365,
      simulationDays: 90, detectionHistoryDays: 180, backupsDays: 30,
    });

    this.dashboardPreset = 'SOC Overview';
    const savedWidgets = readJson(STORAGE_KEYS.widgets, null);
    this.widgets = Array.isArray(savedWidgets) ? savedWidgets : DEFAULT_WIDGETS.map((w) => ({ ...w }));
    this.refreshIntervalSec = 2;

    // Live Ambient Stream & Sudden Traffic Spike Alert Engine
    this.liveFeedEnabled = true;
    this.spikeAlert = null;
    this.spikeAudioEnabled = false;
    this.selectedSpikeScenario = 'SYN Flood';
    this.currentPps = 3;
    this.baselinePps = 3;
    this.totalBytesIngested = seed.reduce((sum, r) => sum + (Number(r.packetSize) || 0), 0);
    this._liveSeq = 0;
    this._liveTickerTimer = null;
    this._windowPacketTimestamps = [];
    const initNow = Date.now();
    this.liveRateHistory = Array.from({ length: 12 }, (_, idx) => {
      const ts = initNow - (12 - idx) * 2000;
      const lbl = new Date(ts).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' });
      return {
        label: lbl,
        value: 2 + (idx % 3),
        bytes: 1400 + (idx % 4) * 520,
        isSpike: false,
      };
    });

    // Real Current Network Browser Telemetry (honest browser APIs)
    this.currentNetStats = {
      rttMs: null,
      avgRttMs: null,
      minRttMs: null,
      maxRttMs: null,
      downlinkMbps: null,
      effectiveType: 'unknown',
      connectionType: 'unknown',
      saveData: false,
      rttHistory: [],
      lastProbeAt: null,
      probeOk: false,
      probeCount: 0,
      resources: [],
      totalResourceBytes: 0,
    };
    this._netProbeTimer = null;

    // Speed Test Results (bounded real HTTP transfers with live streaming)
    const savedSpeedHist = readJson('netguard_speedtest_history_v1', []);
    this.speedTest = {
      running: false,
      phase: 'idle', // 'idle' | 'ping' | 'download' | 'upload' | 'done' | 'error'
      progress: 0,
      liveMbps: 0,
      downloadMbps: null,
      uploadMbps: null,
      avgRttMs: null,
      minRttMs: null,
      maxRttMs: null,
      jitterMs: null,
      lossPct: null,
      profileSize: '512k', // '256k' | '512k' | '2m'
      autoIntervalSec: 0,
      samples: [],
      lastRunAt: null,
      error: null,
      history: Array.isArray(savedSpeedHist) ? savedSpeedHist.slice(0, 15) : [],
    };
    this._speedTestTimer = null;

    // Traffic Playback / Time-Scrubber
    this.playback = {
      source: 'buffer', // 'buffer' | 'sql:<id>'
      sessionLabel: 'Current Live Capture Buffer',
      records: [],
      index: 0,
      playing: false,
      speed: 1,
      loading: false,
    };
    this._playbackTimer = null;

    // Automated Multi-Stage Attack Demo (Presentation Mode)
    this.presentation = {
      active: false,
      paused: false,
      stageIndex: 0,
      autoAdvanceSec: 8,
      autoBlock: true,
      countdown: 0,
      log: [],
      actedIp: null,
      baselineHealth: null,
    };
    this._presentationTimer = null;

    // Auto-Mitigation Threshold Rules
    const savedMitRules = readJson('netguard_mitigation_rules_v1', null);
    this.mitigationRules = Array.isArray(savedMitRules)
      ? savedMitRules
      : [
          {
            id: 'MIT-01',
            name: 'High Packet Rate Guard',
            enabled: true,
            metric: 'source_pps',
            threshold: 18,
            mode: 'recommend', // 'recommend' | 'auto_block'
            ttlMinutes: 15,
            severity: 'Critical',
          },
          {
            id: 'MIT-02',
            name: 'SYN Flood Auto-Defense',
            enabled: true,
            metric: 'syn_burst',
            threshold: 8,
            mode: 'recommend',
            ttlMinutes: 30,
            severity: 'Critical',
          },
          {
            id: 'MIT-03',
            name: 'Port Scan Recon Containment',
            enabled: true,
            metric: 'dst_ports',
            threshold: 6,
            mode: 'recommend',
            ttlMinutes: 15,
            severity: 'High',
          },
        ];
    this.pendingMitigations = [];
    this.activeAutoBlocks = [];
    this.mitigationLog = [];
    this.pcapNotice = null;
    this.topoAnimateFlows = true;

    // Simulator
    this.simConfig = { ...DEFAULT_SIMULATION_CONFIGS['SYN Flood'] };
    this.simState = 'idle';
    this.simProgress = { emitted: 0, total: 0 };
    this._simTimer = null;
    this._simRuntime = null;

    let lastUsername = '';
    try {
      lastUsername = localStorage.getItem(STORAGE_KEYS.rememberedUser) || '';
    } catch {}

    // Local UI state persisted across re-renders
    this.ui = {
      loginPortal: 'choose', // 'choose' | 'admin' | 'viewer'
      loginMode: 'login',
      loginError: null,
      loginNotice: null,
      loginLoading: false,
      loginGoogleLoading: false,
      loginShowPw: false,
      loginShowConfirmPw: false,
      loginCapsLock: false,
      loginRemember: Boolean(lastUsername),
      loginUsername: lastUsername,
      loginDisplayName: '',
      loginEmail: '',
      loginPassword: '',
      loginConfirmPassword: '',
      dashPaused: false,
      dashCustomizeOpen: false,
      liveStreamMode: 'Standard',
      liveSearch: '',
      liveProtocol: 'ALL',
      liveIpVer: 'ALL',
      liveWatchlistOnly: false,
      livePaused: false,
      liveExpandedId: null,
      liveTab: 'stream',
      commandPaletteOpen: false,
      commandQuery: '',
      shortcutsOpen: false,
      threatTab: 'rules',
      dsaBenchmarks: null,
      alertsTab: 'alerts',
      alertsSearch: '',
      alertsSev: 'ALL',
      alertsStatus: 'ALL',
      selectedIncId: null,
      topoSelectedNode: '',
      topoSource: '',
      topoTarget: '',
      topoTraversal: 'BFS',
      devSearch: '',
      devRoleFilter: 'ALL',
      devSelectedIp: '',
      auditCatFilter: 'ALL',
      backupMessage: null,
      csvValidation: null,
      csvFileName: 'sample_traffic.csv',
      csvRawText: null,
      csvMapping: null,
      fwExportTab: 'iptables',
      fwDraftIp: '',
      fwDraftDir: 'Inbound',
      fwDraftSev: 'High',
      fwDraftReason: '',
      fwNotice: null,
      fwError: null,
      sessionNotice: null,
    };

    this._recomputeIntelligence();
    this._syncThemeAttrs();
  }

  get needsInitialAdmin() {
    return this.dbBootstrapLoaded ? this.dbNeedsInitialAdmin : false;
  }

  get packetQueueStats() {
    return {
      size: this.packetQueue.size,
      capacity: this.packetQueue.capacity,
      overwritten: this.packetQueue.totalOverwritten,
    };
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  notify() {
    for (const fn of this.listeners) fn();
  }

  _syncThemeAttrs() {
    const root = document.documentElement;
    root.classList.toggle('dark', this.theme === 'dark');
    root.setAttribute('data-accent', this.accentColor);
    try {
      localStorage.setItem(STORAGE_KEYS.theme, this.theme);
      localStorage.setItem(STORAGE_KEYS.accent, this.accentColor);
    } catch {}
  }

  _recomputeIntelligence() {
    const intel = buildNetworkIntelligence(
      this.records,
      this.flows,
      this.alerts,
      this.importanceWeights,
      this.deviceOverrides
    );
    this.devices = intel.devices;
    this.topologyGraph = intel.graph;
    this.networkHealth = intel.health;
  }

  _appendAudit(actor, role, category, action, details) {
    this.auditList.prepend(createAuditEntry(actor, role, category, action, details));
    this.auditLogs = this.auditList.toArray();
  }

  can(action) {
    return this.currentUser ? hasPermission(this.currentUser.role, action) : false;
  }

  setActivePage(page) {
    this.activePage = page;
    this.mobileMenuOpen = false;
    this.notifOpen = false;
    if (page === 'traffic-playback' && this.playback.records.length === 0 && this.records.length > 0 && !this.playback.loading) {
      const snap = this.records.slice();
      this.playback = {
        ...this.playback,
        source: 'buffer',
        sessionLabel: `Live Buffer Snapshot (${snap.length} pkts)`,
        records: snap,
        index: 0,
        playing: false,
      };
    }
    this.notify();
  }

  toggleTheme() {
    this.theme = this.theme === 'dark' ? 'light' : 'dark';
    this._syncThemeAttrs();
    this.notify();
  }

  setAccentColor(accent) {
    this.accentColor = accent;
    this._syncThemeAttrs();
    this.notify();
  }

  setSidebarCollapsed(v) {
    this.sidebarCollapsed = Boolean(v);
    this.notify();
  }

  setMobileMenuOpen(v) {
    this.mobileMenuOpen = Boolean(v);
    this.notify();
  }

  setNotifOpen(v) {
    this.notifOpen = Boolean(v);
    if (this.notifOpen && this.currentUser?.role === 'Admin' && this.authModeSource !== 'sandbox') {
      void this.loadAdminUsers();
    }
    this.notify();
  }

  markAllNotificationsRead() {
    this.notifications = this.notifications.map((n) => ({ ...n, read: true }));
    this.notify();
  }

  // Database-backed Authentication helpers (Cloud SQL PostgreSQL + Firebase Google Auth)
  async _getAuthHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    if (this.authModeSource === 'sql' && this.sessionToken) {
      headers.Authorization = `Bearer ${this.sessionToken}`;
    } else if (this.authModeSource === 'google') {
      const token = await getFreshGoogleToken();
      if (token) headers.Authorization = `Bearer ${token}`;
    }
    return headers;
  }

  async checkBootstrapStatus() {
    try {
      const res = await fetch(apiUrl('/api/auth/bootstrap-status'));
      const parsed = await readJsonSafe(res);
      if (parsed.isHtml) {
        this.apiErrorNotice =
          'Backend API is not connected on this host. Deploy with netlify.toml + DATABASE_URL, or set VITE_API_BASE_URL to your hosted NetGuard server.';
        this.notify();
        return;
      }
      if (res.status === 503 && parsed.data?.code === 'DB_NOT_CONFIGURED') {
        this.apiErrorNotice = parsed.data.error;
        this.notify();
        return;
      }
      if (!res.ok || !parsed.data) return;
      this.apiErrorNotice = null;
      const data = parsed.data;
      this.dbNeedsInitialAdmin = Boolean(data.needsInitialAdmin);
      this.dbBootstrapLoaded = true;
      if (this.dbNeedsInitialAdmin && !this.currentUser) {
        this.ui.loginMode = 'setup';
      } else if (!this.dbNeedsInitialAdmin && this.ui.loginMode === 'setup') {
        this.ui.loginMode = 'login';
      }
      this.notify();
    } catch {
      // Leave default sign-in UI accessible if offline
    }
  }

  async _postAuthHydration() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    await Promise.all([
      this.loadAuthActivity(),
      this.loadSavedCaptures(),
      this.loadBlockedIps(),
      this.loadPersistedAlerts(),
      this.loadActiveSessions(),
      this.currentUser.role === 'Admin' ? this.loadAdminUsers() : Promise.resolve(),
    ]);
    this._startAdminPoll();
    this._startLiveTelemetry();
    this._startCurrentNetworkProbe();
    void this._connectSse();
  }

  _showLiveToast(message) {
    this.liveToast = message;
    if (this._toastTimer) window.clearTimeout(this._toastTimer);
    this._toastTimer = window.setTimeout(() => {
      this.liveToast = null;
      this.notify();
    }, 5200);
    this.notify();
  }

  async _connectSse() {
    this._disconnectSse();
    if (
      !this.currentUser ||
      this.authModeSource === 'sandbox' ||
      isNetlifyStaticOrigin() ||
      typeof window.EventSource !== 'function'
    ) {
      return;
    }
    let token = '';
    if (this.authModeSource === 'sql' && this.sessionToken) {
      token = this.sessionToken;
    } else if (this.authModeSource === 'google') {
      token = (await getFreshGoogleToken()) || '';
    }
    if (!token) return;

    try {
      const es = new window.EventSource(apiUrl(`/api/events?token=${encodeURIComponent(token)}`));
      this._sseSource = es;
      es.addEventListener('ready', () => {
        this.sseStatus = 'live';
        this.notify();
      });
      es.addEventListener('pending_users_changed', (ev) => {
        try {
          const data = JSON.parse(ev.data || '{}');
          if (this.currentUser?.role === 'Admin') {
            void this.loadAdminUsers();
            if (data.action === 'registered' && data.username) {
              this._showLiveToast(`New access request from ${data.username}`);
            }
          }
        } catch {}
      });
      es.addEventListener('alert_updated', (ev) => {
        try {
          const data = JSON.parse(ev.data || '{}');
          void this.loadPersistedAlerts();
          if (data.alertKey && data.status) {
            this.alerts = this.alerts.map((a) =>
              a.id === data.alertKey ? { ...a, status: data.status, assignee: data.assignee ?? a.assignee } : a
            );
            this._showLiveToast(`Alert ${data.alertKey} marked ${data.status}`);
          }
        } catch {}
      });
      es.addEventListener('alert_comment', (ev) => {
        try {
          const data = JSON.parse(ev.data || '{}');
          if (data.alertKey) {
            void this.loadAlertComments(data.alertKey);
            void this.loadPersistedAlerts();
            this._showLiveToast(`New note on ${data.alertKey} by ${data.author || 'user'}`);
          }
        } catch {}
      });
      es.addEventListener('alerts_synced', () => {
        void this.loadPersistedAlerts();
      });
      es.addEventListener('firewall_updated', (ev) => {
        try {
          const data = JSON.parse(ev.data || '{}');
          void this.loadBlockedIps();
          if (data.ipOrCidr) {
            this._showLiveToast(`Firewall rule ${data.action || 'updated'}: ${data.ipOrCidr}`);
          }
        } catch {}
      });
      es.addEventListener('capture_saved', (ev) => {
        try {
          const data = JSON.parse(ev.data || '{}');
          void this.loadSavedCaptures();
          if (data.scenarioName) {
            this._showLiveToast(`Capture saved: ${data.scenarioName}`);
          }
        } catch {}
      });
      es.addEventListener('session_revoked', async () => {
        if (this.authModeSource === 'sql' && this.sessionToken) {
          try {
            const headers = await this._getAuthHeaders();
            const check = await fetch(apiUrl('/api/auth/me'), { headers });
            if (check.status === 401) {
              await this.logout();
              this.ui.loginError = 'Your active session was revoked by a user or administrator.';
              this.notify();
              return;
            }
          } catch {}
        }
        void this.loadActiveSessions();
      });
      es.onerror = () => {
        this.sseStatus = 'off';
        this.notify();
      };
    } catch {
      this.sseStatus = 'off';
    }
  }

  _disconnectSse() {
    if (this._sseSource) {
      try { this._sseSource.close(); } catch {}
      this._sseSource = null;
    }
    this.sseStatus = 'off';
  }

  _startAdminPoll() {
    this._stopAdminPoll();
    if (!this.currentUser || this.currentUser.role !== 'Admin' || this.authModeSource === 'sandbox') return;
    this._adminPollTimer = window.setInterval(() => {
      if (this.currentUser?.role === 'Admin' && this.authModeSource !== 'sandbox') {
        void this.loadAdminUsers();
      }
    }, 30000);
  }

  _stopAdminPoll() {
    if (this._adminPollTimer) {
      window.clearInterval(this._adminPollTimer);
      this._adminPollTimer = null;
    }
  }

  _canSafeBackgroundNotify() {
    if (typeof document === 'undefined') return true;
    if (this.ui.commandPaletteOpen || this.ui.shortcutsOpen) return false;
    const el = document.activeElement;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')) {
      return false;
    }
    return true;
  }

  _playSpikeChime() {
    if (!this.spikeAudioEnabled || typeof window === 'undefined') return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(660, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.14);
      gain.gain.setValueAtTime(0.06, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.28);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.3);
      setTimeout(() => { try { ctx.close(); } catch {} }, 400);
    } catch {}
  }

  setRefreshInterval(sec) {
    const clean = [1, 2, 5].includes(Number(sec)) ? Number(sec) : 2;
    this.refreshIntervalSec = clean;
    if (this.currentUser) this._startLiveTelemetry();
    this.notify();
  }

  toggleLiveFeed() {
    this.liveFeedEnabled = !this.liveFeedEnabled;
    if (this.liveFeedEnabled) {
      this.ui.dashPaused = false;
      this.ui.livePaused = false;
    }
    this.notify();
  }

  toggleSpikeAudio() {
    this.spikeAudioEnabled = !this.spikeAudioEnabled;
    if (this.spikeAudioEnabled) this._playSpikeChime();
    this.notify();
  }

  dismissSpikeAlert() {
    this.spikeAlert = null;
    this.notify();
  }

  triggerTrafficSpike(kind = 'SYN Flood') {
    if (this.currentUser && !this.can('run_simulation')) {
      this._showLiveToast('Admin or Analyst role required to trigger simulated traffic spikes.');
      return;
    }
    const validKind = DEFAULT_SIMULATION_CONFIGS[kind] ? kind : 'SYN Flood';
    this.selectedSpikeScenario = validKind;
    const baseCfg = { ...DEFAULT_SIMULATION_CONFIGS[validKind] };
    // Make classroom burst crisp and unmistakable
    baseCfg.packetsPerSecond = Math.max(28, baseCfg.packetsPerSecond || 30);
    baseCfg.packetCount = Math.max(40, Math.min(72, baseCfg.packetCount || 48));

    const now = Date.now();
    const observedPps = Math.max(32, Math.round(baseCfg.packetsPerSecond * 1.35));
    const zEst = Number(Math.max(4.2, (observedPps - Math.max(1, this.baselinePps)) / 2.4).toFixed(2));
    this.currentPps = observedPps;

    const spikeMsg = `Sudden ${validKind} surge detected (${observedPps} pkt/s vs ${this.baselinePps.toFixed(1)} baseline).`;
    this.spikeAlert = {
      id: `spike-${now}`,
      kind: validKind,
      sourceIp: baseCfg.sourceIp,
      targetIp: baseCfg.destinationIp,
      observedPps,
      baselinePps: Number(this.baselinePps.toFixed(1)),
      zScore: zEst,
      message: spikeMsg,
      timestamp: now,
    };

    const labelTime = new Date(now).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' });
    this.liveRateHistory = [
      ...this.liveRateHistory.slice(-11),
      { label: labelTime, value: observedPps, bytes: observedPps * baseCfg.packetSize, isSpike: true },
    ];

    this.notifications = [
      {
        id: `notif-spike-${now}`,
        timestamp: now,
        severity: 'Critical',
        title: `Traffic Spike: ${validKind}`,
        message: `${baseCfg.sourceIp} -> ${baseCfg.destinationIp} (${observedPps} pkt/s, Z=${zEst})`,
        read: false,
        alertId: this.alerts[0]?.id || '',
      },
      ...this.notifications.slice(0, 40),
    ];

    this._playSpikeChime();

    // Ensure ambient feed isn't hiding the demo spike
    this.ui.dashPaused = false;
    this.ui.livePaused = false;
    this._showLiveToast(`Traffic Spike Alert: ${validKind} from ${baseCfg.sourceIp}`);

    try {
      this.startSimulation(baseCfg);
    } catch {
      // Viewers can still visually demonstrate spike packets & alerts locally without mutating SQL
      const burst = Array.from({ length: 24 }, (_, i) => generateSimulationPacket(baseCfg, i, now));
      this.ingestRecords(burst, 'SimulatorStream');
    }
  }

  calmTrafficSpike() {
    if (this.simState === 'running') {
      this.stopSimulation();
    }
    this.spikeAlert = null;
    this.currentPps = Math.max(2, Math.round(this.baselinePps));
    this.notify();
  }

  _startLiveTelemetry() {
    this._stopLiveTelemetry();
    if (!this.currentUser) return;
    const ms = Math.max(1000, (this.refreshIntervalSec || 2) * 1000);
    this._liveTickerTimer = window.setInterval(() => {
      if (!this.currentUser || !this.liveFeedEnabled || this.ui.dashPaused || this.ui.livePaused) {
        return;
      }
      const now = Date.now();
      const count = 2 + Math.floor(Math.random() * 4);
      const batch = generateAmbientPacketBatch(this._liveSeq, now, count);
      this._liveSeq += count;
      const bytesInBatch = batch.reduce((s, r) => s + r.packetSize, 0);

      // Rolling PPS & baseline
      this._windowPacketTimestamps.push({ ts: now, count });
      const cutoff = now - 10_000;
      this._windowPacketTimestamps = this._windowPacketTimestamps.filter((x) => x.ts >= cutoff);
      const recentCount = this._windowPacketTimestamps.reduce((s, x) => s + x.count, 0);
      const pps = Math.max(1, Math.round(recentCount / Math.max(1, this.refreshIntervalSec * 2.5)));
      if (!this.spikeAlert && this.simState !== 'running') {
        this.currentPps = Math.max(2, Math.round(count / Math.max(1, this.refreshIntervalSec)));
        this.baselinePps = Number((this.baselinePps * 0.85 + this.currentPps * 0.15).toFixed(1));
      }

      const labelTime = new Date(now).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' });
      this.liveRateHistory = [
        ...this.liveRateHistory.slice(-11),
        {
          label: labelTime,
          value: this.simState === 'running' ? Math.max(this.currentPps, pps) : this.currentPps,
          bytes: bytesInBatch,
          isSpike: Boolean(this.spikeAlert || this.simState === 'running'),
        },
      ];

      this.ingestRecords(batch, 'AmbientLive', { silent: !this._canSafeBackgroundNotify() });
    }, ms);
  }

  _stopLiveTelemetry() {
    if (this._liveTickerTimer) {
      window.clearInterval(this._liveTickerTimer);
      this._liveTickerTimer = null;
    }
  }

  async probeCurrentNetworkNow() {
    if (typeof window === 'undefined') return;
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection || null;
    const effectiveType = conn?.effectiveType || 'unknown';
    const downlinkMbps = typeof conn?.downlink === 'number' ? conn.downlink : null;
    const connectionType = conn?.type || 'unknown';
    const saveData = Boolean(conn?.saveData);

    let rttMs = null;
    let probeOk = false;
    try {
      const t0 = performance.now();
      const res = await fetch(apiUrl(`/api/auth/bootstrap-status?_p=${Date.now()}`), { cache: 'no-store' });
      if (res.ok) {
        rttMs = Math.max(1, Math.round(performance.now() - t0));
        probeOk = true;
      }
    } catch {
      probeOk = false;
    }

    const prevHist = this.currentNetStats.rttHistory || [];
    const nextHist = rttMs !== null ? [...prevHist.slice(-17), { ts: Date.now(), rttMs }] : prevHist;
    const rttVals = nextHist.map((x) => x.rttMs);
    const avgRttMs = rttVals.length > 0 ? Math.round(rttVals.reduce((s, v) => s + v, 0) / rttVals.length) : null;
    const minRttMs = rttVals.length > 0 ? Math.min(...rttVals) : null;
    const maxRttMs = rttVals.length > 0 ? Math.max(...rttVals) : null;

    let resources = [];
    let totalResourceBytes = 0;
    try {
      const rawEntries = performance.getEntriesByType('resource') || [];
      totalResourceBytes = rawEntries.reduce((s, e) => s + (Number(e.transferSize) || 0), 0);
      resources = rawEntries
        .slice(-20)
        .reverse()
        .map((e) => {
          let label = String(e.name || '');
          try {
            const u = new URL(label, window.location.origin);
            label = u.origin === window.location.origin ? u.pathname + u.search : u.host + u.pathname;
          } catch {}
          return {
            name: label.length > 48 ? `${label.slice(0, 45)}...` : label,
            fullUrl: String(e.name || ''),
            initiatorType: e.initiatorType || 'other',
            transferSize: Number(e.transferSize) || 0,
            duration: Math.round(Number(e.duration) || 0),
            protocol: e.nextHopProtocol || '-',
          };
        });
    } catch {}

    this.currentNetStats = {
      rttMs,
      avgRttMs,
      minRttMs,
      maxRttMs,
      downlinkMbps,
      effectiveType,
      connectionType,
      saveData,
      rttHistory: nextHist,
      lastProbeAt: Date.now(),
      probeOk,
      probeCount: (this.currentNetStats.probeCount || 0) + 1,
      resources,
      totalResourceBytes,
    };

    if (this._canSafeBackgroundNotify()) {
      this.notify();
    }
  }

  _startCurrentNetworkProbe() {
    this._stopCurrentNetworkProbe();
    if (!this.currentUser) return;
    void this.probeCurrentNetworkNow();
    this._netProbeTimer = window.setInterval(() => {
      if (this.currentUser && !this.ui.dashPaused) {
        void this.probeCurrentNetworkNow();
      }
    }, 4000);
  }

  _stopCurrentNetworkProbe() {
    if (this._netProbeTimer) {
      window.clearInterval(this._netProbeTimer);
      this._netProbeTimer = null;
    }
  }

  // ---------- Current Network / WiFi Live Throughput & Jitter Speed Test ----------
  _stopSpeedTestTimer() {
    if (this._speedTestTimer) {
      window.clearInterval(this._speedTestTimer);
      this._speedTestTimer = null;
    }
  }

  setSpeedTestProfile(profileSize) {
    const clean = ['256k', '512k', '2m'].includes(profileSize) ? profileSize : '512k';
    this.speedTest = { ...this.speedTest, profileSize: clean };
    this.notify();
  }

  setSpeedTestAutoMonitor(sec) {
    const clean = [0, 15, 30, 60].includes(Number(sec)) ? Number(sec) : 0;
    this._stopSpeedTestTimer();
    this.speedTest = { ...this.speedTest, autoIntervalSec: clean };
    if (clean > 0 && this.currentUser) {
      this._speedTestTimer = window.setInterval(() => {
        if (!this.currentUser) {
          this._stopSpeedTestTimer();
          return;
        }
        if (!this.speedTest.running) void this.runCurrentNetworkSpeedTest();
      }, clean * 1000);
    }
    this.notify();
  }

  clearSpeedTestHistory() {
    this.speedTest = { ...this.speedTest, history: [] };
    writeJson('netguard_speedtest_history_v1', []);
    this.notify();
  }

  async runCurrentNetworkSpeedTest() {
    if (this.speedTest.running) return;
    const profile = this.speedTest.profileSize || '512k';
    const dlPasses = profile === '2m' ? 4 : 1;
    const dlChunkBytes = profile === '256k' ? 256 * 1024 : 512 * 1024;
    const ulPasses = profile === '2m' ? 4 : profile === '512k' ? 2 : 1;
    const ulChunkBytes = profile === '256k' ? 128 * 1024 : 256 * 1024;

    const samples = [];
    this.speedTest = {
      ...this.speedTest,
      running: true,
      phase: 'ping',
      progress: 4,
      liveMbps: 0,
      samples: [],
      error: null,
    };
    this.notify();

    try {
      // 1) 8-sample RTT / Jitter / Packet Loss ping probe
      const pingCount = 8;
      const rtts = [];
      let failures = 0;
      const authHeaders = await this._getAuthHeaders();
      for (let i = 0; i < pingCount; i++) {
        try {
          const t0 = performance.now();
          const r = await fetch(apiUrl(`/api/network/speedtest/ping?_st=${Date.now()}_${i}`), {
            cache: 'no-store',
            headers: authHeaders,
          });
          if (r.status === 401) throw new Error('Please sign in again to run the speed test.');
          if (r.ok) {
            rtts.push(Math.max(1, performance.now() - t0));
          } else {
            failures++;
          }
        } catch {
          failures++;
        }
        this.speedTest = {
          ...this.speedTest,
          progress: Math.round(4 + ((i + 1) / pingCount) * 20),
          avgRttMs: rtts.length > 0 ? Math.round(rtts.reduce((s, v) => s + v, 0) / rtts.length) : null,
          minRttMs: rtts.length > 0 ? Math.round(Math.min(...rtts)) : null,
          maxRttMs: rtts.length > 0 ? Math.round(Math.max(...rtts)) : null,
        };
        this.notify();
      }

      const avgRttMs = rtts.length > 0 ? Math.round(rtts.reduce((s, v) => s + v, 0) / rtts.length) : null;
      const minRttMs = rtts.length > 0 ? Math.round(Math.min(...rtts)) : null;
      const maxRttMs = rtts.length > 0 ? Math.round(Math.max(...rtts)) : null;
      let jitterMs = 0;
      if (rtts.length > 1) {
        let sumDiff = 0;
        for (let i = 1; i < rtts.length; i++) sumDiff += Math.abs(rtts[i] - rtts[i - 1]);
        jitterMs = Number((sumDiff / (rtts.length - 1)).toFixed(1));
      }
      const lossPct = Math.round((failures / pingCount) * 100);

      // 2) Live streaming Download measurement
      this.speedTest = { ...this.speedTest, phase: 'download', avgRttMs, minRttMs, maxRttMs, jitterMs, lossPct, progress: 26 };
      this.notify();

      const dlStartAll = performance.now();
      let totalDlBytes = 0;
      let lastUiEmit = 0;
      for (let p = 0; p < dlPasses; p++) {
        const dlRes = await fetch(apiUrl(`/api/network/speedtest/download?bytes=${dlChunkBytes}&_t=${Date.now()}_${p}`), {
          cache: 'no-store',
          headers: authHeaders,
        });
        if (dlRes.status === 401) throw new Error('Please sign in again to run the speed test.');
        if (!dlRes.ok) throw new Error('Download speed test endpoint returned an error.');
        if (dlRes.body && typeof dlRes.body.getReader === 'function') {
          const reader = dlRes.body.getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            totalDlBytes += value ? value.byteLength : 0;
            const nowP = performance.now();
            const elapsedSec = Math.max(0.008, (nowP - dlStartAll) / 1000);
            const liveMbps = Number(((totalDlBytes * 8) / elapsedSec / 1_000_000).toFixed(2));
            if (nowP - lastUiEmit >= 45) {
              samples.push({ phase: 'download', mbps: liveMbps, ts: Date.now() });
              const prog = Math.min(64, Math.round(26 + (totalDlBytes / (dlPasses * dlChunkBytes)) * 38));
              this.speedTest = { ...this.speedTest, liveMbps, downloadMbps: liveMbps, samples: samples.slice(-48), progress: prog };
              this.notify();
              lastUiEmit = nowP;
            }
          }
        } else {
          const buf = await dlRes.arrayBuffer();
          totalDlBytes += buf.byteLength;
          const elapsedSec = Math.max(0.008, (performance.now() - dlStartAll) / 1000);
          const liveMbps = Number(((totalDlBytes * 8) / elapsedSec / 1_000_000).toFixed(2));
          samples.push({ phase: 'download', mbps: liveMbps, ts: Date.now() });
          this.speedTest = { ...this.speedTest, liveMbps, downloadMbps: liveMbps, samples: samples.slice(-48), progress: Math.round(26 + ((p + 1) / dlPasses) * 38) };
          this.notify();
        }
      }
      const dlSecAll = Math.max(0.008, (performance.now() - dlStartAll) / 1000);
      const downloadMbps = Number(((totalDlBytes * 8) / dlSecAll / 1_000_000).toFixed(2));
      samples.push({ phase: 'download', mbps: downloadMbps, ts: Date.now() });

      // 3) Live progressive Upload measurement
      this.speedTest = { ...this.speedTest, phase: 'upload', downloadMbps, liveMbps: 0, samples: samples.slice(-48), progress: 66 };
      this.notify();

      const ulPayload = new Uint8Array(ulChunkBytes);
      const ulStartAll = performance.now();
      let totalUlBytes = 0;
      for (let p = 0; p < ulPasses; p++) {
        const ulRes = await fetch(apiUrl(`/api/network/speedtest/upload?_p=${Date.now()}_${p}`), {
          method: 'POST',
          headers: { ...authHeaders, 'Content-Type': 'application/octet-stream' },
          body: ulPayload,
        });
        if (ulRes.status === 401) throw new Error('Please sign in again to run the speed test.');
        if (!ulRes.ok) throw new Error('Upload speed test endpoint returned an error.');
        totalUlBytes += ulPayload.byteLength;
        const elapsedSec = Math.max(0.008, (performance.now() - ulStartAll) / 1000);
        const liveMbps = Number(((totalUlBytes * 8) / elapsedSec / 1_000_000).toFixed(2));
        samples.push({ phase: 'upload', mbps: liveMbps, ts: Date.now() });
        this.speedTest = {
          ...this.speedTest,
          liveMbps,
          uploadMbps: liveMbps,
          samples: samples.slice(-48),
          progress: Math.round(66 + ((p + 1) / ulPasses) * 32),
        };
        this.notify();
      }
      const ulSecAll = Math.max(0.008, (performance.now() - ulStartAll) / 1000);
      const uploadMbps = Number(((totalUlBytes * 8) / ulSecAll / 1_000_000).toFixed(2));

      const conn = typeof navigator !== 'undefined' ? (navigator.connection || navigator.mozConnection || navigator.webkitConnection || null) : null;
      const entry = {
        timestamp: Date.now(),
        profile,
        connection: conn?.type && conn.type !== 'unknown' ? conn.type : conn?.effectiveType || 'browser',
        downloadMbps,
        uploadMbps,
        avgRttMs,
        minRttMs,
        maxRttMs,
        jitterMs,
        lossPct,
      };
      const nextHistory = [entry, ...(this.speedTest.history || []).slice(0, 14)];
      writeJson('netguard_speedtest_history_v1', nextHistory);

      this.speedTest = {
        ...this.speedTest,
        running: false,
        phase: 'done',
        progress: 100,
        liveMbps: downloadMbps,
        downloadMbps,
        uploadMbps,
        avgRttMs,
        minRttMs,
        maxRttMs,
        jitterMs,
        lossPct,
        samples: samples.slice(-48),
        lastRunAt: entry.timestamp,
        error: null,
        history: nextHistory,
      };
    } catch (err) {
      this.speedTest = {
        ...this.speedTest,
        running: false,
        phase: 'error',
        progress: 0,
        error: err instanceof Error ? err.message : 'Speed test failed.',
      };
    }
    this.notify();
  }

  // ---------- Traffic Playback / Time-Scrubber ----------
  _stopPlaybackTimer() {
    if (this._playbackTimer) {
      window.clearInterval(this._playbackTimer);
      this._playbackTimer = null;
    }
  }

  async loadPlaybackSource(sourceKey = 'buffer') {
    this._stopPlaybackTimer();
    if (sourceKey === 'buffer') {
      const snap = this.records.slice();
      this.playback = {
        source: 'buffer',
        sessionLabel: `Live Buffer Snapshot (${snap.length} pkts)`,
        records: snap,
        index: snap.length > 0 ? 0 : 0,
        playing: false,
        speed: this.playback.speed || 1,
        loading: false,
      };
      this.notify();
      return;
    }
    if (sourceKey.startsWith('sql:')) {
      const sid = Number(sourceKey.slice(4));
      this.playback = { ...this.playback, source: sourceKey, playing: false, loading: true };
      this.notify();
      const rows = await this.fetchCaptureRecords(sid);
      const meta = this.savedCaptures.find((c) => Number(c.id) === sid);
      this.playback = {
        source: sourceKey,
        sessionLabel: meta ? `SQL #${sid} · ${meta.scenarioName}` : `SQL Session #${sid}`,
        records: rows,
        index: 0,
        playing: false,
        speed: this.playback.speed || 1,
        loading: false,
      };
      this.notify();
    }
  }

  setPlaybackIndex(idx) {
    const max = Math.max(0, this.playback.records.length - 1);
    const clamped = Math.max(0, Math.min(max, Math.floor(Number(idx) || 0)));
    this.playback = { ...this.playback, index: clamped };
    this.notify();
  }

  stepPlayback(delta = 1) {
    this.setPlaybackIndex(this.playback.index + delta);
  }

  setPlaybackSpeed(speed) {
    const clean = [1, 2, 5].includes(Number(speed)) ? Number(speed) : 1;
    this.playback = { ...this.playback, speed: clean };
    if (this.playback.playing) {
      this._startPlaybackTimer();
    }
    this.notify();
  }

  _startPlaybackTimer() {
    this._stopPlaybackTimer();
    const intervalMs = Math.max(90, Math.round(450 / Math.max(1, this.playback.speed || 1)));
    this._playbackTimer = window.setInterval(() => {
      if (!this.playback.playing) {
        this._stopPlaybackTimer();
        return;
      }
      const max = this.playback.records.length - 1;
      if (this.playback.index >= max) {
        this.playback = { ...this.playback, playing: false };
        this._stopPlaybackTimer();
        this.notify();
        return;
      }
      this.playback = { ...this.playback, index: Math.min(max, this.playback.index + 1) };
      this.notify();
    }, intervalMs);
  }

  togglePlayback() {
    if (this.playback.records.length === 0) return;
    if (this.playback.playing) {
      this._stopPlaybackTimer();
      this.playback = { ...this.playback, playing: false };
    } else {
      const resetIdx = this.playback.index >= this.playback.records.length - 1 ? 0 : this.playback.index;
      this.playback = { ...this.playback, index: resetIdx, playing: true };
      this._startPlaybackTimer();
    }
    this.notify();
  }

  stopPlayback() {
    this._stopPlaybackTimer();
    this.playback = { ...this.playback, playing: false, index: 0 };
    this.notify();
  }

  // ---------- Automated Multi-Stage Attack Demo (Presentation Mode) ----------
  _stopPresentationTimer() {
    if (this._presentationTimer) {
      window.clearInterval(this._presentationTimer);
      this._presentationTimer = null;
    }
  }

  _applyPresentationStage(idx) {
    const clamped = Math.max(0, Math.min(4, idx));
    const ts = new Date().toLocaleTimeString([], { hour12: false });
    const log = [...this.presentation.log];
    const pushLog = (msg) => log.unshift({ ts, msg });

    this.presentation = {
      ...this.presentation,
      stageIndex: clamped,
      countdown: this.presentation.autoAdvanceSec,
      log: log.slice(0, 14),
    };

    if (clamped === 0) {
      this.calmTrafficSpike();
      this.presentation.baselineHealth = this.networkHealth.score;
      pushLog('Stage 1: Normal campus baseline steady across 28 dual-stack devices.');
    } else if (clamped === 1) {
      const scanCfg = { ...DEFAULT_SIMULATION_CONFIGS['Port Scan'], packetCount: 30, packetsPerSecond: 20 };
      pushLog('Stage 2: Reconnaissance port scan initiated from 198.51.100.88.');
      this.presentation.actedIp = scanCfg.sourceIp;
      try {
        this.startSimulation(scanCfg);
      } catch {
        const batch = Array.from({ length: 18 }, (_, i) => generateSimulationPacket(scanCfg, i, Date.now()));
        this.ingestRecords(batch, 'SimulatorStream');
      }
    } else if (clamped === 2) {
      pushLog('Stage 3: High-volume SYN Flood burst from 203.0.113.45 -> 10.0.1.10!');
      this.presentation.actedIp = '203.0.113.45';
      this.triggerTrafficSpike('SYN Flood');
    } else if (clamped === 3) {
      const targetIp = this.presentation.actedIp || '203.0.113.45';
      const canWrite = this.currentUser?.role === 'Admin' || this.currentUser?.role === 'Analyst';
      if (this.presentation.autoBlock && canWrite) {
        void this.blockIp({
          ipOrCidr: targetIp,
          direction: 'Inbound',
          severity: 'Critical',
          reason: 'Presentation Mode auto-containment (Stage 4)',
        });
        this.mitigationLog = [
          { ts: Date.now(), action: 'AUTO-BLOCK', ip: targetIp, rule: 'Presentation Mode Stage 4' },
          ...this.mitigationLog.slice(0, 29),
        ];
        pushLog(`Stage 4: Firewall rule added to DROP inbound traffic from ${targetIp}.`);
      } else {
        pushLog(`Stage 4: Containment recommended for ${targetIp} (read-only role or auto-block off).`);
      }
    } else if (clamped === 4) {
      this.calmTrafficSpike();
      pushLog('Stage 5: Attack mitigated — network traffic returning to normal baseline.');
    }

    this.presentation = { ...this.presentation, log: log.slice(0, 14) };
    this.notify();
  }

  _startPresentationTimer() {
    this._stopPresentationTimer();
    this._presentationTimer = window.setInterval(() => {
      if (!this.presentation.active || this.presentation.paused) return;
      if (this.presentation.countdown > 1) {
        this.presentation = { ...this.presentation, countdown: this.presentation.countdown - 1 };
        this.notify();
        return;
      }
      if (this.presentation.stageIndex >= 4) {
        this.presentation = { ...this.presentation, active: false, paused: false, countdown: 0 };
        this._stopPresentationTimer();
        this.notify();
        return;
      }
      this._applyPresentationStage(this.presentation.stageIndex + 1);
    }, 1000);
  }

  startPresentation() {
    this.presentation = {
      ...this.presentation,
      active: true,
      paused: false,
      stageIndex: 0,
      countdown: this.presentation.autoAdvanceSec,
      log: [],
    };
    this._applyPresentationStage(0);
    this._startPresentationTimer();
  }

  pausePresentation() {
    this.presentation = { ...this.presentation, paused: !this.presentation.paused };
    this.notify();
  }

  nextPresentationStage() {
    if (this.presentation.stageIndex < 4) {
      this._applyPresentationStage(this.presentation.stageIndex + 1);
    } else {
      this.stopPresentation();
    }
  }

  prevPresentationStage() {
    if (this.presentation.stageIndex > 0) {
      this._applyPresentationStage(this.presentation.stageIndex - 1);
    }
  }

  stopPresentation() {
    this._stopPresentationTimer();
    this.calmTrafficSpike();
    this.presentation = { ...this.presentation, active: false, paused: false, countdown: 0 };
    this.notify();
  }

  // ---------- Auto-Mitigation Threshold Rules ----------
  updateMitigationRule(id, patch) {
    if (this.currentUser?.role !== 'Admin' && this.currentUser?.role !== 'Analyst') return;
    this.mitigationRules = this.mitigationRules.map((r) => (r.id === id ? { ...r, ...patch } : r));
    writeJson('netguard_mitigation_rules_v1', this.mitigationRules);
    this.notify();
  }

  expireAutoBlocks() {
    const now = Date.now();
    const expired = this.activeAutoBlocks.filter((b) => b.expiresAt <= now);
    if (expired.length === 0) return;
    this.activeAutoBlocks = this.activeAutoBlocks.filter((b) => b.expiresAt > now);
    for (const ex of expired) {
      this.mitigationLog = [
        { ts: now, action: 'TTL EXPIRED', ip: ex.ip, rule: ex.ruleName },
        ...this.mitigationLog.slice(0, 29),
      ];
      if (ex.firewallId && (this.currentUser?.role === 'Admin' || this.currentUser?.role === 'Analyst')) {
        void this.removeBlockedIp(ex.firewallId);
      }
    }
  }

  evaluateAutoMitigation(newRecords) {
    this.expireAutoBlocks();
    if (!Array.isArray(newRecords) || newRecords.length === 0) return;
    const now = Date.now();
    const windowRecs = this.records.slice(-120).filter((r) => now - r.timestamp <= 15_000 || r.label === 'Anomalous');

    const bySource = new Map();
    const synBySource = new Map();
    const portsBySource = new Map();
    for (const r of windowRecs) {
      bySource.set(r.sourceIp, (bySource.get(r.sourceIp) || 0) + 1);
      if (r.tcpFlags?.syn && !r.tcpFlags?.ack) {
        synBySource.set(r.sourceIp, (synBySource.get(r.sourceIp) || 0) + 1);
      }
      const pSet = portsBySource.get(r.sourceIp) || new Set();
      pSet.add(r.destinationPort);
      portsBySource.set(r.sourceIp, pSet);
    }

    const alreadyPendingOrBlocked = new Set([
      ...this.pendingMitigations.map((p) => `${p.ruleId}|${p.ip}`),
      ...this.activeAutoBlocks.map((b) => `${b.ruleId}|${b.ip}`),
    ]);

    for (const rule of this.mitigationRules) {
      if (!rule.enabled) continue;
      let offendingIp = null;
      let observed = 0;

      if (rule.metric === 'source_pps') {
        for (const [ip, cnt] of bySource.entries()) {
          if (cnt >= rule.threshold && cnt > observed) {
            offendingIp = ip;
            observed = cnt;
          }
        }
      } else if (rule.metric === 'syn_burst') {
        for (const [ip, cnt] of synBySource.entries()) {
          if (cnt >= rule.threshold && cnt > observed) {
            offendingIp = ip;
            observed = cnt;
          }
        }
      } else if (rule.metric === 'dst_ports') {
        for (const [ip, pSet] of portsBySource.entries()) {
          if (pSet.size >= rule.threshold && pSet.size > observed) {
            offendingIp = ip;
            observed = pSet.size;
          }
        }
      }

      if (!offendingIp) continue;
      const dedupeKey = `${rule.id}|${offendingIp}`;
      if (alreadyPendingOrBlocked.has(dedupeKey)) continue;
      // Don't auto-block internal gateways/servers
      if (offendingIp === '10.0.1.1' || offendingIp === '10.0.1.254' || offendingIp === '10.0.1.10') continue;

      alreadyPendingOrBlocked.add(dedupeKey);
      if (rule.mode === 'auto_block' && (this.currentUser?.role === 'Admin' || this.currentUser?.role === 'Analyst')) {
        const expiresAt = now + Math.max(1, Number(rule.ttlMinutes) || 15) * 60_000;
        const autoItem = {
          id: `ab-${now}-${Math.random().toString(36).slice(2, 6)}`,
          ruleId: rule.id,
          ruleName: rule.name,
          ip: offendingIp,
          observed,
          threshold: rule.threshold,
          expiresAt,
          firewallId: null,
        };
        this.activeAutoBlocks = [autoItem, ...this.activeAutoBlocks.slice(0, 19)];
        this.mitigationLog = [
          { ts: now, action: 'AUTO-BLOCK', ip: offendingIp, rule: `${rule.name} (${observed} >= ${rule.threshold})` },
          ...this.mitigationLog.slice(0, 29),
        ];
        void this.blockIp({
          ipOrCidr: offendingIp,
          direction: 'Inbound',
          severity: rule.severity,
          reason: `Auto-mitigation: ${rule.name} (${observed} >= ${rule.threshold})`,
        }).then((res) => {
          if (res?.ok && res.entry?.id) {
            this.activeAutoBlocks = this.activeAutoBlocks.map((b) =>
              b.id === autoItem.id ? { ...b, firewallId: res.entry.id } : b
            );
          }
        });
      } else {
        this.pendingMitigations = [
          {
            id: `pm-${now}-${Math.random().toString(36).slice(2, 6)}`,
            ruleId: rule.id,
            ruleName: rule.name,
            ip: offendingIp,
            metric: rule.metric,
            observed,
            threshold: rule.threshold,
            ttlMinutes: rule.ttlMinutes,
            severity: rule.severity,
            createdAt: now,
          },
          ...this.pendingMitigations.slice(0, 19),
        ];
        this.mitigationLog = [
          { ts: now, action: 'RECOMMENDED', ip: offendingIp, rule: `${rule.name} (${observed} >= ${rule.threshold})` },
          ...this.mitigationLog.slice(0, 29),
        ];
      }
    }
  }

  async approvePendingMitigation(pendingId) {
    if (this.currentUser?.role !== 'Admin' && this.currentUser?.role !== 'Analyst') return;
    const item = this.pendingMitigations.find((p) => p.id === pendingId);
    if (!item) return;
    this.pendingMitigations = this.pendingMitigations.filter((p) => p.id !== pendingId);
    const res = await this.blockIp({
      ipOrCidr: item.ip,
      direction: 'Inbound',
      severity: item.severity,
      reason: `Approved auto-mitigation: ${item.ruleName} (${item.observed} >= ${item.threshold})`,
    });
    const expiresAt = Date.now() + Math.max(1, Number(item.ttlMinutes) || 15) * 60_000;
    this.activeAutoBlocks = [
      {
        id: `ab-${Date.now()}`,
        ruleId: item.ruleId,
        ruleName: item.ruleName,
        ip: item.ip,
        observed: item.observed,
        threshold: item.threshold,
        expiresAt,
        firewallId: res?.entry?.id || null,
      },
      ...this.activeAutoBlocks.slice(0, 19),
    ];
    this.mitigationLog = [
      { ts: Date.now(), action: 'APPROVED & BLOCKED', ip: item.ip, rule: item.ruleName },
      ...this.mitigationLog.slice(0, 29),
    ];
    this._showLiveToast(`Approved temporary block on ${item.ip} (${item.ttlMinutes}m)`);
    this.notify();
  }

  dismissPendingMitigation(pendingId) {
    const item = this.pendingMitigations.find((p) => p.id === pendingId);
    this.pendingMitigations = this.pendingMitigations.filter((p) => p.id !== pendingId);
    if (item) {
      this.mitigationLog = [
        { ts: Date.now(), action: 'DISMISSED', ip: item.ip, rule: item.ruleName },
        ...this.mitigationLog.slice(0, 29),
      ];
    }
    this.notify();
  }

  toggleTopoAnimateFlows() {
    this.topoAnimateFlows = !this.topoAnimateFlows;
    this.notify();
  }

  setLoginPortal(portal, { updateHash = true } = {}) {
    const clean = normalizePortal(portal) || 'choose';
    this.ui.loginPortal = clean;
    this.ui.loginMode = this.needsInitialAdmin && clean === 'admin' ? 'setup' : 'login';
    this.ui.loginError = null;
    this.ui.loginNotice = null;
    this.ui.loginPassword = '';
    this.ui.loginConfirmPassword = '';
    this.ui.loginCapsLock = false;
    if (updateHash && typeof window !== 'undefined') {
      const targetHash = portalHashFor(clean);
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash;
      }
    }
    this.notify();
  }

  async signInWithGoogleSql(portal) {
    const cleanPortal = normalizePortal(portal) || normalizePortal(this.ui.loginPortal);
    if (!cleanPortal) {
      return { ok: false, error: 'Please select the Admin, Analyst, or Viewer Login page first.' };
    }
    try {
      const { idToken } = await signInWithGooglePopup();
      const res = await fetch(apiUrl('/api/auth/google'), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({ portal: cleanPortal }),
      });
      const parsed = await readJsonSafe(res);
      const data = parsed.data || {};
      if (!res.ok || !data.user) {
        return {
          ok: false,
          error: formatAuthConnectionError(res, parsed, 'Could not sign in with Google.'),
        };
      }
      this.currentUser = data.user;
      this.sessionToken = null;
      this.authModeSource = 'google';
      this.dbNeedsInitialAdmin = false;
      this.dbBootstrapLoaded = true;
      this.apiErrorNotice = null;
      this.ui.loginError = null;
      this.ui.loginNotice = null;
      this._appendAudit(data.user.username, data.user.role, 'Auth', 'GoogleSignInSucceeded', `Authenticated via Google on ${cleanPortal} portal (${data.user.email}).`);
      this.notify();
      void this._postAuthHydration();
      return { ok: true };
    } catch (err) {
      let msg = err?.message || 'Google sign-in failed.';
      if (err?.code === 'auth/popup-closed-by-user') {
        msg = 'Google sign-in popup was closed before completing.';
      } else if (err?.code === 'auth/unauthorized-domain') {
        msg = 'This domain is not authorized in Firebase Authentication yet. Add your Netlify domain under Firebase Console > Authentication > Settings > Authorized domains.';
      } else if (err?.code === 'auth/popup-blocked') {
        msg = 'Sign-in pop-up was blocked by your browser. Please allow pop-ups or use username and password login.';
      }
      return { ok: false, error: msg };
    }
  }

  async createInitialAdmin(username, displayName, email, password) {
    return this.registerUser(username, displayName, email, password, true, 'admin');
  }

  async login(identifier, password, remember = false, portal) {
    const cleanId = String(identifier || '').trim();
    const cleanPortal = normalizePortal(portal) || normalizePortal(this.ui.loginPortal);
    if (!cleanPortal) {
      return { ok: false, error: 'Please select the Admin, Analyst, or Viewer Login page first.' };
    }
    try {
      const res = await fetch(apiUrl('/api/auth/login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identifier: cleanId, password, remember, portal: cleanPortal }),
      });
      const parsed = await readJsonSafe(res);
      const data = parsed.data || {};
      if (!res.ok || !data.user || !data.token) {
        const errorMsg = formatAuthConnectionError(res, parsed, 'Invalid credentials.');
        this._appendAudit(cleanId || 'unknown', 'System', 'Auth', 'LoginFailed', errorMsg);
        this.notify();
        return { ok: false, error: errorMsg };
      }

      this.currentUser = data.user;
      this.sessionToken = data.token;
      this.authModeSource = 'sql';
      this.dbNeedsInitialAdmin = false;
      this.apiErrorNotice = null;
      try {
        if (remember) localStorage.setItem(STORAGE_KEYS.rememberedUser, cleanId);
        else localStorage.removeItem(STORAGE_KEYS.rememberedUser);
      } catch {}
      this._appendAudit(data.user.username, data.user.role, 'Auth', 'LoginSucceeded', `Authenticated on ${cleanPortal} portal against Cloud SQL database.`);
      this.notify();
      void this._postAuthHydration();
      return { ok: true };
    } catch {
      return { ok: false, error: 'Unable to reach authentication server. Check your internet connection or Netlify API configuration.' };
    }
  }

  async registerUser(username, displayName, email, password, autoSignInIfAdmin = false, portal = 'viewer') {
    const cleanPortal = normalizePortal(portal) || 'viewer';
    try {
      const res = await fetch(apiUrl('/api/auth/register'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: String(username || '').trim(),
          displayName: String(displayName || '').trim(),
          email: String(email || '').trim(),
          password,
          portal: cleanPortal,
        }),
      });
      const parsed = await readJsonSafe(res);
      const data = parsed.data || {};
      if (!res.ok || !data.user) {
        return { ok: false, error: formatAuthConnectionError(res, parsed, 'Registration failed.') };
      }

      if (data.isInitialAdmin && data.token && autoSignInIfAdmin !== false) {
        this.currentUser = data.user;
        this.sessionToken = data.token;
        this.authModeSource = 'sql';
        this.dbNeedsInitialAdmin = false;
        this.dbBootstrapLoaded = true;
        this.apiErrorNotice = null;
        this._appendAudit(data.user.username, 'Admin', 'Auth', 'InitialAdminCreated', 'Initial administrator saved in SQL database.');
        this.notify();
        void this._postAuthHydration();
        return { ok: true, signedIn: true };
      }

      this._appendAudit(data.user.username, 'Viewer', 'UserMgmt', 'RegistrationSubmitted', 'Saved in SQL database awaiting Admin approval.');
      this.notify();
      return { ok: true, signedIn: false, message: data.message };
    } catch {
      return { ok: false, error: 'Unable to reach registration server. Check your internet connection or Netlify API configuration.' };
    }
  }

  async loadAdminUsers() {
    if (!this.currentUser || this.currentUser.role !== 'Admin' || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/users'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.users)) {
        this.accounts = data.users;
        this.notify();
      }
    } catch {}
  }

  async loadAuthActivity() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/auth/activity'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.activity)) {
        this.authActivity = data.activity;
        this.notify();
      }
    } catch {}
  }

  async logout() {
    this.stopSimulation();
    this._stopAdminPoll();
    this._stopLiveTelemetry();
    this._stopCurrentNetworkProbe();
    this._stopPlaybackTimer();
    this._stopSpeedTestTimer();
    this._stopPresentationTimer();
    this._disconnectSse();
    this.spikeAlert = null;
    if (this.authModeSource === 'sql' && this.sessionToken) {
      try {
        const headers = await this._getAuthHeaders();
        await fetch(apiUrl('/api/auth/logout'), { method: 'POST', headers });
      } catch {}
    } else if (this.authModeSource === 'google') {
      try {
        await signOutGoogle();
      } catch {}
    }
    if (this.currentUser) {
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'Auth', 'Logout', 'User signed out.');
    }
    this.currentUser = null;
    this.sessionToken = null;
    this.authModeSource = null;
    this.accounts = [];
    this.authActivity = [];
    this.activeSessions = [];
    this.blockedIps = [];
    this.persistedAlerts = [];
    this.alertCommentsByKey = {};
    this.liveToast = null;
    this.savedCaptures = [];
    this._activeDbSessionId = null;
    this._pendingDbPackets = [];
    this.captureSaveNotice = null;
    this.ui.commandPaletteOpen = false;
    this.ui.shortcutsOpen = false;
    this.ui.loginPortal = 'choose';
    this.ui.loginMode = this.needsInitialAdmin ? 'setup' : 'login';
    if (typeof window !== 'undefined' && window.location.hash !== '#/') {
      window.location.hash = '#/';
    }
    this.notify();
  }

  // ---------- Active Session Manager ----------
  async loadActiveSessions() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/sessions'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.sessions)) {
        this.activeSessions = data.sessions;
        this.notify();
      }
    } catch {}
  }

  async revokeActiveSession(sessionId) {
    if (!this.currentUser) return false;
    if (this.authModeSource === 'sandbox') {
      this.activeSessions = this.activeSessions.filter((s) => String(s.id) !== String(sessionId));
      this.ui.sessionNotice = 'Revoked demo session from sandbox view.';
      this.notify();
      return true;
    }
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/sessions/${sessionId}`), { method: 'DELETE', headers });
      if (res.ok) {
        this.ui.sessionNotice = `Session #${sessionId} revoked successfully.`;
        await this.loadActiveSessions();
        return true;
      }
      const data = await res.json().catch(() => ({}));
      this.ui.sessionNotice = data.error || 'Could not revoke session.';
      this.notify();
      return false;
    } catch {
      return false;
    }
  }

  // ---------- Firewall & Blocked IPs ----------
  async loadBlockedIps() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/firewall/blocked'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.rules)) {
        this.blockedIps = data.rules;
        this.notify();
      }
    } catch {}
  }

  async blockIp({ ipOrCidr, direction = 'Inbound', severity = 'High', reason = 'Flagged suspicious traffic' }) {
    const cleanIp = String(ipOrCidr || '').trim();
    if (!isValidIpOrCidrClient(cleanIp)) {
      return { ok: false, error: 'Enter a valid IPv4, IPv6, or CIDR address (e.g. 203.0.113.45 or 198.51.100.0/24).' };
    }
    if (!isOpsRole(this.currentUser?.role)) {
      return { ok: false, error: 'Analyst or Administrator permission required to modify firewall rules.' };
    }
    if (this.authModeSource === 'sandbox') {
      const entry = {
        id: `sbx-fw-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        ipOrCidr: cleanIp,
        direction,
        severity,
        reason: String(reason || 'Flagged suspicious traffic').trim().slice(0, 256),
        createdBy: this.currentUser.username,
        active: true,
        createdAt: new Date().toISOString(),
        commands: buildClientFirewallCommands(cleanIp, direction),
      };
      this.blockedIps = [entry, ...this.blockedIps.filter((r) => r.ipOrCidr !== cleanIp)];
      this._showLiveToast(`Blocked ${cleanIp} (sandbox)`);
      return { ok: true, entry };
    }
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/firewall/blocked'), {
        method: 'POST',
        headers,
        body: JSON.stringify({ ipOrCidr: cleanIp, direction, severity, reason }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || 'Unable to block IP.' };
      await this.loadBlockedIps();
      return { ok: true, entry: data.entry };
    } catch {
      return { ok: false, error: 'Network error while blocking IP.' };
    }
  }

  async toggleBlockIp(id, active) {
    if (this.currentUser?.role !== 'Admin' && this.currentUser?.role !== 'Analyst') return;
    if (this.authModeSource === 'sandbox') {
      this.blockedIps = this.blockedIps.map((r) => (String(r.id) === String(id) ? { ...r, active: Boolean(active) } : r));
      this.notify();
      return;
    }
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/firewall/blocked/${id}`), {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ active: Boolean(active) }),
      });
      if (res.ok) await this.loadBlockedIps();
    } catch {}
  }

  async removeBlockedIp(id) {
    if (this.currentUser?.role !== 'Admin' && this.currentUser?.role !== 'Analyst') return;
    if (this.authModeSource === 'sandbox') {
      this.blockedIps = this.blockedIps.filter((r) => String(r.id) !== String(id));
      this.notify();
      return;
    }
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/firewall/blocked/${id}`), { method: 'DELETE', headers });
      if (res.ok) await this.loadBlockedIps();
    } catch {}
  }

  // ---------- Persistent Alert Triage & Shared Comments ----------
  async loadPersistedAlerts() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/alerts/persisted?limit=100'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.alerts)) {
        this.persistedAlerts = data.alerts;
        const map = new Map(data.alerts.map((a) => [a.alertKey, a]));
        this.alerts = this.alerts.map((a) => {
          const hit = map.get(a.id);
          return hit ? { ...a, status: hit.status, assignee: hit.assignee ?? a.assignee } : a;
        });
        this.notify();
      }
    } catch {}
  }

  async saveAlertTriage(alertId, { status, assignee }) {
    if (this.currentUser?.role !== 'Admin' && this.currentUser?.role !== 'Analyst') return;
    const target = this.alerts.find((a) => a.id === alertId);
    if (target) {
      this.alerts = this.alerts.map((a) =>
        a.id === alertId
          ? { ...a, status: status ?? a.status, assignee: assignee !== undefined ? assignee : a.assignee }
          : a
      );
      this._recomputeIntelligence();
      this.notify();
    }
    if (this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      await fetch(apiUrl(`/api/alerts/${encodeURIComponent(alertId)}/triage`), {
        method: 'PATCH',
        headers,
        body: JSON.stringify({
          status,
          assignee,
          meta: target
            ? {
                severity: target.severity,
                scenario: target.scenario,
                sourceIp: target.sourceIp,
                destinationIp: target.destinationIp,
                engines: Array.isArray(target.engines) ? target.engines.join(', ') : String(target.engines || ''),
                confidence: target.priorityScore || 0,
              }
            : undefined,
        }),
      });
      await this.loadPersistedAlerts();
    } catch {}
  }

  async loadAlertComments(alertKey) {
    if (!alertKey || !this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/alerts/${encodeURIComponent(alertKey)}/comments`), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.comments)) {
        this.alertCommentsByKey = { ...this.alertCommentsByKey, [alertKey]: data.comments };
        this.notify();
      }
    } catch {}
  }

  async postAlertComment(alertKey, body) {
    const clean = String(body || '').trim();
    if (!alertKey || !clean || !this.currentUser) return { ok: false, error: 'Comment text is required.' };
    if (this.authModeSource === 'sandbox') {
      const entry = {
        id: `sbx-cmt-${Date.now()}`,
        alertKey,
        author: this.currentUser.username,
        authorRole: this.currentUser.role,
        body: clean,
        createdAt: new Date().toISOString(),
      };
      const existing = this.alertCommentsByKey[alertKey] || [];
      this.alertCommentsByKey = { ...this.alertCommentsByKey, [alertKey]: [entry, ...existing] };
      this._showLiveToast(`Observation posted on ${alertKey}`);
      return { ok: true, comment: entry };
    }
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/alerts/${encodeURIComponent(alertKey)}/comments`), {
        method: 'POST',
        headers,
        body: JSON.stringify({ body: clean }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || 'Could not post comment.' };
      await this.loadAlertComments(alertKey);
      return { ok: true, comment: data.comment };
    } catch {
      return { ok: false, error: 'Network error while posting comment.' };
    }
  }

  // Cloud SQL Capture & Simulation Persistence
  async loadSavedCaptures() {
    if (!this.currentUser || this.authModeSource === 'sandbox') return;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/captures/sessions?limit=40'), { headers });
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.sessions)) {
        this.savedCaptures = data.sessions;
        this.notify();
      }
    } catch {}
  }

  async _startDbCaptureSession(meta) {
    if (!this.currentUser || this.authModeSource === 'sandbox') return null;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/captures/sessions'), {
        method: 'POST',
        headers,
        body: JSON.stringify(meta),
      });
      if (!res.ok) return null;
      const data = await res.json();
      return data.session?.id ?? null;
    } catch {
      return null;
    }
  }

  async _flushPendingDbPackets(forceAll = false) {
    if (!this._activeDbSessionId) return;
    if (this._flushPromise) {
      if (!forceAll) return;
      await this._flushPromise;
    }
    if (this._pendingDbPackets.length === 0) return;
    if (!forceAll && this._pendingDbPackets.length < 12) return;

    const run = async () => {
      try {
        const headers = await this._getAuthHeaders();
        while (this._activeDbSessionId && this._pendingDbPackets.length > 0) {
          const batch = this._pendingDbPackets.splice(0, 150);
          await fetch(apiUrl('/api/captures/records'), {
            method: 'POST',
            headers,
            body: JSON.stringify({ sessionId: this._activeDbSessionId, records: batch }),
          });
          if (!forceAll) break;
        }
      } catch {}
    };

    this._flushPromise = run();
    try {
      await this._flushPromise;
    } finally {
      this._flushPromise = null;
    }
  }

  async _finalizeDbCaptureSession(status = 'Completed') {
    if (this._startSessionPromise) {
      await this._startSessionPromise;
    }
    const sid = this._activeDbSessionId;
    if (!sid) return;
    await this._flushPendingDbPackets(true);
    try {
      const headers = await this._getAuthHeaders();
      await fetch(apiUrl(`/api/captures/sessions/${sid}`), {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ status, alertCount: this.alerts.length }),
      });
      if (this.alerts.length > 0) {
        await fetch(apiUrl('/api/alerts/sync'), {
          method: 'POST',
          headers,
          body: JSON.stringify({ sessionId: sid, alerts: this.alerts.slice(0, 50) }),
        });
      }
      this.captureSaveNotice = `Saved session #${sid} (${status.toLowerCase()}) to database.`;
    } catch {} finally {
      this._activeDbSessionId = null;
      this._pendingDbPackets = [];
      await this.loadSavedCaptures();
    }
  }

  async saveSnapshotToDatabase(sourceType = 'LiveCapture', label = 'Manual Stream Snapshot', recordsToSave = null) {
    if (!this.currentUser || this.authModeSource === 'sandbox') {
      return { ok: false, error: 'Sign in with a Google or SQL account to persist captures to the database.' };
    }
    const list = Array.isArray(recordsToSave) ? recordsToSave : this.records.slice(-150);
    if (list.length === 0) {
      return { ok: false, error: 'No packet records available to save.' };
    }
    const sid = await this._startDbCaptureSession({
      sourceType,
      scenarioName: label,
      notes: `Saved ${list.length} records from ${sourceType}.`,
    });
    if (!sid) {
      return { ok: false, error: 'Unable to create database capture session.' };
    }
    try {
      const headers = await this._getAuthHeaders();
      for (let i = 0; i < list.length; i += 150) {
        await fetch(apiUrl('/api/captures/records'), {
          method: 'POST',
          headers,
          body: JSON.stringify({ sessionId: sid, records: list.slice(i, i + 150) }),
        });
      }
      await fetch(apiUrl(`/api/captures/sessions/${sid}`), {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ status: 'Completed', alertCount: this.alerts.length }),
      });
      if (this.alerts.length > 0) {
        await fetch(apiUrl('/api/alerts/sync'), {
          method: 'POST',
          headers,
          body: JSON.stringify({ sessionId: sid, alerts: this.alerts.slice(0, 50) }),
        });
      }
      this.captureSaveNotice = `Saved ${list.length} packets in session #${sid}.`;
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'Ingestion', 'CaptureSavedToSql', `Stored ${list.length} packets (${label}) in session #${sid}.`);
      await this.loadSavedCaptures();
      return { ok: true, sessionId: sid, count: list.length };
    } catch {
      return { ok: false, error: 'Failed while saving packets to database.' };
    }
  }

  async fetchCaptureRecords(sessionId) {
    if (!this.currentUser || this.authModeSource === 'sandbox') return [];
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/captures/sessions/${sessionId}/records?limit=1000`), { headers });
      if (!res.ok) return [];
      const data = await res.json();
      return Array.isArray(data.records) ? data.records : [];
    } catch {
      return [];
    }
  }

  async replayCaptureSession(sessionId) {
    const records = await this.fetchCaptureRecords(sessionId);
    if (records.length === 0) return { ok: false, error: 'No stored packets found for this session.' };
    this.ingestRecords(records, `SQLReplay:#${sessionId}`);
    this.captureSaveNotice = `Loaded ${records.length} stored packets from session #${sessionId}.`;
    this.notify();
    return { ok: true, count: records.length };
  }

  async deleteCaptureSessionById(sessionId) {
    if (!this.currentUser || this.authModeSource === 'sandbox') return false;
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl(`/api/captures/sessions/${sessionId}`), { method: 'DELETE', headers });
      if (res.ok) {
        this._appendAudit(this.currentUser.username, this.currentUser.role, 'Ingestion', 'CaptureDeleted', `Deleted saved capture session #${sessionId}.`);
        await this.loadSavedCaptures();
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  async createStaffAccount({ username, displayName, email, password, role = 'Analyst' }) {
    if (!this.currentUser) return { ok: false, error: 'Sign in required.' };
    assertPermission(this.currentUser.role, 'manage_users');
    if (this.authModeSource === 'sandbox') return { ok: false, error: 'Not available in sandbox mode.' };
    try {
      const headers = await this._getAuthHeaders();
      const res = await fetch(apiUrl('/api/users/create'), {
        method: 'POST',
        headers,
        body: JSON.stringify({
          username: String(username || '').trim(),
          displayName: String(displayName || '').trim(),
          email: String(email || '').trim(),
          password,
          role,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.user) {
        return { ok: false, error: data.error || 'Could not create account.' };
      }
      this.ui.userActionNotice = `Created approved ${data.user.role} account "${data.user.username}". They can now sign in via the ${data.user.role} Portal.`;
      this._appendAudit(
        this.currentUser.username,
        this.currentUser.role,
        'UserMgmt',
        'StaffAccountCreated',
        `Created ${data.user.role} account ${data.user.username} (${data.user.email}).`
      );
      await this.loadAdminUsers();
      return { ok: true, user: data.user };
    } catch {
      return { ok: false, error: 'Unable to reach server to create account.' };
    }
  }

  async approveUser(userId, role) {
    if (!this.currentUser) return;
    assertPermission(this.currentUser.role, 'manage_users');
    if (this.authModeSource === 'sandbox') return;
    const headers = await this._getAuthHeaders();
    const res = await fetch(apiUrl(`/api/users/${userId}`), {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ approved: true, role }),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      const name = data.user?.username || `#${userId}`;
      this.ui.userActionNotice = `Approved ${name} as ${role}. They can now sign in.`;
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'UserMgmt', 'UserApproved', `Approved ${name} as ${role}.`);
      await this.loadAdminUsers();
    } else {
      const data = await res.json().catch(() => ({}));
      this.ui.userActionNotice = data.error || 'Could not approve user request.';
      this.notify();
    }
  }

  async rejectUser(userId, username) {
    if (!this.currentUser) return;
    assertPermission(this.currentUser.role, 'manage_users');
    if (this.authModeSource === 'sandbox') return;
    const headers = await this._getAuthHeaders();
    const res = await fetch(apiUrl(`/api/users/${userId}`), {
      method: 'DELETE',
      headers,
    });
    if (res.ok) {
      const name = username || `#${userId}`;
      this.ui.userActionNotice = `Declined and removed pending request for ${name}.`;
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'UserMgmt', 'UserRejected', `Declined pending request for ${name}.`);
      await this.loadAdminUsers();
    } else {
      const data = await res.json().catch(() => ({}));
      this.ui.userActionNotice = data.error || 'Could not decline request.';
      this.notify();
    }
  }

  async unlockUser(userId) {
    if (!this.currentUser) return;
    assertPermission(this.currentUser.role, 'manage_users');
    if (this.authModeSource === 'sandbox') return;
    const headers = await this._getAuthHeaders();
    const res = await fetch(apiUrl(`/api/users/${userId}`), {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ unlock: true }),
    });
    if (res.ok) {
      this.ui.userActionNotice = `Unlocked account #${userId}.`;
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'UserMgmt', 'UserUnlocked', `Unlocked user #${userId}.`);
      await this.loadAdminUsers();
    }
  }

  async changeUserRole(userId, role) {
    if (!this.currentUser) return;
    assertPermission(this.currentUser.role, 'manage_users');
    if (this.authModeSource === 'sandbox') return;
    const headers = await this._getAuthHeaders();
    const res = await fetch(apiUrl(`/api/users/${userId}`), {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ role }),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      const name = data.user?.username || `#${userId}`;
      this.ui.userActionNotice = `Updated ${name} role to ${role}.`;
      this._appendAudit(this.currentUser.username, this.currentUser.role, 'UserMgmt', 'RoleChanged', `Changed ${name} role to ${role}.`);
      await this.loadAdminUsers();
    }
  }

  // Ingestion & Detection
  ingestRecords(newRecords, sourceLabel, options = {}) {
    if (!newRecords || newRecords.length === 0) return;
    for (const r of newRecords) {
      this.packetQueue.enqueue(r);
      this.flowEngine.ingest(r);
      this.totalBytesIngested += Number(r.packetSize) || 0;
    }
    this.flowEngine.refreshStates(Date.now());
    this.records = this.packetQueue.toArray();
    this.flows = this.flowEngine.getAllFlows();

    const suspiciousSet = new Set(
      this.watchlist
        .filter((w) => w.classification === 'Suspicious' || w.classification === 'Malicious')
        .map((w) => w.ip)
    );
    const result = runDetectionPipeline(
      this.records.slice(-120),
      this.rules,
      this.zScoreConfig,
      this.baselineCounts,
      this.ifEngine,
      suspiciousSet,
      this.alerts
    );
    this.lastZScoreResult = result.zScoreResult;
    if (!result.zScoreResult.isAnomaly && newRecords.length <= 12 && sourceLabel !== 'SimulatorStream') {
      this.baselineCounts = [...this.baselineCounts.slice(-15), Math.max(3, newRecords.length)];
    }

    // Auto-raise sudden spike alert on genuine statistical anomaly burst
    if (
      sourceLabel === 'SimulatorStream' &&
      result.zScoreResult.isAnomaly &&
      !this.spikeAlert &&
      newRecords.some((r) => r.label === 'Anomalous')
    ) {
      const sample = newRecords.find((r) => r.label === 'Anomalous') || newRecords[0];
      const obs = Math.max(this.currentPps, result.zScoreResult.observed || newRecords.length * 4);
      this.spikeAlert = {
        id: `spike-${Date.now()}`,
        kind: this._simRuntime?.cfg?.scenario || 'Traffic Surge',
        sourceIp: sample.sourceIp,
        targetIp: sample.destinationIp,
        observedPps: obs,
        baselinePps: Number(this.baselinePps.toFixed(1)),
        zScore: Number(result.zScoreResult.zScore || 0),
        message: `Abnormal surge detected: ${obs} pkt/s vs ${this.baselinePps.toFixed(1)} baseline.`,
        timestamp: Date.now(),
      };
      this._playSpikeChime();
    }

    const prevIds = new Set(this.alerts.map((a) => a.id));
    const enriched = result.alerts.map((a) => ({
      ...a,
      relatedFlowKeys: this.flows
        .filter((f) => f.initiatorIp === a.sourceIp || f.responderIp === a.sourceIp)
        .slice(0, 6)
        .map((f) => f.key),
    }));

    const newCritHigh = enriched.filter((a) => !prevIds.has(a.id) && (a.severity === 'Critical' || a.severity === 'High'));
    if (newCritHigh.length > 0) {
      this.notifications = [
        ...newCritHigh.map((a) => ({
          id: `notif-${a.id}-${Date.now()}`,
          timestamp: Date.now(),
          severity: a.severity,
          title: `${a.severity} Alert: ${a.scenario}`,
          message: `${a.sourceIp} -> ${a.destinationIp} (${a.engines.join(', ')})`,
          read: false,
          alertId: a.id,
        })),
        ...this.notifications.slice(0, 40),
      ];
    }

    this.alerts = enriched;
    if (sourceLabel !== 'SimulatorStream' && sourceLabel !== 'AmbientLive') {
      this._appendAudit(
        this.currentUser?.username ?? 'system',
        this.currentUser?.role ?? 'System',
        'Ingestion',
        `Ingested ${newRecords.length} packets`,
        `Source: ${sourceLabel}`
      );
    }
    this._recomputeIntelligence();
    this.evaluateAutoMitigation(newRecords);
    if (!options.silent) {
      this.notify();
    }
  }

  recordCsvImport(entry) {
    this.csvHistory = [entry, ...this.csvHistory];
    this.notify();
  }

  rollbackCsvImport(importId) {
    const target = this.csvHistory.find((h) => h.id === importId);
    if (!target || target.rolledBack) return;
    const removeSet = new Set(target.importedRecordIds);
    const remaining = this.packetQueue.toArray().filter((r) => !removeSet.has(r.id));
    this.packetQueue.clear();
    this.flowEngine.clear();
    for (const r of remaining) {
      this.packetQueue.enqueue(r);
      this.flowEngine.ingest(r);
    }
    this.records = this.packetQueue.toArray();
    this.flows = this.flowEngine.getAllFlows();
    this.csvHistory = this.csvHistory.map((h) => (h.id === importId ? { ...h, rolledBack: true } : h));
    this._appendAudit(
      this.currentUser?.username ?? 'analyst',
      this.currentUser?.role ?? 'Analyst',
      'Ingestion',
      'CsvImportRolledBack',
      `Rolled back ${target.fileName} (${target.validRows} records removed).`
    );
    this._recomputeIntelligence();
    this.notify();
  }

  // Simulator
  _clearSimTimer() {
    if (this._simTimer !== null) {
      window.clearInterval(this._simTimer);
      this._simTimer = null;
    }
  }

  _startSimTick() {
    this._clearSimTimer();
    this._simTimer = window.setInterval(() => {
      const rt = this._simRuntime;
      if (!rt) {
        this._clearSimTimer();
        this.simState = 'idle';
        this.notify();
        return;
      }
      const batchSize = Math.min(Math.max(2, Math.ceil(rt.cfg.packetsPerSecond / 4)), rt.cfg.packetCount - rt.emitted);
      if (batchSize <= 0) {
        this._clearSimTimer();
        this.simState = 'idle';
        this._appendAudit(
          this.currentUser?.username ?? 'operator',
          this.currentUser?.role ?? 'Analyst',
          'Ingestion',
          'SimulationCompleted',
          `Scenario ${rt.cfg.scenario} emitted ${rt.emitted} synthetic records.`
        );
        this._simRuntime = null;
        void this._finalizeDbCaptureSession('Completed');
        this.notify();
        return;
      }
      const now = Date.now();
      const batch = [];
      for (let i = 0; i < batchSize; i++) {
        batch.push(generateSimulationPacket(rt.cfg, rt.emitted + i, now));
      }
      rt.emitted += batchSize;
      this.simProgress = { emitted: rt.emitted, total: rt.cfg.packetCount };
      if (this.currentUser && this.authModeSource !== 'sandbox') {
        this._pendingDbPackets.push(...batch);
        if (this._activeDbSessionId) {
          void this._flushPendingDbPackets(false);
        }
      }
      this.ingestRecords(batch, 'SimulatorStream');
    }, 260);
  }

  startSimulation(overrideCfg) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'run_simulation');
    const cfg = overrideCfg ?? { ...this.simConfig };
    this._simRuntime = { cfg, emitted: 0 };
    this.simProgress = { emitted: 0, total: cfg.packetCount };
    this.simState = 'running';
    this.captureSaveNotice = null;
    this._pendingDbPackets = [];
    this._activeDbSessionId = null;
    if (this.currentUser && this.authModeSource !== 'sandbox') {
      this._startSessionPromise = this._startDbCaptureSession({
        sourceType: 'Simulation',
        scenarioName: cfg.scenario,
        sourceIp: cfg.sourceIp,
        targetIp: cfg.targetIp,
        speedProfile: cfg.speedProfile,
        notes: `Target ${cfg.packetCount} synthetic packets`,
      }).then((sid) => {
        if (sid) {
          this._activeDbSessionId = sid;
          this.captureSaveNotice = `Recording simulation session #${sid} to database...`;
          this.notify();
          void this._flushPendingDbPackets(false);
        }
        return sid;
      }).finally(() => {
        this._startSessionPromise = null;
      });
    } else {
      this._startSessionPromise = null;
    }
    this._appendAudit(
      this.currentUser?.username ?? 'operator',
      this.currentUser?.role ?? 'Analyst',
      'Ingestion',
      'SimulationStarted',
      `Started ${cfg.scenario} (${cfg.packetCount} packets at ${cfg.speedProfile} speed).`
    );
    this.notify();
    this._startSimTick();
  }

  pauseSimulation() {
    this._clearSimTimer();
    this.simState = 'paused';
    void this._flushPendingDbPackets(true);
    this.notify();
  }

  resumeSimulation() {
    if (!this._simRuntime) return;
    this.simState = 'running';
    this.notify();
    this._startSimTick();
  }

  stopSimulation() {
    this._clearSimTimer();
    const hadSession = Boolean(this._activeDbSessionId || this._startSessionPromise);
    this._simRuntime = null;
    this.simState = 'idle';
    if (hadSession) void this._finalizeDbCaptureSession('Stopped');
    this.notify();
  }

  // Detection Policies
  applyRuleProfile(profile) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'configure_rules');
    this.ruleProfile = profile;
    if (profile !== 'Custom') this.rules = createDefaultRules(profile);
    this._appendAudit(this.currentUser?.username ?? 'system', this.currentUser?.role ?? 'System', 'RuleChange', 'ProfileChanged', `Detection profile set to ${profile}.`);
    this.notify();
  }

  updateRule(ruleId, patch) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'configure_rules');
    this.ruleProfile = 'Custom';
    this.rules = this.rules.map((r) => {
      if (r.id !== ruleId) return r;
      this.ruleHistory = [createRuleSnapshot(r), ...this.ruleHistory.slice(0, 40)];
      return { ...r, ...patch, version: r.version + 1, updatedAt: Date.now() };
    });
    this._appendAudit(this.currentUser?.username ?? 'system', this.currentUser?.role ?? 'System', 'RuleChange', 'RuleUpdated', `Updated ${ruleId}.`);
    this.notify();
  }

  restoreRuleSnapshot(snapshot) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'configure_rules');
    this.rules = this.rules.map((r) =>
      r.id === snapshot.ruleId
        ? {
            ...r,
            threshold: snapshot.threshold,
            windowSeconds: snapshot.windowSeconds,
            severity: snapshot.severity,
            enabled: snapshot.enabled,
            version: r.version + 1,
            updatedAt: Date.now(),
          }
        : r
    );
    this._appendAudit(this.currentUser?.username ?? 'system', this.currentUser?.role ?? 'System', 'RuleChange', 'RuleRestored', `Restored ${snapshot.ruleId} to v${snapshot.version}.`);
    this.notify();
  }

  setZScoreConfig(cfg) {
    this.zScoreConfig = { ...cfg };
    this.notify();
  }

  updateIfConfig(cfg) {
    this.ifConfig = { ...cfg };
    this.ifEngine.updateConfig(this.ifConfig);
    this.ifEvaluation = this.ifEngine.trainOnSyntheticLabeledDataset();
    this.notify();
  }

  retrainIsolationForest() {
    this.ifEvaluation = this.ifEngine.trainOnSyntheticLabeledDataset();
    this._appendAudit(
      this.currentUser?.username ?? 'system',
      this.currentUser?.role ?? 'System',
      'Settings',
      'IsolationForestRetrained',
      `Retrained ${this.ifConfig.numTrees} trees (F1=${this.ifEvaluation.f1Score}).`
    );
    this.notify();
  }

  // Alerts & Incidents
  updateAlertStatus(alertId, status) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_alerts');
    this.alerts = this.alerts.map((a) => (a.id === alertId ? { ...a, status } : a));
    this._appendAudit(this.currentUser?.username ?? 'operator', this.currentUser?.role ?? 'Analyst', 'Incident', 'AlertStatusChanged', `${alertId} -> ${status}`);
    this._recomputeIntelligence();
    void this.saveAlertTriage(alertId, { status });
    this.notify();
  }

  addAlertNote(alertId, note) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_alerts');
    if (!String(note || '').trim()) return;
    const stamped = `[${new Date().toLocaleTimeString()}] ${this.currentUser?.username ?? 'analyst'}: ${note.trim()}`;
    this.alerts = this.alerts.map((a) => (a.id === alertId ? { ...a, analystNotes: [...a.analystNotes, stamped] } : a));
    this.notify();
  }

  createIncident(alertId) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_incidents');
    const alert = this.alerts.find((a) => a.id === alertId);
    if (!alert) return null;
    const repMap = new Map(this.watchlist.map((w) => [w.ip, w]));
    const inc = createIncidentFromAlert(
      alert,
      this.currentUser?.username ?? 'analyst',
      this.devices,
      repMap,
      DEFAULT_SLA_POLICIES,
      this.incidents.length
    );
    this.incidents = [inc, ...this.incidents];
    this.alerts = this.alerts.map((a) => (a.id === alertId ? { ...a, linkedIncidentId: inc.id, status: 'Investigating' } : a));
    this._appendAudit(this.currentUser?.username ?? 'analyst', this.currentUser?.role ?? 'Analyst', 'Incident', 'IncidentCreated', `Created ${inc.id} from ${alert.id} (Risk=${inc.riskScore}).`);
    this.notify();
    return inc;
  }

  updateIncidentStatus(incidentId, status) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_incidents');
    const actor = this.currentUser?.username ?? 'analyst';
    this.incidents = this.incidents.map((inc) => {
      if (inc.id !== incidentId) return inc;
      const now = Date.now();
      return {
        ...inc,
        status,
        firstRespondedAt: inc.firstRespondedAt ?? (status !== 'Open' ? now : undefined),
        resolvedAt: status === 'Resolved' || status === 'Closed' ? now : inc.resolvedAt,
        timeline: [...inc.timeline, { action: `Status changed to ${status}`, actor, timestamp: now }],
      };
    });
    this._appendAudit(actor, this.currentUser?.role ?? 'Analyst', 'Incident', 'IncidentStatusChanged', `${incidentId} -> ${status}`);
    this.notify();
  }

  togglePlaybookStep(incidentId, stepId) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_incidents');
    const actor = this.currentUser?.username ?? 'analyst';
    this.incidents = this.incidents.map((inc) => {
      if (inc.id !== incidentId) return inc;
      return {
        ...inc,
        firstRespondedAt: inc.firstRespondedAt ?? Date.now(),
        playbookSteps: inc.playbookSteps.map((s) =>
          s.id === stepId
            ? { ...s, completed: !s.completed, completedBy: !s.completed ? actor : undefined, completedAt: !s.completed ? Date.now() : undefined }
            : s
        ),
      };
    });
    this.notify();
  }

  addIncidentNote(incidentId, text) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_incidents');
    if (!String(text || '').trim()) return;
    const actor = this.currentUser?.username ?? 'analyst';
    this.incidents = this.incidents.map((inc) =>
      inc.id === incidentId
        ? { ...inc, notes: [...inc.notes, { author: actor, text: text.trim(), timestamp: Date.now() }] }
        : inc
    );
    this.notify();
  }

  // Devices & Watchlist
  setImportanceWeights(w) {
    this.importanceWeights = { ...w };
    this._recomputeIntelligence();
    this.notify();
  }

  updateDeviceOverride(ip, patch) {
    this.deviceOverrides.set(ip, { ...(this.deviceOverrides.get(ip) ?? {}), ...patch });
    this._recomputeIntelligence();
    this.notify();
  }

  upsertWatchlistEntry(entry) {
    const idx = this.watchlist.findIndex((e) => e.ip === entry.ip);
    if (idx >= 0) this.watchlist = this.watchlist.map((e, i) => (i === idx ? entry : e));
    else this.watchlist = [entry, ...this.watchlist];
    writeJson(STORAGE_KEYS.watchlist, this.watchlist);
    this._appendAudit(this.currentUser?.username ?? 'analyst', this.currentUser?.role ?? 'Analyst', 'Settings', 'WatchlistUpdated', `${entry.ip} marked ${entry.classification}.`);
    this.notify();
  }

  // Dashboard customization
  applyDashboardPreset(preset) {
    this.dashboardPreset = preset;
    const allowed = new Set(PRESET_VISIBILITY[preset]);
    this.widgets = this.widgets.map((w) => ({ ...w, visible: allowed.has(w.id) }));
    writeJson(STORAGE_KEYS.widgets, this.widgets);
    this.notify();
  }

  toggleWidgetVisibility(id) {
    this.dashboardPreset = 'Custom Dashboard';
    this.widgets = this.widgets.map((w) => (w.id === id ? { ...w, visible: !w.visible } : w));
    writeJson(STORAGE_KEYS.widgets, this.widgets);
    this.notify();
  }

  moveWidgetOrder(id, dir) {
    this.dashboardPreset = 'Custom Dashboard';
    const sorted = [...this.widgets].sort((a, b) => a.order - b.order);
    const idx = sorted.findIndex((w) => w.id === id);
    const swapIdx = idx + dir;
    if (idx < 0 || swapIdx < 0 || swapIdx >= sorted.length) return;
    const tmp = sorted[idx].order;
    sorted[idx] = { ...sorted[idx], order: sorted[swapIdx].order };
    sorted[swapIdx] = { ...sorted[swapIdx], order: tmp };
    this.widgets = sorted;
    writeJson(STORAGE_KEYS.widgets, this.widgets);
    this.notify();
  }

  setRetentionPolicy(p) {
    if (this.currentUser && !this.can('change_settings')) {
      this._showLiveToast('Administrator permission required to change retention policy.');
      return;
    }
    this.retentionPolicy = { ...p };
    writeJson(STORAGE_KEYS.retention, this.retentionPolicy);
    this.notify();
  }

  // Backups
  async exportFullBackupJson() {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_backups');
    const data = {
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      rules: this.rules,
      zScoreConfig: this.zScoreConfig,
      ifConfig: this.ifConfig,
      watchlist: this.watchlist,
      retentionPolicy: this.retentionPolicy,
      alerts: this.alerts,
      incidents: this.incidents,
    };
    const sha256 = await computeSha256Hex(JSON.stringify(data));
    this._appendAudit(
      this.currentUser?.username ?? 'admin',
      this.currentUser?.role ?? 'Admin',
      'Backup',
      'BackupExported',
      `Exported signed configuration & incident backup (SHA-256 ${sha256.slice(0, 12)}...).`
    );
    this.notify();
    return JSON.stringify({ sha256, payload: data }, null, 2);
  }

  async restoreFullBackupJson(jsonStr) {
    if (this.currentUser) assertPermission(this.currentUser.role, 'manage_backups');
    try {
      const parsed = JSON.parse(jsonStr);
      if (!parsed.sha256 || !parsed.payload) {
        return { ok: false, error: 'Invalid backup archive structure.' };
      }
      const computed = await computeSha256Hex(JSON.stringify(parsed.payload));
      if (computed !== parsed.sha256) {
        return { ok: false, error: 'Backup integrity verification failed: SHA-256 checksum mismatch.' };
      }
      const p = parsed.payload;
      if (p.rules) this.rules = p.rules;
      if (p.zScoreConfig) this.zScoreConfig = p.zScoreConfig;
      if (p.ifConfig) this.updateIfConfig(p.ifConfig);
      if (p.watchlist) {
        this.watchlist = p.watchlist;
        writeJson(STORAGE_KEYS.watchlist, this.watchlist);
      }
      if (p.retentionPolicy) this.setRetentionPolicy(p.retentionPolicy);
      if (p.alerts) this.alerts = p.alerts;
      if (p.incidents) this.incidents = p.incidents;
      this._recomputeIntelligence();
      this._appendAudit(
        this.currentUser?.username ?? 'admin',
        this.currentUser?.role ?? 'Admin',
        'Backup',
        'BackupRestored',
        `Verified SHA-256 (${computed.slice(0, 12)}...) and restored backup state.`
      );
      this.notify();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to parse backup JSON.' };
    }
  }
}

export const store = new NetGuardStore();
