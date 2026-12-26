export const ROLES = Object.freeze({
  ADMIN: 'Admin',
  ANALYST: 'Analyst',
  VIEWER: 'Viewer',
});

export const PORTAL_IDS = Object.freeze(['admin', 'analyst', 'viewer']);

export const ROLE_META = Object.freeze({
  Admin: Object.freeze({
    key: 'admin',
    role: 'Admin',
    portalId: 'admin',
    label: 'Admin',
    badge: 'ADMIN CONSOLE',
    controlLabel: 'Admin Controls',
    subtitle: 'Full System Access',
    iconName: 'shieldCheck',
    isAdmin: true,
    isOps: true,
    isViewer: false,
    description:
      'Full Administrator access across user approvals, role changes, retention policy, signed backups, firewall, and simulations.',
    permissions: Object.freeze([
      'view_dashboard',
      'run_simulation',
      'import_csv',
      'manage_alerts',
      'manage_incidents',
      'configure_rules',
      'manage_users',
      'manage_backups',
      'export_reports',
      'change_settings',
    ]),
  }),
  Analyst: Object.freeze({
    key: 'analyst',
    role: 'Analyst',
    portalId: 'analyst',
    label: 'Analyst',
    badge: 'ANALYST OPS',
    controlLabel: 'Analyst Controls',
    subtitle: 'SOC Triage & Firewall',
    iconName: 'shield',
    isAdmin: false,
    isOps: true,
    isViewer: false,
    description:
      'Analyst operations access for alert triage, incident playbooks, firewall rules, auto-mitigation, and simulations. User management, retention policy, and backups require Admin.',
    permissions: Object.freeze([
      'view_dashboard',
      'run_simulation',
      'import_csv',
      'manage_alerts',
      'manage_incidents',
      'configure_rules',
      'export_reports',
    ]),
  }),
  Viewer: Object.freeze({
    key: 'viewer',
    role: 'Viewer',
    portalId: 'viewer',
    label: 'Viewer',
    badge: 'VIEWER · READ-ONLY',
    controlLabel: 'Viewer · Read-Only',
    subtitle: 'Monitor Only Access',
    iconName: 'eye',
    isAdmin: false,
    isOps: false,
    isViewer: true,
    description:
      'Read-only Viewer access. You can monitor live traffic, run speed tests, inspect topology, export reports, and comment on alerts. Operational and administrative controls are locked.',
    permissions: Object.freeze(['view_dashboard', 'export_reports']),
  }),
});

export const PORTAL_META = Object.freeze({
  admin: Object.freeze({
    id: 'admin',
    role: ROLES.ADMIN,
    hash: '#/admin-login',
    path: '/admin-login',
    label: 'Admin',
    badge: 'ADMIN ONLY',
    iconName: 'shieldCheck',
    cardTitle: 'Admin Portal',
    cardDesc: 'Full system governance, user approvals & backups.',
    cardMeta: 'Sign in only · Admin accounts',
    heading: 'Administrator Login',
    subheading: 'Restricted console for Administrator accounts only. Analysts and Viewers must use their dedicated portals.',
    submitLabel: 'Sign In to Admin Portal',
    googleLabel: 'Continue with Google (Admin)',
    placeholderLogin: 'admin.ops or admin@company.com',
    calloutIcon: 'shieldCheck',
    calloutText: 'Role verified on the server. Only Administrator accounts are permitted on this portal.',
    allowSelfRegister: false,
    capabilities: Object.freeze([
      Object.freeze({ kind: 'allow', text: 'Create & approve users, assign roles & unlock accounts' }),
      Object.freeze({ kind: 'allow', text: 'Data retention policies & SHA-256 backups' }),
      Object.freeze({ kind: 'allow', text: 'Full firewall, simulation & triage control' }),
    ]),
  }),
  analyst: Object.freeze({
    id: 'analyst',
    role: ROLES.ANALYST,
    hash: '#/analyst-login',
    path: '/analyst-login',
    label: 'Analyst',
    badge: 'ANALYST OPS',
    iconName: 'shield',
    cardTitle: 'Analyst Portal',
    cardDesc: 'Dedicated SOC triage, firewall & simulation access.',
    cardMeta: 'Sign in only · Provisioned by Admin',
    heading: 'SOC Analyst Login',
    subheading: 'Dedicated operations portal for Analyst credentials only. Admins and Viewers must use their own portals.',
    submitLabel: 'Sign In to Analyst Portal',
    googleLabel: 'Continue with Google (Analyst)',
    placeholderLogin: 'analyst.soc or analyst@company.com',
    calloutIcon: 'shield',
    calloutText: 'Separate Analyst credentials are created by an Administrator in Settings. User & backup controls remain Admin-only.',
    allowSelfRegister: false,
    capabilities: Object.freeze([
      Object.freeze({ kind: 'allow', text: 'Triage alerts, escalate incidents & manage firewall' }),
      Object.freeze({ kind: 'allow', text: 'Trigger traffic spikes & run Simulation Lab' }),
      Object.freeze({ kind: 'deny', text: 'No user approvals, retention, or backup access' }),
    ]),
  }),
  viewer: Object.freeze({
    id: 'viewer',
    role: ROLES.VIEWER,
    hash: '#/viewer-login',
    path: '/viewer-login',
    label: 'Viewer',
    badge: 'VIEWER ACCESS',
    iconName: 'eye',
    cardTitle: 'Viewer Portal',
    cardDesc: 'Read-only monitoring & network visibility.',
    cardMeta: 'Viewer login & new access requests',
    heading: 'Viewer Login',
    subheading: 'Dedicated read-only portal for Viewer accounts. Admins and Analysts must sign in through their own portals.',
    submitLabel: 'Sign In to Viewer Portal',
    googleLabel: 'Continue with Google (Viewer)',
    placeholderLogin: 'viewer.name or viewer@email.com',
    calloutIcon: 'eye',
    calloutText: 'New password accounts start as Viewer and remain pending until approved by an Administrator.',
    allowSelfRegister: true,
    capabilities: Object.freeze([
      Object.freeze({ kind: 'allow', text: 'Live traffic, speed test & report exports' }),
      Object.freeze({ kind: 'allow', text: 'Inspect alerts, topology & post comments' }),
      Object.freeze({ kind: 'deny', text: 'No firewall, simulation, or user edits' }),
    ]),
  }),
});

export const RBAC_MATRIX_ROWS = Object.freeze([
  Object.freeze({ label: 'Dedicated sign-in portal', admin: 'Admin', analyst: 'Analyst', viewer: 'Viewer', type: 'text' }),
  Object.freeze({ label: 'Live monitoring, Topology & Speed Test', admin: 'yes', analyst: 'yes', viewer: 'yes', type: 'perm' }),
  Object.freeze({ label: 'Traffic Playback, Reports & PCAP Export', admin: 'yes', analyst: 'yes', viewer: 'yes', type: 'perm' }),
  Object.freeze({ label: 'Post shared alert comments', admin: 'yes', analyst: 'yes', viewer: 'yes', type: 'perm' }),
  Object.freeze({ label: 'Triage alerts & escalate incidents', admin: 'yes', analyst: 'yes', viewer: 'no', type: 'perm' }),
  Object.freeze({ label: 'Trigger spikes & run Simulation Lab', admin: 'yes', analyst: 'yes', viewer: 'no', type: 'perm' }),
  Object.freeze({ label: 'Add, toggle & delete Firewall rules', admin: 'yes', analyst: 'yes', viewer: 'no', type: 'perm' }),
  Object.freeze({ label: 'Configure rules & Auto-Mitigation', admin: 'yes', analyst: 'yes', viewer: 'no', type: 'perm' }),
  Object.freeze({ label: 'Create/approve users, roles & all sessions', admin: 'yes', analyst: 'no', viewer: 'no', type: 'perm' }),
  Object.freeze({ label: 'Change retention policy & run backups', admin: 'yes', analyst: 'no', viewer: 'no', type: 'perm' }),
]);

export function normalizeRole(role) {
  if (role === ROLES.ADMIN || role === ROLES.ANALYST || role === ROLES.VIEWER) return role;
  return ROLES.VIEWER;
}

export function normalizePortal(portal) {
  const p = String(portal ?? '').trim().toLowerCase();
  return PORTAL_IDS.includes(p) ? p : null;
}

export function isValidPortal(portal) {
  return normalizePortal(portal) !== null;
}

export function getRoleMeta(role) {
  return ROLE_META[normalizeRole(role)] || ROLE_META.Viewer;
}

export function getPortalMeta(portal) {
  const clean = normalizePortal(portal);
  return clean ? PORTAL_META[clean] : null;
}

export function requiredPortalForRole(role) {
  return getRoleMeta(role).portalId;
}

export function isRoleAllowedOnPortal(role, portal) {
  const clean = normalizePortal(portal);
  if (!clean) return false;
  return requiredPortalForRole(role) === clean;
}

export function isAdminRole(role) {
  return normalizeRole(role) === ROLES.ADMIN;
}

export function isOpsRole(role) {
  const clean = normalizeRole(role);
  return clean === ROLES.ADMIN || clean === ROLES.ANALYST;
}

export function portalHashFor(portal) {
  const meta = getPortalMeta(portal);
  return meta ? meta.hash : '#/';
}

export function resolvePortalFromUrl(hash = '', pathname = '') {
  const h = String(hash || '').trim().toLowerCase();
  const p = String(pathname || '').trim().toLowerCase();
  for (const id of PORTAL_IDS) {
    const meta = PORTAL_META[id];
    if (h === meta.hash || h === `#${meta.id}-login` || p === meta.path) {
      return id;
    }
  }
  return 'choose';
}

export function formatPortalLabel(portal) {
  const meta = getPortalMeta(portal);
  return meta ? meta.label : '—';
}

export function getPortalMismatchError(role, attemptedPortal) {
  const expected = getPortalMeta(requiredPortalForRole(role));
  const attempted = getPortalMeta(attemptedPortal);
  if (!attempted) {
    return 'Please select a valid login portal (Admin, Analyst, or Viewer).';
  }
  return `${normalizeRole(role)} accounts cannot sign in on the ${attempted.label} Login page. Please use the ${expected.label} Login page.`;
}
