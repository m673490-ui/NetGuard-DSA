import { esc, googleBrandSvg, icon, netGuardLogoSvg } from '../dom.js';
import { store } from '../state.js';

let rafId = null;
let resizeCleanup = null;

export function cleanupLoginView() {
  if (rafId !== null) {
    cancelAnimationFrame(rafId);
    rafId = null;
  }
  if (resizeCleanup) {
    resizeCleanup();
    resizeCleanup = null;
  }
}

function evaluatePassword(pw) {
  const s = String(pw || '');
  const checks = {
    length: s.length >= 10,
    upper: /[A-Z]/.test(s),
    lower: /[a-z]/.test(s),
    number: /[0-9]/.test(s),
    special: /[^A-Za-z0-9]/.test(s),
  };
  let score = 0;
  if (checks.length) score += 1;
  if (checks.upper) score += 1;
  if (checks.lower) score += 1;
  if (checks.number) score += 1;
  if (checks.special) score += 1;

  let level = 0;
  let label = 'Enter a password';
  let tone = 'idle';
  if (s.length > 0) {
    if (score <= 2) {
      level = 1;
      label = 'Weak';
      tone = 'weak';
    } else if (score === 3) {
      level = 2;
      label = 'Fair';
      tone = 'fair';
    } else if (score === 4) {
      level = 3;
      label = 'Good';
      tone = 'good';
    } else {
      level = 4;
      label = s.length >= 14 ? 'Very strong' : 'Strong';
      tone = 'strong';
    }
  }
  return { checks, score, level, label, tone, allMet: score === 5 };
}

function renderPasswordChecklistMarkup(pw) {
  const ev = evaluatePassword(pw);
  const items = [
    { key: 'length', text: '10+ characters' },
    { key: 'upper', text: 'Uppercase letter' },
    { key: 'lower', text: 'Lowercase letter' },
    { key: 'number', text: 'Number (0–9)' },
    { key: 'special', text: 'Symbol (!@#$...)' },
  ];
  return `
    <div id="ng-pw-meter" class="pw-meter" data-tone="${ev.tone}" aria-live="polite">
      <div class="pw-meter-head">
        <span class="pw-meter-label">Password strength</span>
        <span id="ng-pw-strength-text" class="pw-meter-value tone-${ev.tone}">${esc(ev.label)}</span>
      </div>
      <div class="pw-bars" role="presentation">
        ${[1, 2, 3, 4]
          .map((n) => `<span class="pw-bar ${ev.level >= n ? `filled tone-${ev.tone}` : ''}" data-seg="${n}"></span>`)
          .join('')}
      </div>
      <ul class="pw-checklist">
        ${items
          .map((item) => {
            const ok = ev.checks[item.key];
            return `
              <li class="pw-check-item ${ok ? 'met' : ''}" data-check="${item.key}">
                <span class="pw-check-dot" aria-hidden="true">${ok ? icon('check', 'ng-icon ng-icon-xs') : ''}</span>
                <span>${esc(item.text)}</span>
              </li>`;
          })
          .join('')}
      </ul>
    </div>
  `;
}

function updatePasswordStrengthDom(root, pw) {
  const meter = root.querySelector('#ng-pw-meter');
  if (!meter) return;
  const ev = evaluatePassword(pw);
  meter.setAttribute('data-tone', ev.tone);

  const labelEl = root.querySelector('#ng-pw-strength-text');
  if (labelEl) {
    labelEl.textContent = ev.label;
    labelEl.className = `pw-meter-value tone-${ev.tone}`;
  }

  root.querySelectorAll('.pw-bar[data-seg]').forEach((seg) => {
    const n = Number(seg.getAttribute('data-seg'));
    seg.className = `pw-bar ${ev.level >= n ? `filled tone-${ev.tone}` : ''}`;
  });

  root.querySelectorAll('.pw-check-item[data-check]').forEach((li) => {
    const key = li.getAttribute('data-check');
    const ok = Boolean(key && ev.checks[key]);
    li.classList.toggle('met', ok);
    const dot = li.querySelector('.pw-check-dot');
    if (dot) dot.innerHTML = ok ? icon('check', 'ng-icon ng-icon-xs') : '';
  });
}

function updateConfirmMatchDom(root, pw, confirmPw) {
  const el = root.querySelector('#ng-pw-match-hint');
  if (!el) return;
  if (!confirmPw) {
    el.textContent = '';
    el.className = 'field-hint';
    return;
  }
  if (pw === confirmPw) {
    el.textContent = 'Passwords match';
    el.className = 'field-hint hint-ok';
  } else {
    el.textContent = 'Passwords do not match';
    el.className = 'field-hint hint-err';
  }
}

export function renderLoginView() {
  const isSetup = store.needsInitialAdmin;
  const portal = store.ui.loginPortal === 'admin' || store.ui.loginPortal === 'viewer' ? store.ui.loginPortal : 'choose';
  const mode =
    portal === 'admin'
      ? isSetup
        ? 'setup'
        : 'login'
      : isSetup
        ? 'setup'
        : store.ui.loginMode === 'register'
          ? 'register'
          : 'login';
  const err = store.ui.loginError;
  const notice = store.ui.loginNotice;
  const loading = Boolean(store.ui.loginLoading);
  const googleLoading = Boolean(store.ui.loginGoogleLoading);
  const busy = loading || googleLoading;
  const showPw = Boolean(store.ui.loginShowPw);
  const showConfirm = Boolean(store.ui.loginShowConfirmPw);
  const capsOn = Boolean(store.ui.loginCapsLock);
  const remember = Boolean(store.ui.loginRemember);
  const isDark = store.theme === 'dark';
  const themeLabel = isDark ? 'Light mode' : 'Dark mode';
  const themeIcon = isDark ? 'sun' : 'moon';

  const heading =
    portal === 'choose'
      ? 'Select Access Portal'
      : mode === 'setup'
        ? 'Initial Admin Setup'
        : portal === 'admin'
          ? 'Admin & Analyst Login'
          : mode === 'register'
            ? 'Request Viewer Account'
            : 'Viewer Login';

  const subheading =
    portal === 'choose'
      ? 'Sign in with a valid database-verified account to enter NetGuard. Choose the portal that matches your role.'
      : mode === 'setup'
        ? 'Create the first administrator account to secure this NetGuard workspace.'
        : portal === 'admin'
          ? 'Restricted portal for Administrator and Analyst accounts. Viewer accounts are blocked here.'
          : mode === 'register'
            ? 'New password accounts start as Viewer and remain pending until approved by an Administrator.'
            : 'Dedicated read-only portal for Viewer accounts. Admins and Analysts must use the Admin Login page.';

  const submitLabel = loading
    ? mode === 'login'
      ? 'Signing in...'
      : 'Creating account...'
    : mode === 'setup'
      ? 'Create Admin Account'
      : mode === 'register'
        ? 'Submit Viewer Request'
        : portal === 'admin'
          ? 'Sign In to Admin Portal'
          : 'Sign In to Viewer Portal';

  const submitIcon = mode === 'setup' ? 'shieldCheck' : mode === 'register' ? 'userPlus' : 'lock';
  const pwVal = store.ui.loginPassword || '';
  const confirmVal = store.ui.loginConfirmPassword || '';
  const matchClass = !confirmVal ? '' : pwVal === confirmVal ? 'hint-ok' : 'hint-err';
  const matchText = !confirmVal ? '' : pwVal === confirmVal ? 'Passwords match' : 'Passwords do not match';

  return `
    <div class="login-shell">
      <section class="login-hero" aria-label="NetGuard Platform Overview">
        <img
          src="/assets/login-hero.jpg"
          alt=""
          class="login-hero-img"
          decoding="async"
          loading="eager"
        />
        <div class="login-hero-scrim" aria-hidden="true"></div>
        <canvas id="ng-login-canvas" class="login-canvas" aria-hidden="true"></canvas>

        <div class="login-hero-top">
          <div class="brand-row">
            ${netGuardLogoSvg(32)}
            <span class="brand-name brand-name-light">NetGuard</span>
          </div>
          <button type="button" class="hero-theme-btn" data-action="toggle-theme" aria-label="${esc(themeLabel)}">
            ${icon(themeIcon, 'ng-icon ng-icon-sm')}
            <span>${esc(themeLabel)}</span>
          </button>
        </div>

        <div class="login-hero-body">
          <p class="login-eyebrow">Security Operations Console</p>
          <h1 class="login-hero-title">Intelligent Network Monitoring &amp; Threat Detection</h1>
          <p class="login-hero-desc">
            Inspect dual-stack IPv4/IPv6 flows, surface anomalies with layered Rule, Z-Score, and Isolation Forest engines,
            and coordinate incident response playbooks from any screen.
          </p>

          <div class="login-feature-grid">
            <div class="login-feature-card">
              <div class="login-feature-label">Detection Core</div>
              <div class="login-feature-val">Rules · Z-Score · ML</div>
            </div>
            <div class="login-feature-card">
              <div class="login-feature-label">Auth Security</div>
              <div class="login-feature-val sky">Scrypt · Lockout · RBAC</div>
            </div>
            <div class="login-feature-card">
              <div class="login-feature-label">Device Ready</div>
              <div class="login-feature-val cyan">Phone · Tablet · Desktop</div>
            </div>
          </div>
        </div>
      </section>

      <main class="login-panel">
        <div class="login-mobile-brand">
          <div class="brand-row">
            ${netGuardLogoSvg(28)}
            <span class="brand-name">NetGuard</span>
          </div>
          <button type="button" class="btn btn-sm btn-touch" data-action="toggle-theme" aria-label="${esc(themeLabel)}">
            ${icon(themeIcon, 'ng-icon ng-icon-sm')}
            <span>${isDark ? 'Light' : 'Dark'}</span>
          </button>
        </div>

        <div class="login-card ${portal === 'admin' ? 'portal-theme-admin' : portal === 'viewer' ? 'portal-theme-viewer' : ''}">
          ${
            portal !== 'choose'
              ? `
            <div class="portal-back-row">
              <button type="button" class="portal-back-btn" data-action="open-portal" data-portal="choose" ${busy ? 'disabled' : ''}>
                ${icon('chevronLeft', 'ng-icon ng-icon-xs')}
                <span>All Portals</span>
              </button>
              <span class="portal-badge ${portal === 'admin' ? 'portal-badge-admin' : 'portal-badge-viewer'}">
                ${icon(portal === 'admin' ? 'shieldCheck' : 'eye', 'ng-icon ng-icon-xs')}
                <span>${portal === 'admin' ? 'ADMIN & ANALYST' : 'VIEWER ACCESS'}</span>
              </span>
            </div>`
              : ''
          }

          <div class="login-card-head">
            <h2>${esc(heading)}</h2>
            <p>${esc(subheading)}</p>
          </div>

          ${
            portal === 'choose'
              ? `
            ${err ? `<div class="alert-error" role="alert">${esc(err)}</div>` : ''}
            ${notice ? `<div class="alert-success" role="status">${esc(notice)}</div>` : ''}
            <div class="portal-list" role="navigation" aria-label="Login portals">
              <button type="button" class="portal-card portal-card-admin" data-action="open-portal" data-portal="admin">
                <span class="portal-icon portal-icon-admin" aria-hidden="true">
                  ${icon('shieldCheck', 'ng-icon')}
                </span>
                <span class="portal-card-body">
                  <span class="portal-card-title">Admin &amp; Analyst Portal</span>
                  <span class="portal-card-desc">Full SOC operations &amp; administrative control.</span>
                  <span class="portal-cap-list">
                    <span class="portal-cap allow">${icon('check', 'ng-icon ng-icon-xs')}Firewall, IP blocking &amp; rules</span>
                    <span class="portal-cap allow">${icon('check', 'ng-icon ng-icon-xs')}Approve users &amp; run backups</span>
                    <span class="portal-cap allow">${icon('check', 'ng-icon ng-icon-xs')}Run traffic simulations &amp; spikes</span>
                  </span>
                  <span class="portal-card-meta">Sign in only · Admin &amp; Analyst accounts</span>
                </span>
                <span class="portal-card-arrow" aria-hidden="true">${icon('chevronRight', 'ng-icon ng-icon-sm')}</span>
              </button>

              <button type="button" class="portal-card portal-card-viewer" data-action="open-portal" data-portal="viewer">
                <span class="portal-icon portal-icon-viewer" aria-hidden="true">
                  ${icon('eye', 'ng-icon')}
                </span>
                <span class="portal-card-body">
                  <span class="portal-card-title">Viewer Portal</span>
                  <span class="portal-card-desc">Read-only monitoring &amp; network visibility.</span>
                  <span class="portal-cap-list">
                    <span class="portal-cap allow-viewer">${icon('check', 'ng-icon ng-icon-xs')}Live traffic, speed test &amp; reports</span>
                    <span class="portal-cap allow-viewer">${icon('check', 'ng-icon ng-icon-xs')}Inspect alerts, topology &amp; comment</span>
                    <span class="portal-cap deny">${icon('lock', 'ng-icon ng-icon-xs')}No firewall, simulation, or user edits</span>
                  </span>
                  <span class="portal-card-meta">Viewer login &amp; new access requests</span>
                </span>
                <span class="portal-card-arrow" aria-hidden="true">${icon('chevronRight', 'ng-icon ng-icon-sm')}</span>
              </button>
            </div>

            <div class="login-gate-banner" role="note">
              ${icon('lock', 'ng-icon ng-icon-sm')}
              <span>Valid database-verified login required. Guest access and bypass modes are disabled.</span>
            </div>`
              : `
            ${
              isSetup
                ? `
              <div class="setup-callout" role="note">
                ${icon('info', 'ng-icon ng-icon-sm')}
                <span>First-time setup: the first registered account automatically receives <strong>Admin</strong> access.</span>
              </div>`
                : portal === 'viewer'
                  ? `
              <div class="seg-tabs login-tabs" role="tablist" aria-label="Viewer authentication mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected="${mode === 'login'}"
                  class="seg-tab ${mode === 'login' ? 'active' : ''}"
                  data-action="switch-login-mode"
                  data-mode="login"
                  ${busy ? 'disabled' : ''}
                >Sign In</button>
                <button
                  type="button"
                  role="tab"
                  aria-selected="${mode === 'register'}"
                  class="seg-tab ${mode === 'register' ? 'active' : ''}"
                  data-action="switch-login-mode"
                  data-mode="register"
                  ${busy ? 'disabled' : ''}
                >Request Account</button>
              </div>`
                  : `
              <div class="setup-callout" role="note">
                ${icon('shield', 'ng-icon ng-icon-sm')}
                <span>Role verified on the server. Viewer accounts are automatically rejected on this portal.</span>
              </div>`
            }

            ${err ? `<div class="alert-error" role="alert">${esc(err)}</div>` : ''}
            ${notice ? `<div class="alert-success" role="status">${esc(notice)}</div>` : ''}

            <button type="button" class="btn-google" data-action="google-signin" ${busy ? 'disabled' : ''}>
              ${googleLoading ? '<span class="login-spinner" aria-hidden="true"></span>' : googleBrandSvg(18)}
              <span>${googleLoading ? 'Connecting to Google...' : `Continue with Google (${portal === 'admin' ? 'Admin' : 'Viewer'})`}</span>
            </button>

            <div class="auth-divider" role="separator">
              <span>or continue with ${mode === 'login' ? 'username or email' : 'viewer account details'}</span>
            </div>

            <form id="ng-login-form" class="login-form" novalidate>
              <div class="field">
                <label class="field-label" for="ng-login-username">
                  ${mode === 'login' ? 'Username or Email' : 'Username'}
                </label>
                <div class="input-icon-wrap">
                  <span class="input-icon">${icon('user', 'ng-icon ng-icon-sm')}</span>
                  <input
                    id="ng-login-username"
                    class="input input-lg"
                    type="text"
                    name="username"
                    required
                    autocapitalize="none"
                    autocorrect="off"
                    spellcheck="false"
                    autocomplete="username"
                    placeholder="${portal === 'admin' ? 'admin.ops or admin@company.com' : mode === 'login' ? 'viewer.name or viewer@email.com' : 'e.g. alex.chen'}"
                    value="${esc(store.ui.loginUsername || '')}"
                    ${busy ? 'disabled' : ''}
                  />
                </div>
              </div>

              ${
                mode !== 'login'
                  ? `
                <div class="field">
                  <label class="field-label" for="ng-login-email">Email Address</label>
                  <div class="input-icon-wrap">
                    <span class="input-icon">${icon('mail', 'ng-icon ng-icon-sm')}</span>
                    <input
                      id="ng-login-email"
                      class="input input-lg"
                      type="email"
                      name="email"
                      required
                      autocapitalize="none"
                      autocomplete="email"
                      placeholder="alex@company.com"
                      value="${esc(store.ui.loginEmail || '')}"
                      ${busy ? 'disabled' : ''}
                    />
                  </div>
                </div>`
                  : ''
              }

              <div class="field">
                <label class="field-label" for="ng-login-password">Password</label>
                <div class="input-icon-wrap input-pw-wrap">
                  <span class="input-icon">${icon('lock', 'ng-icon ng-icon-sm')}</span>
                  <input
                    id="ng-login-password"
                    class="input input-lg"
                    type="${showPw ? 'text' : 'password'}"
                    name="password"
                    required
                    autocomplete="${mode === 'login' ? 'current-password' : 'new-password'}"
                    placeholder="${mode === 'login' ? 'Enter your password' : 'Create a strong password'}"
                    value="${esc(pwVal)}"
                    ${busy ? 'disabled' : ''}
                  />
                  <button
                    type="button"
                    class="input-pw-toggle"
                    data-action="toggle-pw"
                    aria-label="${showPw ? 'Hide password' : 'Show password'}"
                    aria-pressed="${showPw}"
                    ${busy ? 'disabled' : ''}
                  >
                    ${icon(showPw ? 'eyeOff' : 'eye', 'ng-icon')}
                  </button>
                </div>
                <div id="ng-caps-warning" class="caps-warning ${capsOn ? '' : 'hidden'}" role="status">
                  ${icon('alert', 'ng-icon ng-icon-xs')}
                  <span>Caps Lock is on</span>
                </div>
                ${mode !== 'login' ? renderPasswordChecklistMarkup(pwVal) : ''}
              </div>

              ${
                mode !== 'login'
                  ? `
                <div class="field">
                  <label class="field-label" for="ng-login-confirm">Confirm Password</label>
                  <div class="input-icon-wrap input-pw-wrap">
                    <span class="input-icon">${icon('shieldCheck', 'ng-icon ng-icon-sm')}</span>
                    <input
                      id="ng-login-confirm"
                      class="input input-lg"
                      type="${showConfirm ? 'text' : 'password'}"
                      name="confirmPassword"
                      required
                      autocomplete="new-password"
                      placeholder="Re-enter your password"
                      value="${esc(confirmVal)}"
                      ${busy ? 'disabled' : ''}
                    />
                    <button
                      type="button"
                      class="input-pw-toggle"
                      data-action="toggle-confirm-pw"
                      aria-label="${showConfirm ? 'Hide confirmation password' : 'Show confirmation password'}"
                      aria-pressed="${showConfirm}"
                      ${busy ? 'disabled' : ''}
                    >
                      ${icon(showConfirm ? 'eyeOff' : 'eye', 'ng-icon')}
                    </button>
                  </div>
                  <span id="ng-pw-match-hint" class="field-hint ${matchClass}" aria-live="polite">${esc(matchText)}</span>
                </div>`
                  : `
                <div class="login-meta-row">
                  <label class="checkbox-row remember-row">
                    <input id="ng-login-remember" type="checkbox" ${remember ? 'checked' : ''} ${busy ? 'disabled' : ''} />
                    <span>Keep me signed in (7 days)</span>
                  </label>
                  <span class="text-xs text-faint">5-try lockout</span>
                </div>`
              }

              <button type="submit" class="btn btn-primary btn-lg login-submit ${portal === 'viewer' ? 'btn-viewer-submit' : ''}" ${busy ? 'disabled' : ''}>
                ${loading ? '<span class="login-spinner login-spinner-light" aria-hidden="true"></span>' : icon(submitIcon, 'ng-icon')}
                <span>${esc(submitLabel)}</span>
              </button>
            </form>

            <div class="portal-switch-row">
              <span>${portal === 'admin' ? 'Have a Viewer account?' : 'Administrator or Analyst?'}</span>
              <button
                type="button"
                class="portal-switch-link"
                data-action="open-portal"
                data-portal="${portal === 'admin' ? 'viewer' : 'admin'}"
                ${busy ? 'disabled' : ''}
              >
                ${portal === 'admin' ? 'Go to Viewer Login' : 'Go to Admin Login'}
              </button>
            </div>`
          }

          <p class="login-device-note">
            Passwords are encrypted with salted scrypt hashing and verified against Cloud SQL PostgreSQL.
          </p>
        </div>
      </main>
    </div>
  `;
}

export function bindLoginView(root) {
  cleanupLoginView();

  root.querySelectorAll('[data-action="toggle-theme"]').forEach((btn) => {
    btn.addEventListener('click', () => store.toggleTheme());
  });

  const pwBtn = root.querySelector('[data-action="toggle-pw"]');
  if (pwBtn) {
    pwBtn.addEventListener('click', () => {
      store.ui.loginShowPw = !store.ui.loginShowPw;
      store.notify();
    });
  }

  const confirmBtn = root.querySelector('[data-action="toggle-confirm-pw"]');
  if (confirmBtn) {
    confirmBtn.addEventListener('click', () => {
      store.ui.loginShowConfirmPw = !store.ui.loginShowConfirmPw;
      store.notify();
    });
  }

  root.querySelectorAll('[data-action="switch-login-mode"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.getAttribute('data-mode') || 'login';
      if (store.ui.loginMode === next) return;
      store.ui.loginMode = next;
      store.ui.loginError = null;
      store.ui.loginNotice = null;
      store.ui.loginConfirmPassword = '';
      store.notify();
    });
  });

  root.querySelectorAll('[data-action="open-portal"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-portal') || 'choose';
      store.setLoginPortal(target);
    });
  });

  const googleBtn = root.querySelector('[data-action="google-signin"]');
  if (googleBtn) {
    googleBtn.addEventListener('click', async () => {
      const portal = store.ui.loginPortal;
      store.ui.loginError = null;
      store.ui.loginNotice = null;
      store.ui.loginGoogleLoading = true;
      store.notify();
      try {
        const res = await store.signInWithGoogleSql(portal);
        if (!res.ok) store.ui.loginError = res.error ?? 'Google sign-in failed.';
      } finally {
        store.ui.loginGoogleLoading = false;
        store.notify();
      }
    });
  }

  const bindField = (id, key, onChange) => {
    const el = root.querySelector(`#${id}`);
    if (!el) return null;
    el.addEventListener('input', () => {
      store.ui[key] = el.value;
      if (onChange) onChange(el.value);
    });
    return el;
  };

  bindField('ng-login-username', 'loginUsername');
  bindField('ng-login-email', 'loginEmail');

  const pwEl = bindField('ng-login-password', 'loginPassword', (val) => {
    updatePasswordStrengthDom(root, val);
    updateConfirmMatchDom(root, val, store.ui.loginConfirmPassword || '');
  });
  const confirmEl = bindField('ng-login-confirm', 'loginConfirmPassword', (val) => {
    updateConfirmMatchDom(root, store.ui.loginPassword || '', val);
  });

  const capsEl = root.querySelector('#ng-caps-warning');
  const syncCapsLock = (event) => {
    if (typeof event.getModifierState !== 'function') return;
    const isOn = event.getModifierState('CapsLock');
    store.ui.loginCapsLock = isOn;
    if (capsEl) capsEl.classList.toggle('hidden', !isOn);
  };
  [pwEl, confirmEl].forEach((el) => {
    if (!el) return;
    el.addEventListener('keydown', syncCapsLock);
    el.addEventListener('keyup', syncCapsLock);
    el.addEventListener('blur', () => {
      if (store.ui.loginCapsLock) {
        store.ui.loginCapsLock = false;
        if (capsEl) capsEl.classList.add('hidden');
      }
    });
  });

  const rememberEl = root.querySelector('#ng-login-remember');
  if (rememberEl) {
    rememberEl.addEventListener('change', () => {
      store.ui.loginRemember = Boolean(rememberEl.checked);
    });
  }

  const form = root.querySelector('#ng-login-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const mode = store.needsInitialAdmin ? 'setup' : store.ui.loginMode === 'register' ? 'register' : 'login';
      const username = (store.ui.loginUsername || '').trim();
      const email = (store.ui.loginEmail || '').trim();
      const password = store.ui.loginPassword || '';
      const confirmPassword = store.ui.loginConfirmPassword || '';
      const remember = Boolean(store.ui.loginRemember);

      store.ui.loginError = null;
      store.ui.loginNotice = null;

      if (!username) {
        store.ui.loginError = mode === 'login' ? 'Please enter your username or email.' : 'Please choose a username.';
        store.notify();
        return;
      }

      if (mode !== 'login') {
        if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
          store.ui.loginError = 'Username must be 3–32 characters (letters, numbers, dots, underscores, or hyphens).';
          store.notify();
          return;
        }
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          store.ui.loginError = 'Please enter a valid email address.';
          store.notify();
          return;
        }
        const pwCheck = evaluatePassword(password);
        if (!pwCheck.allMet) {
          store.ui.loginError = 'Password must be 10+ characters with uppercase, lowercase, number, and special symbol.';
          store.notify();
          return;
        }
        if (password !== confirmPassword) {
          store.ui.loginError = 'Passwords do not match. Please re-enter carefully.';
          store.notify();
          return;
        }
      } else if (!password) {
        store.ui.loginError = 'Please enter your password.';
        store.notify();
        return;
      }

      store.ui.loginLoading = true;
      store.notify();

      const portal = store.ui.loginPortal === 'admin' || store.ui.loginPortal === 'viewer' ? store.ui.loginPortal : 'choose';
      try {
        if (mode === 'setup') {
          const res = await store.createInitialAdmin(username, username, email, password);
          if (!res.ok) store.ui.loginError = res.error ?? 'Failed to initialize admin account.';
          else {
            store.ui.loginPassword = '';
            store.ui.loginConfirmPassword = '';
          }
        } else if (mode === 'register') {
          const res = await store.registerUser(username, username, email, password, false, 'viewer');
          if (!res.ok) store.ui.loginError = res.error ?? 'Registration failed.';
          else {
            store.ui.loginNotice = res.message || 'Account created. An Admin must approve it before sign-in.';
            store.ui.loginMode = 'login';
            store.ui.loginPassword = '';
            store.ui.loginConfirmPassword = '';
          }
        } else {
          const res = await store.login(username, password, remember, portal);
          if (!res.ok) store.ui.loginError = res.error ?? 'Invalid credentials.';
          else store.ui.loginPassword = '';
        }
      } finally {
        store.ui.loginLoading = false;
        store.notify();
      }
    });
  }

  // Subtle geometric network mesh layered over the architectural hero photo
  const canvas = root.querySelector('#ng-login-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const resize = () => {
    const parent = canvas.parentElement;
    if (!parent) return;
    canvas.width = parent.clientWidth;
    canvas.height = parent.clientHeight;
  };
  resize();
  window.addEventListener('resize', resize);
  resizeCleanup = () => window.removeEventListener('resize', resize);

  const nodes = Array.from({ length: 22 }, (_, i) => ({
    x: ((i * 73) % 100) / 100,
    y: ((i * 41 + 17) % 100) / 100,
    vx: ((i % 5) - 2) * 0.00014,
    vy: (((i * 3) % 5) - 2) * 0.00011,
  }));

  const draw = () => {
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.16)';
    ctx.lineWidth = 1;

    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      if (!prefersReduced) {
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < 0.05 || a.x > 0.95) a.vx *= -1;
        if (a.y < 0.05 || a.y > 0.95) a.vy *= -1;
      }
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        const dx = (a.x - b.x) * w;
        const dy = (a.y - b.y) * h;
        if (dx * dx + dy * dy < 160 * 160) {
          ctx.beginPath();
          ctx.moveTo(a.x * w, a.y * h);
          ctx.lineTo(b.x * w, b.y * h);
          ctx.stroke();
        }
      }
    }

    for (const n of nodes) {
      ctx.beginPath();
      ctx.arc(n.x * w, n.y * h, 2, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(125, 211, 252, 0.55)';
      ctx.fill();
    }

    if (!prefersReduced) {
      rafId = requestAnimationFrame(draw);
    }
  };
  draw();
}
