const ROLE_PERMISSIONS = {
  Admin: new Set([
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
  Analyst: new Set([
    'view_dashboard',
    'run_simulation',
    'import_csv',
    'manage_alerts',
    'manage_incidents',
    'configure_rules',
    'export_reports',
  ]),
  Viewer: new Set(['view_dashboard', 'export_reports']),
};

export function hasPermission(role, action) {
  return Boolean(ROLE_PERMISSIONS[role]?.has(action));
}

export function assertPermission(role, action) {
  if (!hasPermission(role, action)) {
    throw new Error(`Access denied: role "${role}" does not have permission "${action}".`);
  }
}

export function validatePasswordStrength(password) {
  if (!password || password.length < 10) {
    return { valid: false, reason: 'Password must be at least 10 characters long.' };
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    return { valid: false, reason: 'Password must include uppercase, lowercase, and numeric characters.' };
  }
  return { valid: true };
}

function bytesToHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function generateSaltHex(length = 16) {
  const buf = new Uint8Array(length);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function hashPasswordPbkdf2(password, saltHex) {
  const enc = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']
  );
  const saltBytes = hexToBytes(saltHex);
  const derivedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes.buffer, iterations: 60000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(derivedBits));
}

export async function verifyPasswordPbkdf2(password, saltHex, expectedHashHex) {
  const candidate = await hashPasswordPbkdf2(password, saltHex);
  if (candidate.length !== expectedHashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < candidate.length; i++) {
    diff |= candidate.charCodeAt(i) ^ expectedHashHex.charCodeAt(i);
  }
  return diff === 0;
}

export async function computeSha256Hex(payload) {
  const enc = new TextEncoder();
  const digest = await globalThis.crypto.subtle.digest('SHA-256', enc.encode(payload));
  return bytesToHex(new Uint8Array(digest));
}

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_DURATION_MS = 120_000;

export async function authenticateAccount(accounts, username, password, now = Date.now()) {
  const idx = accounts.findIndex((u) => u.username.toLowerCase() === String(username || '').trim().toLowerCase());
  if (idx === -1) {
    return { success: false, error: 'Invalid credentials.', updatedAccounts: accounts };
  }
  const user = { ...accounts[idx] };
  const nextAccounts = [...accounts];

  if (!user.approved) {
    return {
      success: false,
      error: 'Account is pending Admin approval and cannot access monitoring yet.',
      updatedAccounts: accounts,
    };
  }
  if (user.lockedUntil && user.lockedUntil > now) {
    const secs = Math.ceil((user.lockedUntil - now) / 1000);
    return {
      success: false,
      error: `Account temporarily locked due to repeated failed attempts. Try again in ${secs}s.`,
      updatedAccounts: accounts,
    };
  }

  const valid = await verifyPasswordPbkdf2(password, user.passwordSalt, user.passwordHash);
  if (!valid) {
    user.failedAttempts += 1;
    if (user.failedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
      user.lockedUntil = now + LOCKOUT_DURATION_MS;
    }
    nextAccounts[idx] = user;
    return {
      success: false,
      error:
        user.failedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS
          ? 'Too many failed logins. Account locked for 120 seconds.'
          : `Invalid credentials (${MAX_FAILED_LOGIN_ATTEMPTS - user.failedAttempts} attempts remaining).`,
      updatedAccounts: nextAccounts,
    };
  }

  user.failedAttempts = 0;
  user.lockedUntil = null;
  user.lastLoginAt = now;
  nextAccounts[idx] = user;
  return { success: true, account: user, updatedAccounts: nextAccounts };
}

export function createAuditEntry(actor, role, category, action, details) {
  return {
    id: `AUD-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: Date.now(),
    actor,
    role,
    category,
    action,
    details,
  };
}
