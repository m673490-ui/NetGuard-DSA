import crypto from 'node:crypto';
import { and, desc, eq, gt, isNull, sql } from 'drizzle-orm';
import {
  ROLES,
  getPortalMismatchError,
  isRoleAllowedOnPortal,
  normalizePortal,
  normalizeRole,
  requiredPortalForRole,
} from '../../js/core/roles.js';
import { db } from './index.js';
import { authAuditLogs, loginSessions, users } from './schema.js';

export { normalizePortal, requiredPortalForRole };

export const MAX_FAILED_ATTEMPTS = 5;
export const LOCKOUT_MS = 120_000;
export const DEFAULT_SESSION_TTL_MS = 24 * 60 * 60 * 1000;
export const EXTENDED_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function sanitizeUser(row) {
  const role = row.role === 'Admin' || row.role === 'Analyst' ? row.role : 'Viewer';
  return {
    id: row.id,
    uid: row.uid,
    username: row.username,
    displayName: row.displayName,
    email: row.email,
    role,
    portal: requiredPortalForRole(role),
    provider: row.provider,
    approved: row.approved,
    failedAttempts: row.failedAttempts,
    lockedUntil: row.lockedUntil ? row.lockedUntil.toISOString() : null,
    avatarUrl: row.avatarUrl ?? null,
    lastLoginAt: row.lastLoginAt ? row.lastLoginAt.toISOString() : null,
    lastLoginDevice: row.lastLoginDevice ?? null,
    lastLoginPortal: row.lastLoginPortal ?? null,
    createdAt: row.createdAt.toISOString(),
  };
}

export function hashTokenSha256(rawToken) {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function generateOpaqueToken() {
  return crypto.randomBytes(32).toString('base64url');
}

export function hashPasswordScrypt(password, saltHex) {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, derived) => {
      if (err) reject(err);
      else resolve({ salt, hash: derived.toString('hex') });
    });
  });
}

export async function verifyPasswordScrypt(password, salt, expectedHex) {
  const { hash } = await hashPasswordScrypt(password, salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function validatePasswordStrengthServer(password) {
  if (typeof password !== 'string' || password.length < 10) {
    return { valid: false, reason: 'Password must be at least 10 characters long.' };
  }
  if (!/[A-Z]/.test(password)) return { valid: false, reason: 'Password must include an uppercase letter.' };
  if (!/[a-z]/.test(password)) return { valid: false, reason: 'Password must include a lowercase letter.' };
  if (!/[0-9]/.test(password)) return { valid: false, reason: 'Password must include a number.' };
  if (!/[^A-Za-z0-9]/.test(password)) return { valid: false, reason: 'Password must include a special character.' };
  return { valid: true };
}

export function summarizeDevice(userAgent) {
  const ua = String(userAgent ?? '').toLowerCase();
  let os = 'Desktop';
  if (/iphone/.test(ua)) os = 'iPhone';
  else if (/ipad/.test(ua)) os = 'iPad';
  else if (/android/.test(ua)) os = /mobile/.test(ua) ? 'Android Phone' : 'Android Tablet';
  else if (/mac os|macintosh/.test(ua)) os = 'macOS';
  else if (/windows/.test(ua)) os = 'Windows';
  else if (/linux/.test(ua)) os = 'Linux';

  let browser = 'Browser';
  if (/edg\//.test(ua)) browser = 'Edge';
  else if (/chrome\//.test(ua) && !/edg\//.test(ua)) browser = 'Chrome';
  else if (/safari\//.test(ua) && !/chrome\//.test(ua)) browser = 'Safari';
  else if (/firefox\//.test(ua)) browser = 'Firefox';

  return `${browser} · ${os}`;
}

async function logAuthEvent({ userId = null, actor, eventType, portal = null, deviceInfo = null, ipAddress = null, details = null }) {
  try {
    await db.insert(authAuditLogs).values({
      userId,
      actor,
      eventType,
      portal: normalizePortal(portal),
      deviceInfo,
      ipAddress,
      details,
    });
  } catch (err) {
    console.error('Failed to record auth audit event:', err);
  }
}

export async function getBootstrapStatus() {
  try {
    const [{ total }] = await db.select({ total: sql`count(*)::int` }).from(users);
    const [{ adminCount }] = await db
      .select({ adminCount: sql`count(*)::int` })
      .from(users)
      .where(eq(users.role, 'Admin'));
    return {
      hasUsers: Number(total) > 0,
      needsInitialAdmin: Number(adminCount) === 0,
    };
  } catch (error) {
    console.error('Database bootstrap status query failed:', error);
    throw new Error('Unable to check account status right now.', { cause: error });
  }
}

export async function upsertGoogleUser({ uid, email: rawEmail, displayName: rawDisplay, avatarUrl, portal, deviceLabel, ipAddress }) {
  const email = String(rawEmail || '').trim().toLowerCase();
  if (!email) {
    return { ok: false, status: 400, error: 'Google account email is required.' };
  }
  const cleanPortal = normalizePortal(portal);
  if (!cleanPortal) {
    return { ok: false, status: 400, error: 'Please select a valid login portal (Admin, Analyst, or Viewer).' };
  }

  const baseUsername = email.split('@')[0].replace(/[^a-z0-9._-]/g, '').slice(0, 28) || 'user';
  const displayName = String(rawDisplay ?? '').trim() || baseUsername;

  try {
    const existingByUid = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    const existingByEmail = existingByUid.length
      ? existingByUid
      : await db.select().from(users).where(eq(users.email, email)).limit(1);

    const now = new Date();
    if (existingByEmail.length > 0) {
      const target = existingByEmail[0];
      if (!isRoleAllowedOnPortal(target.role, cleanPortal)) {
        await logAuthEvent({
          userId: target.id,
          actor: target.username,
          eventType: 'portal_mismatch',
          portal: cleanPortal,
          deviceInfo: deviceLabel,
          ipAddress,
          details: `Blocked Google sign-in on ${cleanPortal} portal for ${target.role} account.`,
        });
        return {
          ok: false,
          status: 403,
          error: getPortalMismatchError(target.role, cleanPortal),
        };
      }
      if (!target.approved) {
        return { ok: false, status: 403, error: 'Your account is pending Administrator approval.' };
      }

      const [updated] = await db
        .update(users)
        .set({
          uid,
          email,
          displayName: target.displayName || displayName,
          avatarUrl: avatarUrl ?? target.avatarUrl,
          lastLoginAt: now,
          lastLoginDevice: deviceLabel,
          lastLoginPortal: cleanPortal,
          updatedAt: now,
        })
        .where(eq(users.id, target.id))
        .returning();

      await logAuthEvent({
        userId: updated.id,
        actor: updated.username,
        eventType: 'google_signin',
        portal: cleanPortal,
        deviceInfo: deviceLabel,
        ipAddress,
        details: `Signed in with Google account via ${cleanPortal} portal.`,
      });
      return { ok: true, user: sanitizeUser(updated) };
    }

    const [{ adminCount }] = await db
      .select({ adminCount: sql`count(*)::int` })
      .from(users)
      .where(eq(users.role, 'Admin'));

    const isFirstAdmin = Number(adminCount) === 0;
    if (!isFirstAdmin && cleanPortal !== 'viewer') {
      await logAuthEvent({
        actor: baseUsername,
        eventType: 'portal_mismatch',
        portal: cleanPortal,
        deviceInfo: deviceLabel,
        ipAddress,
        details: `Blocked unregistered Google account from creating access on the ${cleanPortal} portal.`,
      });
      return {
        ok: false,
        status: 403,
        error:
          cleanPortal === 'analyst'
            ? 'Analyst accounts must be provisioned by an Administrator. Use the Viewer Login page to request new access.'
            : 'New accounts can only be created through the Viewer Login page. Admin access must be granted by an existing Administrator.',
      };
    }

    let candidateUsername = baseUsername;
    const clash = await db.select({ id: users.id }).from(users).where(eq(users.username, candidateUsername)).limit(1);
    if (clash.length > 0) {
      candidateUsername = `${baseUsername}.${crypto.randomInt(100, 999)}`;
    }

    const assignedPortal = isFirstAdmin ? 'admin' : 'viewer';
    const [created] = await db
      .insert(users)
      .values({
        uid,
        username: candidateUsername,
        displayName,
        email,
        role: isFirstAdmin ? 'Admin' : 'Viewer',
        provider: 'google',
        approved: true,
        avatarUrl: avatarUrl ?? null,
        lastLoginAt: now,
        lastLoginDevice: deviceLabel,
        lastLoginPortal: assignedPortal,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          avatarUrl: avatarUrl ?? null,
          lastLoginAt: now,
          lastLoginDevice: deviceLabel,
          lastLoginPortal: assignedPortal,
          updatedAt: now,
        },
      })
      .returning();

    await logAuthEvent({
      userId: created.id,
      actor: created.username,
      eventType: isFirstAdmin ? 'initial_admin' : 'google_signin',
      portal: assignedPortal,
      deviceInfo: deviceLabel,
      ipAddress,
      details: isFirstAdmin
        ? 'Created initial administrator via Google Sign-In.'
        : 'Created Viewer account via Google Sign-In.',
    });
    return { ok: true, user: sanitizeUser(created) };
  } catch (error) {
    console.error('Database Google user upsert failed:', error);
    throw new Error('Failed to sync account with the database.', { cause: error });
  }
}

export async function createPasswordUser({ username, displayName, email, password, portal = 'viewer', deviceLabel, ipAddress }) {
  const cleanUser = String(username || '').trim().toLowerCase();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanDisplay = String(displayName ?? '').trim() || cleanUser;
  const cleanPortal = normalizePortal(portal) ?? 'viewer';

  if (!/^[a-z0-9._-]{3,32}$/.test(cleanUser)) {
    return {
      ok: false,
      status: 400,
      error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
    };
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return { ok: false, status: 400, error: 'Please enter a valid email address.' };
  }
  const pwCheck = validatePasswordStrengthServer(password);
  if (!pwCheck.valid) {
    return { ok: false, status: 400, error: pwCheck.reason ?? 'Password does not meet requirements.' };
  }

  try {
    const [{ adminCount }] = await db
      .select({ adminCount: sql`count(*)::int` })
      .from(users)
      .where(eq(users.role, 'Admin'));

    const isInitialAdmin = Number(adminCount) === 0;
    if (!isInitialAdmin && cleanPortal !== 'viewer') {
      return {
        ok: false,
        status: 403,
        error:
          cleanPortal === 'analyst'
            ? 'Analyst credentials are provisioned by an Administrator in Settings.'
            : 'Self-registration is only available on the Viewer Login page. Administrator accounts are managed by an existing Admin.',
      };
    }

    const existing = await db
      .select({ id: users.id, username: users.username, email: users.email })
      .from(users)
      .where(sql`${users.username} = ${cleanUser} OR ${users.email} = ${cleanEmail}`)
      .limit(1);

    if (existing.length > 0) {
      return { ok: false, status: 409, error: 'An account with that username or email already exists.' };
    }

    const { salt, hash } = await hashPasswordScrypt(password);
    const now = new Date();
    const assignedPortal = isInitialAdmin ? 'admin' : 'viewer';

    const [created] = await db
      .insert(users)
      .values({
        uid: `local:${crypto.randomUUID()}`,
        username: cleanUser,
        displayName: cleanDisplay,
        email: cleanEmail,
        role: isInitialAdmin ? 'Admin' : 'Viewer',
        provider: 'password',
        approved: isInitialAdmin,
        passwordSalt: salt,
        passwordHash: hash,
        lastLoginAt: isInitialAdmin ? now : null,
        lastLoginDevice: isInitialAdmin ? deviceLabel : null,
        lastLoginPortal: isInitialAdmin ? assignedPortal : null,
      })
      .returning();

    await logAuthEvent({
      userId: created.id,
      actor: created.username,
      eventType: isInitialAdmin ? 'initial_admin' : 'register',
      portal: assignedPortal,
      deviceInfo: deviceLabel,
      ipAddress,
      details: isInitialAdmin
        ? 'Initial administrator account registered.'
        : 'New Viewer account registered and awaiting Admin approval.',
    });

    return { ok: true, user: sanitizeUser(created), isInitialAdmin };
  } catch (error) {
    console.error('Database password user registration failed:', error);
    throw new Error('Failed to save account in the database.', { cause: error });
  }
}

export async function createStaffUserByAdmin({
  username,
  displayName,
  email,
  password,
  role = ROLES.ANALYST,
  adminActor,
  deviceLabel,
  ipAddress,
}) {
  const cleanUser = String(username || '').trim().toLowerCase();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanDisplay = String(displayName ?? '').trim() || cleanUser;
  const cleanRole = normalizeRole(role);

  if (!/^[a-z0-9._-]{3,32}$/.test(cleanUser)) {
    return {
      ok: false,
      status: 400,
      error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
    };
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return { ok: false, status: 400, error: 'Please enter a valid email address.' };
  }
  const pwCheck = validatePasswordStrengthServer(password);
  if (!pwCheck.valid) {
    return { ok: false, status: 400, error: pwCheck.reason ?? 'Password does not meet requirements.' };
  }

  try {
    const existing = await db
      .select({ id: users.id })
      .from(users)
      .where(sql`${users.username} = ${cleanUser} OR ${users.email} = ${cleanEmail}`)
      .limit(1);

    if (existing.length > 0) {
      return { ok: false, status: 409, error: 'An account with that username or email already exists.' };
    }

    const { salt, hash } = await hashPasswordScrypt(password);
    const assignedPortal = requiredPortalForRole(cleanRole);

    const [created] = await db
      .insert(users)
      .values({
        uid: `local:${crypto.randomUUID()}`,
        username: cleanUser,
        displayName: cleanDisplay,
        email: cleanEmail,
        role: cleanRole,
        provider: 'password',
        approved: true,
        passwordSalt: salt,
        passwordHash: hash,
      })
      .returning();

    await logAuthEvent({
      userId: created.id,
      actor: adminActor || 'admin',
      eventType: 'staff_created',
      portal: assignedPortal,
      deviceInfo: deviceLabel,
      ipAddress,
      details: `Provisioned approved ${cleanRole} account "${created.username}" for the ${assignedPortal} portal.`,
    });

    return { ok: true, user: sanitizeUser(created) };
  } catch (error) {
    console.error('Database staff user creation failed:', error);
    throw new Error('Failed to create account in the database.', { cause: error });
  }
}

export async function createSessionForUser(userId, deviceLabel, userAgent, remember = false, portal = 'viewer') {
  const rawToken = generateOpaqueToken();
  const tokenHash = hashTokenSha256(rawToken);
  const ttl = remember ? EXTENDED_SESSION_TTL_MS : DEFAULT_SESSION_TTL_MS;
  const expiresAt = new Date(Date.now() + ttl);
  const cleanPortal = normalizePortal(portal) ?? 'viewer';

  try {
    await db.insert(loginSessions).values({
      userId,
      tokenHash,
      deviceLabel,
      userAgent: String(userAgent ?? '').slice(0, 300),
      portal: cleanPortal,
      expiresAt,
    });
    return { token: rawToken, expiresAt: expiresAt.toISOString(), portal: cleanPortal };
  } catch (error) {
    console.error('Database session insert failed:', error);
    throw new Error('Failed to create sign-in session.', { cause: error });
  }
}

export async function authenticatePasswordUser({ identifier, password, remember, portal, deviceLabel, userAgent, ipAddress }) {
  const cleanId = String(identifier || '').trim().toLowerCase();
  const cleanPortal = normalizePortal(portal);
  if (!cleanPortal) {
    return { ok: false, status: 400, error: 'Please select a valid login portal (Admin, Analyst, or Viewer).' };
  }
  if (!cleanId || !password) {
    return { ok: false, status: 400, error: 'Username/email and password are required.' };
  }

  try {
    const matched = await db
      .select()
      .from(users)
      .where(sql`${users.username} = ${cleanId} OR ${users.email} = ${cleanId}`)
      .limit(1);

    if (matched.length === 0) {
      await logAuthEvent({
        actor: cleanId.slice(0, 64),
        eventType: 'login_failed',
        portal: cleanPortal,
        deviceInfo: deviceLabel,
        ipAddress,
        details: `Unknown username or email on ${cleanPortal} portal.`,
      });
      return { ok: false, status: 401, error: 'Invalid credentials.' };
    }

    const row = matched[0];
    if (row.provider === 'google' && !row.passwordHash) {
      return { ok: false, status: 400, error: 'This account uses Google Sign-In. Please click "Continue with Google".' };
    }

    const now = new Date();
    if (row.lockedUntil && row.lockedUntil.getTime() > now.getTime()) {
      const remainingSec = Math.ceil((row.lockedUntil.getTime() - now.getTime()) / 1000);
      return {
        ok: false,
        status: 423,
        error: `Account temporarily locked due to failed attempts. Try again in ${remainingSec}s.`,
      };
    }

    const valid =
      row.passwordSalt && row.passwordHash
        ? await verifyPasswordScrypt(password, row.passwordSalt, row.passwordHash)
        : false;

    if (!valid) {
      const attempts = row.failedAttempts + 1;
      const shouldLock = attempts >= MAX_FAILED_ATTEMPTS;
      await db
        .update(users)
        .set({
          failedAttempts: attempts,
          lockedUntil: shouldLock ? new Date(now.getTime() + LOCKOUT_MS) : null,
          updatedAt: now,
        })
        .where(eq(users.id, row.id));

      await logAuthEvent({
        userId: row.id,
        actor: row.username,
        eventType: 'login_failed',
        portal: cleanPortal,
        deviceInfo: deviceLabel,
        ipAddress,
        details: shouldLock ? 'Account locked after 5 failed attempts.' : `Failed sign-in attempt ${attempts} (${cleanPortal} portal).`,
      });

      return {
        ok: false,
        status: shouldLock ? 423 : 401,
        error: shouldLock
          ? 'Account locked for 120 seconds after 5 consecutive failed attempts.'
          : 'Invalid credentials.',
      };
    }

    if (!row.approved) {
      return { ok: false, status: 403, error: 'Your account is pending Administrator approval.' };
    }

    if (!isRoleAllowedOnPortal(row.role, cleanPortal)) {
      await logAuthEvent({
        userId: row.id,
        actor: row.username,
        eventType: 'portal_mismatch',
        portal: cleanPortal,
        deviceInfo: deviceLabel,
        ipAddress,
        details: `Blocked ${row.role} account from signing in on the ${cleanPortal} portal.`,
      });
      return {
        ok: false,
        status: 403,
        error: getPortalMismatchError(row.role, cleanPortal),
      };
    }

    const [updated] = await db
      .update(users)
      .set({
        failedAttempts: 0,
        lockedUntil: null,
        lastLoginAt: now,
        lastLoginDevice: deviceLabel,
        lastLoginPortal: cleanPortal,
        updatedAt: now,
      })
      .where(eq(users.id, row.id))
      .returning();

    const session = await createSessionForUser(row.id, deviceLabel, userAgent, Boolean(remember), cleanPortal);
    await logAuthEvent({
      userId: row.id,
      actor: row.username,
      eventType: 'password_signin',
      portal: cleanPortal,
      deviceInfo: deviceLabel,
      ipAddress,
      details: `Signed in via ${cleanPortal} portal against Cloud SQL database.`,
    });

    return { ok: true, user: sanitizeUser(updated), token: session.token, expiresAt: session.expiresAt, portal: cleanPortal };
  } catch (error) {
    console.error('Database password authentication failed:', error);
    throw new Error('Authentication service error. Please try again.', { cause: error });
  }
}

export async function getUserBySessionToken(rawToken) {
  try {
    const tokenHash = hashTokenSha256(rawToken);
    const now = new Date();
    const rows = await db
      .select({ user: users })
      .from(loginSessions)
      .innerJoin(users, eq(loginSessions.userId, users.id))
      .where(and(eq(loginSessions.tokenHash, tokenHash), isNull(loginSessions.revokedAt), gt(loginSessions.expiresAt, now)))
      .limit(1);

    if (rows.length === 0) return null;
    return sanitizeUser(rows[0].user);
  } catch (error) {
    console.error('Database session lookup failed:', error);
    throw new Error('Session verification failed.', { cause: error });
  }
}

export async function getUserByFirebaseUid(uid) {
  try {
    const rows = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    return rows.length > 0 ? sanitizeUser(rows[0]) : null;
  } catch (error) {
    console.error('Database user lookup failed:', error);
    throw new Error('Unable to load user profile.', { cause: error });
  }
}

export async function revokeSessionToken(rawToken, actor, deviceLabel) {
  try {
    const tokenHash = hashTokenSha256(rawToken);
    const [revoked] = await db
      .update(loginSessions)
      .set({ revokedAt: new Date() })
      .where(eq(loginSessions.tokenHash, tokenHash))
      .returning();

    if (revoked) {
      await logAuthEvent({
        userId: revoked.userId,
        actor: actor ?? 'user',
        eventType: 'logout',
        deviceInfo: deviceLabel,
        details: 'Session signed out and revoked.',
      });
    }
  } catch (error) {
    console.error('Database session revoke failed:', error);
  }
}

export async function listAllUsersSanitized() {
  try {
    const rows = await db.select().from(users).orderBy(desc(users.createdAt));
    return rows.map(sanitizeUser);
  } catch (error) {
    console.error('Database list users failed:', error);
    throw new Error('Unable to load users.', { cause: error });
  }
}

export async function updateUserByAdmin({ targetId, adminActor, approved, role, unlock }) {
  try {
    const patch = { updatedAt: new Date() };
    if (typeof approved === 'boolean') patch.approved = approved;
    if (role && ['Admin', 'Analyst', 'Viewer'].includes(role)) patch.role = role;
    if (unlock) {
      patch.lockedUntil = null;
      patch.failedAttempts = 0;
    }

    const [updated] = await db.update(users).set(patch).where(eq(users.id, targetId)).returning();
    if (!updated) return null;

    await logAuthEvent({
      userId: updated.id,
      actor: adminActor,
      eventType: unlock ? 'user_unlocked' : approved === true ? 'user_approved' : 'role_updated',
      details: `Updated user ${updated.username} (role=${updated.role}, approved=${updated.approved}).`,
    });

    return sanitizeUser(updated);
  } catch (error) {
    console.error('Database user update failed:', error);
    throw new Error('Unable to update user record.', { cause: error });
  }
}

export async function deletePendingUser({ targetId, adminActor }) {
  try {
    const existing = await db.select().from(users).where(eq(users.id, targetId)).limit(1);
    if (existing.length === 0) {
      return { ok: false, status: 404, error: 'User request not found.' };
    }
    const target = existing[0];
    if (target.approved || target.role === 'Admin') {
      return { ok: false, status: 400, error: 'Only pending non-admin access requests can be declined.' };
    }

    await db.delete(users).where(eq(users.id, targetId));
    await logAuthEvent({
      actor: adminActor,
      eventType: 'user_rejected',
      details: `Declined and removed pending request for ${target.username} (${target.email}).`,
    });
    return { ok: true, username: target.username };
  } catch (error) {
    console.error('Database pending user delete failed:', error);
    throw new Error('Unable to decline pending request.', { cause: error });
  }
}

export async function listAuthActivity(userId, isAdmin) {
  try {
    const query = db
      .select({
        id: authAuditLogs.id,
        actor: authAuditLogs.actor,
        eventType: authAuditLogs.eventType,
        portal: authAuditLogs.portal,
        deviceInfo: authAuditLogs.deviceInfo,
        details: authAuditLogs.details,
        createdAt: authAuditLogs.createdAt,
      })
      .from(authAuditLogs);

    const rows = isAdmin
      ? await query.orderBy(desc(authAuditLogs.createdAt)).limit(40)
      : await query.where(eq(authAuditLogs.userId, userId)).orderBy(desc(authAuditLogs.createdAt)).limit(20);

    return rows.map((r) => ({
      ...r,
      createdAt: r.createdAt.toISOString(),
    }));
  } catch (error) {
    console.error('Database auth activity query failed:', error);
    throw new Error('Unable to load sign-in history.', { cause: error });
  }
}
