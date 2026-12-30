import { isAdminRole, isOpsRole } from '../../js/core/roles.js';
import { getUserByFirebaseUid, getUserBySessionToken } from '../db/users.js';
import { adminAuth } from '../lib/firebase-admin.js';

export async function resolveAuthFromToken(token) {
  if (!token) return null;
  try {
    const sessionUser = await getUserBySessionToken(token);
    if (sessionUser) {
      return { user: sessionUser, provider: 'session', token };
    }
  } catch {
    // Fall through to Firebase check only if JWT-shaped
  }

  if (adminAuth && token.split('.').length === 3) {
    try {
      const decoded = await adminAuth.verifyIdToken(token);
      const dbUser = await getUserByFirebaseUid(decoded.uid);
      if (!dbUser) return null;
      return { user: dbUser, provider: 'firebase', token };
    } catch {
      return null;
    }
  }
  return null;
}

export async function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  let token = '';
  if (header && header.startsWith('Bearer ')) {
    token = header.slice('Bearer '.length).trim();
  } else if (typeof req.query?.token === 'string' && (req.path === '/events' || req.path === '/api/events')) {
    // EventSource cannot set custom Authorization headers; allow token query solely on SSE endpoint.
    token = req.query.token.trim();
  }

  if (!token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const resolved = await resolveAuthFromToken(token);
  if (!resolved) {
    res.status(401).json({ error: 'Invalid or expired session.' });
    return;
  }

  req.rawBearerToken = resolved.token;
  req.authUser = resolved.user;
  req.authProvider = resolved.provider;
  next();
}

export function requireAdmin(req, res, next) {
  if (!req.authUser || !isAdminRole(req.authUser.role)) {
    res.status(403).json({ error: 'Administrator permission required.' });
    return;
  }
  next();
}

export function requireOps(req, res, next) {
  if (!req.authUser || !isOpsRole(req.authUser.role)) {
    res.status(403).json({ error: 'Analyst or Administrator permission required.' });
    return;
  }
  next();
}
