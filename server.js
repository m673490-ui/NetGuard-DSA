import dotenv from 'dotenv';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createCaptureSession,
  deleteCaptureSession,
  finalizeCaptureSession,
  getCaptureSessionById,
  getSessionTrafficRecords,
  insertTrafficRecordsBatch,
  listCaptureSessions,
  syncSavedAlerts,
} from './src/db/captures.js';
import {
  addAlertComment,
  addBlockedIp,
  deleteBlockedIp,
  listActiveSessions,
  listAlertComments,
  listBlockedIps,
  listPersistedAlerts,
  revokeSessionById,
  toggleBlockedIp,
  updateAlertTriage,
} from './src/db/securityOps.js';
import { ROLES } from './js/core/roles.js';
import {
  authenticatePasswordUser,
  createPasswordUser,
  createSessionForUser,
  createStaffUserByAdmin,
  deletePendingUser,
  getBootstrapStatus,
  hashTokenSha256,
  listAllUsersSanitized,
  listAuthActivity,
  revokeSessionToken,
  summarizeDevice,
  updateUserByAdmin,
  upsertGoogleUser,
} from './src/db/users.js';
import { adminAuth } from './src/lib/firebase-admin.js';
import { addSseClient, broadcastEvent, disconnectUserSessions } from './src/lib/sse.js';
import { requireAdmin, requireAuth, requireOps } from './src/middleware/auth.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT ?? 3000);
const isProduction = process.env.NODE_ENV === 'production';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '512kb' }));

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

const getClientIp = (req) => {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string') return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress ?? 'unknown';
};

// ---------- Real-Time Server-Sent Events (SSE) ----------
app.get('/api/events', requireAuth, (req, res) => {
  const cleanup = addSseClient(res, req.authUser);
  req.on('close', cleanup);
});

// ---------- Public Bootstrap Status ----------
app.get('/api/auth/bootstrap-status', async (_req, res) => {
  try {
    const status = await getBootstrapStatus();
    res.json(status);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to check status.' });
  }
});

// ---------- Authentication & Account Registration ----------
app.post('/api/auth/google', async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing Google sign-in token.' });
    return;
  }
  const idToken = authHeader.slice('Bearer '.length).trim();
  if (!idToken) {
    res.status(401).json({ error: 'Empty Google sign-in token.' });
    return;
  }
  const portal = typeof req.body?.portal === 'string' ? req.body.portal : '';

  try {
    const decoded = await adminAuth.verifyIdToken(idToken);
    const email = decoded.email ?? '';
    if (!email) {
      res.status(400).json({ error: 'Google account did not supply an email address.' });
      return;
    }

    const userAgent = req.headers['user-agent'];
    const deviceLabel = summarizeDevice(userAgent);
    const result = await upsertGoogleUser({
      uid: decoded.uid,
      email,
      displayName: decoded.name,
      avatarUrl: decoded.picture,
      portal,
      deviceLabel,
      ipAddress: getClientIp(req),
    });

    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    res.json({ user: result.user });
  } catch (err) {
    console.error('Google sign-in verification error:', err);
    res.status(401).json({ error: 'Could not verify Google sign-in token.' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  const body = req.body ?? {};
  const username = typeof body.username === 'string' ? body.username : '';
  const displayName = typeof body.displayName === 'string' ? body.displayName : '';
  const email = typeof body.email === 'string' ? body.email : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const portal = typeof body.portal === 'string' ? body.portal : 'viewer';
  const userAgent = req.headers['user-agent'];
  const deviceLabel = summarizeDevice(userAgent);

  try {
    const result = await createPasswordUser({
      username,
      displayName,
      email,
      password,
      portal,
      deviceLabel,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    if (result.isInitialAdmin) {
      const session = await createSessionForUser(result.user.id, deviceLabel, userAgent, false, 'admin');
      res.status(201).json({
        user: result.user,
        token: session.token,
        expiresAt: session.expiresAt,
        isInitialAdmin: true,
      });
      return;
    }

    broadcastEvent(
      'pending_users_changed',
      { username: result.user.username, email: result.user.email, action: 'registered' },
      { adminsOnly: true }
    );

    res.status(201).json({
      user: result.user,
      isInitialAdmin: false,
      message: 'Account created and saved. An Administrator must approve your access before sign-in.',
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Registration failed.' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const body = req.body ?? {};
  const identifier =
    typeof body.identifier === 'string' ? body.identifier : typeof body.username === 'string' ? body.username : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const remember = Boolean(body.remember);
  const portal = typeof body.portal === 'string' ? body.portal : '';
  const userAgent = req.headers['user-agent'];
  const deviceLabel = summarizeDevice(userAgent);

  try {
    const result = await authenticatePasswordUser({
      identifier,
      password,
      remember,
      portal,
      deviceLabel,
      userAgent,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    res.json({
      user: result.user,
      token: result.token,
      expiresAt: result.expiresAt,
      portal: result.portal,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Sign-in failed.' });
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  const deviceLabel = summarizeDevice(req.headers['user-agent']);
  if (req.authProvider === 'session' && req.rawBearerToken) {
    await revokeSessionToken(req.rawBearerToken, req.authUser?.username, deviceLabel);
  }
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: req.authUser });
});

app.get('/api/auth/activity', requireAuth, async (req, res) => {
  try {
    const rows = await listAuthActivity(req.authUser.id, req.authUser.role === 'Admin');
    res.json({ activity: rows });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load activity.' });
  }
});

// ---------- Active Session Manager ----------
app.get('/api/sessions', requireAuth, async (req, res) => {
  try {
    const currentTokenHash =
      req.authProvider === 'session' && req.rawBearerToken ? hashTokenSha256(req.rawBearerToken) : null;
    const sessions = await listActiveSessions({
      userId: req.authUser.id,
      isAdmin: req.authUser.role === 'Admin',
      currentTokenHash,
    });
    res.json({ sessions });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load active sessions.' });
  }
});

app.delete('/api/sessions/:id', requireAuth, async (req, res) => {
  const sessionId = Number(req.params.id);
  if (!Number.isInteger(sessionId) || sessionId <= 0) {
    res.status(400).json({ error: 'Invalid session ID.' });
    return;
  }
  try {
    const result = await revokeSessionById({
      sessionId,
      actorUserId: req.authUser.id,
      isAdmin: req.authUser.role === 'Admin',
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    disconnectUserSessions(result.userId);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to revoke session.' });
  }
});

// ---------- Admin User Management & Pending Requests ----------
app.get('/api/users', requireAuth, requireAdmin, async (_req, res) => {
  try {
    const list = await listAllUsersSanitized();
    res.json({ users: list });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load users.' });
  }
});

app.post('/api/users/create', requireAuth, requireAdmin, async (req, res) => {
  const body = req.body ?? {};
  const username = typeof body.username === 'string' ? body.username : '';
  const displayName = typeof body.displayName === 'string' ? body.displayName : '';
  const email = typeof body.email === 'string' ? body.email : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const role = Object.values(ROLES).includes(body.role) ? body.role : ROLES.ANALYST;
  const userAgent = req.headers['user-agent'];
  const deviceLabel = summarizeDevice(userAgent);

  try {
    const result = await createStaffUserByAdmin({
      username,
      displayName,
      email,
      password,
      role,
      adminActor: req.authUser.username,
      deviceLabel,
      ipAddress: getClientIp(req),
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    broadcastEvent('pending_users_changed', { username: result.user.username, action: 'created' }, { adminsOnly: true });
    res.status(201).json({ user: result.user });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to create account.' });
  }
});

app.patch('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid user ID.' });
    return;
  }

  const body = req.body ?? {};
  const role = Object.values(ROLES).includes(body.role) ? body.role : undefined;
  const approved = typeof body.approved === 'boolean' ? body.approved : undefined;
  const unlock = Boolean(body.unlock);

  try {
    const updated = await updateUserByAdmin({
      targetId: id,
      adminActor: req.authUser.username,
      role,
      approved,
      unlock,
    });
    if (!updated) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    broadcastEvent('pending_users_changed', { username: updated.username, action: 'updated' }, { adminsOnly: true });
    res.json({ user: updated });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to update user.' });
  }
});

app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid user ID.' });
    return;
  }

  try {
    const result = await deletePendingUser({
      targetId: id,
      adminActor: req.authUser.username,
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    broadcastEvent('pending_users_changed', { username: result.username, action: 'declined' }, { adminsOnly: true });
    res.json({ ok: true, username: result.username });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to decline user request.' });
  }
});

// ---------- Capture & Simulation Persistence ----------
app.get('/api/captures/sessions', requireAuth, async (req, res) => {
  const limit = Number(req.query.limit) || 40;
  try {
    const sessions = await listCaptureSessions(limit);
    res.json({ sessions });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load capture history.' });
  }
});

app.post('/api/captures/sessions', requireAuth, async (req, res) => {
  const body = req.body ?? {};
  const sourceType =
    body.sourceType === 'LiveCapture' || body.sourceType === 'CsvImport' ? body.sourceType : 'Simulation';
  const scenarioName = typeof body.scenarioName === 'string' ? body.scenarioName : 'Capture Session';

  try {
    const session = await createCaptureSession({
      userId: req.authUser.id,
      ownerUsername: req.authUser.username,
      sourceType,
      scenarioName,
      sourceIp: typeof body.sourceIp === 'string' ? body.sourceIp : undefined,
      targetIp: typeof body.targetIp === 'string' ? body.targetIp : undefined,
      speedProfile: typeof body.speedProfile === 'string' ? body.speedProfile : undefined,
      notes: typeof body.notes === 'string' ? body.notes : undefined,
    });
    res.status(201).json({ session });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to create capture session.' });
  }
});

app.post('/api/captures/records', requireAuth, async (req, res) => {
  const body = req.body ?? {};
  const sessionId = Number(body.sessionId);
  if (!Number.isInteger(sessionId) || sessionId <= 0) {
    res.status(400).json({ error: 'Valid sessionId is required.' });
    return;
  }
  const records = Array.isArray(body.records) ? body.records : [];
  if (records.length === 0) {
    res.json({ inserted: 0, addedBytes: 0 });
    return;
  }

  try {
    const session = await getCaptureSessionById(sessionId);
    if (!session) {
      res.status(404).json({ error: 'Capture session not found.' });
      return;
    }
    if (session.userId !== req.authUser.id && req.authUser.role !== 'Admin') {
      res.status(403).json({ error: 'You cannot append packets to another user session.' });
      return;
    }
    const result = await insertTrafficRecordsBatch(sessionId, records);
    res.status(201).json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to store packets.' });
  }
});

app.patch('/api/captures/sessions/:id', requireAuth, async (req, res) => {
  const sessionId = Number(req.params.id);
  if (!Number.isInteger(sessionId) || sessionId <= 0) {
    res.status(400).json({ error: 'Invalid session ID.' });
    return;
  }
  const body = req.body ?? {};
  const status = body.status === 'Stopped' ? 'Stopped' : 'Completed';
  const alertCount = typeof body.alertCount === 'number' ? body.alertCount : undefined;

  try {
    const session = await getCaptureSessionById(sessionId);
    if (!session) {
      res.status(404).json({ error: 'Capture session not found.' });
      return;
    }
    if (session.userId !== req.authUser.id && req.authUser.role !== 'Admin') {
      res.status(403).json({ error: 'You cannot modify another user session.' });
      return;
    }
    const updated = await finalizeCaptureSession({ sessionId, status, alertCount });
    if (updated) {
      broadcastEvent('capture_saved', {
        sessionId: updated.id,
        scenarioName: updated.scenarioName,
        owner: req.authUser.username,
      });
    }
    res.json({ session: updated });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to finalize capture session.' });
  }
});

app.get('/api/captures/sessions/:id/records', requireAuth, async (req, res) => {
  const sessionId = Number(req.params.id);
  if (!Number.isInteger(sessionId) || sessionId <= 0) {
    res.status(400).json({ error: 'Invalid session ID.' });
    return;
  }
  const limit = Number(req.query.limit) || 500;
  try {
    const records = await getSessionTrafficRecords(sessionId, limit);
    res.json({ records });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load capture records.' });
  }
});

app.delete('/api/captures/sessions/:id', requireAuth, async (req, res) => {
  const sessionId = Number(req.params.id);
  if (!Number.isInteger(sessionId) || sessionId <= 0) {
    res.status(400).json({ error: 'Invalid session ID.' });
    return;
  }
  try {
    const ok = await deleteCaptureSession(sessionId, req.authUser.id, req.authUser.role === 'Admin');
    if (!ok) {
      res.status(404).json({ error: 'Capture session not found or not permitted.' });
      return;
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to delete capture session.' });
  }
});

// ---------- Persistent Alerts, Triage & Shared Notes ----------
app.post('/api/alerts/sync', requireAuth, async (req, res) => {
  const body = req.body ?? {};
  const sessionId = Number.isInteger(Number(body.sessionId)) && Number(body.sessionId) > 0 ? Number(body.sessionId) : null;
  const alerts = Array.isArray(body.alerts) ? body.alerts : [];
  try {
    const result = await syncSavedAlerts(sessionId, alerts);
    if (result.saved > 0) {
      broadcastEvent('alerts_synced', { count: result.saved, actor: req.authUser.username });
    }
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to save alerts.' });
  }
});

app.get('/api/alerts/persisted', requireAuth, async (req, res) => {
  const limit = Number(req.query.limit) || 100;
  try {
    const alerts = await listPersistedAlerts(limit);
    res.json({ alerts });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load saved alerts.' });
  }
});

app.patch('/api/alerts/:alertKey/triage', requireAuth, requireOps, async (req, res) => {
  const alertKey = decodeURIComponent(req.params.alertKey || '');
  const body = req.body ?? {};
  try {
    const result = await updateAlertTriage({
      alertKey,
      status: body.status,
      assignee: body.assignee,
      updatedBy: req.authUser.username,
      meta: body.meta,
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    broadcastEvent('alert_updated', {
      alertKey: result.alert.alertKey,
      status: result.alert.status,
      assignee: result.alert.assignee,
      updatedBy: req.authUser.username,
    });
    res.json({ alert: result.alert });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to update alert triage.' });
  }
});

app.get('/api/alerts/:alertKey/comments', requireAuth, async (req, res) => {
  const alertKey = decodeURIComponent(req.params.alertKey || '');
  try {
    const comments = await listAlertComments(alertKey);
    res.json({ comments });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load alert notes.' });
  }
});

app.post('/api/alerts/:alertKey/comments', requireAuth, async (req, res) => {
  const alertKey = decodeURIComponent(req.params.alertKey || '');
  const body = req.body ?? {};
  try {
    const result = await addAlertComment({
      alertKey,
      author: req.authUser.username,
      authorRole: req.authUser.role,
      body: body.body,
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    broadcastEvent('alert_comment', {
      alertKey: result.comment.alertKey,
      author: result.comment.author,
      authorRole: result.comment.authorRole,
    });
    res.status(201).json({ comment: result.comment });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to save comment.' });
  }
});

// ---------- Firewall & Blocked IPs ----------
app.get('/api/firewall/blocked', requireAuth, async (_req, res) => {
  try {
    const rules = await listBlockedIps();
    res.json({ rules });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to load blocked IP rules.' });
  }
});

app.post('/api/firewall/blocked', requireAuth, requireOps, async (req, res) => {
  const body = req.body ?? {};
  try {
    const result = await addBlockedIp({
      ipOrCidr: body.ipOrCidr,
      direction: body.direction,
      severity: body.severity,
      reason: body.reason,
      createdBy: req.authUser.username,
    });
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    broadcastEvent('firewall_updated', {
      action: 'blocked',
      ipOrCidr: result.entry.ipOrCidr,
      actor: req.authUser.username,
    });
    res.status(201).json({ entry: result.entry });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to block IP address.' });
  }
});

app.patch('/api/firewall/blocked/:id', requireAuth, requireOps, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid rule ID.' });
    return;
  }
  const active = Boolean(req.body?.active);
  try {
    const updated = await toggleBlockedIp(id, active);
    if (!updated) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    broadcastEvent('firewall_updated', {
      action: active ? 'enabled' : 'paused',
      ipOrCidr: updated.ipOrCidr,
      actor: req.authUser.username,
    });
    res.json({ entry: updated });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to toggle rule.' });
  }
});

app.delete('/api/firewall/blocked/:id', requireAuth, requireOps, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid rule ID.' });
    return;
  }
  try {
    const deleted = await deleteBlockedIp(id);
    if (!deleted) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    broadcastEvent('firewall_updated', {
      action: 'removed',
      ipOrCidr: deleted.ipOrCidr,
      actor: req.authUser.username,
    });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to remove rule.' });
  }
});

// ---------- Current Network Speed Test (Bounded, Stateless) ----------
const SPEEDTEST_MAX_DOWNLOAD = 512 * 1024;
const SPEEDTEST_MAX_UPLOAD = 1024 * 1024;
const SPEEDTEST_CHUNK = Buffer.alloc(SPEEDTEST_MAX_DOWNLOAD, 0x4e);

app.get('/api/network/speedtest/ping', requireAuth, (_req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.json({ ok: true, ts: Date.now() });
});

app.get('/api/network/speedtest/download', requireAuth, (req, res) => {
  const requested = Number(req.query.bytes) || 262144;
  const size = Math.max(16384, Math.min(SPEEDTEST_MAX_DOWNLOAD, Math.floor(requested)));
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('X-Payload-Bytes', String(size));
  res.send(SPEEDTEST_CHUNK.subarray(0, size));
});

app.post('/api/network/speedtest/upload', requireAuth, express.raw({ type: '*/*', limit: '1mb' }), (req, res) => {
  const t0 = Date.now();
  const receivedBytes = Buffer.isBuffer(req.body) ? req.body.byteLength : 0;
  if (receivedBytes > SPEEDTEST_MAX_UPLOAD) {
    res.status(413).json({ error: 'Upload probe exceeds 1 MB limit.' });
    return;
  }
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.json({ receivedBytes, serverTimeMs: Math.max(0, Date.now() - t0) });
});

// ---------- Dev / Production Static Serving ----------
async function startServer() {
  if (!isProduction) {
    // HMR is disabled in the hosted preview iframe; serve a harmless no-op client so
    // the browser never attempts a failing port-24678 WebSocket connection.
    app.get('/@vite/client', (_req, res) => {
      res
        .type('application/javascript')
        .send(
          [
            'export function createHotContext(){return {accept(){},dispose(){},prune(){},invalidate(){},on(){},off(){},send(){},data:{}};};',
            'export function updateStyle(){};',
            'export function removeStyle(){};',
            'export function injectQuery(u){return u;};',
            'export const ErrorOverlay = class extends HTMLElement {};',
          ].join('\n')
        );
    });
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.use((req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetGuard pure-JS server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start NetGuard server:', err);
  process.exit(1);
});
