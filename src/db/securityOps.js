import { and, desc, eq, gt, isNull, sql } from 'drizzle-orm';
import { db } from './index.js';
import { alertComments, blockedIps, loginSessions, savedAlerts, users } from './schema.js';

const VALID_ALERT_STATUSES = new Set(['New', 'Acknowledged', 'Investigating', 'Resolved', 'False Positive']);
const VALID_DIRECTIONS = new Set(['Inbound', 'Outbound', 'Both']);
const VALID_SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low']);

/** Validates IPv4, IPv6, or CIDR syntax strictly (no shell metacharacters). */
export function isValidIpOrCidr(raw) {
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

export function isIpv6Target(ipOrCidr) {
  return String(ipOrCidr || '').includes(':');
}

export function buildFirewallCommands(entry) {
  const ip = String(entry.ipOrCidr || '').trim();
  if (!isValidIpOrCidr(ip)) return { iptables: '', windows: '', pfsense: '' };
  const dir = VALID_DIRECTIONS.has(entry.direction) ? entry.direction : 'Inbound';
  const v6 = isIpv6Target(ip);
  const iptBin = v6 ? 'ip6tables' : 'iptables';
  const safeName = `NetGuard-Block-${ip.replace(/[^a-zA-Z0-9]/g, '-')}`;

  const iptLines = [];
  if (dir === 'Inbound' || dir === 'Both') iptLines.push(`sudo ${iptBin} -A INPUT -s ${ip} -j DROP`);
  if (dir === 'Outbound' || dir === 'Both') iptLines.push(`sudo ${iptBin} -A OUTPUT -d ${ip} -j DROP`);

  const winLines = [];
  if (dir === 'Inbound' || dir === 'Both') {
    winLines.push(`New-NetFirewallRule -DisplayName "${safeName}-In" -Direction Inbound -Action Block -RemoteAddress ${ip}`);
  }
  if (dir === 'Outbound' || dir === 'Both') {
    winLines.push(`New-NetFirewallRule -DisplayName "${safeName}-Out" -Direction Outbound -Action Block -RemoteAddress ${ip}`);
  }

  const pfLines = [`pfctl -t netguard_block -T add ${ip}`];
  return {
    iptables: iptLines.join('\n'),
    windows: winLines.join('\n'),
    pfsense: pfLines.join('\n'),
  };
}

// ---------- Persistent Alert Triage & Comments ----------

export async function listPersistedAlerts(limit = 100) {
  const take = Math.max(1, Math.min(250, Number(limit) || 100));
  const rows = await db.select().from(savedAlerts).orderBy(desc(savedAlerts.updatedAt)).limit(take);
  const commentCounts = await db
    .select({
      alertKey: alertComments.alertKey,
      count: sql`count(*)::int`,
    })
    .from(alertComments)
    .groupBy(alertComments.alertKey);
  const countMap = new Map(commentCounts.map((c) => [c.alertKey, Number(c.count) || 0]));

  return rows.map((r) => ({
    id: r.id,
    sessionId: r.sessionId,
    alertKey: r.alertKey,
    severity: r.severity,
    scenario: r.scenario,
    sourceIp: r.sourceIp,
    destinationIp: r.destinationIp,
    engines: r.engines,
    confidence: r.confidence,
    status: r.status,
    assignee: r.assignee,
    updatedBy: r.updatedBy,
    explanation: r.explanation,
    commentCount: countMap.get(r.alertKey) ?? 0,
    createdAt: r.createdAt.toISOString(),
    updatedAt: r.updatedAt.toISOString(),
  }));
}

export async function updateAlertTriage({ alertKey, status, assignee, updatedBy, meta }) {
  const cleanKey = String(alertKey || '').trim().slice(0, 128);
  if (!cleanKey) return { ok: false, status: 400, error: 'alertKey is required.' };
  const cleanStatus = VALID_ALERT_STATUSES.has(status) ? status : undefined;
  const cleanAssignee = typeof assignee === 'string' ? assignee.trim().slice(0, 64) || null : undefined;
  const now = new Date();

  const existing = await db.select().from(savedAlerts).where(eq(savedAlerts.alertKey, cleanKey)).limit(1);
  if (existing.length === 0) {
    // Allow triaging an alert generated in the live browser session by creating its persistent row on demand
    const [inserted] = await db
      .insert(savedAlerts)
      .values({
        alertKey: cleanKey,
        severity: VALID_SEVERITIES.has(meta?.severity) ? meta.severity : 'Medium',
        scenario: String(meta?.scenario || 'Security Alert').slice(0, 128),
        sourceIp: String(meta?.sourceIp || '0.0.0.0').slice(0, 64),
        destinationIp: String(meta?.destinationIp || '0.0.0.0').slice(0, 64),
        engines: String(meta?.engines || 'Pipeline').slice(0, 160),
        confidence: Math.max(0, Math.min(100, Number(meta?.confidence) || 0)),
        status: cleanStatus ?? 'New',
        assignee: cleanAssignee ?? null,
        updatedBy: String(updatedBy || 'analyst').slice(0, 64),
        explanation: meta?.explanation ? String(meta.explanation).slice(0, 1024) : null,
        updatedAt: now,
      })
      .returning();
    return {
      ok: true,
      alert: {
        ...inserted,
        createdAt: inserted.createdAt.toISOString(),
        updatedAt: inserted.updatedAt.toISOString(),
      },
    };
  }

  const patch = { updatedAt: now, updatedBy: String(updatedBy || 'analyst').slice(0, 64) };
  if (cleanStatus) patch.status = cleanStatus;
  if (cleanAssignee !== undefined) patch.assignee = cleanAssignee;

  const [updated] = await db
    .update(savedAlerts)
    .set(patch)
    .where(eq(savedAlerts.alertKey, cleanKey))
    .returning();

  return {
    ok: true,
    alert: {
      ...updated,
      createdAt: updated.createdAt.toISOString(),
      updatedAt: updated.updatedAt.toISOString(),
    },
  };
}

export async function listAlertComments(alertKey) {
  const cleanKey = String(alertKey || '').trim().slice(0, 128);
  if (!cleanKey) return [];
  const rows = await db
    .select()
    .from(alertComments)
    .where(eq(alertComments.alertKey, cleanKey))
    .orderBy(desc(alertComments.createdAt))
    .limit(100);
  return rows.map((r) => ({
    id: r.id,
    alertKey: r.alertKey,
    author: r.author,
    authorRole: r.authorRole,
    body: r.body,
    createdAt: r.createdAt.toISOString(),
  }));
}

export async function addAlertComment({ alertKey, author, authorRole, body }) {
  const cleanKey = String(alertKey || '').trim().slice(0, 128);
  const cleanBody = String(body || '').trim().slice(0, 1000);
  if (!cleanKey || !cleanBody) {
    return { ok: false, status: 400, error: 'Comment text is required.' };
  }
  const [created] = await db
    .insert(alertComments)
    .values({
      alertKey: cleanKey,
      author: String(author || 'user').slice(0, 64),
      authorRole: String(authorRole || 'Viewer').slice(0, 24),
      body: cleanBody,
    })
    .returning();
  return {
    ok: true,
    comment: {
      ...created,
      createdAt: created.createdAt.toISOString(),
    },
  };
}

// ---------- Firewall & Blocked IPs ----------

export async function listBlockedIps() {
  const rows = await db.select().from(blockedIps).orderBy(desc(blockedIps.createdAt)).limit(200);
  return rows.map((r) => ({
    id: r.id,
    ipOrCidr: r.ipOrCidr,
    direction: r.direction,
    severity: r.severity,
    reason: r.reason,
    createdBy: r.createdBy,
    active: r.active,
    createdAt: r.createdAt.toISOString(),
    commands: buildFirewallCommands(r),
  }));
}

export async function addBlockedIp({ ipOrCidr, direction, severity, reason, createdBy }) {
  const cleanIp = String(ipOrCidr || '').trim();
  if (!isValidIpOrCidr(cleanIp)) {
    return { ok: false, status: 400, error: 'Enter a valid IPv4, IPv6, or CIDR address (e.g. 203.0.113.45 or 198.51.100.0/24).' };
  }
  const cleanDir = VALID_DIRECTIONS.has(direction) ? direction : 'Inbound';
  const cleanSev = VALID_SEVERITIES.has(severity) ? severity : 'High';
  const cleanReason = String(reason || 'Flagged suspicious traffic').trim().slice(0, 256);

  const [row] = await db
    .insert(blockedIps)
    .values({
      ipOrCidr: cleanIp,
      direction: cleanDir,
      severity: cleanSev,
      reason: cleanReason,
      createdBy: String(createdBy || 'analyst').slice(0, 64),
      active: true,
    })
    .onConflictDoUpdate({
      target: blockedIps.ipOrCidr,
      set: {
        direction: cleanDir,
        severity: cleanSev,
        reason: cleanReason,
        active: true,
      },
    })
    .returning();

  return {
    ok: true,
    entry: {
      id: row.id,
      ipOrCidr: row.ipOrCidr,
      direction: row.direction,
      severity: row.severity,
      reason: row.reason,
      createdBy: row.createdBy,
      active: row.active,
      createdAt: row.createdAt.toISOString(),
      commands: buildFirewallCommands(row),
    },
  };
}

export async function toggleBlockedIp(id, active) {
  const [updated] = await db
    .update(blockedIps)
    .set({ active: Boolean(active) })
    .where(eq(blockedIps.id, id))
    .returning();
  if (!updated) return null;
  return {
    ...updated,
    createdAt: updated.createdAt.toISOString(),
    commands: buildFirewallCommands(updated),
  };
}

export async function deleteBlockedIp(id) {
  const deleted = await db.delete(blockedIps).where(eq(blockedIps.id, id)).returning({ id: blockedIps.id, ipOrCidr: blockedIps.ipOrCidr });
  return deleted.length > 0 ? deleted[0] : null;
}

// ---------- Active Login Session Manager ----------

export async function listActiveSessions({ userId, isAdmin, currentTokenHash }) {
  const now = new Date();
  const baseQuery = db
    .select({
      id: loginSessions.id,
      userId: loginSessions.userId,
      username: users.username,
      email: users.email,
      role: users.role,
      deviceLabel: loginSessions.deviceLabel,
      tokenHash: loginSessions.tokenHash,
      createdAt: loginSessions.createdAt,
      expiresAt: loginSessions.expiresAt,
    })
    .from(loginSessions)
    .innerJoin(users, eq(loginSessions.userId, users.id));

  const rows = isAdmin
    ? await baseQuery
        .where(and(isNull(loginSessions.revokedAt), gt(loginSessions.expiresAt, now)))
        .orderBy(desc(loginSessions.createdAt))
        .limit(100)
    : await baseQuery
        .where(and(eq(loginSessions.userId, userId), isNull(loginSessions.revokedAt), gt(loginSessions.expiresAt, now)))
        .orderBy(desc(loginSessions.createdAt))
        .limit(50);

  return rows.map((r) => ({
    id: r.id,
    userId: r.userId,
    username: r.username,
    email: r.email,
    role: r.role,
    deviceLabel: r.deviceLabel || 'Browser',
    isCurrent: Boolean(currentTokenHash && r.tokenHash === currentTokenHash),
    createdAt: r.createdAt.toISOString(),
    expiresAt: r.expiresAt.toISOString(),
  }));
}

export async function revokeSessionById({ sessionId, actorUserId, isAdmin }) {
  const existing = await db.select().from(loginSessions).where(eq(loginSessions.id, sessionId)).limit(1);
  if (existing.length === 0) return { ok: false, status: 404, error: 'Session not found.' };
  const target = existing[0];
  if (!isAdmin && target.userId !== actorUserId) {
    return { ok: false, status: 403, error: 'You can only revoke your own active sessions.' };
  }
  await db.update(loginSessions).set({ revokedAt: new Date() }).where(eq(loginSessions.id, sessionId));
  return { ok: true, userId: target.userId };
}
