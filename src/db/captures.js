import { and, desc, eq, sql } from 'drizzle-orm';
import { db } from './index.js';
import { captureSessions, savedAlerts, trafficRecords } from './schema.js';

function normalizeFlags(flags) {
  if (!flags) return null;
  if (typeof flags === 'string') return flags.slice(0, 64);
  if (Array.isArray(flags)) return flags.map((f) => String(f)).join(',').slice(0, 64) || null;
  if (typeof flags === 'object') {
    const active = Object.entries(flags)
      .filter(([, v]) => Boolean(v))
      .map(([k]) => k.toUpperCase());
    return active.length > 0 ? active.join(',').slice(0, 64) : null;
  }
  return null;
}

export async function createCaptureSession({
  userId,
  ownerUsername,
  sourceType,
  scenarioName,
  sourceIp,
  targetIp,
  speedProfile,
  notes,
}) {
  try {
    const safeSource =
      sourceType === 'LiveCapture' || sourceType === 'CsvImport' ? sourceType : 'Simulation';
    const [created] = await db
      .insert(captureSessions)
      .values({
        userId,
        ownerUsername: String(ownerUsername || 'user').slice(0, 64),
        sourceType: safeSource,
        scenarioName: String(scenarioName || 'Capture Session').trim().slice(0, 128) || 'Capture Session',
        sourceIp: sourceIp ? String(sourceIp).slice(0, 64) : null,
        targetIp: targetIp ? String(targetIp).slice(0, 64) : null,
        speedProfile: speedProfile ? String(speedProfile).slice(0, 32) : null,
        status: 'Running',
        notes: notes ? String(notes).slice(0, 512) : null,
      })
      .returning();

    return {
      ...created,
      startedAt: created.startedAt.toISOString(),
      completedAt: created.completedAt ? created.completedAt.toISOString() : null,
    };
  } catch (error) {
    console.error('Database create capture session failed:', error);
    throw new Error('Unable to create capture session.', { cause: error });
  }
}

export async function getCaptureSessionById(sessionId) {
  try {
    const rows = await db
      .select()
      .from(captureSessions)
      .where(eq(captureSessions.id, sessionId))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error('Database lookup capture session failed:', error);
    throw new Error('Unable to verify capture session.', { cause: error });
  }
}

export async function insertTrafficRecordsBatch(sessionId, records) {
  const clean = records.slice(0, 500).map((r) => ({
    sessionId,
    packetId: String(r.id || `PKT-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`).slice(0, 96),
    timestampMs: Number.isFinite(Number(r.timestamp)) ? Math.round(Number(r.timestamp)) : Date.now(),
    sourceIp: String(r.sourceIp || '0.0.0.0').slice(0, 64),
    destinationIp: String(r.destinationIp || '0.0.0.0').slice(0, 64),
    sourcePort: Math.max(0, Math.min(65535, Math.round(Number(r.sourcePort) || 0))),
    destinationPort: Math.max(0, Math.min(65535, Math.round(Number(r.destinationPort) || 0))),
    protocol: String(r.protocol || 'TCP').slice(0, 24),
    ipVersion: r.ipVersion === 'IPv6' ? 'IPv6' : 'IPv4',
    packetSize: Math.max(0, Math.min(65535, Math.round(Number(r.packetSize) || 64))),
    direction: String(r.direction || 'Inbound').slice(0, 24),
    sourceType: String(r.sourceType || 'Simulation').slice(0, 32),
    tcpFlags: normalizeFlags(r.tcpFlags),
    label: r.label ? String(r.label).slice(0, 128) : null,
    vlanId:
      r.vlanId !== undefined && r.vlanId !== null && Number.isFinite(Number(r.vlanId))
        ? Math.round(Number(r.vlanId))
        : null,
  }));

  if (clean.length === 0) return { inserted: 0, addedBytes: 0 };

  const addedBytes = clean.reduce((sum, r) => sum + r.packetSize, 0);

  try {
    await db.insert(trafficRecords).values(clean);
    await db
      .update(captureSessions)
      .set({
        packetCount: sql`${captureSessions.packetCount} + ${clean.length}`,
        byteCount: sql`${captureSessions.byteCount} + ${addedBytes}`,
      })
      .where(eq(captureSessions.id, sessionId));

    return { inserted: clean.length, addedBytes };
  } catch (error) {
    console.error('Database insert traffic records failed:', error);
    throw new Error('Unable to save traffic records.', { cause: error });
  }
}

export async function finalizeCaptureSession({ sessionId, status, alertCount }) {
  const safeStatus = status === 'Stopped' ? 'Stopped' : 'Completed';
  try {
    const patch = {
      status: safeStatus,
      completedAt: new Date(),
    };
    if (typeof alertCount === 'number' && Number.isFinite(alertCount)) {
      patch.alertCount = Math.max(0, Math.round(alertCount));
    }

    const [updated] = await db
      .update(captureSessions)
      .set(patch)
      .where(eq(captureSessions.id, sessionId))
      .returning();

    if (!updated) return null;
    return {
      ...updated,
      startedAt: updated.startedAt.toISOString(),
      completedAt: updated.completedAt ? updated.completedAt.toISOString() : null,
    };
  } catch (error) {
    console.error('Database finalize capture session failed:', error);
    throw new Error('Unable to finalize capture session.', { cause: error });
  }
}

export async function listCaptureSessions(limit = 40) {
  const safeLimit = Math.max(1, Math.min(100, Math.round(limit)));
  try {
    const rows = await db
      .select()
      .from(captureSessions)
      .orderBy(desc(captureSessions.startedAt))
      .limit(safeLimit);

    return rows.map((r) => ({
      ...r,
      startedAt: r.startedAt.toISOString(),
      completedAt: r.completedAt ? r.completedAt.toISOString() : null,
    }));
  } catch (error) {
    console.error('Database list capture sessions failed:', error);
    throw new Error('Unable to load saved capture sessions.', { cause: error });
  }
}

export async function getSessionTrafficRecords(sessionId, limit = 500) {
  const safeLimit = Math.max(1, Math.min(2000, Math.round(limit)));
  try {
    const rows = await db
      .select()
      .from(trafficRecords)
      .where(eq(trafficRecords.sessionId, sessionId))
      .orderBy(trafficRecords.id)
      .limit(safeLimit);

    return rows.map((r) => ({
      id: r.packetId,
      timestamp: Number(r.timestampMs),
      sourceIp: r.sourceIp,
      destinationIp: r.destinationIp,
      sourcePort: r.sourcePort,
      destinationPort: r.destinationPort,
      protocol: r.protocol,
      ipVersion: r.ipVersion,
      packetSize: r.packetSize,
      direction: r.direction,
      sourceType: r.sourceType,
      tcpFlags: r.tcpFlags ? r.tcpFlags.split(',').filter(Boolean) : [],
      label: r.label ?? undefined,
      vlanId: r.vlanId ?? undefined,
    }));
  } catch (error) {
    console.error('Database get session traffic records failed:', error);
    throw new Error('Unable to load session packet records.', { cause: error });
  }
}

export async function deleteCaptureSession(sessionId, userId, isAdmin) {
  try {
    const whereClause = isAdmin
      ? eq(captureSessions.id, sessionId)
      : and(eq(captureSessions.id, sessionId), eq(captureSessions.userId, userId));
    const [deleted] = await db.delete(captureSessions).where(whereClause).returning({ id: captureSessions.id });
    return Boolean(deleted);
  } catch (error) {
    console.error('Database delete capture session failed:', error);
    throw new Error('Unable to delete capture session.', { cause: error });
  }
}

export async function syncSavedAlerts(sessionId, alerts) {
  const slice = alerts.slice(0, 100);
  if (slice.length === 0) return { saved: 0 };

  try {
    for (const a of slice) {
      const key = String(a.id || '').slice(0, 128);
      if (!key) continue;
      const enginesStr = Array.isArray(a.engines) ? a.engines.join(', ') : String(a.engines || '');
      await db
        .insert(savedAlerts)
        .values({
          sessionId,
          alertKey: key,
          severity: String(a.severity || 'Medium').slice(0, 24),
          scenario: String(a.scenario || 'Anomaly').slice(0, 128),
          sourceIp: String(a.sourceIp || '0.0.0.0').slice(0, 64),
          destinationIp: String(a.destinationIp || '0.0.0.0').slice(0, 64),
          engines: enginesStr.slice(0, 160),
          confidence: Math.max(0, Math.min(100, Math.round(Number(a.confidence) || 0))),
          status: String(a.status || 'New').slice(0, 24),
          explanation: a.explanation ? String(a.explanation).slice(0, 1024) : null,
        })
        .onConflictDoUpdate({
          target: savedAlerts.alertKey,
          set: {
            confidence: Math.max(0, Math.min(100, Math.round(Number(a.confidence) || 0))),
          },
        });
    }
    return { saved: slice.length };
  } catch (error) {
    console.error('Database sync alerts failed:', error);
    throw new Error('Unable to sync alerts to database.', { cause: error });
  }
}
