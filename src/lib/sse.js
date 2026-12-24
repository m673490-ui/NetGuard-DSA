/**
 * Server-Sent Events (SSE) broadcaster for real-time multi-user updates.
 * Clients connect via GET /api/events?token=<opaque-or-firebase-token> or Bearer header.
 */

const clients = new Set();

export function addSseClient(res, user) {
  const client = { res, userId: user.id, role: user.role, username: user.username };
  clients.add(client);

  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const sendHello = JSON.stringify({ type: 'connected', ts: Date.now() });
  res.write(`event: ready\ndata: ${sendHello}\n\n`);

  const heartbeat = setInterval(() => {
    try {
      res.write(`: ping ${Date.now()}\n\n`);
    } catch {
      clearInterval(heartbeat);
      clients.delete(client);
    }
  }, 25000);

  return () => {
    clearInterval(heartbeat);
    clients.delete(client);
  };
}

export function broadcastEvent(eventType, payload = {}, options = {}) {
  const adminsOnly = Boolean(options.adminsOnly);
  const data = JSON.stringify({ ...payload, ts: Date.now() });
  const frame = `event: ${eventType}\ndata: ${data}\n\n`;

  for (const client of clients) {
    if (adminsOnly && client.role !== 'Admin') continue;
    try {
      client.res.write(frame);
    } catch {
      clients.delete(client);
    }
  }
}

export function disconnectUserSessions(userId) {
  const frame = `event: session_revoked\ndata: ${JSON.stringify({ userId, ts: Date.now() })}\n\n`;
  for (const client of clients) {
    if (client.userId === userId) {
      try {
        client.res.write(frame);
      } catch {
        clients.delete(client);
      }
    }
  }
}
