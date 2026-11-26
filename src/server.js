const http = require('http');
const crypto = require('crypto');
const { Server } = require('socket.io');

function constantTimeStrEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();
  return a.length === b.length && crypto.timingSafeEqual(ha, hb);
}

const PORT = Number(process.env.PORT || 3000);

const CONNECT_WINDOW_MS = 60_000;
const MAX_CONNECTS_PER_IP = 30;
const MAX_ACTIVE_CONNS_PER_IP = 20;
const ROOM_FLOOD_WINDOW_MS = 10_000;
const MAX_ROOM_OPS_PER_WINDOW = 40;

const ipConnectHistory = new Map();
const ipActiveCount = new Map();

function getBackendInternalUrl() {
  return process.env.TYYOJ_BACKEND_INTERNAL_URL || 'http://127.0.0.1:8000';
}

function getInternalSecret() {
  return process.env.TYYOJ_INTERNAL_BROADCAST_SECRET || 'tyyoj-internal-realtime-secret';
}

function getSocketIp(socket) {
  const fwd = socket.handshake && socket.handshake.headers && socket.handshake.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return (socket.handshake && socket.handshake.address) || '127.0.0.1';
}

function redactJudgeEntry(j) {
  if (!j || typeof j !== 'object') {
    return { name: '', online: false, languages: [] };
  }
  return {
    name: String(j.name || ''),
    online: Boolean(j.online),
    languages: Array.isArray(j.languages) ? j.languages : [],
  };
}

function redactJudgeStatusPayload(payload) {
  if (!payload || typeof payload !== 'object') {
    return { judges: [] };
  }
  const redacted = {};
  if (Array.isArray(payload.judges)) {
    redacted.judges = payload.judges.map(redactJudgeEntry);
  }
  if (payload.changed_judge !== undefined) {
    redacted.changed_judge = payload.changed_judge;
  }
  if (payload.online !== undefined) {
    redacted.online = payload.online;
  }
  if (Array.isArray(payload.languages)) {
    redacted.languages = payload.languages;
  }
  if (payload.name !== undefined && !redacted.judges) {
    redacted.name = String(payload.name);
    redacted.online = Boolean(payload.online);
    redacted.languages = Array.isArray(payload.languages) ? payload.languages : [];
  }
  return redacted;
}

async function fetchAuthUser(token) {
  if (!token || typeof token !== 'string') return null;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(`${getBackendInternalUrl()}/api/v2/auth/me`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token.trim()}`,
      },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const body = await res.json();
    return body && body.data ? body.data : null;
  } catch (_) {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

function canViewJudgeAdminTelemetry(user) {
  if (!user) return false;
  if (user.is_staff || user.is_superuser || (user.admin_tier && user.admin_tier !== 'none')) return true;
  if (Array.isArray(user.permissions)) {
    return user.permissions.includes('view_judge') || user.permissions.includes('manage_judges');
  }
  return false;
}

function extractToken(socket, payloadObj) {
  if (payloadObj && typeof payloadObj.token === 'string' && payloadObj.token.trim()) {
    return payloadObj.token.trim();
  }
  if (socket.handshake && socket.handshake.auth && typeof socket.handshake.auth.token === 'string' && socket.handshake.auth.token.trim()) {
    return socket.handshake.auth.token.trim();
  }
  const authHeader = socket.handshake && socket.handshake.headers && socket.handshake.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

let io;

function dispatchBroadcast(event, rooms, payload) {
  if (!io || typeof event !== 'string' || !event.trim()) return;

  if (event === 'judge_status_update') {
    const publicPayload = redactJudgeStatusPayload(payload);
    io.to('judge_status_public').emit('judge_status_update', publicPayload);
    io.to('judge_status_admin').emit('judge_status_update', payload || {});
    return;
  }

  const targetRooms = Array.isArray(rooms) ? rooms : [];
  const seen = new Set();
  for (const r of targetRooms) {
    if (typeof r === 'string' && r.trim() && !seen.has(r)) {
      seen.add(r);
      io.to(r).emit(event, payload);
    }
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    let size = 0;
    const MAX_BYTES = 1024 * 1024;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BYTES) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      raw += chunk.toString('utf8');
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.url === '/health' || req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
    res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-realtime' }));
    return;
  }

  if (req.method === 'POST' && req.url === '/internal/broadcast') {
    const providedSecret = String(req.headers['x-tyyoj-internal-key'] || '');
    if (!constantTimeStrEq(providedSecret, getInternalSecret())) {
      res.writeHead(403, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify({ error: 'Forbidden' }));
      return;
    }

    try {
      const body = await readJsonBody(req);
      const event = typeof body.event === 'string' ? body.event : '';
      if (!event) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
        res.end(JSON.stringify({ error: 'Missing event name' }));
        return;
      }
      const rooms = Array.isArray(body.rooms)
        ? body.rooms
        : typeof body.room === 'string' && body.room
        ? [body.room]
        : [];
      dispatchBroadcast(event, rooms, body.payload || {});
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify({ status: 'ok' }));
    } catch (_) {
      res.writeHead(400, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify({ error: 'Invalid broadcast payload' }));
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json', 'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

io = new Server(server, {
  path: '/socket.io/',
  cors: {
    origin: '*',
    methods: ['GET', 'POST'],
  },
});

// Per-IP connection throttling & active socket cap
io.use((socket, next) => {
  const ip = getSocketIp(socket);
  const now = Date.now();
  const active = ipActiveCount.get(ip) || 0;
  if (active >= MAX_ACTIVE_CONNS_PER_IP) {
    return next(new Error('Too many concurrent connections'));
  }

  const timestamps = (ipConnectHistory.get(ip) || []).filter((ts) => now - ts < CONNECT_WINDOW_MS);
  if (timestamps.length >= MAX_CONNECTS_PER_IP) {
    return next(new Error('Too many connection attempts'));
  }
  timestamps.push(now);
  ipConnectHistory.set(ip, timestamps);
  socket.data.clientIp = ip;
  next();
});

io.on('connection', (socket) => {
  const clientIp = socket.data.clientIp || getSocketIp(socket);
  ipActiveCount.set(clientIp, (ipActiveCount.get(clientIp) || 0) + 1);
  const roomOpTimestamps = [];

  const allowRoomOp = () => {
    const now = Date.now();
    while (roomOpTimestamps.length > 0 && now - roomOpTimestamps[0] >= ROOM_FLOOD_WINDOW_MS) {
      roomOpTimestamps.shift();
    }
    if (roomOpTimestamps.length >= MAX_ROOM_OPS_PER_WINDOW) {
      socket.emit('error', {
        code: 'RATE_LIMITED',
        message: 'Too many requests. Please wait a moment before trying again.',
      });
      return false;
    }
    roomOpTimestamps.push(now);
    return true;
  };

  socket.on('disconnect', () => {
    const nextActive = Math.max(0, (ipActiveCount.get(clientIp) || 1) - 1);
    if (nextActive === 0) ipActiveCount.delete(clientIp);
    else ipActiveCount.set(clientIp, nextActive);
  });

  socket.on('join_room', async (roomArg) => {
    if (!allowRoomOp()) return;

    const isObj = roomArg && typeof roomArg === 'object';
    const room = typeof roomArg === 'string'
      ? roomArg.trim()
      : isObj && typeof roomArg.room === 'string'
      ? roomArg.room.trim()
      : '';

    if (!room || room.length > 128) {
      socket.emit('error', { message: 'Invalid request. Please check your input and try again.' });
      return;
    }

    if (room === 'judge_status_admin') {
      const token = extractToken(socket, isObj ? roomArg : null);
      const user = await fetchAuthUser(token);
      if (!canViewJudgeAdminTelemetry(user)) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Admin privileges required for judge_status_admin.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (room.startsWith('user:')) {
      const targetId = room.slice('user:'.length).trim();
      const token = extractToken(socket, isObj ? roomArg : null);
      const user = await fetchAuthUser(token);
      if (!targetId || !user || (String(user.id) !== targetId && !user.is_staff && !user.is_superuser)) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Unauthorized user room subscription.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    const isPublicRoom =
      room === 'judge_status_public' ||
      room === 'submissions_feed' ||
      room === 'contests_feed' ||
      (room.startsWith('submission:') && room.length > 'submission:'.length) ||
      (room.startsWith('contest:') && room.length > 'contest:'.length);

    if (isPublicRoom) {
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    socket.emit('error', { room, message: 'Invalid request. Please check your input and try again.' });
  });

  socket.on('leave_room', (roomArg) => {
    if (!allowRoomOp()) return;
    const room = typeof roomArg === 'string'
      ? roomArg.trim()
      : roomArg && typeof roomArg.room === 'string'
      ? roomArg.room.trim()
      : '';
    if (room) {
      socket.leave(room);
    }
  });
});

if (require.main === module) {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`TYYOJ Real-time Socket.IO server listening on port ${PORT}`);
  });
}

module.exports = { server, io, redactJudgeStatusPayload };
