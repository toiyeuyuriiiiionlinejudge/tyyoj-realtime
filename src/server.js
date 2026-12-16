/**
 * @file TYYOJ Real-Time Socket.IO Broadcast Server.
 *
 * Enforces per-IP connection rate limiting, JWT/bearer verification via the
 * internal backend `/api/v2/auth/me` endpoint for privileged rooms, and strict
 * public-vs-admin field redaction for live judge telemetry events.
 */

const http = require('http');
const crypto = require('crypto');
const { Server } = require('socket.io');
const { createAdapter } = require('@socket.io/redis-adapter');
const { createClient } = require('redis');

/**
 * Compares two strings in constant time using SHA-256 digests and length
 * equality to prevent timing side-channel leaks.
 *
 * @param {string} a - Provided secret string.
 * @param {string} b - Expected secret string.
 * @returns {boolean} True when both inputs are strings with identical contents.
 */
function constantTimeStrEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();
  return a.length === b.length && crypto.timingSafeEqual(ha, hb);
}

const PORT = Number(process.env.PORT || 3000);
const RAW_TYYOJ_ENV = String(process.env.TYYOJ_ENV || process.env.TYYOJ_ENVIRONMENT || 'development').trim().toLowerCase();
const TYYOJ_ENV = ['production', 'test', 'development'].includes(RAW_TYYOJ_ENV)
  ? RAW_TYYOJ_ENV
  : RAW_TYYOJ_ENV === 'prod'
    ? 'production'
    : 'development';

const CONNECT_WINDOW_MS = 60_000;
const MAX_CONNECTS_PER_IP = 30;
const MAX_ACTIVE_CONNS_PER_IP = 20;
const ROOM_FLOOD_WINDOW_MS = 10_000;
const MAX_ROOM_OPS_PER_WINDOW = 40;
const REDIS_CONNECT_TIMEOUT_MS = 1_000;
const REDIS_MAX_RECONNECT_ATTEMPTS = 3;

const ipConnectHistory = new Map();
const ipActiveCount = new Map();
let lastIpHistoryPruneAt = 0;

/** @type {'connected' | 'memory'} Active Socket.IO adapter transport mode. */
let redisAdapterStatus = 'memory';
/** @type {import('redis').RedisClientType | null} Redis client used for publishing. */
let redisPubClient = null;
/** @type {import('redis').RedisClientType | null} Redis client used for subscriptions. */
let redisSubClient = null;
/** @type {Promise<void> | null} Cached shutdown promise for idempotent Redis teardown. */
let redisClosePromise = null;

/**
 * Parses `TYYOJ_CORS_ORIGIN` (comma-separated) into allowed Socket.IO CORS origins,
 * defaulting to `'*'` when unset.
 *
 * @returns {string | string[]} Socket.IO CORS `origin` option.
 */
function getCorsOrigin() {
  const raw = process.env.TYYOJ_CORS_ORIGIN;
  if (!raw || !raw.trim()) return '*';
  const origins = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (origins.length === 0 || origins.includes('*')) return '*';
  return origins;
}

/**
 * Resolves the optional Redis connection URL from `TYYOJ_REDIS_URL` (preferred)
 * or the generic `REDIS_URL` fallback.
 *
 * @returns {string} Trimmed Redis URL, or an empty string when neither is set.
 */
function getRedisUrl() {
  const raw = process.env.TYYOJ_REDIS_URL || process.env.REDIS_URL;
  return typeof raw === 'string' ? raw.trim() : '';
}

/**
 * Builds a Redis client with a short connect timeout, bounded reconnect attempts,
 * and a mandatory `error` listener so an unavailable Redis never crashes the process.
 *
 * @param {string} url - Redis connection URL.
 * @returns {import('redis').RedisClientType} Unconnected Redis client.
 */
function createRedisClient(url) {
  const client = createClient({
    url,
    socket: {
      connectTimeout: REDIS_CONNECT_TIMEOUT_MS,
      reconnectStrategy: (retries) =>
        retries >= REDIS_MAX_RECONNECT_ATTEMPTS
          ? new Error(`Redis reconnect limit reached after ${retries} attempts`)
          : 100,
    },
  });
  let hasWarned = false;
  client.on('error', (err) => {
    if (hasWarned) return;
    hasWarned = true;
    const message = err instanceof Error ? err.message : String(err);
    console.warn(`[tyyoj-realtime] Redis client warning: ${message}`);
  });
  return client;
}

/**
 * Closes a Redis client without throwing when it was never opened or already closed.
 *
 * @param {import('redis').RedisClientType | null} client - Redis client to close.
 * @returns {Promise<void>} Resolves once the client is closed or discarded.
 */
async function closeRedisClient(client) {
  if (!client) return;
  try {
    if (client.isOpen) {
      await client.quit();
    } else {
      client.destroy();
    }
  } catch (_) {
    try {
      client.destroy();
    } catch (_) {
      // Client was already destroyed by a concurrent shutdown path.
    }
  }
}

/**
 * Idempotently closes the Redis pub/sub clients and restores the in-memory
 * adapter status used by `GET /health`.
 *
 * @returns {Promise<void>} Resolves once both Redis clients are closed.
 */
function closeRedisAdapter() {
  if (redisClosePromise) return redisClosePromise;
  const pubClient = redisPubClient;
  const subClient = redisSubClient;
  redisPubClient = null;
  redisSubClient = null;
  redisAdapterStatus = 'memory';
  redisClosePromise = Promise.all([
    closeRedisClient(pubClient),
    closeRedisClient(subClient),
  ]).then(() => undefined);
  return redisClosePromise;
}

/**
 * Initializes the optional Redis pub/sub adapter when `REDIS_URL` or
 * `TYYOJ_REDIS_URL` is explicitly configured. Connection failures are logged as
 * warnings and leave the default in-memory adapter in place, so isolated tests and
 * Redis-less deployments keep working without crashing.
 *
 * @param {import('socket.io').Server} socketServer - Socket.IO server instance.
 * @returns {Promise<boolean>} True when the Redis adapter was attached.
 */
async function initRedisAdapter(socketServer) {
  const url = getRedisUrl();
  if (!url) return false;

  let pubClient = null;
  let subClient = null;

  try {
    pubClient = createRedisClient(url);
    subClient = createRedisClient(url);
    await Promise.all([pubClient.connect(), subClient.connect()]);
    socketServer.adapter(createAdapter(pubClient, subClient));
    redisPubClient = pubClient;
    redisSubClient = subClient;
    redisAdapterStatus = 'connected';
    console.log('[tyyoj-realtime] Redis adapter connected; multi-replica pub/sub enabled.');
    return true;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.warn(
      `[tyyoj-realtime] Redis adapter unavailable (${message}); continuing with the in-memory adapter.`,
    );
    await Promise.all([closeRedisClient(pubClient), closeRedisClient(subClient)]);
    return false;
  }
}

/**
 * Removes expired connection timestamps and empty IP keys from `ipConnectHistory`
 * so long-lived processes do not accumulate stale IP entries.
 *
 * @param {number} now - Current epoch timestamp in milliseconds.
 */
function pruneIpConnectHistory(now) {
  lastIpHistoryPruneAt = now;
  for (const [entryIp, entries] of ipConnectHistory.entries()) {
    const fresh = entries.filter((ts) => now - ts < CONNECT_WINDOW_MS);
    if (fresh.length === 0) {
      ipConnectHistory.delete(entryIp);
    } else if (fresh.length !== entries.length) {
      ipConnectHistory.set(entryIp, fresh);
    }
  }
}

/**
 * Enforces per-IP sliding-window connection limits while opportunistically pruning
 * expired history buckets across inactive IP keys.
 *
 * @param {string} ip - Normalized client IP address.
 * @param {number} [now=Date.now()] - Current epoch timestamp in milliseconds.
 * @returns {boolean} True when the connection attempt is allowed.
 */
function checkIpConnectionRate(ip, now = Date.now()) {
  if (now - lastIpHistoryPruneAt >= CONNECT_WINDOW_MS || ipConnectHistory.size > 4096) {
    pruneIpConnectHistory(now);
  }
  const timestamps = (ipConnectHistory.get(ip) || []).filter((ts) => now - ts < CONNECT_WINDOW_MS);
  if (timestamps.length >= MAX_CONNECTS_PER_IP) {
    ipConnectHistory.set(ip, timestamps);
    return false;
  }
  timestamps.push(now);
  ipConnectHistory.set(ip, timestamps);
  return true;
}

/** @returns {string} Internal base URL of the Rust API backend. */
function getBackendInternalUrl() {
  return process.env.TYYOJ_BACKEND_INTERNAL_URL || 'http://127.0.0.1:8000';
}

/** @returns {string} Shared HMAC/bearer secret protecting `/internal/broadcast`. */
function getInternalSecret() {
  return process.env.TYYOJ_INTERNAL_BROADCAST_SECRET || 'tyyoj-internal-realtime-secret';
}

/**
 * Resolves the client IP address from reverse-proxy headers or the raw socket.
 *
 * @param {import('socket.io').Socket} socket - Connected Socket.IO client.
 * @returns {string} Normalized client IPv4/IPv6 string.
 */
function getSocketIp(socket) {
  const fwd = socket.handshake && socket.handshake.headers && socket.handshake.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return (socket.handshake && socket.handshake.address) || '127.0.0.1';
}

/**
 * Strips sensitive infrastructure fields from a single judge status record
 * before emitting to unauthenticated or non-admin sockets.
 *
 * @param {Record<string, unknown>} j - Raw judge snapshot entry.
 * @returns {{ name: string, online: boolean, languages: unknown[] }} Redacted entry.
 */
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

/**
 * Produces the public-safe view of a `judge_status_update` broadcast payload,
 * omitting internal latency, CPU load, storage paths, and worker counts.
 *
 * @param {Record<string, unknown>} payload - Full telemetry payload from backend.
 * @returns {Record<string, unknown>} Redacted payload safe for public broadcast.
 */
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

/**
 * Queries the backend `/api/v2/auth/me` endpoint with a short timeout to verify
 * a socket client's bearer token and role claims.
 *
 * @param {string | null} token - Bearer token extracted from handshake or event payload.
 * @returns {Promise<Record<string, unknown> | null>} Authenticated user object or `null`.
 */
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

/**
 * Checks whether an authenticated user may subscribe to raw judge infrastructure
 * telemetry (`judge_status_admin`).
 *
 * @param {Record<string, unknown> | null} user - Authenticated user payload.
 * @returns {boolean} True when authorized for privileged telemetry.
 */
function canViewJudgeAdminTelemetry(user) {
  return isGlobalRealtimeAdmin(user);
}

function isGlobalRealtimeAdmin(user) {
  return Boolean(
    user &&
      (user.is_superuser || user.admin_tier === 'owner' || user.admin_tier === 'super_admin'),
  );
}

/**
 * Checks whether a bearer token belongs to a global realtime admin or a
 * contest staff/organizer authorized to administer the specified contest.
 *
 * @param {string | null} token - Bearer token extracted from handshake or event payload.
 * @param {string} contestId - Numeric contest identifier string.
 * @returns {Promise<boolean>} True when the caller may subscribe to `contest_admin:<contestId>`.
 */
async function canViewContestAdminRoom(token, contestId) {
  if (typeof contestId !== 'string' || !/^\d+$/.test(contestId)) {
    return false;
  }
  const user = await fetchAuthUser(token);
  if (!user) return false;
  if (isGlobalRealtimeAdmin(user)) {
    return true;
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(`${getBackendInternalUrl()}/api/v2/contest-id/${contestId}/can-admin`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token.trim()}`,
      },
      signal: controller.signal,
    });
    if (!res.ok) return false;
    const body = await res.json();
    return Boolean(body && (body.allowed === true || body.data?.allowed === true));
  } catch (_) {
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ONLINE_PRESENCE_TTL_MS = 90_000;
const onlineUserSocketCounts = new Map();

/**
 * Verifies with the backend `/api/v2/chat/channels/access` endpoint whether caller `token`
 * may subscribe to `chat:channel:<channelId>` (enforcing membership AND PvP/Contest locks).
 */
async function canAccessChatChannelRoom(token, channelId) {
  if (typeof token !== 'string' || !token.trim() || typeof channelId !== 'string' || !UUID_RE.test(channelId)) {
    return { allowed: false, code: 'FORBIDDEN', message: 'Invalid chat channel request.' };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(
      `${getBackendInternalUrl()}/api/v2/chat/channels/access?channel_id=${encodeURIComponent(channelId)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${token.trim()}` },
        signal: controller.signal,
      },
    );
    if (res.ok) {
      return { allowed: true };
    }
    let body = {};
    try {
      body = await res.json();
    } catch (_) {
      body = {};
    }
    return {
      allowed: false,
      code: typeof body.code === 'string' && body.code ? body.code : 'FORBIDDEN',
      message: typeof body.error === 'string' && body.error ? body.error : 'Unauthorized chat channel access.',
    };
  } catch (_) {
    return { allowed: false, code: 'FORBIDDEN', message: 'Chat authorization service unavailable.' };
  } finally {
    clearTimeout(timeout);
  }
}

async function setUserOnlinePresence(userId, isOnline) {
  if (!userId) return;
  const uidStr = String(userId);
  if (redisPubClient && redisPubClient.isOpen) {
    try {
      if (isOnline) {
        const expMs = Date.now() + ONLINE_PRESENCE_TTL_MS;
        await redisPubClient.zAdd('tyyoj:online_users', [{ score: expMs, value: uidStr }]);
      } else {
        await redisPubClient.zRem('tyyoj:online_users', uidStr);
      }
    } catch (_) {
      // Non-fatal Redis presence warning
    }
  }
  if (io) {
    io.to('chat:presence').emit('chat_presence_update', {
      user_id: Number(userId),
      online: Boolean(isOnline),
    });
  }
}

const presenceRefreshInterval = setInterval(() => {
  if (!redisPubClient || !redisPubClient.isOpen || onlineUserSocketCounts.size === 0) return;
  const expMs = Date.now() + ONLINE_PRESENCE_TTL_MS;
  const entries = [];
  for (const [uidStr, cnt] of onlineUserSocketCounts.entries()) {
    if (cnt > 0) entries.push({ score: expMs, value: uidStr });
  }
  if (entries.length > 0) {
    void redisPubClient.zAdd('tyyoj:online_users', entries).catch(() => {});
  }
}, 30_000);
presenceRefreshInterval.unref();

/**
 * Verifies against backend that the caller token belongs to an authorized participant of `matchId`.
 */
async function canAccessPvpMatchRoom(token, matchId) {
  if (typeof token !== 'string' || !token.trim() || typeof matchId !== 'string' || !UUID_RE.test(matchId)) {
    return false;
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2500);
  try {
    const res = await fetch(`${getBackendInternalUrl()}/api/v2/pvp/match/${matchId}`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token.trim()}`,
      },
      signal: controller.signal,
    });
    return res.ok;
  } catch (_) {
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Notifies backend of participant departure if no other socket for `userId` remains in `pvp:match:<matchId>`.
 */
async function notifyPvpPresenceLeftIfLastSocket(matchId, token, userId) {
  if (!token || !userId || !UUID_RE.test(matchId) || !io) return;
  try {
    const sockets = await io.in(`pvp:match:${matchId}`).fetchSockets();
    const stillHere = sockets.some((s) => s.data?.user && String(s.data.user.id) === String(userId));
    if (stillHere) return;
  } catch (_) {
    // Fallback: notify backend best-effort
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2000);
  try {
    await fetch(`${getBackendInternalUrl()}/api/v2/pvp/match/${matchId}/presence`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token.trim()}`,
      },
      body: JSON.stringify({ state: 'left' }),
      signal: controller.signal,
    });
  } catch (_) {
    // Best-effort presence notification on abrupt socket disconnect
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Extracts a normalized room identifier from either a string or `{ room }` object.
 *
 * @param {unknown} roomArg - Socket event argument supplied by client.
 * @returns {string} Trimmed room name or empty string.
 */
function extractRoomName(roomArg) {
  if (typeof roomArg === 'string') return roomArg.trim();
  if (roomArg && typeof roomArg === 'object' && typeof roomArg.room === 'string') {
    return roomArg.room.trim();
  }
  return '';
}

/**
 * Extracts `tyyoj_token` or `tyyoj_session` from a Cookie header string.
 *
 * @param {unknown} cookieHeader - Raw Cookie header string.
 * @returns {string | null} Decoded session token when present.
 */
function extractCookieToken(cookieHeader) {
  if (typeof cookieHeader !== 'string' || !cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if ((key === 'tyyoj_token' || key === 'tyyoj_session') && val) {
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return null;
}

/**
 * Resolves a bearer token from an event object, Socket.IO auth handshake,
 * HTTP `Authorization` header, or `tyyoj_token`/`tyyoj_session` cookie.
 *
 * @param {import('socket.io').Socket} socket - Socket connection.
 * @param {Record<string, unknown> | null} payloadObj - Optional event payload.
 * @returns {string | null} Bearer token string when present.
 */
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
  const cookieHeader = socket.handshake && socket.handshake.headers && socket.handshake.headers.cookie;
  return extractCookieToken(cookieHeader);
}

let io;

/**
 * Emits an internal backend event to Socket.IO target rooms, separating public
 * redacted judge status snapshots from full admin telemetry.
 *
 * @param {string} event - Socket event name.
 * @param {string[]} rooms - Destination room names (ignored for `judge_status_update`).
 * @param {Record<string, unknown>} payload - Event JSON body.
 */
function normalizeSubmissionPayload(payload) {
  if (!payload || typeof payload !== 'object') return payload;
  const rawVerdict = typeof payload.verdict === 'string' ? payload.verdict : 'QU';
  const fallbackResult =
    rawVerdict && rawVerdict !== 'QU' && rawVerdict !== '?'
      ? rawVerdict === 'RTE'
        ? 'RE'
        : rawVerdict
      : null;
  const subId = payload.submission_id ?? payload.id ?? null;
  const publicId = typeof payload.public_id === 'string' ? payload.public_id : '';
  const shortId =
    typeof payload.short_id === 'string' && payload.short_id
      ? payload.short_id
      : publicId
      ? publicId.slice(0, 7)
      : '';
  return {
    ...payload,
    id: payload.id ?? subId,
    submission_id: subId,
    public_id: publicId || undefined,
    short_id: shortId || undefined,
    problem: payload.problem ?? payload.problem_code,
    problem_code: payload.problem_code ?? payload.problem,
    grading_phase:
      typeof payload.grading_phase === 'string' && payload.grading_phase.trim()
        ? payload.grading_phase.trim()
        : 'full',
    pretest_passed:
      typeof payload.pretest_passed === 'boolean' ? payload.pretest_passed : null,
    include_pretest_points:
      typeof payload.include_pretest_points === 'boolean'
        ? payload.include_pretest_points
        : true,
    is_virtual: Boolean(payload.is_virtual),
    status: payload.status ?? (rawVerdict === 'QU' ? 'queued' : 'done'),
    result: payload.result !== undefined ? payload.result : fallbackResult,
    current_case: Number(payload.current_case ?? 0),
    total_cases: Number(payload.total_cases ?? 0),
    passed_cases: Number(payload.passed_cases ?? 0),
    points: Number(payload.points ?? 0),
    max_points: Number(payload.max_points ?? 100),
    case_points: Number(payload.case_points ?? 0),
    case_total: Number(payload.case_total ?? 0),
    time_ms: Number(
      payload.time_ms !== undefined
        ? payload.time_ms
        : Number(payload.time_taken ?? 0) * 1000
    ),
    memory_kb: Number(payload.memory_kb ?? payload.memory_taken ?? 0),
    compile_error: typeof payload.compile_error === 'string' ? payload.compile_error : '',
  };
}

// Bind mutable contest names to their numeric owner at join. The backend
// remains authoritative for room access, including delayed judge messages.
async function roomIdentity(socket, room) {
  const token = socket.data.token;
  const [kind, id] = room.split(':');
  if (kind === 'chat') return (await canAccessChatChannelRoom(token, room.slice(13))).allowed ? room : null;
  if (kind === 'contest_admin') return (await canViewContestAdminRoom(token, id)) ? room : null;
  if (!/^(submission|contest):[a-zA-Z0-9_-]+$/.test(room)) return null;
  try {
    const response = await fetch(`${getBackendInternalUrl()}/api/v2/${kind}/${encodeURIComponent(id)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal: AbortSignal.timeout(2500),
    });
    if (!response.ok) return null;
    const { data } = await response.json();
    if (kind === 'contest' && !(data.can_edit || data.is_registered || data.is_tester ||
        (data.is_public && !data.is_private && !data.is_private_users && !data.is_organization_private && !data.needs_access_code_unlock))) return null;
    return data?.id ? String(data.id) : null;
  } catch { return null; }
}

function protectedRoom(room) {
  return /^(contest:|contest_admin:|submission:|chat:channel:)/.test(room);
}

async function authorized(socket, room) {
  const identity = await roomIdentity(socket, room);
  if (!identity || (socket.data.bindings?.has(room) && socket.data.bindings.get(room) !== identity)) {
    socket.leave(room);
    socket.data.bindings?.delete(room);
    return false;
  }
  return socket.rooms.has(room);
}

async function dispatchBroadcast(event, rooms, payload) {
  if (!io || typeof event !== 'string' || !event.trim()) return;

  if (event === 'judge_status_update') {
    const publicPayload = redactJudgeStatusPayload(payload);
    io.to('judge_status_public').emit('judge_status_update', publicPayload);
    io.to('judge_status_admin').emit('judge_status_update', payload || {});
    return;
  }

  const outgoing =
    event === 'submission_update' ? normalizeSubmissionPayload(payload) : payload;

  const targetRooms = Array.isArray(rooms) ? rooms : [];
  if (['contest_membership_changed','problem_access_changed','entity_shortname_changed'].includes(event)) {
    // All sessions on this node, including tabs that only joined a problem room.
    await Promise.all(Array.from(io.sockets.sockets.values(), async (socket) => {
      if (event !== 'entity_shortname_changed' && !targetRooms.includes('contests_feed') && !targetRooms.includes(`user:${socket.data.user?.id}`)) return;
      socket.data.accessEpoch = (socket.data.accessEpoch || 0) + 1;
      socket.emit(event, outgoing);
      await Promise.all([...socket.rooms].filter(protectedRoom).map(room => authorized(socket, room)));
    }));
    return;
  }
  const seen = new Set();
  for (const r of targetRooms) {
    if (typeof r === 'string' && r.trim() && !seen.has(r)) {
      seen.add(r);
      if (protectedRoom(r) || (event === 'submission_update' && r.startsWith('user:'))) {
        const sockets = io.sockets.adapter.rooms.get(r) || [];
        await Promise.all(Array.from(sockets, async (sid) => {
          const socket = io.sockets.sockets.get(sid);
          if (!socket) return;
          const epoch = socket.data.accessEpoch;
          if (protectedRoom(r) && !(await authorized(socket, r))) return;
          if (event === 'submission_update' && !(await roomIdentity(socket, `submission:${outgoing.submission_id}`))) return;
          if (socket.rooms.has(r) && epoch === socket.data.accessEpoch) socket.emit(event, outgoing);
        }));
      } else {
        io.to(r).emit(event, outgoing);
      }
    }
  }
}

/**
 * Reads and parses a bounded (<= 1 MiB) HTTP JSON request body.
 *
 * @param {import('http').IncomingMessage} req - Node HTTP request stream.
 * @returns {Promise<Record<string, unknown>>} Parsed JSON object.
 * @throws {Error} When the body exceeds 1 MiB or contains invalid JSON.
 */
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
    res.end(
      JSON.stringify({
        status: 'ok',
        service: 'tyyoj-realtime',
        environment: TYYOJ_ENV,
        redis_adapter: redisAdapterStatus,
      }),
    );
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
      await dispatchBroadcast(event, rooms, body.payload || {});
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
    origin: getCorsOrigin(),
    methods: ['GET', 'POST'],
  },
});

// Per-IP connection throttling, active socket cap, and handshake token verification
io.use(async (socket, next) => {
  const ip = getSocketIp(socket);
  const active = ipActiveCount.get(ip) || 0;
  if (active >= MAX_ACTIVE_CONNS_PER_IP) {
    return next(new Error('Too many concurrent connections'));
  }

  if (!checkIpConnectionRate(ip)) {
    return next(new Error('Too many connection attempts'));
  }
  socket.data.clientIp = ip;
  const handshakeToken = extractToken(socket, null);
  if (handshakeToken) {
    const user = await fetchAuthUser(handshakeToken);
    if (!user) {
      return next(new Error('Invalid authentication token'));
    }
    socket.data.token = handshakeToken;
    socket.data.user = user;
  } else {
    socket.data.token = null;
    socket.data.user = null;
  }
  next();
});

io.on('connection', (socket) => {
  const clientIp = socket.data.clientIp || getSocketIp(socket);
  ipActiveCount.set(clientIp, (ipActiveCount.get(clientIp) || 0) + 1);
  if (socket.data.user && socket.data.user.id) {
    const uidStr = String(socket.data.user.id);
    const prevCount = onlineUserSocketCounts.get(uidStr) || 0;
    onlineUserSocketCounts.set(uidStr, prevCount + 1);
    socket.join(`chat:user:${uidStr}`);
    void setUserOnlinePresence(socket.data.user.id, true);
  }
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

  socket.on('presence_ping', () => {
    if (socket.data.user && socket.data.user.id) {
      void setUserOnlinePresence(socket.data.user.id, true);
    }
  });

  socket.on('disconnect', () => {
    const nextActive = Math.max(0, (ipActiveCount.get(clientIp) || 1) - 1);
    if (nextActive === 0) ipActiveCount.delete(clientIp);
    else ipActiveCount.set(clientIp, nextActive);

    const joinedPvp = socket.data.pvpMatchIds;
    const tok = socket.data.token;
    const uid = socket.data.user?.id;
    if (uid) {
      const uidStr = String(uid);
      const nextUidCount = Math.max(0, (onlineUserSocketCounts.get(uidStr) || 1) - 1);
      if (nextUidCount === 0) {
        onlineUserSocketCounts.delete(uidStr);
        void setUserOnlinePresence(uid, false);
      } else {
        onlineUserSocketCounts.set(uidStr, nextUidCount);
      }
    }
    if (joinedPvp && joinedPvp.size > 0 && tok && uid) {
      for (const matchId of joinedPvp) {
        socket.leave(`pvp:match:${matchId}`);
        void notifyPvpPresenceLeftIfLastSocket(matchId, tok, uid);
      }
      joinedPvp.clear();
    }
  });

  socket.on('join_room', async (roomArg) => {
    if (!allowRoomOp()) return;

    const isObj = roomArg && typeof roomArg === 'object';
    const room = extractRoomName(roomArg);

    if (!room || room.length > 128) {
      socket.emit('error', { message: 'Invalid request. Please check your input and try again.' });
      return;
    }

    const resolveSocketUser = async () => {
      const token = extractToken(socket, isObj ? roomArg : null);
      if (!token) return null;
      if (socket.data.token === token && socket.data.user) {
        return socket.data.user;
      }
      const user = await fetchAuthUser(token);
      if (user) {
        socket.data.token = token;
        socket.data.user = user;
      }
      return user;
    };

    if (room === 'admin') {
      const user = await resolveSocketUser();
      if (!isGlobalRealtimeAdmin(user)) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Global admin privileges required for admin room.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (room === 'judge_status_admin') {
      const user = await resolveSocketUser();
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

    if (room.startsWith('user:') || room.startsWith('pvp:user:') || room.startsWith('chat:user:')) {
      const prefix = room.startsWith('pvp:user:')
        ? 'pvp:user:'
        : room.startsWith('chat:user:')
          ? 'chat:user:'
          : 'user:';
      const targetId = room.slice(prefix.length).trim();
      const user = await resolveSocketUser();
      if (
        !/^\d+$/.test(targetId) ||
        !user ||
        (String(user.id) !== targetId && !isGlobalRealtimeAdmin(user))
      ) {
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

    if (room === 'chat:presence') {
      const user = await resolveSocketUser();
      if (!user) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Authentication required for presence updates.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (room.startsWith('chat:channel:')) {
      const channelId = room.slice('chat:channel:'.length).trim();
      const token = extractToken(socket, isObj ? roomArg : null);
      const user = await resolveSocketUser();
      if (!user || !token) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Authentication required for chat channel.',
        });
        return;
      }
      const check = await canAccessChatChannelRoom(token, channelId);
      if (!check.allowed) {
        socket.emit('error', {
          room,
          code: check.code || 'FORBIDDEN',
          message: check.message || 'Unauthorized chat channel subscription.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (room.startsWith('pvp:match:')) {
      const matchId = room.slice('pvp:match:'.length).trim();
      const token = extractToken(socket, isObj ? roomArg : null);
      const user = await resolveSocketUser();
      const allowed = user && token ? await canAccessPvpMatchRoom(token, matchId) : false;
      if (!allowed) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Match participant privileges required for pvp:match room.',
        });
        return;
      }
      if (!socket.data.pvpMatchIds) {
        socket.data.pvpMatchIds = new Set();
      }
      socket.data.pvpMatchIds.add(matchId);
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (room.startsWith('contest_admin:')) {
      const contestId = room.slice('contest_admin:'.length).trim();
      if (!/^\d+$/.test(contestId)) {
        socket.emit('error', { room, message: 'Invalid request. Please check your input and try again.' });
        return;
      }
      const token = extractToken(socket, isObj ? roomArg : null);
      const user = await resolveSocketUser();
      const allowed = user && token ? await canViewContestAdminRoom(token, contestId) : false;
      if (!allowed) {
        socket.emit('error', {
          room,
          code: 'FORBIDDEN',
          message: 'Contest staff or admin privileges required for contest_admin room.',
        });
        return;
      }
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    if (/^(submission|contest):/.test(room)) {
      await resolveSocketUser();
      const epoch = socket.data.accessEpoch;
      const identity = await roomIdentity(socket, room);
      if (!identity || epoch !== socket.data.accessEpoch) {
        socket.emit('error', { room, code: 'FORBIDDEN', message: 'Access denied.' });
        return;
      }
      socket.data.bindings ??= new Map();
      socket.data.bindings.set(room, identity);
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }
    const isPublicRoom = ['judge_status_public','submissions_feed','contests_feed'].includes(room);

    if (isPublicRoom) {
      socket.join(room);
      socket.emit('joined', { room, success: true });
      return;
    }

    socket.emit('error', { room, message: 'Invalid request. Please check your input and try again.' });
  });

  socket.on('leave_room', (roomArg) => {
    if (!allowRoomOp()) return;
    const room = extractRoomName(roomArg);
    if (room) {
      socket.leave(room);
      if (room.startsWith('pvp:match:')) {
        const matchId = room.slice('pvp:match:'.length).trim();
        if (socket.data.pvpMatchIds) {
          socket.data.pvpMatchIds.delete(matchId);
        }
        if (socket.data.token && socket.data.user?.id) {
          void notifyPvpPresenceLeftIfLastSocket(matchId, socket.data.token, socket.data.user.id);
        }
      }
    }
  });
});

// Optional Redis adapter: only attempted when an explicit Redis URL is configured.
initRedisAdapter(io).catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.warn(`[tyyoj-realtime] Redis adapter initialization warning: ${message}`);
});

server.on('close', () => {
  clearInterval(presenceRefreshInterval);
  void closeRedisAdapter();
});

if (require.main === module) {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`TYYOJ Real-time Socket.IO server listening on port ${PORT}`);
  });

  /**
   * Closes Socket.IO connections, the HTTP server, and Redis clients on termination
   * signals before exiting.
   *
   * @param {string} signal - Received POSIX signal name.
   * @returns {void}
   */
  const shutdown = (signal) => {
    console.log(`[tyyoj-realtime] Received ${signal}; shutting down gracefully.`);
    io.close(() => {
      closeRedisAdapter().finally(() => process.exit(0));
    });
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

module.exports = { server, io, redactJudgeStatusPayload, canViewContestAdminRoom, canAccessChatChannelRoom };
