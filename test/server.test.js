/**
 * @file Integration tests for Socket.IO room authorization and judge status redaction.
 */

const assert = require('assert');
const http = require('http');
const { io: Client } = require('socket.io-client');
const { server } = require('../src/server');

const TEST_PORT = 3999;
const AUTH_MOCK_PORT = 3998;
const SECRET = process.env.TYYOJ_INTERNAL_BROADCAST_SECRET || 'tyyoj-internal-realtime-secret';

const authMockServer = http.createServer((req, res) => {
  if (req.url === '/api/v2/auth/me') {
    const auth = req.headers.authorization || '';
    if (auth === 'Bearer admin-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 1, username: 'admin', is_staff: true, is_superuser: true, permissions: ['view_judge'] } }));
      return;
    }
    if (auth === 'Bearer user-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 2, username: 'contestant', is_staff: false, is_superuser: false, permissions: [] } }));
      return;
    }
  }
  res.writeHead(401, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Unauthorized' }));
});

/** Runs the Socket.IO room ACL and payload redaction verification suite. */
async function run() {
  process.env.TYYOJ_BACKEND_INTERNAL_URL = `http://127.0.0.1:${AUTH_MOCK_PORT}`;

  await new Promise((resolve) => authMockServer.listen(AUTH_MOCK_PORT, '127.0.0.1', resolve));
  await new Promise((resolve) => server.listen(TEST_PORT, '127.0.0.1', resolve));

  // 0. Verify /health reports a valid Socket.IO adapter mode.
  const healthRes = await fetch(`http://127.0.0.1:${TEST_PORT}/health`);
  assert.strictEqual(healthRes.status, 200);
  const health = await healthRes.json();
  assert.ok(
    health.redis_adapter === 'connected' || health.redis_adapter === 'memory',
    `Unexpected redis_adapter value: ${health.redis_adapter}`,
  );

  const guest = Client(`http://127.0.0.1:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket'],
  });
  const regularUser = Client(`http://127.0.0.1:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket'],
    auth: { token: 'user-valid-token' },
  });
  const adminUser = Client(`http://127.0.0.1:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket'],
    auth: { token: 'admin-valid-token' },
  });

  await Promise.all([
    new Promise((r) => guest.on('connect', r)),
    new Promise((r) => regularUser.on('connect', r)),
    new Promise((r) => adminUser.on('connect', r)),
  ]);

  // 1. Verify submission room & public judge room join
  await new Promise((resolve, reject) => {
    const joined = new Set();
    guest.on('joined', (data) => {
      joined.add(data.room);
      if (joined.has('submission:123') && joined.has('judge_status_public')) {
        resolve();
      }
    });
    guest.emit('join_room', 'submission:123');
    guest.emit('join_room', 'judge_status_public');
    setTimeout(() => reject(new Error('Guest public join timeout')), 3000);
  });

  // 2. Verify guest and regular user are strictly rejected from judge_status_admin
  await new Promise((resolve, reject) => {
    let errors = 0;
    const onErr = (err) => {
      assert.strictEqual(err.room, 'judge_status_admin');
      errors += 1;
      if (errors === 2) resolve();
    };
    guest.once('error', onErr);
    regularUser.once('error', onErr);
    guest.once('joined', (d) => reject(new Error(`Guest unexpectedly joined ${d.room}`)));
    regularUser.once('joined', (d) => reject(new Error(`Non-admin unexpectedly joined ${d.room}`)));
    guest.emit('join_room', 'judge_status_admin');
    regularUser.emit('join_room', 'judge_status_admin');
    setTimeout(() => reject(new Error('Non-admin rejection timeout')), 3000);
  });

  // 3. Verify admin successfully joins judge_status_admin
  await new Promise((resolve, reject) => {
    adminUser.once('joined', (d) => {
      assert.strictEqual(d.room, 'judge_status_admin');
      assert.strictEqual(d.success, true);
      resolve();
    });
    adminUser.once('error', (e) => reject(new Error(`Admin rejected: ${JSON.stringify(e)}`)));
    adminUser.emit('join_room', 'judge_status_admin');
    setTimeout(() => reject(new Error('Admin join timeout')), 3000);
  });

  // 4. Verify internal broadcast sends strictly redacted payload to public and full telemetry to admin
  const publicUpdatePromise = new Promise((resolve) => guest.once('judge_status_update', resolve));
  const adminUpdatePromise = new Promise((resolve) => adminUser.once('judge_status_update', resolve));

  const res = await fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-tyyoj-internal-key': SECRET,
    },
    body: JSON.stringify({
      event: 'judge_status_update',
      rooms: [],
      payload: {
        judges: [
          {
            name: 'tyyoj-judge-1',
            online: true,
            languages: ['cpp', 'python3'],
            ping_ms: 1.8,
            load: 0.42,
            storage_roots: '/var/problems',
            grading_slots: 4,
            description: 'Internal Linux Node',
            is_blocked: false,
            start_time: '2026-01-01T00:00:00Z',
          },
        ],
        changed_judge: 'tyyoj-judge-1',
        online: true,
        ping_ms: 1.8,
        load: 0.42,
        storage_roots: '/var/problems',
        grading_slots: 4,
      },
    }),
  });
  assert.strictEqual(res.status, 200);

  const [pubMsg, admMsg] = await Promise.all([publicUpdatePromise, adminUpdatePromise]);
  assert.strictEqual(pubMsg.judges[0].name, 'tyyoj-judge-1');
  assert.strictEqual(pubMsg.judges[0].online, true);
  assert.deepStrictEqual(pubMsg.judges[0].languages, ['cpp', 'python3']);
  for (const sensitiveKey of ['ping_ms', 'load', 'storage_roots', 'grading_slots', 'description', 'start_time', 'is_blocked']) {
    assert.strictEqual(pubMsg[sensitiveKey], undefined, `Public payload leaked top-level ${sensitiveKey}`);
    assert.strictEqual(pubMsg.judges[0][sensitiveKey], undefined, `Public judge leaked ${sensitiveKey}`);
  }

  assert.strictEqual(admMsg.judges[0].ping_ms, 1.8);
  assert.strictEqual(admMsg.judges[0].load, 0.42);
  assert.strictEqual(admMsg.judges[0].storage_roots, '/var/problems');
  assert.strictEqual(admMsg.judges[0].grading_slots, 4);

  guest.disconnect();
  regularUser.disconnect();
  adminUser.disconnect();
  server.close(() => {
    authMockServer.close(() => {
      console.log('Socket.IO unit & security redaction tests passed.');
      process.exit(0);
    });
  });
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
