/**
 * @file Integration tests for Socket.IO room authorization and judge status redaction.
 */

const assert = require('assert');
const http = require('http');
const { io: Client } = require('socket.io-client');
const { server, canViewContestAdminRoom } = require('../src/server');

const TEST_PORT = 3999;
const AUTH_MOCK_PORT = 3998;
const SECRET = process.env.TYYOJ_INTERNAL_BROADCAST_SECRET || 'tyyoj-internal-realtime-secret';

const PVP_MATCH_UUID = '11111111-2222-4333-8444-555555555555';
const CHAT_CHANNEL_UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const pvpPresenceEvents = [];

let revoked = false;
const authMockServer = http.createServer((req, res) => {
  const auth = req.headers.authorization || '';
  if (req.url === '/api/v2/submission/123' || (req.url === '/api/v2/submission/777' && auth && !revoked)) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({data:{id:Number(req.url.split('/').pop())}}));
    return;
  }
  if (req.url === '/api/v2/auth/me') {
    if (auth === 'Bearer admin-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 1, username: 'admin', is_staff: true, is_superuser: true, admin_tier: 'owner', permissions: ['view_judge'] } }));
      return;
    }
    if (auth === 'Bearer staff-no-perms-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 3, username: 'curator_noperms', is_staff: true, is_superuser: false, admin_tier: 'curator', permissions: [] } }));
      return;
    }
    if (auth === 'Bearer user-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 2, username: 'contestant', is_staff: false, is_superuser: false, admin_tier: 'none', permissions: [] } }));
      return;
    }
    if (auth === 'Bearer organizer-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { id: 4, username: 'organizer', is_staff: false, is_superuser: false, admin_tier: 'none', permissions: [] } }));
      return;
    }
  }
  if (req.method === 'GET' && req.url === '/api/v2/contest-id/1/can-admin') {
    if (auth === 'Bearer admin-valid-token' || auth === 'Bearer organizer-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { allowed: true } }));
      return;
    }
    if (auth === 'Bearer user-valid-token' || auth === 'Bearer staff-no-perms-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { allowed: false } }));
      return;
    }
  }
  if (req.method === 'GET' && req.url === '/api/v2/contest-id/99/can-admin') {
    if (auth === 'Bearer admin-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { allowed: true } }));
      return;
    }
    if (auth === 'Bearer organizer-valid-token' || auth === 'Bearer user-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { allowed: false } }));
      return;
    }
    if (auth === 'Bearer staff-no-perms-token') {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden' }));
      return;
    }
  }
  if (req.method === 'GET' && req.url === '/api/v2/contest-id/2/can-admin') {
    if (auth === 'Bearer organizer-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ allowed: true }));
      return;
    }
    if (auth === 'Bearer user-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ allowed: false }));
      return;
    }
  }
  if (req.method === 'GET' && req.url === `/api/v2/pvp/match/${PVP_MATCH_UUID}`) {
    if (auth === 'Bearer user-valid-token' || auth === 'Bearer organizer-valid-token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', data: { match: { id: PVP_MATCH_UUID } } }));
      return;
    }
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Forbidden' }));
    return;
  }
  if (req.method === 'POST' && req.url === `/api/v2/pvp/match/${PVP_MATCH_UUID}/presence`) {
    let raw = '';
    req.on('data', (c) => { raw += c.toString('utf8'); });
    req.on('end', () => {
      pvpPresenceEvents.push({ auth, body: raw });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success' }));
    });
    return;
  }
  if (req.method === 'GET' && req.url && req.url.startsWith('/api/v2/chat/channels/access')) {
    if (req.url.includes(CHAT_CHANNEL_UUID) && (auth === 'Bearer user-valid-token' || auth === 'Bearer organizer-valid-token')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', allowed: true }));
      return;
    }
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ code: 'CHAT_LOCKED_IN_PVP', error: 'Chat locked during active PvP match' }));
    return;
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
  const staffNoPerms = Client(`http://127.0.0.1:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket'],
    auth: { token: 'staff-no-perms-token' },
  });
  const organizer = Client(`http://127.0.0.1:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket'],
    auth: { token: 'organizer-valid-token' },
  });

  await Promise.all([
    new Promise((r) => guest.on('connect', r)),
    new Promise((r) => regularUser.on('connect', r)),
    new Promise((r) => adminUser.on('connect', r)),
    new Promise((r) => staffNoPerms.on('connect', r)),
    new Promise((r) => organizer.on('connect', r)),
  ]);

  // 0b. Verify invalid handshake token is rejected
  await new Promise((resolve, reject) => {
    const bad = Client(`http://127.0.0.1:${TEST_PORT}`, {
      path: '/socket.io/',
      transports: ['websocket'],
      auth: { token: 'bad-invalid-token' },
    });
    bad.once('connect', () => {
      bad.disconnect();
      reject(new Error('Invalid handshake token was unexpectedly accepted'));
    });
    bad.once('connect_error', () => {
      bad.disconnect();
      resolve();
    });
    setTimeout(() => reject(new Error('Invalid handshake token rejection timeout')), 3000);
  });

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
            id: 1,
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
            auto_start: false,
            container_name: 'tyyoj-judge-prod',
            auto_start_disabled_by_crash: true,
            last_auto_start_at: '2026-01-01T00:01:00Z',
            last_crash_at: '2026-01-01T00:02:00Z',
            last_crash_reason: 'Container exited with code 137 (OOMKilled)',
            last_crash_error_id: 'ERR-20260101-DEAD01',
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
  for (const sensitiveKey of [
    'id',
    'ping_ms',
    'load',
    'storage_roots',
    'grading_slots',
    'description',
    'start_time',
    'is_blocked',
    'auto_start',
    'container_name',
    'auto_start_disabled_by_crash',
    'last_auto_start_at',
    'last_crash_at',
    'last_crash_reason',
    'last_crash_error_id',
  ]) {
    assert.strictEqual(pubMsg[sensitiveKey], undefined, `Public payload leaked top-level ${sensitiveKey}`);
    assert.strictEqual(pubMsg.judges[0][sensitiveKey], undefined, `Public judge leaked ${sensitiveKey}`);
  }

  assert.strictEqual(admMsg.judges[0].ping_ms, 1.8);
  assert.strictEqual(admMsg.judges[0].load, 0.42);
  assert.strictEqual(admMsg.judges[0].storage_roots, '/var/problems');
  assert.strictEqual(admMsg.judges[0].grading_slots, 4);
  assert.strictEqual(admMsg.judges[0].container_name, 'tyyoj-judge-prod');
  assert.strictEqual(admMsg.judges[0].auto_start_disabled_by_crash, true);
  assert.strictEqual(admMsg.judges[0].last_crash_error_id, 'ERR-20260101-DEAD01');

  // 5. Verify staff without permissions cannot join judge_status_admin, admin, or user:2; user:2 works for user 2 only
  await new Promise((resolve, reject) => {
    const expected = new Set([
      'staff:judge_status_admin',
      'staff:admin',
      'staff:user:2',
      'reg:admin',
      'reg:user:1',
    ]);
    const checkErr = (label) => (err) => {
      if (err && err.code === 'FORBIDDEN' && err.room) {
        expected.delete(`${label}:${err.room}`);
        if (expected.size === 0) resolve();
      }
    };
    const staffHandler = checkErr('staff');
    const regHandler = checkErr('reg');
    staffNoPerms.on('error', staffHandler);
    regularUser.on('error', regHandler);
    staffNoPerms.emit('join_room', 'judge_status_admin');
    staffNoPerms.emit('join_room', 'admin');
    staffNoPerms.emit('join_room', 'user:2');
    regularUser.emit('join_room', 'admin');
    regularUser.emit('join_room', 'user:1');
    setTimeout(() => reject(new Error(`Room ACL denial timeout: remaining=${[...expected].join(',')}`)), 3000);
  }).finally(() => {
    staffNoPerms.removeAllListeners('error');
    regularUser.removeAllListeners('error');
  });

  await new Promise((resolve, reject) => {
    let ok = 0;
    regularUser.once('joined', (d) => {
      if (d.room === 'user:2') {
        ok += 1;
        if (ok === 2) resolve();
      }
    });
    adminUser.once('joined', (d) => {
      if (d.room === 'admin') {
        ok += 1;
        if (ok === 2) resolve();
      }
    });
    regularUser.emit('join_room', 'user:2');
    adminUser.emit('join_room', 'admin');
    setTimeout(() => reject(new Error('Authorized room join timeout')), 3000);
  });

  // 6. Verify contest_admin:<contest_id> helper, room ACLs, malformed room rejection, and anticheat broadcasts
  assert.strictEqual(await canViewContestAdminRoom('organizer-valid-token', 'abc'), false);
  assert.strictEqual(await canViewContestAdminRoom(null, '1'), false);
  assert.strictEqual(await canViewContestAdminRoom('organizer-valid-token', '1'), true);
  assert.strictEqual(await canViewContestAdminRoom('organizer-valid-token', '2'), true);
  assert.strictEqual(await canViewContestAdminRoom('user-valid-token', '1'), false);
  assert.strictEqual(await canViewContestAdminRoom('user-valid-token', '2'), false);
  assert.strictEqual(await canViewContestAdminRoom('staff-no-perms-token', '99'), false);
  assert.strictEqual(await canViewContestAdminRoom('admin-valid-token', '99'), true);

  await new Promise((resolve, reject) => {
    const forbiddenPending = new Set([
      'guest:contest_admin:1',
      'reg:contest_admin:1',
      'staff:contest_admin:1',
      'staff:contest_admin:99',
      'org:contest_admin:99',
    ]);
    const invalidPending = new Set([
      'org:contest_admin:abc',
      'admin:contest_admin:',
    ]);
    const checkDone = () => {
      if (forbiddenPending.size === 0 && invalidPending.size === 0) resolve();
    };
    const onForbidden = (label) => (err) => {
      if (err && err.code === 'FORBIDDEN' && err.room) {
        forbiddenPending.delete(`${label}:${err.room}`);
        checkDone();
      }
    };
    const onInvalid = (label) => (err) => {
      if (err && !err.code && err.room !== undefined) {
        invalidPending.delete(`${label}:${err.room}`);
        checkDone();
      }
    };
    const rejectJoined = (label) => (d) => {
      if (d && String(d.room).startsWith('contest_admin:')) {
        reject(new Error(`${label} unexpectedly joined ${d.room}`));
      }
    };
    guest.on('error', onForbidden('guest'));
    regularUser.on('error', onForbidden('reg'));
    staffNoPerms.on('error', onForbidden('staff'));
    organizer.on('error', (err) => {
      onForbidden('org')(err);
      onInvalid('org')(err);
    });
    adminUser.on('error', onInvalid('admin'));
    guest.on('joined', rejectJoined('guest'));
    regularUser.on('joined', rejectJoined('reg'));
    staffNoPerms.on('joined', rejectJoined('staff'));

    guest.emit('join_room', 'contest_admin:1');
    regularUser.emit('join_room', 'contest_admin:1');
    staffNoPerms.emit('join_room', 'contest_admin:1');
    staffNoPerms.emit('join_room', 'contest_admin:99');
    organizer.emit('join_room', 'contest_admin:99');
    organizer.emit('join_room', 'contest_admin:abc');
    adminUser.emit('join_room', 'contest_admin:');

    setTimeout(
      () => reject(new Error(`contest_admin denial timeout: forbidden=${[...forbiddenPending]}, invalid=${[...invalidPending]}`)),
      3000,
    );
  }).finally(() => {
    guest.removeAllListeners('error');
    regularUser.removeAllListeners('error');
    staffNoPerms.removeAllListeners('error');
    organizer.removeAllListeners('error');
    adminUser.removeAllListeners('error');
    guest.removeAllListeners('joined');
    regularUser.removeAllListeners('joined');
    staffNoPerms.removeAllListeners('joined');
  });

  await new Promise((resolve, reject) => {
    let joinedCount = 0;
    const onJoined = (d) => {
      if (d.room === 'contest_admin:1' && d.success === true) {
        joinedCount += 1;
        if (joinedCount === 2) resolve();
      }
    };
    organizer.once('joined', onJoined);
    adminUser.once('joined', onJoined);
    organizer.once('error', (e) => reject(new Error(`Organizer rejected: ${JSON.stringify(e)}`)));
    adminUser.once('error', (e) => reject(new Error(`Admin rejected on contest_admin:1: ${JSON.stringify(e)}`)));
    organizer.emit('join_room', 'contest_admin:1');
    adminUser.emit('join_room', 'contest_admin:1');
    setTimeout(() => reject(new Error('Authorized contest_admin:1 join timeout')), 3000);
  });

  let leakedAnticheatEvent = null;
  for (const [label, sock] of [['guest', guest], ['regularUser', regularUser], ['staffNoPerms', staffNoPerms]]) {
    sock.on('anticheat_flag', (data) => {
      leakedAnticheatEvent = `${label} received anticheat_flag: ${JSON.stringify(data)}`;
    });
    sock.on('anticheat_ban', (data) => {
      leakedAnticheatEvent = `${label} received anticheat_ban: ${JSON.stringify(data)}`;
    });
  }

  const orgFlagPromise = new Promise((resolve) => organizer.once('anticheat_flag', resolve));
  const admFlagPromise = new Promise((resolve) => adminUser.once('anticheat_flag', resolve));
  const flagRes = await fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-tyyoj-internal-key': SECRET,
    },
    body: JSON.stringify({
      event: 'anticheat_flag',
      rooms: ['contest_admin:1'],
      payload: { contest_id: 1, submission_id: 42, similarity: 0.96 },
    }),
  });
  assert.strictEqual(flagRes.status, 200);
  const [orgFlag, admFlag] = await Promise.all([orgFlagPromise, admFlagPromise]);
  assert.strictEqual(orgFlag.submission_id, 42);
  assert.strictEqual(admFlag.submission_id, 42);

  const orgBanPromise = new Promise((resolve) => organizer.once('anticheat_ban', resolve));
  const admBanPromise = new Promise((resolve) => adminUser.once('anticheat_ban', resolve));
  const banRes = await fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-tyyoj-internal-key': SECRET,
    },
    body: JSON.stringify({
      event: 'anticheat_ban',
      rooms: ['contest_admin:1'],
      payload: { contest_id: 1, user_id: 2, reason: 'similarity_threshold_exceeded' },
    }),
  });
  assert.strictEqual(banRes.status, 200);
  const [orgBan, admBan] = await Promise.all([orgBanPromise, admBanPromise]);
  assert.strictEqual(orgBan.user_id, 2);
  assert.strictEqual(admBan.user_id, 2);

  await new Promise((r) => setTimeout(r, 100));
  assert.strictEqual(leakedAnticheatEvent, null, leakedAnticheatEvent || '');

  // 7. Verify live judging submission_update progress telemetry on submission:<id> and user:<id>
  regularUser.emit('join_room', 'submission:777');
  regularUser.emit('join_room', 'user:2');
  await new Promise((r) => setTimeout(r, 100));

  const subEvents = [];
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('submission_update progress test timed out')), 3000);
    regularUser.on('submission_update', (msg) => {
      if (msg && msg.submission_id === 777) {
        subEvents.push(msg);
        if (subEvents.length >= 2) {
          clearTimeout(timer);
          resolve();
        }
      }
    });

    fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-tyyoj-internal-key': SECRET,
      },
      body: JSON.stringify({
        event: 'submission_update',
        rooms: ['submission:777'],
        payload: {
          id: 777,
          submission_id: 777,
          status: 'judging',
          result: null,
          current_case: 3,
          total_cases: 5,
          passed_cases: 3,
          points: 60,
          max_points: 100,
          case_points: 240,
          case_total: 400,
          time_ms: 42.5,
          memory_kb: 2048,
          compile_error: '',
        },
      }),
    }).then(() =>
      fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-tyyoj-internal-key': SECRET,
        },
        body: JSON.stringify({
          event: 'submission_update',
          rooms: ['user:2'],
          payload: {
            id: 777,
            submission_id: 777,
            status: 'done',
            result: 'AC',
            verdict: 'AC',
            current_case: 5,
            total_cases: 5,
            passed_cases: 5,
            points: 100,
            max_points: 100,
            time_ms: 85.0,
            memory_kb: 4096,
            compile_error: '',
          },
        }),
      })
    ).catch(reject);
  });

  const judgingMsg = subEvents.find((m) => m.status === 'judging');
  const doneMsg = subEvents.find((m) => m.status === 'done');
  assert.ok(judgingMsg, 'Expected judging submission_update on submission:777');
  assert.strictEqual(judgingMsg.current_case, 3);
  assert.strictEqual(judgingMsg.total_cases, 5);
  assert.strictEqual(judgingMsg.passed_cases, 3);
  assert.strictEqual(judgingMsg.points, 60);
  assert.strictEqual(judgingMsg.max_points, 100);
  assert.strictEqual(judgingMsg.case_points, 240);
  assert.strictEqual(judgingMsg.case_total, 400);
  assert.strictEqual(judgingMsg.result, null);
  assert.ok(doneMsg, 'Expected done submission_update on user:2');
  revoked = true;
  const before = subEvents.length;
  const late = await fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
    method: 'POST',headers: {'Content-Type':'application/json','x-tyyoj-internal-key':SECRET},
    body:JSON.stringify({event:'submission_update', rooms:['user:2','submission:777'],payload:{id:777,submission_id:777,status:'done',result:'AC'}})
  });
  assert.strictEqual(late.status, 200);
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.strictEqual(subEvents.length,before,'revoked access suppresses delayed private events');

  assert.strictEqual(doneMsg.result, 'AC');
  assert.strictEqual(doneMsg.time_ms, 85);
  assert.strictEqual(doneMsg.memory_kb, 4096);
  assert.strictEqual(doneMsg.compile_error, '');

  // Verify PvP user & match room ACL + disconnect presence webhook
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for PvP room ACL checks')), 5000);
    let errorsSeen = 0;
    const checkDone = () => {
      if (errorsSeen >= 2) {
        clearTimeout(timer);
        resolve();
      }
    };
    const onErr = (err) => {
      if (err && err.code === 'FORBIDDEN') {
        errorsSeen += 1;
        checkDone();
      }
    };
    guest.once('error', onErr);
    staffNoPerms.once('error', onErr);
    guest.emit('join_room', 'pvp:user:2');
    staffNoPerms.emit('join_room', `pvp:match:${PVP_MATCH_UUID}`);
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for PvP participant join & broadcast')), 5000);
    let gotJoin = false;
    let gotEvent = false;
    const maybeResolve = () => {
      if (gotJoin && gotEvent) {
        clearTimeout(timer);
        resolve();
      }
    };
    regularUser.once('joined', (msg) => {
      if (msg.room === `pvp:match:${PVP_MATCH_UUID}`) {
        gotJoin = true;
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-tyyoj-internal-key': SECRET,
          },
          body: JSON.stringify({
            event: 'pvp_match_update',
            rooms: [`pvp:match:${PVP_MATCH_UUID}`],
            payload: { match_id: PVP_MATCH_UUID, status: 'active' },
          }),
        }).catch(reject);
      }
    });
    regularUser.once('pvp_match_update', (pl) => {
      if (pl && pl.match_id === PVP_MATCH_UUID) {
        gotEvent = true;
        maybeResolve();
      }
    });
    regularUser.emit('join_room', { room: `pvp:match:${PVP_MATCH_UUID}`, token: 'user-valid-token' });
  });

  // Verify PvP Ready-Check & Match-Found broadcasts on pvp:user:<id>
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for PvP ready-check events')), 5000);
    const seen = new Set();
    const expected = [
      'pvp_ready_check_created',
      'pvp_ready_check_update',
      'pvp_ready_check_cancelled',
      'pvp_match_found',
    ];
    for (const ev of expected) {
      regularUser.once(ev, (payload) => {
        if (payload && payload.ready_check_id === 'rc-test-1' || payload && payload.match_id === PVP_MATCH_UUID) {
          seen.add(ev);
          if (seen.size === expected.length) {
            clearTimeout(timer);
            resolve();
          }
        }
      });
    }
    regularUser.once('joined', (msg) => {
      if (msg.room !== 'pvp:user:2') return;
      Promise.all([
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'pvp_ready_check_created',
            rooms: ['pvp:user:2'],
            payload: { ready_check_id: 'rc-test-1', status: 'pending', ready_count: 0 },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'pvp_ready_check_update',
            rooms: ['pvp:user:2'],
            payload: { ready_check_id: 'rc-test-1', status: 'pending', ready_count: 1 },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'pvp_ready_check_cancelled',
            rooms: ['pvp:user:2'],
            payload: { ready_check_id: 'rc-test-1', status: 'cancelled', reason: 'opponent_declined' },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'pvp_match_found',
            rooms: ['pvp:user:2'],
            payload: { match_id: PVP_MATCH_UUID, mode: '1v1' },
          }),
        }),
      ]).catch(reject);
    });
    regularUser.emit('join_room', { room: 'pvp:user:2', token: 'user-valid-token' });
  });

  // Verify chat:channel & chat:user ACL + real-time chat events + presence room
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for chat room ACL & broadcasts')), 5000);
    let errSeen = 0;
    const onDenied = (err) => {
      if (err && (err.code === 'FORBIDDEN' || err.code === 'CHAT_LOCKED_IN_PVP')) {
        errSeen += 1;
        if (errSeen >= 2) {
          organizer.emit('join_room', { room: `chat:channel:${CHAT_CHANNEL_UUID}`, token: 'organizer-valid-token' });
        }
      }
    };
    guest.once('error', onDenied);
    staffNoPerms.once('error', onDenied);

    let gotMsg = false;
    let gotTyping = false;
    let gotReaction = false;
    let gotReceipt = false;
    const checkAll = () => {
      if (gotMsg && gotTyping && gotReaction && gotReceipt) {
        clearTimeout(timer);
        resolve();
      }
    };
    organizer.once('chat_message_created', (pl) => {
      if (pl && pl.channel_id === CHAT_CHANNEL_UUID && pl.message?.id === 101) {
        gotMsg = true;
        checkAll();
      }
    });
    organizer.once('chat_typing', (pl) => {
      if (pl && pl.channel_id === CHAT_CHANNEL_UUID && pl.user_id === 2) {
        gotTyping = true;
        checkAll();
      }
    });
    organizer.once('chat_reaction_updated', (pl) => {
      if (pl && pl.channel_id === CHAT_CHANNEL_UUID && pl.message_id === 101) {
        gotReaction = true;
        checkAll();
      }
    });
    organizer.once('chat_read_receipt', (pl) => {
      if (pl && pl.channel_id === CHAT_CHANNEL_UUID && pl.last_read_message_id === 101) {
        gotReceipt = true;
        checkAll();
      }
    });

    organizer.on('joined', (msg) => {
      if (msg.room !== `chat:channel:${CHAT_CHANNEL_UUID}`) return;
      Promise.all([
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'chat_message_created',
            rooms: [`chat:channel:${CHAT_CHANNEL_UUID}`],
            payload: { channel_id: CHAT_CHANNEL_UUID, message: { id: 101, content: 'hi' } },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'chat_typing',
            rooms: [`chat:channel:${CHAT_CHANNEL_UUID}`],
            payload: { channel_id: CHAT_CHANNEL_UUID, user_id: 2, username: 'contestant' },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'chat_reaction_updated',
            rooms: [`chat:channel:${CHAT_CHANNEL_UUID}`],
            payload: { channel_id: CHAT_CHANNEL_UUID, message_id: 101, reactions: [{ emoji: '👍', count: 1 }] },
          }),
        }),
        fetch(`http://127.0.0.1:${TEST_PORT}/internal/broadcast`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-tyyoj-internal-key': SECRET },
          body: JSON.stringify({
            event: 'chat_read_receipt',
            rooms: [`chat:channel:${CHAT_CHANNEL_UUID}`],
            payload: { channel_id: CHAT_CHANNEL_UUID, user_id: 2, last_read_message_id: 101 },
          }),
        }),
      ]).catch(reject);
    });

    guest.emit('join_room', 'chat:user:2');
    staffNoPerms.emit('join_room', `chat:channel:${CHAT_CHANNEL_UUID}`);
  });

  // Abrupt socket disconnect must notify backend presence='left'
  regularUser.disconnect();
  await new Promise((r) => setTimeout(r, 350));
  assert.ok(
    pvpPresenceEvents.some((ev) => ev.auth === 'Bearer user-valid-token' && ev.body.includes('left')),
    'Expected abrupt PvP socket disconnect to notify backend presence left'
  );

  guest.disconnect();
  staffNoPerms.disconnect();
  organizer.disconnect();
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
