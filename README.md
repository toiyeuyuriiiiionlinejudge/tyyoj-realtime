# `tyyoj-realtime` — Authenticated Socket.IO Real-Time Server

WebSocket & polling live event gateway for **Toi Yêu Yuri Online Judge (`TYYOJ`)**, listening internally on HTTP `:3000` and proxied behind Nginx at `/socket.io/` on Port `7729`.

---

## 🧩 Capabilities (`src/server.js`)

- **Authenticated Room Multiplexing**: Validates bearer tokens against `TYYOJ_BACKEND_INTERNAL_URL` (`/api/v2/auth/me`) before authorizing restricted rooms (`judge_status_admin`).
- **Role-Based Telemetry Redaction**: Automatically strips sensitive worker diagnostics (`ping_ms`, `load`, `storage_roots`, `grading_slots`, `/var/` filesystem paths, `start_time`) from public `judge_status_update` broadcasts.
- **Anti-Flood & Connection Rate Limiting**: Per-IP sliding connection caps (`30/min`), concurrent socket limits (`20`), and room join/leave flood throttles (`40 ops/10s`).
- **Constant-Time Internal Broadcast Auth**: `/internal/broadcast` is never exposed externally on Nginx Port `7729` and verifies `TYYOJ_INTERNAL_BROADCAST_SECRET` using SHA-256 + `crypto.timingSafeEqual`.
- **Health Endpoint**: `GET /health` reports active service status and normalized `environment` (`development`, `test`, or `production`).

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | Internal Socket.IO HTTP port |
| `TYYOJ_ENV` | `development` | `development` \| `test` \| `production` |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Redis pub/sub adapter URL |
| `TYYOJ_BACKEND_INTERNAL_URL` | `http://127.0.0.1:8000` | Internal Rust backend base URL for token validation |
| `TYYOJ_INTERNAL_BROADCAST_SECRET` | `tyyoj-internal-realtime-secret` | Shared internal broadcast secret |

---

## ✅ Syntax & Unit Tests

```bash
node --check src/server.js
npm test
```

See [Realtime Rooms & Events Guide](docs/REALTIME_PROTOCOL.md).
