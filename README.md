# `tyyoj-realtime` — Authenticated Socket.IO Real-Time Server

WebSocket & polling live event gateway for **Toi Yêu Yuri Online Judge (`TYYOJ`)**, listening internally on HTTP `:3000` and proxied behind Nginx at `/socket.io/` on Port `7729`.

---

## 🧩 Capabilities (`src/server.js`)

- **Authenticated Handshake & Room Multiplexing**: Validates bearer tokens (`auth.token`, `Authorization: Bearer`, `tyyoj_token`/`tyyoj_session` cookies) at connection handshake (`io.use`) and against `TYYOJ_BACKEND_INTERNAL_URL` (`/api/v2/auth/me`) before authorizing restricted rooms (`admin`, `judge_status_admin`, numeric `user:<id>`), with zero `is_staff`/`curator` bypasses.
- **Role-Based Telemetry Redaction**: Automatically strips sensitive worker diagnostics (`ping_ms`, `load`, `storage_roots`, `grading_slots`, `description`, `is_blocked`, `start_time`) from public `judge_status_update` broadcasts (`judge_status_public`), while delivering full telemetry to `judge_status_admin`.
- **Anti-Flood & Connection Rate Limiting**: Per-IP sliding connection caps (`30/min`) with expired IP history pruning, concurrent socket limits (`20`), and room join/leave flood throttles (`40 ops/10s`).
- **Constant-Time Internal Broadcast Auth**: `/internal/broadcast` is never exposed externally on Nginx Port `7729` and verifies `TYYOJ_INTERNAL_BROADCAST_SECRET` using SHA-256 + `crypto.timingSafeEqual`.
- **Single-Node Default, Optional Redis Fan-Out**: Runs with Socket.IO's in-memory adapter by default. Setting `TYYOJ_REDIS_URL` (or `REDIS_URL`) attaches `@socket.io/redis-adapter` with Redis 7.4 pub/sub, using a 1000 ms connect timeout and bounded reconnect attempts; if Redis is unreachable the service logs a warning and keeps the in-memory adapter instead of crashing.
- **Health Endpoint**: `GET /health` (and `/healthz`) reports active service status, normalized `environment` (`development`, `test`, or `production`), and the adapter mode as `redis_adapter: "connected" | "memory"`.
- **Graceful Shutdown**: `SIGINT` / `SIGTERM` close Socket.IO connections and the HTTP server, then quit the Redis pub/sub clients before exiting.

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | Internal Socket.IO HTTP port |
| `TYYOJ_ENV` | `development` | `development` \| `test` \| `production` (also checks `TYYOJ_ENVIRONMENT`) |
| `TYYOJ_BACKEND_INTERNAL_URL` | `http://127.0.0.1:8000` | Internal Rust backend base URL for token validation |
| `TYYOJ_INTERNAL_BROADCAST_SECRET` | `tyyoj-internal-realtime-secret` | Shared internal broadcast secret |
| `TYYOJ_CORS_ORIGIN` | `*` | Optional comma-separated list of allowed Socket.IO CORS origins |
| `TYYOJ_REDIS_URL` | _(unset)_ | Preferred Redis URL for the optional Socket.IO pub/sub adapter (for example `redis://127.0.0.1:6379/0`) |
| `REDIS_URL` | _(unset)_ | Fallback Redis URL when `TYYOJ_REDIS_URL` is not set; leaving both unset keeps the in-memory adapter |

> Redis is optional: connection attempts time out after 1000 ms and fall back to the in-memory adapter with a warning, so local development and isolated tests never require a running Redis instance.

---

## ✅ Syntax & Unit Tests

```bash
node --check src/server.js
npm test
```

See [Realtime Rooms & Events Guide](docs/REALTIME_PROTOCOL.md).
