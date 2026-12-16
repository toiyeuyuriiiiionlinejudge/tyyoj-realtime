# `tyyoj-realtime` Rooms, Security & Event Model

## 1. Socket Rooms & Authorization

- **Public Rooms**:
  - `judge_status_public` — Public redacted judge availability snapshots (`name`, `online`, `languages`).
  - `submissions_feed` — Live global submission stream updates.
  - `contests_feed` — Live contest listing and status updates.
  - `submission:<id>` — Per-submission live verdict and testcase ticks.
  - `contest:<key>` — Per-contest scoreboard and announcement updates.
- **Authenticated / Privileged Rooms**:
  - `user:<id>` (strict numeric `<id>` regex `^user:\d+$`) — Personal user notifications and private updates; requires bearer token verified via `TYYOJ_BACKEND_INTERNAL_URL/api/v2/auth/me` where `String(user.id) === <id>` or explicit `is_superuser` / `'owner'` / `'super_admin'` tier (no `is_staff` or `curator` bypass).
  - `admin` & `judge_status_admin` — Privileged admin updates and full unredacted judge infrastructure telemetry (`ping_ms`, `load`, `storage_roots`, `grading_slots`, etc.); restricted strictly to `owner`, `super_admin`, `is_superuser`, or explicit `view_judge` / `manage_judges` permissions (`is_staff`/`curator` alone are rejected).

## 2. Internal Broadcast Security (`POST /internal/broadcast`)

- Nginx on Port `7729` does **not** proxy `/internal/broadcast` externally; `tyyoj-realtime` accepts internal HTTP broadcast pushes strictly from `tyyoj-backend` (`127.0.0.1` in host dev or `tyyoj-net` in Podman).
- Shared secret comparison (`x-tyyoj-internal-key`) uses constant-time `crypto.timingSafeEqual` over fixed-length SHA-256 digests (`constantTimeStrEq`).
- **Topology**: `tyyoj-realtime` dispatches events using Socket.IO's in-memory adapter by default. Setting `TYYOJ_REDIS_URL` (or `REDIS_URL`) attaches `@socket.io/redis-adapter` on Redis 7.4 so multiple replicas share pub/sub fan-out. Redis connection failures (1000 ms connect timeout, bounded reconnects) log a warning and fall back to the in-memory adapter without crashing.

## 3. Health & Lifecycle

- `GET /health` and `GET /healthz` return `{"status":"ok","service":"tyyoj-realtime","environment":"...","redis_adapter":"connected"|"memory"}`.
- `redis_adapter` is `"connected"` only after both Redis pub/sub clients are ready and the adapter is attached; otherwise it remains `"memory"`.
- `SIGINT` and `SIGTERM` stop Socket.IO, close the HTTP server, and quit the Redis clients before the process exits.

