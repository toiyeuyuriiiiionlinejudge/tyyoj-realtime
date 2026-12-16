# TYYOJ System Architecture Specification

## 1. High-Level Ingress and Routing Topology (Port 7729)

```
                            [ Client Browser / Cloudflared ]
                                           │
                               Port 7729 (HTTP / WebSocket)
                                           ▼
                           ┌───────────────────────────────┐
                           │      Nginx Reverse Proxy      │
                           │         (tyyoj-infra)         │
                           └───────┬───────┬───────┬───────┘
                                   │       │       │
                     /api/         │/socket.io/    │ / & /docs/
                   ┌───────────────┘       │       └───────────────┐
                   ▼                       ▼                       ▼
           ┌───────────────┐       ┌───────────────┐       ┌───────────────┐
           │ tyyoj-backend │──────▶│tyyoj-realtime │       │tyyoj-frontend │
           │  (Axum/Rust)  │ POST  │  (Socket.IO)  │       │  + tyyoj-docs │
           └───────┬───────┘/intern└───────┬───────┘       └───────────────┘
                   │al/broad               │
             TCP   │cast                   │ Optional Redis
            Bridge │ :9999                 │ Socket.IO adapter
                   │               ┌───────▼───────┐
                   │               │   Redis 7.4   │
                   ▼               │ Cache / RL /  │
           ┌───────────────┐       │ Socket.IO bus │
           │  tyyoj-judge  │       └───────────────┘
           │ (Linux ptrace │
           │   Sandbox)    │
           └───────────────┘
```

## 2. Ingress Port 7729 Mapping
- `/` -> `tyyoj-frontend` (Static SPA `index.html` + hashed zero-CDN assets + `/logo.webp`)
- `/docs/` -> `tyyoj-docs` (Bilingual offline Docsify portal)
- `/api/...` & `/avatars/...` -> `tyyoj-backend` (REST API v2, Auth, Admin, WebP Avatars, Cloudflared, Chunk Uploads)
- `/socket.io/...` -> `tyyoj-realtime` (Live submission updates, scoreboards)
- `/api/media/...` & `/camo/...` -> `tyyoj-media` (Offline KaTeX SVG renderer + HMAC Camo SSL image proxy)
- `/static/...` & `/media/...` -> Cached static & asset routes

## 3. Real-Time Fan-Out (Socket.IO + Optional Redis Adapter)

- `tyyoj-realtime` accepts backend pushes on the internal-only `POST /internal/broadcast` endpoint and fans them out to Socket.IO rooms.
- **Default**: a single replica uses Socket.IO's in-memory adapter; no Redis connection is attempted unless `TYYOJ_REDIS_URL` or `REDIS_URL` is explicitly configured.
- **Scaled**: when a Redis URL is set, the service connects a dedicated pub/sub client pair (`@socket.io/redis-adapter`) against Redis 7.4 so broadcasts reach clients on every replica.
- Connection attempts use a 1000 ms timeout with bounded reconnects. An unreachable Redis logs a warning and leaves the in-memory adapter active instead of crashing the process.
- `GET /health` reports `"redis_adapter": "connected" | "memory"`, and `SIGINT` / `SIGTERM` gracefully close Socket.IO and both Redis clients.

