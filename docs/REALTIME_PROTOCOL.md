# `tyyoj-realtime` Rooms, Security & Event Model

## 1. Socket Rooms & Authorization

- **`public` / `submissions` / `contest:<key>`**: Open to guests and authenticated users for live verdict ticks and public scoreboard updates.
- **`judge_status_admin`**: Restricted strictly to staff (`admin` / `super_admin` / `owner`). Guest or contestant attempts emit an authorization rejection event without leaking diagnostics.

## 2. Internal Broadcast Security (`POST /internal/broadcast`)

- Nginx on Port `7729` does **not** proxy `/internal/broadcast` externally; it accepts internal traffic strictly from `tyyoj-backend` (`127.0.0.1` in host dev or `tyyoj-net` in Podman).
- Shared secret comparison uses constant-time `crypto.timingSafeEqual` over fixed-length SHA-256 digests (`constantTimeStrEq`).
