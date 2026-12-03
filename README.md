# Code Editor v2.4.1 (`#TillDeath`)

Stealth end-to-end encrypted chat disguised as a dark C++ development terminal, built on **Cloudflare Workers + Durable Objects (SQLite)**.

## Features
- **Exact V1 Terminal Disguise:** `HashComputer`, `DataProcessor`, `NetworkManager`, `FileHandler`, `ThreadPool`, and `uint8_t frame_buf[]` hex dumps — zero plaintext in the code view.
- **Client-Side E2EE:** `PBKDF2-SHA256` (600k iterations) + `AES-GCM-256` with canonical AAD and `"TD_V2_OK"` wrong-key canary.
- **Handle Identity:** Allowlisted handles (configured via `ALLOWED_HANDLES` secret) with salted PBKDF2 PINs, 5-attempt lockout, and `HttpOnly` sessions.
- **Real-Time & Rich:** Hibernation WebSockets, replies, encrypted emoji reactions, high-water mark `Seen` receipts, Delete for everyone, and compressed E2EE photos.
- **Panic & Auto-Lock:** `Esc` / `Err` / double-tap snaps back to C++ view and opens a fake `g++` segmentation fault overlay; 2-minute idle + tab-switch auto-lock.
- **Mobile PWA & Push:** Installable Android/iOS PWA (`#TillDeath`) with generic `Terminal CPP — Build ready` Web Push alerts.

## Local Development
1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy the example env file and set your local claim secret:
   ```bash
   cp .dev.vars.example .dev.vars
   ```
3. Run locally:
   ```bash
   npm run dev
   ```
4. Typecheck:
   ```bash
   npm run typecheck
   ```

## Architecture & Deployment
- Full technical spec: [SPEC.md](./SPEC.md)
- Cloudflare Workers deploy guide: [DEPLOY.md](./DEPLOY.md)
