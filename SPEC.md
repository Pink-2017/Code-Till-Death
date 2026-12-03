# Till Death V2 (`#TillDeath`) — Final Architecture & Technical Specification

> **Brand / Disguise:** `#TillDeath` (*Code Till Death — Quick Code Editor, Compiler & Logic Puzzles*)
> **Hosting:** Cloudflare Workers + Durable Objects (SQLite) on a custom domain (`your-domain.example`) with `X-Robots-Tag: noindex, nofollow, noarchive` and `robots.txt` disallowing all crawlers.

---

## 1. Visual Identity & UI (Exact V1 Preservation)
- **Theme:** Exact V1 dark terminal aesthetic (`#0a0a0a` background, `#1a1a1a` cards/bars, `#4ade80` green, `#60a5fa` blue handles, `#fbbf24` amber decrypt accents, `#dc2626` clear button, `Courier New` monospace).
- **Login Screen:** `🔧 Code Editor v2.4.1` with Room Alias, Handle (from `ALLOWED_HANDLES` secret), Personal PIN, Shared Room Key, and (for first-time claim only) Claim Code.
- **Header:** `Till Death • Advanced C++ Development` on the left; connection dot, `User: <handle> @ <room_alias>` (never displaying the room password), subtle `D` toggle, tiny `Err` panic button, and `🧹 Clear` on the right.
- **Stealth C++ Templates:** All 5 V1 C++ classes (`HashComputer`, `DataProcessor`, `NetworkManager`, `FileHandler`, `ThreadPool`) + `unsigned char buffer[]` hex preview for images — **zero plaintext comments**. Encrypted payloads live inside `string encoded = "..."` / `string payload = "..."`.
- **Composer:** `//Code` + green `Compile` button.
  - **Desktop:** `Enter` sends (respecting IME composition), `Shift+Enter` adds a newline.
  - **Mobile:** `Enter` adds a newline, `Compile` button sends.

---

## 2. Security, Identity & E2EE Architecture
- **Decoupled Room Identity:** Room ID is a public `roomAlias` (`env.CHAT_ROOM.idFromName(roomAlias)`), never derived from the room password.
- **Handle Claiming & Auth:**
  - Allowed handles: Configured via `ALLOWED_HANDLES` Worker secret.
  - First-time handle claim requires `CLAIM_SECRET` (stored in Cloudflare Worker Secrets) + chosen PIN, written atomically to SQLite with a server-side 16-byte random salt + PBKDF2 hash.
  - Login rate-limited: 5 failed PIN attempts trigger a 15-minute lockout.
  - Authenticated login issues an `HttpOnly; Secure; SameSite=Strict` session cookie + short-lived (30s) WebSocket upgrade ticket.
  - Worker validates exact `Origin` on WebSocket upgrades and authenticates all `/api/media/*` and `/api/push/*` routes.
- **Client-Side E2EE (Fail-Closed):**
  - If `!window.crypto?.subtle`, fail closed with `Compiler Error: Hardware Crypto Module Missing`.
  - Derive non-extractable `AES-GCM-256` key in JS memory only (`PBKDF2-SHA256`, 600,000 iterations, random 16-byte `kdf_salt_b64` from `room_meta`).
  - **Wrong-Key Canary:** Decrypt `canary_ct_b64` (`"TD_V2_OK"`) on login; if it fails, reject immediately with `Compiler Error: Invalid Header Key`.
  - **Ciphertext Envelope:** Fresh 96-bit IV per encryption + canonical UTF-8 AAD:
    `TDV2|<roomAlias>|<sender>|<clientEventId>|<msgType>|<keyVersion>`

---

## 3. Cloudflare Durable Object & SQLite Schema
Uses **WebSocket Hibernation API** (`ctx.acceptWebSocket` + `serializeAttachment({ handle, deviceId, sessionId })`) so idle rooms sleep at zero compute cost. Ephemeral events (`typing`, `ping`) broadcast without SQLite writes.

Respects Cloudflare Free-Tier limits (5 GB DO storage, 100k rows written/day, 100k DO requests/day, 8 MB SQL row/BLOB limit) by capping compressed E2EE media at `< 1 MB`, storing media in `media_blobs`, and fetching media on demand via `GET /api/media/:id`.

### SQLite Tables (per-room DO)
- `room_meta`: `id=1`, `room_alias`, `kdf_salt_b64`, `kdf_iterations`, `canary_iv_b64`, `canary_ct_b64`, `created_at`
- `members`: `handle`, `pin_salt_b64`, `pin_hash_b64`, `failed_attempts`, `locked_until`, `claimed_at`
- `sessions`: `session_id`, `handle`, `device_id`, `expires_at`, `created_at`
- `messages`: `seq` (AUTOINCREMENT), `client_event_id` (UNIQUE UUIDv4), `sender`, `msg_type` (`text` | `image`), `key_version`, `template_idx` (`0..4`), `reply_to_seq`, `iv_b64`, `ciphertext_b64`, `media_id`, `is_deleted`, `deleted_at`, `created_at`
- `media_blobs`: `media_id`, `uploader`, `iv_b64`, `ciphertext` (BLOB), `byte_size`, `created_at`
- `reactions`: `seq` (AUTOINCREMENT), `target_msg_seq`, `sender`, `iv_b64`, `ciphertext_b64`, `is_removed`, `updated_at`, `UNIQUE(target_msg_seq, sender)`
- `read_cursors`: `handle`, `last_read_seq` (high-water mark UPSERT), `updated_at`
- `push_subscriptions`: `device_id`, `handle`, `endpoint`, `p256dh`, `auth`, `updated_at`

---

## 4. Panic, `renderEpoch` & Auto-Lock State Machine
- **Panic Triggers:** `Esc` (desktop), `Err` button (header), or double-tap on messages (mobile).
- **Synchronous `triggerPanic()` Sequence:**
  1. Increment `state.renderEpoch++` (aborts all in-flight `async` decrypts and media fetches).
  2. Set `globalDecrypt = false`, clear `peekedSeqs`.
  3. Revoke all `ObjectURL`s in `activeObjectUrls`.
  4. Blur `document.activeElement` (closes mobile keyboard), clear/stash draft input & reply banner.
  5. Scrub DOM back to locked C++ templates.
  6. Show fake **Compiler Error / Stack Overflow** overlay (dismissed *only* via subtle `Retry Build` button or double-tapping the error title, returning to locked C++ view).
- **Auto-Lock:** Locks back to C++ view after 2 minutes idle or on `visibilitychange` (`hidden`).

---

## 5. Mobile PWA & Stealth Web Push
- **PWA:** `manifest.json` (`#TillDeath`, `display: standalone`, dark `</>` icons) + `sw.js` (caches static app shell only, never `/api/*`).
- **Stealth Push:** Generic payload & visible text (`Terminal CPP — Build ready`), sent via Web Crypto VAPID signing only when target handle has 0 open WebSockets.
- **iOS vs Android:** iOS 16.4+ requires Home Screen PWA launch + direct-tap "Enable Build Alerts" button; Android Chrome supports in-tab + installed. Tapping any notification opens into the locked C++ view.

---

## 6. Phased Build Plan
- **Phase 1 — Core Security, Auth, V1 UI & Real-Time Text:** `wrangler.toml`, `src/index.ts`, `src/room-do.ts` (SQLite + auth + WS Hibernation), `public/crypto.js` (PBKDF2 + AES-GCM + AAD + canary + fail-closed), `public/templates.js` (5 C++ templates), `public/app.js` (delta sync, `D` toggle, `👁️`/`🙈`, `🧹 Clear`, `Enter`/`Shift+Enter`, online dot, `// compiling...`), and `public/index.html` + `public/style.css` (exact V1 UI).
- **Phase 2 — Rich Messaging, E2EE Media & Panic Hardening:** `reply_to_seq`, `reactions`, `read_cursors`, `delete` tombstones, canvas-compressed E2EE photos via `/api/media`, `renderEpoch` race guard, 2-min + `visibilitychange` auto-lock, and fake Compiler Error Panic overlay.
- **Phase 3 — Android & iOS PWA + Stealth Web Push + Cloudflare Deploy:** `manifest.json`, `sw.js`, `src/webpush.ts`, iOS Home Screen alert opt-in, and live deploy via Wrangler.
