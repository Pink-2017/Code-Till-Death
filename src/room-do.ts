import { DurableObject } from 'cloudflare:workers';
import {
  LOCKOUT_DURATION_MS,
  LOCKOUT_THRESHOLD,
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  WS_TICKET_TTL_MS,
  buildSessionCookie,
  getAllowedHandles,
  hashPin,
  parseCookies,
  randomBase64,
  randomHex,
  timingSafeEqual,
} from './auth';
import type { Env } from './index';
import { isValidPushEndpoint, sendGenericVapidPush } from './webpush';

interface WsAttachment {
  handle: string;
  deviceId: string;
  sessionId: string;
}

interface WsTicketEntry {
  handle: string;
  deviceId: string;
  sessionId: string;
  expiresAt: number;
}

export class ChatRoom extends DurableObject<Env> {
  private sql: SqlStorage;
  private authQueue: Promise<unknown> = Promise.resolve();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;

    ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS room_meta (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          room_alias TEXT NOT NULL,
          kdf_salt_b64 TEXT NOT NULL,
          kdf_iterations INTEGER NOT NULL DEFAULT 600000,
          canary_iv_b64 TEXT NOT NULL,
          canary_ct_b64 TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS members (
          handle TEXT PRIMARY KEY,
          pin_salt_b64 TEXT NOT NULL,
          pin_hash_b64 TEXT NOT NULL,
          failed_attempts INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0,
          claimed_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
          session_id TEXT PRIMARY KEY,
          handle TEXT NOT NULL REFERENCES members(handle),
          device_id TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          client_event_id TEXT NOT NULL UNIQUE,
          sender TEXT NOT NULL REFERENCES members(handle),
          msg_type TEXT NOT NULL CHECK (msg_type IN ('text', 'image')),
          key_version INTEGER NOT NULL DEFAULT 1,
          template_idx INTEGER NOT NULL,
          reply_to_seq INTEGER REFERENCES messages(seq),
          iv_b64 TEXT NOT NULL,
          ciphertext_b64 TEXT NOT NULL,
          media_id TEXT,
          is_deleted INTEGER NOT NULL DEFAULT 0,
          deleted_at INTEGER,
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_messages_seq ON messages(seq);

        CREATE TABLE IF NOT EXISTS media_blobs (
          media_id TEXT PRIMARY KEY,
          uploader TEXT NOT NULL REFERENCES members(handle),
          iv_b64 TEXT NOT NULL,
          ciphertext BLOB NOT NULL,
          byte_size INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS reactions (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          target_msg_seq INTEGER NOT NULL REFERENCES messages(seq),
          sender TEXT NOT NULL REFERENCES members(handle),
          iv_b64 TEXT NOT NULL,
          ciphertext_b64 TEXT NOT NULL,
          is_removed INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL,
          UNIQUE(target_msg_seq, sender)
        );

        CREATE TABLE IF NOT EXISTS read_cursors (
          handle TEXT PRIMARY KEY REFERENCES members(handle),
          last_read_seq INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS push_subscriptions (
          device_id TEXT PRIMARY KEY,
          handle TEXT NOT NULL REFERENCES members(handle),
          endpoint TEXT NOT NULL,
          p256dh TEXT NOT NULL,
          auth TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ws_tickets (
          ticket TEXT PRIMARY KEY,
          handle TEXT NOT NULL,
          device_id TEXT NOT NULL,
          session_id TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
      `);
    });
  }

  private runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.authQueue.then(fn, fn);
    this.authQueue = next.catch(() => {});
    return next;
  }

  private getRoomMeta() {
    const rows = this.sql.exec('SELECT * FROM room_meta WHERE id = 1').toArray();
    return rows[0] ?? null;
  }

  private issueSessionAndTicket(handle: string, deviceId: string) {
    const now = Date.now();
    const sessionId = randomHex(32);
    const expiresAt = now + SESSION_TTL_MS;

    this.sql.exec(
      'INSERT INTO sessions (session_id, handle, device_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
      sessionId,
      handle,
      deviceId,
      expiresAt,
      now
    );

    // Prune expired sessions and tickets opportunistically
    this.sql.exec('DELETE FROM sessions WHERE expires_at < ?', now);
    this.sql.exec('DELETE FROM ws_tickets WHERE expires_at < ?', now);

    const wsTicket = randomHex(24);
    this.sql.exec(
      'INSERT INTO ws_tickets (ticket, handle, device_id, session_id, expires_at) VALUES (?, ?, ?, ?, ?)',
      wsTicket,
      handle,
      deviceId,
      sessionId,
      now + WS_TICKET_TTL_MS
    );

    return { sessionId, wsTicket };
  }

  private verifyClaimSecret(provided: string): boolean {
    const expected = this.env.CLAIM_SECRET || '';
    if (!expected || !provided) return false;
    return timingSafeEqual(provided, expected);
  }

  private getSessionFromRequest(
    request: Request
  ): { sessionId: string; handle: string; deviceId: string } | null {
    const cookies = parseCookies(request.headers.get('Cookie'));
    const sid = cookies[SESSION_COOKIE_NAME];
    if (!sid) return null;
    const rows = this.sql
      .exec('SELECT session_id, handle, device_id, expires_at FROM sessions WHERE session_id = ?', sid)
      .toArray();
    if (!rows.length || Number(rows[0].expires_at) <= Date.now()) return null;
    return {
      sessionId: String(rows[0].session_id),
      handle: String(rows[0].handle),
      deviceId: String(rows[0].device_id),
    };
  }

  private async notifyOfflineHandles(senderHandle: string): Promise<void> {
    const pub = this.env.VAPID_PUBLIC_KEY || '';
    const priv = this.env.VAPID_PRIVATE_KEY || '';
    if (!pub || !priv) return;

    const subject = this.env.VAPID_SUBJECT || 'mailto:admin@example.com';
    const online = new Set(this.getOnlineHandles());
    const subs = this.sql.exec('SELECT device_id, handle, endpoint FROM push_subscriptions').toArray();

    for (const sub of subs) {
      const h = String(sub.handle);
      if (h === senderHandle || online.has(h)) continue;
      const status = await sendGenericVapidPush(String(sub.endpoint), pub, priv, subject).catch(
        () => 0
      );
      if (status === 404 || status === 410) {
        this.sql.exec('DELETE FROM push_subscriptions WHERE device_id = ?', String(sub.device_id));
      }
    }
  }

  private isSessionValid(sessionId: string): boolean {
    const rows = this.sql
      .exec('SELECT expires_at FROM sessions WHERE session_id = ?', sessionId)
      .toArray();
    if (!rows.length) return false;
    return Number(rows[0].expires_at) > Date.now();
  }

  private getOnlineHandles(): string[] {
    const set = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as WsAttachment | null;
      if (att?.handle) set.add(att.handle);
    }
    return Array.from(set);
  }

  private broadcast(payload: unknown, exclude?: WebSocket) {
    const raw = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      try {
        ws.send(raw);
      } catch {
        // Ignore closed socket; webSocketClose handles cleanup
      }
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const roomAlias = request.headers.get('X-Room-Alias') || '';
    const isHttps = url.protocol === 'https:';

    if (url.pathname === '/api/room/status' && request.method === 'GET') {
      const meta = this.getRoomMeta();
      const claimed = this.sql
        .exec('SELECT handle FROM members')
        .toArray()
        .map((r) => String(r.handle));
      return Response.json({
        initialized: Boolean(meta),
        claimedHandles: claimed,
      });
    }

    if (url.pathname === '/api/room/init' && request.method === 'POST') {
      const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
      if (!body || !this.verifyClaimSecret(String(body.claimSecret || ''))) {
        return Response.json({ error: 'Invalid claim secret' }, { status: 403 });
      }
      if (this.getRoomMeta()) {
        return Response.json({ error: 'Room already initialized' }, { status: 409 });
      }

      const kdfSaltB64 = String(body.kdfSaltB64 || '');
      const kdfIterations = Number(body.kdfIterations || 600000);
      const canaryIvB64 = String(body.canaryIvB64 || '');
      const canaryCtB64 = String(body.canaryCtB64 || '');

      if (!kdfSaltB64 || !canaryIvB64 || !canaryCtB64 || kdfIterations < 100000) {
        return Response.json({ error: 'Invalid room crypto parameters' }, { status: 400 });
      }

      this.sql.exec(
        `INSERT INTO room_meta (id, room_alias, kdf_salt_b64, kdf_iterations, canary_iv_b64, canary_ct_b64, created_at)
         VALUES (1, ?, ?, ?, ?, ?, ?)`,
        roomAlias,
        kdfSaltB64,
        kdfIterations,
        canaryIvB64,
        canaryCtB64,
        Date.now()
      );

      return Response.json({ ok: true });
    }

    if (url.pathname === '/api/auth/claim' && request.method === 'POST') {
      return this.runSerialized(async () => {
        const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
        if (!body || !this.verifyClaimSecret(String(body.claimSecret || ''))) {
          return Response.json({ error: 'Invalid claim secret' }, { status: 403 });
        }

        const meta = this.getRoomMeta();
        if (!meta) {
          return Response.json({ error: 'Room not initialized yet' }, { status: 409 });
        }

        const handle = String(body.handle || '').trim();
        const pin = String(body.pin || '');
        const deviceId = String(body.deviceId || randomHex(16)).slice(0, 64);

        if (!getAllowedHandles(this.env.ALLOWED_HANDLES).has(handle) || pin.length < 4 || pin.length > 64) {
          return Response.json({ error: 'Valid handle and PIN (4-64 chars) required' }, { status: 400 });
        }

        const existing = this.sql.exec('SELECT handle FROM members WHERE handle = ?', handle).toArray();
        if (existing.length > 0) {
          return Response.json({ error: 'Handle already claimed' }, { status: 409 });
        }

        const pinSalt = randomBase64(16);
        const pinHash = await hashPin(pin, pinSalt);

        this.sql.exec(
          'INSERT INTO members (handle, pin_salt_b64, pin_hash_b64, claimed_at) VALUES (?, ?, ?, ?)',
          handle,
          pinSalt,
          pinHash,
          Date.now()
        );

        const { sessionId, wsTicket } = this.issueSessionAndTicket(handle, deviceId);
        const cookie = buildSessionCookie(sessionId, isHttps, Math.floor(SESSION_TTL_MS / 1000));

        return Response.json(
          {
            ok: true,
            handle,
            deviceId,
            wsTicket,
            roomMeta: {
              roomAlias: meta.room_alias,
              kdfSaltB64: meta.kdf_salt_b64,
              kdfIterations: meta.kdf_iterations,
              canaryIvB64: meta.canary_iv_b64,
              canaryCtB64: meta.canary_ct_b64,
            },
          },
          { headers: { 'Set-Cookie': cookie } }
        );
      });
    }

    if (url.pathname === '/api/auth/login' && request.method === 'POST') {
      return this.runSerialized(async () => {
        const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
        const meta = this.getRoomMeta();
        if (!meta) {
          return Response.json({ error: 'Room not initialized' }, { status: 404 });
        }

        const handle = String(body?.handle || '').trim();
        const pin = String(body?.pin || '');
        const deviceId = String(body?.deviceId || randomHex(16)).slice(0, 64);

        if (!getAllowedHandles(this.env.ALLOWED_HANDLES).has(handle) || !pin || pin.length > 64) {
          return Response.json({ error: 'Invalid credentials' }, { status: 400 });
        }

        const rows = this.sql.exec('SELECT * FROM members WHERE handle = ?', handle).toArray();
        if (!rows.length) {
          return Response.json({ error: 'Handle not claimed yet' }, { status: 401 });
        }

        const member = rows[0];
        const now = Date.now();
        if (Number(member.locked_until) > now) {
          const waitMin = Math.ceil((Number(member.locked_until) - now) / 60000);
          return Response.json({ error: `Locked out. Try again in ${waitMin}m.` }, { status: 429 });
        }

        const computed = await hashPin(pin, String(member.pin_salt_b64));
        if (!timingSafeEqual(computed, String(member.pin_hash_b64))) {
          const attempts = Number(member.failed_attempts) + 1;
          const lockUntil = attempts >= LOCKOUT_THRESHOLD ? now + LOCKOUT_DURATION_MS : 0;
          this.sql.exec(
            'UPDATE members SET failed_attempts = ?, locked_until = ? WHERE handle = ?',
            attempts >= LOCKOUT_THRESHOLD ? 0 : attempts,
            lockUntil,
            handle
          );
          return Response.json({ error: 'Invalid PIN' }, { status: 401 });
        }

        this.sql.exec(
          'UPDATE members SET failed_attempts = 0, locked_until = 0 WHERE handle = ?',
          handle
        );

        const { sessionId, wsTicket } = this.issueSessionAndTicket(handle, deviceId);
        const cookie = buildSessionCookie(sessionId, isHttps, Math.floor(SESSION_TTL_MS / 1000));

        return Response.json(
          {
            ok: true,
            handle,
            deviceId,
            wsTicket,
            roomMeta: {
              roomAlias: meta.room_alias,
              kdfSaltB64: meta.kdf_salt_b64,
              kdfIterations: meta.kdf_iterations,
              canaryIvB64: meta.canary_iv_b64,
              canaryCtB64: meta.canary_ct_b64,
            },
          },
          { headers: { 'Set-Cookie': cookie } }
        );
      });
    }

    if (url.pathname === '/api/auth/ws-ticket' && request.method === 'POST') {
      const session = this.getSessionFromRequest(request);
      if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });
      const meta = this.getRoomMeta();
      const now = Date.now();
      const wsTicket = randomHex(24);
      this.sql.exec(
        'INSERT INTO ws_tickets (ticket, handle, device_id, session_id, expires_at) VALUES (?, ?, ?, ?, ?)',
        wsTicket,
        session.handle,
        session.deviceId,
        session.sessionId,
        now + WS_TICKET_TTL_MS
      );
      return Response.json({
        wsTicket,
        handle: session.handle,
        roomAlias: meta ? meta.room_alias : roomAlias,
      });
    }

    if (url.pathname === '/api/auth/logout' && request.method === 'POST') {
      const session = this.getSessionFromRequest(request);
      if (session) {
        this.sql.exec('DELETE FROM sessions WHERE session_id = ?', session.sessionId);
        this.sql.exec('DELETE FROM push_subscriptions WHERE device_id = ?', session.deviceId);
      }
      const expiredCookie = buildSessionCookie('', isHttps, 0);
      return Response.json({ ok: true }, { headers: { 'Set-Cookie': expiredCookie } });
    }

    if (url.pathname === '/api/push/subscribe' && request.method === 'POST') {
      const session = this.getSessionFromRequest(request);
      if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });

      const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
      const endpoint = String(body?.endpoint || '');
      const p256dh = String(body?.p256dh || '');
      const auth = String(body?.auth || '');

      if (!isValidPushEndpoint(endpoint) || !p256dh || !auth) {
        return Response.json({ error: 'Invalid push subscription' }, { status: 400 });
      }

      this.sql.exec(
        `INSERT INTO push_subscriptions (device_id, handle, endpoint, p256dh, auth, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET
           handle = excluded.handle,
           endpoint = excluded.endpoint,
           p256dh = excluded.p256dh,
           auth = excluded.auth,
           updated_at = excluded.updated_at`,
        session.deviceId,
        session.handle,
        endpoint,
        p256dh,
        auth,
        Date.now()
      );
      return Response.json({ ok: true });
    }

    if (url.pathname === '/api/media' && request.method === 'POST') {
      const session = this.getSessionFromRequest(request);
      if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });

      const mediaId = (request.headers.get('X-Media-Id') || randomHex(16)).slice(0, 64);
      const ivB64 = request.headers.get('X-Media-Iv') || '';
      if (!ivB64 || !/^[a-zA-Z0-9_-]+$/.test(mediaId)) {
        return Response.json({ error: 'Missing media headers' }, { status: 400 });
      }

      const contentLen = Number(request.headers.get('Content-Length') || 0);
      if (contentLen > 1_048_576) {
        return Response.json({ error: 'Media must be between 1B and 1MB' }, { status: 413 });
      }

      const buf = await request.arrayBuffer();
      if (buf.byteLength === 0 || buf.byteLength > 1_048_576) {
        return Response.json({ error: 'Media must be between 1B and 1MB' }, { status: 413 });
      }

      this.sql.exec(
        `INSERT INTO media_blobs (media_id, uploader, iv_b64, ciphertext, byte_size, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        mediaId,
        session.handle,
        ivB64,
        new Uint8Array(buf),
        buf.byteLength,
        Date.now()
      );

      return Response.json({ ok: true, mediaId });
    }

    if (url.pathname.startsWith('/api/media/') && request.method === 'GET') {
      const session = this.getSessionFromRequest(request);
      if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });

      const mediaId = url.pathname.slice('/api/media/'.length).trim();
      const rows = this.sql
        .exec('SELECT uploader, iv_b64, ciphertext FROM media_blobs WHERE media_id = ?', mediaId)
        .toArray();
      if (!rows.length) return Response.json({ error: 'Not found' }, { status: 404 });

      const blob = rows[0].ciphertext as ArrayBuffer | Uint8Array;
      return new Response(blob, {
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Media-Iv': String(rows[0].iv_b64),
          'X-Media-Uploader': String(rows[0].uploader),
          'Cache-Control': 'private, max-age=86400',
        },
      });
    }

    if (url.pathname === '/api/ws' && request.headers.get('Upgrade') === 'websocket') {
      const ticket = url.searchParams.get('ticket') || '';
      const tRows = this.sql
        .exec('SELECT handle, device_id, session_id, expires_at FROM ws_tickets WHERE ticket = ?', ticket)
        .toArray();
      this.sql.exec('DELETE FROM ws_tickets WHERE ticket = ?', ticket);

      const entry = tRows[0] as unknown as { handle: string; device_id: string; session_id: string; expires_at: number } | undefined;
      if (!entry || Number(entry.expires_at) < Date.now() || !this.isSessionValid(entry.session_id)) {
        return new Response('Unauthorized WebSocket ticket', { status: 401 });
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);

      this.ctx.acceptWebSocket(server, [entry.handle]);
      const attachment: WsAttachment = {
        handle: entry.handle,
        deviceId: entry.device_id,
        sessionId: entry.session_id,
      };
      server.serializeAttachment(attachment);

      return new Response(null, { status: 101, webSocket: client });
    }

    return new Response('Not found', { status: 404 });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
    if (typeof message !== 'string' || message.length > 32768) return;
    const att = ws.deserializeAttachment() as WsAttachment | null;
    if (!att || !this.isSessionValid(att.sessionId)) {
      ws.close(4001, 'Session expired');
      return;
    }

    let data: Record<string, unknown>;
    try {
      data = JSON.parse(message);
    } catch {
      return;
    }

    if (data.type === 'sync') {
      const sinceSeq = Math.max(0, Number(data.sinceSeq || 0));
      const sinceDeletedAt = Math.max(0, Number(data.sinceDeletedAt || 0));
      const rows = this.sql
        .exec(
          `SELECT seq, client_event_id, sender, msg_type, key_version, template_idx,
                  reply_to_seq, iv_b64, ciphertext_b64, media_id, is_deleted, deleted_at, created_at
           FROM messages
           WHERE seq > ?
           ORDER BY seq ASC
           LIMIT 201`,
          sinceSeq
        )
        .toArray();

      const hasMore = rows.length > 200;
      const page = hasMore ? rows.slice(0, 200) : rows;

      const deletedRows = this.sql
        .exec(
          'SELECT seq, deleted_at FROM messages WHERE is_deleted = 1 AND deleted_at > ?',
          sinceDeletedAt
        )
        .toArray();

      const reactions = this.sql
        .exec(
          `SELECT seq, target_msg_seq, sender, iv_b64, ciphertext_b64, is_removed, updated_at
           FROM reactions
           ORDER BY seq ASC`
        )
        .toArray();

      const cursors = this.sql
        .exec('SELECT handle, last_read_seq FROM read_cursors')
        .toArray();

      ws.send(
        JSON.stringify({
          type: 'sync',
          messages: page,
          hasMore,
          deleted: deletedRows,
          reactions,
          cursors,
          users: this.getOnlineHandles(),
        })
      );
      this.broadcast({ type: 'presence', users: this.getOnlineHandles() }, ws);
      return;
    }

    if (data.type === 'typing') {
      this.broadcast(
        {
          type: 'typing',
          user: att.handle,
          isTyping: Boolean(data.isTyping),
        },
        ws
      );
      return;
    }

    if (data.type === 'read') {
      const lastReadSeq = Math.max(0, Math.floor(Number(data.lastReadSeq || 0)));
      if (!lastReadSeq) return;
      const now = Date.now();
      this.sql.exec(
        `INSERT INTO read_cursors (handle, last_read_seq, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(handle) DO UPDATE SET
           last_read_seq = MAX(read_cursors.last_read_seq, excluded.last_read_seq),
           updated_at = excluded.updated_at`,
        att.handle,
        lastReadSeq,
        now
      );
      this.broadcast({ type: 'read', handle: att.handle, lastReadSeq });
      return;
    }

    if (data.type === 'react') {
      const targetMsgSeq = Math.floor(Number(data.targetMsgSeq || 0));
      const ivB64 = String(data.ivB64 || '');
      const ciphertextB64 = String(data.ciphertextB64 || '');
      const isRemoved = data.isRemoved ? 1 : 0;
      if (!targetMsgSeq || (!isRemoved && (!ivB64 || !ciphertextB64))) return;

      const now = Date.now();
      this.sql.exec(
        `INSERT INTO reactions (target_msg_seq, sender, iv_b64, ciphertext_b64, is_removed, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(target_msg_seq, sender) DO UPDATE SET
           iv_b64 = excluded.iv_b64,
           ciphertext_b64 = excluded.ciphertext_b64,
           is_removed = excluded.is_removed,
           updated_at = excluded.updated_at`,
        targetMsgSeq,
        att.handle,
        ivB64,
        ciphertextB64,
        isRemoved,
        now
      );

      this.broadcast({
        type: 'reaction',
        reaction: {
          target_msg_seq: targetMsgSeq,
          sender: att.handle,
          iv_b64: ivB64,
          ciphertext_b64: ciphertextB64,
          is_removed: isRemoved,
          updated_at: now,
        },
      });
      return;
    }

    if (data.type === 'delete') {
      const seq = Math.floor(Number(data.seq || 0));
      if (!seq) return;
      const rows = this.sql
        .exec('SELECT sender, media_id FROM messages WHERE seq = ?', seq)
        .toArray();
      if (!rows.length || String(rows[0].sender) !== att.handle) return;

      const now = Date.now();
      this.sql.exec(
        `UPDATE messages
         SET is_deleted = 1, deleted_at = ?, iv_b64 = '', ciphertext_b64 = ''
         WHERE seq = ?`,
        now,
        seq
      );
      if (rows[0].media_id) {
        this.sql.exec('DELETE FROM media_blobs WHERE media_id = ?', String(rows[0].media_id));
      }
      this.broadcast({ type: 'delete', seq });
      return;
    }

    if (data.type === 'msg') {
      const clientEventId = String(data.clientEventId || '').slice(0, 64);
      const msgType = data.msgType === 'image' ? 'image' : 'text';
      const ivB64 = String(data.ivB64 || '');
      const ciphertextB64 = String(data.ciphertextB64 || '');
      const keyVersion = Number(data.keyVersion || 1);
      const templateIdx = Math.abs(Number(data.templateIdx || 0)) % 5;
      const replyToSeq = data.replyToSeq ? Math.floor(Number(data.replyToSeq)) : null;
      const mediaId = data.mediaId ? String(data.mediaId).slice(0, 64) : null;

      if (!clientEventId || !ivB64 || !ciphertextB64 || ciphertextB64.length > 24000) {
        return;
      }

      if (msgType === 'image') {
        if (!mediaId) return;
        const mRows = this.sql
          .exec('SELECT uploader FROM media_blobs WHERE media_id = ?', mediaId)
          .toArray();
        if (!mRows.length || String(mRows[0].uploader) !== att.handle) return;
        const used = this.sql
          .exec('SELECT seq FROM messages WHERE media_id = ?', mediaId)
          .toArray();
        if (used.length > 0) return;
      }

      const now = Date.now();
      this.sql.exec(
        `INSERT INTO messages (
           client_event_id, sender, msg_type, key_version, template_idx, reply_to_seq,
           iv_b64, ciphertext_b64, media_id, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(client_event_id) DO NOTHING`,
        clientEventId,
        att.handle,
        msgType,
        keyVersion,
        templateIdx,
        replyToSeq,
        ivB64,
        ciphertextB64,
        mediaId,
        now
      );

      const committed = this.sql
        .exec(
          `SELECT seq, client_event_id, sender, msg_type, key_version, template_idx,
                  reply_to_seq, iv_b64, ciphertext_b64, media_id, is_deleted, deleted_at, created_at
           FROM messages
           WHERE client_event_id = ?`,
          clientEventId
        )
        .toArray();

      if (!committed.length) return;
      const row = committed[0];

      ws.send(JSON.stringify({ type: 'ack', clientEventId, seq: row.seq }));
      this.broadcast({ type: 'message', message: row });
      this.ctx.waitUntil(this.notifyOfflineHandles(att.handle));
    }
  }

  async webSocketClose() {
    this.broadcast({ type: 'presence', users: this.getOnlineHandles() });
  }
}
