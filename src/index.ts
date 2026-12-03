import { ChatRoom } from './room-do';

export { ChatRoom };

export interface Env {
  CHAT_ROOM: DurableObjectNamespace;
  ASSETS: Fetcher;
  CLAIM_SECRET: string;
  ALLOWED_HANDLES?: string;
  ALLOWED_ORIGINS?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
}

const SECURITY_HEADERS: Record<string, string> = {
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' blob: data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none';",
};

function isAllowedOrigin(request: Request, env: Env): boolean {
  const origin = request.headers.get('Origin');
  if (!origin) return false;
  const reqUrl = new URL(request.url);
  if (origin === reqUrl.origin) return true;
  const list = (env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return list.includes(origin);
}

function getRoomAlias(request: Request, url: URL): string {
  const raw = (request.headers.get('X-Room-Alias') || url.searchParams.get('room') || '').trim();
  if (!raw || raw.length > 64 || !/^[a-zA-Z0-9_-]+$/.test(raw)) {
    return '';
  }
  return raw;
}

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/robots.txt') {
      return withSecurityHeaders(
        new Response('User-agent: *\nDisallow: /\n', {
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        })
      );
    }

    if (url.pathname === '/api/health') {
      return withSecurityHeaders(Response.json({ ok: true }));
    }

    if (url.pathname === '/api/push/vapid-public-key') {
      return withSecurityHeaders(
        Response.json({ publicKey: env.VAPID_PUBLIC_KEY || '' })
      );
    }

    if (url.pathname.startsWith('/api/')) {
      if (url.pathname === '/api/ws' || request.method === 'POST' || request.method === 'PUT' || request.method === 'DELETE') {
        if (!isAllowedOrigin(request, env)) {
          return withSecurityHeaders(new Response('Forbidden origin', { status: 403 }));
        }
      }

      const roomAlias = getRoomAlias(request, url);
      if (!roomAlias) {
        return withSecurityHeaders(
          Response.json({ error: 'Valid roomAlias (alphanumeric, -, _) is required' }, { status: 400 })
        );
      }

      const id = env.CHAT_ROOM.idFromName(roomAlias);
      const stub = env.CHAT_ROOM.get(id);
      const forwarded = new Request(request, {
        headers: new Headers(request.headers),
      });
      forwarded.headers.set('X-Room-Alias', roomAlias);

      const res = await stub.fetch(forwarded);
      if (res.webSocket) return res;
      return withSecurityHeaders(res);
    }

    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  },
};
