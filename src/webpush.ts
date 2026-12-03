const ALLOWED_PUSH_HOSTS = [
  '.push.services.mozilla.com',
  'fcm.googleapis.com',
  'web.push.apple.com',
  '.notify.windows.com',
];

export function isValidPushEndpoint(endpoint: string): boolean {
  try {
    const u = new URL(endpoint);
    if (u.protocol !== 'https:') return false;
    return ALLOWED_PUSH_HOSTS.some((suffix) =>
      suffix.startsWith('.') ? u.hostname.endsWith(suffix) : u.hostname === suffix
    );
  } catch {
    return false;
  }
}

function b64UrlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlDecode(str: string): Uint8Array {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function importVapidPrivateKey(publicB64Url: string, privateB64Url: string): Promise<CryptoKey> {
  const pub = b64UrlDecode(publicB64Url);
  // Uncompressed P-256 point: 0x04 || X(32) || Y(32)
  const x = b64UrlEncode(pub.slice(1, 33));
  const y = b64UrlEncode(pub.slice(33, 65));
  return crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x,
      y,
      d: privateB64Url,
    },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
}

export async function sendGenericVapidPush(
  endpoint: string,
  vapidPublicKey: string,
  vapidPrivateKey: string,
  subject: string
): Promise<number> {
  if (!isValidPushEndpoint(endpoint) || !vapidPublicKey || !vapidPrivateKey) {
    return 0;
  }

  const aud = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const enc = new TextEncoder();

  const header = b64UrlEncode(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = b64UrlEncode(enc.encode(JSON.stringify({ aud, exp, sub: subject })));
  const unsigned = `${header}.${claims}`;

  const key = await importVapidPrivateKey(vapidPublicKey, vapidPrivateKey);
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    enc.encode(unsigned)
  );

  const jwt = `${unsigned}.${b64UrlEncode(new Uint8Array(sigBuf))}`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      TTL: '60',
      Authorization: `vapid t=${jwt}, k=${vapidPublicKey}`,
    },
  });
  return res.status;
}
