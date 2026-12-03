# Deploying Till Death V2 (`#TillDeath`) to Cloudflare Workers

1. **Authenticate Wrangler with Cloudflare:**
   ```bash
   npx wrangler login
   ```

2. **Generate VAPID keys (one-time, using Node):**
   ```bash
   node -e "
   const crypto = require('crypto');
   const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
   const pubJwk = publicKey.export({ format: 'jwk' });
   const privJwk = privateKey.export({ format: 'jwk' });
   const b64 = (s) => Buffer.from(s, 'base64url');
   const rawPub = Buffer.concat([Buffer.from([0x04]), b64(pubJwk.x), b64(pubJwk.y)]).toString('base64url');
   console.log('VAPID_PUBLIC_KEY=' + rawPub);
   console.log('VAPID_PRIVATE_KEY=' + privJwk.d);
   "
   ```

3. **Set Cloudflare Worker Secrets:**
   ```bash
   npx wrangler secret put CLAIM_SECRET
   npx wrangler secret put ALLOWED_HANDLES
   npx wrangler secret put VAPID_PUBLIC_KEY
   npx wrangler secret put VAPID_PRIVATE_KEY
   ```
   *(Optional: set `ALLOWED_ORIGINS` to `https://your-domain.example` in `wrangler.toml` `[vars]`.)*

4. **Deploy:**
   ```bash
   npx wrangler deploy
   ```

5. **Attach Your Custom Domain:**
   - Open Cloudflare Dashboard → **Workers & Pages** → `till-death-v2` → **Settings** → **Domains & Routes** → **Add** → **Custom Domain** → `your-domain.example`.
   - Cloudflare provisions HTTPS automatically.

6. **Install on Phone:**
   - **Android (Chrome):** Open `https://your-domain.example` → menu → **Add to Home screen**.
   - **iPhone (Safari):** Open `https://your-domain.example` → **Share** → **Add to Home Screen**, open `#TillDeath` from Home Screen, then tap `🔔` in the header to enable build alerts.
