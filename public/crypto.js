window.VaultCrypto = (() => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function isAvailable() {
    return Boolean(window.crypto && window.crypto.subtle);
  }

  function toBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  function fromBase64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function buildAad(roomAlias, sender, clientEventId, msgType, keyVersion) {
    return enc.encode(`TDV2|${roomAlias}|${sender}|${clientEventId}|${msgType}|${keyVersion}`);
  }

  async function deriveRoomKey(roomPassword, saltB64, iterations = 600000) {
    if (!isAvailable()) {
      throw new Error('Hardware Crypto Module Missing');
    }
    const baseKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(roomPassword),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: fromBase64(saltB64),
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function createCanary(roomPassword, roomAlias) {
    const kdfSaltB64 = toBase64(crypto.getRandomValues(new Uint8Array(16)));
    const kdfIterations = 600000;
    const key = await deriveRoomKey(roomPassword, kdfSaltB64, kdfIterations);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = enc.encode(`TDV2|canary|${roomAlias}|1`);
    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      enc.encode('TD_V2_OK')
    );
    return {
      kdfSaltB64,
      kdfIterations,
      canaryIvB64: toBase64(iv),
      canaryCtB64: toBase64(new Uint8Array(ctBuf)),
    };
  }

  async function verifyCanary(key, roomAlias, canaryIvB64, canaryCtB64) {
    try {
      const aad = enc.encode(`TDV2|canary|${roomAlias}|1`);
      const plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: fromBase64(canaryIvB64), additionalData: aad },
        key,
        fromBase64(canaryCtB64)
      );
      return dec.decode(plainBuf) === 'TD_V2_OK';
    } catch {
      return false;
    }
  }

  async function encryptPayload(key, roomAlias, sender, clientEventId, msgType, keyVersion, payloadObj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = buildAad(roomAlias, sender, clientEventId, msgType, keyVersion);
    const plaintext = enc.encode(JSON.stringify(payloadObj));
    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plaintext
    );
    return {
      ivB64: toBase64(iv),
      ciphertextB64: toBase64(new Uint8Array(ctBuf)),
    };
  }

  async function decryptPayload(key, roomAlias, msg) {
    const aad = buildAad(
      roomAlias,
      msg.sender,
      msg.client_event_id,
      msg.msg_type,
      msg.key_version || 1
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(msg.iv_b64), additionalData: aad },
      key,
      fromBase64(msg.ciphertext_b64)
    );
    return JSON.parse(dec.decode(plainBuf));
  }

  async function encryptMediaBytes(key, roomAlias, sender, mediaId, plainUint8) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = buildAad(roomAlias, sender, mediaId, 'media', 1);
    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plainUint8
    );
    return {
      ivB64: toBase64(iv),
      cipherBytes: new Uint8Array(ctBuf),
    };
  }

  async function decryptMediaBytes(key, roomAlias, uploader, mediaId, ivB64, cipherBuf) {
    const aad = buildAad(roomAlias, uploader, mediaId, 'media', 1);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(ivB64), additionalData: aad },
      key,
      cipherBuf
    );
    return new Uint8Array(plainBuf);
  }

  // --- Non-extractable CryptoKey persistence in IndexedDB ---
  function openKeyDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open('td_vault_v2', 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('keys');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveRoomKey(roomAlias, key) {
    try {
      const db = await openKeyDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', 'readwrite');
        tx.objectStore('keys').put(key, roomAlias);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    } catch {
      // Ignore storage failures
    }
  }

  async function loadRoomKey(roomAlias) {
    try {
      const db = await openKeyDb();
      const key = await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', 'readonly');
        const req = tx.objectStore('keys').get(roomAlias);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => reject(req.error);
      });
      db.close();
      return key;
    } catch {
      return null;
    }
  }

  async function clearRoomKey(roomAlias) {
    try {
      const db = await openKeyDb();
      await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', 'readwrite');
        tx.objectStore('keys').delete(roomAlias);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
      db.close();
    } catch {
      // Ignore
    }
  }

  return {
    isAvailable,
    deriveRoomKey,
    createCanary,
    verifyCanary,
    encryptPayload,
    decryptPayload,
    encryptMediaBytes,
    decryptMediaBytes,
    saveRoomKey,
    loadRoomKey,
    clearRoomKey,
  };
})();
