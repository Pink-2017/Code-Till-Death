(() => {
  if (!window.VaultCrypto.isAvailable()) {
    document.getElementById('loginScreen').hidden = true;
    document.getElementById('cryptoFatalScreen').hidden = false;
    return;
  }

  const AUTO_LOCK_MS = 2 * 60 * 1000;
  const QUICK_EMOJIS = ['❤️', '😂', '👍', '😢', '🔥'];
  const isTouchDevice = window.matchMedia('(pointer: coarse)').matches || 'ontouchstart' in window;

  const state = {
    roomAlias: '',
    handle: '',
    roomKey: null,
    ws: null,
    messages: [],
    reactions: new Map(), // `${targetSeq}:${sender}` -> { target_msg_seq, sender, iv_b64, ciphertext_b64, is_removed }
    readCursors: new Map(), // handle -> last_read_seq
    lastSeq: 0,
    lastDeletedAt: 0,
    decryptedIds: new Set(),
    decryptedCache: new Map(),
    decryptedReactions: new Map(),
    mediaUrlCache: new Map(),
    activeObjectUrls: new Set(),
    decryptMode: false,
    clearCutoffSeq: 0,
    renderEpoch: 0,
    renderGen: 0,
    reconnectAttempts: 0,
    isSending: false,
    replyToSeq: null,
    typingUsers: new Set(),
    typingTimer: null,
    inactivityTimer: null,
    claimMode: false,
    pinOnlyMode: false,
    savedKey: null,
  };

  // DOM Elements
  const loginScreen = document.getElementById('loginScreen');
  const roomAliasInput = document.getElementById('roomAliasInput');
  const usernameInput = document.getElementById('usernameInput');
  const pinInput = document.getElementById('pinInput');
  const roomKeyInput = document.getElementById('roomKeyInput');
  const claimSecretInput = document.getElementById('claimSecretInput');
  const loginBtn = document.getElementById('loginBtn');
  const toggleClaimBtn = document.getElementById('toggleClaimBtn');
  const switchAccountBtn = document.getElementById('switchAccountBtn');
  const loginError = document.getElementById('loginError');

  const chatContainer = document.getElementById('chatContainer');
  const brandTapArea = document.getElementById('brandTapArea');
  const statusDot = document.getElementById('statusDot');
  const currentUserEl = document.getElementById('currentUser');
  const decryptModeToggle = document.getElementById('decryptModeToggle');
  const decryptModeIndicator = document.getElementById('decryptModeIndicator');
  const alertsBtn = document.getElementById('alertsBtn');
  const panicBtn = document.getElementById('panicBtn');
  const clearBtn = document.getElementById('clearBtn');
  const messagesArea = document.getElementById('messagesArea');
  const typingIndicator = document.getElementById('typingIndicator');
  const replyBanner = document.getElementById('replyBanner');
  const replyBannerText = document.getElementById('replyBannerText');
  const cancelReplyBtn = document.getElementById('cancelReplyBtn');
  const photoInput = document.getElementById('photoInput');
  const photoBtn = document.getElementById('photoBtn');
  const messageInput = document.getElementById('messageInput');
  const sendBtn = document.getElementById('sendBtn');

  const panicOverlay = document.getElementById('panicOverlay');
  const panicTitle = document.getElementById('panicTitle');
  const retryBuildBtn = document.getElementById('retryBuildBtn');

  function showLoginError(msg) {
    loginError.textContent = msg;
    loginError.hidden = false;
  }

  toggleClaimBtn.addEventListener('click', () => {
    state.claimMode = !state.claimMode;
    claimSecretInput.hidden = !state.claimMode;
    loginBtn.textContent = state.claimMode ? 'Claim & Initialize' : 'Initialize Session';
    toggleClaimBtn.textContent = state.claimMode
      ? 'Already claimed? Back to login'
      : 'First time? Claim handle / Init room';
    loginError.hidden = true;
  });

  // --- Auto-lock & Panic ---
  function resetInactivityTimer() {
    clearTimeout(state.inactivityTimer);
    if (!state.decryptMode && state.decryptedIds.size === 0) return;
    state.inactivityTimer = setTimeout(() => {
      lockView(false);
    }, AUTO_LOCK_MS);
  }

  function clearReply() {
    state.replyToSeq = null;
    replyBanner.hidden = true;
    replyBannerText.textContent = '';
  }

  cancelReplyBtn.addEventListener('click', clearReply);

  function lockView(showPanicOverlay) {
    state.renderEpoch += 1;
    state.renderGen += 1;
    state.decryptMode = false;
    state.decryptedIds.clear();
    state.decryptedCache.clear();
    state.decryptedReactions.clear();
    for (const url of state.activeObjectUrls) {
      URL.revokeObjectURL(url);
    }
    state.activeObjectUrls.clear();
    state.mediaUrlCache.clear();
    clearTimeout(state.inactivityTimer);
    clearReply();

    decryptModeToggle.classList.remove('active');
    decryptModeIndicator.classList.remove('show');

    if (document.activeElement && typeof document.activeElement.blur === 'function') {
      document.activeElement.blur();
    }
    messageInput.value = '';
    messageInput.style.height = 'auto';

    if (showPanicOverlay) {
      panicOverlay.hidden = false;
    }

    displayMessages();
  }

  function triggerPanic() {
    lockView(true);
  }

  function dismissPanic() {
    panicOverlay.hidden = true;
  }

  retryBuildBtn.addEventListener('click', dismissPanic);

  let lastPanicTitleTap = 0;
  panicTitle.addEventListener('click', () => {
    const now = Date.now();
    if (now - lastPanicTitleTap < 350) {
      dismissPanic();
      lastPanicTitleTap = 0;
    } else {
      lastPanicTitleTap = now;
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden' && chatContainer.classList.contains('active')) {
      lockView(false);
    }
  });

  ['pointerdown', 'keydown'].forEach((ev) => {
    document.addEventListener(ev, () => {
      if (chatContainer.classList.contains('active')) resetInactivityTimer();
    });
  });

  // --- Decryption & On-Demand Media ---
  async function decryptMessageSafe(msg, epochAtStart) {
    if (state.decryptedCache.has(msg.seq)) {
      return state.decryptedCache.get(msg.seq);
    }
    const payload = await window.VaultCrypto.decryptPayload(state.roomKey, state.roomAlias, msg);
    if (epochAtStart === state.renderEpoch) {
      state.decryptedCache.set(msg.seq, payload);
    }
    return payload;
  }

  async function fetchAndDecryptMedia(msg, epochAtStart) {
    if (state.mediaUrlCache.has(msg.media_id)) {
      return state.mediaUrlCache.get(msg.media_id);
    }
    const res = await fetch(
      `/api/media/${encodeURIComponent(msg.media_id)}?room=${encodeURIComponent(state.roomAlias)}`
    );
    if (!res.ok) throw new Error('Media fetch failed');
    const ivB64 = res.headers.get('X-Media-Iv') || '';
    const uploader = res.headers.get('X-Media-Uploader') || msg.sender;
    const cipherBuf = await res.arrayBuffer();
    if (epochAtStart !== state.renderEpoch) return null;

    const plainBytes = await window.VaultCrypto.decryptMediaBytes(
      state.roomKey,
      state.roomAlias,
      uploader,
      msg.media_id,
      ivB64,
      cipherBuf
    );
    if (epochAtStart !== state.renderEpoch) return null;

    const blob = new Blob([plainBytes], { type: 'image/webp' });
    const url = URL.createObjectURL(blob);
    state.activeObjectUrls.add(url);
    state.mediaUrlCache.set(msg.media_id, url);
    return url;
  }

  async function decryptReactionEmoji(r, epochAtStart) {
    const key = `${r.target_msg_seq}:${r.sender}:${r.updated_at}`;
    if (state.decryptedReactions.has(key)) return state.decryptedReactions.get(key);
    try {
      const payload = await window.VaultCrypto.decryptPayload(state.roomKey, state.roomAlias, {
        sender: r.sender,
        client_event_id: `react-${r.target_msg_seq}`,
        msg_type: 'react',
        key_version: 1,
        iv_b64: r.iv_b64,
        ciphertext_b64: r.ciphertext_b64,
      });
      const emoji = payload.emoji || '❤️';
      if (epochAtStart === state.renderEpoch) {
        state.decryptedReactions.set(key, emoji);
      }
      return emoji;
    } catch {
      return '•';
    }
  }

  function emitReadIfVisible(maxSeq) {
    if (
      !maxSeq ||
      document.visibilityState !== 'visible' ||
      !state.ws ||
      state.ws.readyState !== WebSocket.OPEN
    ) {
      return;
    }
    const myCursor = state.readCursors.get(state.handle) || 0;
    if (maxSeq > myCursor) {
      state.readCursors.set(state.handle, maxSeq);
      state.ws.send(JSON.stringify({ type: 'read', lastReadSeq: maxSeq }));
    }
  }

  function isSeenByOther(seq) {
    for (const [h, cursor] of state.readCursors.entries()) {
      if (h !== state.handle && cursor >= seq) return true;
    }
    return false;
  }

  async function buildUnlockedToolbar(msg, payload, epochAtStart) {
    const bar = document.createElement('div');
    bar.className = 'msg-toolbar';

    // Existing reactions
    for (const r of state.reactions.values()) {
      if (r.target_msg_seq === msg.seq && !r.is_removed) {
        const emoji = await decryptReactionEmoji(r);
        if (epochAtStart !== state.renderEpoch) return bar;
        const pill = document.createElement('span');
        pill.className = 'reaction-pill';
        pill.textContent = `${emoji} ${r.sender}`;
        bar.appendChild(pill);
      }
    }

    // Quick reaction buttons
    QUICK_EMOJIS.forEach((emoji) => {
      const rb = document.createElement('button');
      rb.type = 'button';
      rb.className = 'mini-action-btn';
      rb.textContent = emoji;
      rb.addEventListener('click', () => sendReaction(msg.seq, emoji));
      bar.appendChild(rb);
    });

    // Reply button
    const replyBtn = document.createElement('button');
    replyBtn.type = 'button';
    replyBtn.className = 'mini-action-btn';
    replyBtn.textContent = '↩ Reply';
    replyBtn.addEventListener('click', () => {
      state.replyToSeq = msg.seq;
      const preview = payload.body ? payload.body.slice(0, 40) : '[Image]';
      replyBannerText.textContent = `Replying to ${msg.sender}: ${preview}`;
      replyBanner.hidden = false;
      messageInput.focus();
    });
    bar.appendChild(replyBtn);

    // Delete for everyone (sender only)
    if (msg.sender === state.handle) {
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'mini-action-btn del';
      delBtn.textContent = '🗑 Delete';
      delBtn.addEventListener('click', () => {
        if (confirm('Delete this message for everyone?')) {
          state.ws?.send(JSON.stringify({ type: 'delete', seq: msg.seq }));
        }
      });
      bar.appendChild(delBtn);
    }

    if (msg.sender === state.handle && isSeenByOther(msg.seq)) {
      const seen = document.createElement('span');
      seen.className = 'seen-tag';
      seen.textContent = 'Seen';
      bar.appendChild(seen);
    }

    return bar;
  }

  async function renderDecryptedBody(container, msg, payload, epochAtStart) {
    if (msg.reply_to_seq) {
      const parent = state.messages.find((m) => m.seq === msg.reply_to_seq);
      const quote = document.createElement('div');
      quote.className = 'reply-quote';
      if (parent && !parent.is_deleted) {
        try {
          const pPay = await decryptMessageSafe(parent);
          if (epochAtStart !== state.renderEpoch) return;
          quote.textContent = `↩ ${parent.sender}: ${(pPay.body || '[Image]').slice(0, 60)}`;
        } catch {
          quote.textContent = `↩ ${parent.sender}: [Encrypted]`;
        }
      } else {
        quote.textContent = '↩ [Deleted message]';
      }
      container.appendChild(quote);
    }

    if (payload.body) {
      const txt = document.createElement('div');
      txt.className = state.decryptMode ? 'decrypt-mode-content' : 'decrypted-text';
      txt.textContent = payload.body;
      container.appendChild(txt);
    }

    if (msg.msg_type === 'image' && msg.media_id) {
      const img = document.createElement('img');
      img.className = 'decrypted-photo';
      img.alt = 'Encrypted buffer';
      container.appendChild(img);
      fetchAndDecryptMedia(msg, epochAtStart)
        .then((url) => {
          if (url && epochAtStart === state.renderEpoch) img.src = url;
        })
        .catch(() => {
          img.alt = '[Unable to load media]';
        });
    }

    const toolbar = await buildUnlockedToolbar(msg, payload, epochAtStart);
    if (epochAtStart !== state.renderEpoch) return;
    container.appendChild(toolbar);
  }

  async function displayMessages() {
    const epochAtStart = state.renderEpoch;
    const genAtStart = ++state.renderGen;
    const isStale = () => epochAtStart !== state.renderEpoch || genAtStart !== state.renderGen;
    const isAtBottom =
      messagesArea.scrollHeight - messagesArea.scrollTop <= messagesArea.clientHeight + 100;

    const toShow = state.messages.filter((m) => m.seq > state.clearCutoffSeq && !m.is_deleted);
    messagesArea.innerHTML = '';

    if (toShow.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-msg';
      empty.textContent = state.clearCutoffSeq > 0
        ? '// Terminal cleared - waiting for new messages'
        : '// No messages yet';
      messagesArea.appendChild(empty);
      return;
    }

    let maxUnlockedSeq = 0;

    for (const msg of toShow) {
      if (isStale()) return;
      const timeStr = new Date(msg.created_at).toLocaleTimeString();

      if (state.decryptMode) {
        let payload;
        try {
          payload = await decryptMessageSafe(msg, epochAtStart);
        } catch {
          payload = { body: '[Decryption failed]' };
        }
        if (isStale() || !state.decryptMode) return;
        maxUnlockedSeq = Math.max(maxUnlockedSeq, msg.seq);

        const div = document.createElement('div');
        div.className = 'decrypt-mode-message';

        const header = document.createElement('div');
        header.className = 'decrypt-mode-header';

        const userSpan = document.createElement('div');
        userSpan.className = 'decrypt-mode-user';
        userSpan.textContent = `🔓 ${msg.sender}`;

        const timeSpan = document.createElement('div');
        timeSpan.className = 'decrypt-mode-time';
        timeSpan.textContent = timeStr;

        header.appendChild(userSpan);
        header.appendChild(timeSpan);
        div.appendChild(header);

        await renderDecryptedBody(div, msg, payload, epochAtStart);
        if (isStale()) return;
        messagesArea.appendChild(div);
      } else {
        const isPeeked = state.decryptedIds.has(msg.seq);
        let payload = null;
        if (isPeeked) {
          try {
            payload = await decryptMessageSafe(msg, epochAtStart);
          } catch {
            payload = { body: '[Decryption failed]' };
          }
          if (isStale() || !state.decryptedIds.has(msg.seq)) return;
          maxUnlockedSeq = Math.max(maxUnlockedSeq, msg.seq);
        }

        const div = document.createElement('div');
        div.className = 'message';

        const header = document.createElement('div');
        header.className = 'message-header';

        const userSpan = document.createElement('span');
        userSpan.className = 'message-user';
        userSpan.textContent = `// ${msg.sender}`;

        const actions = document.createElement('div');
        actions.className = 'message-actions';

        const timeSpan = document.createElement('span');
        timeSpan.className = 'message-time';
        timeSpan.textContent = timeStr;

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'decrypt-btn';
        btn.textContent = isPeeked ? '🙈 Hide' : '👁️ Decrypt';
        btn.addEventListener('click', () => {
          if (state.decryptedIds.has(msg.seq)) {
            state.decryptedIds.delete(msg.seq);
          } else {
            state.decryptedIds.add(msg.seq);
          }
          resetInactivityTimer();
          displayMessages();
        });

        actions.appendChild(timeSpan);
        actions.appendChild(btn);
        header.appendChild(userSpan);
        header.appendChild(actions);
        div.appendChild(header);

        if (isPeeked) {
          const box = document.createElement('div');
          box.className = 'decrypted-message';

          const lbl = document.createElement('div');
          lbl.className = 'decrypted-label';
          lbl.textContent = '🔓 DECRYPTED MESSAGE:';
          box.appendChild(lbl);

          await renderDecryptedBody(box, msg, payload, epochAtStart);
          if (epochAtStart !== state.renderEpoch) return;
          div.appendChild(box);
        } else {
          const pre = document.createElement('pre');
          pre.className = 'message-code';
          pre.textContent = window.CppTemplates.render(msg);
          div.appendChild(pre);
        }

        messagesArea.appendChild(div);
      }
    }

    if (maxUnlockedSeq > 0) {
      emitReadIfVisible(maxUnlockedSeq);
    }

    if (isAtBottom) {
      setTimeout(() => {
        if (epochAtStart === state.renderEpoch) {
          messagesArea.scrollTop = messagesArea.scrollHeight;
        }
      }, 20);
    }
  }

  // --- Controls ---
  function setDecryptMode(enabled) {
    if (!enabled) {
      lockView(false);
      return;
    }
    state.decryptMode = true;
    decryptModeToggle.classList.add('active');
    decryptModeIndicator.classList.add('show');
    resetInactivityTimer();
    displayMessages();
  }

  decryptModeToggle.addEventListener('click', () => setDecryptMode(!state.decryptMode));
  panicBtn.addEventListener('click', triggerPanic);

  let lastMsgTap = 0;
  messagesArea.addEventListener('click', (e) => {
    if (e.target.closest('button')) return;
    const now = Date.now();
    if (now - lastMsgTap < 320) {
      triggerPanic();
      lastMsgTap = 0;
    } else {
      lastMsgTap = now;
    }
  });

  let lastBrandTap = 0;
  brandTapArea.addEventListener('click', () => {
    const now = Date.now();
    if (now - lastBrandTap < 320) {
      setDecryptMode(!state.decryptMode);
      lastBrandTap = 0;
    } else {
      lastBrandTap = now;
    }
  });

  document.addEventListener('keydown', (e) => {
    if (!chatContainer.classList.contains('active')) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      triggerPanic();
    } else if ((e.ctrlKey || e.metaKey) && e.key === '/') {
      e.preventDefault();
      setDecryptMode(!state.decryptMode);
    }
  });

  clearBtn.addEventListener('click', () => {
    if (confirm('Clear terminal? This only affects your view.')) {
      state.decryptedIds.clear();
      const last = state.messages[state.messages.length - 1];
      if (last) state.clearCutoffSeq = last.seq;
      displayMessages();
    }
  });

  // --- WebSocket with Reconnect & Pagination ---
  function connectSocket(ticket) {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${location.host}/api/ws?room=${encodeURIComponent(state.roomAlias)}&ticket=${encodeURIComponent(ticket)}`;
    const ws = new WebSocket(wsUrl);
    state.ws = ws;

    ws.addEventListener('open', () => {
      statusDot.classList.add('online');
      state.reconnectAttempts = 0;
      ws.send(JSON.stringify({
        type: 'sync',
        sinceSeq: state.lastSeq,
        sinceDeletedAt: state.lastDeletedAt,
      }));
    });

    ws.addEventListener('message', (event) => {
      let data;
      try {
        data = JSON.parse(event.data);
      } catch {
        return;
      }

      if (data.type === 'sync') {
        for (const m of data.messages || []) {
          const idx = state.messages.findIndex((x) => x.seq === m.seq);
          if (idx >= 0) {
            state.messages[idx] = m;
          } else {
            state.messages.push(m);
          }
          state.lastSeq = Math.max(state.lastSeq, m.seq);
        }
        for (const d of data.deleted || []) {
          const target = state.messages.find((m) => m.seq === d.seq);
          if (target) {
            target.is_deleted = 1;
            state.decryptedCache.delete(d.seq);
          }
          state.lastDeletedAt = Math.max(state.lastDeletedAt, Number(d.deleted_at || 0));
        }
        for (const r of data.reactions || []) {
          state.reactions.set(`${r.target_msg_seq}:${r.sender}`, r);
        }
        for (const c of data.cursors || []) {
          state.readCursors.set(c.handle, c.last_read_seq);
        }
        if (data.hasMore) {
          ws.send(JSON.stringify({
            type: 'sync',
            sinceSeq: state.lastSeq,
            sinceDeletedAt: state.lastDeletedAt,
          }));
        }
        displayMessages();
      } else if (data.type === 'message' && data.message) {
        const m = data.message;
        if (!state.messages.some((x) => x.seq === m.seq)) {
          state.messages.push(m);
        }
        state.lastSeq = Math.max(state.lastSeq, m.seq);
        displayMessages();
      } else if (data.type === 'reaction' && data.reaction) {
        const r = data.reaction;
        state.reactions.set(`${r.target_msg_seq}:${r.sender}`, r);
        displayMessages();
      } else if (data.type === 'read') {
        state.readCursors.set(data.handle, data.lastReadSeq);
        displayMessages();
      } else if (data.type === 'delete') {
        const target = state.messages.find((m) => m.seq === data.seq);
        if (target) {
          target.is_deleted = 1;
          state.decryptedCache.delete(data.seq);
          displayMessages();
        }
      } else if (data.type === 'typing') {
        if (data.isTyping) {
          state.typingUsers.add(data.user);
        } else {
          state.typingUsers.delete(data.user);
        }
        typingIndicator.textContent = state.typingUsers.size
          ? `// ${Array.from(state.typingUsers).join(', ')} compiling...`
          : '';
      }
    });

    ws.addEventListener('close', () => {
      statusDot.classList.remove('online');
      if (!state.roomAlias) return;
      const delay = Math.min(15000, 1000 * Math.pow(2, state.reconnectAttempts++));
      setTimeout(async () => {
        if (!state.roomAlias) return;
        try {
          const tRes = await fetch(`/api/auth/ws-ticket?room=${encodeURIComponent(state.roomAlias)}`, {
            method: 'POST',
          });
          if (tRes.ok) {
            const { wsTicket } = await tRes.json();
            if (wsTicket) connectSocket(wsTicket);
          }
        } catch {
          // Retry on next cycle
        }
      }, delay);
    });
  }

  // --- Reactions & Media Compression ---
  async function sendReaction(targetMsgSeq, emoji) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    const { ivB64, ciphertextB64 } = await window.VaultCrypto.encryptPayload(
      state.roomKey,
      state.roomAlias,
      state.handle,
      `react-${targetMsgSeq}`,
      'react',
      1,
      { v: 1, emoji }
    );
    state.ws.send(
      JSON.stringify({ type: 'react', targetMsgSeq, ivB64, ciphertextB64, isRemoved: 0 })
    );
  }

  async function compressImage(file) {
    const img = await createImageBitmap(file);
    const maxDim = 1280;
    const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
    const w = Math.round(img.width * scale);
    const h = Math.round(img.height * scale);
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(img, 0, 0, w, h);
    let blob = await new Promise((res) => canvas.toBlob(res, 'image/webp', 0.78));
    if (!blob) {
      blob = await new Promise((res) => canvas.toBlob(res, 'image/jpeg', 0.8));
    }
    return { bytes: new Uint8Array(await blob.arrayBuffer()), w, h };
  }

  photoBtn.addEventListener('click', () => photoInput.click());
  photoInput.addEventListener('change', async () => {
    const file = photoInput.files?.[0];
    photoInput.value = '';
    if (!file || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;

    try {
      const { bytes, w, h } = await compressImage(file);
      const mediaId = crypto.randomUUID().replace(/-/g, '');
      const { ivB64, cipherBytes } = await window.VaultCrypto.encryptMediaBytes(
        state.roomKey,
        state.roomAlias,
        state.handle,
        mediaId,
        bytes
      );

      if (cipherBytes.byteLength > 1_048_576) {
        alert('Image too large after compression.');
        return;
      }

      const upRes = await fetch(`/api/media?room=${encodeURIComponent(state.roomAlias)}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Media-Id': mediaId,
          'X-Media-Iv': ivB64,
        },
        body: cipherBytes,
      });
      if (!upRes.ok) {
        alert('Media upload failed');
        return;
      }

      const clientEventId = crypto.randomUUID();
      const caption = messageInput.value.trim();
      const metaEnc = await window.VaultCrypto.encryptPayload(
        state.roomKey,
        state.roomAlias,
        state.handle,
        clientEventId,
        'image',
        1,
        { v: 1, mime: 'image/webp', w, h, body: caption }
      );

      state.ws.send(
        JSON.stringify({
          type: 'msg',
          clientEventId,
          msgType: 'image',
          keyVersion: 1,
          templateIdx: 3,
          replyToSeq: state.replyToSeq,
          mediaId,
          ivB64: metaEnc.ivB64,
          ciphertextB64: metaEnc.ciphertextB64,
        })
      );
      messageInput.value = '';
      clearReply();
    } catch (err) {
      console.error('Image process error:', err);
      alert('Failed to process image');
    }
  });

  // --- Send Text Message ---
  async function sendMessage() {
    if (state.isSending) return;
    const text = messageInput.value.trim();
    if (!text || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;

    state.isSending = true;
    const replyTo = state.replyToSeq;
    const epochAtStart = state.renderEpoch;
    try {
      const clientEventId = crypto.randomUUID();
      const templateIdx = Math.floor(Math.random() * 5);
      const { ivB64, ciphertextB64 } = await window.VaultCrypto.encryptPayload(
        state.roomKey,
        state.roomAlias,
        state.handle,
        clientEventId,
        'text',
        1,
        { v: 1, body: text }
      );
      if (epochAtStart !== state.renderEpoch) return;

      state.ws.send(
        JSON.stringify({
          type: 'msg',
          clientEventId,
          msgType: 'text',
          keyVersion: 1,
          templateIdx,
          replyToSeq: replyTo,
          ivB64,
          ciphertextB64,
        })
      );
      state.ws.send(JSON.stringify({ type: 'typing', isTyping: false }));

      messageInput.value = '';
      messageInput.style.height = 'auto';
      clearReply();
    } finally {
      state.isSending = false;
    }
  }

  sendBtn.addEventListener('click', sendMessage);

  messageInput.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    if (!isTouchDevice && e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  });

  messageInput.addEventListener('input', () => {
    messageInput.style.height = 'auto';
    messageInput.style.height = Math.min(messageInput.scrollHeight, 120) + 'px';

    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ type: 'typing', isTyping: true }));
      clearTimeout(state.typingTimer);
      state.typingTimer = setTimeout(() => {
        if (state.ws && state.ws.readyState === WebSocket.OPEN) {
          state.ws.send(JSON.stringify({ type: 'typing', isTyping: false }));
        }
      }, 1500);
    }
  });

  // --- Auth Flow ---
  async function handleAuth() {
    loginError.hidden = true;
    const roomAlias = roomAliasInput.value.trim();
    const handle = usernameInput.value.trim();
    const pin = pinInput.value;
    const roomKeyPlain = roomKeyInput.value;
    const claimSecret = claimSecretInput.value;

    if (!roomAlias || !handle || !pin || (!state.pinOnlyMode && !roomKeyPlain)) {
      showLoginError('All fields are required.');
      return;
    }

    loginBtn.disabled = true;
    try {
      let authRes;
      if (state.claimMode) {
        if (!claimSecret) {
          showLoginError('Claim secret is required for first-time setup.');
          return;
        }
        const statusRes = await fetch(`/api/room/status?room=${encodeURIComponent(roomAlias)}`);
        const status = await statusRes.json();
        if (!statusRes.ok) {
          showLoginError(status.error || 'Invalid room alias');
          return;
        }

        if (!status.initialized) {
          const canary = await window.VaultCrypto.createCanary(roomKeyPlain, roomAlias);
          const initRes = await fetch(`/api/room/init?room=${encodeURIComponent(roomAlias)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ claimSecret, ...canary }),
          });
          if (!initRes.ok) {
            const err = await initRes.json().catch(() => ({}));
            showLoginError(err.error || 'Room initialization failed');
            return;
          }
        }

        authRes = await fetch(`/api/auth/claim?room=${encodeURIComponent(roomAlias)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ claimSecret, handle, pin }),
        });
      } else {
        authRes = await fetch(`/api/auth/login?room=${encodeURIComponent(roomAlias)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ handle, pin }),
        });
      }

      const authData = await authRes.json().catch(() => ({}));
      if (!authRes.ok) {
        showLoginError(authData.error || 'Authentication failed');
        return;
      }

      const { roomMeta, wsTicket } = authData;
      let derivedKey = state.pinOnlyMode ? state.savedKey : null;
      if (!derivedKey) {
        derivedKey = await window.VaultCrypto.deriveRoomKey(
          roomKeyPlain,
          roomMeta.kdfSaltB64,
          roomMeta.kdfIterations
        );
      }
      const validKey = await window.VaultCrypto.verifyCanary(
        derivedKey,
        roomMeta.roomAlias,
        roomMeta.canaryIvB64,
        roomMeta.canaryCtB64
      );

      if (!validKey) {
        if (state.pinOnlyMode) {
          state.pinOnlyMode = false;
          state.savedKey = null;
          roomKeyInput.hidden = false;
          await window.VaultCrypto.clearRoomKey(roomMeta.roomAlias);
        }
        showLoginError('Compiler Error: Invalid Header Key');
        return;
      }

      state.roomAlias = roomMeta.roomAlias;
      state.handle = authData.handle;
      state.roomKey = derivedKey;

      localStorage.setItem('td_room_alias', state.roomAlias);
      localStorage.setItem('td_handle', state.handle);
      await window.VaultCrypto.saveRoomKey(state.roomAlias, derivedKey);

      pinInput.value = '';
      roomKeyInput.value = '';
      claimSecretInput.value = '';

      currentUserEl.textContent = `User: ${state.handle} @ ${state.roomAlias}`;
      loginScreen.hidden = true;
      chatContainer.classList.add('active');

      connectSocket(wsTicket);
    } catch {
      showLoginError('Network or crypto error');
    } finally {
      loginBtn.disabled = false;
    }
  }

  loginBtn.addEventListener('click', handleAuth);
  [roomAliasInput, usernameInput, pinInput, roomKeyInput, claimSecretInput].forEach((el) => {
    el.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') handleAuth();
    });
  });

  // Click User badge to logout & switch account
  currentUserEl.style.cursor = 'pointer';
  currentUserEl.title = 'Click to log out';
  currentUserEl.addEventListener('click', async () => {
    if (!confirm('Log out and lock session?')) return;
    const alias = state.roomAlias;
    state.roomAlias = '';
    if (state.ws) state.ws.close();
    await window.VaultCrypto.clearRoomKey(alias);
    await fetch(`/api/auth/logout?room=${encodeURIComponent(alias)}`, { method: 'POST' }).catch(() => {});
    location.reload();
  });

  switchAccountBtn.addEventListener('click', async () => {
    const alias = roomAliasInput.value.trim();
    if (alias) await window.VaultCrypto.clearRoomKey(alias);
    localStorage.removeItem('td_room_alias');
    localStorage.removeItem('td_handle');
    state.pinOnlyMode = false;
    state.savedKey = null;
    roomAliasInput.readOnly = false;
    usernameInput.readOnly = false;
    roomAliasInput.value = '';
    usernameInput.value = '';
    pinInput.value = '';
    roomKeyInput.hidden = false;
    toggleClaimBtn.hidden = false;
    switchAccountBtn.hidden = true;
    loginError.hidden = true;
  });

  // --- PIN-Only Reopen Flow (shows saved room + user, asks only for PIN) ---
  (async () => {
    const savedAlias = localStorage.getItem('td_room_alias') || '';
    const savedHandle = localStorage.getItem('td_handle') || '';
    if (savedAlias) roomAliasInput.value = savedAlias;
    if (savedHandle) usernameInput.value = savedHandle;

    if (!savedAlias || !savedHandle) return;
    const savedKey = await window.VaultCrypto.loadRoomKey(savedAlias);
    if (!savedKey) return;

    state.pinOnlyMode = true;
    state.savedKey = savedKey;
    roomAliasInput.readOnly = true;
    usernameInput.readOnly = true;
    roomKeyInput.hidden = true;
    toggleClaimBtn.hidden = true;
    switchAccountBtn.hidden = false;
    pinInput.focus();
  })();

  // --- Service Worker & Direct-Tap Push Opt-In ---
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
    navigator.serviceWorker.addEventListener('message', (event) => {
      if (event.data?.type === 'lock' && chatContainer.classList.contains('active')) {
        lockView(false);
      }
    });
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const rawData = atob(base64);
    const outputArray = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; ++i) outputArray[i] = rawData.charCodeAt(i);
    return outputArray;
  }

  alertsBtn.addEventListener('click', async () => {
    const isIos = /iPad|iPhone|iPod/.test(navigator.userAgent);
    const isStandalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone;
    if (isIos && !isStandalone) {
      alert('On iPhone/iPad: tap Share -> Add to Home Screen first, then open #TillDeath from your Home Screen to enable alerts.');
      return;
    }
    if (!('Notification' in window) || !('PushManager' in window) || !('serviceWorker' in navigator)) {
      alert('Push alerts are not supported in this browser.');
      return;
    }
    try {
      const perm = await Notification.requestPermission();
      if (perm !== 'granted') return;

      const keyRes = await fetch('/api/push/vapid-public-key');
      const { publicKey } = await keyRes.json();
      if (!publicKey) {
        alert('Push alerts enabled locally (server VAPID key not configured yet).');
        return;
      }

      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(publicKey),
      });
      const json = sub.toJSON();
      const subRes = await fetch(`/api/push/subscribe?room=${encodeURIComponent(state.roomAlias)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpoint: json.endpoint,
          p256dh: json.keys?.p256dh || '',
          auth: json.keys?.auth || '',
        }),
      });
      if (!subRes.ok) {
        alert('Push subscription failed.');
        return;
      }
      alertsBtn.style.borderColor = '#4ade80';
      alertsBtn.style.color = '#4ade80';
    } catch {
      alert('Could not enable push alerts.');
    }
  });
})();
