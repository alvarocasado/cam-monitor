'use strict';
/* Ragu cam. One page, two roles:
   camera  (#camera)      captures video and sound, notices movement and noise
   viewer  (#watch=KEY)   watches live

   Browsers find each other through the public PeerJS server. That server is not
   trusted: both sides prove they hold KEY (which it never sees) over a direct
   encrypted channel, and the proof covers both ends' certificate fingerprints, so
   nobody can sit in the middle. Video is only negotiated after that. Until then,
   anything unexpected on the channel ends it. */

const $ = id => document.getElementById(id);
const VERSION = new URL(document.currentScript.src).search.slice(1);
const wait = ms => new Promise(r => setTimeout(r, ms));
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem('ragu.' + k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem('ragu.' + k, JSON.stringify(v)); } catch { /* private mode */ } }
};
const show = id => { for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== id; };

/* ---------- keys and the handshake ---------- */
const enc = s => new TextEncoder().encode(s);
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const randomKey = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18)))).replace(/\+/g, '-').replace(/\//g, '_');
const KEY = /^[\w-]{24}$/;
const peerId = async key => 'ragu' + hex(await crypto.subtle.digest('SHA-256', enc('ragu-cam-id:' + key))).slice(0, 32);

async function mac(key, text) {
  const k = await crypto.subtle.importKey('raw', enc(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc(text)));
}
/* The certificates in a description. Empty, which fails the handshake, if any mention of a
   fingerprint isn't a plain line of its own, so that nothing can hide from the comparison. */
const prints = d => {
  const text = d?.sdp || '', lines = text.match(/^a=fingerprint:\S+ [\da-f:]+\r?$/gim) || [];
  return lines.length === (text.match(/fingerprint/gi) || []).length ? [...new Set(lines.map(l => l.trim().toUpperCase()))].sort().join() : '';
};

/* Resolves once the other side has proved that it holds the key. Resolves to a function
   that takes the handler for everything after that; early messages are kept for it. */
function handshake(conn, key, role) {
  const mine = hex(crypto.getRandomValues(new Uint8Array(16)));
  let theirs, expected, bind, done = false, handler = null;
  const early = [];
  return new Promise((resolve, reject) => {
    if (conn.serialization !== 'json') return reject(new Error('unexpected'));
    const timer = setTimeout(() => reject(new Error('timeout')), 15000);
    const fail = e => { clearTimeout(timer); reject(e); };
    conn.on('close', () => fail(new Error('closed')));
    conn.on('error', fail);
    const hello = () => conn.send({ t: 'hi', n: mine });
    if (conn.open) hello(); else conn.on('open', hello);
    let chain = Promise.resolve();
    conn.on('data', m => {
      chain = chain.then(async () => {
        if (done) { if (handler) handler(m); else early.push(m); }
        else if (m?.t === 'hi' && !theirs && /^[0-9a-f]{32}$/.test(m.n)) {
          theirs = m.n;
          const pc = conn.peerConnection, here = prints(pc.localDescription), there = prints(pc.remoteDescription);
          if (!here || !there) throw new Error('no fingerprint');
          const base = role === 'cam' ? [mine, theirs, here, there] : [theirs, mine, there, here];
          bind = base.join('|');
          expected = await mac(key, [role === 'cam' ? 'view' : 'cam', ...base].join('|'));
          conn.send({ t: 'auth', m: await mac(key, [role, ...base].join('|')) });
        } else if (m?.t === 'auth' && expected) {
          if (m.m !== expected) throw new Error('wrong key');
          clearTimeout(timer);
          done = true;
          resolve(Object.assign(h => { handler = h; early.splice(0).forEach(h); }, { bind }));
        } else throw new Error('unexpected');
      }).catch(fail);
    });
  });
}

/* The optional password. It is checked after the key, as a step of its own, so that someone who
   only has the link must ask the camera about every guess. What crosses the channel is a proof
   tied to this one connection, never the password, so it is no use to anyone who relays it. */
const stretch = async (word, salt) => {
  const k = await crypto.subtle.importKey('raw', enc(word.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc(salt), iterations: 600000 }, k, 256));
};
const random = () => hex(crypto.getRandomValues(new Uint8Array(16)));
const HEX32 = /^[0-9a-f]{32}$/;

const STUN = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }];
function iceServers(t) {
  const base = [...STUN, ...(window.peerjs?.util?.defaultConfig?.iceServers || []).filter(s => String(s.urls).startsWith('turn'))];
  return t?.url ? [...base, { urls: turnUrls(t.url), username: t.user, credential: t.pass }] : base;
}
/* The watch link carries the relay details too. Many phones on mobile data can only be
   reached through a relay they asked for themselves, before they have met the camera. */
const packTurn = t => t?.url ? '.' + btoa(String.fromCharCode(...enc(JSON.stringify([t.url, t.user, t.pass])))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : '';
function unpackTurn(text) {
  try {
    const [url, user, pass] = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))));
    return goodTurn({ url, user, pass });
  } catch { return null; }
}
const goodTurn = t => t && [t.url, t.user, t.pass].every(x => typeof x === 'string' && x.length < 300) && t.url ? { url: t.url, user: t.user, pass: t.pass } : null;
const WATCH = /#watch=([\w-]{24})(?:\.([\w-]+))?$/;

/* A phone with an older link, or older relay details, gets the current ones from the camera
   through the introduction server, sealed with the key so that the server can't read them. */
const sealKey = async key => crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc('ragu-cam-relay:' + key)), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(key, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const box = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await sealKey(key), enc(text)));
  return btoa(String.fromCharCode(...iv, ...box));
}
async function unseal(key, text) {
  const b = Uint8Array.from(atob(text), c => c.charCodeAt(0));
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, await sealKey(key), b.slice(12)));
}
const turnTag = async (key, t) => (await mac(key, 'relay|' + packTurn(t))).slice(0, 16);

/* What each end offered, such as "direct v6, public v4, relay v4", to explain a failure */
function routes(sdp) {
  const kinds = { host: 'direct', srflx: 'public', prflx: 'public', relay: 'relay' };
  const all = [...(sdp || '').matchAll(/a=candidate:\S+ \d+ (\S+) \d+ (\S+) \d+ typ (\w+)/g)]
    .map(([, proto, ip, typ]) => (kinds[typ] || typ) + (ip.endsWith('.local') ? '' : ip.includes(':') ? ' v6' : ' v4') + (/tcp/i.test(proto) ? ' tcp' : ''));
  return [...new Set(all)].join(', ') || 'none';
}

function turnUrls(text) {
  return text.split(/[\s,]+/).filter(Boolean).flatMap(u => /^turns?:/.test(u) ? [u] :
    [`turn:${u}?transport=udp`, `turn:${u}?transport=tcp`, `turns:${u.replace(/:\d+$/, '')}:443?transport=tcp`]);
}

/* True when the relay accepts these details, by asking it for an address. */
async function relayWorks(t) {
  const pc = new RTCPeerConnection({ iceServers: [{ urls: turnUrls(t.url), username: t.user, credential: t.pass }], iceTransportPolicy: 'relay' });
  try {
    const got = new Promise(ok => { pc.onicecandidate = e => { if (/ typ relay /.test(e.candidate?.candidate + ' ')) ok(true); }; });
    pc.createDataChannel('test'); await pc.setLocalDescription(await pc.createOffer());
    return await Promise.race([got, wait(12000).then(() => false)]);
  } finally { pc.close(); }
}

/* Keeps the screen on while wanted() is true. Safari only allows the first request right after a
   finished tap, and the system can take the lock back at any time, so keep asking. tell() gets
   '' when it works, 'refused' or 'missing' when it doesn't. */
function keepAwake(wanted, tell = () => {}) {
  if (!navigator.wakeLock) { tell('missing'); return () => {}; }
  let lock = null, asking = false;
  const check = async () => {
    if (!wanted()) { lock?.release().catch(() => {}); lock = null; return; }
    if (asking || document.hidden || (lock && !lock.released)) return;
    asking = true;
    try { lock = await navigator.wakeLock.request('screen'); tell(''); }
    catch { if (!document.hidden) tell('refused'); }
    asking = false;
  };
  for (const type of ['click', 'pointerup', 'keydown']) document.addEventListener(type, () => setTimeout(check));
  document.addEventListener('visibilitychange', check);
  setInterval(check, 5000);
  return check;
}

/* ---------- camera ---------- */
function camera() {
  show('camera');
  if (location.hash !== '#camera') history.pushState(null, '', '#camera');
  let key = store.get('key', '');
  if (!KEY.test(key)) store.set('key', key = randomKey());
  const video = $('cam-video');
  const sessions = new Set(), events = [];
  const turn = () => goodTurn(store.get('turn', null));
  const sens = store.get('sens', { motion: 2, noise: 2 });
  const S = { stream: null, micOn: true, facing: store.get('facing', 'environment'), device: '', devices: [], torch: false, name: store.get('name', 'Ragu cam'), paused: false };
  // Every browser that ever watched with this key, and when it first did
  const devices = store.get('devices', []);
  let peer, online = false, starting = null, audio = null, analyser, samples, level = 0, talkers = 0;

  /* capture */
  async function open() {
    const video = { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24, max: 30 } };
    if (S.device) video.deviceId = { exact: S.device }; else video.facingMode = S.facing;
    const sound = { echoCancellation: true, noiseSuppression: false, autoGainControl: false };
    try { return await navigator.mediaDevices.getUserMedia({ video, audio: sound }); }
    catch (e) {
      if (e.name === 'OverconstrainedError') { S.device = ''; return navigator.mediaDevices.getUserMedia({ video: true, audio: sound }); }
      if (e.name === 'NotFoundError') return navigator.mediaDevices.getUserMedia({ video, audio: false });
      throw e;
    }
  }
  function start() { return starting ||= begin().finally(() => { starting = null; }); }
  async function begin() {
    $('cam-start').hidden = false; $('cam-retry').hidden = true;
    $('cam-msg').textContent = 'Starting the camera…';
    if (!navigator.mediaDevices?.getUserMedia) {
      $('cam-msg').textContent = 'This page can’t reach a camera. Open it over https in Safari or Chrome.';
      return;
    }
    // Phones can only run one camera at a time, so let go of the old one first.
    S.stream?.getTracks().forEach(t => { t.onended = t.onmute = t.onunmute = null; t.stop(); });
    try { S.stream = await open(); }
    catch (e) {
      $('cam-msg').textContent = {
        NotAllowedError: 'Camera access is blocked. Allow camera and microphone for this site, then start again.',
        NotFoundError: 'No camera found on this device.',
        NotReadableError: 'Another app is using the camera. Close it, then start again.'
      }[e.name] || 'The camera didn’t start (' + e.name + ').';
      $('cam-retry').hidden = false;
      if (e.name === 'NotReadableError' || e.name === 'AbortError') setTimeout(() => S.stream?.active || start(), 8000);
      return;
    }
    video.srcObject = S.stream; video.play().catch(() => {});
    $('cam-start').hidden = true;
    const [v] = S.stream.getVideoTracks(), [a] = S.stream.getAudioTracks();
    S.torch = false; S.paused = false; lastFrame = null;
    for (const t of S.stream.getTracks()) t.onended = () => setTimeout(start, 1500);
    v.onmute = () => { S.paused = true; sendState(); };
    v.onunmute = () => { S.paused = false; sendState(); };
    if (a) a.enabled = S.micOn;
    S.devices = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'videoinput');
    S.device = v.getSettings().deviceId || S.device;
    $('cam-flip').hidden = S.devices.length < 2;
    $('cam-mic').disabled = !a;
    if (!a) $('cam-mic').textContent = 'No microphone';
    listen(a);
    for (const s of sessions) if (s.pc) { s.video.replaceTrack(v); s.audio.replaceTrack(a || null); }
    awake(); sendState();
    if (!peer) connect();
  }
  function flip() {
    const i = S.devices.findIndex(d => d.deviceId === S.device);
    if (S.devices.length === 2 || S.devices.length > 2 && !matchMedia('(pointer:coarse)').matches) S.device = S.devices[(i + 1) % S.devices.length].deviceId;
    else { // phones list every lens; people mean front or back
      S.facing = (S.stream?.getVideoTracks()[0]?.getSettings().facingMode || S.facing) === 'user' ? 'environment' : 'user';
      S.device = ''; store.set('facing', S.facing);
    }
    return start();
  }
  const awake = keepAwake(() => !!S.stream, problem => {
    $('wake-tip').hidden = !problem;
    $('wake-tip').textContent = problem === 'missing' ? 'This browser can’t keep the screen on by itself. Set auto-lock to Never.'
      : 'The screen may turn off. Tap this page once. If this message stays, set auto-lock to Never.';
  });

  /* sound */
  function listen(track) {
    analyser = null; level = 0;
    if (!track) return;
    audio ||= new (window.AudioContext || window.webkitAudioContext)();
    audio.resume().catch(() => {});
    analyser = audio.createAnalyser(); analyser.fftSize = 2048; samples = new Float32Array(2048);
    audio.createMediaStreamSource(new MediaStream([track])).connect(analyser);
  }
  let quiet = 0.3;
  function hear() {
    if (!analyser || audio.state !== 'running') return;
    analyser.getFloatTimeDomainData(samples);
    let sum = 0; for (const x of samples) sum += x * x;
    const db = 10 * Math.log10(sum / samples.length + 1e-9);
    level = S.micOn ? Math.min(1, Math.max(0, (db + 65) / 55)) : 0;
    $('cam-meter').style.transform = `scaleX(${level.toFixed(2)})`;
    const need = [2, .78, .6, .42][sens.noise];
    if (!talkers && level > need && level > quiet + .12) note('noise');
    quiet += (level - quiet) * (level > quiet ? .01 : .1);
  }

  /* movement: compare small grey frames, ignoring overall brightness changes */
  const small = Object.assign(document.createElement('canvas'), { width: 64, height: 48 });
  const sctx = small.getContext('2d', { willReadFrequently: true });
  let lastFrame = null;
  function look() {
    if (!S.stream?.active || video.readyState < 2) return;
    sctx.drawImage(video, 0, 0, 64, 48);
    const d = sctx.getImageData(0, 0, 64, 48).data, g = new Float32Array(3072);
    let mean = 0;
    for (let i = 0; i < 3072; i++) mean += g[i] = .3 * d[i * 4] + .6 * d[i * 4 + 1] + .1 * d[i * 4 + 2];
    mean /= 3072;
    if (lastFrame) {
      let n = 0;
      for (let i = 0; i < 3072; i++) if (Math.abs(g[i] - mean - lastFrame[i]) > 18) n++;
      if (n / 3072 > [2, .15, .05, .015][sens.motion]) note('motion');
    }
    for (let i = 0; i < 3072; i++) g[i] -= mean;
    lastFrame = g;
  }

  const lastNote = { motion: 0, noise: 0 };
  const thumb = document.createElement('canvas');
  function note(kind) {
    const now = Date.now();
    if (now - lastNote[kind] < 30000) return;
    lastNote[kind] = now;
    let img = '';
    if (video.videoWidth) {
      thumb.width = 320; thumb.height = Math.round(320 * video.videoHeight / video.videoWidth);
      if (thumb.height > 320) { thumb.width = Math.round(320 * 320 / thumb.height); thumb.height = 320; }
      thumb.getContext('2d').drawImage(video, 0, 0, thumb.width, thumb.height);
      // PeerJS refuses JSON messages above 16 KB
      for (const q of [.6, .4, .2]) if ((img = thumb.toDataURL('image/jpeg', q)).length < 15000) break;
      if (img.length >= 15000) img = '';
    }
    const e = { id: now + kind, at: now, kind, img };
    events.push(e); if (events.length > 60) events.shift();
    broadcast({ t: 'event', e });
  }

  /* viewers */
  const broadcast = m => { for (const s of sessions) if (s.ok) s.send(m); };
  /* password: { salt, proof } once set. A phone that got it right holds a pass, valid for ttl days from then. */
  const lock = () => store.get('lock', null);
  const ttl = () => store.get('ttl', 30);
  const wrongs = [];
  let queue = Promise.resolve(), misses = 0, openAt = 0;
  const wrongEvent = at => ({ id: at + 'wrong', at, kind: 'wrong', img: '' });
  // Resolves once this phone has shown a valid pass or the password. Until then it gets nothing else.
  function unlock(s, listenTo) {
    s.locked = true;
    // Someone with only the link must not use up every place, so the longest-waiting one makes way
    const waiting = [...sessions].filter(o => o.locked);
    if (waiting.length > 6) waiting[0].end();
    const refuse = why => { s.send({ t: 'denied', why }); setTimeout(s.end, 3000); };
    return new Promise(resolve => {
      const timer = setTimeout(s.end, 30000);
      let answered = false;
      const open = pass => { s.locked = false; s.send({ t: 'unlocked', pass }); resolve(); };
      listenTo(async m => {
        if (m?.t === 'me') { s.hello = m; return; }
        if (answered || !['none', 'pass', 'word'].includes(m?.t)) return;
        answered = true; clearTimeout(timer);
        if (m.t === 'none') return refuse('');
        if (m.t === 'pass') {
          const p = store.get('passes', []).find(p => p.id === m.id);
          if (!p || m.m !== await mac(p.secret, 'pass|' + listenTo.bind)) return refuse('changed');
          if (!sessions.has(s)) return;
          if (!ttl() || Date.now() - p.at < ttl() * 864e5) return open();
          store.set('passes', store.get('passes', []).filter(o => o.id !== p.id));
          return refuse('expired');
        }
        // One guess at a time for everyone together, so that more connections don't mean more guesses
        const hold = setInterval(() => s.send({ t: 'hold' }), 2000);
        queue = queue.then(async () => {
          if (Date.now() - openAt > 600000) misses = 0;
          while (Date.now() < openAt && sessions.has(s)) await wait(250);
          const l = lock();
          if (!sessions.has(s) || !l) return s.end();
          const right = m.m === await mac(l.proof, 'word|' + listenTo.bind);
          if (!sessions.has(s)) return;
          if (!right) {
            openAt = Date.now() + Math.min(30000, 1000 * 2 ** misses++);
            const at = Date.now(); wrongs.push(at); if (wrongs.length > 20) wrongs.shift();
            broadcast({ t: 'event', e: wrongEvent(at) });
            return refuse('wrong');
          }
          misses = openAt = 0;
          const p = { id: random(), secret: random(), at: Date.now() };
          store.set('passes', [...store.get('passes', []), p].slice(-40));
          open({ id: p.id, secret: p.secret });
        }).catch(e => { console.warn('password', e); s.end(); }).finally(() => clearInterval(hold));
      });
      s.send({ t: 'lock', salt: lock().salt });
    });
  }
  // One phone can hold two connections for a moment while it reconnects
  const watching = () => new Set([...sessions].filter(s => s.ok).map(s => s.device || s)).size;
  const deviceEvent = d => ({ id: d.at + 'device', at: d.at, kind: 'device', img: '' });
  function meet(s, id) {
    if (s.met || !s.ok) return;
    s.met = true; s.device = id;
    if (!id || !devices.some(d => d.id === id)) {
      const d = { id, at: Date.now() };
      devices.push(d); if (devices.length > 40) devices.shift();
      store.set('devices', devices); broadcast({ t: 'event', e: deviceEvent(d) });
    }
    hideLink(true); sendState();
  }
  const state = () => ({ t: 'state', name: S.name, viewers: watching(), sens, cams: S.devices.length, paused: S.paused, mic: S.micOn && !!S.stream?.getAudioTracks().length, torch: S.torch, canTorch: !!S.stream?.getVideoTracks()[0]?.getCapabilities?.().torch });
  function sendState() { broadcast(state()); status(); }
  function status() {
    const n = watching();
    $('cam-dot').className = 'dot ' + (online ? 'on' : 'wait');
    $('cam-status').textContent = S.paused ? 'Camera paused by this device' : n ? (n === 1 ? '1 person watching' : n + ' people watching') : online ? 'Ready, nobody watching' : 'Connecting to the internet…';
  }

  async function offerRelay(conn) {
    const t = turn(), via = peer;
    if (!t || !via?.open || conn.metadata?.relay === await turnTag(key, t)) return;
    const hint = via.connect(conn.peer, { serialization: 'json', metadata: { relay: await seal(key, packTurn(t).slice(1)) } });
    setTimeout(() => hint?.close(), 15000);
  }
  async function admit(conn) {
    // Strangers who can't prove the key must not use up the places of people who can
    if (conn.serialization !== 'json' || [...sessions].filter(s => !s.ok && !s.locked).length >= 6) return conn.close();
    offerRelay(conn).catch(e => console.warn('relay hint', e));
    const s = { conn, ok: false, pc: null, talking: false, send: m => { try { if (conn.open) conn.send(m); } catch { /* closing */ } } };
    sessions.add(s);
    const end = () => {
      if (!sessions.delete(s)) return;
      if (s.talking) talkers--;
      clearTimeout(s.unnamed); s.pc?.close(); s.player?.remove(); conn.close();
      if (s.ok) sendState();
    };
    s.end = end;
    conn.on('close', end); conn.on('error', end);
    let listenTo;
    try { listenTo = await handshake(conn, key, 'cam'); } catch { return end(); }
    if (!sessions.has(s)) return;
    if (lock()) { await unlock(s, listenTo); if (!sessions.has(s)) return; }
    if ([...sessions].filter(o => o.ok).length >= 6) return end();
    s.ok = true; s.seen = Date.now();
    s.unnamed = setTimeout(() => meet(s, ''), 8000); // it didn't say which device it is
    const pc = s.pc = new RTCPeerConnection({ iceServers: iceServers(turn()) });
    const [v] = S.stream?.getVideoTracks() || [], [a] = S.stream?.getAudioTracks() || [];
    s.video = pc.addTransceiver(v || 'video', { direction: 'sendonly' }).sender;
    s.audio = pc.addTransceiver(a || 'audio', { direction: 'sendrecv' }).sender;
    pc.onicecandidate = e => e.candidate && s.send({ t: 'ice', c: e.candidate.toJSON() });
    pc.onconnectionstatechange = () => { if (['failed', 'closed'].includes(pc.connectionState)) end(); };
    pc.ontrack = e => {
      s.player = Object.assign(document.createElement('audio'), { autoplay: true, srcObject: new MediaStream([e.track]) });
      s.player.playsInline = true; document.body.append(s.player); s.player.play().catch(() => {});
    };
    let chain = Promise.resolve();
    const take = m => { s.seen = Date.now(); chain = chain.then(() => command(s, m)).catch(e => console.warn('command', e)); };
    listenTo(take); if (s.hello) take(s.hello);
    s.send(state());
    for (const e of [...events, ...devices.map(deviceEvent), ...wrongs.map(wrongEvent)].sort((a, b) => a.at - b.at)) s.send({ t: 'event', e, old: true });
    await pc.setLocalDescription(await pc.createOffer());
    s.send({ t: 'offer', sdp: pc.localDescription.sdp, turn: turn() });
    status();
  }
  async function command(s, m) {
    if (m?.t === 'answer') await s.pc.setRemoteDescription({ type: 'answer', sdp: m.sdp });
    else if (m?.t === 'ice') await s.pc.addIceCandidate(m.c);
    else if (m?.t === 'me' && /^[0-9a-f]{32}$/.test(m.id)) meet(s, m.id);
    else if (m?.t === 'flip') await flip();
    else if (m?.t === 'torch') {
      await S.stream.getVideoTracks()[0].applyConstraints({ advanced: [{ torch: !S.torch }] });
      S.torch = !S.torch; sendState();
    } else if (m?.t === 'sens' && ['motion', 'noise'].includes(m.k) && [0, 1, 2, 3].includes(m.v)) {
      sens[m.k] = m.v; store.set('sens', sens); sendState();
    } else if (m?.t === 'talk' && !!m.on !== s.talking) { s.talking = !!m.on; talkers += s.talking ? 1 : -1; }
    else if (m?.t === 'quality') {
      const p = s.video.getParameters(); if (!p.encodings?.length) return;
      p.encodings[0].maxBitrate = m.v === 'low' ? 350000 : 2500000;
      p.encodings[0].scaleResolutionDownBy = m.v === 'low' ? 2 : 1;
      await s.video.setParameters(p);
    }
  }

  /* staying reachable */
  async function connect() {
    const id = await peerId(key);
    let token = store.get('token', ''); if (!token) store.set('token', token = hex(crypto.getRandomValues(new Uint8Array(8))));
    const p = peer = new Peer(id, { token, config: { iceServers: iceServers(turn()) }, debug: 0 });
    let tries = 0;
    const again = () => {
      if (p !== peer) return;
      online = false; status();
      setTimeout(() => {
        if (p !== peer || p.open) return;
        if (p.destroyed) return connect();
        try { p.reconnect(); } catch { /* already on it */ }
      }, Math.min(30000, 1500 * 2 ** tries++));
    };
    p.on('open', () => { tries = 0; online = true; status(); });
    p.on('connection', admit);
    p.on('disconnected', again);
    p.on('close', again);
    p.on('error', e => { console.warn('peer', e.type); if (['network', 'server-error', 'socket-error', 'socket-closed', 'unavailable-id'].includes(e.type)) again(); });
  }
  // A socket can die silently when Wi-Fi drops, so renew it now and then. Live viewers aren't affected.
  const renew = () => { if (peer?.open) peer.disconnect(); };
  setInterval(renew, 4 * 60000);
  addEventListener('online', renew);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    audio?.resume().catch(() => {});
    const v = S.stream?.getVideoTracks()[0];
    if (S.stream && (!v || v.readyState === 'ended' || v.muted)) start();
  });
  document.addEventListener('pointerdown', () => { audio?.resume().catch(() => {}); });
  setInterval(() => { hear(); if (sessions.size) broadcast({ t: 'level', v: +level.toFixed(2) }); }, 250);
  setInterval(look, 500);
  setInterval(() => { for (const s of [...sessions]) if (s.ok && Date.now() - s.seen > 90000) s.end(); }, 10000);

  /* page */
  const link = () => location.origin + location.pathname + '#watch=' + key + packTurn(turn());
  const drawLink = () => {
    const q = qrcode(0, turn() ? 'L' : 'M'); q.addData(link()); q.make();
    $('qr').src = q.createDataURL(4, 12);
    $('link-relay').hidden = !turn();
  };
  drawLink();
  // The link is the key to the camera, so once a phone has it, don't leave it on show at home
  function hideLink(yes) { $('pair').hidden = yes; $('link-hidden').hidden = !yes; }
  hideLink(devices.length > 0);
  $('link-show').onclick = () => hideLink(false);
  $('link-copy').onclick = async () => {
    try { await navigator.clipboard.writeText(link()); $('link-copy').textContent = 'Copied'; await wait(1800); $('link-copy').textContent = 'Copy link'; }
    catch { prompt('Copy this link', link()); }
  };
  $('link-share').hidden = !navigator.share;
  $('link-share').onclick = () => navigator.share({ title: S.name, url: link() }).catch(() => {});
  $('link-new').onclick = () => { if (confirm('Everyone will need the new link to watch. Make a new one?')) { store.set('key', randomKey()); store.set('devices', []); store.set('passes', []); store.set('token', ''); location.reload(); } };
  $('cam-retry').onclick = start;
  $('cam-flip').onclick = flip;
  $('cam-mic').onclick = () => {
    S.micOn = !S.micOn; for (const t of S.stream?.getAudioTracks() || []) t.enabled = S.micOn;
    $('cam-mic').setAttribute('aria-pressed', S.micOn); $('cam-mic').textContent = S.micOn ? 'Microphone on' : 'Microphone off'; sendState();
  };
  $('cam-dim').onclick = () => { $('dim').hidden = false; $('dim').focus(); };
  $('dim').onclick = () => { $('dim').hidden = true; };
  $('cam-stop').onclick = goHome;
  $('cam-name').value = S.name;
  $('cam-name').onchange = e => { S.name = e.target.value.trim() || 'Ragu cam'; store.set('name', S.name); sendState(); };
  const t = store.get('turn', {}) || {};
  $('turn-url').value = t.url || ''; $('turn-user').value = t.user || ''; $('turn-pass').value = t.pass || '';
  $('turn-save').onclick = async () => {
    const v = { url: $('turn-url').value.trim(), user: $('turn-user').value.trim(), pass: $('turn-pass').value.trim() };
    try { if (v.url) new RTCPeerConnection({ iceServers: [{ urls: turnUrls(v.url), username: v.user, credential: v.pass }] }).close(); }
    catch { $('turn-note').textContent = 'That doesn’t look right. Check all three values.'; return; }
    if (v.url) {
      $('turn-save').disabled = true; $('turn-note').textContent = 'Testing the relay…';
      const ok = await relayWorks(v).catch(() => false);
      $('turn-save').disabled = false;
      if (!ok) { $('turn-note').textContent = 'The relay didn’t accept these details, so they weren’t saved. Check all three values.'; return; }
    }
    store.set('turn', v.url ? v : null);
    drawLink();
    $('turn-note').textContent = v.url ? 'The relay works and is saved. Phones pick it up by themselves.' : 'Relay removed.';
    if (peer) { const old = peer; peer = null; for (const s of [...sessions]) s.end(); old.destroy(); online = false; status(); connect(); }
  };
  const drawLock = () => {
    const on = !!lock();
    $('lock-state').textContent = on ? 'A password is set. To change it, enter a new one.' : 'No password is set. Anyone who has the watch link can watch.';
    $('link-who').textContent = on ? 'Anyone who has this link and the password can watch.' : 'Anyone who has this link can watch.';
    $('lock-save').textContent = on ? 'Change password' : 'Set password'; $('lock-off').hidden = !on;
  };
  drawLock();
  $('lock-ttl').value = ttl();
  $('lock-ttl').onchange = e => { store.set('ttl', +e.target.value); $('lock-note').textContent = 'Saved.'; };
  $('lock-form').onsubmit = async e => {
    e.preventDefault();
    const word = $('lock-word').value, note = t => { $('lock-note').textContent = t; };
    if (word.length < 8) return note('Use at least 8 characters.');
    $('lock-save').disabled = true;
    const salt = random(), l = { salt, proof: await stretch(word, salt) };
    $('lock-save').disabled = false;
    store.set('passes', []); store.set('lock', l);
    if (lock()?.salt !== salt) return note('This browser didn’t save the password, so it isn’t on. Private windows can cause this.');
    misses = openAt = 0;
    for (const s of [...sessions]) s.end();
    $('lock-word').value = ''; drawLock(); note('Saved. Every phone now has to enter it, so try it on yours before you leave.');
  };
  $('lock-off').onclick = () => {
    if (!confirm('Remove the password? Anyone who has the link can then watch.')) return;
    store.set('lock', null); store.set('passes', []);
    for (const s of [...sessions]) if (s.locked) s.end();
    drawLock(); $('lock-note').textContent = 'Password removed.';
  };
  addEventListener('pagehide', () => peer?.destroy());
  addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
  start();
}

/* ---------- viewer ---------- */
function viewer(key, linkTurn) {
  show('viewer');
  const cams = () => store.get('cams', []);
  const known = cams().find(c => c.key === key);
  let turn = linkTurn || goodTurn(known?.turn);
  // The pass stands in for the password on this device; word is one just typed, until the camera answers
  let pass = known?.pass, word = '', asking = false;
  const remember = name => store.set('cams', [{ key, name, turn, pass }, ...cams().filter(c => c.key !== key)]);
  let name = known?.name || 'Ragu cam'; if (known) remember(name); // a new one is kept once it proves it's real
  let me = store.get('me', ''); if (!/^[0-9a-f]{32}$/.test(me)) store.set('me', me = hex(crypto.getRandomValues(new Uint8Array(16))));
  $('v-name').textContent = document.title = name;
  const video = $('v-video');
  let run = 0, live = null, fails = 0, blocked = 0, retry, mic = null, chimer = null, unseen = 0;
  const events = new Map();

  function say(state, msg, help = '') {
    $('v-dot').className = 'dot ' + (state === 'Live' ? 'on' : 'wait');
    $('v-state').textContent = state;
    asking = false; $('v-pass').hidden = true;
    $('v-wait').hidden = !msg; $('v-msg').textContent = msg || ''; $('v-help').textContent = help;
    for (const id of ['v-talk', 'v-snap', 'v-flip', 'v-torch', 'v-full', 'v-pip', 'v-motion', 'v-noise', 'v-quality']) $(id).disabled = state !== 'Live';
  }
  const awake = keepAwake(() => !!live?.playing); // only while there is something to watch
  const send = m => { try { live?.conn.open && live.conn.send(m); } catch { /* reconnecting */ } };

  function drop() {
    clearTimeout(retry);
    const l = live; live = null; run++;
    if (l) { clearInterval(l.timer); l.pc?.close(); l.peer.destroy(); }
    stopTalk(); $('v-meter').style.transform = 'scaleX(0)';
  }
  function later(msg, help) {
    drop(); fails++;
    say('Offline', msg, help);
    retry = setTimeout(connect, Math.min(15000, 1000 * 2 ** Math.min(fails, 4)));
  }

  function ask(why) {
    drop(); fails = blocked = 0; word = '';
    // Leave nothing from an earlier visit on screen
    video.srcObject = null; events.clear(); $('v-log').replaceChildren(); $('v-none').hidden = false; $('v-watchers').textContent = ''; tell('');
    say('Locked', { wrong: 'That password isn’t right.', changed: 'The password was changed.', expired: 'It’s time to enter the password again.' }[why] || 'This camera has a password.',
      why === 'wrong' ? 'Check it and try again.' : 'This device will remember it.');
    asking = true; $('v-pass').hidden = false; $('v-word').value = ''; $('v-word').focus();
  }
  $('v-pass').onsubmit = e => {
    e.preventDefault();
    if (!(word = $('v-word').value)) return;
    $('v-word').blur(); fails = 0; connect();
  };
  async function answer(m, bind) {
    if (m.t === 'lock' && HEX32.test(m.salt)) {
      if (word) {
        say('Connecting', 'Checking the password…');
        send({ t: 'word', m: await mac(await stretch(word, m.salt), 'word|' + bind) });
      } else if (pass) send({ t: 'pass', id: pass.id, m: await mac(pass.secret, 'pass|' + bind) });
      else { send({ t: 'none' }); ask(); }
    } else if (m.t === 'denied') { pass = undefined; remember(name); ask(m.why); }
    else if (m.t === 'hold') say('Connecting', 'Checking the password…', 'There were wrong tries, so this can take a little longer.');
    else if (m.t === 'unlocked') {
      word = ''; say('Connecting', 'Connecting to the camera…');
      if (HEX32.test(m.pass?.id) && HEX32.test(m.pass.secret)) { pass = { id: m.pass.id, secret: m.pass.secret }; remember(name); }
    }
  }

  async function connect() {
    drop();
    const attempt = run, on = f => (...a) => { if (attempt === run) return f(...a); };
    if (!fails) say('Connecting', 'Connecting to the camera…');
    const id = await peerId(key), tag = await turnTag(key, turn);
    if (attempt !== run) return;
    const peer = new Peer({ config: { iceServers: iceServers(turn) }, debug: 0 });
    const l = live = { peer, conn: null, pc: null, heard: Date.now(), playing: false, found: false, timer: 0 };
    const lost = on(() => l.playing ? later('Connection lost. Reconnecting…')
      : l.found && ++blocked > 1 ? later('Can’t get the video through on this network.', (turn ? 'The relay didn’t help. Check it in the camera’s settings at home.' : 'Reload the camera page at home and add a relay server in its settings. Watching through a VPN into your home also works.') + ` (Here: ${routes(l.conn?.peerConnection?.localDescription?.sdp)}. Camera: ${routes(l.conn?.peerConnection?.remoteDescription?.sdp)}.)`)
      : later('Still trying to reach the camera…'));
    l.timer = setInterval(() => { if (Date.now() - l.heard > (l.playing ? 9000 : 22000)) lost(); else if (l.playing) send({ t: 'here' }); }, 2000);
    peer.on('error', on(e => {
      if (e.type === 'peer-unavailable') later('The camera is off or not connected.', 'The page at home needs to be open, with the screen on. This will connect by itself when it’s back.');
      else if (['network', 'server-error', 'socket-error', 'socket-closed'].includes(e.type)) { if (!l.playing) later('No connection. Check this device’s internet.'); }
      else lost();
    }));
    peer.on('connection', on(async c => {
      if (c.serialization !== 'json') return c.close();
      try {
        const t = unpackTurn(await unseal(key, String(c.metadata?.relay)));
        if (attempt !== run || !t || l.playing || packTurn(t) === packTurn(turn)) return;
        turn = t; remember(name); connect(); // start over, now with the relay
      } catch { c.close(); }
    }));
    peer.on('open', on(async () => {
      if (l.conn) return;
      const conn = l.conn = peer.connect(id, { serialization: 'json', reliable: true, metadata: { relay: tag } });
      conn.on('close', lost);
      conn.peerConnection?.addEventListener('signalingstatechange', on(() => { if (conn.peerConnection?.remoteDescription) l.found = true; }));
      let listenTo;
      try { listenTo = await handshake(conn, key, 'view'); }
      catch (e) { if (attempt === run) e.message === 'wrong key' ? later('That camera didn’t recognise this link.', 'Get a fresh link from the camera.') : lost(); return; }
      if (attempt !== run) return;
      l.heard = Date.now(); remember(name); send({ t: 'me', id: me });
      let chain = Promise.resolve();
      listenTo(on(m => { l.heard = Date.now(); chain = chain.then(on(() => ['lock', 'denied', 'hold', 'unlocked'].includes(m?.t) ? answer(m, listenTo.bind) : receive(l, m, lost))).catch(e => console.warn('message', e)); }));
    }));
  }

  async function receive(l, m, lost) {
    if (m?.t === 'offer') {
      if ('turn' in m) { turn = goodTurn(m.turn); remember(name); } // learned for next time, on any network
      const pc = l.pc = new RTCPeerConnection({ iceServers: iceServers(turn) });
      const stream = new MediaStream();
      pc.ontrack = e => { stream.addTrack(e.track); video.srcObject = stream; video.play().catch(() => {}); };
      pc.onicecandidate = e => e.candidate && send({ t: 'ice', c: e.candidate.toJSON() });
      pc.onconnectionstatechange = () => {
        if (pc !== live?.pc) return;
        if (pc.connectionState === 'connected') {
          l.playing = true; fails = blocked = 0; say('Live'); awake(); send({ t: 'quality', v: $('v-quality').value }); setTimeout(() => path(pc), 3000);
        } else if (pc.connectionState === 'failed') lost();
      };
      await pc.setRemoteDescription({ type: 'offer', sdp: m.sdp });
      // Keep a way back open so that Talk needs no new negotiation
      const back = pc.getTransceivers().find(t => t.receiver.track.kind === 'audio');
      back.direction = 'sendrecv'; l.talk = back.sender;
      await pc.setLocalDescription(await pc.createAnswer());
      send({ t: 'answer', sdp: pc.localDescription.sdp });
    } else if (m?.t === 'ice') await l.pc?.addIceCandidate(m.c);
    else if (m?.t === 'level') $('v-meter').style.transform = `scaleX(${Math.min(1, Math.max(0, +m.v || 0))})`;
    else if (m?.t === 'state') {
      name = String(m.name).slice(0, 40); $('v-name').textContent = document.title = name; remember(name);
      $('v-watchers').textContent = m.viewers > 1 ? m.viewers + ' devices are watching now, including this one.' : '';
      $('v-motion').value = m.sens.motion; $('v-noise').value = m.sens.noise;
      $('v-flip').hidden = m.cams < 2; $('v-torch').hidden = !m.canTorch; $('v-torch').setAttribute('aria-pressed', !!m.torch);
      tell(m.paused ? 'The device at home has paused its camera. Its screen may be locked or another app is in front.' : m.mic ? '' : 'The microphone at home is off.');
    } else if (m?.t === 'event') log(m.e, m.old);
  }
  const tell = t => { $('v-note').textContent = t; };
  async function path(pc) {
    if (pc.connectionState !== 'connected') return;
    const stats = [...(await pc.getStats()).values()];
    const pair = stats.find(s => s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded');
    const relay = stats.some(s => pair && [pair.localCandidateId, pair.remoteCandidateId].includes(s.id) && s.candidateType === 'relay');
    $('v-path').textContent = relay ? 'Connected through a relay server. The video stays encrypted.' : 'Connected directly to the camera.';
  }

  function log(e, old) {
    if (!e || events.has(e.id) || !['motion', 'noise', 'device', 'wrong'].includes(e.kind)) return;
    events.set(e.id, e); $('v-none').hidden = true;
    const li = document.createElement('li'), b = document.createElement('button'), text = document.createElement('span'), time = document.createElement('small');
    const at = new Date(e.at), today = at.toDateString() === new Date().toDateString();
    text.textContent = { motion: 'Movement', noise: 'Sound', device: 'New phone or browser connected', wrong: 'Someone entered a wrong password' }[e.kind];
    time.textContent = at.toLocaleString([], today ? { hour: '2-digit', minute: '2-digit' } : { weekday: 'short', hour: '2-digit', minute: '2-digit' });
    text.append(time);
    if (/^data:image\/jpeg;base64,/.test(e.img)) b.append(Object.assign(new Image(), { src: e.img, alt: '' }));
    b.append(text); b.onclick = () => li.classList.toggle('big'); li.append(b);
    $('v-log').prepend(li);
    while ($('v-log').children.length > 100) $('v-log').lastChild.remove();
    if (old) return;
    if ($('v-chime').checked) chime();
    if (document.hidden) document.title = `(${++unseen}) ${name}`;
  }
  function chime() {
    if (chimer?.state !== 'running') return;
    [660, 880].forEach((f, i) => {
      const o = chimer.createOscillator(), g = chimer.createGain(), t = chimer.currentTime + i * .16;
      o.frequency.value = f; g.gain.setValueAtTime(.18, t); g.gain.exponentialRampToValueAtTime(.001, t + .3);
      o.connect(g).connect(chimer.destination); o.start(t); o.stop(t + .32);
    });
  }

  function stopTalk() {
    mic?.getTracks().forEach(t => t.stop()); mic = null; live?.talk?.replaceTrack(null).catch(() => {});
    send({ t: 'talk', on: false });
    $('v-talk').setAttribute('aria-pressed', 'false'); $('v-talk').textContent = 'Talk';
  }
  $('v-talk').onclick = async () => {
    if (mic) return stopTalk();
    const l = live;
    try {
      const got = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true } });
      if (l !== live || mic) return got.getTracks().forEach(t => t.stop());
      mic = got; send({ t: 'talk', on: true });
      await l.talk.replaceTrack(mic.getAudioTracks()[0]);
      $('v-talk').setAttribute('aria-pressed', 'true'); $('v-talk').textContent = 'Stop talking'; tell('');
    } catch (e) { stopTalk(); tell(e.name === 'NotAllowedError' ? 'Allow the microphone for this site to talk to Ragu.' : 'Your microphone didn’t start.'); }
  };
  $('v-sound').onclick = () => {
    video.muted = !video.muted; video.play().catch(() => {});
    $('v-sound').setAttribute('aria-pressed', !video.muted);
    $('v-sound').textContent = video.muted ? 'Turn sound on' : 'Sound on';
  };
  $('v-snap').onclick = () => {
    if (!video.videoWidth) return;
    const c = document.createElement('canvas'); c.width = video.videoWidth; c.height = video.videoHeight; c.getContext('2d').drawImage(video, 0, 0);
    c.toBlob(async b => {
      const d = new Date(), p = n => String(n).padStart(2, '0');
      const f = new File([b], `ragu-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}.jpg`, { type: 'image/jpeg' });
      if (matchMedia('(pointer:coarse)').matches && navigator.canShare?.({ files: [f] })) {
        try { return await navigator.share({ files: [f] }); } catch (e) { if (e.name === 'AbortError') return; }
      }
      const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(f), download: f.name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    }, 'image/jpeg', .92);
  };
  $('v-flip').onclick = () => send({ t: 'flip' });
  $('v-torch').onclick = () => send({ t: 'torch' });
  $('v-full').onclick = () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else if ($('v-stage').requestFullscreen) $('v-stage').requestFullscreen().catch(() => {});
    else video.webkitEnterFullscreen?.();
  };
  $('v-pip').hidden = !document.pictureInPictureEnabled;
  $('v-pip').onclick = () => (document.pictureInPictureElement ? document.exitPictureInPicture() : video.requestPictureInPicture()).catch(() => {});
  $('v-motion').onchange = e => send({ t: 'sens', k: 'motion', v: +e.target.value });
  $('v-noise').onchange = e => send({ t: 'sens', k: 'noise', v: +e.target.value });
  $('v-quality').value = store.get('quality', 'auto');
  $('v-quality').onchange = e => { store.set('quality', e.target.value); send({ t: 'quality', v: e.target.value }); };
  $('v-chime').checked = store.get('chime', false);
  const wakeChime = () => { if ($('v-chime').checked) { chimer ||= new (window.AudioContext || window.webkitAudioContext)(); chimer.resume().catch(() => {}); } };
  $('v-chime').onchange = e => { store.set('chime', e.target.checked); wakeChime(); };
  document.addEventListener('pointerdown', wakeChime);
  $('v-back').onclick = goHome;
  $('v-forget').onclick = () => { if (confirm('Remove this camera? You will need its link to watch again.')) { store.set('cams', cams().filter(c => c.key !== key)); goHome(); } };
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    unseen = 0; document.title = name;
    if (asking) return;
    if (!live || Date.now() - live.heard > 6000) { fails = 0; connect(); } else video.play().catch(() => {});
  });
  addEventListener('online', () => { if (asking) return; fails = 0; connect(); });
  addEventListener('pagehide', drop);
  addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
  connect();
}

/* ---------- start page ---------- */
function goHome() { location.href = location.href.split('#')[0] + '#'; location.reload(); }
function home() {
  show('home');
  for (const c of store.get('cams', [])) {
    if (!KEY.test(c.key)) continue;
    const b = document.createElement('button'); b.textContent = 'Watch ' + c.name;
    b.onclick = () => { location.hash = 'watch=' + c.key; }; $('saved').append(b);
  }
  $('go-camera').onclick = camera;
  $('paste-form').onsubmit = e => {
    e.preventDefault();
    const k = $('paste-link').value.trim().match(WATCH)?.[0];
    if (k) location.hash = k; else $('paste-error').textContent = 'That isn’t a watch link. Copy the whole link from the camera page.';
  };
}
addEventListener('hashchange', () => location.reload());
/* GitHub Pages lets browsers keep old files for ten minutes, so ask which version is current. */
fetch('version.txt?' + Date.now(), { cache: 'no-store' }).then(r => r.ok ? r.text() : '').then(t => {
  const now = t.trim();
  if (!/^\d+$/.test(now) || +now <= +VERSION || sessionStorage.getItem('ragu.tried') === now) return;
  sessionStorage.setItem('ragu.tried', now);
  location.replace(location.pathname + '?v=' + now + location.hash);
}).catch(() => {});
{
  const k = location.hash.match(WATCH);
  // Another site could show this page inside its own and trick people into tapping it
  if (window.top !== window) document.body.textContent = 'Open Ragu cam in its own tab.';
  else if (k) viewer(k[1], k[2] && unpackTurn(k[2])); else if (location.hash === '#camera') camera(); else home();
}
