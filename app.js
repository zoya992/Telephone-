'use strict';
const $ = id => document.getElementById(id);
const ID_PATTERN = /^u[0-9a-f]{32}$/;

let myId, keys, myPub, peer;
let cur = null;        // abhi ka connection (session)
let call = null;       // abhi ki call
let openId = null;     // kaunsi chat khuli hai
const endedCalls = new Set();

// ---------- Storage (sirf is phone mein) ----------
function load(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) || fallback; }
  catch (e) { return fallback; }
}
function save(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); }
  catch (e) { setStatus('Phone mein save nahi ho paya (storage full ya band).'); }
}
let contacts = load('pm.contacts', {});
const history = id => load('pm.h.' + id, []);
function addHistory(id, me, text) {
  const list = history(id);
  list.push({ me, text, t: Date.now() });
  save('pm.h.' + id, list.slice(-500));
  if (openId === id) renderMessages();
  renderContacts();
}
const nameOf = id => (contacts[id] && contacts[id].name) || 'Dost ' + id.slice(1, 7);
function saveContact(id, name) {
  contacts[id] = { name: (name || nameOf(id)).slice(0, 40) };
  save('pm.contacts', contacts);
  renderContacts();
}

// ---------- Security: key pair se pehchan ----------
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const randomHex = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => b.toString(16).padStart(2, '0')).join('');
const EC = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN = { name: 'ECDSA', hash: 'SHA-256' };

async function idFromPublicKey(raw) {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  return 'u' + Array.from(hash.slice(0, 16), b => b.toString(16).padStart(2, '0')).join('');
}

function idb(request) {
  return new Promise((ok, fail) => {
    request.onsuccess = () => ok(request.result);
    request.onerror = () => fail(request.error);
  });
}

// Private key "non-extractable" hai aur phone se bahar nahi jaati
async function loadKeys() {
  const open = indexedDB.open('private-chat', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('keys');
  const db = await idb(open);
  const store = mode => db.transaction('keys', mode).objectStore('keys');
  let pair = await idb(store('readonly').get('me'));
  if (!pair) {
    const fresh = await crypto.subtle.generateKey(EC, false, ['sign', 'verify']);
    try { await idb(store('readwrite').add(fresh, 'me')); } catch (e) { /* dusre tab ne bana di */ }
    pair = await idb(store('readonly').get('me'));
  }
  return pair;
}

// Connection ka DTLS fingerprint: beech wale (man-in-the-middle) ko pakadne ke liye
function fingerprint(description) {
  const found = (description && description.sdp.match(/^a=fingerprint:.*$/gmi)) || [];
  return [...new Set(found.map(line => line.trim().toLowerCase()))].sort().join('|');
}
const proofData = (signer, verifier, nonce, signerFp, verifierFp) =>
  new TextEncoder().encode(['pm1', signer, verifier, nonce, signerFp, verifierFp].join('\n'));

// ---------- UI ----------
const setStatus = text => { $('status').textContent = text; };

let askDone = null;
function ask(text) {
  closeAsk();
  $('askText').textContent = text;
  $('askBox').hidden = false;
  return new Promise(resolve => { askDone = resolve; });
}
function closeAsk(answer = false) {
  const done = askDone;
  askDone = null;
  $('askBox').hidden = true;
  if (done) done(answer);
}
$('yesBtn').onclick = () => closeAsk(true);
$('noBtn').onclick = () => closeAsk(false);

function renderContacts() {
  const box = $('contacts');
  box.textContent = '';
  const ids = Object.keys(contacts);
  if (!ids.length) {
    const p = document.createElement('p');
    p.className = 'hint';
    p.textContent = 'Abhi koi contact nahi. QR scan karein ya dost ki ID add karein.';
    box.append(p);
  }
  for (const id of ids) {
    const row = document.createElement('div');
    row.className = 'contact';
    const open = document.createElement('button');
    open.className = 'open';
    const title = document.createElement('b');
    title.textContent = nameOf(id) + (cur && cur.ready && cur.peer === id ? ' 🟢' : '');
    const last = document.createElement('small');
    const list = history(id);
    last.textContent = list.length ? list[list.length - 1].text : 'Chat shuru karein';
    open.append(title, last);
    open.onclick = () => { openChat(id); connectTo(id); };
    const rename = document.createElement('button');
    rename.className = 'plain';
    rename.textContent = '✏️';
    rename.setAttribute('aria-label', 'Naam badlein');
    rename.onclick = () => {
      const name = prompt('Naya naam:', nameOf(id));
      if (name && name.trim()) saveContact(id, name.trim());
    };
    const remove = document.createElement('button');
    remove.className = 'plain';
    remove.textContent = '🗑️';
    remove.setAttribute('aria-label', 'Delete');
    remove.onclick = () => {
      if (!confirm(nameOf(id) + ' aur uski chat history delete karein?')) return;
      if (cur && cur.peer === id) dropSession(cur, 'Contact delete ho gaya.');
      delete contacts[id];
      save('pm.contacts', contacts);
      try { localStorage.removeItem('pm.h.' + id); } catch (e) { /* ignore */ }
      renderContacts();
    };
    row.append(open, rename, remove);
    box.append(row);
  }
}

function renderMessages() {
  const box = $('messages');
  box.textContent = '';
  for (const m of history(openId)) {
    const bubble = document.createElement('div');
    bubble.className = 'bubble' + (m.me ? ' me' : '');
    bubble.textContent = m.text;
    const time = document.createElement('time');
    time.textContent = new Date(m.t).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    bubble.append(time);
    box.append(bubble);
  }
  box.scrollTop = box.scrollHeight;
}

function openChat(id) {
  openId = id;
  $('home').hidden = true;
  $('chat').hidden = false;
  $('chatName').textContent = nameOf(id);
  renderMessages();
  update();
}
$('backBtn').onclick = () => {
  openId = null;
  $('chat').hidden = true;
  $('home').hidden = false;
  renderContacts();
};

function update(note) {
  const online = !!(cur && cur.ready && cur.peer === openId);
  $('sendBtn').disabled = !online;
  $('audioBtn').disabled = $('videoBtn').disabled = !online || !!call;
  const box = $('chatStatus');
  box.textContent = '';
  if (openId) {
    const text = document.createElement('span');
    text.textContent = online ? 'Connected ✅ (pehchan verify ho gayi)'
      : note || (cur && cur.peer === openId ? 'Connect ho raha hai...' : 'Offline');
    box.append(text);
    if (!online && !(cur && cur.peer === openId)) {
      const retry = document.createElement('button');
      retry.textContent = 'Dobara connect';
      retry.onclick = () => connectTo(openId);
      box.append(retry);
    }
  }
  renderContacts();
}

// ---------- Connection ----------
function connectTo(id) {
  if (cur && cur.peer === id) return update();
  if (call) return update('Pehle chalu call kaatein.');
  if (!peer || !peer.open) return update('Aap abhi online nahi hain. Thoda rukkar dobara try karein.');
  if (cur) dropSession(cur);
  cur = newSession(peer.connect(id, { reliable: true, serialization: 'json' }), false);
  cur.timer = setTimeout(() => dropSession(cur && cur.peer === id ? cur : null, 'Dost online nahi hai.'), 20000);
  update();
}

function newSession(c, incoming) {
  const s = { c, peer: c.peer, incoming, nonce: randomHex(24), pub: null, verified: false,
              iAccept: false, theyAccept: false, ready: false, closed: false, queue: Promise.resolve() };
  // Connect karne wala pehle bolta hai, aur jawab na mile toh dobara bhejta hai
  if (!incoming) c.on('open', () => { sendHello(s); s.helloTimer = setInterval(() => sendHello(s), 1000); });
  c.on('data', data => {
    // Messages ko ek-ek karke, kram se process karein
    s.queue = s.queue.then(() => handleData(s, data)).catch(() => dropSession(s, 'Pehchan verify nahi hui.'));
  });
  c.on('close', () => dropSession(s, 'Connection band ho gaya.'));
  c.on('error', () => dropSession(s, 'Connection mein error.'));
  return s;
}

const sendHello = s => send(s, { type: 'hello', pub: myPub, nonce: s.nonce });

function send(s, data) {
  if (!s || s.closed || !s.c.open) return false;
  s.c.send(data);
  return true;
}

function dropSession(s, note) {
  if (!s || s.closed) return;
  s.closed = true;
  clearTimeout(s.timer);
  clearInterval(s.helloTimer);
  setTimeout(() => s.c.close(), 300);   // aakhri message jaane dein
  if (s !== cur) return;
  cur = null;
  closeAsk();
  endCall(false);
  if (note) setStatus(note);
  update(note);
}

function refuse(s, note) {
  send(s, { type: 'reject' });
  dropSession(s, note);
}

async function handleData(s, d) {
  if (s.closed || !d || typeof d !== 'object') return;

  if (d.type === 'hello') {
    const first = !s.pub;
    if (!first && !s.incoming) return;
    if (first) {
      const raw = unb64(d.pub);
      if (await idFromPublicKey(raw) !== s.peer) throw new Error('ID aur key match nahi');
      s.pub = await crypto.subtle.importKey('raw', raw, EC, false, ['verify']);
    }
    const pc = s.c.peerConnection;
    const mine = fingerprint(pc.localDescription), theirs = fingerprint(pc.remoteDescription);
    if (!mine || !theirs) throw new Error('fingerprint nahi mila');
    const sig = await crypto.subtle.sign(SIGN, keys.privateKey, proofData(myId, s.peer, String(d.nonce), mine, theirs));
    if (s.incoming) sendHello(s);
    send(s, { type: 'proof', sig: b64(sig) });

  } else if (d.type === 'proof' && s.pub && !s.verified) {
    const pc = s.c.peerConnection;
    const data = proofData(s.peer, myId, s.nonce, fingerprint(pc.remoteDescription), fingerprint(pc.localDescription));
    if (!await crypto.subtle.verify(SIGN, s.pub, unb64(d.sig), data)) throw new Error('galat signature');
    if (s.closed) return;
    s.verified = true;
    clearTimeout(s.timer);
    clearInterval(s.helloTimer);
    if (s !== cur) {                       // same dost ka naya connection: purana hatayein
      if (cur && cur.peer !== s.peer) return refuse(s);
      if (cur) dropSession(cur);
      cur = s;
      update();
    }
    if (!s.incoming || contacts[s.peer]) accept(s);
    else {
      // Queue na ruke, isliye await nahi
      ask('Naye vyakti ki chat request:\n' + s.peer + '\n\nAccept karein?').then(yes => {
        if (s.closed) return;
        if (yes) accept(s); else refuse(s);
      });
    }

  } else if (!s.verified || s !== cur) {
    return;                                // verify hone se pehle kuch nahi

  } else if (d.type === 'accept') {
    s.theyAccept = true;
    checkReady(s);
  } else if (d.type === 'reject') {
    dropSession(s, 'Request accept nahi hui.');
  } else if (!s.ready) {
    return;
  } else if (d.type === 'chat' && typeof d.text === 'string') {
    addHistory(s.peer, false, d.text.slice(0, 4000));
    if (openId !== s.peer) setStatus('Naya message: ' + nameOf(s.peer));
  } else if (d.type === 'hangup') {
    endedCalls.add(d.id);
    if (call && call.id === d.id) { closeAsk(); endCall(false); }
  } else if (d.type === 'callfp' && call && call.id === d.id) {
    call.peerFp = String(d.fp);
    checkCall(call);
  }
}

function accept(s) {
  s.iAccept = true;
  send(s, { type: 'accept' });
  checkReady(s);
}

function checkReady(s) {
  if (s.ready || !s.iAccept || !s.theyAccept) return;
  s.ready = true;
  saveContact(s.peer);
  setStatus('Online');
  if (!openId || openId === s.peer) openChat(s.peer);
  else setStatus(nameOf(s.peer) + ' connect hua.');
  update();
}

function onIncoming(c) {
  const s = newSession(c, true);
  const sameFriend = cur && cur.peer === s.peer;
  if (!cur) {
    cur = s;
  } else if (!(sameFriend && (cur.ready || cur.incoming || s.peer < myId))) {
    // Busy hain, ya dono ne ek saath connect kiya (tab chhoti ID wala connection chalega)
    c.on('open', () => refuseBusy(s, sameFriend));
    return;
  }
  s.timer = setTimeout(() => dropSession(s), 20000);
  update();
}
function refuseBusy(s, silent) {
  if (!silent) send(s, { type: 'reject' });
  dropSession(s);
}

function sendMessage() {
  const text = $('msg').value.trim();
  if (!text || !cur || !cur.ready || cur.peer !== openId) return;
  if (!send(cur, { type: 'chat', text })) return update('Message nahi gaya.');
  addHistory(openId, true, text);
  $('msg').value = '';
}
$('sendBtn').onclick = sendMessage;
$('msg').onkeydown = e => { if (e.key === 'Enter') sendMessage(); };

// ---------- Call ----------
function newCall(id, video) {
  call = { id, video, mc: null, stream: null, remote: null, peerFp: null, sentFp: false,
           verified: false, muted: false, camOff: false, facing: 'user', switching: false };
  $('callScreen').hidden = false;
  $('callInfo').textContent = nameOf(cur.peer) + ' — call lag rahi hai...';
  $('muteBtn').textContent = 'Mic band';
  $('camBtn').textContent = 'Camera band';
  $('soundBtn').textContent = 'Awaaz band';
  $('camBtn').hidden = $('switchBtn').hidden = $('localVideo').hidden = !video;
  $('remoteVideo').muted = true;
  call.timer = setTimeout(() => { if (!call.verified) { closeAsk(); endCall(true); setStatus('Call connect nahi hui.'); update('Call connect nahi hui.'); } }, 45000);
  update();
  return call;
}

function applyTracks(k) {
  if (!k.stream) return;
  // Verify hone tak mic aur camera ka data nahi jaata
  k.stream.getAudioTracks().forEach(t => { t.enabled = k.verified && !k.muted; });
  k.stream.getVideoTracks().forEach(t => { t.enabled = k.verified && !k.camOff; });
}

async function getMedia(k) {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: k.video ? { facingMode: k.facing } : false });
  if (k !== call) { stream.getTracks().forEach(t => t.stop()); return null; }
  k.stream = stream;
  applyTracks(k);
  $('localVideo').srcObject = stream;
  return stream;
}

function mediaError(k, e) {
  if (k !== call) return;
  endCall(true);
  update('Camera/mic nahi mila: ' + e.name + '. Permission check karein.');
}

function watchCall(k, mc) {
  k.mc = mc;
  mc.on('stream', remote => {
    if (k !== call) return;
    k.remote = remote;
    $('remoteVideo').srcObject = remote;
    checkCall(k);
  });
  mc.on('close', () => { if (k === call) endCall(true); });
  mc.on('error', () => { if (k === call) endCall(true); });
}

// Call ka fingerprint verified chat connection par milaya jaata hai
function checkCall(k) {
  clearTimeout(k.retry);
  if (k !== call || k.verified || !k.mc) return;
  const pc = k.mc.peerConnection;
  if (!k.remote || !pc || !pc.localDescription || !pc.remoteDescription) {
    k.retry = setTimeout(() => checkCall(k), 200);
    return;
  }
  if (!k.sentFp) k.sentFp = send(cur, { type: 'callfp', id: k.id, fp: fingerprint(pc.localDescription) });
  if (k.peerFp === null) return;
  if (k.peerFp !== fingerprint(pc.remoteDescription)) {
    endCall(true);
    update('⚠️ Call surakshit nahi thi, isliye kaat di.');
    return;
  }
  k.verified = true;
  clearTimeout(k.timer);
  applyTracks(k);
  $('remoteVideo').muted = false;
  $('remoteVideo').play().catch(() => { $('callInfo').textContent = 'Awaaz ke liye screen par tap karein'; });
  $('callInfo').textContent = nameOf(cur.peer) + ' — call chalu 🔒';
  listOutputs();
}

async function startCall(video) {
  if (!cur || !cur.ready || cur.peer !== openId || call) return;
  const k = newCall(randomHex(8), video);
  try {
    const stream = await getMedia(k);
    if (!stream) return;
    watchCall(k, peer.call(cur.peer, stream, { metadata: { id: k.id, video } }));
  } catch (e) { mediaError(k, e); }
}

async function onCall(mc) {
  const meta = mc.metadata || {};
  if (!cur || !cur.ready || mc.peer !== cur.peer || endedCalls.has(meta.id)) return mc.close();
  if (call) {
    send(cur, { type: 'hangup', id: meta.id });
    return mc.close();
  }
  openChat(cur.peer);
  const k = newCall(String(meta.id), !!meta.video);
  k.incoming = mc;
  const yes = await ask(nameOf(mc.peer) + ' ki ' + (k.video ? 'video' : 'audio') + ' call aa rahi hai. Uthayein?');
  if (k !== call) return;
  if (!yes) return endCall(true);
  try {
    const stream = await getMedia(k);
    if (!stream) return;
    watchCall(k, mc);
    mc.answer(stream);
  } catch (e) { mediaError(k, e); }
}

function endCall(tellFriend) {
  const k = call;
  if (!k) return;
  call = null;
  endedCalls.add(k.id);
  clearTimeout(k.timer);
  clearTimeout(k.retry);
  if (tellFriend) send(cur, { type: 'hangup', id: k.id });
  if (k.stream) k.stream.getTracks().forEach(t => t.stop());
  const mc = k.mc || k.incoming;
  if (mc) mc.close();
  $('localVideo').srcObject = $('remoteVideo').srcObject = null;
  $('callScreen').hidden = true;
  update();
}

$('audioBtn').onclick = () => startCall(false);
$('videoBtn').onclick = () => startCall(true);
$('endBtn').onclick = () => endCall(true);
$('remoteVideo').onclick = () => $('remoteVideo').play().catch(() => {});

$('muteBtn').onclick = () => {
  if (!call) return;
  call.muted = !call.muted;
  applyTracks(call);
  $('muteBtn').textContent = call.muted ? 'Mic chalu' : 'Mic band';
};
$('camBtn').onclick = () => {
  if (!call) return;
  call.camOff = !call.camOff;
  applyTracks(call);
  $('camBtn').textContent = call.camOff ? 'Camera chalu' : 'Camera band';
};
$('soundBtn').onclick = () => {
  if (!call || !call.verified) return;
  const v = $('remoteVideo');
  v.muted = !v.muted;
  $('soundBtn').textContent = v.muted ? 'Awaaz chalu' : 'Awaaz band';
};
$('switchBtn').onclick = async () => {
  const k = call;
  if (!k || !k.verified || !k.video || k.switching) return;
  k.switching = true;
  const next = k.facing === 'user' ? 'environment' : 'user';
  const old = k.stream.getVideoTracks()[0];
  old.stop();   // kai phone ek saath do camera nahi kholte
  let track = null, facing = next;
  const open = async f => (await navigator.mediaDevices.getUserMedia({ video: { facingMode: f } })).getVideoTracks()[0];
  try { track = await open({ exact: next }); }
  catch (e) {
    facing = k.facing;
    setStatus('Dusra camera nahi mila.');
    try { track = await open(facing); } catch (e2) { /* camera band rahega */ }
  }
  k.switching = false;
  if (!track) return;
  if (k !== call) return track.stop();
  const sender = k.mc.peerConnection.getSenders().find(s => s.track && s.track.kind === 'video');
  if (sender) await sender.replaceTrack(track);
  k.stream.removeTrack(old);
  k.stream.addTrack(track);
  k.facing = facing;
  applyTracks(k);
  $('localVideo').srcObject = k.stream;
};

// Speaker/headphone chunna: sirf un browsers mein jo ise support karte hain
async function listOutputs() {
  const select = $('outputSelect');
  if (!$('remoteVideo').setSinkId) return;
  const outputs = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'audiooutput');
  select.hidden = outputs.length < 2;
  select.textContent = '';
  outputs.forEach((d, i) => select.add(new Option(d.label || 'Speaker ' + (i + 1), d.deviceId)));
}
$('outputSelect').onchange = e => $('remoteVideo').setSinkId(e.target.value).catch(() => setStatus('Speaker nahi badla.'));

// ---------- Contacts aur QR ----------
function addContact(text) {
  const raw = String(text).trim();
  const id = raw.includes('#add=') ? raw.split('#add=')[1] : raw;
  if (!ID_PATTERN.test(id)) { setStatus('Yeh sahi ID nahi hai (dost ko naya version kholna hoga).'); return false; }
  if (id === myId) { setStatus('Yeh aapki apni ID hai.'); return false; }
  if (!contacts[id]) {
    const name = prompt('Contact ka naam:', nameOf(id));
    if (name === null) return false;
    saveContact(id, name.trim());
  }
  openChat(id);
  connectTo(id);
  return true;
}
$('addBtn').onclick = () => { if (addContact($('friendId').value)) $('friendId').value = ''; };

$('copyBtn').onclick = () => {
  navigator.clipboard.writeText(myId)
    .then(() => setStatus('ID copy ho gayi.'))
    .catch(() => prompt('Apni ID copy karein:', myId));
};

let scanStream = null, scanRun = 0;
function closeQr() {
  scanRun++;
  if (scanStream) scanStream.getTracks().forEach(t => t.stop());
  scanStream = null;
  $('scanVideo').srcObject = null;
  $('qrBox').hidden = true;
}
$('closeQrBtn').onclick = closeQr;

$('myQrBtn').onclick = () => {
  closeQr();
  $('qrCode').textContent = '';
  $('qrCode').hidden = false;
  $('scanVideo').hidden = true;
  $('qrBox').hidden = false;
  $('qrText').textContent = 'Dost is QR ko scan kare.\n' + myId;
  if (typeof QRCode === 'undefined') { $('qrCode').hidden = true; return; }
  new QRCode($('qrCode'), { text: location.href.split('#')[0] + '#add=' + myId, width: 230, height: 230, correctLevel: QRCode.CorrectLevel.M });
};

$('scanBtn').onclick = async () => {
  closeQr();
  if (typeof jsQR === 'undefined') return setStatus('Scanner load nahi hua. Internet check karein.');
  const run = scanRun;
  $('qrCode').hidden = true;
  $('scanVideo').hidden = false;
  $('qrBox').hidden = false;
  $('qrText').textContent = 'Dost ke QR par camera rakhein';
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    if (run !== scanRun) return stream.getTracks().forEach(t => t.stop());
    scanStream = stream;
    const video = $('scanVideo');
    video.srcObject = stream;
    await video.play();
    const canvas = document.createElement('canvas');
    const g = canvas.getContext('2d', { willReadFrequently: true });
    const tick = () => {
      if (run !== scanRun) return;
      if (video.videoWidth) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        g.drawImage(video, 0, 0);
        const img = g.getImageData(0, 0, canvas.width, canvas.height);
        const found = jsQR(img.data, img.width, img.height);
        if (found && found.data.includes('#add=u')) { closeQr(); addContact(found.data); return; }
      }
      setTimeout(tick, 250);
    };
    tick();
  } catch (e) {
    if (run === scanRun) $('qrText').textContent = 'Camera nahi khula: ' + e.name;
  }
};

// Phone ke camera se QR scan karke link khola ho
function checkLink() {
  if (!location.hash.startsWith('#add=')) return;
  const link = location.hash;
  history_replace();
  addContact(link);
}
function history_replace() {
  window.history.replaceState(null, '', location.pathname + location.search);
}

// ---------- Install (PWA) ----------
let installEvent = null;
window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault();
  installEvent = e;
  $('installBtn').hidden = false;
});
$('installBtn').onclick = async () => {
  if (!installEvent) return;
  installEvent.prompt();
  installEvent = null;
  $('installBtn').hidden = true;
};
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

// ---------- Server se connection ----------
let retryTimer = null;
function createPeer() {
  clearTimeout(retryTimer);
  setStatus('Server se jud rahe hain...');
  const p = peer = new Peer(myId);
  let reason = 'Server se connection nahi hua';
  // Fail ho jaye toh thodi der baad dobara koshish
  const retry = () => {
    if (p !== peer) return;
    clearTimeout(retryTimer);
    setStatus(reason + '. Dobara koshish ho rahi hai...');
    retryTimer = setTimeout(() => {
      if (p !== peer) return;
      if (p.destroyed) createPeer();
      else if (p.disconnected) { p.reconnect(); retryTimer = setTimeout(retry, 15000); }
    }, 5000);
  };
  const watchdog = setTimeout(() => {
    if (p !== peer || p.open || p.destroyed) return;
    reason = 'Server jawab nahi de raha';
    p.destroy();
    retry();
  }, 15000);
  p.on('open', () => { clearTimeout(watchdog); clearTimeout(retryTimer); setStatus('Online'); checkLink(); });
  p.on('connection', onIncoming);
  p.on('call', onCall);
  p.on('disconnected', retry);
  p.on('close', retry);
  p.on('error', err => {
    if (p !== peer) return;
    if (err.type === 'peer-unavailable') return dropSession(cur && !cur.verified ? cur : null, 'Dost online nahi hai.');
    reason = err.type === 'unavailable-id' ? 'App kahin aur khuli hai (dusra tab band karein)' : 'Error: ' + err.type;
    setStatus(reason);
    setTimeout(() => { if (p.destroyed || p.disconnected) retry(); }, 0);
  });
}

// ---------- Start ----------
async function start() {
  renderContacts();
  if (typeof Peer === 'undefined') return setStatus('App load nahi hua. Internet check karke dobara kholein.');
  try {
    keys = await loadKeys();
  } catch (e) {
    return setStatus('Key save nahi ho sakti. Private/Incognito mode band karein.');
  }
  const raw = await crypto.subtle.exportKey('raw', keys.publicKey);
  myPub = b64(raw);
  myId = await idFromPublicKey(raw);
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});

  const reconnect = () => {
    if (!peer) return;
    if (peer.destroyed) createPeer();
    else if (peer.disconnected) peer.reconnect();
  };
  document.addEventListener('visibilitychange', () => { if (!document.hidden) reconnect(); });
  window.addEventListener('online', reconnect);
  window.addEventListener('hashchange', () => { if (peer.open) checkLink(); });
  createPeer();
}
start();
