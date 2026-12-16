/**
 * Self-contained Standalone Live Touch Canvas Console (enabled ONLY when ENABLE_STANDALONE_UI=true).
 * Gives generic Docker / VPS / Raspberry Pi users a zero-dependency responsive UI with
 * Mobile (390x844) / Desktop (1280x800) CDP screencast, 2FA paste bridge, and downloads panel.
 */
export function renderStandaloneUiHtml({ authMode }) {
  const needsBearerPrompt = authMode === "bearer_token";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no" />
<title>Firulais Browser — Live Console</title>
<link rel="icon" type="image/png" href="/firulais-icon.png" />
<style>
  :root { color-scheme: dark; --bg:#0c0b10; --card:#15141c; --border:rgba(255,255,255,.1); --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --err:#fb7185; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:#f3f4f6; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; border-bottom:1px solid var(--border); background:var(--card); }
  .brand { display:flex; align-items:center; gap:10px; font-weight:700; font-size:15px; }
  .brand img { width:34px; height:34px; object-fit:contain; }
  .pill { font-size:11px; font-family:monospace; padding:3px 8px; border-radius:999px; border:1px solid var(--border); background:rgba(255,255,255,.04); }
  main { max-width:1200px; margin:0 auto; padding:14px; display:flex; flex-direction:column; gap:12px; }
  .bar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:10px; }
  input, select, button { font:inherit; font-size:13px; border-radius:8px; border:1px solid var(--border); background:#0f0e14; color:#f3f4f6; padding:7px 10px; }
  input { flex:1; min-width:160px; }
  button { cursor:pointer; font-weight:600; background:#1e293b; }
  button:hover { background:#334155; }
  button.primary { background:#0284c7; border-color:#38bdf8; }
  button.ok { background:#059669; border-color:#34d399; }
  button.danger { background:#9f1239; border-color:#fb7185; }
  .stage-wrap { display:flex; justify-content:center; background:#050507; border:1px solid var(--border); border-radius:12px; padding:8px; overflow:hidden; }
  canvas { display:block; max-width:100%; height:auto; touch-action:none; border-radius:8px; background:#000; cursor:pointer; }
  .msg { font-size:12px; color:#9ca3af; }
  .downloads { display:flex; flex-wrap:wrap; gap:8px; }
  .dl-chip { display:inline-flex; align-items:center; gap:6px; font-size:12px; padding:5px 10px; border-radius:8px; background:#1e1b2e; border:1px solid var(--border); color:#e2e8f0; text-decoration:none; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <img src="/firulais-icon.png" alt="Firulais" />
    <span>Firulais Browser</span>
    <span id="statusPill" class="pill">OFFLINE</span>
  </div>
  <div style="display:flex;gap:8px;align-items:center;">
    ${needsBearerPrompt ? `<input id="tokenInput" type="password" placeholder="Bearer token..." style="width:220px;flex:none;" />` : `<span class="pill">CF Access</span>`}
    <button id="connectBtn" class="primary">Connect</button>
  </div>
</header>
<main>
  <div class="bar">
    <select id="modeSel"><option value="ephemeral">Ephemeral</option><option value="persistent">Persistent</option></select>
    <input id="profileInput" placeholder="profile slug (e.g. personal)" value="personal" style="max-width:180px;" />
    <button id="launchBtn" class="primary">Launch</button>
    <button id="closeBtn" class="danger">Close</button>
    <button id="mobileBtn">Mobile 390x844</button>
    <button id="desktopBtn">Desktop 1280x800</button>
    <button id="pauseBtn">Take Control</button>
    <button id="resumeBtn" class="ok">Resume Agent</button>
  </div>
  <div class="bar">
    <input id="urlInput" placeholder="https://example.com" value="https://example.com" />
    <button id="goBtn" class="primary">Go</button>
    <input id="pasteInput" placeholder="Paste text / 2FA code..." style="max-width:220px;" />
    <button id="pasteBtn">Send Text</button>
    <button id="enterBtn">Enter</button>
    <button id="dlRefreshBtn">Downloads</button>
  </div>
  <div id="msg" class="msg">Ready. Connect to check Firulais health.</div>
  <div id="downloads" class="downloads"></div>
  <div class="stage-wrap"><canvas id="screen" width="1280" height="800"></canvas></div>
</main>
<script>
(() => {
  const needsBearer = ${needsBearerPrompt ? "true" : "false"};
  const el = (id) => document.getElementById(id);
  const canvas = el('screen');
  const ctx = canvas.getContext('2d');
  let sid = null, ws = null, vpW = 1280, vpH = 800, dragY = null, moved = false;

  if (needsBearer && el('tokenInput')) {
    el('tokenInput').value = sessionStorage.getItem('firulais_token') || '';
    el('tokenInput').addEventListener('change', () => sessionStorage.setItem('firulais_token', el('tokenInput').value.trim()));
  }

  function authHeaders() {
    const h = { 'content-type': 'application/json' };
    if (needsBearer && el('tokenInput')) {
      const t = el('tokenInput').value.trim();
      if (t) h.authorization = 'Bearer ' + t;
    }
    return h;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, { ...opts, headers: { ...authHeaders(), ...(opts.headers || {}) } });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error(data?.error?.message || ('HTTP ' + res.status));
    return data;
  }

  function setMsg(t) { el('msg').textContent = t; }

  function connectWs(sessionId) {
    if (ws) { try { ws.close(); } catch {} ws = null; }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const tok = needsBearer && el('tokenInput') ? '&token=' + encodeURIComponent(el('tokenInput').value.trim()) : '';
    ws = new WebSocket(proto + '//' + location.host + '/ws/live?sid=' + encodeURIComponent(sessionId) + '&mode=cdp&viewOnly=0' + tok);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'frame' && msg.data) {
          vpW = msg.width || vpW; vpH = msg.height || vpH;
          if (canvas.width !== vpW || canvas.height !== vpH) { canvas.width = vpW; canvas.height = vpH; }
          const img = new Image();
          img.onload = () => ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          img.src = 'data:image/jpeg;base64,' + msg.data;
          if (msg.url && msg.url !== 'about:blank' && document.activeElement !== el('urlInput')) el('urlInput').value = msg.url;
        }
      } catch {}
    };
  }

  function sendInput(payload) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(payload)); }

  function mapCoords(ev) {
    const r = canvas.getBoundingClientRect();
    return { x: Math.round(((ev.clientX - r.left) / r.width) * canvas.width), y: Math.round(((ev.clientY - r.top) / r.height) * canvas.height) };
  }

  canvas.addEventListener('pointerdown', (e) => { dragY = e.clientY; moved = false; });
  canvas.addEventListener('pointermove', (e) => {
    if (dragY !== null && Math.abs(e.clientY - dragY) > 10) {
      moved = true;
      sendInput({ type: 'wheel', deltaX: 0, deltaY: Math.round((dragY - e.clientY) * 2.2) });
      dragY = e.clientY;
    }
  });
  canvas.addEventListener('pointerup', (e) => {
    if (!moved) { const pt = mapCoords(e); sendInput({ type: 'click', x: pt.x, y: pt.y, button: 'left' }); }
    dragY = null; moved = false;
  });
  canvas.addEventListener('wheel', (e) => { e.preventDefault(); sendInput({ type: 'wheel', deltaX: Math.round(e.deltaX), deltaY: Math.round(e.deltaY) }); }, { passive: false });

  async function refreshHealth() {
    try {
      const h = await api('/v1/health');
      const v = h.value;
      el('statusPill').textContent = 'ONLINE · ' + v.cgroupMb + '/' + v.maxRamMb + 'MB';
      if (v.activeSession) {
        sid = v.activeSession.sessionId;
        setMsg('Active session ' + sid + ' (' + v.activeSession.status + ')');
        connectWs(sid);
        refreshDownloads();
      } else {
        sid = null;
        setMsg('Connected. No active session — click Launch.');
      }
    } catch (err) {
      el('statusPill').textContent = 'AUTH / OFFLINE';
      setMsg('Error: ' + err.message);
    }
  }

  async function refreshDownloads() {
    if (!sid) return;
    try {
      const r = await api('/v1/sessions/' + encodeURIComponent(sid) + '/downloads');
      const box = el('downloads');
      box.innerHTML = '';
      for (const d of (r.value?.downloads || [])) {
        const a = document.createElement('a');
        a.className = 'dl-chip';
        a.textContent = '⬇ ' + d.filename + ' (' + Math.round(d.sizeBytes / 1024) + ' KB)';
        a.href = '#';
        a.onclick = async (ev) => {
          ev.preventDefault();
          const full = await api('/v1/sessions/' + encodeURIComponent(sid) + '/downloads/' + encodeURIComponent(d.downloadId));
          const bytes = Uint8Array.from(atob(full.value.base64Data), (c) => c.charCodeAt(0));
          const url = URL.createObjectURL(new Blob([bytes], { type: full.value.mimeType || 'application/octet-stream' }));
          const link = document.createElement('a'); link.href = url; link.download = d.filename; link.click();
          setTimeout(() => URL.revokeObjectURL(url), 5000);
        };
        box.appendChild(a);
      }
    } catch {}
  }

  el('connectBtn').onclick = refreshHealth;
  el('launchBtn').onclick = async () => {
    try {
      const isMob = window.innerWidth < 768;
      const body = el('modeSel').value === 'persistent'
        ? { mode: 'persistent', profileSlug: el('profileInput').value.trim().toLowerCase() || 'personal', viewport: isMob ? { width: 390, height: 844 } : { width: 1280, height: 800 } }
        : { mode: 'ephemeral', viewport: isMob ? { width: 390, height: 844 } : { width: 1280, height: 800 } };
      const r = await api('/v1/sessions', { method: 'POST', body: JSON.stringify(body) });
      sid = r.value.sessionId;
      setMsg('Launched ' + sid);
      connectWs(sid);
    } catch (e) { setMsg('Launch error: ' + e.message); }
  };
  el('closeBtn').onclick = async () => { if (!sid) return; await api('/v1/sessions/' + encodeURIComponent(sid), { method: 'DELETE' }); sid = null; if (ws) ws.close(); setMsg('Session closed.'); };
  el('goBtn').onclick = async () => { if (!sid) return; const u = el('urlInput').value.trim(); await api('/v1/sessions/' + encodeURIComponent(sid) + '/act', { method: 'POST', body: JSON.stringify({ kind: 'navigate', url: /^https?:\\/\\//i.test(u) ? u : 'https://' + u, bypassHitlPause: true }) }); };
  el('mobileBtn').onclick = () => sendInput({ type: 'resize', width: 390, height: 844, preset: 'mobile' });
  el('desktopBtn').onclick = () => sendInput({ type: 'resize', width: 1280, height: 800, preset: 'desktop' });
  el('pauseBtn').onclick = async () => { if (!sid) return; await api('/v1/sessions/' + encodeURIComponent(sid) + '/pause', { method: 'POST' }); setMsg('Paused — human control active.'); };
  el('resumeBtn').onclick = async () => { if (!sid) return; await api('/v1/sessions/' + encodeURIComponent(sid) + '/resume', { method: 'POST' }); setMsg('Resumed agent control.'); };
  el('pasteBtn').onclick = () => { const t = el('pasteInput').value; if (t) { sendInput({ type: 'insertText', text: t }); el('pasteInput').value = ''; } };
  el('enterBtn').onclick = () => sendInput({ type: 'key', key: 'Enter' });
  el('dlRefreshBtn').onclick = refreshDownloads;
  if (!needsBearer || (el('tokenInput') && el('tokenInput').value)) refreshHealth();
})();
</script>
</body>
</html>`;
}
