/* Thanh Vân Tiên Cảnh — Cloudflare Worker
   - /api/* : tài khoản + lưu tiến trình trên D1 (binding "DB")
   - còn lại: phục vụ static assets (index.html, manifest.json, sw.js, icon...)
   Mật khẩu hash PBKDF2-SHA256 kèm salt bằng WebCrypto, không lưu mật khẩu gốc.
   Token đăng nhập là chuỗi ngẫu nhiên; D1 chỉ giữ SHA-256 của token. */

const SESSION_DAYS = 90;
const PBKDF2_ITER = 100000;

let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      pass_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      created_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS saves (
      user_id INTEGER PRIMARY KEY REFERENCES users(id),
      data TEXT NOT NULL,
      updated_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`),
  ]);
  schemaReady = true;
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}
function b64(bytes) {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}
function b64url(bytes) {
  return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
async function sha256B64(text) {
  return b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}
async function hashPassword(password, saltBytes) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return b64(bits);
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function createSession(db, userId) {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  await db.prepare(
    'INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256B64(token), userId, now, now + SESSION_DAYS * 86400000).run();
  return token;
}
async function authUser(db, req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.get('authorization') || '');
  if (!m) return null;
  const row = await db.prepare(
    `SELECT u.id, u.username, s.expires_at FROM sessions s
     JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`)
    .bind(await sha256B64(m[1].trim())).first();
  if (!row || row.expires_at < Date.now()) return null;
  return { id: row.id, username: row.username };
}
async function loadSave(db, userId) {
  const row = await db.prepare('SELECT data FROM saves WHERE user_id = ?').bind(userId).first();
  if (!row) return null;
  try { return JSON.parse(row.data); } catch { return null; }
}
function sanitizeSave(d) {
  if (!d || typeof d !== 'object') return null;
  const num = (v, lo, hi, def) => {
    v = Number(v);
    return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : def;
  };
  const phase = ['hunt', 'boss', 'done'].includes(d.phase) ? d.phase : 'hunt';
  return {
    level: Math.round(num(d.level, 1, 999, 1)),
    exp: Math.round(num(d.exp, 0, 1e9, 0)),
    expNext: Math.round(num(d.expNext, 1, 1e9, 70)),
    maxHp: Math.round(num(d.maxHp, 1, 1e6, 220)),
    maxMp: Math.round(num(d.maxMp, 1, 1e6, 100)),
    hp: num(d.hp, 0, 1e6, 220),
    mp: num(d.mp, 0, 1e6, 100),
    kills: Math.round(num(d.kills, 0, 1e6, 0)),
    potions: Math.round(num(d.potions, 0, 9999, 5)),
    phase,
    stage: d.stage === 2 ? 2 : 1,
    stageKills: Math.round(num(d.stageKills, 0, 99, 0)),
    px: num(d.px, -94, 94, 0),
    pz: num(d.pz, -94, 94, 16),
    face: num(d.face, -100, 100, Math.PI),
    yaw: num(d.yaw, -100, 100, 0),
    savedAt: Date.now(),
  };
}
const USERNAME_RE = /^[\p{L}\p{N}_.\-]{3,24}$/u;

async function handleApi(req, env, url) {
  if (!env.DB) return json({ error: 'Máy chủ chưa cấu hình D1 (binding DB).' }, 503);
  const db = env.DB;
  await ensureSchema(db);
  const path = url.pathname;

  if (req.method === 'POST' && (path === '/api/register' || path === '/api/login')) {
    let body;
    try { body = await req.json(); } catch { return json({ error: 'Dữ liệu không hợp lệ.' }, 400); }
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    if (!USERNAME_RE.test(username))
      return json({ error: 'Tên đăng nhập 3–24 ký tự, chỉ gồm chữ, số, _ . -' }, 400);
    if (password.length < 6 || password.length > 128)
      return json({ error: 'Mật khẩu cần ít nhất 6 ký tự.' }, 400);

    if (path === '/api/register') {
      const exists = await db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE')
        .bind(username).first();
      if (exists) return json({ error: 'Tên đăng nhập đã có người dùng.' }, 409);
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await hashPassword(password, salt);
      let info;
      try {
        info = await db.prepare(
          'INSERT INTO users (username, pass_hash, salt, created_at) VALUES (?, ?, ?, ?)')
          .bind(username, hash, b64(salt), Date.now()).run();
      } catch {
        return json({ error: 'Tên đăng nhập đã có người dùng.' }, 409);
      }
      const userId = info.meta.last_row_id;
      const token = await createSession(db, userId);
      return json({ token, user: { username }, save: null }, 201);
    }

    const user = await db.prepare(
      'SELECT id, username, pass_hash, salt FROM users WHERE username = ? COLLATE NOCASE')
      .bind(username).first();
    if (!user) return json({ error: 'Sai tên đăng nhập hoặc mật khẩu.' }, 401);
    const hash = await hashPassword(password, unb64(user.salt));
    if (!safeEqual(hash, user.pass_hash))
      return json({ error: 'Sai tên đăng nhập hoặc mật khẩu.' }, 401);
    const token = await createSession(db, user.id);
    return json({ token, user: { username: user.username }, save: await loadSave(db, user.id) });
  }

  if (req.method === 'GET' && path === '/api/me') {
    const user = await authUser(db, req);
    if (!user) return json({ error: 'Phiên đăng nhập đã hết hạn.' }, 401);
    return json({ user: { username: user.username }, save: await loadSave(db, user.id) });
  }

  if (req.method === 'POST' && path === '/api/save') {
    const user = await authUser(db, req);
    if (!user) return json({ error: 'Phiên đăng nhập đã hết hạn.' }, 401);
    let body;
    try { body = await req.json(); } catch { return json({ error: 'Dữ liệu không hợp lệ.' }, 400); }
    const data = sanitizeSave(body && body.data);
    if (!data) return json({ error: 'Dữ liệu tiến trình không hợp lệ.' }, 400);
    await db.prepare(
      `INSERT INTO saves (user_id, data, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`)
      .bind(user.id, JSON.stringify(data), Date.now()).run();
    return json({ ok: true, savedAt: data.savedAt });
  }

  if (req.method === 'POST' && path === '/api/logout') {
    const m = /^Bearer\s+(.+)$/i.exec(req.headers.get('authorization') || '');
    if (m) {
      await db.prepare('DELETE FROM sessions WHERE token_hash = ?')
        .bind(await sha256B64(m[1].trim())).run();
    }
    return json({ ok: true });
  }

  return json({ error: 'Không tìm thấy API.' }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      try {
        return await handleApi(req, env, url);
      } catch (err) {
        return json({ error: 'Lỗi máy chủ: ' + (err && err.message ? err.message : err) }, 500);
      }
    }
    if (env.ASSETS) return env.ASSETS.fetch(req);
    return new Response('Not found', { status: 404 });
  },
};
