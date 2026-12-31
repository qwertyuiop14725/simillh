/*
 * NodeCrypt v5 · 1v1 私信版 后端
 * 变更：彻底移除房间 / 成员 / 加入申请 / 审批 / epoch 授权体系，
 *       改为 accounts + profiles + friends + conversations + messages 的 1v1 模型。
 * 保持不变：md5/sha256 工具、限流锁表、管理员口令与数据库总控、消息密文原样存储。
 */
const HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
};
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_BODY = 6 * 1024 * 1024;
const LOCK_MS = 60000, ADMIN_LOCK_MS = 300000;
const MAX_FAIL = 5, MAX_ADMIN_FAIL = 3;
const REG_PER_IP = 3, REG_WINDOW_MS = 3600000, REG_LOCK_MS = 86400000, REG_COOLDOWN_MS = 30000;
const MAX_ACCOUNTS = 1000, SALT_PER_IP = 40;
const MAX_MSG_LEN = 64 * 1024;
const MSG_PER_MIN = 120;
/* 管理员口令可用环境变量 ADMIN_MD5 覆盖（值为口令的 md5），默认沿用旧值 */
const DEFAULT_ADMIN_MD5 = '37af3f10e5252121157b767f8d5ba95a';

const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
const MD5_K = [];
for (let i = 0; i < 64; i++) MD5_K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);
function md5(input) {
  const bytes = new TextEncoder().encode(String(input));
  const bitLen = bytes.length * 8;
  const padded = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(padded);
  buf.set(bytes); buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padded - 8, bitLen >>> 0, true);
  dv.setUint32(padded - 4, Math.floor(bitLen / 4294967296), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const X = new Uint32Array(16);
  for (let off = 0; off < padded; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = dv.getUint32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = F >>> 0;
      const sum = (A + F + MD5_K[i] + X[g]) >>> 0;
      const t = ((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i]))) >>> 0;
      A = D; D = C; C = B;
      B = (B + t) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16), odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true); odv.setUint32(4, b0, true);
  odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
  let s = '';
  for (let i = 0; i < 16; i++) s += ('0' + out[i].toString(16)).slice(-2);
  return s;
}

const DDL = `
CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, name TEXT UNIQUE, pwd TEXT, salt TEXT, banned INTEGER DEFAULT 0, created_at INTEGER, last_seen INTEGER, settings TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, acc TEXT, created_at INTEGER, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS admin_sessions(token TEXT PRIMARY KEY, created_at INTEGER, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS profiles(acc TEXT PRIMARY KEY, mid TEXT, sign_pub TEXT, ecdh_pub TEXT, bind TEXT, updated_at INTEGER);
CREATE TABLE IF NOT EXISTS friends(acc TEXT, peer TEXT, created_at INTEGER, PRIMARY KEY(acc, peer));
CREATE TABLE IF NOT EXISTS conversations(id TEXT PRIMARY KEY, a TEXT, b TEXT, created_at INTEGER, last_at INTEGER);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, conv TEXT, sender TEXT, kind TEXT, body TEXT, created_at INTEGER, burn INTEGER DEFAULT 0, burned INTEGER DEFAULT 0, read_flag INTEGER DEFAULT 0, n INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY, n INTEGER, ts INTEGER, locked INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conv, created_at);
CREATE INDEX IF NOT EXISTS idx_fr_acc ON friends(acc);
CREATE INDEX IF NOT EXISTS idx_conv_a ON conversations(a);
CREATE INDEX IF NOT EXISTS idx_conv_b ON conversations(b);
`;
const COLS = [
  ['accounts', 'last_seen', 'INTEGER DEFAULT 0'],
  ['accounts', 'settings', 'TEXT']
];
let ready = false;
async function init(db) {
  if (ready) return;
  await db.exec(DDL);
  for (let i = 0; i < COLS.length; i++) {
    try {
      const info = await db.prepare('PRAGMA table_info(' + COLS[i][0] + ')').all();
      const names = (info.results || []).map(function (r) { return r.name; });
      if (names.indexOf(COLS[i][1]) < 0) await db.prepare('ALTER TABLE ' + COLS[i][0] + ' ADD COLUMN ' + COLS[i][1] + ' ' + COLS[i][2]).run();
    } catch (e) { }
  }
  ready = true;
}
function ok(o, st) { return new Response(JSON.stringify(o), { status: st || 200, headers: HEADERS }); }
function fail(code, st, extra) {
  const o = { error: code };
  if (extra) Object.keys(extra).forEach(function (k) { o[k] = extra[k]; });
  return ok(o, st || 400);
}
function rand(n) {
  const b = new Uint8Array(n); crypto.getRandomValues(b);
  let s = '';
  for (let i = 0; i < n; i++) s += ('0' + b[i].toString(16)).slice(-2);
  return s;
}
async function sha256hex(str) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  const a = new Uint8Array(d); let s = '';
  for (let i = 0; i < a.length; i++) s += ('0' + a[i].toString(16)).slice(-2);
  return s;
}
function parse(s) { try { return JSON.parse(s || '{}') || {}; } catch (e) { return {}; } }
function arr(s) { try { const a = JSON.parse(s || '[]'); return Array.isArray(a) ? a : []; } catch (e) { return []; } }

/* ---------------- 账号 / 名称规则（用户 ID 自定义，无格式限制） ---------------- */
function nameRaw(s) {
  s = String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (s.length > 64) s = s.slice(0, 64);
  return s;
}
function nameOK(s) { return !!s && s.length >= 1 && s.length <= 64; }

/* ---------------- 限流 ---------------- */
async function limit(db, k, maxN, winMs) {
  const now = Date.now();
  const r = await db.prepare('SELECT n,ts,locked FROM limits WHERE k=?').bind(k).first();
  if (r && r.locked && now - r.ts < winMs) return false;
  if (r && now - r.ts < winMs && r.n >= maxN) return false;
  if (!r || now - (r.ts || 0) > winMs) await db.prepare('INSERT OR REPLACE INTO limits(k,n,ts,locked) VALUES (?,?,?,0)').bind(k, 1, now).run();
  else await db.prepare('UPDATE limits SET n=? WHERE k=?').bind((r.n || 0) + 1, k).run();
  return true;
}
async function isLocked(db, k, winMs) {
  const r = await db.prepare('SELECT ts,locked FROM limits WHERE k=?').bind(k).first();
  if (!r || !r.locked) return false;
  if (Date.now() - r.ts < winMs) return true;
  await db.prepare('DELETE FROM limits WHERE k=?').bind(k).run();
  return false;
}
async function lockHit(db, k, maxN, winMs) {
  const now = Date.now();
  const r = await db.prepare('SELECT n,ts FROM limits WHERE k=?').bind(k).first();
  const n = (r && r.ts && now - r.ts < winMs ? r.n : 0) + 1;
  await db.prepare('INSERT OR REPLACE INTO limits(k,n,ts,locked) VALUES (?,?,?,?)').bind(k, n, now, n >= maxN ? 1 : 0).run();
}
async function clearLimit(db, k) { await db.prepare('DELETE FROM limits WHERE k=?').bind(k).run(); }
async function regGuard(db, ip) {
  const now = Date.now(), k = 'regok:' + ip;
  if (await isLocked(db, k, REG_LOCK_MS)) return 'RATE_LIMIT';
  if (await isLocked(db, 'regfail:' + ip, LOCK_MS)) return 'RATE_LIMIT';
  const total = await db.prepare('SELECT COUNT(*) AS n FROM accounts').first();
  if (total.n >= MAX_ACCOUNTS) return 'ACCOUNT_LIMIT';
  const r = await db.prepare('SELECT n,ts FROM limits WHERE k=?').bind(k).first();
  if (r && r.ts && now - r.ts < REG_COOLDOWN_MS) return 'RATE_LIMIT';
  if (r && r.ts && now - r.ts < REG_WINDOW_MS && r.n >= REG_PER_IP) {
    await db.prepare('UPDATE limits SET locked=1 WHERE k=?').bind(k).run();
    return 'RATE_LIMIT';
  }
  return null;
}
async function regSuccess(db, ip) {
  const now = Date.now(), k = 'regok:' + ip;
  const r = await db.prepare('SELECT n,ts FROM limits WHERE k=?').bind(k).first();
  const n = (r && r.ts && now - r.ts < REG_WINDOW_MS ? r.n : 0) + 1;
  await db.prepare('INSERT OR REPLACE INTO limits(k,n,ts,locked) VALUES (?,?,?,?)').bind(k, n, now, n >= REG_PER_IP ? 1 : 0).run();
}

/* ---------------- 会话与身份 ---------------- */
async function accOf(db, token) {
  if (!token) return null;
  const th = await sha256hex(String(token));
  const s = await db.prepare('SELECT acc,expires_at FROM sessions WHERE token=?').bind(th).first();
  if (!s || s.expires_at < Date.now()) return null;
  return db.prepare('SELECT * FROM accounts WHERE id=? AND banned=0').bind(s.acc).first();
}
async function adminOf(db, atoken) {
  if (!atoken) return false;
  const th = await sha256hex(String(atoken));
  const s = await db.prepare('SELECT expires_at FROM admin_sessions WHERE token=?').bind(th).first();
  return !!(s && s.expires_at >= Date.now());
}
async function profileOf(db, acc) {
  return db.prepare('SELECT * FROM profiles WHERE acc=?').bind(acc).first();
}
async function midOf(db, acc) {
  const p = await profileOf(db, acc);
  return p ? String(p.mid || '') : '';
}
/* 会话 ID 由双方 mid 排序拼接派生，双方可独立算出同一个值 */
function convIdOf(midA, midB) {
  return String(midA) < String(midB) ? String(midA) + String(midB) : String(midB) + String(midA);
}
async function peerOf(db, conv, accId) {
  const c = await db.prepare('SELECT * FROM conversations WHERE id=?').bind(conv).first();
  if (!c) return null;
  if (String(c.a) === String(accId)) return String(c.b);
  if (String(c.b) === String(accId)) return String(c.a);
  return null;
}
async function ensureConv(db, acc, peerAcc) {
  const pa = await midOf(db, acc), pb = await midOf(db, peerAcc);
  if (!pa || !pb) return null;
  const cid = convIdOf(pa, pb);
  const c = await db.prepare('SELECT * FROM conversations WHERE id=?').bind(cid).first();
  if (!c) {
    const a = String(acc) < String(peerAcc) ? String(acc) : String(peerAcc);
    const b = a === String(acc) ? String(peerAcc) : String(acc);
    await db.prepare('INSERT OR IGNORE INTO conversations(id,a,b,created_at,last_at) VALUES (?,?,?,?,?)').bind(cid, a, b, Date.now(), Date.now()).run();
  }
  return cid;
}
async function touchConv(db, cid, now) {
  await db.prepare('UPDATE conversations SET last_at=? WHERE id=?').bind(now, cid).run();
}

/* ---------------- 管理员：数据库总控（保持原能力） ---------------- */
const ADMIN_TABLES = {
  accounts:       { pk: ['id'], label: '用户账号', order: 'created_at DESC', cols: ['id', 'name', 'banned', 'created_at', 'last_seen', 'settings'] },
  profiles:       { pk: ['acc'], label: '公钥档案', order: 'updated_at DESC', cols: ['acc', 'mid', 'sign_pub', 'ecdh_pub', 'bind', 'updated_at'] },
  friends:        { pk: ['acc', 'peer'], label: '好友关系', order: 'created_at DESC', cols: ['acc', 'peer', 'created_at'] },
  conversations:  { pk: ['id'], label: '私信会话', order: 'last_at DESC', cols: ['id', 'a', 'b', 'created_at', 'last_at'] },
  messages:       { pk: ['id'], label: '消息密文', order: 'created_at DESC', cols: ['id', 'conv', 'sender', 'kind', 'body', 'created_at', 'burn', 'burned', 'read_flag', 'n'] },
  sessions:       { pk: ['token'], label: '登录会话', order: 'created_at DESC', cols: ['token', 'acc', 'created_at', 'expires_at'] },
  admin_sessions: { pk: ['token'], label: '管理员会话', order: 'created_at DESC', cols: ['token', 'created_at', 'expires_at'] },
  limits:         { pk: ['k'], label: '限流锁记录', order: 'ts DESC', cols: ['k', 'n', 'ts', 'locked'] }
};
function qi(id) { return '"' + String(id).replace(/"/g, '""') + '"'; }
function safeIdent(s) { return /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(String(s)); }
async function userTableNames(db) {
  try {
    const r = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all();
    return (r.results || []).map(function (x) { return String(x.name); }).filter(safeIdent);
  } catch (e) { return Object.keys(ADMIN_TABLES); }
}
async function tableInfo(db, t) {
  const r = await db.prepare('PRAGMA table_info(' + qi(t) + ')').all();
  return r.results || [];
}
async function softRun(db, sql, params) {
  try {
    let q = db.prepare(sql);
    if (params) for (let i = 0; i < params.length; i++) q = q.bind(params[i]);
    await q.run();
  } catch (e) { }
}
async function execRowDelete(db, table, k) {
  k = k || {};
  if (!safeIdent(table)) return;
  if (table !== 'accounts' && table !== 'messages' && k.__rid != null && isFinite(Number(k.__rid))) {
    await db.prepare('DELETE FROM ' + qi(table) + ' WHERE rowid=?').bind(Math.floor(Number(k.__rid))).run();
    return;
  }
  if (table === 'accounts') {
    const id = String(k.id || ''); if (!id) return;
    await softRun(db, 'DELETE FROM sessions WHERE acc=?', [id]);
    await softRun(db, 'DELETE FROM profiles WHERE acc=?', [id]);
    await softRun(db, 'DELETE FROM friends WHERE acc=?', [id]);
    await softRun(db, 'DELETE FROM friends WHERE peer=?', [id]);
    await softRun(db, 'DELETE FROM conversations WHERE a=?', [id]);
    await softRun(db, 'DELETE FROM conversations WHERE b=?', [id]);
    await db.prepare('DELETE FROM accounts WHERE id=?').bind(id).run();
    return;
  }
  if (table === 'messages') {
    const id = String(k.id || ''); if (!id) return;
    await db.prepare('DELETE FROM messages WHERE id=?').bind(id).run();
    return;
  }
  const cfg = ADMIN_TABLES[table];
  const pk = cfg ? cfg.pk.filter(function (c) { return k[c] !== undefined; }) : Object.keys(k).filter(function (c) { return c !== '__rid'; });
  if (!pk.length) return;
  const cond = pk.map(function (c) { return qi(c) + '=?'; }).join(' AND ');
  let q = db.prepare('DELETE FROM ' + qi(table) + ' WHERE ' + cond);
  for (let j = 0; j < pk.length; j++) { const v = k[pk[j]]; q = q.bind(v == null ? '' : (typeof v === 'number' ? v : String(v))); }
  await q.run();
}
async function execClearTable(db, table) {
  if (!safeIdent(table)) return;
  if (table === 'accounts') {
    await softRun(db, 'DELETE FROM sessions');
    await softRun(db, 'DELETE FROM profiles');
    await softRun(db, 'DELETE FROM friends');
    await softRun(db, 'DELETE FROM conversations');
    await softRun(db, 'DELETE FROM messages');
  } else if (table === 'messages') {
    await softRun(db, 'DELETE FROM messages');
  }
  await db.prepare('DELETE FROM ' + qi(table)).run();
}

/* ---------------- 主入口 ---------------- */
export async function onRequest(context) {
  const request = context.request;
  const db = context.env.DB;
  if (!db) return fail('DB_UNBOUND', 500);
  try {
    await init(db);
    if (request.method === 'OPTIONS') return ok({ ok: true });
    let b = {};
    if (request.method === 'POST') {
      const raw = await request.text();
      if (raw.length > MAX_BODY) return fail('TOO_LARGE', 413);
      try { b = JSON.parse(raw); } catch (e) { return fail('BAD_JSON', 400); }
    } else if (request.method === 'GET') {
      const u = new URL(request.url);
      u.searchParams.forEach(function (v, k) { b[k] = v; });
    } else return fail('METHOD', 405);

    const action = String(b.action || 'health');
    const now = Date.now();
    const ADMIN_MD5 = String((context.env && context.env.ADMIN_MD5) || DEFAULT_ADMIN_MD5);
    const cip = String((request.headers && request.headers.get && request.headers.get('CF-Connecting-IP')) || 'unknown');
    if (action === 'health') return ok({ ok: true, ts: now, db: 'simi', ver: 'v5-direct' });

    /* ---------- 注册 / 登录：只需用户 ID ---------- */
    if (action === 'register') {
      if (await isLocked(db, 'regfail:' + cip, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const name = nameRaw(b.name);
      const mid = String(b.mid || ''), signPub = String(b.sign_pub || ''), ecdhPub = String(b.ecdh_pub || '');
      if (!nameOK(name) || !/^[A-Fa-f0-9]{32}$/.test(mid) || !signPub || !ecdhPub) {
        await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS);
        return fail('BAD_INPUT');
      }
      const g = await regGuard(db, cip);
      if (g) return fail(g, 429);
      const ex = await db.prepare('SELECT id FROM accounts WHERE name=?').bind(name).first();
      if (ex) { await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS); return fail('NAME_TAKEN', 409); }
      const id = rand(16);
      await db.batch([
        db.prepare('INSERT INTO accounts(id,name,pwd,salt,banned,created_at,last_seen,settings) VALUES (?,?,NULL,NULL,0,?,?,?)')
          .bind(id, name, now, now, JSON.stringify({ burn: 0 })),
        db.prepare('INSERT OR REPLACE INTO profiles(acc,mid,sign_pub,ecdh_pub,bind,updated_at) VALUES (?,?,?,?,?,?)')
          .bind(id, mid, signPub, ecdhPub, String(b.bind || ''), now)
      ]);
      await regSuccess(db, cip);
      const token = rand(32), th = await sha256hex(token);
      await db.prepare('INSERT INTO sessions(token,acc,created_at,expires_at) VALUES (?,?,?,?)').bind(th, id, now, now + SESSION_MS).run();
      return ok({ token: token, acc: id, name: name, mid: mid });
    }

    if (action === 'auth') {
      const name = nameRaw(b.name);
      if (!nameOK(name)) return fail('BAD_INPUT');
      if (!await limit(db, 'auth:' + cip, 60, 60000)) return fail('RATE_LIMIT', 429);
      const a = await db.prepare('SELECT * FROM accounts WHERE name=?').bind(name).first();
      if (!a) return fail('NO_USER', 404);
      if (a.banned) return fail('BANNED', 403);
      const mid = String(b.mid || '');
      if (mid) {
        const p = await profileOf(db, a.id);
        if (!p) {
          await db.prepare('INSERT OR REPLACE INTO profiles(acc,mid,sign_pub,ecdh_pub,bind,updated_at) VALUES (?,?,?,?,?,?)')
            .bind(a.id, mid, String(b.sign_pub || ''), String(b.ecdh_pub || ''), String(b.bind || ''), now).run();
        } else if (String(p.mid) !== mid && !b.reset) {
          return fail('IDENTITY_CONFLICT', 409, { serverMid: String(p.mid) });
        } else if (String(p.mid) !== mid && b.reset) {
          await db.prepare('UPDATE profiles SET mid=?,sign_pub=?,ecdh_pub=?,bind=?,updated_at=? WHERE acc=?')
            .bind(mid, String(b.sign_pub || ''), String(b.ecdh_pub || ''), String(b.bind || ''), now, a.id).run();
        }
      }
      await db.prepare('UPDATE accounts SET last_seen=? WHERE id=?').bind(now, a.id).run();
      const token = rand(32), th = await sha256hex(token);
      await db.prepare('INSERT INTO sessions(token,acc,created_at,expires_at) VALUES (?,?,?,?)').bind(th, a.id, now, now + SESSION_MS).run();
      const p = await profileOf(db, a.id);
      return ok({ token: token, acc: a.id, name: a.name, mid: p ? p.mid : '', settings: parse(a.settings) });
    }

    if (action === 'me' || action === 'logout') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (action === 'logout') {
        await db.prepare('DELETE FROM sessions WHERE token=?').bind(await sha256hex(String(b.token))).run();
        return ok({ ok: true });
      }
      const p = await profileOf(db, acc.id);
      return ok({ acc: acc.id, name: acc.name, mid: p ? p.mid : '', settings: parse(acc.settings), last_seen: acc.last_seen || 0 });
    }

    if (action === 'settings') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const cur = parse(acc.settings);
      const nxt = {
        burn: b.burn === undefined ? (cur.burn ? 1 : 0) : (b.burn ? 1 : 0),
        lang: String(b.lang || cur.lang || 'zh').slice(0, 8),
        theme: String(b.theme || cur.theme || 'auto').slice(0, 16)
      };
      await db.prepare('UPDATE accounts SET settings=? WHERE id=?').bind(JSON.stringify(nxt), acc.id).run();
      return ok({ ok: true, settings: nxt });
    }

    /* ---------- 用户与好友 ---------- */
    if (action === 'users') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const kw = String(b.kw || '').slice(0, 40).trim();
      let rs;
      if (kw) {
        rs = await db.prepare('SELECT a.id,a.name,a.last_seen,p.mid FROM accounts a LEFT JOIN profiles p ON p.acc=a.id WHERE a.id<>? AND a.banned=0 AND a.name LIKE ? ORDER BY a.last_seen DESC LIMIT 50')
          .bind(acc.id, '%' + kw + '%').all();
      } else {
        rs = await db.prepare('SELECT a.id,a.name,a.last_seen,p.mid FROM accounts a LEFT JOIN profiles p ON p.acc=a.id WHERE a.id<>? AND a.banned=0 ORDER BY a.last_seen DESC LIMIT 200')
          .bind(acc.id).all();
      }
      return ok({ users: (rs.results || []).map(function (u) { return { acc: u.id, name: u.name, last_seen: u.last_seen || 0, mid: u.mid || '' }; }) });
    }

    if (action === 'friends') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const op = String(b.op || 'list');
      if (op === 'list') {
        const rs = await db.prepare('SELECT f.peer,a.name,a.last_seen,p.mid FROM friends f JOIN accounts a ON a.id=f.peer LEFT JOIN profiles p ON p.acc=f.peer WHERE f.acc=? ORDER BY a.last_seen DESC')
          .bind(acc.id).all();
        return ok({ friends: (rs.results || []).map(function (u) { return { acc: u.peer, name: u.name, last_seen: u.last_seen || 0, mid: u.mid || '' }; }) });
      }
      const peer = String(b.peer || '');
      const pa = await db.prepare('SELECT id,name,banned FROM accounts WHERE id=?').bind(peer).first();
      if (!pa) return fail('NO_USER', 404);
      if (String(pa.id) === String(acc.id)) return fail('SELF_FRIEND', 400);
      if (op === 'add') {
        await db.batch([
          db.prepare('INSERT OR IGNORE INTO friends(acc,peer,created_at) VALUES (?,?,?)').bind(acc.id, peer, now),
          db.prepare('INSERT OR IGNORE INTO friends(acc,peer,created_at) VALUES (?,?,?)').bind(peer, acc.id, now)
        ]);
        await ensureConv(db, acc.id, peer);
        return ok({ ok: true, peer: { acc: pa.id, name: pa.name } });
      }
      if (op === 'remove') {
        await db.batch([
          db.prepare('DELETE FROM friends WHERE acc=? AND peer=?').bind(acc.id, peer),
          db.prepare('DELETE FROM friends WHERE acc=? AND peer=?').bind(peer, acc.id)
        ]);
        return ok({ ok: true });
      }
      return fail('UNKNOWN_OP', 404);
    }

    /* ---------- 会话 ---------- */
    if (action === 'conversations') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const rs = await db.prepare('SELECT c.id,c.a,c.b,c.last_at FROM conversations c WHERE c.a=? OR c.b=? ORDER BY c.last_at DESC LIMIT 200')
        .bind(acc.id, acc.id).all();
      const out = [];
      for (let i = 0; i < (rs.results || []).length; i++) {
        const c = rs.results[i];
        const peer = String(c.a) === String(acc.id) ? String(c.b) : String(c.a);
        const pa = await db.prepare('SELECT id,name,last_seen FROM accounts WHERE id=?').bind(peer).first();
        if (!pa) continue;
        const unread = await db.prepare('SELECT COUNT(*) AS n FROM messages WHERE conv=? AND sender<>? AND read_flag=0 AND burned=0')
          .bind(c.id, acc.id).first();
        out.push({ conv: c.id, peer: { acc: pa.id, name: pa.name, last_seen: pa.last_seen || 0 }, last_at: c.last_at || 0, unread: Number((unread && unread.n) || 0) });
      }
      return ok({ conversations: out });
    }

    if (action === 'open') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const peer = String(b.peer || '');
      const pa = await db.prepare('SELECT id,name,last_seen FROM accounts WHERE id=?').bind(peer).first();
      if (!pa) return fail('NO_USER', 404);
      const pp = await profileOf(db, peer);
      if (!pp || !pp.mid) return fail('NO_PEER_KEYS', 409);
      const cid = await ensureConv(db, acc.id, peer);
      if (!cid) return fail('NO_KEYS', 409);
      const mp = await profileOf(db, acc.id);
      return ok({
        conv: cid,
        peer: { acc: pa.id, name: pa.name, last_seen: pa.last_seen || 0, mid: String(pp.mid), sign_pub: String(pp.sign_pub || ''), ecdh_pub: String(pp.ecdh_pub || '') },
        self: { mid: mp ? String(mp.mid) : '', sign_pub: mp ? String(mp.sign_pub || '') : '', ecdh_pub: mp ? String(mp.ecdh_pub || '') : '' }
      });
    }

    /* ---------- 消息 ---------- */
    if (action === 'poll') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const conv = String(b.conv || '');
      const peer = await peerOf(db, conv, acc.id);
      if (!peer) return fail('NO_CONV', 404);
      await db.prepare('UPDATE accounts SET last_seen=? WHERE id=?').bind(now, acc.id).run();
      const since = Number(b.since) || 0;
      const before = Number(b.before) || 0;
      let rs;
      if (before > 0) {
        /* 历史消息：取 before 之前的 50 条，再按时间正序返回 */
        rs = await db.prepare('SELECT id,sender,kind,body,created_at,burn,burned,read_flag,n FROM messages WHERE conv=? AND created_at<? ORDER BY created_at DESC LIMIT 50')
          .bind(conv, before).all();
        rs.results = (rs.results || []).reverse();
      } else if (since > 0) {
        /* 增量：since 之后的新消息，正序 */
        rs = await db.prepare('SELECT id,sender,kind,body,created_at,burn,burned,read_flag,n FROM messages WHERE conv=? AND created_at>=? ORDER BY created_at ASC LIMIT 200')
          .bind(conv, since).all();
      } else {
        /* 首次进入：取最新的 200 条，再按时间正序返回 */
        rs = await db.prepare('SELECT id,sender,kind,body,created_at,burn,burned,read_flag,n FROM messages WHERE conv=? ORDER BY created_at DESC LIMIT 200')
          .bind(conv).all();
        rs.results = (rs.results || []).reverse();
      }
      const rows = rs.results || [];
      const out = [];
      for (let i = 0; i < rows.length; i++) {
        const m = rows[i];
        if (Number(m.burn) > 0 && Number(m.burned) > 0) { out.push({ id: m.id, sender: m.sender, kind: m.kind, created_at: m.created_at, burn: 1, burned: 1, body: '', n: m.n }); continue; }
        out.push({
          id: m.id, sender: m.sender, kind: m.kind, created_at: m.created_at,
          burn: Number(m.burn) || 0, burned: 0,
          body: (Number(m.burn) > 0 && Number(m.read_flag) > 0) ? '' : String(m.body || ''),
          n: m.n
        });
      }
      const pa = await db.prepare('SELECT last_seen FROM accounts WHERE id=?').bind(peer).first();
      const hasMore = before > 0 ? (rows.length >= 50) : (since === 0 && rows.length >= 200);
      return ok({ now: now, conv: conv, messages: out, peer: { last_seen: pa ? (pa.last_seen || 0) : 0 }, has_more: hasMore });
    }

    if (action === 'send') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const conv = String(b.conv || '');
      const peer = await peerOf(db, conv, acc.id);
      if (!peer) return fail('NO_CONV', 404);
      if (!await limit(db, 'msg:' + acc.id, MSG_PER_MIN, 60000)) return fail('RATE_LIMIT', 429);
      const kind = String(b.kind || 'text');
      if (kind !== 'text' && kind !== 'image') return fail('BAD_KIND');
      const body = String(b.body || '');
      if (!body || body.length > MAX_MSG_LEN) return fail('BAD_INPUT');
      let h = null;
      try { h = JSON.parse(body).h; } catch (e) { return fail('BAD_ENVELOPE'); }
      const mp = await profileOf(db, acc.id);
      if (!h || h.v !== 4 || h.r !== conv || h.s !== String(mp ? mp.mid : '') || String(h.k || 'text') !== kind) return fail('BAD_ENVELOPE', 409);
      const id = rand(16);
      const burn = b.burn ? 1 : 0;
      await db.batch([
        db.prepare('INSERT INTO messages(id,conv,sender,kind,body,created_at,burn,burned,read_flag,n) VALUES (?,?,?,?,?,?,?,0,0,?)')
          .bind(id, conv, String(mp.mid), kind, body, now, burn, Number(h.n) || 0),
        db.prepare('UPDATE conversations SET last_at=? WHERE id=?').bind(now, conv)
      ]);
      return ok({ id: id, conv: conv, now: now, burn: !!burn });
    }

    if (action === 'read') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const conv = String(b.conv || '');
      if (!await peerOf(db, conv, acc.id)) return fail('NO_CONV', 404);
      const mp = await profileOf(db, acc.id);
      const myMid = String(mp ? mp.mid : '');
      const ids = Array.isArray(b.ids) ? b.ids.slice(0, 100) : [];
      const burned = [];
      for (let i = 0; i < ids.length; i++) {
        const id = String(ids[i]);
        const m = await db.prepare('SELECT id,conv,sender,burn,burned,read_flag FROM messages WHERE id=? AND conv=?').bind(id, conv).first();
        if (!m) continue;
        if (myMid && String(m.sender) === myMid) continue;
        if (Number(m.burned) > 0) continue;
        if (Number(m.burn) > 0) {
          await db.prepare('UPDATE messages SET body=?,burned=1,read_flag=1 WHERE id=?').bind('', id).run();
          burned.push(id);
        } else {
          await db.prepare('UPDATE messages SET read_flag=1 WHERE id=?').bind(id).run();
        }
      }
      return ok({ burned: burned, now: now });
    }

    if (action === 'msgdel') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const conv = String(b.conv || '');
      const id = String(b.id || '');
      const m = await db.prepare('SELECT sender FROM messages WHERE id=? AND conv=?').bind(id, conv).first();
      if (!m) return fail('NO_MSG', 404);
      const mp = await profileOf(db, acc.id);
      const myMid = String(mp ? mp.mid : '');
      if (!myMid || String(m.sender) !== myMid) return fail('NOT_OWNER', 403);
      await db.prepare('DELETE FROM messages WHERE id=?').bind(id).run();
      return ok({ ok: true, id: id });
    }

    /* ---------- 平台管理员（保持不变） ---------- */
    if (action === 'admin') {
      const op = String(b.op || '');
      if (op === 'verify') {
        const lk = 'adminkey:' + cip;
        if (await isLocked(db, lk, ADMIN_LOCK_MS)) return fail('RATE_LIMIT', 429);
        if (md5(String(b.key || '')) !== ADMIN_MD5) {
          await lockHit(db, lk, MAX_ADMIN_FAIL, ADMIN_LOCK_MS);
          return fail('BAD_KEY', 401);
        }
        await clearLimit(db, lk);
        const atoken = rand(32), th = await sha256hex(atoken);
        await db.prepare('INSERT INTO admin_sessions(token,created_at,expires_at) VALUES (?,?,?)').bind(th, now, now + 3600000).run();
        return ok({ atoken: atoken });
      }
      if (!await adminOf(db, b.atoken)) return fail('NO_ADMIN', 401);
      if (op === 'list') {
        const rs = await db.prepare('SELECT id,name,banned,created_at,last_seen FROM accounts ORDER BY created_at DESC LIMIT 500').all();
        return ok({ accounts: rs.results });
      }
      if (op === 'db_overview' || op === 'db_rows' || op === 'db_delete' || op === 'db_clear') {
        try {
          if (op === 'db_overview') {
            const exist = await userTableNames(db);
            const names = [];
            const known = Object.keys(ADMIN_TABLES);
            for (let i = 0; i < known.length; i++) if (exist.indexOf(known[i]) >= 0) names.push(known[i]);
            for (let i = 0; i < exist.length; i++) if (names.indexOf(exist[i]) < 0) names.push(exist[i]);
            const out = [], totals = {};
            for (let i = 0; i < names.length; i++) {
              const nm = names[i];
              let cnt = 0, err = '';
              try { const c = await db.prepare('SELECT COUNT(*) AS n FROM ' + qi(nm)).first(); cnt = Number((c && c.n) || 0); }
              catch (e1) { err = String(e1 && (e1.message || e1)).slice(0, 120); }
              out.push({ name: nm, label: ADMIN_TABLES[nm] ? ADMIN_TABLES[nm].label : nm, pk: ADMIN_TABLES[nm] ? ADMIN_TABLES[nm].pk : [], count: cnt, err: err });
              totals[nm] = cnt;
            }
            return ok({ tables: out, counts: totals, now: now });
          }
          if (op === 'db_rows') {
            const tname = String(b.table || '');
            if (!safeIdent(tname)) return fail('BAD_TABLE', 400);
            const cfg = ADMIN_TABLES[tname] || null;
            const info = await tableInfo(db, tname);
            if (!info.length) return fail('NO_TABLE', 404);
            const realNames = info.map(function (x) { return String(x.name); });
            const cols = [];
            if (cfg) for (let i = 0; i < cfg.cols.length; i++) if (realNames.indexOf(cfg.cols[i]) >= 0) cols.push(cfg.cols[i]);
            for (let i = 0; i < realNames.length; i++) if (cols.indexOf(realNames[i]) < 0) cols.push(realNames[i]);
            let pk = cfg ? cfg.pk.filter(function (c) { return realNames.indexOf(c) >= 0; }) : [];
            if (!pk.length) {
              pk = info.filter(function (x) { return Number(x.pk) > 0; }).sort(function (a, b) { return Number(a.pk) - Number(b.pk); }).map(function (x) { return String(x.name); });
            }
            let orderSql = '';
            if (cfg && cfg.order) {
              const op1 = cfg.order.split(/\s+/);
              if (op1[0] && realNames.indexOf(op1[0]) >= 0) orderSql = ' ORDER BY ' + qi(op1[0]) + (String(op1[1]).toUpperCase() === 'DESC' ? ' DESC' : ' ASC');
            }
            const lim = Math.max(1, Math.min(200, Math.floor(Number(b.limit) || 40)));
            const off = Math.max(0, Math.floor(Number(b.offset) || 0));
            const kw = String(b.kw || '').slice(0, 80).trim();
            let where = '', binds = [];
            if (kw) {
              where = ' WHERE ' + cols.map(function (c) { return 'CAST(' + qi(c) + ' AS TEXT) LIKE ?'; }).join(' OR ');
              for (let i = 0; i < cols.length; i++) binds.push('%' + kw + '%');
            }
            const tail = where + orderSql + ' LIMIT ' + lim + ' OFFSET ' + off;
            const selCols = cols.map(function (c) { return qi(c); }).join(',');
            let rr = null, hasRid = true;
            try {
              let q1 = db.prepare('SELECT _rowid_ AS __rid,' + selCols + ' FROM ' + qi(tname) + tail);
              for (let i = 0; i < binds.length; i++) q1 = q1.bind(binds[i]);
              rr = await q1.all();
            } catch (eRid) {
              hasRid = false;
              let q2 = db.prepare('SELECT ' + selCols + ' FROM ' + qi(tname) + tail);
              for (let i = 0; i < binds.length; i++) q2 = q2.bind(binds[i]);
              rr = await q2.all();
            }
            if (!pk.length && hasRid) pk = ['__rid'];
            let cq = db.prepare('SELECT COUNT(*) AS n FROM ' + qi(tname) + where);
            for (let i = 0; i < binds.length; i++) cq = cq.bind(binds[i]);
            const cr = await cq.first();
            return ok({ name: tname, label: cfg ? cfg.label : tname, pk: pk, cols: cols, rows: rr.results || [], total: Number((cr && cr.n) || 0), limit: lim, offset: off, now: now });
          }
          if (op === 'db_delete') {
            const tname = String(b.table || '');
            if (!safeIdent(tname)) return fail('BAD_TABLE', 400);
            const keys = Array.isArray(b.keys) ? b.keys.slice(0, 200) : [];
            let done = 0, lastErr = '';
            for (let i = 0; i < keys.length; i++) {
              try { await execRowDelete(db, tname, keys[i] || {}); done++; }
              catch (eD) { lastErr = String(eD && (eD.message || eD)).slice(0, 160); }
            }
            if (keys.length && !done) return fail('DB_DELETE_FAIL', 500, { detail: lastErr || 'DELETE_FAILED' });
            return ok({ ok: true, deleted: done });
          }
          if (op === 'db_clear') {
            const tname = String(b.table || '');
            if (tname === 'all') {
              const rawNames = await userTableNames(db);
              const allNames = rawNames.filter(function (nm) { return nm !== 'admin_sessions'; });
              for (let i = 0; i < allNames.length; i++) { try { await execClearTable(db, allNames[i]); } catch (eC) { } }
              for (let i = 0; i < allNames.length; i++) await softRun(db, 'DELETE FROM ' + qi(allNames[i]));
              return ok({ ok: true });
            }
            if (!safeIdent(tname)) return fail('BAD_TABLE', 400);
            await execClearTable(db, tname);
            return ok({ ok: true });
          }
        } catch (eQ) {
          return fail('DB_QUERY_FAIL', 500, { detail: String(eQ && (eQ.message || eQ)).slice(0, 200) });
        }
      }
      const acc = String(b.acc || '');
      if (op === 'ban' || op === 'unban') {
        await db.prepare('UPDATE accounts SET banned=? WHERE id=?').bind(op === 'ban' ? 1 : 0, acc).run();
        return ok({ ok: true });
      }
      if (op === 'delete') {
        await db.batch([
          db.prepare('DELETE FROM sessions WHERE acc=?').bind(acc),
          db.prepare('DELETE FROM profiles WHERE acc=?').bind(acc),
          db.prepare('DELETE FROM friends WHERE acc=?').bind(acc),
          db.prepare('DELETE FROM friends WHERE peer=?').bind(acc),
          db.prepare('DELETE FROM conversations WHERE a=?').bind(acc),
          db.prepare('DELETE FROM conversations WHERE b=?').bind(acc),
          db.prepare('DELETE FROM accounts WHERE id=?').bind(acc)
        ]);
        return ok({ ok: true });
      }
      return fail('UNKNOWN_OP', 404);
    }

    return fail('UNKNOWN_ACTION', 404);
  } catch (e) {
    try { console.error('API_ERROR', e && e.stack ? e.stack : String(e)); } catch (x) { }
    return fail('INTERNAL', 500, { detail: String(e && (e.message || e)).slice(0, 200) });
  }
}
