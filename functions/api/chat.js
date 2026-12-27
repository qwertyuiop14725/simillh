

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
const ACTIVE_MS = 60000;              
const TTL_MS = 6 * 3600 * 1000;      
const ROOM_IDLE_MS = 24 * 3600 * 1000; 
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_BODY = 6 * 1024 * 1024;
const LOCK_MS = 60000, ADMIN_LOCK_MS = 300000;
const MAX_FAIL = 5, MAX_CREATE = 30, MAX_ADMIN_FAIL = 3;
const REG_PER_IP = 3, REG_WINDOW_MS = 3600000, REG_LOCK_MS = 86400000, REG_COOLDOWN_MS = 30000;
const MAX_ACCOUNTS = 1000, SALT_PER_IP = 40;
const ADMIN_MD5 = '37af3f10e5252121157b767f8d5ba95a';


const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
const MD5_K = [];
for (let i = 0; i < 64; i++) MD5_K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0);
function md5(input) {
  const bytes = new TextEncoder().encode(String(input));
  const bitLen = bytes.length * 8, blocks = Math.ceil((bytes.length + 9) / 64);
  const buf = new Uint8Array(blocks * 64);
  buf.set(bytes); buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(blocks * 64 - 8, bitLen >>> 0, true);
  dv.setUint32(blocks * 64 - 4, Math.floor(bitLen / 0x100000000), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const X = new Uint32Array(16);
  for (let b = 0; b < blocks; b++) {
    const off = b * 64;
    for (let i = 0; i < 16; i++) X[i] = dv.getUint32(off + i * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const tmp = D; D = C; C = B;
      const sum = (A + (F >>> 0) + MD5_K[i] + X[g]) >>> 0;
      B = (B + (((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i]))) >>> 0)) >>> 0;
      A = tmp;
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
CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, name TEXT UNIQUE, pwd TEXT, salt TEXT, banned INTEGER DEFAULT 0, created_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, acc TEXT, created_at INTEGER, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS admin_sessions(token TEXT PRIMARY KEY, created_at INTEGER, expires_at INTEGER);
CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY, created_at INTEGER, last_seen INTEGER, sealed INTEGER DEFAULT 1, epoch INTEGER DEFAULT 1, epoch_bundle TEXT, need_rotate INTEGER DEFAULT 0, persistent INTEGER DEFAULT 0, approval INTEGER DEFAULT 1, owner_acc TEXT, had_multi INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS members(id TEXT PRIMARY KEY, room_id TEXT, name TEXT, joined_at INTEGER, last_seen INTEGER, is_owner INTEGER DEFAULT 0, ecdh_pub TEXT, sign_pub TEXT, bind TEXT, account TEXT, max_n INTEGER DEFAULT 0, join_epoch INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, room_id TEXT, sender TEXT, epoch INTEGER, kind TEXT, body TEXT, created_at INTEGER, expires_at INTEGER, burn INTEGER DEFAULT 0, recipients TEXT, seq INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS reads(message_id TEXT, member_id TEXT, PRIMARY KEY(message_id, member_id));
CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY, n INTEGER, ts INTEGER, locked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, room_id TEXT, mid TEXT, account TEXT, name TEXT, ecdh_pub TEXT, sign_pub TEXT, bind TEXT, created_at INTEGER, status INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS room_accounts(room_id TEXT, account TEXT, joined_at INTEGER, PRIMARY KEY(room_id, account));
CREATE INDEX IF NOT EXISTS idx_msg_room ON messages(room_id, created_at);
CREATE INDEX IF NOT EXISTS idx_mem_room ON members(room_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_read_msg ON reads(message_id);
CREATE INDEX IF NOT EXISTS idx_req_room ON requests(room_id, status);
CREATE INDEX IF NOT EXISTS idx_ra_acc ON room_accounts(account);
`;

const COLS = [
  ['rooms','persistent','INTEGER DEFAULT 0'], ['rooms','approval','INTEGER DEFAULT 1'], ['rooms','owner_acc','TEXT'], ['rooms','had_multi','INTEGER DEFAULT 0'],
  ['members','bind','TEXT'], ['members','account','TEXT'], ['members','max_n','INTEGER DEFAULT 0'], ['members','join_epoch','INTEGER DEFAULT 1'],
  ['messages','seq','INTEGER DEFAULT 0']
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
  let s = ''; for (let i = 0; i < n; i++) s += ('0' + b[i].toString(16)).slice(-2);
  return s;
}
function code6() {
  const a = new Uint32Array(1); crypto.getRandomValues(a);
  return String(100000 + (a[0] % 900000));
}
async function sha256hex(str) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  const a = new Uint8Array(d); let s = '';
  for (let i = 0; i < a.length; i++) s += ('0' + a[i].toString(16)).slice(-2);
  return s;
}
function parse(s) { try { return JSON.parse(s || '{}') || {}; } catch (e) { return {}; } }
function arr(s) { try { const a = JSON.parse(s || '[]'); return Array.isArray(a) ? a : []; } catch (e) { return []; } }
function codeOK(s) { return typeof s === 'string' && /^\d{6}$/.test(s); }
function midOK(s) { return typeof s === 'string' && /^[A-Fa-f0-9]{32}$/.test(s); }
function nameOK(s) { return typeof s === 'string' && /^[A-Za-z0-9_\u4e00-\u9fa5]{2,20}$/.test(s); }
async function roomOf(db, code) { return db.prepare('SELECT * FROM rooms WHERE id=?').bind(code).first(); }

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
async function memberOf(db, code, mid) { return db.prepare('SELECT * FROM members WHERE id=? AND room_id=?').bind(mid, code).first(); }
async function authMember(db, code, mid, acc) {
  const m = await memberOf(db, code, mid);
  if (!m || (m.account && m.account !== acc.id)) return null;
  return m;
}
async function isAdmin(db, r, acc) { return !!(acc && r && r.owner_acc === acc.id); }

async function destroyRoom(db, code) {
  await db.batch([
    db.prepare('DELETE FROM reads WHERE message_id IN (SELECT id FROM messages WHERE room_id=?)').bind(code),
    db.prepare('DELETE FROM messages WHERE room_id=?').bind(code),
    db.prepare('DELETE FROM members WHERE room_id=?').bind(code),
    db.prepare('DELETE FROM requests WHERE room_id=?').bind(code),
    db.prepare('DELETE FROM room_accounts WHERE room_id=?').bind(code),
    db.prepare('DELETE FROM rooms WHERE id=?').bind(code)
  ]);
}
async function sweep(db) {
  const stale = await db.prepare('SELECT id,persistent FROM rooms WHERE last_seen<? AND persistent=0').bind(Date.now() - ROOM_IDLE_MS).all();
  for (let i = 0; i < stale.results.length; i++) await destroyRoom(db, stale.results[i].id);
  await db.prepare('DELETE FROM sessions WHERE expires_at<?').bind(Date.now()).run();
  await db.prepare('DELETE FROM admin_sessions WHERE expires_at<?').bind(Date.now()).run();
}

async function ephemeralCheck(db, r) {
  if (r.persistent) return false;
  const c = await db.prepare('SELECT COUNT(*) AS n FROM members WHERE room_id=? AND last_seen>=?').bind(r.id, Date.now() - ACTIVE_MS).first();
  
  if (c.n === 0 || (r.had_multi && c.n <= 1)) { await destroyRoom(db, r.id); return true; }
  return false;
}


const ADMIN_TABLES = {
  accounts:       { pk: ['id'], label: '用户账号', order: 'created_at DESC', cols: ['id','name','pwd','salt','banned','created_at'] },
  rooms:          { pk: ['id'], label: '聊天房间', order: 'last_seen DESC', cols: ['id','created_at','last_seen','sealed','epoch','epoch_bundle','need_rotate','persistent','approval','owner_acc','had_multi'] },
  messages:       { pk: ['id'], label: '消息密文', order: 'created_at DESC', cols: ['id','room_id','sender','epoch','kind','body','created_at','expires_at','burn','recipients','seq'] },
  members:        { pk: ['id'], label: '房间成员', order: 'joined_at DESC', cols: ['id','room_id','name','joined_at','last_seen','is_owner','ecdh_pub','sign_pub','bind','account','max_n','join_epoch'] },
  requests:       { pk: ['id'], label: '加入申请', order: 'created_at DESC', cols: ['id','room_id','mid','account','name','ecdh_pub','sign_pub','bind','created_at','status'] },
  sessions:       { pk: ['token'], label: '登录会话', order: 'created_at DESC', cols: ['token','acc','created_at','expires_at'] },
  admin_sessions: { pk: ['token'], label: '管理员会话', order: 'created_at DESC', cols: ['token','created_at','expires_at'] },
  room_accounts:  { pk: ['room_id','account'], label: '房间归属', order: 'joined_at DESC', cols: ['room_id','account','joined_at'] },
  reads:          { pk: ['message_id','member_id'], label: '阅读回执', order: '', cols: ['message_id','member_id'] },
  limits:         { pk: ['k'], label: '限流锁记录', order: 'ts DESC', cols: ['k','n','ts','locked'] }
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
  // 通用 rowid 删除（用于非业务级联表，最稳妥）
  if (table !== 'rooms' && table !== 'accounts' && table !== 'messages' && k.__rid != null && isFinite(Number(k.__rid))) {
    await db.prepare('DELETE FROM ' + qi(table) + ' WHERE rowid=?').bind(Math.floor(Number(k.__rid))).run();
    return;
  }
  if (table === 'rooms') {
    let id = k.id != null ? String(k.id) : '';
    if (!id && k.__rid != null) { const row = await db.prepare('SELECT id FROM rooms WHERE rowid=?').bind(Math.floor(Number(k.__rid))).first(); if (row) id = String(row.id); }
    if (id) { await destroyRoom(db, id); return; }
  }
  if (table === 'accounts') {
    const id = String(k.id || ''); if (!id) return;
    await softRun(db, 'DELETE FROM sessions WHERE acc=?', [id]);
    await softRun(db, 'DELETE FROM room_accounts WHERE account=?', [id]);
    await softRun(db, 'UPDATE rooms SET owner_acc=NULL WHERE owner_acc=?', [id]);
    await db.prepare('DELETE FROM accounts WHERE id=?').bind(id).run();
    return;
  }
  if (table === 'messages') {
    const id = String(k.id || ''); if (!id) return;
    await softRun(db, 'DELETE FROM reads WHERE message_id=?', [id]);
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
  if (table === 'rooms') {
    const aux = ['reads', 'messages', 'members', 'requests', 'room_accounts'];
    for (let i = 0; i < aux.length; i++) await softRun(db, 'DELETE FROM ' + aux[i]);
  } else if (table === 'accounts') {
    await softRun(db, 'DELETE FROM sessions');
    await softRun(db, 'DELETE FROM room_accounts');
    await softRun(db, 'UPDATE rooms SET owner_acc=NULL');
  } else if (table === 'messages') {
    await softRun(db, 'DELETE FROM reads');
  }
  await db.prepare('DELETE FROM ' + qi(table)).run();
}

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
    const code = String(b.code || ''), mid = String(b.mid || ''), now = Date.now();
    const cip = String((request.headers && request.headers.get && request.headers.get('CF-Connecting-IP')) || 'unknown');
    if (action === 'health') return ok({ ok: true, ts: now, db: 'simi', ver: 'v4-telegram' });

    
    if (action === 'salt') {
      if (!await limit(db, 'salt:' + cip, SALT_PER_IP, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const name = String(b.name || '');
      const a = await db.prepare('SELECT salt FROM accounts WHERE name=?').bind(name).first();
      return ok({ salt: a ? a.salt : await sha256hex('nodecrypt/salt/v4:' + name).then(function (s) { return s.slice(0, 32); }) });
    }
    if (action === 'register') {
      if (await isLocked(db, 'regfail:' + cip, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const name = String(b.name || ''), cred = String(b.cred || ''), salt = String(b.salt || '');
      const expectSalt = (await sha256hex('nodecrypt/salt/v4:' + name)).slice(0, 32);
      if (!nameOK(name) || !/^[A-Fa-f0-9]{64}$/.test(cred) || salt !== expectSalt) {
        await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS);
        return fail('BAD_INPUT');
      }
      const g = await regGuard(db, cip);
      if (g) return fail(g, 429);
      const ex = await db.prepare('SELECT id FROM accounts WHERE name=?').bind(name).first();
      if (ex) { await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS); return fail('NAME_TAKEN', 409); }
      const id = rand(16), pwd = await sha256hex(cred);
      await db.prepare('INSERT INTO accounts(id,name,pwd,salt,banned,created_at) VALUES (?,?,?,?,0,?)').bind(id, name, pwd, salt, now).run();
      await regSuccess(db, cip);
      const token = rand(32), th = await sha256hex(token);
      await db.prepare('INSERT INTO sessions(token,acc,created_at,expires_at) VALUES (?,?,?,?)').bind(th, id, now, now + SESSION_MS).run();
      return ok({ token: token, acc: id, name: name });
    }
    if (action === 'auth') {
      const name = String(b.name || ''), cred = String(b.cred || '');
      if (await isLocked(db, 'login:' + name, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const a = await db.prepare('SELECT * FROM accounts WHERE name=?').bind(name).first();
      if (!a || a.banned || (await sha256hex(cred)) !== a.pwd) {
        await lockHit(db, 'login:' + name, MAX_FAIL, LOCK_MS);
        return fail(a && a.banned ? 'BANNED' : 'BAD_CRED', 401);
      }
      await clearLimit(db, 'login:' + name);
      const token = rand(32), th = await sha256hex(token);
      await db.prepare('INSERT INTO sessions(token,acc,created_at,expires_at) VALUES (?,?,?,?)').bind(th, a.id, now, now + SESSION_MS).run();
      return ok({ token: token, acc: a.id, name: a.name });
    }
    if (action === 'me' || action === 'myrooms' || action === 'logout') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (action === 'logout') {
        await db.prepare('DELETE FROM sessions WHERE token=?').bind(await sha256hex(String(b.token))).run();
        return ok({ ok: true });
      }
      if (action === 'me') return ok({ acc: acc.id, name: acc.name, banned: !!acc.banned });
      const rs = await db.prepare('SELECT r.id,r.created_at,r.last_seen,r.persistent,r.approval,r.owner_acc FROM room_accounts ra JOIN rooms r ON r.id=ra.room_id WHERE ra.account=? AND r.persistent=1 ORDER BY r.last_seen DESC').bind(acc.id).all();
      return ok({ rooms: rs.results });
    }

    
    if (action === 'admin') {
      const op = String(b.op || '');
      if (op === 'verify') {
        
        const ip = String((request.headers && request.headers.get && request.headers.get('CF-Connecting-IP')) || 'unknown');
        const lk = 'adminkey:' + ip;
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
        const rs = await db.prepare('SELECT id,name,banned,created_at FROM accounts ORDER BY created_at DESC LIMIT 200').all();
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
            // LIMIT/OFFSET 为已强制取整钳制的安全整数，内联避免 D1 参数绑定兼容问题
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
              // 二次兜底：确保每张表都清空（保留管理员会话以免当前操作掉线）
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
          db.prepare('DELETE FROM room_accounts WHERE account=?').bind(acc),
          db.prepare('UPDATE rooms SET owner_acc=NULL WHERE owner_acc=?').bind(acc),
          db.prepare('DELETE FROM accounts WHERE id=?').bind(acc)
        ]);
        return ok({ ok: true });
      }
      return fail('UNKNOWN_OP', 404);
    }

    
    if (action === 'create') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!await limit(db, 'create:' + acc.id, MAX_CREATE, LOCK_MS)) return fail('RATE_LIMIT', 429);
      await sweep(db);
      let fresh = '', i;
      for (i = 0; i < 40; i++) { const c = code6(); if (!await roomOf(db, c)) { fresh = c; break; } }
      if (!fresh) return fail('CODE_POOL_FULL', 503);
      const persistent = b.persistent ? 1 : 0, approval = b.approval === false ? 0 : 1;
      await db.prepare('INSERT INTO rooms(id,created_at,last_seen,sealed,epoch,epoch_bundle,need_rotate,persistent,approval,owner_acc) VALUES (?,?,?,1,1,?,0,?,?,?)')
        .bind(fresh, now, now, '', persistent, approval, acc.id).run();
      await db.prepare('INSERT OR IGNORE INTO room_accounts(room_id,account,joined_at) VALUES (?,?,?)').bind(fresh, acc.id, now).run();
      return ok({ code: fresh, epoch: 1, persistent: !!persistent, approval: !!approval, owner: true, now: now });
    }
    if (action === 'join') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (await isLocked(db, 'join:' + code, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const r = await roomOf(db, code);
      if (!r) { await lockHit(db, 'join:' + code, MAX_FAIL, LOCK_MS); return fail('NO_ROOM', 404); }
      await clearLimit(db, 'join:' + code);
      const ex = await memberOf(db, code, mid);
      if (ex && ex.account && ex.account !== acc.id) return fail('IDENTITY_CONFLICT', 403);
      const reqRow = await db.prepare('SELECT id,account FROM requests WHERE room_id=? AND mid=? AND status=0').bind(code, mid).first();
      if (reqRow && reqRow.account && reqRow.account !== acc.id) return fail('IDENTITY_CONFLICT', 403);
      if (!ex && r.approval && !(await isAdmin(db, r, acc))) {
        if (reqRow) {
          await db.prepare('UPDATE requests SET name=?,ecdh_pub=?,sign_pub=?,bind=?,created_at=? WHERE id=?')
            .bind(String(b.name || ''), String(b.ecdhPub || ''), String(b.signPub || ''), String(b.bind || ''), now, reqRow.id).run();
        } else {
          await db.prepare('INSERT INTO requests(id,room_id,mid,account,name,ecdh_pub,sign_pub,bind,created_at,status) VALUES (?,?,?,?,?,?,?,?,?,0)')
            .bind(rand(12), code, mid, acc.id, String(b.name || ''), String(b.ecdhPub || ''), String(b.signPub || ''), String(b.bind || ''), now).run();
        }
        return ok({ pending: true, code: code, now: now });
      }
      if (!ex) {
        const owner = await isAdmin(db, r, acc);
        const joinEpoch = owner ? Number(r.epoch) : Number(r.epoch) + 1;
        await db.prepare('INSERT OR IGNORE INTO members(id,room_id,name,joined_at,last_seen,is_owner,ecdh_pub,sign_pub,bind,account,max_n,join_epoch) VALUES (?,?,?,?,?,?,?,?,?,?,0,?)')
          .bind(mid, code, String(b.name || ''), now, now, owner ? 1 : 0, String(b.ecdhPub || ''), String(b.signPub || ''), String(b.bind || ''), acc.id, joinEpoch).run();
        await db.prepare('UPDATE rooms SET need_rotate=1 WHERE id=?').bind(code).run();
        await db.prepare('INSERT OR IGNORE INTO room_accounts(room_id,account,joined_at) VALUES (?,?,?)').bind(code, acc.id, now).run();
        const cc = await db.prepare('SELECT COUNT(*) AS n FROM members WHERE room_id=? AND last_seen>=?').bind(code, now - ACTIVE_MS).first();
        if (cc.n >= 2) await db.prepare('UPDATE rooms SET had_multi=1 WHERE id=?').bind(code).run();
      } else {
        await db.prepare('UPDATE members SET name=?,last_seen=?,ecdh_pub=?,sign_pub=?,bind=?,account=? WHERE id=? AND room_id=?')
          .bind(String(b.name || ''), now, String(b.ecdhPub || ''), String(b.signPub || ''), String(b.bind || ''), acc.id, mid, code).run();
      }
      const m = await memberOf(db, code, mid);
      return ok({ code: code, epoch: r.epoch, joinEpoch: Number(m.join_epoch || 1), bundle: parse(r.epoch_bundle), needRotate: true,
        owner: !!m.is_owner, admin: await isAdmin(db, r, acc), persistent: !!r.persistent, approval: !!r.approval, now: now });
    }
    if (action === 'requests' || action === 'approve' || action === 'deny' || action === 'toggleApproval' || action === 'kick' || action === 'destroy' || action === 'msgdel') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      const r = await roomOf(db, code);
      if (!r) return fail('NO_ROOM', 404);
      if (!await isAdmin(db, r, acc)) return fail('NO_ADMIN_ROOM', 403);
      if (action === 'requests') {
        const rs = await db.prepare('SELECT id,mid,name,account,ecdh_pub,sign_pub,bind,created_at FROM requests WHERE room_id=? AND status=0 ORDER BY created_at ASC').bind(code).all();
        return ok({ requests: rs.results });
      }
      if (action === 'approve') {
        const q = await db.prepare('SELECT * FROM requests WHERE id=? AND room_id=? AND status=0').bind(String(b.rid || ''), code).first();
        if (!q) return fail('NO_REQUEST', 404);
        await db.batch([
          db.prepare('INSERT OR IGNORE INTO members(id,room_id,name,joined_at,last_seen,is_owner,ecdh_pub,sign_pub,bind,account,max_n,join_epoch) VALUES (?,?,?,?,?,0,?,?,?,?,0,?)')
            .bind(q.mid, code, q.name, now, now, q.ecdh_pub, q.sign_pub, q.bind, q.account, Number(r.epoch) + 1),
          db.prepare('INSERT OR IGNORE INTO room_accounts(room_id,account,joined_at) VALUES (?,?,?)').bind(code, q.account, now),
          db.prepare('DELETE FROM requests WHERE id=?').bind(q.id),
          db.prepare('UPDATE rooms SET need_rotate=1 WHERE id=?').bind(code)
        ]);
        const cc = await db.prepare('SELECT COUNT(*) AS n FROM members WHERE room_id=? AND last_seen>=?').bind(code, now - ACTIVE_MS).first();
        if (cc.n >= 2) await db.prepare('UPDATE rooms SET had_multi=1 WHERE id=?').bind(code).run();
        return ok({ ok: true, mid: q.mid });
      }
      if (action === 'deny') {
        await db.prepare('DELETE FROM requests WHERE id=? AND room_id=?').bind(String(b.rid || ''), code).run();
        return ok({ ok: true });
      }
      if (action === 'toggleApproval') {
        await db.prepare('UPDATE rooms SET approval=? WHERE id=?').bind(b.on ? 1 : 0, code).run();
        return ok({ ok: true, approval: !!b.on });
      }
      if (action === 'kick') {
        const km = String(b.target || '');
        if (km === mid) return fail('SELF_KICK');
        await db.prepare('DELETE FROM members WHERE id=? AND room_id=?').bind(km, code).run();
        await db.prepare('DELETE FROM reads WHERE member_id=? AND message_id IN (SELECT id FROM messages WHERE room_id=?)').bind(km, code).run();
        const ms = await db.prepare('SELECT id,recipients,burn FROM messages WHERE room_id=? AND burn=0').bind(code).all();
        const st = [];
        ms.results.forEach(function (m) {
          const rec = arr(m.recipients), p = rec.indexOf(km);
          if (p < 0) return;
          rec.splice(p, 1);
          if (rec.length === 0) { st.push(db.prepare("UPDATE messages SET body='', burn=?, recipients='[]' WHERE id=?").bind(now, m.id)); st.push(db.prepare('DELETE FROM reads WHERE message_id=?').bind(m.id)); }
          else st.push(db.prepare('UPDATE messages SET recipients=? WHERE id=?').bind(JSON.stringify(rec), m.id));
        });
        st.push(db.prepare('UPDATE rooms SET need_rotate=1 WHERE id=?').bind(code));
        await db.batch(st);
        return ok({ ok: true });
      }
      if (action === 'destroy') { await destroyRoom(db, code); return ok({ ok: true, destroyed: true }); }
      if (action === 'msgdel') {
        const id = String(b.id || '');
        await db.batch([
          db.prepare("UPDATE messages SET body='', burn=? WHERE id=? AND room_id=?").bind(now, id, code),
          db.prepare('DELETE FROM reads WHERE message_id=?').bind(id)
        ]);
        return ok({ ok: true, id: id });
      }
    }

    
    if (action === 'poll') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      const mem = await authMember(db, code, mid, acc);
      if (!mem) return fail('NO_MEMBER', 403);
      await db.prepare('UPDATE members SET last_seen=? WHERE id=? AND room_id=?').bind(now, mid, code).run();
      await db.prepare('UPDATE rooms SET last_seen=? WHERE id=?').bind(now, code).run();
      await db.batch([
        db.prepare('DELETE FROM reads WHERE message_id IN (SELECT id FROM messages WHERE room_id=? AND (expires_at<? OR (burn>0 AND burn<?)))').bind(code, now, now - 60000),
        db.prepare('DELETE FROM messages WHERE room_id=? AND (expires_at<? OR (burn>0 AND burn<?))').bind(code, now, now - 60000)
      ]);
      const cc = await db.prepare('SELECT COUNT(*) AS n FROM members WHERE room_id=? AND last_seen>=?').bind(code, now - ACTIVE_MS).first();
      if (cc.n >= 2) await db.prepare('UPDATE rooms SET had_multi=1 WHERE id=?').bind(code).run();
      const r = await roomOf(db, code);
      if (!r) return fail('GONE', 404);
      if (await ephemeralCheck(db, r)) return ok({ gone: true, now: now });   
      const mr = await db.prepare('SELECT id,name,joined_at,last_seen,is_owner,ecdh_pub,sign_pub,bind,max_n FROM members WHERE room_id=? ORDER BY joined_at ASC').bind(code).all();
      const since = Number(b.since) || 0;
      const ms = await db.prepare('SELECT id,sender,epoch,kind,body,created_at,recipients,burn FROM messages WHERE room_id=? AND (created_at>=? OR burn>=?) ORDER BY created_at ASC LIMIT 200')
        .bind(code, since, since).all();
      const out = ms.results.map(function (m) {
        return { id: m.id, sender: m.sender, epoch: m.epoch, kind: m.kind,
          body: (m.kind === 'image' || Number(m.burn) > 0) ? '' : m.body,
          created_at: m.created_at, recipients: arr(m.recipients), burn: Number(m.burn) || 0 };
      });
      const reqs = (await isAdmin(db, r, acc))
        ? (await db.prepare('SELECT id,mid,name,account,ecdh_pub,sign_pub,bind,created_at FROM requests WHERE room_id=? AND status=0 ORDER BY created_at ASC').bind(code).all()).results
        : [];
      return ok({ now: now, epoch: r.epoch, joinEpoch: Number(mem.join_epoch || 1), bundle: parse(r.epoch_bundle), needRotate: !!r.need_rotate,
        members: mr.results, messages: out, requests: reqs,
        admin: await isAdmin(db, r, acc), approval: !!r.approval, persistent: !!r.persistent });
    }
    if (action === 'send') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      const mem = await authMember(db, code, mid, acc);
      if (!mem) return fail('NO_MEMBER', 403);
      const r = await roomOf(db, code);
      if (!r) return fail('GONE', 404);
      if (Number(b.epoch) !== Number(r.epoch)) return fail('EPOCH_ROTATED', 409, { epoch: r.epoch });
      
      let h; try { h = JSON.parse(String(b.body || '')).h; } catch (e) { return fail('BAD_ENVELOPE'); }
      const n = Number(h && h.n) || 0;
      if (!h || h.v !== 4 || h.r !== code || h.s !== mid || String(h.k || 'text') !== String(b.kind || 'text') || Number(h.e) !== Number(r.epoch) || n <= Number(mem.max_n)) return fail('BAD_ENVELOPE', 409);
      const rows = await db.prepare('SELECT id FROM members WHERE room_id=? AND last_seen>=?').bind(code, now - ACTIVE_MS).all();
      const recips = rows.results.map(function (x) { return x.id; });
      const id = rand(16);
      await db.batch([
        db.prepare('INSERT INTO messages(id,room_id,sender,epoch,kind,body,created_at,expires_at,burn,recipients,seq) VALUES (?,?,?,?,?,?,?,?,0,?,?)')
          .bind(id, code, mid, r.epoch, String(b.kind || 'text'), String(b.body || ''), now, now + TTL_MS, JSON.stringify(recips), n),
        db.prepare('UPDATE members SET max_n=? WHERE id=?').bind(n, mid)
      ]);
      return ok({ id: id, epoch: r.epoch, recipients: recips, now: now });
    }
    if (action === 'message') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (!await authMember(db, code, mid, acc)) return fail('NO_MEMBER', 403);
      const m = await db.prepare('SELECT body,recipients,burn,kind FROM messages WHERE id=? AND room_id=?').bind(String(b.id || ''), code).first();
      if (!m || Number(m.burn) > 0) return fail('GONE', 404);
      if (arr(m.recipients).indexOf(mid) < 0) return fail('NOT_RECIPIENT', 403);
      return ok({ body: m.body, kind: m.kind, now: now });
    }
    if (action === 'read') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (!await authMember(db, code, mid, acc)) return fail('NO_MEMBER', 403);
      const ids = Array.isArray(b.ids) ? b.ids.slice(0, 100) : [];
      const burned = [];
      for (let i = 0; i < ids.length; i++) {
        const id = String(ids[i]);
        const m = await db.prepare('SELECT id,recipients,burn FROM messages WHERE id=? AND room_id=?').bind(id, code).first();
        if (!m || Number(m.burn) > 0) continue;
        const rec = arr(m.recipients);
        if (rec.indexOf(mid) < 0) continue;
        await db.prepare('INSERT OR IGNORE INTO reads(message_id,member_id) VALUES (?,?)').bind(id, mid).run();
        const rr = await db.prepare('SELECT member_id FROM reads WHERE message_id=?').bind(id).all();
        const set = {}; rr.results.forEach(function (x) { set[x.member_id] = 1; });
        let all = true;
        for (let j = 0; j < rec.length; j++) if (!set[rec[j]]) all = false;
        if (all) {
          
          await db.batch([
            db.prepare("UPDATE messages SET body='', burn=? WHERE id=?").bind(now, id),
            db.prepare('DELETE FROM reads WHERE message_id=?').bind(id)
          ]);
          burned.push(id);
        }
      }
      return ok({ burned: burned, now: now });
    }
    if (action === 'rotate') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (!await authMember(db, code, mid, acc)) return fail('NO_MEMBER', 403);
      const r = await roomOf(db, code);
      if (!r) return fail('GONE', 404);
      const e = Number(b.epoch) || 0;
      if (e <= Number(r.epoch)) return fail('EPOCH_ROLLBACK', 409, { epoch: r.epoch });
      if (e !== Number(r.epoch) + 1) return fail('BAD_EPOCH', 409, { epoch: r.epoch });
      let bundle = b.bundle;
      if (typeof bundle === 'string') bundle = parse(bundle);
      if (!bundle || typeof bundle !== 'object' || Number(bundle.epoch) !== e || !bundle.wraps || typeof bundle.wraps !== 'object') return fail('BAD_BUNDLE');
      await db.prepare('UPDATE rooms SET epoch=?, epoch_bundle=?, need_rotate=0 WHERE id=?')
        .bind(e, JSON.stringify(bundle), code).run();
      return ok({ ok: true, epoch: e, now: now });
    }
    if (action === 'grant') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (!await authMember(db, code, mid, acc)) return fail('NO_MEMBER', 403);
      const r = await roomOf(db, code);
      if (!r) return fail('GONE', 404);
      if (Number(b.epoch) !== Number(r.epoch)) return fail('EPOCH_ROTATED', 409, { epoch: r.epoch });
      const bundle = parse(r.epoch_bundle);
      if (!bundle.wraps) bundle.wraps = {};
      const add = (b.wraps && typeof b.wraps === 'object' && !Array.isArray(b.wraps)) ? b.wraps : {};
      const ms = await db.prepare('SELECT id FROM members WHERE room_id=?').bind(code).all();
      const valid = {};
      ms.results.forEach(function (x) { valid[x.id] = 1; });
      Object.keys(add).forEach(function (k) { if (valid[k] && !bundle.wraps[k]) bundle.wraps[k] = add[k]; });
      bundle.epoch = Number(r.epoch);
      await db.prepare('UPDATE rooms SET epoch_bundle=? WHERE id=?').bind(JSON.stringify(bundle), code).run();
      return ok({ ok: true, epoch: r.epoch, now: now });
    }
    if (action === 'leave') {
      const acc = await accOf(db, b.token);
      if (!acc) return fail('NO_AUTH', 401);
      if (!codeOK(code) || !midOK(mid)) return fail('BAD_ID');
      if (!await authMember(db, code, mid, acc)) return fail('NO_MEMBER', 403);
      await db.prepare('DELETE FROM members WHERE id=? AND room_id=?').bind(mid, code).run();
      await db.prepare('DELETE FROM reads WHERE member_id=? AND message_id IN (SELECT id FROM messages WHERE room_id=?)').bind(mid, code).run();
      const ms = await db.prepare('SELECT id,recipients,burn FROM messages WHERE room_id=? AND burn=0').bind(code).all();
      const st = [];
      ms.results.forEach(function (m) {
        const rec = arr(m.recipients), p = rec.indexOf(mid);
        if (p < 0) return;
        rec.splice(p, 1);
        if (rec.length === 0) { st.push(db.prepare("UPDATE messages SET body='', burn=?, recipients='[]' WHERE id=?").bind(now, m.id)); st.push(db.prepare('DELETE FROM reads WHERE message_id=?').bind(m.id)); }
        else st.push(db.prepare('UPDATE messages SET recipients=? WHERE id=?').bind(JSON.stringify(rec), m.id));
      });
      if (st.length) await db.batch(st);
      await db.prepare('UPDATE rooms SET need_rotate=1 WHERE id=?').bind(code).run();
      const r = await roomOf(db, code);
      if (r) await ephemeralCheck(db, r);   
      return ok({ ok: true, now: now });
    }
    return fail('UNKNOWN_ACTION', 404);
  } catch (e) {
    return fail('INTERNAL', 500);
  }
}
