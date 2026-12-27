// Signal-style 1:1 E2EE messenger — Cloudflare Pages Functions + D1
// 服务端只负责：身份索引、好友关系、预密钥分发、密文中转与阅后焚毁。
// 所有消息内容、图片、身份私钥均只存在于客户端，服务端无法解密。
//
// 当前 D1 绑定（在 Pages 项目 Settings → Bindings → D1 database bindings 配置）：
//   binding        = "DB"                                    ← 与 context.env.DB 对应，勿改名
//   database_name  = "simi"
//   database_id    = "2a8b43c8-5a7d-4bdf-8d8f-cdab795a08a8"
// 生产与预览环境都要绑到同一个库，改完需重新部署。
// 本项目仅两个文件：index.html 与 functions/api/chat.js；新库为空时 init() 会自动建表，
// health 返回 "schema":"READY" 即可确认换库成功。

const HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
'X-Robots-Tag': 'noindex, nofollow, noarchive',
'Allow': 'GET, POST, OPTIONS'
};

const SESSION_MS = 7 * 24 * 3600 * 1000;
const ADMIN_SESSION_MS = 2 * 3600 * 1000;
const MAX_BODY = 1800 * 1024;          // 压缩后图片密文上限
const MAX_BACKUP = 600 * 1024;
const MSG_TTL_MS = 30 * 24 * 3600 * 1000;
const DEL_TTL_MS = 7 * 24 * 3600 * 1000;
const LOCK_MS = 60000, ADMIN_LOCK_MS = 300000;
const MAX_FAIL = 5, MAX_ADMIN_FAIL = 3;
const REG_PER_IP = 8, REG_WINDOW_MS = 3600000, REG_LOCK_MS = 86400000, REG_COOLDOWN_MS = 15000;
const MAX_USERS = 5000, SALT_PER_IP = 60;
const ADMIN_MD5_FALLBACK = '37af3f10e5252121157b767f8d5ba95a';
function adminHash(env) {
  const v = env && env.ADMIN_KEY_HASH ? String(env.ADMIN_KEY_HASH).toLowerCase() : '';
  return /^[a-f0-9]{32}$/.test(v) ? v : ADMIN_MD5_FALLBACK;
}
const TIMERS = [0, 30000, 300000, 3600000, 86400000, 604800000];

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

/* 每张表一条独立语句：运行时按 sqlite_master 探测后只补缺失的表，
   索引单独执行且失败不阻断（D1 对索引的限制比建表多）。 */
const TABLE_DDL = {
  users: `CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, auth_hash TEXT NOT NULL, auth_salt TEXT NOT NULL,
  backup TEXT NOT NULL DEFAULT '', identity_pub TEXT NOT NULL, identity_dh TEXT NOT NULL,
  spk_pub TEXT NOT NULL, spk_sig TEXT NOT NULL, spk_id INTEGER NOT NULL DEFAULT 1,
  opks TEXT NOT NULL DEFAULT '[]', created_at INTEGER, last_seen INTEGER, banned INTEGER DEFAULT 0
);`,
  sessions: `CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid TEXT NOT NULL, created_at INTEGER, expires_at INTEGER);`,
  admin_sessions: `CREATE TABLE IF NOT EXISTS admin_sessions(token TEXT PRIMARY KEY, created_at INTEGER, expires_at INTEGER);`,
  contacts: `CREATE TABLE IF NOT EXISTS contacts(
  a TEXT NOT NULL, b TEXT NOT NULL, state INTEGER NOT NULL DEFAULT 0,
  from_id TEXT NOT NULL, created_at INTEGER, updated_at INTEGER, PRIMARY KEY(a,b)
);`,
  conversations: `CREATE TABLE IF NOT EXISTS conversations(
  pair TEXT PRIMARY KEY, a TEXT NOT NULL, b TEXT NOT NULL, timer INTEGER NOT NULL DEFAULT 0,
  timer_by TEXT DEFAULT '', updated_at INTEGER, last_msg_at INTEGER DEFAULT 0
);`,
  messages: `CREATE TABLE IF NOT EXISTS messages(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, pair TEXT NOT NULL,
  sender TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'text', body TEXT NOT NULL,
  created_at INTEGER, expires_at INTEGER, burn_at INTEGER DEFAULT 0, read_at INTEGER DEFAULT 0
);`,
  deletions: `CREATE TABLE IF NOT EXISTS deletions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, pair TEXT NOT NULL, msg_id TEXT NOT NULL,
  by TEXT NOT NULL, created_at INTEGER
);`,
  limits: `CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY, n INTEGER, ts INTEGER, locked INTEGER DEFAULT 0);`
};
const INDEX_DDL = [
  'CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(pair, seq);',
  'CREATE INDEX IF NOT EXISTS idx_del_pair ON deletions(pair, id);',
  'CREATE INDEX IF NOT EXISTS idx_sess_uid ON sessions(uid);',
  'CREATE INDEX IF NOT EXISTS idx_contacts_a ON contacts(a);',
  'CREATE INDEX IF NOT EXISTS idx_contacts_b ON contacts(b);'
];
const REQUIRED_TABLES = Object.keys(TABLE_DDL);
const DDL = Object.keys(TABLE_DDL).map(function (k) { return TABLE_DDL[k]; }).concat(INDEX_DDL).join('\n');


/* D1 的 bind() 是"一次调用给出全部参数并返回新 statement"，
   反复 bind 只会保留最后一次的值，因此统一走下面这个一次绑定的辅助函数。 */
async function runBind(db, sql, params) {
  const p = params || [];
  let q = db.prepare(sql);
  if (p.length) q = q.bind.apply(q, p);
  return q.run();
}
async function allBind(db, sql, params) {
  const p = params || [];
  let q = db.prepare(sql);
  if (p.length) q = q.bind.apply(q, p);
  return q.all();
}
let schemaChecked = false, schemaCheckedAt = 0, initPending = null, schemaInfo = null;
const SCHEMA_TTL = 60000;   // isolate 内每分钟重新探测一次，数据库被外部重建也能自愈
async function tableSet(db) {
  const r = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all();
  const set = {};
  ((r && r.results) || []).forEach(function (x) { set[String(x.name)] = 1; });
  return set;
}
async function init(db) {
  // 不再用模块级 ready 布尔值缓存：isolate 复用期间数据库可能被清空 / 换绑定 / 回滚迁移，
  // 此时 ready 仍为 true 却一个表都没有。改为"探测 sqlite_master → 只补缺表"，
  // 每个 isolate 只做一次，用 initPending 合并并发首请求。
  if (schemaChecked && Date.now() - schemaCheckedAt < SCHEMA_TTL) return;
  if (initPending) return initPending;
  initPending = (async function () {
    let have = {};
    try { have = await tableSet(db); }
    catch (e) { have = {}; }   // sqlite_master 不可查时退化为全量幂等建表
    for (let i = 0; i < REQUIRED_TABLES.length; i++) {
      const nm = REQUIRED_TABLES[i];
      if (have[nm]) continue;
      try { await db.exec(TABLE_DDL[nm]); }
      catch (e) { throw new Error('DDL_' + nm + ':' + String(e && (e.message || e)).slice(0, 160)); }
    }
    // 索引失败不阻断服务（只是查询慢一点），逐个隔离
    for (let j = 0; j < INDEX_DDL.length; j++) {
      try { await db.exec(INDEX_DDL[j]); } catch (e) { }
    }
    let final = {};
    try { final = await tableSet(db); } catch (e) { }
    schemaInfo = {
      tables: REQUIRED_TABLES.filter(function (n) { return final[n]; }),
      missing: REQUIRED_TABLES.filter(function (n) { return !final[n]; })
    };
    if (schemaInfo.missing.length) throw new Error('DDL_MISSING:' + schemaInfo.missing.join(','));
    schemaChecked = true; schemaCheckedAt = Date.now();
  })();
  try { await initPending; } finally { initPending = null; }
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
async function sha256hex(str) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  const a = new Uint8Array(d); let s = '';
  for (let i = 0; i < a.length; i++) s += ('0' + a[i].toString(16)).slice(-2);
  return s;
}
function eq(a, b) {
  a = String(a || ''); b = String(b || '');
  if (a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= (a.charCodeAt(i) ^ b.charCodeAt(i));
  return x === 0;
}
function parse(s, d) { try { const v = JSON.parse(s || ''); return v != null ? v : d; } catch (e) { return d; } }
function arr(s) { const v = parse(s, []); return Array.isArray(v) ? v : []; }
function uidOK(s) { return typeof s === 'string' && /^\d{6}$/.test(s); }
function nameOK(s) { return typeof s === 'string' && s.length >= 1 && s.length <= 24; }
function hashOK(s) { return typeof s === 'string' && /^[A-Fa-f0-9]{64}$/.test(s); }
function pairOf(a, b) { return a < b ? a + ':' + b : b + ':' + a; }
function timerOK(n) { return TIMERS.indexOf(Number(n)) >= 0; }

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
  const total = await db.prepare('SELECT COUNT(*) AS n FROM users').first();
  if (total.n >= MAX_USERS) return 'ACCOUNT_LIMIT';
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
async function userOf(db, token) {
  if (!token) return null;
  const th = await sha256hex(String(token));
  const s = await db.prepare('SELECT uid,expires_at FROM sessions WHERE token=?').bind(th).first();
  if (!s || s.expires_at < Date.now()) return null;
  return db.prepare('SELECT * FROM users WHERE id=? AND banned=0').bind(s.uid).first();
}
async function adminOf(db, atoken) {
  if (!atoken) return false;
  const th = await sha256hex(String(atoken));
  const s = await db.prepare('SELECT expires_at FROM admin_sessions WHERE token=?').bind(th).first();
  return !!(s && s.expires_at >= Date.now());
}
async function newSession(db, uid, now) {
  const token = rand(32), th = await sha256hex(token);
  await db.prepare('INSERT INTO sessions(token,uid,created_at,expires_at) VALUES (?,?,?,?)').bind(th, uid, now, now + SESSION_MS).run();
  return token;
}
async function contactOf(db, a, b) {
  return db.prepare('SELECT * FROM contacts WHERE a=? AND b=?').bind(pairOf(a, b).split(':')[0], pairOf(a, b).split(':')[1]).first();
}
async function convOf(db, a, b) {
  return db.prepare('SELECT * FROM conversations WHERE pair=?').bind(pairOf(a, b)).first();
}
async function ensureConv(db, a, b, now) {
  const pair = pairOf(a, b);
  await db.prepare('INSERT OR IGNORE INTO conversations(pair,a,b,timer,timer_by,updated_at,last_msg_at) VALUES (?,?,?,0,\'\',?,0)').bind(pair, pair.split(':')[0], pair.split(':')[1], now).run();
}

async function cleanup(db, now) {
  // 一次调用完成 4 条清理，避免每次 poll 平白消耗 4 个 D1 子请求
  await db.batch([
    db.prepare('DELETE FROM messages WHERE expires_at<? OR (burn_at>0 AND burn_at<=?)').bind(now, now),
    db.prepare('DELETE FROM deletions WHERE created_at<?').bind(now - DEL_TTL_MS),
    db.prepare('DELETE FROM sessions WHERE expires_at<?').bind(now),
    db.prepare('DELETE FROM admin_sessions WHERE expires_at<?').bind(now)
  ]);
}

const ADMIN_TABLES = {
  users:         { pk: ['id'], label: '用户身份', order: 'created_at DESC', cols: ['id','name','auth_hash','auth_salt','backup','identity_pub','identity_dh','spk_pub','spk_sig','spk_id','opks','created_at','last_seen','banned'] },
  contacts:      { pk: ['a','b'], label: '好友关系', order: 'updated_at DESC', cols: ['a','b','state','from_id','created_at','updated_at'] },
  conversations: { pk: ['pair'], label: '会话配置', order: 'updated_at DESC', cols: ['pair','a','b','timer','timer_by','updated_at','last_msg_at'] },
  messages:      { pk: ['seq'], label: '加密消息', order: 'created_at DESC', cols: ['seq','id','pair','sender','kind','body','created_at','expires_at','burn_at','read_at'] },
  deletions:     { pk: ['id'], label: '删除记录', order: 'created_at DESC', cols: ['id','pair','msg_id','by','created_at'] },
  sessions:      { pk: ['token'], label: '登录会话', order: 'created_at DESC', cols: ['token','uid','created_at','expires_at'] },
  admin_sessions:{ pk: ['token'], label: '管理员会话', order: 'created_at DESC', cols: ['token','created_at','expires_at'] },
  limits:        { pk: ['k'], label: '限流记录', order: 'ts DESC', cols: ['k','n','ts','locked'] }
};
function qi(id) { return '"' + String(id).replace(/"/g, '""') + '"'; }
function safeIdent(s) { return /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(String(s)); }
async function userTableNames(db) {
  try {
    const r = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all();
    // d1_migrations 是 Wrangler 的迁移记账表，不能出现在"清空整个数据库"的名单里，
    // 否则清库后迁移记录丢失，下次部署会重复应用旧迁移
    return (r.results || []).map(function (x) { return String(x.name); })
      .filter(safeIdent).filter(function (n) { return n !== 'd1_migrations'; });
  } catch (e) { return Object.keys(ADMIN_TABLES); }
}
async function softRun(db, sql, params) {
  try { await runBind(db, sql, params); } catch (e) { }
}
/* 把删除语句收集起来交给调用方一次 batch()，避免 N 条记录 = N 次 D1 子请求 */
async function collectRowDelete(db, table, k, out) {
  k = k || {};
  if (!safeIdent(table)) return false;
  if (table === 'users' || table === 'messages') {
    // 级联删除需要先查关联数据，保留原有逐条路径，由调用方限制批量上限
    await execRowDelete(db, table, k);
    return true;
  }
  if (k.__rid != null && isFinite(Number(k.__rid))) {
    out.push(db.prepare('DELETE FROM ' + qi(table) + ' WHERE rowid=?').bind(Math.floor(Number(k.__rid))));
    return true;
  }
  const cfg = ADMIN_TABLES[table];
  const pk = cfg ? cfg.pk.filter(function (c) { return k[c] !== undefined; }) : Object.keys(k).filter(function (c) { return c !== '__rid'; });
  if (!pk.length) return false;
  const cond = pk.map(function (c) { return qi(c) + '=?'; }).join(' AND ');
  const vals = pk.map(function (c) { const v = k[c]; return v == null ? '' : (typeof v === 'number' ? v : String(v)); });
  let q = db.prepare('DELETE FROM ' + qi(table) + ' WHERE ' + cond);
  if (vals.length) q = q.bind.apply(q, vals);
  out.push(q);
  return true;
}
async function execRowDelete(db, table, k) {
  k = k || {};
  if (!safeIdent(table)) return;
  if (table === 'users') {
    const id = String(k.id || ''); if (!id) return;
    const cs = await db.prepare("SELECT a,b FROM contacts WHERE a=? OR b=?").bind(id, id).all();
    const crows = (cs && cs.results) || [];
    const stmts = [];
    for (let i = 0; i < crows.length; i++) {
      const p = pairOf(crows[i].a, crows[i].b);
      stmts.push(db.prepare('DELETE FROM messages WHERE pair=?').bind(p));
      stmts.push(db.prepare('DELETE FROM deletions WHERE pair=?').bind(p));
      stmts.push(db.prepare('DELETE FROM conversations WHERE pair=?').bind(p));
    }
    stmts.push(db.prepare('DELETE FROM contacts WHERE a=? OR b=?').bind(id, id));
    stmts.push(db.prepare('DELETE FROM sessions WHERE uid=?').bind(id));
    if (stmts.length) await db.batch(stmts);
    await db.prepare('DELETE FROM users WHERE id=?').bind(id).run();
    return;
  }
  if (table === 'messages') {
    if (k.seq != null && isFinite(Number(k.seq)))
      await db.prepare('DELETE FROM messages WHERE seq=?').bind(Math.floor(Number(k.seq))).run();
    else if (k.__rid != null && isFinite(Number(k.__rid)))
      await db.prepare('DELETE FROM messages WHERE rowid=?').bind(Math.floor(Number(k.__rid))).run();
    return;
  }
  const out = [];
  await collectRowDelete(db, table, k, out);
  if (out.length) await db.batch(out);
}
async function execClearTable(db, table) {
  if (!safeIdent(table)) return;
  if (table === 'users') {
    await softRun(db, 'DELETE FROM sessions');
    await softRun(db, 'DELETE FROM messages');
    await softRun(db, 'DELETE FROM deletions');
    await softRun(db, 'DELETE FROM conversations');
    await softRun(db, 'DELETE FROM contacts');
  } else if (table === 'contacts' || table === 'conversations') {
    await softRun(db, 'DELETE FROM messages');
    await softRun(db, 'DELETE FROM deletions');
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
    const now = Date.now();
    const cip = String((request.headers && request.headers.get && request.headers.get('CF-Connecting-IP')) || 'unknown');
    if (action === 'health') {
      // 直接给出表清单，部署后访问 /api/chat 即可确认建表是否成功，不必猜
      let have = {};
      try { have = await tableSet(db); } catch (e) { }
      const tables = REQUIRED_TABLES.filter(function (n) { return have[n]; });
      const missing = REQUIRED_TABLES.filter(function (n) { return !have[n]; });
      return ok({ ok: true, ts: now, ver: 'signal-1:1-v1', db: 'DB',
        db_name: String((context.env && (context.env.DB_NAME || context.env.DATABASE_NAME)) || 'simi'),
        schema: missing.length ? 'INCOMPLETE' : 'READY', tables: tables, missing: missing });
    }

    // ---- 身份注册 / 登录（6 位自定义 ID + 本地 PBKDF2 恢复口令） ----
    if (action === 'salt') {
      if (!await limit(db, 'salt:' + cip, SALT_PER_IP, LOCK_MS)) return fail('RATE_LIMIT', 429);
      if (!uidOK(String(b.id || ''))) return fail('BAD_ID');
      return ok({ salt: (await sha256hex('siglock/salt/v1:' + String(b.id))).slice(0, 32) });
    }
    if (action === 'register') {
      if (await isLocked(db, 'regfail:' + cip, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const id = String(b.id || ''), name = String(b.name || '').trim();
      const authHash = String(b.auth_hash || ''), salt = String(b.auth_salt || '');
      const identityPub = String(b.identity_pub || ''), identityDh = String(b.identity_dh || '');
      const spkPub = String(b.spk_pub || ''), spkSig = String(b.spk_sig || ''), spkId = Number(b.spk_id) || 1;
      const opks = Array.isArray(b.opks) ? b.opks.slice(0, 40) : [];
      const backup = String(b.backup || '');
      const expectSalt = (await sha256hex('siglock/salt/v1:' + id)).slice(0, 32);
      if (!uidOK(id) || !nameOK(name) || !hashOK(authHash) || salt !== expectSalt ||
          !identityPub || !identityDh || !spkPub || !spkSig || opks.length < 1 ||
          identityPub.length > 600 || identityDh.length > 600 || spkPub.length > 600 || spkSig.length > 300 ||
          backup.length > MAX_BACKUP) {
        await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS);
        return fail('BAD_INPUT');
      }
      for (let i = 0; i < opks.length; i++) {
        if (!opks[i] || !Number.isInteger(Number(opks[i].id)) || !String(opks[i].pub || '').startsWith('{')) {
          await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS);
          return fail('BAD_INPUT');
        }
      }
      const g = await regGuard(db, cip);
      if (g) return fail(g, 429);
      const ex = await db.prepare('SELECT id FROM users WHERE id=?').bind(id).first();
      if (ex) { await lockHit(db, 'regfail:' + cip, MAX_FAIL, LOCK_MS); return fail('ID_TAKEN', 409); }
      await db.prepare('INSERT INTO users(id,name,auth_hash,auth_salt,backup,identity_pub,identity_dh,spk_pub,spk_sig,spk_id,opks,created_at,last_seen,banned) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)')
        .bind(id, name, authHash, salt, backup, identityPub, identityDh, spkPub, spkSig, spkId, JSON.stringify(opks), now, now).run();
      await regSuccess(db, cip);
      const token = await newSession(db, id, now);
      return ok({ token: token, id: id, name: name });
    }
    if (action === 'login') {
      const id = String(b.id || ''), authHash = String(b.auth_hash || '');
      if (!uidOK(id) || !hashOK(authHash)) return fail('BAD_INPUT');
      if (await isLocked(db, 'login:' + id, LOCK_MS)) return fail('RATE_LIMIT', 429);
      const u = await db.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
      if (!u || u.banned || !eq(authHash, u.auth_hash)) {
        await lockHit(db, 'login:' + id, MAX_FAIL, LOCK_MS);
        return fail(u && u.banned ? 'BANNED' : 'BAD_CRED', 401);
      }
      await clearLimit(db, 'login:' + id);
      await db.prepare('UPDATE users SET last_seen=? WHERE id=?').bind(now, id).run();
      const token = await newSession(db, id, now);
      return ok({ token: token, id: u.id, name: u.name, backup: u.backup, identity_pub: u.identity_pub, identity_dh: u.identity_dh });
    }
    if (action === 'me' || action === 'logout' || action === 'backup' || action === 'profile') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      if (action === 'logout') {
        await db.prepare('DELETE FROM sessions WHERE token=?').bind(await sha256hex(String(b.token))).run();
        return ok({ ok: true });
      }
      if (action === 'me') return ok({ id: u.id, name: u.name, banned: !!u.banned, identity_pub: u.identity_pub, identity_dh: u.identity_dh });
      if (action === 'backup') {
        const backup = String(b.backup || '');
        if (backup.length > MAX_BACKUP) return fail('TOO_LARGE', 413);
        await db.prepare('UPDATE users SET backup=? WHERE id=?').bind(backup, u.id).run();
        return ok({ ok: true });
      }
      const name = String(b.name || '').trim();
      if (!nameOK(name)) return fail('BAD_INPUT');
      await db.prepare('UPDATE users SET name=? WHERE id=?').bind(name, u.id).run();
      return ok({ ok: true, name: name });
    }

    // ---- 预密钥（X3DH 初始化） ----
    if (action === 'prekey') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const uid = String(b.uid || '');
      if (!uidOK(uid)) return fail('BAD_ID');
      const t = await db.prepare('SELECT id,name,identity_pub,identity_dh,spk_pub,spk_sig,spk_id,opks,banned FROM users WHERE id=?').bind(uid).first();
      if (!t || t.banned) return fail('NO_USER', 404);
      const original = String(t.opks || '[]');
      const list = arr(t.opks);
      let opk = null;
      if (list.length) {
        // 拒绝采样消除取模偏差，保证每个一次性预密钥被等概率分发
        const n = list.length, lim = Math.floor(0x100000000 / n) * n;
        let r = 0;
        do { r = crypto.getRandomValues(new Uint32Array(1))[0]; } while (r >= lim);
        opk = list.splice(r % n, 1)[0];
      }
      // 条件更新：两个并发 prekey 请求读到同一份 opks 时，后写者 changes=0，
      // 避免同一个一次性预密钥被分发给两个会话
      const upd = await runBind(db, 'UPDATE users SET opks=? WHERE id=? AND opks=?',
        [JSON.stringify(list), uid, original]);
      const changed = !upd || !upd.meta || upd.meta.changes !== 0;
      if (!changed && list.length) {
        // 竞争失败：不返回未真正占有的 OPK，让发起方走无 OPK 的 X3DH 或稍后重试
        opk = null;
      }
      return ok({ id: t.id, name: t.name, identity_pub: t.identity_pub, identity_dh: t.identity_dh,
        spk_pub: t.spk_pub, spk_sig: t.spk_sig, spk_id: t.spk_id, opk: opk, low: list.length < 5,
        opk_contended: !changed && opk === null ? 1 : 0 });
    }
    if (action === 'upload_prekeys') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const incoming = Array.isArray(b.opks) ? b.opks.slice(0, 30) : [];
      if (!incoming.length) return fail('BAD_INPUT');
      const cur = arr(u.opks), seen = {};
      cur.forEach(function (x) { seen[Number(x.id)] = 1; });
      for (let i = 0; i < incoming.length; i++) {
        const o = incoming[i], pub = o ? String(o.pub || '') : '';
        // 与 register 同口径：限长防存储滥用，id 必须为正整数
        if (o && Number.isInteger(Number(o.id)) && Number(o.id) > 0 && Number(o.id) <= 0x7fffffff &&
            pub.length <= 600 && pub.startsWith('{') && pub.indexOf('"kty"') >= 0 && !seen[Number(o.id)]) {
          cur.push({ id: Number(o.id), pub: pub }); seen[Number(o.id)] = 1;
        }
      }
      const kept = cur.slice(-60);
      await db.prepare('UPDATE users SET opks=? WHERE id=?').bind(JSON.stringify(kept), u.id).run();
      return ok({ ok: true, count: kept.length });
    }
    if (action === 'rotate_spk') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const spkPub = String(b.spk_pub || ''), spkSig = String(b.spk_sig || ''), spkId = Number(b.spk_id) || 0;
      if (!spkPub || !spkSig || !Number.isInteger(spkId) || spkId <= Number(u.spk_id) || spkId > 0x7fffffff ||
          spkPub.length > 600 || spkSig.length > 300 || spkPub.indexOf('"kty"') < 0) return fail('BAD_INPUT');
      await db.prepare('UPDATE users SET spk_pub=?,spk_sig=?,spk_id=? WHERE id=?').bind(spkPub, spkSig, spkId, u.id).run();
      return ok({ ok: true, spk_id: spkId });
    }

    // ---- 好友关系 ----
    if (action === 'friends') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const rows = await db.prepare("SELECT c.*, CASE WHEN c.a=? THEN c.b ELSE c.a END AS fid, conv.timer, conv.timer_by, conv.last_msg_at, p.name, p.identity_pub, p.banned FROM contacts c LEFT JOIN users p ON p.id=(CASE WHEN c.a=? THEN c.b ELSE c.a END) LEFT JOIN conversations conv ON conv.pair=(c.a||':'||c.b) WHERE c.a=? OR c.b=? ORDER BY COALESCE(conv.last_msg_at,c.updated_at) DESC")
        .bind(u.id, u.id, u.id, u.id).all();
      const list = (rows.results || []).map(function (r) {
        return { id: r.fid, name: r.name || r.fid, state: r.state, from_id: r.from_id, timer: Number(r.timer) || 0,
          timer_by: r.timer_by || '', last_msg_at: Number(r.last_msg_at) || 0, created_at: r.created_at,
          identity_pub: r.identity_pub || '', banned: !!r.banned };
      });
      return ok({ friends: list, now: now });
    }
    if (action === 'friend_add' || action === 'friend_accept' || action === 'friend_remove') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const fid = String(b.uid || '');
      if (!uidOK(fid) || fid === u.id) return fail('BAD_ID');
      const t = await db.prepare('SELECT id,banned FROM users WHERE id=?').bind(fid).first();
      if (!t || t.banned) return fail('NO_USER', 404);
      const c = await contactOf(db, u.id, fid);
      if (action === 'friend_add') {
        if (c) {
          if (c.state === 1) return ok({ ok: true, state: 1 });
          if (c.state === 2) return fail('BLOCKED', 403);
          if (c.from_id !== u.id) {
            // 回应对方的好友申请：直接添加即为接受
            await db.batch([
              db.prepare('UPDATE contacts SET state=1,updated_at=? WHERE a=? AND b=?').bind(now, c.a, c.b),
              db.prepare('INSERT OR IGNORE INTO conversations(pair,a,b,timer,timer_by,updated_at,last_msg_at) VALUES (?,?,?,0,\'\',?,0)').bind(pairOf(u.id, fid), c.a, c.b, now)
            ]);
            return ok({ ok: true, state: 1, accepted: true });
          }
          return ok({ ok: true, state: 0, pending: true });
        }
        const p = pairOf(u.id, fid), pair = p.split(':');
        await db.batch([
          db.prepare('INSERT INTO contacts(a,b,state,from_id,created_at,updated_at) VALUES (?,?,0,?,?,?)').bind(pair[0], pair[1], u.id, now, now),
          db.prepare('INSERT OR IGNORE INTO conversations(pair,a,b,timer,timer_by,updated_at,last_msg_at) VALUES (?,?,?,0,\'\',?,0)').bind(p, pair[0], pair[1], now)
        ]);
        return ok({ ok: true, state: 0, pending: true });
      }
      if (action === 'friend_accept') {
        if (!c || c.state !== 0 || c.from_id === u.id) return fail('NO_REQUEST', 404);
        await db.prepare('UPDATE contacts SET state=1,updated_at=? WHERE a=? AND b=?').bind(now, c.a, c.b).run();
        await ensureConv(db, u.id, fid, now);
        return ok({ ok: true, state: 1 });
      }
      if (!c) return ok({ ok: true });
      const p = pairOf(u.id, fid);
      await db.batch([
        db.prepare('DELETE FROM contacts WHERE a=? AND b=?').bind(c.a, c.b),
        db.prepare('DELETE FROM conversations WHERE pair=?').bind(p),
        db.prepare('DELETE FROM messages WHERE pair=?').bind(p),
        db.prepare('DELETE FROM deletions WHERE pair=?').bind(p)
      ]);
      return ok({ ok: true, removed: true });
    }
    if (action === 'timer') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const fid = String(b.uid || ''), tm = Number(b.timer);
      if (!uidOK(fid) || !timerOK(tm)) return fail('BAD_INPUT');
      const c = await contactOf(db, u.id, fid);
      if (!c || c.state !== 1) return fail('NO_FRIEND', 403);
      await db.prepare('UPDATE conversations SET timer=?,timer_by=?,updated_at=? WHERE pair=?').bind(tm, u.id, now, pairOf(u.id, fid)).run();
      return ok({ ok: true, timer: tm, timer_by: u.id });
    }

    // ---- 单聊消息 ----
    if (action === 'send') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const fid = String(b.uid || ''), body = String(b.body || '');
      // 服务端只看到不透明密文封套：kind / ttl 属于密文头，已由客户端 AES-GCM AAD 认证，不再作为明文元数据接收
      if (!uidOK(fid) || !body || body.length > MAX_BODY) return fail('BAD_INPUT');
      const c = await contactOf(db, u.id, fid);
      if (!c || c.state !== 1) return fail('NO_FRIEND', 403);
      const pair = pairOf(u.id, fid), id = rand(16);
      await db.batch([
        db.prepare('INSERT INTO messages(id,pair,sender,kind,body,created_at,expires_at,burn_at,read_at) VALUES (?,?,?,?,?,?,?,0,0)')
          .bind(id, pair, u.id, 'msg', body, now, now + MSG_TTL_MS),
        db.prepare('UPDATE conversations SET last_msg_at=? WHERE pair=?').bind(now, pair)
      ]);
      return ok({ ok: true, id: id, created_at: now, now: now });
    }
    if (action === 'poll') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      await cleanup(db, now);
      await db.prepare('UPDATE users SET last_seen=? WHERE id=?').bind(now, u.id).run();
      const since = Math.max(0, Math.floor(Number(b.since) || 0));
      const dsince = Math.max(0, Math.floor(Number(b.dsince) || 0));
      const cs = await db.prepare("SELECT c.*, CASE WHEN c.a=? THEN c.b ELSE c.a END AS fid, conv.timer, conv.timer_by, conv.last_msg_at, p.name, p.identity_pub FROM contacts c LEFT JOIN users p ON p.id=(CASE WHEN c.a=? THEN c.b ELSE c.a END) LEFT JOIN conversations conv ON conv.pair=(c.a||':'||c.b) WHERE c.a=? OR c.b=? ORDER BY COALESCE(conv.last_msg_at,c.updated_at) DESC")
        .bind(u.id, u.id, u.id, u.id).all();
      const contacts = (cs.results || []).map(function (r) {
        return { id: r.fid, name: r.name || r.fid, state: r.state, from_id: r.from_id, timer: Number(r.timer) || 0,
          timer_by: r.timer_by || '', last_msg_at: Number(r.last_msg_at) || 0, identity_pub: r.identity_pub || '' };
      });
      const ms = await db.prepare('SELECT seq,id,pair,sender,body,created_at,burn_at,read_at FROM messages WHERE (pair LIKE ? OR pair LIKE ?) AND seq>? ORDER BY seq ASC LIMIT 120')
        .bind(u.id + ':%', '%:' + u.id, since).all();
      const ds = await db.prepare('SELECT id,pair,msg_id,by,created_at FROM deletions WHERE (pair LIKE ? OR pair LIKE ?) AND id>? ORDER BY id ASC LIMIT 120')
        .bind(u.id + ':%', '%:' + u.id, dsince).all();
      let cursor = since, dcursor = dsince;
      const messages = (ms.results || []).map(function (m) {
        if (m.seq > cursor) cursor = m.seq;
        return { seq: m.seq, id: m.id, pair: m.pair, sender: m.sender, body: m.body,
          created_at: m.created_at, burn_at: Number(m.burn_at) || 0, read_at: Number(m.read_at) || 0 };
      });
      const deletions = (ds.results || []).map(function (d) {
        if (d.id > dcursor) dcursor = d.id;
        return { id: d.id, pair: d.pair, msg_id: d.msg_id, by: d.by, created_at: d.created_at };
      });
      return ok({ contacts: contacts, messages: messages, deletions: deletions, cursor: cursor, dcursor: dcursor, now: now });
    }
    if (action === 'read') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      // ids 上限 60：加上 5 个固定参数仍低于 D1 单次绑定 100 个的上限
      const ids = (Array.isArray(b.ids) ? b.ids.slice(0, 60) : [])
        .map(function (x) { return String(x); })
        .filter(function (x) { return /^[A-Fa-f0-9]{32}$/.test(x); });
      const ttl = Number(b.ttl) || 0;
      if (!timerOK(ttl) || !ids.length) return fail('BAD_INPUT');
      const burnAt = ttl > 0 ? now + ttl : 0;
      // 单条 IN 查询：原来逐条 await run()，80 条会打满 D1 免费版每次调用 50 个子请求的限额
      const holes = ids.map(function () { return '?'; }).join(',');
      await runBind(db, 'UPDATE messages SET read_at=?,burn_at=? WHERE sender<>? AND (pair LIKE ? OR pair LIKE ?) AND read_at=0 AND burn_at=0 AND id IN (' + holes + ')',
        [now, burnAt, u.id, u.id + ':%', '%:' + u.id].concat(ids));
      return ok({ ok: true, now: now, burn_at: burnAt });
    }
    if (action === 'delete') {
      const u = await userOf(db, b.token);
      if (!u) return fail('NO_AUTH', 401);
      const id = String(b.id || '');
      const m = await db.prepare('SELECT id,pair,sender FROM messages WHERE id=?').bind(id).first();
      if (!m) return ok({ ok: true });
      if (m.sender !== u.id || m.pair.split(':').indexOf(u.id) < 0) return fail('NOT_OWNER', 403);
      await db.batch([
        db.prepare('INSERT INTO deletions(pair,msg_id,by,created_at) VALUES (?,?,?,?)').bind(m.pair, id, u.id, now),
        db.prepare('DELETE FROM messages WHERE id=?').bind(id)
      ]);
      return ok({ ok: true, id: id });
    }

    // ---- 平台管理员模式（md5('410329')） ----
    if (action === 'admin') {
      const op = String(b.op || '');
      if (op === 'verify') {
        const lk = 'adminkey:' + cip;
        const key = String(b.key || '');
        const ahash = adminHash(context.env);
        // 兼容三种输入：明文口令、口令的 MD5 hex、以及 hex 本身
        const okKey = eq(key, ahash) || eq(md5(key), ahash);
        // 正确口令优先：即使此前误触限流也能立刻进入并解除锁定，避免"输入正确密码却进不去"
        if (okKey) {
          await clearLimit(db, lk);
          const atoken = rand(32), th = await sha256hex(atoken);
          await db.prepare('INSERT INTO admin_sessions(token,created_at,expires_at) VALUES (?,?,?)').bind(th, now, now + ADMIN_SESSION_MS).run();
          return ok({ atoken: atoken });
        }
        const lr = await db.prepare('SELECT ts,locked FROM limits WHERE k=?').bind(lk).first();
        const left = (lr && lr.locked) ? Math.max(0, Math.ceil((ADMIN_LOCK_MS - (Date.now() - lr.ts)) / 1000)) : 0;
        if (left > 0) return fail('RATE_LIMIT', 429, { retry_after: left });
        await lockHit(db, lk, MAX_ADMIN_FAIL, ADMIN_LOCK_MS);
        return fail('BAD_KEY', 401);
      }
      if (!await adminOf(db, b.atoken)) return fail('NO_ADMIN', 401);
      if (op === 'list') {
        const rs = await db.prepare('SELECT id,name,banned,created_at FROM users ORDER BY created_at DESC LIMIT 300').all();
        return ok({ users: rs.results });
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
            const info = await db.prepare('PRAGMA table_info(' + qi(tname) + ')').all();
            const rowsInfo = info.results || [];
            if (!rowsInfo.length) return fail('NO_TABLE', 404);
            const realNames = rowsInfo.map(function (x) { return String(x.name); });
            const cols = [];
            if (cfg) for (let i = 0; i < cfg.cols.length; i++) if (realNames.indexOf(cfg.cols[i]) >= 0) cols.push(cfg.cols[i]);
            for (let i = 0; i < realNames.length; i++) if (cols.indexOf(realNames[i]) < 0) cols.push(realNames[i]);
            let pk = cfg ? cfg.pk.filter(function (c) { return realNames.indexOf(c) >= 0; }) : [];
            if (!pk.length) pk = rowsInfo.filter(function (x) { return Number(x.pk) > 0; }).sort(function (a, c) { return Number(a.pk) - Number(c.pk); }).map(function (x) { return String(x.name); });
            let orderSql = '';
            if (cfg && cfg.order) {
              const op1 = cfg.order.split(/\s+/);
              if (op1[0] && realNames.indexOf(op1[0]) >= 0) orderSql = ' ORDER BY ' + qi(op1[0]) + (String(op1[1]).toUpperCase() === 'DESC' ? ' DESC' : ' ASC');
            }
            const lim = Math.max(1, Math.min(200, Math.floor(Number(b.limit) || 30)));
            const off = Math.max(0, Math.floor(Number(b.offset) || 0));
            const kw = String(b.kw || '').slice(0, 80).trim();
            let where = '', binds = [];
            if (kw) {
              // ESCAPE 转义 % _ \，否则用户输入通配符时搜索结果与预期不符
              const esc = kw.replace(/[\\%_]/g, function (c) { return '\\' + c; });
              where = ' WHERE ' + cols.map(function (c) { return 'CAST(' + qi(c) + ' AS TEXT) LIKE ? ESCAPE \'\\\''; }).join(' OR ');
              for (let i = 0; i < cols.length; i++) binds.push('%' + esc + '%');
            }
            const tail = where + orderSql + ' LIMIT ' + lim + ' OFFSET ' + off;
            const selCols = cols.map(function (c) { return qi(c); }).join(',');
            let rr = null, hasRid = true;
            try {
              rr = await allBind(db, 'SELECT _rowid_ AS __rid,' + selCols + ' FROM ' + qi(tname) + tail, binds);
            } catch (eRid) {
              hasRid = false;
              rr = await allBind(db, 'SELECT ' + selCols + ' FROM ' + qi(tname) + tail, binds);
            }
            if (!pk.length && hasRid) pk = ['__rid'];
            let cq = db.prepare('SELECT COUNT(*) AS n FROM ' + qi(tname) + where);
            if (binds.length) cq = cq.bind.apply(cq, binds);
            const cr = await cq.first();
            return ok({ name: tname, label: cfg ? cfg.label : tname, pk: pk, cols: cols, rows: rr.results || [],
              total: Number((cr && cr.n) || 0), limit: lim, offset: off, now: now });
          }
          if (op === 'db_delete') {
            const tname = String(b.table || '');
            if (!safeIdent(tname)) return fail('BAD_TABLE', 400);
            const keys = Array.isArray(b.keys) ? b.keys.slice(0, 50) : [];
            let done = 0, lastErr = '';
            const stmts = [];
            for (let i = 0; i < keys.length; i++) {
              try { if (await collectRowDelete(db, tname, keys[i] || {}, stmts)) done++; }
              catch (eD) { lastErr = String(eD && (eD.message || eD)).slice(0, 160); }
            }
            // 分批一次提交，避免逐条 run() 打满 D1 子请求限额
            for (let off = 0; off < stmts.length; off += 100) {
              try { await db.batch(stmts.slice(off, off + 100)); }
              catch (eB) { lastErr = String(eB && (eB.message || eB)).slice(0, 160); }
            }
            if (keys.length && !done) return fail('DB_DELETE_FAIL', 500, { detail: lastErr || 'DELETE_FAILED' });
            return ok({ ok: true, deleted: done, detail: lastErr || undefined });
          }
          if (op === 'db_clear') {
            const tname = String(b.table || '');
            if (tname === 'all') {
              const rawNames = await userTableNames(db);
              const allNames = rawNames.filter(function (nm) { return nm !== 'admin_sessions'; });
              for (let i = 0; i < allNames.length; i++) { try { await execClearTable(db, allNames[i]); } catch (eC) { } }
              for (let i = 0; i < allNames.length; i++) await softRun(db, 'DELETE FROM ' + qi(allNames[i]));
              schemaChecked = false;   // 下个请求重新探测一次，防止清库期间有表被外部 DROP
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
      const uid = String(b.uid || '');
      if (op === 'ban' || op === 'unban') {
        await db.prepare('UPDATE users SET banned=? WHERE id=?').bind(op === 'ban' ? 1 : 0, uid).run();
        if (op === 'ban') await softRun(db, 'DELETE FROM sessions WHERE uid=?', [uid]);
        return ok({ ok: true });
      }
      if (op === 'delete') {
        await execRowDelete(db, 'users', { id: uid });
        return ok({ ok: true });
      }
      return fail('UNKNOWN_OP', 404);
    }
    return fail('UNKNOWN_ACTION', 404);
  } catch (e) {
    const msg = String(e && (e.message || e)).slice(0, 200);
    try { console.error('chat.js error:', msg); } catch (e2) { }
    if (msg.indexOf('DDL_') === 0) return fail('DB_INIT_FAIL', 500, { stage: msg.split(':')[0] });
    // 数据库在 isolate 存活期间被清空 / DROP 表时，重置探测缓存并让客户端重试一次
    if (/no such table|has no column|no such index/i.test(msg)) {
      schemaChecked = false; schemaCheckedAt = 0;
      return fail('DB_SCHEMA_RETRY', 503);
    }
    return fail('DB_FAIL', 500);
  }
}
