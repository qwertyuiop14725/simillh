/*!
 * NodeCrypt v5 · 加密核心 jm.js
 * ------------------------------------------------------------------
 * 纯密码学 / 编解码层：不含任何 DOM 与 UI 逻辑，可被任意 UI 复用。
 *   浏览器：window.JM
 *   Node/CI：module.exports
 *
 * 原语：ECDH(P-256) + ECDSA(P-256) + AES-GCM + HKDF
 * 身份：  mid = SHA256(jwkCanon(signPub)).hex.slice(0,32)
 * 会话：  SK = HKDF(ECDH(self,peer), salt=utf8(conv), info='nodecrypt/pair/v4:'+conv)
 * 消息：  mk = HKDF-Expand(SK, 'nodecrypt/msg/v4:'+canon(h), 32)
 *         AAD = SHA256(utf8(canon(h)))，h = {v,r,e,s,k,t,n}
 * ------------------------------------------------------------------
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.JM = api;
})(typeof globalThis !== 'undefined' ? globalThis : (typeof window !== 'undefined' ? window : this), function () {
  'use strict';

  var C = (typeof window !== 'undefined' && (window.crypto || window.msCrypto))
    || (typeof globalThis !== 'undefined' ? globalThis.crypto : null);
  var S = C && (C.subtle || C.webkitSubtle);
  var CH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  /* 注入的 ECDSA 私钥（CryptoKey），UI 层拿到后调用 setSignPriv 注入 */
  var _signPriv = null;

  /* ---------------- base64 / utf8 / hex ---------------- */
  function rnd(n) { var a = new Uint8Array(n); C.getRandomValues(a); return a; }
  function ci(c) { var p = CH.indexOf(c); return p < 0 ? 0 : p; }
  function b64(a) {
    var o = [], i, n;
    for (i = 0; i < a.length; i += 3) {
      n = (a[i] << 16) | ((a[i + 1] || 0) << 8) | (a[i + 2] || 0);
      o[o.length] = CH.charAt((n >> 18) & 63) + CH.charAt((n >> 12) & 63)
        + (i + 1 < a.length ? CH.charAt((n >> 6) & 63) : '=')
        + (i + 2 < a.length ? CH.charAt(n & 63) : '=');
    }
    return o.join('');
  }
  function b64u(a) { return b64(a).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function ub64(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var o = [], i, n;
    for (i = 0; i < s.length; i += 4) {
      n = (ci(s.charAt(i)) << 18) | (ci(s.charAt(i + 1)) << 12) | (ci(s.charAt(i + 2)) << 6) | ci(s.charAt(i + 3));
      o.push((n >> 16) & 255);
      if (s.charAt(i + 2) !== '=') o.push((n >> 8) & 255);
      if (s.charAt(i + 3) !== '=') o.push(n & 255);
    }
    return new Uint8Array(o);
  }
  function utf8(s) {
    var o = [], i = 0, c, c2, cp; s = String(s);
    for (; i < s.length; i++) {
      c = s.charCodeAt(i);
      if (c < 0x80) o.push(c);
      else if (c < 0x800) o.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
        c2 = s.charCodeAt(i + 1); cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00); i++;
        o.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      } else o.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(o);
  }
  function unutf8(a) {
    var s = '', i = 0, c, cp;
    while (i < a.length) {
      c = a[i++];
      if (c < 0x80) s += String.fromCharCode(c);
      else if (c < 0xe0) s += String.fromCharCode(((c & 31) << 6) | (a[i++] & 63));
      else if (c < 0xf0) s += String.fromCharCode(((c & 15) << 12) | ((a[i++] & 63) << 6) | (a[i++] & 63));
      else {
        cp = ((c & 7) << 18) | ((a[i++] & 63) << 12) | ((a[i++] & 63) << 6) | (a[i++] & 63);
        cp -= 0x10000; s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023));
      }
    }
    return s;
  }
  function cat(ps) {
    var n = 0, i, o, p = 0;
    for (i = 0; i < ps.length; i++) n += ps[i].length;
    o = new Uint8Array(n);
    for (i = 0; i < ps.length; i++) { o.set(ps[i], p); p += ps[i].length; }
    return o;
  }
  function hex(a) {
    var s = '', i;
    for (i = 0; i < a.length; i++) s += ('0' + a[i].toString(16)).slice(-2);
    return s;
  }
  function canon(h) { return JSON.stringify({ v: h.v, r: h.r, e: h.e, s: h.s, k: h.k, t: h.t, n: h.n }); }
  function jwkCanon(j) { return JSON.stringify({ crv: j.crv, kty: j.kty, x: j.x, y: j.y }); }

  /* ---------------- HKDF / SHA-256 ---------------- */
  function hmac(keyBytes, data) {
    return S.importKey('raw', keyBytes, { name: 'HMAC', hash: { name: 'SHA-256' } }, false, ['sign'])
      .then(function (k) { return S.sign('HMAC', k, data); })
      .then(function (x) { return new Uint8Array(x); });
  }
  function kdfExpand(prk, info, len) {
    var out = [], total = 0, t = new Uint8Array(0), i = 1;
    function step() {
      if (total >= len) return Promise.resolve(cat(out).slice(0, len));
      return hmac(prk, cat([t, info, new Uint8Array([i])])).then(function (x) {
        t = x; out.push(t); total += t.length; i++; return step();
      });
    }
    return step();
  }
  function hkdf(ikm, salt, info, len) { return hmac(salt, ikm).then(function (prk) { return kdfExpand(prk, info, len); }); }
  function sha256(a) { return S.digest('SHA-256', a).then(function (x) { return new Uint8Array(x); }); }
  function msgKeyOf(ek, h) {
    return kdfExpand(ek, utf8((h.k === 'image' ? 'nodecrypt/file/v4:' : 'nodecrypt/msg/v4:') + canon(h)), 32);
  }

  /* ---------------- 密钥 ---------------- */
  function genSign() {
    return S.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']).then(function (k) {
      return Promise.all([S.exportKey('jwk', k.publicKey), S.exportKey('jwk', k.privateKey)])
        .then(function (a) { return { pub: a[0], privJwk: a[1] }; });
    });
  }
  function genEcdh() {
    return S.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']).then(function (k) {
      return Promise.all([S.exportKey('jwk', k.publicKey), S.exportKey('jwk', k.privateKey)])
        .then(function (a) { return { pub: a[0], privJwk: a[1] }; });
    });
  }
  function deriveEcdh(priv, pubJwk) {
    return S.importKey('jwk', pubJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []).then(function (pub) {
      return S.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
    }).then(function (x) { return new Uint8Array(x); });
  }
  /* 导入本机身份密钥，并自动注入签名私钥 */
  function loadIdentityKeys(signPrivJwk, ecdhPrivJwk) {
    return Promise.all([
      S.importKey('jwk', signPrivJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']),
      S.importKey('jwk', ecdhPrivJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    ]).then(function (a) {
      _signPriv = a[0];
      return {
        signPriv: a[0], ecdhPriv: a[1],
        signPub: { crv: signPrivJwk.crv, kty: signPrivJwk.kty, x: signPrivJwk.x, y: signPrivJwk.y },
        ecdhPub: { crv: ecdhPrivJwk.crv, kty: ecdhPrivJwk.kty, x: ecdhPrivJwk.x, y: ecdhPrivJwk.y }
      };
    });
  }
  function setSignPriv(key) { _signPriv = key; }
  function midOf(pubJwk) {
    return sha256(utf8(jwkCanon(pubJwk))).then(function (x) { return hex(x).slice(0, 32); });
  }

  /* ---------------- 加解密 ---------------- */
  var PUB = {};
  function importPub(jwkStr) {
    if (PUB[jwkStr]) return Promise.resolve(PUB[jwkStr]);
    return S.importKey('jwk', JSON.parse(jwkStr), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
      .then(function (k) { PUB[jwkStr] = k; return k; });
  }
  function seal(key, plain, aad) {
    if (!_signPriv) return Promise.reject(new Error('NO_SIGNER'));
    var iv = rnd(12);
    return S.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt']).then(function (k) {
      return S.encrypt({ name: 'AES-GCM', iv: iv, additionalData: aad, tagLength: 128 }, k, plain);
    }).then(function (ctb) {
      var ct = new Uint8Array(ctb);
      return S.sign({ name: 'ECDSA', hash: { name: 'SHA-256' } }, _signPriv, cat([aad, iv, ct]))
        .then(function (sg) { return { iv: b64u(iv), c: b64u(ct), s: b64u(new Uint8Array(sg)) }; });
    });
  }
  function open(key, env, aad, signPubStr) {
    var iv = ub64(env.iv), ct = ub64(env.c), sg = ub64(env.s);
    return importPub(signPubStr).then(function (pub) {
      return S.verify({ name: 'ECDSA', hash: { name: 'SHA-256' } }, pub, sg, cat([aad, iv, ct]));
    }).then(function (good) {
      if (!good) throw new Error('SIG');
      return S.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
    }).then(function (k) {
      return S.decrypt({ name: 'AES-GCM', iv: iv, additionalData: aad, tagLength: 128 }, k, ct);
    }).then(function (p) { return new Uint8Array(p); });
  }
  /* 1v1 会话密钥：双方独立派生得到同一结果 */
  function pairKey(selfPriv, peerPub, conv) {
    return deriveEcdh(selfPriv, peerPub).then(function (bits) {
      return hkdf(bits, utf8(conv), utf8('nodecrypt/pair/v4:' + conv), 32);
    });
  }

  /* ---------------- 身份绑定签名 ---------------- */
  function bindAad(conv, mid, ecdhPubJwk) {
    return utf8('nodecrypt/bind/v4:' + conv + ':' + mid + ':' + jwkCanon(ecdhPubJwk));
  }
  function makeBind(conv, mid, ecdhPubJwk) {
    if (!_signPriv) return Promise.reject(new Error('NO_SIGNER'));
    return S.sign({ name: 'ECDSA', hash: { name: 'SHA-256' } }, _signPriv, bindAad(conv, mid, ecdhPubJwk))
      .then(function (s) { return b64u(new Uint8Array(s)); });
  }
  function verifyBind(conv, mid, signPubStr, ecdhPubStr, bindStr) {
    var p, d;
    try { p = JSON.parse(signPubStr); d = JSON.parse(ecdhPubStr); } catch (e) { return Promise.resolve(false); }
    return sha256(utf8(jwkCanon(p))).then(function (x) {
      if (hex(x).slice(0, 32) !== mid) return false;
      return importPub(signPubStr).then(function (pub) {
        return S.verify({ name: 'ECDSA', hash: { name: 'SHA-256' } }, pub, ub64(bindStr), bindAad(conv, mid, d));
      });
    });
  }

  return {
    version: 'jm-v5',
    hasCrypto: function () { return !!S; },
    /* 编解码 */
    b64: b64, b64u: b64u, ub64: ub64, utf8: utf8, unutf8: unutf8, cat: cat, hex: hex,
    canon: canon, jwkCanon: jwkCanon,
    /* 摘要与密钥派生 */
    sha256: sha256, hmac: hmac, hkdf: hkdf, kdfExpand: kdfExpand, msgKeyOf: msgKeyOf,
    /* 密钥 */
    genSign: genSign, genEcdh: genEcdh, deriveEcdh: deriveEcdh,
    loadIdentityKeys: loadIdentityKeys, setSignPriv: setSignPriv, midOf: midOf,
    /* 加解密 */
    importPub: importPub, seal: seal, open: open, pairKey: pairKey,
    /* 身份绑定 */
    bindAad: bindAad, makeBind: makeBind, verifyBind: verifyBind
  };
});
