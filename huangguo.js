const meta = {
  id: "huangguo",
  name: "黄果短剧",
  version: "1.0.0",
  description: "黄果短剧源（dx150-edge-v1 加密协议自包含实现），支持分类、搜索、详情与播放",
  author: "转换自 HGhubX hg.json",
  type: "video",
  icon: "",
  features: ["search", "categories", "cover"]
};

/**
 * 黄果短剧 CatPawOpen / CatVodOpen Spider (huangguo.js)
 * 适配 THLRedGuo（CatPawOpen / CatVodOpen）外部数据源规范：
 * 全局 spider 暴露，meta 置顶为字面量，文件名与 meta.id 一致，仅依赖宿主异步 fetch。
 * 来源：由 HGhubX 插件 hg.json（黄果短剧）转换而来。
 * 协议：dx150-edge-v1（ECDH P-256 + HKDF-SHA256 + AES-256-GCM，纯 JS 自包含）。
 */

const GLOBAL = (typeof globalThis !== "undefined") ? globalThis
  : (typeof global !== "undefined" ? global : (typeof self !== "undefined" ? self : {}));

// ===================== 基础编码 / 哈希 / 加密（纯 JS 自包含） =====================
const B64STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function b64encode(bytes, url) {
  const tab = url ? B64URL : B64STD;
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += tab[(n >> 18) & 63] + tab[(n >> 12) & 63];
    out += i + 1 < bytes.length ? tab[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? tab[n & 63] : "=";
  }
  return url ? out.replace(/=+$/, "") : out;
}
function b64decode(str) {
  if (!str) return new Uint8Array(0);
  const clean = String(str).replace(/[^A-Za-z0-9\-_+/]/g, "");
  const lookup = {};
  for (let i = 0; i < B64STD.length; i++) lookup[B64STD[i]] = i;
  lookup["-"] = 62; lookup["_"] = 63;
  const out = []; let bits = 0, acc = 0;
  for (const ch of clean) {
    const v = lookup[ch]; if (v === undefined) continue;
    acc = (acc << 6) | v; bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
  }
  return Uint8Array.from(out);
}
function utf8Encode(str) {
  const s = String(str); const bytes = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const c2 = s.charCodeAt(i + 1);
      if (c2 >= 0xdc00 && c2 <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00); i++; }
    }
    if (c < 0x80) bytes.push(c);
    else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(bytes);
}
function utf8Decode(bytes) {
  if (typeof TextDecoder !== "undefined") {
    try { return new TextDecoder("utf-8", { fatal: false }).decode(bytes); } catch (_) { /* fall through */ }
  }
  let out = "";
  for (let i = 0; i < bytes.length;) {
    const b = bytes[i++];
    if (b < 0x80) out += String.fromCharCode(b);
    else if (b < 0xe0) out += String.fromCharCode(((b & 31) << 6) | (bytes[i++] & 63));
    else if (b < 0xf0) out += String.fromCharCode(((b & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63));
    else {
      const cp = ((b & 7) << 18) | ((bytes[i++] & 63) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
      if (typeof String.fromCodePoint === "function" && cp <= 0x10ffff) out += String.fromCodePoint(cp);
    }
  }
  return out;
}
function concat(...arrs) {
  let n = 0; for (const a of arrs) n += a.length;
  const out = new Uint8Array(n); let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

const K256 = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);
function sha256(bytes) {
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const l = bytes.length, bitLen = l * 8, total = ((l + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(total); buf.set(bytes); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000)); dv.setUint32(total - 4, bitLen >>> 0);
  const w = new Uint32Array(64);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32), od = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) od.setUint32(i * 4, H[i]);
  return out;
}
function hmacSha256(key, msg) {
  const k = key.length > 64 ? sha256(key) : key;
  const block = new Uint8Array(64); block.set(k);
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) { ipad[i] = block[i] ^ 0x36; opad[i] = block[i] ^ 0x5c; }
  return sha256(concat(opad, sha256(concat(ipad, msg))));
}
function hkdfSha256(ikm, salt, info, len) {
  if (!salt || salt.length === 0) salt = new Uint8Array(32);
  const prk = hmacSha256(salt, ikm);
  let okm = new Uint8Array(0), t = new Uint8Array(0);
  for (let i = 1; okm.length < len; i++) {
    t = hmacSha256(prk, concat(t, info, Uint8Array.from([i])));
    okm = concat(okm, t);
  }
  return okm.slice(0, len);
}

function gf8mul(a, b) { let p = 0; for (let i = 0; i < 8; i++) { if (b & 1) p ^= a; const hi = a & 0x80; a = (a << 1) & 0xff; if (hi) a ^= 0x1b; b >>= 1; } return p & 0xff; }
function gf8pow(a, e) { let r = 1; while (e) { if (e & 1) r = gf8mul(r, a); a = gf8mul(a, a); e >>= 1; } return r; }
const SBOX = (() => {
  const s = new Uint8Array(256);
  const rotl = (v, n) => ((v << n) | (v >> (8 - n))) & 0xff;
  for (let i = 0; i < 256; i++) {
    const inv = i ? gf8pow(i, 254) : 0;
    s[i] = (inv ^ rotl(inv, 1) ^ rotl(inv, 2) ^ rotl(inv, 3) ^ rotl(inv, 4) ^ 0x63) & 0xff;
  }
  return s;
})();
const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
function aesExpandKey(key) {
  const Nk = 8, Nr = 14, w = new Uint8Array(16 * (Nr + 1)); w.set(key);
  let rc = 0;
  for (let i = Nk; i < 4 * (Nr + 1); i++) {
    const t = w.slice((i - 1) * 4, (i - 1) * 4 + 4);
    if (i % Nk === 0) {
      const t0 = t[0];
      t[0] = SBOX[t[1]] ^ RCON[rc++]; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[t0];
    } else if (i % Nk === 4) {
      for (let k = 0; k < 4; k++) t[k] = SBOX[t[k]];
    }
    for (let k = 0; k < 4; k++) w[i * 4 + k] = w[(i - Nk) * 4 + k] ^ t[k];
  }
  return w;
}
function xtime(v) { return ((v << 1) ^ ((v & 0x80) ? 0x1b : 0)) & 0xff; }
function aesEncryptBlock(block, w) {
  const s = Uint8Array.from(block);
  const add = (off) => { for (let i = 0; i < 16; i++) s[i] ^= w[off + i]; };
  const sub = () => { for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]]; };
  const shift = () => { const t = s.slice(); for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) & 3)]; };
  const mix = () => {
    for (let c = 0; c < 4; c++) {
      const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
      const b0 = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
      const b1 = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
      const b2 = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
      const b3 = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
      s[4 * c] = b0; s[4 * c + 1] = b1; s[4 * c + 2] = b2; s[4 * c + 3] = b3;
    }
  };
  add(0);
  for (let r = 1; r <= 13; r++) { sub(); shift(); mix(); add(r * 16); }
  sub(); shift(); add(14 * 16);
  return s;
}
function gf128mul(X, Y) {
  let Z = 0n, V = X;
  const R = 0xE1000000000000000000000000000000n;
  for (let i = 0; i < 128; i++) {
    if ((Y >> BigInt(127 - i)) & 1n) Z ^= V;
    const lsb = V & 1n; V >>= 1n; if (lsb) V ^= R;
  }
  return Z;
}
function bytesToBigIntBE(b) { let r = 0n; for (const x of b) r = (r << 8n) | BigInt(x); return r; }
function bigIntToBytesBE(v, len) { const o = new Uint8Array(len); for (let i = len - 1; i >= 0; i--) { o[i] = Number(v & 0xffn); v >>= 8n; } return o; }
function ghash(H, data) {
  let X = 0n;
  for (let i = 0; i < data.length; i += 16) X = gf128mul(X ^ bytesToBigIntBE(data.subarray(i, i + 16)), H);
  return X;
}
function gcmLenBlock(aadLen, ctLen) {
  const b = new Uint8Array(16), v = new DataView(b.buffer);
  v.setUint32(0, Math.floor(aadLen * 8 / 0x100000000)); v.setUint32(4, (aadLen * 8) >>> 0);
  v.setUint32(8, Math.floor(ctLen * 8 / 0x100000000)); v.setUint32(12, (ctLen * 8) >>> 0);
  return b;
}
function gcmPad(n) { return (16 - (n % 16)) % 16; }
function gcmInc32(counter) { for (let i = 15; i >= 12; i--) { const v = (counter[i] + 1) & 0xff; counter[i] = v; if (v !== 0) break; } }
function aesGcmEncrypt(key, nonce, plaintext, aad) {
  const w = aesExpandKey(key);
  const H = bytesToBigIntBE(aesEncryptBlock(new Uint8Array(16), w));
  const J0 = new Uint8Array(16); J0.set(nonce); J0[15] = 1;
  const ct = new Uint8Array(plaintext.length), counter = Uint8Array.from(J0);
  for (let off = 0; off < plaintext.length; off += 16) {
    gcmInc32(counter);
    const ks = aesEncryptBlock(counter, w);
    for (let i = 0; i < 16 && off + i < plaintext.length; i++) ct[off + i] = plaintext[off + i] ^ ks[i];
  }
  const gd = concat(aad, new Uint8Array(gcmPad(aad.length)), ct, new Uint8Array(gcmPad(ct.length)), gcmLenBlock(aad.length, ct.length));
  const S = ghash(H, gd);
  const tag = bigIntToBytesBE(S ^ bytesToBigIntBE(aesEncryptBlock(J0, w)), 16);
  return concat(ct, tag);
}
function aesGcmDecrypt(key, nonce, ciphertextAndTag, aad) {
  const tag = ciphertextAndTag.slice(ciphertextAndTag.length - 16);
  const ct = ciphertextAndTag.slice(0, ciphertextAndTag.length - 16);
  const w = aesExpandKey(key);
  const H = bytesToBigIntBE(aesEncryptBlock(new Uint8Array(16), w));
  const J0 = new Uint8Array(16); J0.set(nonce); J0[15] = 1;
  const counter = Uint8Array.from(J0), pt = new Uint8Array(ct.length);
  for (let off = 0; off < ct.length; off += 16) {
    gcmInc32(counter);
    const ks = aesEncryptBlock(counter, w);
    for (let i = 0; i < 16 && off + i < ct.length; i++) pt[off + i] = ct[off + i] ^ ks[i];
  }
  const gd = concat(aad, new Uint8Array(gcmPad(aad.length)), ct, new Uint8Array(gcmPad(ct.length)), gcmLenBlock(aad.length, ct.length));
  const S = ghash(H, gd);
  const expTag = bigIntToBytesBE(S ^ bytesToBigIntBE(aesEncryptBlock(J0, w)), 16);
  let ok = true; for (let i = 0; i < 16; i++) if (expTag[i] !== tag[i]) ok = false;
  if (!ok) throw new Error("GCM 认证失败");
  return pt;
}

const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function pmod(v, m) { const r = v % m; return r < 0n ? r + m : r; }
function pmodInv(a, m) {
  let oldR = pmod(a, m), r = m, oldS = 1n, s = 0n;
  while (r !== 0n) { const q = oldR / r; const tr = oldR - q * r; oldR = r; r = tr; const ts = oldS - q * s; oldS = s; s = ts; }
  return pmod(oldS, m);
}
function pAdd(p1, p2) {
  if (!p1) return p2; if (!p2) return p1;
  const x1 = p1[0], y1 = p1[1], x2 = p2[0], y2 = p2[1];
  if (x1 === x2 && pmod(y1 + y2, P256_P) === 0n) return null;
  let l;
  if (x1 === x2 && y1 === y2) l = pmod((3n * x1 * x1 + P256_A) * pmodInv(2n * y1, P256_P), P256_P);
  else l = pmod((y2 - y1) * pmodInv(x2 - x1, P256_P), P256_P);
  const x3 = pmod(l * l - x1 - x2, P256_P);
  const y3 = pmod(l * (x1 - x3) - y1, P256_P);
  return [x3, y3];
}
function pMul(k, pt) {
  let result = null, addend = pt, kk = k;
  while (kk > 0n) { if (kk & 1n) result = pAdd(result, addend); addend = pAdd(addend, addend); kk >>= 1n; }
  return result;
}
function randomBytes(n) {
  const b = new Uint8Array(n);
  if (GLOBAL.crypto && GLOBAL.crypto.getRandomValues) GLOBAL.crypto.getRandomValues(b);
  else for (let i = 0; i < n; i++) b[i] = Math.floor(Math.random() * 256);
  return b;
}
function p256Generate() {
  let d;
  do { d = bytesToBigIntBE(randomBytes(32)); } while (d <= 0n || d >= P256_N);
  const pub = pMul(d, [P256_GX, P256_GY]);
  const raw = concat(Uint8Array.from([0x04]), bigIntToBytesBE(pub[0], 32), bigIntToBytesBE(pub[1], 32));
  return { d, pubRaw: raw, publicKeyB64Url: b64encode(raw, true) };
}
function p256Ecdh(privateD, peerRaw) {
  if (peerRaw.length !== 65 || peerRaw[0] !== 0x04) throw new Error("peer_pub 格式无效");
  const px = bytesToBigIntBE(peerRaw.subarray(1, 33)), py = bytesToBigIntBE(peerRaw.subarray(33, 65));
  const shared = pMul(privateD, [px, py]);
  if (!shared) throw new Error("ECDH 共享点为无穷远");
  return bigIntToBytesBE(shared[0], 32);
}

// ===================== 协议层 =====================
const PROTOCOL = "dx150-edge-v1";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
// 黄果封面图 AES-128-CBC 解密参数（来自 hg.json media.imageDecrypt，按 UTF-8 编码为 16 字节）
const COVER_KEY = "f5d965df75336270";
const COVER_IV = "97b60394abc2fbe1";

// 默认线路：优先国内直连（无需科学上网），再尝试海外主站。
// 线路会轮换；init 时也会从发布页自动发现新线路。
// 2026-12 更新：旧域名 hdylxmbk.cc / dfyywnzli.cc 已全部失效，换为 iddprxiou.cc 专线。
const DEFAULT_ORIGINS = [
  "https://hm75.iddprxiou.cc",
  "https://zpgoh3.iddprxiou.cc",
  "https://huangguoai.com",
  "https://huangguoai.ai"
];

const STATE = GLOBAL.__huangguoState = GLOBAL.__huangguoState || {
  origin: null,
  candidates: null,
  sessions: new Map()
};

function nowSec() { return Math.floor(Date.now() / 1000); }
function nonceBytes(seq) {
  const b = new Uint8Array(12);
  b[8] = (seq >>> 24) & 255; b[9] = (seq >>> 16) & 255; b[10] = (seq >>> 8) & 255; b[11] = seq & 255;
  return b;
}
function sortQuery(pathWithQuery) {
  const idx = pathWithQuery.indexOf("?");
  if (idx < 0) return pathWithQuery;
  const path = pathWithQuery.slice(0, idx), q = pathWithQuery.slice(idx + 1);
  if (!q) return path;
  const pairs = q.split("&").filter(Boolean).map((p) => {
    const eq = p.indexOf("=");
    return eq < 0 ? [p, ""] : [p.slice(0, eq), p.slice(eq + 1)];
  });
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return path + "?" + pairs.map(([k, v]) => (v ? k + "=" + v : k)).join("&");
}
async function httpRequest(url, opts) {
  opts = opts || {};
  if (GLOBAL.__hongguoCancelled) {
    const e = new Error("CANCELLED"); e.code = "CANCELLED"; throw e;
  }
  const method = (opts.method || "GET").toUpperCase();
  const init = {
    method: method,
    headers: opts.headers || {},
    timeoutMs: opts.timeoutMs || 10000
  };
  if (opts.body !== undefined && opts.body !== null && method !== "GET" && method !== "HEAD") init.body = opts.body;
  if (opts.redirect) init.redirect = opts.redirect;
  const resp = await fetch(url, init);
  let text = "";
  try {
    if (typeof resp.text === "function") text = await resp.text();
    else text = (resp.body === undefined || resp.body === null) ? "" : String(resp.body);
  } catch (_) { text = ""; }
  const status = (typeof resp.status === "number") ? resp.status : 0;
  return { status: status, ok: status >= 200 && status < 300, text: text };
}
function postJSON(url, bodyObj, timeoutMs) {
  return httpRequest(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json",
      "Referer": originOf() + "/",
      "User-Agent": UA
    },
    body: JSON.stringify(bodyObj),
    timeoutMs: timeoutMs || 10000
  });
}
function originOf() { return STATE.origin || DEFAULT_ORIGINS[0]; }

// 从黄果发布页自动发现镜像线路（尽力而为，失败忽略）
async function discoverOrigins() {
  const excluded = ["gitlab.com","github.com","githubusercontent.com","t.me","x.com","twitter.com","jsdelivr.net","youtube.com","youtu.be","schema.org","w3.org","gravatar.com","pages.dev","huangguoai.com","huangguoai.ai"];
  const out = [];
  const sources = [
    "https://gitlab.com/huangguotv/huangguotv/-/raw/main/README.md",
    "https://huangguo88.pages.dev/"
  ];
  for (const src of sources) {
    try {
      const r = await httpRequest(src, { method: "GET", headers: { "User-Agent": UA }, timeoutMs: 6000 });
      if (!r.ok || !r.text) continue;
      const m = r.text.match(/https:\/\/[^\s)\]"'<>`|]+/gi) || [];
      for (let raw of m) {
        raw = raw.replace(/[,;.]+$/, "");
        const mm = raw.match(/^https:\/\/([a-z0-9.-]+\.[a-z]{2,})(:[0-9]+)?\/?$/i);
        if (!mm) continue;
        const host = mm[1].toLowerCase();
        if (excluded.some((e) => host === e || host.endsWith("." + e))) continue;
        const origin = "https://" + host + (mm[2] || "");
        if (DEFAULT_ORIGINS.includes(origin) || out.includes(origin)) continue;
        out.push(origin);
        if (out.length >= 15) break;
      }
    } catch (_) { /* ignore */ }
  }
  return out;
}

function sessKey(origin, scope) { return origin + "|" + scope; }
async function handshake(origin, scope) {
  const kp = p256Generate();
  const hs = await postJSON(origin + "/api/" + scope + "/request", { v: 1, type: "hello", client_pub: kp.publicKeyB64Url }, 10000);
  if (!hs.ok) throw new Error("握手 HTTP " + hs.status);
  let h; try { h = JSON.parse(hs.text); } catch (_) { throw new Error("握手响应非 JSON"); }
  if (!h || h.v !== 1 || h.type !== "hello" || !h.server_pub || !h.salt) throw new Error("握手响应格式无效");
  const peerRaw = b64decode(h.server_pub), salt = b64decode(h.salt);
  const info = PROTOCOL + "\n" + scope + "\n" + h.site + "\n" + h.kid + "\n" + h.sid;
  const shared = p256Ecdh(kp.d, peerRaw);
  const localNow = nowSec();
  const s = {
    origin, scope, info, kid: h.kid, sid: h.sid, seq: 0,
    clockOffset: h.server_time - localNow,
    expiresAt: localNow + Math.max(30, (h.expires_at - h.server_time) || 600),
    reqKey: hkdfSha256(shared, salt, utf8Encode(info + "\nreq"), 32),
    resKey: hkdfSha256(shared, salt, utf8Encode(info + "\nres"), 32)
  };
  STATE.sessions.set(sessKey(origin, scope), s);
  return s;
}
async function getSession(origin, scope, force) {
  const k = sessKey(origin, scope);
  const cur = STATE.sessions.get(k);
  if (cur && !force && cur.expiresAt > nowSec() + 8 && cur.seq < 16000) return cur;
  return handshake(origin, scope);
}

async function ensureOrigin() {
  if (STATE.origin) return STATE.origin;
  const candidates = (STATE.candidates && STATE.candidates.length) ? STATE.candidates : DEFAULT_ORIGINS.slice();
  let lastErr = null;
  for (const o of candidates) {
    try { await handshake(o, "public"); STATE.origin = o; return o; }
    catch (e) { lastErr = e; }
  }
  // 自动发现后再试一轮
  try {
    const more = await discoverOrigins();
    if (more.length) {
      STATE.candidates = candidates.concat(more);
      for (const o of more) {
        try { await handshake(o, "public"); STATE.origin = o; return o; } catch (e) { lastErr = e; }
      }
    }
  } catch (_) { /* ignore */ }
  throw new Error("黄果线路不可用：" + (lastErr && lastErr.message ? lastErr.message : "未知错误"));
}

async function doCall(origin, scope, sess, method, path, bodyObj) {
  const finalPath = scope === "public" ? sortQuery(path) : path;
  const hasBody = bodyObj !== undefined && bodyObj !== null;
  const envelope = {
    method,
    path: finalPath,
    body: hasBody ? b64encode(utf8Encode(JSON.stringify(bodyObj))) : "",
    content_type: hasBody ? "application/json" : ""
  };
  const packet = { request: envelope };
  sess.seq += 1;
  const seq = sess.seq, ts = nowSec() + sess.clockOffset, nonce = nonceBytes(seq);
  const ciphertext = b64encode(
    aesGcmEncrypt(sess.reqKey, nonce, utf8Encode(JSON.stringify(packet)), utf8Encode(sess.info + "\nreq\n" + seq + "\n" + ts)),
    true
  );
  const resp = await postJSON(origin + "/api/" + scope + "/request", {
    v: 1, type: "call", kid: sess.kid, sid: sess.sid, seq, ts, ciphertext
  }, 10000);
  if (resp.status === 401) { const e = new Error("401"); e.auth = true; throw e; }
  if (!resp.ok) {
    let ej = null; try { ej = JSON.parse(resp.text); } catch (_) { /* ignore */ }
    throw new Error("HTTP " + resp.status + (ej && ej.error ? "：" + ej.error : ""));
  }
  let re; try { re = JSON.parse(resp.text); } catch (_) { throw new Error("响应非 JSON"); }
  if (re.error) throw new Error("错误：" + re.error);
  if (re.v !== 1 || re.type !== "result" || re.sid !== sess.sid || re.kid !== sess.kid || re.seq !== seq) {
    throw new Error("加密响应不匹配");
  }
  const pt = utf8Decode(aesGcmDecrypt(sess.resKey, nonce, b64decode(re.ciphertext), utf8Encode(sess.info + "\nres\n" + seq + "\n" + ts)));
  const inner = JSON.parse(pt);
  const bodyText = inner.body ? utf8Decode(b64decode(inner.body)) : "";
  if (inner.status === 401 || inner.status === 403) { const e = new Error(String(inner.status)); e.auth = true; throw e; }
  if (inner.status < 200 || inner.status >= 300) {
    let m = null; try { m = JSON.parse(bodyText || "{}"); } catch (_) { /* ignore */ }
    throw new Error("API " + inner.status + (m && (m.msg || m.message) ? "：" + (m.msg || m.message) : ""));
  }
  const body = bodyText ? JSON.parse(bodyText) : null;
  if (body && body.status === 1) return ("data" in body) ? body.data : null;
  return body;
}

async function apiCall(scope, method, path, bodyObj) {
  let lastErr = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    let origin = null;
    try {
      origin = await ensureOrigin();
      const sess = await getSession(origin, scope, attempt > 0);
      return await doCall(origin, scope, sess, method, path, bodyObj);
    } catch (e) {
      lastErr = e;
      if (origin) STATE.sessions.delete(sessKey(origin, scope));
      // 线路本身不可用时，重选线路
      if (!origin || /网络超时|ECONN|ENOTFOUND|DNS|socket/i.test(String(e && e.message))) STATE.origin = null;
    }
  }
  throw lastErr || new Error("请求失败");
}

// ===================== 数据映射 =====================
function num(v, d) { const n = Number(v); return Number.isFinite(n) ? n : (d || 0); }
function str(v) { return (v === null || v === undefined) ? "" : String(v); }

function normalizeCard(it) {
  if (!it || typeof it !== "object") return null;
  const id = it.id !== undefined ? it.id : (it.video_id !== undefined ? it.video_id : it.post_id);
  if (id === undefined || id === null) return null;
  const title = str(it.title || it.name);
  let remarks = "";
  const epCount = num(it.episode_count || it.total_episodes);
  if (it.is_finished) remarks = "已完结";
  else if (epCount > 0) remarks = "共" + epCount + "集";
  const tags = Array.isArray(it.tags) ? it.tags.map(str).filter(Boolean) : [];
  return {
    vod_id: str(id),
    vod_name: title,
    vod_pic: str(it.cover || it.poster || it.preview_url),
    vod_content: str(it.description),
    vod_remarks: remarks,
    vod_score: it.score !== undefined ? str(it.score) : "",
    vod_tag: tags.join(","),
    vod_year: str(it.year || "")
  };
}

function mapList(data, page, size) {
  const items = (data && Array.isArray(data.items)) ? data.items : [];
  const pg = (data && (data.pagination || data.meta)) || {};
  const list = items.map(normalizeCard).filter(Boolean);
  const pageNo = num(pg.page, page) || page;
  const pagecount = num(pg.pages || pg.total_pages || pg.page_count || pg.last_page, 1) || 1;
  const total = num(pg.total, list.length) || list.length;
  const hasMore = (pg.pages !== undefined || pg.total_pages !== undefined || pg.page_count !== undefined)
    ? pageNo < pagecount
    : (list.length >= size);
  return {
    page: pageNo,
    pagecount: pagecount,
    hasMore: hasMore,
    limit: num(pg.size, size) || size,
    total: total,
    list: list
  };
}

function parseCatArgs(a, b, c) {
  if (a && typeof a === "object") {
    return { tid: a.id !== undefined ? a.id : (a.tid !== undefined ? a.tid : a.type_id), page: num(a.page || a.pg, 1) };
  }
  return { tid: a, page: num(b, 1) || 1 };
}

// ===================== 对宿主暴露的接口 =====================
async function init(ext) {
  try {
    if (ext) {
      const b = (typeof ext === "string") ? ext : (ext.baseUrl || ext.url);
      if (b && /^https?:\/\//i.test(String(b))) {
        const norm = String(b).replace(/\/+$/, "");
        if (!DEFAULT_ORIGINS.includes(norm)) DEFAULT_ORIGINS.unshift(norm);
        STATE.origin = norm;
        STATE.candidates = null;
      }
    }
    await ensureOrigin().catch(() => null);
  } catch (_) { /* init 失败不阻断 */ }
  return true;
}

async function home() {
  return {
    class: [
      { type_id: "newest", type_name: "最近上新" },
      { type_id: "hot", type_name: "热门推荐" },
      { type_id: "ai-duanju", type_name: "短剧" },
      { type_id: "ai-manju", type_name: "漫剧" },
      { type_id: "original", type_name: "原创" }
    ]
  };
}

async function category(a, b) {
  const parsed = parseCatArgs(a, b);
  const tid = str(parsed.tid).trim();
  const page = Math.max(1, num(parsed.page, 1));
  const size = 20;
  let path;
  if (tid === "" || tid === "all" || tid === "全部") path = "/api/videos?page=" + page + "&size=" + size;
  else if (tid === "newest") path = "/api/videos?page=" + page + "&size=" + size + "&sort=new";
  else if (tid === "hot" || tid === "recommend") path = "/api/videos?page=" + page + "&size=" + size + "&sort=hot";
  else if (tid === "ai-duanju" || tid === "ai-manju") path = "/api/videos/category/" + encodeURIComponent(tid) + "?page=" + page + "&size=" + size;
  else if (tid === "original") path = "/api/videos?is_original=1&page=" + page + "&size=" + size + "&sort=new";
  else path = "/api/videos/category/" + encodeURIComponent(tid) + "?page=" + page + "&size=" + size;
  const data = await apiCall("public", "GET", path, null);
  return mapList(data, page, size);
}

async function search(a, b, c) {
  let wd = "", page = 1;
  if (a && typeof a === "object") { wd = str(a.wd || a.word || a.key || a.k); page = num(a.page || a.pg, 1) || 1; }
  else { wd = str(a); page = num(c, 1) || 1; }
  if (!wd.trim()) return { page: 1, pagecount: 1, hasMore: false, limit: 20, total: 0, list: [] };
  const size = 20;
  const data = await apiCall("dynamic", "GET", "/api/search?q=" + encodeURIComponent(wd.trim()) + "&page=" + page + "&size=" + size, null);
  return mapList(data, page, size);
}

async function detail(id) {
  let vid = str(id).trim().replace(/^huangguo:/, "");
  if (vid.includes("$")) vid = vid.split("$").pop();
  if (!vid) return { list: [] };
  const d = await apiCall("dynamic", "GET", "/api/videos/" + encodeURIComponent(vid), null);
  if (!d || typeof d !== "object") return { list: [] };
  const realId = str(d.id || vid);
  const eps = Array.isArray(d.episodes) ? d.episodes.slice() : [];
  eps.sort((x, y) => num(x.ep_num) - num(y.ep_num));
  let playUrl = "";
  if (eps.length) {
    playUrl = eps.map((e) => "第" + num(e.ep_num) + "集$" + realId + "_" + num(e.ep_num)).join("#");
  } else if (d.video_url || d.video_url_hevc) {
    playUrl = "正片$" + realId + "_1";
  }
  const epCount = eps.length || num(d.episode_count || d.total_episodes);
  let remarks;
  if (d.is_finished) remarks = epCount > 0 ? ("全" + epCount + "集") : "已完结";
  else if (epCount > 0) remarks = "更新至" + epCount + "集";
  else remarks = "";
  const actors = Array.isArray(d.actors) ? d.actors.map((a) => str(a && (a.name || a.nickname) || a)).filter(Boolean) : [];
  const tags = Array.isArray(d.tags) ? d.tags.map(str).filter(Boolean) : [];
  const vod = {
    vod_id: realId,
    vod_name: str(d.title),
    vod_pic: str(d.cover || d.preview_url),
    vod_content: str(d.description),
    vod_remarks: remarks,
    vod_episodes: epCount,
    vod_score: d.score !== undefined ? str(d.score) : "",
    vod_year: str(d.year || ""),
    vod_actor: actors.join(","),
    vod_tag: tags.join(","),
    vod_play_from: "黄果",
    vod_play_url: playUrl
  };
  return { list: [vod] };
}

function normalizeCoverUrl(u) {
  let s = str(u).trim();
  if (!s) return "";
  if (/^\/\//.test(s)) s = "https:" + s;
  else if (/^\//.test(s)) s = originOf() + s;
  return s;
}

// 封面钩子：黄果封面为 AES-128-CBC 加密图，优先交给宿主 cryptoHost 解密为 data URL
async function cover(url) {
  const target = normalizeCoverUrl(url);
  if (!target) return null;
  if (/^data:/i.test(target)) return target;
  try {
    const resp = await fetch(target, {
      method: "GET",
      headers: { "User-Agent": UA, "Referer": originOf() + "/" },
      timeoutMs: 10000,
      responseType: "base64"
    });
    if (!resp || resp.status < 200 || resp.status >= 300) return target;
    let b64 = "";
    if (resp.bodyBase64 !== undefined && resp.bodyBase64 !== null) b64 = String(resp.bodyBase64);
    else if (typeof resp.base64 === "function") b64 = String(await resp.base64());
    if (!b64) return target;
    const host = GLOBAL.cryptoHost;
    if (host && typeof host.decryptAesCbc === "function") {
      try {
        const dec = await host.decryptAesCbc({
          input: b64,
          key: COVER_KEY,
          iv: COVER_IV,
          keyEncoding: "utf8",
          ivEncoding: "utf8",
          passthroughPlainImage: true,
          unwrapAsciiEncoding: true,
          output: "base64"
        });
        if (dec && dec.data) {
          const mime = dec.mimeType || "image/jpeg";
          return "data:" + mime + ";base64," + String(dec.data);
        }
      } catch (_) { /* 回退为原图地址 */ }
    }
    return target;
  } catch (_) {
    return target;
  }
}

function extractStream(pb) {
  if (!pb || typeof pb !== "object") return "";
  const s = pb.streams;
  if (s && typeof s === "object") {
    if (typeof s.main === "string" && s.main) return s.main;
    if (typeof s.hevc === "string" && s.hevc) return s.hevc;
    if (typeof s.preview === "string" && s.preview) return s.preview;
  }
  if (typeof pb.video_url === "string" && pb.video_url) return pb.video_url;
  if (typeof pb.video_url_hevc === "string" && pb.video_url_hevc) return pb.video_url_hevc;
  return "";
}

async function play(flag, id, flags) {
  let raw = str(id).trim();
  if (raw.includes("$")) raw = raw.split("$").pop();
  raw = raw.replace(/^huangguo:/, "");
  let opts = {};
  if (Array.isArray(flags)) {
    for (const o of flags) {
      if (o && typeof o === "object") {
        for (const k in o) { if (Object.prototype.hasOwnProperty.call(o, k)) opts[k] = o[k]; }
      }
    }
  }
  let vid = "", ep = 1;
  const m = raw.match(/^(.+)_(\d+)$/);
  if (m) { vid = m[1]; ep = parseInt(m[2], 10) || 1; }
  else if (/^\d+$/.test(raw)) { vid = raw; ep = 1; }
  else { vid = raw; ep = num(opts.ep, 1) || 1; }
  if (!vid && opts.seriesId) vid = str(opts.seriesId);
  if (vid.indexOf("_") >= 0) {
    const parts = vid.split("_");
    const tail = parseInt(parts.pop(), 10);
    if (tail > 0) ep = tail;
    vid = parts.join("_");
  }
  if (!vid) return { parse: 0, url: "", header: {}, error: "MISSING_EPISODE" };

  let url = "";
  // 首选 POST 播放接口（返回 streams.main）
  try {
    const pb = await apiCall("playback", "POST", "/api/videos/" + encodeURIComponent(vid) + "/episodes/" + ep + "/playback", {});
    url = extractStream(pb);
  } catch (_) { /* fallback */ }
  // 回退 GET /play
  if (!url) {
    try {
      const pb2 = await apiCall("playback", "GET", "/api/videos/" + encodeURIComponent(vid) + "/play?ep=" + ep + "&page_texts=0", null);
      url = extractStream(pb2) || str(pb2 && (pb2.video_url || pb2.video_url_hevc));
    } catch (_) { /* fallback */ }
  }
  // 再回退详情里的直链
  if (!url) {
    try {
      const d = await apiCall("dynamic", "GET", "/api/videos/" + encodeURIComponent(vid), null);
      url = str(d && (d.video_url || d.video_url_hevc));
    } catch (_) { /* ignore */ }
  }
  const header = { "User-Agent": UA, "Referer": originOf() + "/" };
  if (!url) return { parse: 0, url: "", header: header, error: "NO_STREAM_URL" };
  return { parse: 0, url: url, header: header };
}

async function recommendations(categoryId, page) {
  return await category(categoryId || "hot", page || 1);
}

var spider = {
  meta: meta,
  init: init,
  home: home,
  category: category,
  search: search,
  detail: detail,
  play: play,
  cover: cover,
  recommendations: recommendations
};

if (typeof module !== "undefined" && module.exports) {
  module.exports = spider;
}
