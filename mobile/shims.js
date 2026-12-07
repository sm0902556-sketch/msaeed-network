// بدائل مكتبات Node علشان server.js يشتغل جوه تطبيق الموبايل
// كل حاجة محتاجة شبكة أو ملفات بتروح للتطبيق (Java) عن طريق window.MSN
'use strict';
const { EventEmitter } = require('events');
const { Buffer } = require('buffer');

/* ---------- نداءات التطبيق (async) ---------- */
const pending = new Map(); let seq = 0;
globalThis.__msnCb = (id, ok, data) => { const p = pending.get(id); if (!p) return; pending.delete(id); ok ? p.res(data) : p.rej(new Error(String(data || 'error'))); };
function nativeCall(fn, ...args) {
  return new Promise((res, rej) => { const id = 'c' + (++seq); pending.set(id, { res, rej }); try { MSN[fn](id, ...args); } catch (e) { pending.delete(id); rej(e); } });
}

/* ---------- fs ---------- */
const norm = p => String(p).replace(/\\/g, '/').replace(/\/+/g, '/');
const fs = {
  existsSync: p => MSN.fsExists(norm(p)),
  readFileSync: (p, enc) => { const t = MSN.fsRead(norm(p)); if (t == null) { const e = new Error('ENOENT ' + p); e.code = 'ENOENT'; throw e; } return enc ? t : Buffer.from(t, 'utf8'); },
  writeFileSync: (p, data) => { MSN.fsWrite(norm(p), Buffer.isBuffer(data) ? data.toString('utf8') : String(data)); },
  mkdirSync: () => {},
  renameSync: (a, b) => { MSN.fsRename(norm(a), norm(b)); },
  readdirSync: p => JSON.parse(MSN.fsList(norm(p)) || '[]'),
  statSync: p => ({ size: (MSN.fsRead(norm(p)) || '').length }),
  chmodSync: () => {}, unlinkSync: p => MSN.fsDelete(norm(p)),
};

/* ---------- crypto ---------- */
const shajs = require('sha.js');
const aes = require('browserify-aes');
const { syncScrypt } = require('scrypt-js');
const crypto = {
  randomBytes: n => { const b = new Uint8Array(n); globalThis.crypto.getRandomValues(b); return Buffer.from(b); },
  randomUUID: () => globalThis.crypto.randomUUID ? globalThis.crypto.randomUUID() : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 3 | 8)).toString(16); }),
  createHash: alg => shajs(alg),
  createCipheriv: (a, k, iv) => aes.createCipheriv(a, k, iv),
  createDecipheriv: (a, k, iv) => aes.createDecipheriv(a, k, iv),
  scryptSync: (pass, salt, len) => Buffer.from(syncScrypt(Buffer.from(String(pass)), Buffer.from(String(salt)), 16384, 8, 1, len)),
  timingSafeEqual: (a, b) => { if (a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i]; return x === 0; },
};

/* ---------- net (فحص البورت) ---------- */
const net = {
  connect({ host, port }) {
    const s = new EventEmitter(); let to = 900, done = false;
    s.setTimeout = (t) => { to = t; };
    s.destroy = () => { done = true; };
    setTimeout(() => nativeCall('tcpAsync', host, Number(port), to).then(() => { if (!done) s.emit('connect'); }, e => { if (!done) s.emit('error', e); }), 0);
    return s;
  },
};

/* ---------- ssh2 ---------- */
class Client extends EventEmitter {
  connect(o) { this.o = o; setTimeout(() => this.emit('ready'), 0); }
  exec(cmd, cb) {
    const st = new EventEmitter(); st.stderr = new EventEmitter(); st.close = () => {};
    cb(null, st);
    nativeCall('sshAsync', this.o.host, this.o.username, this.o.password || '', cmd, Number(this.o.readyTimeout || 8000) + 20000)
      .then(out => { st.emit('data', out); st.emit('close'); }, e => this.emit('error', e));
  }
  end() {}
}

/* ---------- fetch عن طريق التطبيق (من غير مشاكل CORS) ---------- */
async function nfetch(url, opts = {}) {
  const r = JSON.parse(await nativeCall('httpAsync', opts.method || 'GET', String(url), JSON.stringify(opts.headers || {}), opts.body == null ? '' : String(opts.body)));
  const text = r.body || '';
  return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => text, json: async () => JSON.parse(text), arrayBuffer: async () => Buffer.from(text).buffer };
}

/* ---------- express (من غير سيرفر: بنسجل الـ routes وبننادي عليها) ---------- */
const routes = [];
function express() {
  const app = { use() {}, listen() { return { on() {} }; } };
  for (const m of ['get', 'post', 'all']) app[m] = (path, ...h) => routes.push({ m: m.toUpperCase(), path, h });
  return app;
}
express.json = () => (q, r, n) => n(); express.static = () => (q, r, n) => n();
express.routes = routes;

module.exports = { fs, crypto, net, ssh2: { Client }, express, nfetch, Buffer, nativeCall };
