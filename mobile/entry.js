// محرك M saeed Network جوه تطبيق الموبايل — نفس server.js بالظبط
'use strict';
const S = require('./shims');
globalThis.Buffer = globalThis.Buffer || S.Buffer;
globalThis.process = globalThis.process || { env: {}, platform: 'android', arch: 'arm64', on() {}, exit() {}, nextTick: f => setTimeout(f, 0) };
process.env = Object.assign(process.env || {}, { NO_UPDATE: '1' });
try { Object.defineProperty(process, 'platform', { value: 'android', configurable: true }); } catch (e) {}
globalThis.fetch = S.nfetch;

const srv = require('../server.js');
const routes = S.express.routes;

// نفس الـ API بتاع الكمبيوتر بالظبط
async function call(method, url, body, cookie) {
  const [pathname, qs] = url.split('?');
  const r = routes.find(x => (x.m === method || x.m === 'ALL') && x.path === pathname);
  if (!r) return { status: 404, body: { ok: false, error: 'مش موجود' } };
  const req = { method, body: body || {}, query: Object.fromEntries(new URLSearchParams(qs || '')), headers: { cookie: cookie || '' }, socket: { remoteAddress: 'app' } };
  return new Promise(resolve => {
    const res = { statusCode: 200, headers: {},
      status(c) { this.statusCode = c; return this; },
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      json(o) { resolve({ status: this.statusCode, body: o, setCookie: this.headers['set-cookie'] || null }); },
      download() { resolve({ status: 400, body: { ok: false, error: 'التحميل مش متاح على الموبايل' } }); } };
    let i = 0;
    const next = async () => { const h = r.h[i++]; if (!h) return; try { await h(req, res, next); } catch (e) { resolve({ status: 500, body: { ok: false, error: e.message } }); } };
    next();
  });
}

let started = null;
function start() {
  if (started) return started;
  started = srv.checkLicense().catch(() => {});
  started.then(() => setTimeout(srv.runScan, 1500));
  setInterval(srv.checkLicense, 6 * 3600e3);
  srv.restartTimer(); setInterval(srv.nightlyTick, 20000); srv.botLoop();
  return started;
}
globalThis.MSNEngine = { call, start, version: srv.VERSION };
