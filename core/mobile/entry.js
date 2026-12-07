// محرك M saeed Core جوه تطبيق الموبايل — نفس server.js بالظبط، والشبكة بتعدي على التطبيق (Java)
// المبرمج محمد سعيد — واتساب 01123840671
'use strict';
const S = require('./shims');
globalThis.Buffer = globalThis.Buffer || S.Buffer;
process.env = Object.assign(process.env || {}, { NO_UPDATE: '1' });
globalThis.fetch = S.nfetch;
const N = S.nativeCall;
// الأدوات اللي server.js بيستخدمها لما يلاقي MSC_NATIVE
globalThis.MSC_NATIVE = {
  ping: (ip, to) => N('pingAsync', ip, Number(to) || 1200).then(v => (v === '' || v == null ? null : Number(v)), () => null),
  tcp: (ip, port, to) => N('tcpAsync', ip, Number(port), Number(to) || 1000).then(v => Number(v) || 1, () => null),
  http: (url, to) => N('httpProbeAsync', String(url), Number(to) || 2500).then(t => JSON.parse(t), () => null),
  ssh: (ip, user, pass, cmd, to, port) => N('sshAsync', ip, user || '', pass || '', cmd, Number(to) || 15000, Number(port) || 22),
  telnet: (ip, user, pass, cmd, to) => N('telnetAsync', ip, user || '', pass || '', cmd, Number(to) || 12000),
  ros: (ip, port, user, pass, cmds, to) => N('rosAsync', ip, Number(port) || 8728, user || '', pass || '', JSON.stringify(cmds), Number(to) || 8000).then(t => JSON.parse(t)),
};

const srv = require('../server.js');
const routes = S.express.routes;
async function call(method, url, body, cookie) {
  const [pathname, qs] = url.split('?');
  const r = routes.find(x => (x.m === method || x.m === 'ALL') && x.path === pathname);
  if (!r) return { status: 404, body: { ok: false, error: 'مش موجود' } };
  const req = { method, body: body || {}, query: Object.fromEntries(new URLSearchParams(qs || '')), headers: { cookie: cookie || '' }, socket: { remoteAddress: 'app' } };
  return new Promise(resolve => {
    const res = { statusCode: 200, headers: {},
      status(c) { this.statusCode = c; return this; },
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      json(o) { resolve({ status: this.statusCode, body: o, setCookie: this.headers['set-cookie'] || null }); } };
    let i = 0;
    const next = async () => { const h = r.h[i++]; if (!h) return; try { await h(req, res, next); } catch (e) { resolve({ status: 500, body: { ok: false, error: e.message } }); } };
    next();
  });
}
let started = false;
function start() { if (!started) { started = true; srv.startEngine(); } return Promise.resolve(); }
globalThis.MSCEngine = { call, start, version: srv.VERSION };
