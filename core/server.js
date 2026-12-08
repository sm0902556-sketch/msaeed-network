/*
 * Abo Jaser Core — نظام مراقبة الشبكة وتشغيل الأجهزة
 * M saeed — واتساب 01123840671
 *
 *  - اكتشاف الأجهزة: OpenWrt/LuCI · Realtek SDK · DD-WRT · Ubiquiti airOS · MikroTik RouterOS
 *    + أي جهاز تاني بالـ Ping / TCP / HTTP(S)  + جيران المايكروتك
 *  - مواقع وأدوار وتاجات لكل جهاز
 *  - خريطة وتسلسل الشبكة: بيفرّق بين الجهاز «الواقع فعلًا» و«المتأثر» بسبب اللي قبله
 *  - تنبيهات في صندوق الوارد + تليجرام (طابور إرسال بيعيد المحاولة)
 *  - ترافيك بورتات المايكروتك من الـ API
 *  - ريستارت للخمس أنواع + ريستارت مجدول لمجموعات + أوامر جماعية + نسخ إعدادات OpenWrt
 *  - باك أب مشفّر واسترجاع
 */
'use strict';
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const VERSION = require('./package.json').version;
const PORT = Number(process.env.PORT || 8585);
const APP = 'Abo Jaser Core';
const CREDIT = 'تصميم المهندس أبو جاسر';
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_FILE = path.join(DATA_DIR, 'secret.key');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
try { fs.mkdirSync(BACKUP_DIR, { recursive: true }); } catch {}

/* ======================= تشفير ======================= */
if (!fs.existsSync(KEY_FILE)) fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('hex'));
const KEY = Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
function gcmEnc(key, buf) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const e = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), e]);
}
function gcmDec(key, b) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]);
}
const enc = t => t ? 'enc:' + gcmEnc(KEY, Buffer.from(String(t), 'utf8')).toString('base64') : '';
function dec(v) {
  if (!v || !String(v).startsWith('enc:')) return v || '';
  try { return gcmDec(KEY, Buffer.from(v.slice(4), 'base64')).toString('utf8'); } catch { return ''; }
}
const hashPass = (p, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(String(p), salt, 32).toString('hex');
function checkPass(p, h) {
  const [salt, x] = String(h || '').split(':'); if (!salt || !x) return false;
  const y = crypto.scryptSync(String(p), salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(x, 'hex'), Buffer.from(y, 'hex'));
}

/* ======================= قاعدة البيانات ======================= */
const FAMILIES = {
  openwrt: { name: 'OpenWrt / LuCI', port: 22 },
  realtek: { name: 'Realtek SDK', port: 80 },
  ddwrt: { name: 'DD-WRT', port: 22 },
  airos: { name: 'Ubiquiti airOS', port: 22 },
  mikrotik: { name: 'MikroTik RouterOS', port: 8728 },
  generic: { name: 'جهاز عام (مراقبة بس)', port: 80 },
};
const ROLES = { core: 'راوتر رئيسي', router: 'راوتر', switch: 'سويتش', ap: 'أكسس بوينت', bridge: 'بريدج / لينك', server: 'سيرفر', client: 'عميل', other: 'أخرى' };
// من .2 وطالع (الـ .1 هو المايكروتك)
const MY_RANGES = [15, 16, 17, 18, 20, 30, 35, 40, 50, 60, 70, 80, 90, 100].map(n => `192.168.${n}.2-254`);
const DEFAULT_SETTINGS = {
  networkName: 'شبكتي',
  intervalSec: 30, timeoutMs: 1200, failThreshold: 2, trafficSec: 10,
  ranges: [],
  creds: [
    { family: 'openwrt', user: 'root', pass: '' },
    { family: 'airos', user: 'ubnt', pass: '' },
    { family: 'mikrotik', user: 'admin', pass: '' },
  ],
  telegram: { enabled: false, token: '', chatId: '', notifyDown: true, notifyUp: true, notifyAffected: false, notifyPorts: true, notifyReboot: true, notifyFlap: true, notifyLoop: true, quietFrom: '', quietTo: '',
    tplDown: '🔴 <b>واقع:</b> {name} ({ip}){site}{affected}', tplUp: '🟢 <b>رجع:</b> {name} ({ip}) — كان واقع {duration}' },
  alerts: { flapSec: 60, flapCount: 3, roles: { client: 'none' }, silentGeneric: true },
  roleInt: { core: 10, router: 15, switch: 20, ap: 30, bridge: 20, server: 20, client: 60, other: 30 },
  l2: { autoEveryMin: 15 },
  autoBackup: true, keepBackups: 30, requireLogin: false,
  stuck: { idleSec: 300, autoEveryMin: 0, autoKick: false },
  smart: { enabled: false, times: ['04:00'], days: [], families: ['openwrt', 'ddwrt', 'airos', 'realtek'], siteId: '', gapSec: 5, minUptimeH: 0, verify: true, mode: 'all', delaySec: 30 },
  apcheck: { lossPct: 10, slowMs: 80, maxLoad: 2, maxMemPct: 85, flaps: 3, oldDays: 20, stuckPerAp: 3 },
};
let db;
function freshDb() {
  return { settings: structuredClone(DEFAULT_SETTINGS), users: [], sessions: {}, sites: [], devices: {}, incidents: [], inbox: [], queue: [], schedules: [], history: {}, configs: {}, jobs: [], discovery: null, meta: {} };
}
function normalizeDb(x) {
  const base = freshDb();
  for (const k of Object.keys(base)) if (x[k] == null) x[k] = base[k];
  x.settings = Object.assign(structuredClone(DEFAULT_SETTINGS), x.settings || {});
  x.settings.telegram = Object.assign(structuredClone(DEFAULT_SETTINGS.telegram), x.settings.telegram || {});
  x.settings.stuck = Object.assign(structuredClone(DEFAULT_SETTINGS.stuck), x.settings.stuck || {});
  x.settings.apcheck = Object.assign(structuredClone(DEFAULT_SETTINGS.apcheck), x.settings.apcheck || {});
  x.settings.smart = Object.assign(structuredClone(DEFAULT_SETTINGS.smart), x.settings.smart || {});
  for (const k of ['alerts', 'roleInt', 'l2']) x.settings[k] = Object.assign(structuredClone(DEFAULT_SETTINGS[k]), x.settings[k] || {});
  if (x.settings.alerts.silentGeneric == null) x.settings.alerts.silentGeneric = true;
  x.settings.alerts.roles = x.settings.alerts.roles || {};
  for (const u of x.users || []) if (u.name === 'المبرمج محمد سعيد') u.name = 'M saeed';
  // النسخ القديمة (اللي فيها أجهزة) معدّية على الإعداد الأولي خلاص
  if (x.meta.setupDone == null) x.meta.setupDone = Object.keys(x.devices || {}).length > 0;
  if (x.meta.loginRemoved == null) { x.settings.requireLogin = false; x.meta.loginRemoved = true; }
  if (!x.meta.rangesRestored) { if (!x.settings.ranges.length && Object.values(x.devices || {}).some(d => /^192\.168\.(15|16|17|18|20|30|35|40|50|60|70|80|90|100)\./.test(d.ip))) x.settings.ranges = MY_RANGES.slice(); x.meta.rangesRestored = true; }
  x.groups = x.groups || { tags: {}, roles: {}, firmware: [] }; x.audit = x.audit || []; x.series = x.series || []; x.detected = x.detected || {}; x.usage = x.usage || {};
  if (!x.meta.installId) x.meta.installId = 'MSC-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  for (const d of Object.values(x.devices)) { d.tags = d.tags || []; d.check = d.check || { type: 'auto' }; }
  // النسخة 1.0.0 كانت بتبدأ الرينجات من .1 — نخليها من .2
  // النسخ الأولى كانت بتضيف الـ .1 (المايكروتك) كجهاز عام من الاكتشاف — بنشيلهم
  if (!x.meta.removedGw) {
    const gw = Object.values(x.devices).filter(d => /^192\.168\.\d+\.1$/.test(d.ip) && d.discoveredAt && (!d.family || d.family === 'generic'));
    for (const g of gw) { for (const d of Object.values(x.devices)) if (d.parentId === g.id) { d.parentId = null; d.parentLocked = false; } delete x.devices[g.id]; delete (x.history || {})[g.id]; }
    const now = Date.now(); for (const i of x.incidents || []) if (!i.end && !x.devices[i.deviceId]) { i.end = now; i.dur = Math.round((now - i.start) / 1000); }
    for (const a of x.inbox || []) if (a.deviceId && !x.devices[a.deviceId]) a.read = true;
    x.meta.removedGw = true;
  }
  if (!x.meta.rangesFrom2) { x.settings.ranges = x.settings.ranges.map(r => /^192\.168\.\d+\.0\/24$/.test(r) ? r.replace('.0/24', '.2-254') : r); x.meta.rangesFrom2 = true; }
  return x;
}
function loadDb() {
  try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = freshDb(); }
  db = normalizeDb(db);
  // أول تشغيل: حساب جاهز admin / admin (يتغير من الإعدادات ← الحسابات)
  if (!db.users.length) db.users.push({ id: crypto.randomBytes(6).toString('hex'), username: 'admin', name: 'المدير', role: 'admin', pass: hashPass('admin'), createdAt: Date.now() });
}
let saveTimer = null;
function saveNow() { clearTimeout(saveTimer); saveTimer = null; fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db)); fs.renameSync(DB_FILE + '.tmp', DB_FILE); }
function saveDb() { if (!saveTimer) saveTimer = setTimeout(saveNow, 700); }
loadDb();

const uid = () => crypto.randomBytes(6).toString('hex');
const label = d => d ? (d.name || d.hostname || d.ip) : '';
const siteName = id => (db.sites.find(s => s.id === id) || {}).name || '';
function fmtDur(s) { s = Math.max(0, Math.round(s)); if (s < 60) return s + ' ث'; if (s < 3600) return Math.round(s / 60) + ' د'; if (s < 86400) return (s / 3600).toFixed(1) + ' س'; return (s / 86400).toFixed(1) + ' يوم'; }
const escH = s => String(s ?? '').replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

/* ======================= أدوات الشبكة (كمبيوتر / موبايل) ======================= */
// على الموبايل التطبيق بيحط globalThis.MSC_NATIVE وكل الشبكة بتعدي عليه
const NATIVE = () => globalThis.MSC_NATIVE || null;
const IS_WIN = process.platform === 'win32';

function ping(ip, timeout = 1200) {
  if (NATIVE()) return NATIVE().ping(ip, timeout);
  const { execFile } = require('child_process');
  const args = IS_WIN ? ['-n', '1', '-w', String(timeout), ip] : ['-c', '1', '-W', String(Math.max(1, Math.ceil(timeout / 1000))), ip];
  const t0 = Date.now();
  return new Promise(res => {
    execFile('ping', args, { timeout: timeout + 1500, windowsHide: true }, (err, out) => {
      out = String(out || '');
      const ok = IS_WIN ? /TTL=/i.test(out) : !err && /ttl=/i.test(out);
      if (!ok) return res(null);
      const m = out.match(/[=<]\s*([\d.]+)\s*ms/i);
      res(m ? Math.max(0.5, Number(m[1])) : Date.now() - t0);
    });
  });
}
function tcp(ip, port, timeout = 1000) {
  if (NATIVE()) return NATIVE().tcp(ip, port, timeout);
  const net = require('net');
  const t0 = Date.now();
  return new Promise(res => {
    const s = net.connect({ host: ip, port });
    const done = v => { s.destroy(); res(v); };
    s.setTimeout(timeout, () => done(null));
    s.once('connect', () => done(Math.max(0.5, Date.now() - t0)));
    s.once('error', () => done(null));
  });
}
// GET بسيط بيقبل الشهادات الذاتية — بيرجع { status, headers, body(أول 64KB), rtt }
function httpGet(url, timeout = 2500) {
  if (NATIVE()) return NATIVE().http(url, timeout);
  const mod = url.startsWith('https') ? require('https') : require('http');
  const t0 = Date.now();
  return new Promise(res => {
    let done = false; const fin = v => { if (!done) { done = true; res(v); } };
    try {
      const req = mod.get(url, { rejectUnauthorized: false, timeout, headers: { 'User-Agent': 'Mozilla/5.0 msaeed-core' } }, r => {
        let body = '';
        r.setEncoding('latin1');
        r.on('data', c => { if (body.length < 65536) body += c; else r.destroy(); });
        const end = () => fin({ status: r.statusCode, headers: r.headers, body, rtt: Date.now() - t0 });
        r.on('end', end); r.on('close', end); r.on('error', end);
      });
      req.on('timeout', () => { req.destroy(); fin(null); });
      req.on('error', () => fin(null));
    } catch { fin(null); }
  });
}
function sshExec(ip, user, pass, cmd, timeout = 15000, port = 22) {
  if (NATIVE()) return NATIVE().ssh(ip, user, pass, cmd, timeout, port);
  const { Client } = require('ssh2');
  return new Promise((resolve, reject) => {
    const c = new Client(); let out = '', err = '', finished = false;
    const t = setTimeout(() => { if (!finished) { finished = true; c.end(); reject(new Error('timeout')); } }, timeout);
    c.on('ready', () => c.exec(cmd, (e, st) => {
      if (e) { clearTimeout(t); finished = true; c.end(); return reject(e); }
      st.on('data', d => { out += d; if (out.length > 4e6) st.close(); });
      st.stderr.on('data', d => { err += d; });
      st.on('close', () => { clearTimeout(t); if (!finished) { finished = true; c.end(); resolve(out + (err ? '\n' + err : '')); } });
    }));
    c.on('error', e => { clearTimeout(t); if (!finished) { finished = true; reject(e); } });
    c.on('keyboard-interactive', (n, i, l, p, finish) => finish([pass]));
    c.connect({
      host: ip, port, username: user, password: pass, readyTimeout: 8000, tryKeyboard: true,
      algorithms: {
        serverHostKey: ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ssh-dss'],
        kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256', 'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha1', 'diffie-hellman-group1-sha1'],
        cipher: ['aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com', 'aes128-cbc', 'aes256-cbc', '3des-cbc'],
      },
    });
  });
}
// تلنت (أجهزة Realtek القديمة) — بيدخل وينفذ أمر ويرجع الناتج
function telnetExec(ip, user, pass, cmd, timeout = 12000) {
  if (NATIVE()) return NATIVE().telnet(ip, user, pass, cmd, timeout);
  const net = require('net');
  return new Promise((resolve, reject) => {
    const s = net.connect({ host: ip, port: 23 }); let buf = '', stage = 0, out = '';
    const t = setTimeout(() => { s.destroy(); stage >= 3 ? resolve(out) : reject(new Error('timeout')); }, timeout);
    s.on('data', d => {
      // نرد بـ "مش هنعمل" على أي تفاوض تلنت
      const b = Buffer.from(d); const clean = [];
      for (let i = 0; i < b.length; i++) {
        if (b[i] === 255 && i + 2 < b.length) { const verb = b[i + 1], opt = b[i + 2]; if (verb === 253) s.write(Buffer.from([255, 252, opt])); else if (verb === 251) s.write(Buffer.from([255, 254, opt])); i += 2; continue; }
        clean.push(b[i]);
      }
      const txt = Buffer.from(clean).toString('latin1'); buf += txt; if (stage >= 3) out += txt;
      if (stage === 0 && /(login|username)\s*:\s*$/i.test(buf)) { stage = 1; buf = ''; s.write(user + '\r\n'); }
      else if (stage <= 1 && /password\s*:\s*$/i.test(buf)) { stage = 2; buf = ''; s.write(pass + '\r\n'); }
      else if (stage === 2 && /[#$>]\s*$/.test(buf)) { if (/incorrect|fail|denied/i.test(buf)) { clearTimeout(t); s.destroy(); return reject(new Error('auth failed')); } stage = 3; buf = ''; s.write(cmd + '\r\n'); }
      else if (stage === 3 && /[#$>]\s*$/.test(buf) && out.length > cmd.length + 2) { clearTimeout(t); s.write('exit\r\n'); s.destroy(); resolve(out); }
    });
    s.on('error', e => { clearTimeout(t); stage >= 3 ? resolve(out) : reject(e); });
    s.on('close', () => { clearTimeout(t); stage >= 3 ? resolve(out) : reject(new Error('closed')); });
  });
}
// RouterOS API — cmds: [ ['/interface/print', '=stats='], ... ] → مصفوفة نتايج
async function ros(ip, port, user, pass, cmds, timeout = 8) {
  if (NATIVE()) return NATIVE().ros(ip, port, user, pass, cmds, timeout * 1000);
  const { RouterOSAPI } = require('node-routeros');
  const api = new RouterOSAPI({ host: ip, port: Number(port) || 8728, user, password: pass, timeout });
  api.on('error', () => {});
  await api.connect();
  try { const out = []; for (const [p, ...a] of cmds) out.push(await api.write(p, a)); return out; }
  finally { try { api.close(); } catch {} }
}
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); } }));
  return out;
}
const ipToInt = ip => ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const intToIp = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const isIp = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(x => +x <= 255);
// 192.168.90.0/24 · 192.168.90.2-254 · 192.168.90.2-192.168.90.50 · IP واحد
function expandRange(r) {
  r = String(r).trim(); if (!r) return [];
  const out = [];
  if (r.includes('/')) {
    const [ip, bits] = r.split('/'); const b = Number(bits); if (!isIp(ip) || b < 16 || b > 32) return [];
    const base = ipToInt(ip) & (b === 32 ? 0xffffffff : (~((1 << (32 - b)) - 1)) >>> 0); const size = 2 ** (32 - b);
    for (let i = size > 2 ? 1 : 0; i < (size > 2 ? size - 1 : size); i++) out.push(intToIp((base + i) >>> 0));
  } else if (r.includes('-')) {
    const [a, b] = r.split('-'); if (!isIp(a)) return [];
    const s = ipToInt(a); const e = b.includes('.') ? ipToInt(b) : ((s & 0xffffff00) | Number(b)) >>> 0;
    for (let n = s; n <= e && out.length < 8192; n++) out.push(intToIp(n));
  } else if (isIp(r)) out.push(r);
  return out;
}

/* ======================= بيانات الأجهزة (SSH) ======================= */
const COLLECT = `
if [ -f /etc/openwrt_release ]; then echo "OS=openwrt";
 echo "##HOST"; cat /proc/sys/kernel/hostname
 echo "##BOARD"; ubus call system board 2>/dev/null
 echo "##UPTIME"; cat /proc/uptime
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemAvailable' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null)"; done
 echo "##WIFI"; for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do echo "@@IF $i"; iwinfo $i info 2>/dev/null; echo "@@ST"; iw dev $i station dump 2>/dev/null | grep -E '^Station|signal:'; done
elif command -v mca-status >/dev/null 2>&1; then echo "OS=airos";
 echo "##MCA"; mca-status 2>/dev/null
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemFree|Cached' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null)"; done
 echo "##STA"; wstalist 2>/dev/null
elif command -v nvram >/dev/null 2>&1 && nvram get DD_BOARD >/dev/null 2>&1 && [ -n "$(nvram get DD_BOARD)" ]; then echo "OS=ddwrt";
 echo "##HOST"; nvram get router_name
 echo "##MODEL"; nvram get DD_BOARD
 echo "##FW"; cat /tmp/loginprompt 2>/dev/null | head -2
 echo "##UPTIME"; cat /proc/uptime
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemFree' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null)"; done
 echo "##WL"; for i in $(nvram get wl0_ifname) $(nvram get wl1_ifname); do echo "@@IF $i"; wl -i $i assoclist 2>/dev/null | while read a m; do echo "STA $m $(wl -i $i rssi $m 2>/dev/null)"; done; done
else echo "OS=linux";
 echo "##HOST"; cat /proc/sys/kernel/hostname 2>/dev/null || hostname
 echo "##MODEL"; cat /proc/cpuinfo 2>/dev/null | grep -iE 'system type|machine|hardware' | head -1
 echo "##UPTIME"; cat /proc/uptime
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemFree|Cached' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null)"; done
fi
echo "##END"`;
function sections(txt) {
  const s = {}; let cur = '_';
  for (const line of String(txt).split('\n')) { const m = line.match(/^##(\w+)/); if (m) { cur = m[1]; s[cur] = []; continue; } (s[cur] = s[cur] || []).push(line); }
  return s;
}
const normMac = m => String(m || '').toLowerCase().trim();
const first = (s, k) => ((s[k] || [])[0] || '').trim();
function parseMacs(lines = []) {
  const res = [];
  for (const l of lines) { const [n, m, state] = l.trim().split(/\s+/); if (m && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(m) && m !== '00:00:00:00:00:00' && n !== 'lo') res.push({ ifname: n, mac: normMac(m), state: state || null }); }
  return res;
}
function parseMem(lines = []) {
  const v = {}; for (const l of lines) { const m = l.match(/(\w+):\s+(\d+)/); if (m) v[m[1]] = Number(m[2]); }
  const avail = v.MemAvailable ?? ((v.MemFree || 0) + (v.Cached || 0));
  return v.MemTotal ? { totalMb: Math.round(v.MemTotal / 1024), usedPct: Math.round(100 * (1 - avail / v.MemTotal)) } : null;
}
function parseCollect(txt) {
  const os = (String(txt).match(/OS=(\w+)/) || [])[1] || 'linux';
  const s = sections(txt);
  const d = { family: os === 'linux' ? null : os, uptime: Math.floor(Number(first(s, 'UPTIME').split(' ')[0]) || 0) || null, load: Number(first(s, 'LOAD').split(' ')[0]) || 0, mem: parseMem(s.MEM), ifaces: parseMacs(s.MACS), radios: [] };
  if (os === 'openwrt') {
    d.hostname = first(s, 'HOST');
    try { const b = JSON.parse((s.BOARD || []).join('\n')); d.model = b.model; d.firmware = b.release?.description || b.release?.version; } catch {}
    let r = null, inSt = false;
    for (const l of s.WIFI || []) {
      let m;
      if ((m = l.match(/^@@IF (\S+)/))) { r = { ifname: m[1], stations: [] }; d.radios.push(r); inSt = false; continue; }
      if (!r) continue;
      if (l.startsWith('@@ST')) { inSt = true; continue; }
      if (!inSt) {
        if ((m = l.match(/ESSID:\s+"(.*)"/))) r.ssid = m[1];
        if ((m = l.match(/Access Point:\s+([0-9A-F:]{17})/i))) r.bssid = normMac(m[1]);
        if ((m = l.match(/Mode:\s+(\S+)\s+Channel:\s+(\d+)\s+\(([\d.]+)\s+GHz\)/))) { r.mode = m[1]; r.channel = Number(m[2]); r.band = Number(m[3]) > 4 ? '5G' : '2.4G'; }
        if ((m = l.match(/Signal:\s+(-?\d+)/))) r.signal = Number(m[1]);
      } else {
        if ((m = l.match(/^Station\s+([0-9a-f:]{17})/i))) r.stations.push({ mac: normMac(m[1]) });
        else if ((m = l.match(/signal:\s+(-?\d+)/)) && r.stations.length) r.stations[r.stations.length - 1].signal = Number(m[1]);
      }
    }
  } else if (os === 'airos') {
    const kv = {};
    for (const l of (s.MCA || []).join(',').split(/[,\n]/)) { const i = l.indexOf('='); if (i > 0) kv[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }
    Object.assign(d, { hostname: kv.deviceName, model: kv.platform, firmware: kv.firmwareVersion, uptime: Number(kv.uptime || 0) || d.uptime });
    const r = { ifname: 'ath0', ssid: kv.essid, mode: kv.wlanOpmode, signal: Number(kv.signal) || undefined, channel: Number(kv.channel) || undefined, band: Number(kv.freq) > 4000 ? '5G' : '2.4G', stations: [] };
    try { for (const st of JSON.parse((s.STA || []).join('\n'))) r.stations.push({ mac: normMac(st.mac), signal: st.signal, ip: st.lastip, name: st.name }); } catch {}
    d.radios = [r];
  } else if (os === 'ddwrt') {
    d.hostname = first(s, 'HOST'); d.model = first(s, 'MODEL'); d.firmware = (s.FW || []).join(' ').replace(/\s+/g, ' ').trim().slice(0, 80) || 'DD-WRT';
    let r = null;
    for (const l of s.WL || []) { let m; if ((m = l.match(/^@@IF (\S+)/))) { r = { ifname: m[1], stations: [] }; d.radios.push(r); } else if (r && (m = l.match(/^STA\s+(\S+)\s*(-?\d+)?/))) r.stations.push({ mac: normMac(m[1]), signal: Number(m[2]) || undefined }); }
  } else {
    d.hostname = first(s, 'HOST'); const mm = first(s, 'MODEL').split(':')[1]; if (mm) d.model = mm.trim();
    if (/realtek|rtl8|rtl9|lexra/i.test(String(txt))) d.family = 'realtek';
  }
  d.mac = (d.ifaces.find(i => i.ifname === 'br-lan') || d.ifaces.find(i => /^(br0|eth0|eth1)$/.test(i.ifname)) || d.ifaces[0] || {}).mac || null;
  d.clients = d.radios.reduce((a, r) => a + r.stations.length, 0);
  return d;
}

/* ======================= بصمة الجهاز (اكتشاف النوع) ======================= */
function httpFamily(r) {
  if (!r) return null;
  const h = JSON.stringify(r.headers || {}).toLowerCase(); const b = String(r.body || '').slice(0, 65536); const loc = String((r.headers || {}).location || '');
  if (/routeros|mikrotik|webfig/i.test(b)) return 'mikrotik';
  if (/airos|ubnt|ubiquiti|login\.cgi/i.test(b) || /airos|ubnt/.test(h) || /login\.cgi/.test(loc)) return 'airos';
  if (/dd-wrt/i.test(b) || /dd-wrt/.test(h)) return 'ddwrt';
  if (/luci|openwrt|cgi-bin\/luci/i.test(b) || /cgi-bin\/luci/.test(loc)) return 'openwrt';
  if (/realtek|rtl8|rtl9|boa\/|goahead|realtekvoip|skin_tbl|cgi-bin\/webproc/i.test(b) || /boa|goahead|realtek|rtk/.test(h)) return 'realtek';
  return null;
}
const titleOf = r => ((String(r?.body || '').match(/<title[^>]*>([^<]{1,80})/i) || [])[1] || '').trim();
const PROBE_PORTS = [22, 23, 80, 443, 8728, 8291];
// بيرجع null لو مفيش أي حاجة رادّة، أو { ip, family, ports, title, rtt }
async function fingerprint(ip, timeout = 900) {
  const res = await Promise.all(PROBE_PORTS.map(p => tcp(ip, p, timeout)));
  const ports = PROBE_PORTS.filter((p, i) => res[i] != null);
  let rtt = res.filter(x => x != null).sort((a, b) => a - b)[0] ?? null;
  if (!ports.length) { const pr = await ping(ip, timeout); if (pr == null) return null; rtt = pr; }
  let family = null, title = '';
  if (ports.includes(8728) || ports.includes(8291)) family = 'mikrotik';
  for (const p of [80, 443]) {
    if (family && family !== 'generic') break;
    if (!ports.includes(p)) continue;
    const r = await httpGet(`${p === 443 ? 'https' : 'http'}://${ip}/`, 2500);
    title = title || titleOf(r);
    family = httpFamily(r) || family;
    if (!family && r && r.status >= 300 && r.status < 400 && r.headers?.location) {
      const loc = String(r.headers.location); const u = loc.startsWith('http') ? loc : `${p === 443 ? 'https' : 'http'}://${ip}${loc.startsWith('/') ? '' : '/'}${loc}`;
      const r2 = await httpGet(u, 2500); title = title || titleOf(r2); family = httpFamily(r2) || family;
    }
  }
  return { ip, family, ports, title, rtt };
}
function credList(family, d) {
  const C = db.settings.creds.map((c, i) => ({ ...c, i, pass: dec(c.pass) }));
  const own = d && d.user ? [{ user: d.user, pass: dec(d.pass), i: -1 }] : [];
  const pref = d && d.credIdx != null ? C.filter(c => c.i === d.credIdx) : [];
  const fam = C.filter(c => c.family === family && !pref.includes(c));
  const any = C.filter(c => (c.family === 'any' || !c.family) && !pref.includes(c));
  const rest = family ? [] : C.filter(c => !pref.includes(c) && !fam.includes(c) && !any.includes(c));
  return [...own, ...pref, ...fam, ...any, ...rest];
}
const authErr = m => /auth|password|denied|All configured|cannot log|invalid user|login failure/i.test(String(m));
// بيجيب تفاصيل الجهاز (موديل/سوفت/هوست/ماك/عملاء) — SSH أو API المايكروتك
async function details(d) {
  if (d.family === 'mikrotik') {
    let last = 'مفيش يوزر للمايكروتك في الإعدادات';
    for (const c of credList('mikrotik', d)) {
      try {
        const [id, res, rb] = await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/system/identity/print'], ['/system/resource/print'], ['/system/routerboard/print']]);
        const R = res[0] || {};
        return { ok: true, credIdx: c.i, hostname: id[0]?.name, model: (rb[0] && rb[0].model) || R['board-name'], firmware: 'RouterOS ' + (R.version || ''), uptimeText: R.uptime, cpu: Number(R['cpu-load']), mem: R['total-memory'] ? { totalMb: Math.round(R['total-memory'] / 1048576), usedPct: Math.round(100 * (1 - R['free-memory'] / R['total-memory'])) } : null };
      } catch (e) { last = e.message; if (!authErr(e.message) && !/cannot log/i.test(e.message)) break; }
    }
    return { ok: false, error: last, authFail: authErr(last) };
  }
  if (d.family === 'generic') return { ok: true };
  let last = 'مفيش يوزر وباسورد مناسب';
  const viaTelnet = d.family === 'realtek' && !(d.ports || []).includes(22) && (d.ports || []).includes(23);
  for (const c of credList(d.family, d)) {
    try {
      const out = viaTelnet ? await telnetExec(d.ip, c.user, c.pass, 'cat /proc/uptime; cat /proc/loadavg; hostname', 12000) : await sshExec(d.ip, c.user, c.pass, COLLECT, 20000);
      if (viaTelnet) { const l = out.split('\n').map(x => x.trim()).filter(Boolean); return { ok: true, credIdx: c.i, uptime: Math.floor(Number((l.find(x => /^\d+\.\d+ \d+\.\d+$/.test(x)) || '').split(' ')[0])) || null }; }
      const info = parseCollect(out);
      const fam = info.family; delete info.family;
      return { ok: true, credIdx: c.i, detected: fam, ...info };
    } catch (e) { last = e.message; if (!authErr(e.message)) break; }
  }
  return { ok: false, error: last, authFail: authErr(last) };
}

/* ======================= المراقبة ======================= */
let monitoring = false, lastTick = 0;
async function checkDevice(d) {
  const to = db.settings.timeoutMs; const c = d.check || { type: 'auto' };
  if (c.type === 'ping') return ping(d.ip, to);
  if (c.type === 'tcp') return tcp(d.ip, Number(c.port) || 80, to);
  if (c.type === 'http' || c.type === 'https') { const r = await httpGet(`${c.type}://${d.ip}${c.port ? ':' + c.port : ''}${c.path || '/'}`, to + 1500); return r && r.status > 0 && r.status < 500 ? r.rtt : null; }
  // تلقائي: ping وبعدين البورت المعتاد للنوع (لو الـ ICMP مقفول)
  const p = await ping(d.ip, to); if (p != null) return p;
  const ports = [FAMILIES[d.family]?.port || 80, ...((d.ports || []).slice(0, 2))].filter((x, i, a) => a.indexOf(x) === i);
  for (const port of ports) { const t = await tcp(d.ip, port, to); if (t != null) return t; }
  return null;
}
function ancestors(d) { const out = []; let p = d.parentId, n = 0; while (p && db.devices[p] && n++ < 64) { out.push(db.devices[p]); p = db.devices[p].parentId; } return out; }
function descendants(id) { const out = []; const q = [id]; const seen = new Set(q); while (q.length) { const x = q.shift(); for (const d of Object.values(db.devices)) if (d.parentId === x && !seen.has(d.id)) { seen.add(d.id); out.push(d); q.push(d.id); } } return out; }
const isDown = d => d.state === 'down' || d.state === 'affected';
function pushHistory(d, rtt) {
  const h = db.history[d.id] = db.history[d.id] || [];
  h.push([Date.now(), rtt == null ? null : Math.round(rtt * 10) / 10]);
  if (h.length > 2880) h.splice(0, h.length - 2880); // يوم كامل على 30 ثانية
}
const intervalFor = d => Math.max(5, Number(db.settings.roleInt?.[d.role]) || db.settings.intervalSec || 30);
async function monitorTick() {
  if (monitoring) return; monitoring = true;
  try {
    const now0 = Date.now();
    // كل جهاز بيتفحص حسب دوره (الراوتر الرئيسي أسرع من العميل)
    const devs = Object.values(db.devices).filter(d => !d.paused && now0 - (d.lastCheck || 0) >= intervalFor(d) * 1000 - 1500);
    const results = new Map();
    await pool(devs, NATIVE() ? 32 : 64, async d => { try { results.set(d.id, await checkDevice(d)); } catch { results.set(d.id, null); } });
    const now = Date.now(); const changed = [];
    for (const d of devs) {
      const rtt = results.get(d.id); d.lastCheck = now;
      pushHistory(d, rtt);
      if (rtt != null) {
        d.rtt = Math.round(rtt * 10) / 10; d.lastSeen = now; d.fails = 0;
        if (d.state !== 'up') { const was = d.state; d.state = 'up'; if (was && was !== 'unknown') changed.push({ d, ev: 'up', was, since: d.since }); d.since = now; }
      } else {
        d.fails = (d.fails || 0) + 1; d.rtt = null;
        if (d.fails >= db.settings.failThreshold && !isDown(d)) { d.state = 'down'; changed.push({ d, ev: 'down' }); d.since = now; d.alerted = false; }
        else if (!d.state) d.state = 'unknown';
      }
    }
    const all = Object.values(db.devices).filter(d => !d.paused);
    // تصنيف: واقع فعلًا (اللي قبله شغال) ولا متأثر (في جهاز فوقه واقع)
    for (const d of all) if (isDown(d)) { const anc = ancestors(d).find(a => isDown(a)); d.state = anc ? 'affected' : 'down'; d.rootCause = anc ? (() => { let r = anc; for (const a of ancestors(d)) if (isDown(a)) r = a; return r.id; })() : null; }
    for (const d of all) if (!isDown(d)) d.rootCause = null;
    updateIncidents(now);
    evaluateAlerts(changed, now);
    recordSeries(now);
    lastTick = now; if (devs.length) saveDb();
  } catch (e) { console.error('monitor', e); }
  finally { monitoring = false; }
}
// عدد الشغال/الواقع كل 5 دقايق (للرسم البياني في الرئيسية) — آخر 7 أيام
function recordSeries(now) {
  const S = db.series; if (S.length && now - S[S.length - 1][0] < 5 * 60e3) return;
  const D = Object.values(db.devices).filter(d => !d.paused);
  S.push([now, D.filter(d => d.state === 'up').length, D.filter(d => d.state === 'down').length, D.filter(d => d.state === 'affected').length]);
  if (S.length > 2016) S.splice(0, S.length - 2016);
}
function updateIncidents(now) {
  const open = new Map(db.incidents.filter(i => !i.end).map(i => [i.deviceId, i]));
  for (const d of Object.values(db.devices)) {
    const inc = open.get(d.id);
    if (isDown(d) && !d.paused) {
      if (!inc) db.incidents.unshift({ id: uid(), deviceId: d.id, name: label(d), ip: d.ip, start: d.since || now, end: null, kind: d.state, rootCause: d.rootCause });
      else { inc.kind = d.state === 'down' && inc.kind === 'affected' ? 'down' : inc.kind; inc.rootCause = d.rootCause || inc.rootCause; }
    } else if (inc) { inc.end = now; inc.dur = Math.round((now - inc.start) / 1000); }
  }
  if (db.incidents.length > 5000) db.incidents.length = 5000;
}
/* ---------- سياسات التنبيه: حماية من الرفرفة + كتم جهاز + أدوار صامتة + قوالب تليجرام ---------- */
const isMutedDev = d => d && d.muteUntil && d.muteUntil > Date.now();
const alertable = d => d && !isMutedDev(d) && (db.settings.alerts.roles?.[d.role] || 'all') !== 'none' && !(db.settings.alerts.silentGeneric && (d.family === 'generic' || !d.family));
function renderTpl(t, d, x = {}) {
  const map = { name: label(d), ip: d.ip, site: siteName(d.siteId) ? ' — ' + siteName(d.siteId) : '', role: ROLES[d.role] || '', duration: x.duration || '', affected: x.aff ? `\n   ⚠️ متأثر بسببه ${x.aff} جهاز` : '', time: new Date().toLocaleTimeString('ar-EG', { hour: 'numeric', minute: '2-digit' }) };
  return String(t || '').replace(/\{(\w+)\}/g, (m, k) => k in map ? escH(map[k]) : m);
}
function evaluateAlerts(changed, now) {
  const T = db.settings.telegram, A = db.settings.alerts; const lines = []; let crit = false;
  // رجع: بنبعت «رجع» بس لو كنا بعتنا «واقع» — ولو رجع بسرعة تبقى رفرفة
  for (const { d, ev, since } of changed) {
    if (ev !== 'up') continue;
    if (d.alerted) {
      d.alerted = false; if (!alertable(d)) continue;
      const dur = since ? fmtDur((now - since) / 1000) : '';
      addInbox('ok', d, `${label(d)} رجع شغال ✅`, dur ? `${d.ip} — كان واقع ${dur}` : d.ip);
      if (T.notifyUp) lines.push(renderTpl(T.tplUp, d, { duration: dur }));
    } else {
      d.flapTimes = (d.flapTimes || []).filter(t => now - t < 15 * 60e3); d.flapTimes.push(now);
      if (d.flapTimes.length >= (A.flapCount || 3) && !(d.flapAlertAt && now - d.flapAlertAt < 30 * 60e3) && alertable(d)) {
        d.flapAlertAt = now;
        addInbox('warn', d, `${label(d)} بيفصل ويرجع 🔃`, `${d.ip} — فصل ${d.flapTimes.length} مرات في ربع ساعة`);
        if (T.notifyFlap) lines.push(`🔃 <b>بيفصل ويرجع:</b> ${escH(label(d))} (${d.ip}) — ${d.flapTimes.length} مرات في ربع ساعة`);
      }
    }
  }
  // واقع: بعد ما يفضل واقع المدة المحددة (حماية من الرفرفة)
  const due = Object.values(db.devices).filter(d => isDown(d) && !d.paused && !d.alerted && now - (d.since || now) >= (A.flapSec || 0) * 1000);
  for (const d of due) d.alerted = true;
  const roots = due.filter(d => d.state === 'down');
  for (const d of roots) {
    if (!alertable(d)) continue;
    const aff = descendants(d.id).filter(isDown);
    addInbox('crit', d, `${label(d)} واقع 🔴`, `${d.ip}${siteName(d.siteId) ? ' — ' + siteName(d.siteId) : ''}${aff.length ? `\nمتأثر بسببه ${aff.length} جهاز: ${aff.slice(0, 12).map(label).join('، ')}${aff.length > 12 ? '…' : ''}` : ''}`);
    if (T.notifyDown) { crit = true; lines.push(renderTpl(T.tplDown, d, { aff: aff.length })); }
  }
  const byRoot = {}; for (const d of due.filter(d => d.state === 'affected')) (byRoot[d.rootCause] = byRoot[d.rootCause] || []).push(d);
  for (const [rid, kids] of Object.entries(byRoot)) {
    if (roots.some(r => r.id === rid) || !db.devices[rid]) continue;
    const k2 = kids.filter(alertable); if (!k2.length) continue;
    addInbox('warn', db.devices[rid], `${k2.length} جهاز متأثرين ورا ${label(db.devices[rid])}`, k2.map(label).join('، '));
    if (T.notifyAffected) lines.push(`🟠 <b>متأثر:</b> ${k2.length} جهاز ورا ${escH(label(db.devices[rid]))}`);
  }
  if (lines.length) queueTelegram(lines.join('\n'), crit);
}
const notifyChanges = changed => evaluateAlerts(changed, Date.now());

/* ======================= صندوق الوارد + تليجرام ======================= */
function audit(req, action, detail = '') {
  db.audit.unshift({ at: Date.now(), user: req?.user?.username || 'النظام', action, detail: String(detail).slice(0, 300) });
  if (db.audit.length > 3000) db.audit.length = 3000; saveDb();
}
function addInbox(lvl, d, title, body) {
  db.inbox.unshift({ id: uid(), at: Date.now(), lvl, deviceId: d?.id || null, title, body: body || '', read: false });
  if (db.inbox.length > 2000) db.inbox.length = 2000;
}
function inQuiet() {
  const { quietFrom: a, quietTo: b } = db.settings.telegram; if (!a || !b) return false;
  const now = new Date(); const m = now.getHours() * 60 + now.getMinutes();
  const toM = s => { const [h, mm] = s.split(':').map(Number); return h * 60 + (mm || 0); };
  const A = toM(a), B = toM(b); return A <= B ? (m >= A && m < B) : (m >= A || m < B);
}
function queueTelegram(text, important = false) {
  const T = db.settings.telegram;
  if (!T.enabled || !T.token || !T.chatId) return;
  if (!important && inQuiet()) return;
  db.queue.unshift({ id: uid(), at: Date.now(), text: `${text}\n<i>${escH(db.settings.networkName)}</i>`, tries: 0, status: 'pending', next: 0, error: null });
  if (db.queue.length > 500) db.queue.length = 500;
  setTimeout(flushQueue, 200);
}
async function tgSend(text) {
  const T = db.settings.telegram;
  try {
    const r = await fetch(`https://api.telegram.org/bot${dec(T.token)}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: T.chatId, text, parse_mode: 'HTML', disable_web_page_preview: true }) });
    const j = await r.json(); return j.ok ? { ok: true } : { ok: false, error: j.description || ('HTTP ' + r.status) };
  } catch (e) { return { ok: false, error: e.message }; }
}
let flushing = false;
async function flushQueue() {
  if (flushing) return; flushing = true;
  try {
    const due = db.queue.filter(q => q.status === 'pending' && q.next <= Date.now()).reverse();
    for (const q of due) {
      const r = await tgSend(q.text); q.tries++;
      if (r.ok) { q.status = 'sent'; q.sentAt = Date.now(); q.error = null; }
      else { q.error = r.error; if (q.tries >= 12) q.status = 'failed'; else q.next = Date.now() + Math.min(30 * 60e3, 15e3 * 2 ** (q.tries - 1)); if (/unauthorized|chat not found|bot was blocked/i.test(r.error || '')) q.status = 'failed'; }
      saveDb();
    }
  } finally { flushing = false; }
}

/* ======================= ترافيك المايكروتك ======================= */
const traffic = {}; // id → { at, ifaces: { name: { running, rx, tx, rxBps, txBps, series:[[t,rx,tx]] } }, error }
let trafficBusy = false;
async function trafficTick() {
  if (trafficBusy) return; trafficBusy = true;
  try {
    const list = Object.values(db.devices).filter(d => d.family === 'mikrotik' && d.monitorTraffic && !d.paused && d.state === 'up');
    await pool(list, 6, async d => {
      const T = traffic[d.id] = traffic[d.id] || { ifaces: {} };
      try {
        const c = credList('mikrotik', d)[0]; if (!c) throw new Error('مفيش يوزر مايكروتك');
        const [ifs] = await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/interface/print', '=.proplist=name,type,running,disabled,rx-byte,tx-byte,comment']]);
        const now = Date.now(); T.error = null;
        for (const i of ifs) {
          const name = i.name; if (!name) continue;
          const o = T.ifaces[name] || (T.ifaces[name] = { series: [] });
          const rx = Number(i['rx-byte'] || 0), tx = Number(i['tx-byte'] || 0);
          const running = i.running === 'true', disabled = i.disabled === 'true';
          if (o.t) { const dt = (now - o.t) / 1000; if (dt > 0) { o.rxBps = Math.max(0, (rx - o.rx) * 8 / dt); o.txBps = Math.max(0, (tx - o.tx) * 8 / dt); o.series.push([now, Math.round(o.rxBps), Math.round(o.txBps)]); if (o.series.length > 360) o.series.shift(); } }
          if (o.running === true && !running && !disabled && db.settings.telegram.notifyPorts && /ether|sfp|combo|wlan|vlan/.test(i.type || name) && (d.watchPorts || []).includes(name)) {
            addInbox('warn', d, `بورت ${name} وقع على ${label(d)}`, i.comment || ''); queueTelegram(`🟠 <b>بورت وقع:</b> ${escH(name)} على ${escH(label(d))}${i.comment ? ' (' + escH(i.comment) + ')' : ''}`);
          } else if (o.running === false && running && (d.watchPorts || []).includes(name)) {
            addInbox('ok', d, `بورت ${name} رجع على ${label(d)}`, ''); if (db.settings.telegram.notifyPorts) queueTelegram(`🟢 <b>بورت رجع:</b> ${escH(name)} على ${escH(label(d))}`);
          }
          if (o.t != null && rx >= o.rx && tx >= o.tx) {
            // الاستهلاك اليومي والشهري لكل بورت
            const U = (db.usage[d.id] = db.usage[d.id] || {}); const u = U[name] = U[name] || {};
            const day = new Date().toISOString().slice(0, 10), mon = day.slice(0, 7);
            if (u.d !== day) { u.d = day; u.drx = 0; u.dtx = 0; } if (u.m !== mon) { u.m = mon; u.mrx = 0; u.mtx = 0; u.qAlert = false; }
            u.drx += rx - o.rx; u.dtx += tx - o.tx; u.mrx += rx - o.rx; u.mtx += tx - o.tx;
            if (u.quotaGB > 0 && !u.qAlert && (u.mrx + u.mtx) / 1e9 >= u.quotaGB * 0.9) { u.qAlert = true; addInbox('warn', d, `باقة ${name} على ${label(d)} قربت تخلص`, `استهلكت ${((u.mrx + u.mtx) / 1e9).toFixed(1)} من ${u.quotaGB} جيجا`); queueTelegram(`📊 <b>الباقة قربت تخلص:</b> ${escH(name)} على ${escH(label(d))} — ${((u.mrx + u.mtx) / 1e9).toFixed(1)} من ${u.quotaGB} جيجا`); }
          }
          Object.assign(o, { t: now, rx, tx, running, disabled, type: i.type, comment: i.comment || '' });
        }
        T.at = now;
      } catch (e) { T.error = e.message; }
    });
  } finally { trafficBusy = false; }
}

/* ======================= اكتشاف الأجهزة ======================= */
let disc = { running: false, done: 0, total: 0, found: [], startedAt: 0, endedAt: 0, error: null };
function stopDiscovery() { disc.stop = true; }
async function runDiscovery(ranges, opts = {}) {
  if (disc.running) return;
  let ips = [...new Set([...ranges.flatMap(expandRange), ...(opts.extraIps || [])])];
  // لو «تخطّى .1» شغّال، نفحص الـ .1 برضه بس ناخد منه المايكروتك بس (البوابة) ونرمي الباقي
  disc = { running: true, done: 0, total: ips.length, found: [], startedAt: Date.now(), endedAt: 0, error: null, stop: false, ranges };
  const known = new Set(Object.values(db.devices).map(d => d.ip));
  try {
    await pool(ips, NATIVE() ? 40 : 80, async ip => {
      if (disc.stop) return;
      try {
        const f = await fingerprint(ip, opts.timeout || 900);
        if (f) { f.known = known.has(ip); f.family = f.family || (f.ports.includes(22) ? null : 'generic'); if (opts.skipGw && ip.endsWith('.1') && f.family !== 'mikrotik') return; disc.found.push(f); }
      } catch {}
      disc.done++;
    });
    // لو الراوتر قالنا نوع الجهاز/الاسم/الماك (من ARP والجيران) نستفيد منه قبل ما نكمّل
    if (opts.hints) for (const f of disc.found) { const h = opts.hints[f.ip]; if (h) { if ((!f.family || f.family === 'generic') && h.family) f.family = h.family; if (!f.mac && h.mac) f.mac = h.mac; if (!f.hostname && h.hostname) f.hostname = h.hostname; } }
    // تفاصيل بالـ SSH/API للي لسه نوعه مش معروف أو محتاج موديل
    if (!disc.stop && opts.deep !== false) await pool(disc.found.filter(f => !f.known && f.family !== 'generic'), NATIVE() ? 6 : 12, async f => {
      if (disc.stop) return;
      const det = await details({ ip: f.ip, family: f.family === 'realtek' || f.family === 'mikrotik' ? f.family : (f.family || null), ports: f.ports }).catch(e => ({ ok: false, error: e.message }));
      if (det.ok) { f.family = det.detected || f.family || 'generic'; Object.assign(f, { hostname: det.hostname, model: det.model, firmware: det.firmware, mac: det.mac, credIdx: det.credIdx, uptime: det.uptime }); }
      else { f.authFail = det.authFail; f.error = det.error; if (!f.family) f.family = 'generic'; }
    });
    for (const f of disc.found) if (!f.family) f.family = 'generic';
    // ضيف المايكروتك اللي اتلقى أوتوماتيك (من غير تكرار نفس الراوتر على أكتر من IP)
    if (!disc.stop && opts.autoMik !== false) {
      const seen = new Set(Object.values(db.devices).filter(d => d.family === 'mikrotik').map(d => (d.hostname || '').toLowerCase()).filter(Boolean));
      for (const f of disc.found.filter(x => x.family === 'mikrotik' && !x.known)) {
        const h = (f.hostname || '').toLowerCase();
        if (h && seen.has(h)) { f.known = true; continue; } // نفس الراوتر على IP تاني
        if (h) seen.add(h);
        const added = addDevices([{ ip: f.ip, family: 'mikrotik', hostname: f.hostname, model: f.model, firmware: f.firmware, mac: f.mac, credIdx: f.credIdx }], { role: 'router' });
        for (const d of added) { d.monitorTraffic = true; d.discoveredAt = Date.now(); f.known = true; f.autoAdded = true; }
      }
      saveDb();
    }
  } catch (e) { disc.error = e.message; }
  disc.found.sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));
  disc.running = false; disc.endedAt = Date.now();
  db.discovery = { at: disc.endedAt, ranges, found: disc.found };
  saveDb();
}
// اكتشاف من جيران المايكروتك (MNDP/CDP/LLDP) — بيجيب الهوية والمنصة والماك والـ IP
/* ---------- الأجهزة اللي بتعلن عن نفسها (MNDP المايكروتك + اكتشاف Ubiquiti + جيران المايكروتك) ---------- */
function noteDetected(x) {
  const key = x.mac || x.ip; if (!key) return;
  const o = db.detected[key] = Object.assign(db.detected[key] || { firstSeen: Date.now() }, Object.fromEntries(Object.entries(x).filter(([, v]) => v != null && v !== '')));
  o.lastSeen = Date.now();
}
function parseTlv(buf, start, hdr) {
  const out = []; let i = start;
  while (i + hdr + 2 <= buf.length) { const t = hdr === 2 ? buf.readUInt16BE(i) : buf[i]; const l = buf.readUInt16BE(i + hdr); out.push([t, buf.subarray(i + hdr + 2, i + hdr + 2 + l)]); i += hdr + 2 + l; }
  return out;
}
const macStr = b => [...b].map(x => x.toString(16).padStart(2, '0')).join(':');
let passiveOn = false;
function startPassive() {
  if (NATIVE() || passiveOn) return; passiveOn = true;
  let dgram; try { dgram = require('dgram'); } catch { return; }
  // MikroTik MNDP: الأجهزة بتبعت كل دقيقة على UDP 5678
  try {
    const m = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    m.on('message', (b, r) => { try { const x = { ip: r.address, via: 'MNDP (مايكروتك)', family: 'mikrotik' }; for (const [t, v] of parseTlv(b, 4, 2)) { if (t === 1 && v.length === 6) x.mac = macStr(v); if (t === 5) x.hostname = v.toString(); if (t === 7) x.firmware = 'RouterOS ' + v.toString(); if (t === 8) x.platform = v.toString(); if (t === 12) x.model = v.toString(); if (t === 17 && v.length === 4) x.ip = [...v].join('.'); } noteDetected(x); } catch {} });
    m.on('error', () => {}); m.bind(5678, () => { try { m.setBroadcast(true); } catch {} });
  } catch {}
  // Ubiquiti discovery: بنسأل على UDP 10001 وهما بيردوا
  try {
    const u = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    u.on('message', (b, r) => { try { if (b.length < 4 || b[0] !== 1) return; const x = { ip: r.address, via: 'Ubiquiti', family: 'airos' }; for (const [t, v] of parseTlv(b, 4, 1)) { if ((t === 1 || t === 2) && v.length >= 6) x.mac = macStr(v.subarray(0, 6)); if (t === 2 && v.length >= 10) x.ip = [...v.subarray(6, 10)].join('.'); if (t === 3) x.firmware = v.toString(); if (t === 11) x.hostname = v.toString(); if (t === 12 || t === 20) x.model = v.toString(); if (t === 13) x.ssid = v.toString(); } noteDetected(x); } catch {} });
    u.on('error', () => {});
    u.bind(0, () => { try { u.setBroadcast(true); } catch {} const ask = () => { try { u.send(Buffer.from([1, 0, 0, 0]), 10001, '255.255.255.255'); } catch {} }; ask(); setInterval(ask, 120e3); });
  } catch {}
}
async function neighborsToDetected() {
  try { for (const n of await neighborDiscovery()) if (n.ip) noteDetected({ ip: n.ip, mac: n.mac, hostname: n.hostname, model: n.model, firmware: n.firmware, family: n.family, via: 'جيران ' + n.via }); } catch {}
}
async function neighborDiscovery() {
  const out = [];
  for (const d of Object.values(db.devices).filter(x => x.family === 'mikrotik' && x.state !== 'down')) {
    const c = credList('mikrotik', d)[0]; if (!c) continue;
    try {
      const [nb] = await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/ip/neighbor/print']]);
      for (const n of nb) {
        const ip = n.address || n['address4']; if (!ip || !isIp(ip)) continue;
        const plat = String(n.platform || '') + ' ' + String(n.board || '') + ' ' + String(n.version || '');
        const family = /mikrotik|routeros/i.test(plat) ? 'mikrotik' : /openwrt|lede/i.test(plat) ? 'openwrt' : /ubnt|ubiquiti|airos/i.test(plat) ? 'airos' : /dd-wrt/i.test(plat) ? 'ddwrt' : 'generic';
        out.push({ ip, family, hostname: n.identity, model: n.board || n.platform, firmware: n.version, mac: normMac(n['mac-address']), via: label(d), iface: n.interface, viaId: d.id, known: Object.values(db.devices).some(x => x.ip === ip) });
      }
    } catch (e) { out.push({ error: `${label(d)}: ${e.message}` }); }
  }
  return out;
}
// بيسحب كل الأجهزة اللي البوابة/المايكروتك شايفاها أوتوماتيك: ARP (كل جهاز عليه IP) + الجيران + حجوزات DHCP
// بيرجّع { hints, neighborIps }:
//  - neighborIps = أجهزة شبكة حقيقية بتعلن عن نفسها (الجيران MNDP/CDP/LLDP = راوترات وأكسسات) — دي بس اللي بنضيفها كمرشحين
//  - hints = معلومات مساعدة (ماك/اسم) من ARP وحجوزات DHCP كمان — بتفيد في تعريف الأجهزة اللي لقيناها،
//    بس مش بتتضاف كأجهزة لأنها مليانة عملاء الهوت سبوت (موبايلات) اللي بياخدوا IP من المايكروتك
async function pullFromRouters(ranges = []) {
  const hints = {}, neighborIps = new Set(), arpIps = new Set(), leaseIps = new Set();
  const add = (ip, x = {}) => { if (!isIp(ip)) return; hints[ip] = Object.assign(hints[ip] || {}, Object.fromEntries(Object.entries(x).filter(([, v]) => v != null && v !== ''))); };
  const famOf = p => /mikrotik|routeros/i.test(p) ? 'mikrotik' : /openwrt|lede/i.test(p) ? 'openwrt' : /ubnt|ubiquiti|airos/i.test(p) ? 'airos' : /dd-wrt/i.test(p) ? 'ddwrt' : null;
  const one = async (ip, port, c) => {
    let any = false;
    // ARP = كل جهاز عليه IP (أكسسات + عملاء) — بنعرف منه الشبكة كلها
    try { const [a] = await ros(ip, port, c.user, c.pass, [['/ip/arp/print']], 8); for (const x of a || []) { if (!isIp(x.address)) continue; arpIps.add(x.address); add(x.address, { mac: normMac(x['mac-address']) }); } any = true; }
    catch (e) { if (authErr(e.message)) return false; }
    // الجيران = أجهزة شبكة حقيقية بتعلن عن نفسها
    try { const [n] = await ros(ip, port, c.user, c.pass, [['/ip/neighbor/print']], 8); for (const x of n || []) { const nip = x.address || x['address4']; if (!isIp(nip)) continue; neighborIps.add(nip); add(nip, { mac: normMac(x['mac-address']), hostname: x.identity, family: famOf(`${x.platform || ''} ${x.board || ''} ${x.version || ''}`) }); } any = true; } catch {}
    // حجوزات DHCP = العملاء — بنعرف منها سَبنِت العملاء علشان نستبعده
    try { const [l] = await ros(ip, port, c.user, c.pass, [['/ip/dhcp-server/lease/print']], 8); for (const x of l || []) { if (isIp(x.address)) leaseIps.add(x.address); add(x.address, { mac: normMac(x['mac-address']), hostname: x['host-name'] }); } } catch {}
    return any;
  };
  const done = new Set();
  // المايكروتكات المضافة عندنا
  for (const d of Object.values(db.devices).filter(x => x.family === 'mikrotik')) { const c = credList('mikrotik', d)[0]; if (c && await one(d.ip, d.apiPort || 8728, c)) done.add(d.ip); }
  // بوابات الرينجات (x.x.x.1) اللي لسه مش مضافة — نجرّبها مايكروتك بكل يوزرات الـ API المعروفة
  const gws = [...new Set(ranges.map(r => (expandRange(r)[0] || '').replace(/\.\d+$/, '.1')))].filter(gw => isIp(gw) && !done.has(gw));
  for (const gw of gws) for (const c of credList('mikrotik', { ip: gw })) { if (await one(gw, 8728, c)) { done.add(gw); break; } }
  // سَبنِتات العملاء = اللي فيها حجوزات DHCP (الهوت سبوت). الأجهزة = ARP اللي مش في سَبنِت عملاء.
  // أمان: ناخد ARP كأجهزة بس لو عرفنا سَبنِت العملاء (فيه حجوزات) علشان نقدر نستبعدهم؛ غير كده نكتفي بالجيران
  const clientNets = new Set([...leaseIps].map(ip => ip.replace(/\.\d+$/, '')));
  const apIps = clientNets.size ? [...arpIps].filter(ip => !clientNets.has(ip.replace(/\.\d+$/, ''))) : [];
  return { hints, neighborIps: [...neighborIps], apIps, clientNets: [...clientNets] };
}
function addDevices(items, base = {}) {
  const added = [];
  for (const it of items) {
    if (!isIp(it.ip)) continue;
    let d = Object.values(db.devices).find(x => x.ip === it.ip);
    if (!d) { d = { id: uid(), ip: it.ip, createdAt: Date.now(), tags: [], check: { type: 'auto' }, state: 'unknown' }; db.devices[d.id] = d; added.push(d); }
    for (const k of ['family', 'hostname', 'model', 'firmware', 'mac', 'credIdx', 'uptime', 'ports', 'title']) if (it[k] != null && it[k] !== '') d[k] = it[k];
    if (base.siteId) d.siteId = base.siteId;
    if (base.role) d.role = base.role;
    if (base.parentId && base.parentId !== d.id) d.parentId = base.parentId;
    else if (it.viaId && !d.parentId && it.viaId !== d.id) d.parentId = it.viaId;
    if (base.tags) d.tags = [...new Set([...(d.tags || []), ...base.tags])];
    if (!d.role) d.role = d.family === 'mikrotik' ? 'router' : ['openwrt', 'ddwrt', 'realtek'].includes(d.family) ? 'ap' : d.family === 'airos' ? 'bridge' : 'other';
  }
  autoParents();
  saveDb();
  return added;
}
// تسلسل تلقائي: الجهاز اللي شايف التاني كـ Station على الوايرلس يبقى أبوه، وإلا بوابة الرينج (x.x.x.1)
function autoParents() {
  const devs = Object.values(db.devices); const macOwner = {};
  for (const d of devs) { if (d.mac) macOwner[d.mac] = d.id; for (const i of d.ifaces || []) macOwner[i.mac] = d.id; }
  for (const ap of devs) for (const r of ap.radios || []) for (const st of r.stations || []) {
    const ch = db.devices[macOwner[st.mac]]; if (!ch || ch.id === ap.id || ch.parentLocked) continue;
    ch.parentId = ap.id; ch.linkSignal = st.signal ?? null; ch.linkType = 'wifi';
  }
  const byIp = {}; for (const d of devs) byIp[d.ip] = d;
  for (const d of devs) {
    if (d.parentId || d.parentLocked) continue;
    const gw = d.ip.replace(/\.\d+$/, '.1'); const g = byIp[gw];
    if (g && g.id !== d.id && g.family !== 'generic') d.parentId = g.id;
  }
  for (const d of devs) { const seen = new Set([d.id]); let p = d.parentId; while (p) { if (seen.has(p)) { d.parentId = null; break; } seen.add(p); p = db.devices[p]?.parentId; } }
}

/* ======================= تشغيل الأجهزة (ريستارت / أوامر) ======================= */
const REBOOT_SH = `(command -v setsid >/dev/null 2>&1 && setsid sh -c 'sleep 2; reboot' || nohup sh -c 'sleep 2; reboot') </dev/null >/dev/null 2>&1 & echo REBOOTING`;
async function shellOn(d, cmd, timeout = 25000) {
  let last = 'مفيش يوزر مناسب';
  const viaTelnet = d.family === 'realtek' && !(d.ports || []).includes(22) && (d.ports || []).includes(23);
  for (const c of credList(d.family, d)) {
    try {
      const out = viaTelnet ? await telnetExec(d.ip, c.user, c.pass, cmd, timeout) : await sshExec(d.ip, c.user, c.pass, cmd, timeout);
      if (c.i >= 0 && d.credIdx !== c.i) { d.credIdx = c.i; saveDb(); }
      return out;
    } catch (e) {
      last = e.message;
      if (!authErr(e.message)) { if (d.family === 'realtek' && !viaTelnet && (d.ports || []).includes(23)) { try { return await telnetExec(d.ip, c.user, c.pass, cmd, timeout); } catch (e2) { last = e2.message; } } break; }
    }
  }
  throw new Error(last);
}
const ACTIONS = {
  reboot: { name: 'ريستارت', families: ['openwrt', 'realtek', 'ddwrt', 'airos', 'mikrotik'] },
  command: { name: 'أمر SSH', families: ['openwrt', 'realtek', 'ddwrt', 'airos'] },
  wifi: { name: 'إعادة تشغيل الوايرلس', families: ['openwrt', 'ddwrt'] },
  refresh: { name: 'تحديث البيانات', families: ['openwrt', 'realtek', 'ddwrt', 'airos', 'mikrotik'] },
  backupcfg: { name: 'نسخة من الإعدادات', families: ['openwrt', 'mikrotik'] },
  check: { name: 'فحص الاتصال', families: ['openwrt', 'realtek', 'ddwrt', 'airos', 'mikrotik', 'generic'] },
};
// مجموعات الفيرموير: لو جهاز سوفته/موديله بيطابق مجموعة ليها أمر ريستارت خاص، بنستخدمه
function fwGroupOf(d) {
  const txt = [d.firmware, d.model, d.hostname, d.title].filter(Boolean).join(' ').toLowerCase();
  return (db.groups.firmware || []).find(g => g.match && txt.includes(String(g.match).toLowerCase())) || null;
}
const shq = x => `'${String(x).replace(/'/g, `'\\''`)}'`;
async function doAction(d, action, cmd) {
  if (!ACTIONS[action]) throw new Error('أمر مش معروف');
  if (!ACTIONS[action].families.includes(d.family)) throw new Error(`مش متاح لـ ${FAMILIES[d.family]?.name || d.family}`);
  if (action === 'check') { const r = await checkDevice(d); if (r == null) throw new Error('مش رادد'); return `رادد ${Math.round(r)}ms`; }
  if (action === 'refresh') {
    const det = await details(d);
    if (!det.ok) { d.authFail = det.authFail; d.error = det.error; saveDb(); throw new Error(det.error); }
    const { ok, detected, ...info } = det; if (detected && detected !== d.family && d.family !== 'mikrotik') d.family = detected;
    Object.assign(d, info, { authFail: false, error: null, refreshedAt: Date.now() }); autoParents(); saveDb();
    return [d.hostname, d.model, d.firmware].filter(Boolean).join(' · ') || 'تمام';
  }
  if (d.family === 'mikrotik') {
    const c = credList('mikrotik', d)[0]; if (!c) throw new Error('مفيش يوزر مايكروتك');
    if (action === 'reboot') { try { await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/system/reboot']], 6); } catch (e) { if (authErr(e.message)) throw e; } return 'اتبعت أمر الريستارت'; }
    if (action === 'backupcfg') {
      const [ex] = await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/system/identity/print'], ['/ip/address/print'], ['/interface/print']]).then(r => [r]);
      const txt = JSON.stringify({ identity: ex[0], addresses: ex[1], interfaces: ex[2].map(i => ({ name: i.name, type: i.type, comment: i.comment, disabled: i.disabled })) }, null, 1);
      saveConfig(d, txt, 'json'); return `اتحفظت (${txt.length} حرف)`;
    }
  }
  const fw = fwGroupOf(d);
  if (action === 'reboot' && fw?.rebootCmd && d.family !== 'mikrotik') { await shellOn(d, `(command -v setsid >/dev/null 2>&1 && setsid sh -c ${shq('sleep 2; ' + fw.rebootCmd)} || nohup sh -c ${shq('sleep 2; ' + fw.rebootCmd)}) </dev/null >/dev/null 2>&1 & echo REBOOTING`, 15000).catch(e => { if (!/closed|timeout|ECONNRESET/i.test(e.message)) throw e; }); return `اتبعت أمر الريستارت (${fw.name})`; }
  if (action === 'reboot') { await shellOn(d, d.family === 'realtek' ? 'reboot' : REBOOT_SH, 15000).catch(e => { if (!/closed|timeout|ECONNRESET/i.test(e.message)) throw e; }); return 'اتبعت أمر الريستارت'; }
  if (action === 'wifi') return (await shellOn(d, d.family === 'openwrt' ? 'wifi reload 2>/dev/null || wifi; echo OK' : 'stopservice nas; stopservice wlconf; startservice wlconf; startservice nas; echo OK')).trim().slice(-500);
  if (action === 'backupcfg') { const txt = await shellOn(d, 'uci export 2>/dev/null', 30000); if (!/config /.test(txt)) throw new Error('مقدرش يقرا الإعدادات'); saveConfig(d, txt, 'uci'); return `اتحفظت (${txt.length} حرف)`; }
  if (action === 'command') { if (!String(cmd || '').trim()) throw new Error('اكتب الأمر'); return (await shellOn(d, cmd, 60000)).slice(-4000); }
}
function saveConfig(d, txt, type) {
  const L = db.configs[d.id] = db.configs[d.id] || [];
  L.unshift({ at: Date.now(), type, size: txt.length, data: enc(txt) }); if (L.length > 10) L.length = 10; saveDb();
}
function resolveTarget(t = {}) {
  const all = Object.values(db.devices);
  let list;
  switch (t.type) {
    case 'ids': list = all.filter(d => (t.value || []).includes(d.id)); break;
    case 'site': list = all.filter(d => d.siteId === t.value); break;
    case 'tag': list = all.filter(d => (d.tags || []).includes(t.value)); break;
    case 'role': list = all.filter(d => d.role === t.value); break;
    case 'family': list = all.filter(d => d.family === t.value); break;
    case 'all': list = all; break;
    default: list = [];
  }
  return list;
}
// الأبعد في التسلسل الأول — علشان ريستارت جهاز مايقطعش اللي وراه قبل ما يوصلهم الأمر
const depth = d => ancestors(d).length;

// رسالة الخطأ بالعربي وسببها
function errAr(m) {
  m = String(m || '');
  if (/All configured authentication|auth|password|denied|cannot log/i.test(m)) return 'الباسورد غلط — ضيف باسورد الجهاز ده في الإعدادات ← اليوزرات';
  if (/ECONNREFUSED/.test(m)) return 'الجهاز بيرد بس SSH مقفول عليه (بورت 22)';
  if (/EHOSTUNREACH|ENETUNREACH|No route/i.test(m)) return 'مفيش طريق للجهاز (مش واصل)';
  if (/timeout|timed out|ETIMEDOUT/i.test(m)) return 'الجهاز مارادش في الوقت — غالبًا واقع أو مشغول';
  if (/ECONNRESET|closed|not established/i.test(m)) return 'الاتصال اتقفل قبل ما يكمّل';
  return m;
}
const jobs = [];
// «أمر للكل مرة واحدة» — على مرحلتين:
//  1) نتأكد إن كل جهاز واصل والدخول عليه شغال (من غير ما نرستر حاجة)
//  2) بعد المهلة: نبعت أمر ريستارت حقيقي وفوري للكل اللي اتأكدوا دفعة واحدة من السيرفر
// كده الريستارت بيحصل فعلًا (مش «sleep; reboot» في الخلفية اللي بيموت لما SSH يقفل)،
// وبيحصل لكلهم مع بعض فترتيب السلسلة مش مهم.
async function runBroadcast({ ids, delaySec = 30, by = 'manual', name = 'ريستارت للكل مرة واحدة' }) {
  const list = ids.map(id => db.devices[id]).filter(d => d && ACTIONS.reboot.families.includes(d.family));
  delaySec = Math.max(10, delaySec);
  const at = Date.now() + delaySec * 1000;
  const job = { id: uid(), action: 'reboot', name, total: list.length, done: 0, ok: 0, fail: 0, results: [], startedAt: Date.now(), endedAt: 0, by, running: true, rebootAt: at, phase: 'confirm' };
  jobs.unshift(job); if (jobs.length > 40) jobs.length = 40;
  (async () => {
    // ===== المرحلة 1: نتأكد مين واصل فعلًا (من غير ريستارت) =====
    const ready = [];
    await pool(list, 24, async d => {
      const r = { id: d.id, name: label(d), ip: d.ip };
      try {
        if (d.family === 'mikrotik') {
          const c = credList('mikrotik', d)[0]; if (!c) throw new Error('مفيش يوزر مايكروتك');
          await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/system/identity/print']], 6); // نتأكد إن الدخول شغال
        } else {
          const out = await shellOn(d, 'echo RDY', 12000);
          if (!/RDY/.test(out)) throw new Error('مأكدش إنه واصل');
        }
        r.ok = true; r.out = `جاهز — هيرستر مع الكل بعد ${Math.max(2, Math.round((at - Date.now()) / 1000))} ثانية`;
        ready.push({ d, r }); job.ok++;
      } catch (e) { r.ok = false; r.out = errAr(e.message); job.fail++; }
      job.done++; job.results.push(r);
    });
    job.confirmed = ready.length;
    // ===== استنى لحد الموعد المحدد عشان الكل يرستر مع بعض =====
    job.phase = 'wait';
    await new Promise(res => setTimeout(res, Math.max(0, at - Date.now())));
    // ===== المرحلة 2: أمر ريستارت فوري وحقيقي للكل دفعة واحدة =====
    job.phase = 'reboot';
    await pool(ready, 32, async ({ d, r }) => {
      try {
        if (d.family === 'mikrotik') {
          const c = credList('mikrotik', d)[0];
          await ros(d.ip, d.apiPort || 8728, c.user, c.pass, [['/system/reboot']], 6).catch(() => {});
        } else {
          // أمر فوري مباشر (مش في الخلفية) — reboot بيسلّم لـ init فميموتش لما SSH يقفل
          const fw = fwGroupOf(d); const rb = fw?.rebootCmd || 'reboot';
          await shellOn(d, rb, 10000);
        }
        r.out = 'اترستر ✅';
      } catch (e) {
        // قفل الاتصال وقت الريستارت متوقع — ده معناه إنه بدأ يرستر فعلًا
        if (/closed|timeout|ETIMEDOUT|ECONNRESET|not established|ended|disconnect/i.test(e.message)) { r.out = 'اترستر ✅'; }
        else { r.ok = false; r.out = errAr(e.message); job.ok--; job.fail++; }
      }
    });
    job.sentAt = Date.now();
    job.running = false; job.endedAt = Date.now(); job.phase = 'done';
    db.jobs.unshift({ ...job, results: job.results.slice(0, 300) }); if (db.jobs.length > 60) db.jobs.length = 60;
    addInbox(job.fail ? 'warn' : 'info', null, `${name}: ${job.ok} من ${job.total} اترستروا`, job.results.filter(r => !r.ok).map(r => `${r.name} (${r.ip}): ${r.out}`).join('\n'));
    if (db.settings.telegram.notifyReboot) queueTelegram(`🔄 <b>${escH(name)}</b>\n✅ ${job.ok} من ${job.total} اترستروا${job.fail ? `\n❌ مش واصل: ${job.results.filter(r => !r.ok).slice(0, 10).map(r => escH(r.name)).join('، ')}` : ''}`);
    saveDb();
  })();
  return job;
}

async function runJob({ action, target, cmd, gapSec = 3, by = 'system', name }) {
  const list = resolveTarget(target).filter(d => ACTIONS[action]?.families.includes(d.family)).sort((a, b) => depth(b) - depth(a));
  const job = { id: uid(), action, name: name || ACTIONS[action]?.name, total: list.length, done: 0, ok: 0, fail: 0, results: [], startedAt: Date.now(), endedAt: 0, by, running: true };
  jobs.unshift(job); if (jobs.length > 40) jobs.length = 40;
  (async () => {
    const parallel = action === 'reboot' ? 1 : 8;
    // الريستارت بالترتيب (من آخر السلسلة لأولها)، باقي الأوامر بالتوازي
    await pool(list, parallel, async d => {
      const r = { id: d.id, name: label(d), ip: d.ip };
      try { if (action === 'reboot' && (d.state === 'down' || d.state === 'affected')) throw new Error(d.state === 'down' ? 'الجهاز واقع — مش هينفع يوصله الأمر' : 'مش واصل بسبب الجهاز اللي قبله'); r.out = await doAction(d, action, cmd); r.ok = true; job.ok++; } catch (e) { r.ok = false; r.out = errAr(e.message); job.fail++; }
      job.done++; job.results.push(r);
      if (action === 'reboot' && gapSec > 0 && job.done < list.length) await new Promise(res => setTimeout(res, gapSec * 1000));
    });
    job.running = false; job.endedAt = Date.now();
    db.jobs.unshift({ ...job, results: job.results.slice(0, 300) }); if (db.jobs.length > 60) db.jobs.length = 60;
    if (action === 'reboot' && list.length) {
      addInbox(job.fail ? 'warn' : 'info', null, `${job.name}: ${job.ok} من ${job.total} تمام`, job.results.filter(r => !r.ok).map(r => `${r.name}: ${r.out}`).join('\n'));
      if (db.settings.telegram.notifyReboot) queueTelegram(`🔄 <b>${escH(job.name)}</b>\n✅ ${job.ok} من ${job.total}${job.fail ? `\n❌ فشل: ${job.results.filter(r => !r.ok).slice(0, 10).map(r => escH(r.name)).join('، ')}` : ''}`);
    }
    saveDb();
  })();
  return job;
}
// الريستارت المجدول — بيتشيّك كل 20 ثانية

/* ======================= الريستارت الذكي ======================= */
// في المواعيد اللي بتحددها: ريستارت لكل الأجهزة من آخر السلسلة لأولها، بيتخطى الواقع، وبعدها بيتأكد إن كله رجع
let smartLast = null;
function smartList(S = db.settings.smart) {
  return Object.values(db.devices).filter(d => !d.paused && S.families.includes(d.family) && ACTIONS.reboot.families.includes(d.family) && (!S.siteId || d.siteId === S.siteId));
}
async function runSmart(by = 'schedule') {
  const S = db.settings.smart; const all = smartList(S);
  const skipped = [];
  const ids = all.filter(d => {
    if (d.state !== 'up') { skipped.push({ name: label(d), ip: d.ip, why: 'واقع' }); return false; }
    if (S.minUptimeH > 0 && d.uptime && d.uptime < S.minUptimeH * 3600) { skipped.push({ name: label(d), ip: d.ip, why: `عمل ريستارت من ${fmtDur(d.uptime)}` }); return false; }
    return true;
  }).map(d => d.id);
  if (!ids.length) { addInbox('warn', null, 'الريستارت الذكي: مفيش أجهزة تتعمل', skipped.length ? `اتخطى ${skipped.length} جهاز` : ''); return null; }
  const job = S.mode === 'all'
    ? await runBroadcast({ ids, delaySec: S.delaySec || 30, by, name: 'الريستارت الذكي (للكل مرة واحدة)' })
    : await runJob({ action: 'reboot', target: { type: 'ids', value: ids }, gapSec: S.gapSec, by, name: 'الريستارت الذكي (بالسلسلة)' });
  smartLast = { at: Date.now(), jobId: job.id, total: ids.length, skipped, verify: null };
  db.meta.smartLast = smartLast;
  if (S.verify) {
    // بعد ما الريستارت يخلص بـ 4 دقايق: نتأكد مين رجع ومين لأ
    const wait = setInterval(async () => {
      if (job.running) return; clearInterval(wait);
      setTimeout(async () => {
        await monitorTick();
        const ok = job.results.filter(r => r.ok).map(r => db.devices[r.id]).filter(Boolean);
        const notBack = ok.filter(d => d.state !== 'up');
        smartLast.verify = { at: Date.now(), back: ok.length - notBack.length, notBack: notBack.map(d => ({ id: d.id, name: label(d), ip: d.ip })) };
        db.meta.smartLast = smartLast; saveDb();
        const txt = `✅ رجع ${ok.length - notBack.length} من ${ok.length}${notBack.length ? `\n❌ مارجعش: ${notBack.slice(0, 15).map(d => `${label(d)} (${d.ip})`).join('، ')}` : ''}${skipped.length ? `\n⏭️ اتخطى ${skipped.length}` : ''}`;
        addInbox(notBack.length ? 'crit' : 'ok', null, `الريستارت الذكي خلص`, txt);
        queueTelegram(`🔄 <b>الريستارت الذكي خلص</b>\n${escH(txt)}`, !!notBack.length);
      }, 4 * 60e3);
    }, 5000);
  }
  saveDb();
  return job;
}
function scheduleTick() {
  const now = new Date(); const hm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
  const day = now.getDay(); const key = now.toISOString().slice(0, 10) + ' ' + hm;
  for (const s of db.schedules) {
    if (!s.enabled || s.time !== hm || (s.days?.length && !s.days.includes(day)) || s.lastKey === key) continue;
    s.lastKey = key; s.lastRun = Date.now();
    runJob({ action: s.action || 'reboot', target: s.target, cmd: s.cmd, gapSec: s.gapSec ?? 5, by: 'schedule', name: `مجدول: ${s.name}` });
  }
  const SM = db.settings.smart; const smKey = 'smart ' + key;
  if (SM.enabled && SM.times.includes(hm) && (!SM.days.length || SM.days.includes(day)) && db.meta.smartKey !== smKey) { db.meta.smartKey = smKey; runSmart('schedule'); }
  if (db.settings.autoBackup) {
    const today = now.toISOString().slice(0, 10);
    if (db.meta.lastAutoBackup !== today && now.getHours() >= 3) { db.meta.lastAutoBackup = today; try { localBackup('auto'); } catch (e) { console.error('backup', e.message); } }
  }
}

/* ======================= الأجهزة المعلّقة (عميل معلّق على أكسس) ======================= */
// بيقرا العملاء من كل أكسس OpenWrt شغال: عميل ظاهر على أكتر من أكسس = معلّق على القديم، أو عميل مفيش منه داتا من مدة طويلة
const STUCK_SH = `for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do echo "@@IF $i $(iwinfo $i info 2>/dev/null | awk -F'"' '/ESSID/{print $2; exit}')"; iw dev $i station dump 2>/dev/null | grep -E '^Station|inactive time:|signal:|connected time:|rx bytes:|tx bytes:'; done; echo "@@MACS"; cat /sys/class/net/*/address 2>/dev/null`;
let stuckRun = { running: false, done: 0, total: 0 };
const isAp = d => ['openwrt'].includes(d.family) && !d.paused;
async function stuckScan(by = 'manual') {
  if (stuckRun.running) return;
  const aps = Object.values(db.devices).filter(d => isAp(d) && d.state === 'up');
  stuckRun = { running: true, done: 0, total: aps.length, startedAt: Date.now() };
  const seen = {}, apMacs = new Set(), errors = [];
  for (const d of Object.values(db.devices)) { if (d.mac) apMacs.add(d.mac); for (const i of d.ifaces || []) apMacs.add(i.mac); }
  await pool(aps, NATIVE() ? 10 : 20, async ap => {
    try {
      const out = await shellOn(ap, STUCK_SH, 20000);
      let r = null, st = null, inMacs = false; ap.wifiIfs = [];
      for (const raw of out.split('\n')) {
        const l = raw.trim(); let m;
        if (l === '@@MACS') { inMacs = true; continue; }
        if (inMacs) { if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(l)) apMacs.add(normMac(l)); continue; }
        if ((m = l.match(/^@@IF (\S+)\s*(.*)$/))) { r = { ifname: m[1], ssid: m[2] }; ap.wifiIfs.push(r.ifname); continue; }
        if ((m = l.match(/^Station\s+([0-9a-f:]{17})/i))) { st = { mac: normMac(m[1]), apId: ap.id, ifname: r?.ifname, ssid: r?.ssid }; (seen[st.mac] = seen[st.mac] || []).push(st); continue; }
        if (!st) continue;
        if ((m = l.match(/inactive time:\s*(\d+)/))) st.inactiveMs = Number(m[1]);
        else if ((m = l.match(/^signal:\s*(-?\d+)/))) st.signal = Number(m[1]);
        else if ((m = l.match(/connected time:\s*(\d+)/))) st.connected = Number(m[1]);
        else if ((m = l.match(/rx bytes:\s*(\d+)/))) st.rxB = Number(m[1]);
        else if ((m = l.match(/tx bytes:\s*(\d+)/))) st.txB = Number(m[1]);
      }
      ap.clients = Object.values(seen).flat().filter(x => x.apId === ap.id).length;
    } catch (e) { errors.push({ id: ap.id, name: label(ap), ip: ap.ip, error: errAr(e.message) }); }
    stuckRun.done++;
  });
  const S = db.settings.stuck; const list = [];
  for (const [mac, arr0] of Object.entries(seen)) {
    if (apMacs.has(mac)) continue; // ده أكسس مش عميل
    const arr = arr0.slice().sort((a, b) => (a.inactiveMs ?? 1e9) - (b.inactiveMs ?? 1e9));
    const where = x => ({ apName: label(db.devices[x.apId]), apIp: db.devices[x.apId]?.ip });
    if (arr.length > 1) {
      const act = arr[0];
      for (const x of arr.slice(1)) list.push({ ...x, ...where(x), reason: 'dup', why: `ظاهر على ${arr.length} أكسس — شغال فعلًا على ${label(db.devices[act.apId])}`, activeOn: { ...where(act), signal: act.signal } });
    } else {
      const x = arr[0];
      if (x.inactiveMs != null && x.inactiveMs > S.idleSec * 1000) list.push({ ...x, ...where(x), reason: 'idle', why: `مفيش منه أي داتا من ${fmtDur(x.inactiveMs / 1000)}` });
    }
  }
  list.sort((a, b) => (a.reason === 'dup' ? 0 : 1) - (b.reason === 'dup' ? 0 : 1) || (b.inactiveMs || 0) - (a.inactiveMs || 0));
  db.stuck = { at: Date.now(), by, list, scanned: aps.length, clients: Object.keys(seen).filter(m => !apMacs.has(m)).length, errors };
  stuckRun.running = false;
  if (S.autoKick && list.length) { const r = await kickMany(list); addInbox('info', null, `اتفصل ${r.ok} عميل معلّق أوتوماتيك`, ''); }
  saveDb();
}
function kickCmd(ifname, mac) {
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) || !/^[\w.-]+$/.test(ifname || '')) throw new Error('بيانات غلط');
  return `ubus call hostapd.${ifname} del_client '{"addr":"${mac}","reason":5,"deauth":true,"ban_time":0}' >/dev/null 2>&1 || iw dev ${ifname} station del ${mac}; echo OK`;
}
// بيفصل كذا عميل — بيجمّعهم بالأكسس علشان يدخل على كل أكسس مرة واحدة
async function kickMany(items) {
  const byAp = {}; for (const it of items) { const d = db.devices[it.apId]; if (!d) continue; (byAp[it.apId] = byAp[it.apId] || []).push(it); }
  let ok = 0, fail = 0; const errors = [];
  await pool(Object.entries(byAp), 10, async ([apId, arr]) => {
    try { await shellOn(db.devices[apId], arr.map(x => kickCmd(x.ifname, x.mac)).join('; '), 20000); ok += arr.length; }
    catch (e) { fail += arr.length; errors.push(`${label(db.devices[apId])}: ${errAr(e.message)}`); }
  });
  if (db.stuck?.list) { const k = new Set(items.map(x => x.apId + x.mac)); db.stuck.list = db.stuck.list.filter(x => !k.has(x.apId + x.mac)); saveDb(); }
  return { ok, fail, errors };
}

/* ======================= فحص الأكسسات ======================= */
const HEALTH_SH = `echo "UP=$(cut -d' ' -f1 /proc/uptime)"; echo "LOAD=$(cut -d' ' -f1 /proc/loadavg)"; awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}END{if(t)print "MEM="int(100-a*100/t)}' /proc/meminfo; n=0; c=0; for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do n=$((n+1)); c=$((c+$(iw dev $i station dump 2>/dev/null | grep -c ^Station))); done; echo "WIFI=$n"; echo "CLI=$c"; echo "LOOP=$(dmesg 2>/dev/null | grep -ciE 'own address as source|loop detected')"`;
let apRun = { running: false, done: 0, total: 0 };
const isApLike = d => ['openwrt', 'ddwrt', 'airos', 'realtek'].includes(d.family) && !d.paused;
async function apCheck(by = 'manual') {
  if (apRun.running) return;
  const C = db.settings.apcheck; const aps = Object.values(db.devices).filter(isApLike);
  apRun = { running: true, done: 0, total: aps.length };
  const stuckBy = {}; for (const x of db.stuck?.list || []) stuckBy[x.apId] = (stuckBy[x.apId] || 0) + 1;
  const day = Date.now() - 86400e3; const flaps = {}; for (const i of db.incidents) if (i.start > day) flaps[i.deviceId] = (flaps[i.deviceId] || 0) + 1;
  const out = [];
  await pool(aps, NATIVE() ? 10 : 20, async d => {
    const P = []; const add = (lvl, t, fix) => P.push({ lvl, t, fix });
    // من سجل المراقبة: آخر ساعة
    const h = (db.history[d.id] || []).filter(x => x[0] > Date.now() - 3600e3);
    const lost = h.filter(x => x[1] == null).length; const loss = h.length ? Math.round(100 * lost / h.length) : 0;
    const rtts = h.map(x => x[1]).filter(x => x != null); const avg = rtts.length ? Math.round(rtts.reduce((a, b) => a + b, 0) / rtts.length) : null;
    if (d.state === 'down') add('crit', 'واقع — مش بيرد خالص', 'none');
    else if (d.state === 'affected') add('warn', `مش واصل بسبب ${label(db.devices[d.rootCause])} اللي قبله`, 'parent');
    if (d.state === 'up' && loss >= C.lossPct) add(loss >= 30 ? 'crit' : 'warn', `بيفصل ويرجع — ضاع ${loss}% من الفحوصات آخر ساعة`, 'reboot');
    if (d.state === 'up' && avg != null && avg > C.slowMs) add('warn', `بطيء في الرد — متوسط ${avg}ms`, 'reboot');
    if ((flaps[d.id] || 0) >= C.flaps) add('warn', `وقع ${flaps[d.id]} مرات آخر 24 ساعة`, 'reboot');
    if ((stuckBy[d.id] || 0) >= C.stuckPerAp) add('warn', `عليه ${stuckBy[d.id]} عميل معلّق`, 'kick');
    let info = {};
    if (d.state === 'up' && d.family !== 'realtek') {
      try {
        const txt = await shellOn(d, HEALTH_SH, 15000);
        for (const l of txt.split('\n')) { const m = l.trim().match(/^(\w+)=(.*)$/); if (m) info[m[1]] = m[2]; }
        const up = Number(info.UP) || 0, load = Number(info.LOAD) || 0, mem = Number(info.MEM) || 0, wifi = Number(info.WIFI), cli = Number(info.CLI) || 0;
        d.uptime = Math.floor(up) || d.uptime; d.load = load; if (mem) d.mem = { ...(d.mem || {}), usedPct: mem }; d.clients = cli;
        if (load > C.maxLoad) add('warn', `المعالج عليه حمل عالي (${load})`, 'reboot');
        if (mem > C.maxMemPct) add(mem > 93 ? 'crit' : 'warn', `الرام ممتلئة ${mem}%`, 'reboot');
        if (d.family === 'openwrt' && info.WIFI != null && wifi === 0) add('crit', 'الوايرلس مش شغال', 'wifi');
        if (Number(info.LOOP) > 0) add('warn', `فيه علامات لوب في الكابلات (${info.LOOP})`, 'none');
        if (up > C.oldDays * 86400) add('info', `شغال من ${Math.round(up / 86400)} يوم من غير ريستارت`, 'reboot');
        d.authFail = false;
      } catch (e) { if (authErr(e.message)) { d.authFail = true; add('warn', 'باسورد SSH غلط — ضيفه من الإعدادات ← اليوزرات', 'none'); } }
    }
    const rank = { crit: 3, warn: 2, info: 1 };
    const sev = P.reduce((a, p) => Math.max(a, rank[p.lvl]), 0);
    out.push({ id: d.id, name: label(d), ip: d.ip, family: d.family, state: d.state, siteId: d.siteId, loss, avg, uptime: d.uptime, load: d.load, mem: d.mem?.usedPct ?? null, clients: d.clients ?? null, stuck: stuckBy[d.id] || 0, problems: P, sev: ['ok', 'info', 'warn', 'crit'][sev], canReboot: d.state === 'up' && ACTIONS.reboot.families.includes(d.family), rootCause: d.rootCause || null });
    apRun.done++;
  });
  out.sort((a, b) => ({ crit: 0, warn: 1, info: 2, ok: 3 }[a.sev] - { crit: 0, warn: 1, info: 2, ok: 3 }[b.sev]) || ipToInt(a.ip) - ipToInt(b.ip));
  db.apcheck = { at: Date.now(), by, list: out };
  apRun.running = false; saveDb();
}

/* ======================= كشف اللوب + الماكات المكررة ======================= */
// فحص واحد بيدخل على كل أكسس OpenWrt ويجيب: الكروت وماكاتها، بورت النت (الأبلينك)، ورسايل اللوب من سجل الكيرنل
const L2_SH = `echo "UP=$(cut -d. -f1 /proc/uptime)"; gw=$(ip route 2>/dev/null | awk '/default/{print $3; exit}'); [ -z "$gw" ] && gw=$(uci -q get network.lan.gateway); mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); if [ -z "$mac" ] && [ -n "$gw" ]; then ping -c1 -W1 $gw >/dev/null 2>&1; mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); fi; up=""; [ -n "$mac" ] && up=$(bridge fdb show br br-lan 2>/dev/null | grep -i "$mac" | grep -v self | awk '{print $3; exit}'); [ -z "$up" ] && up=$(bridge fdb show br br-lan 2>/dev/null | grep -v -e self -e permanent | awk '{print $3}' | sort | uniq -c | sort -rn | awk '{print $2; exit}'); echo "UPLINK=$up"; for n in /sys/class/net/*; do b=$(basename $n); echo "IF $b $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null) $([ -e $n/brport ] && echo br || echo -)"; done; echo "##LOG"; dmesg 2>/dev/null | grep -iE "own address as source|loop detected|loop on port|storm" | tail -40`;
const SKIP_IF = /^(lo|ifb|gre|gretap|ip6|sit|teql|erspan|tun|wg|ppp|veth|docker|dummy|bond|imq)/;
// واجهات لاسلكية — «own address as source» عليها طبيعي في الريبيتر/WDS مش لوب حقيقي
const WL_IF = /(^|[-_])sta\d|wlan|wds|mesh|apcli|^ath\d|^ra\d|^wl\d|^phy\d/i;
const isLoopLine = l => /own address as source|loop detected|loop on port|storm/i.test(l);
const dmesgTs = l => { const m = String(l).match(/^\[\s*([\d.]+)\]/); return m ? Number(m[1]) : 0; };
const lineMac = l => (String(l).match(/addr:?\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})/i) || [])[1]?.toLowerCase() || null;
function loopPorts(lines) {
  const ports = new Set();
  for (const l of lines) { let m; if ((m = l.match(/received packet on (\S+) with own address/i))) ports.add(m[1].replace(/[,:]$/, '')); else if ((m = l.match(/loop (?:detected )?on (?:port )?(\S+)/i))) ports.add(m[1].replace(/[,:]$/, '')); }
  return [...ports];
}
let l2Run = { running: false, done: 0, total: 0 };
async function l2Scan(by = 'manual') {
  if (l2Run.running) return;
  const aps = Object.values(db.devices).filter(d => d.family === 'openwrt' && !d.paused && d.state === 'up');
  l2Run = { running: true, done: 0, total: aps.length };
  const res = {}, errors = [];
  await pool(aps, NATIVE() ? 10 : 20, async d => {
    try {
      const out = await shellOn(d, L2_SH, 20000);
      const [head, log = ''] = out.split('##LOG');
      const r = { up: Number((head.match(/UP=(\d+)/) || [])[1]) || 0, uplink: (head.match(/UPLINK=(\S+)/) || [])[1] || null, ifaces: [], log: log.split('\n').map(x => x.trim()).filter(isLoopLine) };
      for (const m of head.matchAll(/^IF (\S+) (\S+) (\S+) (\S+)$/gm)) r.ifaces.push({ ifname: m[1], mac: normMac(m[2]), state: m[3], br: m[4] === 'br' });
      res[d.id] = r; d.ifaces = r.ifaces.map(({ ifname, mac, state }) => ({ ifname, mac, state })); d.uplink = r.uplink; d.uptime = r.up;
    } catch (e) { errors.push({ id: d.id, name: label(d), ip: d.ip, error: errAr(e.message) }); }
    l2Run.done++;
  });
  db.l2 = { at: Date.now(), by, res, errors, scanned: aps.length };
  // تنبيه أوتوماتيك لو ظهر لوب جديد أو ماك مكرر جديد
  try {
    const seen = db.meta.l2Seen || { loops: [], dups: [] }; const L = loopReport(); const C = dupClusters(); const T = db.settings.telegram;
    const loops = [...L.local, ...L.upstream]; const newLoops = loops.filter(x => !seen.loops.includes(x.id + ':' + x.lastTs));
    for (const x of newLoops.filter(x => L.local.includes(x))) { addInbox('crit', db.devices[x.id], `لوب على ${x.name} 🔁`, `${x.ip}${x.ports.length ? ' — بورت ' + x.ports.join('، ') : ''}`); if (T.notifyLoop) queueTelegram(`🔁 <b>لوب:</b> ${escH(x.name)} (${x.ip})${x.ports.length ? ' — بورت ' + escH(x.ports.join('، ')) : ''}`, true); }
    const upNew = newLoops.filter(x => L.upstream.includes(x));
    if (upNew.length) { addInbox('crit', null, `لوب في الشبكة قبل ${upNew.length} أكسس 🔁`, L.source?.text || ''); if (T.notifyLoop) queueTelegram(`🔁 <b>لوب في الشبكة</b> قبل ${upNew.length} أكسس\n📍 ${escH(L.source?.text || '')}`, true); }
    const newDups = C.filter(c => !seen.dups.includes(c.key));
    for (const c of newDups) { addInbox('warn', db.devices[c.devices[0].id], `ماك مكرر على ${c.devices.length} أجهزة 🧬`, c.devices.map(d => `${d.name} (${d.ip})`).join('، ')); if (T.notifyLoop) queueTelegram(`🧬 <b>ماك مكرر:</b> ${c.devices.map(d => escH(d.name) + ' (' + d.ip + ')').join('، ')}`); }
    db.meta.l2Seen = { loops: loops.map(x => x.id + ':' + x.lastTs), dups: C.map(c => c.key) };
  } catch (e) { console.error('l2 alerts', e.message); }
  l2Run.running = false; saveDb();
}
// الماكات المكررة: أكتر من جهاز شغال بنفس الماك (غالبًا السوفت متنسخ من جهاز لجهاز بالماك)
function dupClusters() {
  const R = db.l2?.res || {}; const by = {};
  for (const [id, r] of Object.entries(R)) {
    const d = db.devices[id]; if (!d) continue;
    const dsa = r.ifaces.some(f => /^lan\d+$/.test(f.ifname));
    for (const f of r.ifaces) {
      if (!f.mac || SKIP_IF.test(f.ifname) || /^(00:00:00:00:00:00|ff:ff:ff:ff:ff:ff)$/.test(f.mac)) continue;
      if (dsa && /^eth\d+$/.test(f.ifname)) continue;                       // الكارت الداخلي في أجهزة DSA مابيطلعش على الشبكة
      if (!f.br && f.state !== 'up' && f.ifname !== 'br-lan') continue;     // كارت مش متوصل ومش في البريدج
      const o = by[f.mac] = by[f.mac] || {}; (o[id] = o[id] || []).push(f.ifname);
    }
  }
  const cl = {};
  for (const [mac, o] of Object.entries(by)) {
    const ids = Object.keys(o).sort(); if (ids.length < 2) continue;
    const k = ids.join('|');
    const c = cl[k] = cl[k] || { key: k, macs: [], devices: ids.map(id => { const d = db.devices[id]; return { id, name: label(d), ip: d.ip, newMac: d.newMac || null, macFixedAt: d.macFixedAt || null }; }) };
    c.macs.push({ mac, ifaces: ids.map(id => o[id].join('، ')) });
  }
  return Object.values(cl);
}
// اللوب: رسايل جديدة في سجل الكيرنل (بعد آخر مرة علّمت «اتحل»)، مع استبعاد رسايل الماك المكرر
function loopReport() {
  const R = db.l2?.res || {}; const dupSet = new Set(dupClusters().flatMap(c => c.macs.map(m => m.mac)));
  const local = [], upstream = [];
  for (const [id, r] of Object.entries(R)) {
    const d = db.devices[id]; if (!d) continue;
    const ack = d.loopAck && r.up >= d.loopAck.up ? d.loopAck.ts : 0;   // لو الجهاز عمل ريستارت السجل بدأ من الأول
    const wlUplink = r.uplink && WL_IF.test(r.uplink);                   // الجهاز وصلته من فوق لاسلكي (ريبيتر)
    let lines = r.log.filter(l => !dupSet.has(lineMac(l)) && dmesgTs(l) > ack);
    // على الريبيتر: «own address» طبيعي — نشترط إشارة لوب صريحة بس
    if (wlUplink) lines = lines.filter(l => /loop detected|loop on port|storm/i.test(l));
    if (!lines.length) continue;
    const ports = loopPorts(lines).filter(p => !WL_IF.test(p));          // استبعد الواجهات اللاسلكية من بورتات اللوب
    const mine = ports.filter(p => p !== r.uplink);
    const item = { id, name: label(d), ip: d.ip, uplink: r.uplink, ports: mine, allPorts: ports, count: lines.length, lines: lines.slice(-10), lastTs: Math.max(...lines.map(dmesgTs)), up: r.up, ago: r.up - Math.max(...lines.map(dmesgTs)) };
    if (mine.length || !ports.length) local.push(item); else upstream.push(item);
  }
  let source = null;
  if (upstream.length) {
    const chains = upstream.map(x => [x.id, ...ancestors(db.devices[x.id]).map(a => a.id)]);
    const common = chains[0].find(id => chains.every(c => c.includes(id)) && !upstream.some(u => u.id === id));
    if (common && db.devices[common]) source = { id: common, text: `غالبًا اللوب عند ${label(db.devices[common])} (${db.devices[common].ip}) أو في الكابلات الخارجة منه` };
    else { const nets = [...new Set(upstream.map(x => x.ip.split('.').slice(0, 3).join('.') + '.x'))]; source = { text: `غالبًا اللوب على المايكروتك أو سويتش رينج ${nets.join('، ')} — أو كابل راجع بين أكسسين في الرينج ده` }; }
  }
  return { local, upstream, source, dups: dupSet.size };
}
const REBOOT_BG = `(command -v setsid >/dev/null 2>&1 && setsid sh -c 'sleep 3; reboot' || nohup sh -c 'sleep 3; reboot') </dev/null >/dev/null 2>&1 &`;
// ماك جديد للجهاز (متظبط يدوي — مستحيل يتكرر مع ماك مصنع) على كل الكروت + ريستارت
async function newMac(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (d.family !== 'openwrt') throw new Error('ظبط الماك لأجهزة OpenWrt بس');
  const known = new Set(Object.values(db.devices).flatMap(x => [x.mac, ...(x.ifaces || []).map(f => f.mac)]).filter(Boolean));
  const hx = n => n.toString(16).padStart(2, '0'); let base, lb, tries = 0;
  do { const r = crypto.randomBytes(5); base = ['8e', hx(r[0]), hx(r[1]), hx(r[2]), hx(r[3])].join(':'); lb = r[4] & 0xe0; if (++tries > 50) throw new Error('مش قادر أعمل ماك جديد'); }
  while ([...Array(16).keys()].some(k => known.has(`${base}:${hx(lb + k)}`)));
  const mac = k => `${base}:${hx(lb + k)}`;
  const cmd = `for d in br-lan eth0 $(ls /sys/class/net | grep -E '^lan[0-9]+$') wan; do [ -e /sys/class/net/$d ] || continue; s=$(uci show network | sed -n "s/^network\\.\\([^.]*\\)\\.name='$d'$/\\1/p" | head -1); [ -n "$s" ] || { s=$(uci add network device); uci set network.$s.name=$d; }; if [ $d = wan ]; then uci set network.$s.macaddr=${mac(1)}; else uci set network.$s.macaddr=${mac(0)}; fi; done; a=2; b=3; for w in $(uci show wireless 2>/dev/null | sed -n "s/^wireless\\.\\([^.]*\\)=wifi-iface$/\\1/p"); do if [ "$(uci -q get wireless.$w.device)" = radio0 ]; then k=$a; a=$((a+2)); else k=$b; b=$((b+2)); fi; uci set wireless.$w.macaddr=${base}:$(printf %02x $((${lb}+k))); done; uci commit network && uci commit wireless && echo MAC_OK; ${REBOOT_BG}`;
  const out = await shellOn(d, cmd, 25000);
  if (!out.includes('MAC_OK')) throw new Error(out.trim().slice(-300) || 'فشل');
  d.macFixedAt = Date.now(); d.newMac = mac(0); d.mac = mac(0);
  if (db.l2?.res?.[id]) delete db.l2.res[id];   // الجهاز ده اتظبط — هيظهر تاني بعد الفحص الجاي
  addInbox('info', d, `ماك جديد لـ ${label(d)}`, `${d.ip} — الماك الجديد ${mac(0)} والجهاز بيعمل ريستارت`); saveDb();
  return mac(0);
}
async function loopAction(id, action, port) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (port && !/^[\w.@-]+$/.test(port)) throw new Error('اسم بورت غلط');
  if (action === 'port-down') { if (port === d.uplink) throw new Error('ده بورت النت — لو قفلته الجهاز هيفصل'); await shellOn(d, `ip link set ${port} down && echo OK`); return `البورت ${port} اتقفل (بيرجع لوحده بعد ريستارت)`; }
  if (action === 'port-up') { await shellOn(d, `ip link set ${port} up && echo OK`); return `البورت ${port} اتفتح`; }
  if (action === 'ack') { const r = db.l2?.res?.[id]; const ts = r ? Math.max(0, ...r.log.map(dmesgTs)) : 0; d.loopAck = { ts, up: r?.up || 0, at: Date.now() }; saveDb(); return 'اتعلّم إنه اتحل'; }
  throw new Error('أمر مش معروف');
}

/* ======================= الباك أب المشفّر ======================= */
function exportData() { const x = structuredClone(db); x.sessions = {}; return x; }
function packBackup(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(password), salt, 32);
  // كلمات السر جوه الداتا متشفرة بمفتاح الجهاز — بنفكها علشان تشتغل على أي جهاز تاني بعد الاسترجاع
  const x = exportData();
  x.settings.creds = x.settings.creds.map(c => ({ ...c, pass: dec(c.pass) }));
  x.settings.telegram.token = dec(x.settings.telegram.token);
  for (const d of Object.values(x.devices)) if (d.pass) d.pass = dec(d.pass);
  for (const L of Object.values(x.configs)) for (const c of L) c.data = dec(c.data);
  const body = gcmEnc(key, Buffer.from(JSON.stringify(x), 'utf8'));
  return JSON.stringify({ app: 'msaeed-core', format: 1, version: VERSION, at: Date.now(), salt: salt.toString('base64'), data: body.toString('base64') });
}
function unpackBackup(text, password) {
  let o; try { o = JSON.parse(text); } catch { throw new Error('الملف مش باك أب صحيح'); }
  if (o.app !== 'msaeed-core') throw new Error('الملف ده مش من Abo Jaser Core');
  const key = crypto.scryptSync(String(password), Buffer.from(o.salt, 'base64'), 32);
  let x; try { x = JSON.parse(gcmDec(key, Buffer.from(o.data, 'base64')).toString('utf8')); } catch { throw new Error('كلمة سر الباك أب غلط'); }
  x.settings.creds = (x.settings.creds || []).map(c => ({ ...c, pass: enc(c.pass) }));
  if (x.settings.telegram) x.settings.telegram.token = enc(x.settings.telegram.token);
  for (const d of Object.values(x.devices || {})) if (d.pass) d.pass = enc(d.pass);
  for (const L of Object.values(x.configs || {})) for (const c of L) c.data = enc(c.data);
  return x;
}
function localBackup(tag = 'manual') {
  const name = `core-${new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19)}-${tag}.mscbak`;
  fs.writeFileSync(path.join(BACKUP_DIR, name), packBackup(KEY.toString('hex')));
  const files = (fs.readdirSync(BACKUP_DIR) || []).filter(f => f.endsWith('.mscbak')).sort().reverse();
  for (const f of files.slice(db.settings.keepBackups || 30)) try { fs.unlinkSync(path.join(BACKUP_DIR, f)); } catch {}
  return name;
}
function applyRestore(x) {
  const keepUsers = db.users, keepSessions = db.sessions;
  db = normalizeDb(x);
  if (!db.users.length) db.users = keepUsers;
  db.sessions = keepSessions;
  for (const k of Object.keys(traffic)) delete traffic[k];
  saveNow();
  addInbox('info', null, 'اتعمل استرجاع للباك أب ✅', `${Object.keys(db.devices).length} جهاز`); saveNow();
  // إعادة تشغيل البرنامج بعد الاسترجاع (على الكمبيوتر ملف التشغيل بيرجّعه لوحده)
  if (!NATIVE() && process.env.MSC_LAUNCHER === '1') setTimeout(() => process.exit(0), 1200);
  else { restartTimers(); }
}

/* ======================= السيرفر والصلاحيات ======================= */
const app = express();
app.use(express.json({ limit: '40mb' }));
// الصفحة دايمًا آخر نسخة (من غير كاش قديم في المتصفح)
app.use(express.static(path.join(__dirname, 'public'), { setHeaders: (res, f) => { if (/\.(html|js|json)$/.test(f)) res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate'); } }));
const getTok = req => (req.headers.cookie || '').match(/msc_s=([a-f0-9]+)/)?.[1];
const OWNER = { id: 'owner', username: 'owner', name: 'المدير', role: 'admin', virtual: true };
function getUser(req) {
  if (!db.settings.requireLogin) return OWNER; // البرنامج مفتوح من غير تسجيل دخول
  const tok = getTok(req); const s = tok && db.sessions[tok]; if (!s || s.exp < Date.now()) return null;
  return db.users.find(u => u.id === s.uid && !u.disabled) || null;
}
const LEVEL = { viewer: 0, operator: 1, admin: 2 };
const auth = (role = 'viewer') => (req, res, next) => {
  const u = getUser(req); if (!u) return res.status(401).json({ ok: false, error: 'سجل دخول الأول' });
  if (LEVEL[u.role] < LEVEL[role]) return res.status(403).json({ ok: false, error: role === 'admin' ? 'الصلاحية للأدمن بس' : 'مش مسموح لحسابك' });
  req.user = u; next();
};
function newSession(res, u) {
  const tok = crypto.randomBytes(24).toString('hex'); db.sessions[tok] = { uid: u.id, exp: Date.now() + 30 * 86400e3 };
  for (const [k, v] of Object.entries(db.sessions)) if (v.exp < Date.now()) delete db.sessions[k];
  saveDb(); res.setHeader('Set-Cookie', `msc_s=${tok}; HttpOnly; Path=/; Max-Age=${30 * 86400}; SameSite=Lax`);
}
const defaultCreds = () => db.users.some(u => u.username === 'admin' && !u.disabled && checkPass('admin', u.pass));
app.get('/api/hello', (req, res) => res.json({ ok: true, app: APP, version: VERSION, openMode: !db.settings.requireLogin, needsAdmin: db.settings.requireLogin && !db.users.length, defaultLogin: db.settings.requireLogin && defaultCreds(), credit: CREDIT }));
// علامة تعريف السيرفر — الموبايل بيستخدمها لما «يدوّر على الكمبيوتر لوحده» (لازم تفضل عامة من غير تسجيل دخول)
app.get('/api/license', (req, res) => res.json({ ok: true, app: APP, name: 'msaeed-core', version: VERSION, credit: CREDIT }));
// أول تشغيل: الأدمن بيتعمل من المتصفح
app.post('/api/setup', (req, res) => {
  if (db.users.length) return res.status(400).json({ ok: false, error: 'الأدمن متعمل بالفعل' });
  const username = String(req.body.username || '').trim(), password = String(req.body.password || '');
  if (username.length < 3 || password.length < 6) return res.json({ ok: false, error: 'اسم المستخدم 3 حروف على الأقل وكلمة السر 6' });
  const u = { id: uid(), username, name: String(req.body.name || 'المدير').trim(), role: 'admin', pass: hashPass(password), createdAt: Date.now() };
  db.users.push(u); if (req.body.networkName) db.settings.networkName = String(req.body.networkName).slice(0, 60);
  newSession(res, u); res.json({ ok: true });
});
// تشغيل/إيقاف تسجيل الدخول
app.post('/api/auth/mode', auth('admin'), (req, res) => {
  if (req.body.require) {
    const username = String(req.body.username || '').trim(), password = String(req.body.password || '');
    if (username.length < 3 || password.length < 5) return res.json({ ok: false, error: 'اكتب اسم مستخدم (3 حروف) وكلمة سر (5 على الأقل) للمدير' });
    let u = db.users.find(x => x.username === username);
    if (!u) { u = { id: uid(), username, name: username, role: 'admin', createdAt: Date.now() }; db.users.push(u); }
    u.role = 'admin'; u.disabled = false; u.pass = hashPass(password);
    db.settings.requireLogin = true; audit({ user: { username } }, 'تفعيل تسجيل الدخول', username);
    newSession(res, u); saveDb(); return res.json({ ok: true });
  }
  db.settings.requireLogin = false; audit(req, 'إلغاء تسجيل الدخول', ''); saveDb(); res.json({ ok: true });
});
const tries = new Map();
app.post('/api/login', (req, res) => {
  const ip = req.socket?.remoteAddress || 'x'; const t = tries.get(ip) || { n: 0, until: 0 };
  if (t.until > Date.now()) return res.status(429).json({ ok: false, error: 'محاولات كتير، استنى دقيقة' });
  const u = db.users.find(x => x.username === String(req.body.username || '').trim());
  if (!u || u.disabled || !checkPass(req.body.password || '', u.pass)) { t.n++; if (t.n >= 5) { t.until = Date.now() + 60e3; t.n = 0; } tries.set(ip, t); return res.status(401).json({ ok: false, error: 'اسم المستخدم أو كلمة السر غلط' }); }
  tries.delete(ip); newSession(res, u); res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { delete db.sessions[getTok(req)]; saveDb(); res.setHeader('Set-Cookie', 'msc_s=; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.get('/api/me', auth(), (req, res) => res.json({ ok: true, openMode: !db.settings.requireLogin, user: { id: req.user.id, username: req.user.username, name: req.user.name, role: req.user.role, defaultPass: !req.user.virtual && req.user.username === 'admin' && checkPass('admin', req.user.pass) } }));
app.post('/api/me/password', auth(), (req, res) => {
  if (req.user.virtual) return res.json({ ok: false, error: 'البرنامج مفتوح من غير دخول' });
  if (!checkPass(req.body.old || '', req.user.pass)) return res.json({ ok: false, error: 'كلمة السر القديمة غلط' });
  const p = String(req.body.password || ''); if (p.length < 6) return res.json({ ok: false, error: 'كلمة السر قصيرة' });
  req.user.pass = hashPass(p); saveDb(); res.json({ ok: true });
});

const pubDevice = d => { const { pass, ifaces, radios, ...x } = d; return { ...x, hasOwnCred: !!d.user, radios: (radios || []).map(r => ({ ssid: r.ssid, band: r.band, channel: r.channel, clients: (r.stations || []).length, signal: r.signal })) }; };
function summary() {
  const D = Object.values(db.devices).filter(d => !d.paused);
  const c = { total: D.length, up: 0, down: 0, affected: 0, unknown: 0 };
  for (const d of D) c[d.state === 'up' ? 'up' : d.state === 'down' ? 'down' : d.state === 'affected' ? 'affected' : 'unknown']++;
  const rtts = D.map(d => d.rtt).filter(x => x != null);
  c.avgRtt = rtts.length ? Math.round(rtts.reduce((a, b) => a + b, 0) / rtts.length) : null;
  c.byFamily = {}; for (const d of D) c.byFamily[d.family || 'generic'] = (c.byFamily[d.family || 'generic'] || 0) + 1;
  c.openIncidents = db.incidents.filter(i => !i.end).length;
  const day = Date.now() - 86400e3; c.incidents24 = db.incidents.filter(i => i.start > day).length;
  return c;
}
app.get('/api/state', auth(), (req, res) => res.json({
  ok: true, version: VERSION, network: db.settings.networkName, lastTick, intervalSec: db.settings.intervalSec,
  devices: Object.values(db.devices).map(pubDevice), sites: db.sites, summary: summary(),
  groupsMeta: { tags: db.groups.tags, roles: db.groups.roles }, detectedNew: (() => { const ips = new Set(Object.values(db.devices).map(d => d.ip)); return Object.values(db.detected).filter(x => !ips.has(x.ip) && Date.now() - x.lastSeen < 86400e3).length; })(), stuckCount: db.stuck?.list?.length || 0, loopCount: (() => { try { const r = loopReport(); return r.local.length + r.upstream.length; } catch { return 0; } })(), dupCount: (() => { try { return dupClusters().length; } catch { return 0; } })(), apProblems: (db.apcheck?.list || []).filter(x => x.sev === 'crit' || x.sev === 'warn').length, setupDone: !!db.meta.setupDone, unread: db.inbox.filter(i => !i.read).length, lastAlertAt: db.inbox[0]?.at || 0, critUnread: db.inbox.filter(i => !i.read && i.lvl === 'crit').length, queuePending: db.queue.filter(q => q.status === 'pending').length,
  families: FAMILIES, roles: ROLES, actions: Object.fromEntries(Object.entries(ACTIONS).map(([k, v]) => [k, v])), discovery: { running: disc.running, done: disc.done, total: disc.total },
  update: upd, jobsRunning: jobs.filter(j => j.running).length, user: { name: req.user.name, role: req.user.role },
}));
app.get('/api/device', auth(), (req, res) => {
  const d = db.devices[req.query.id]; if (!d) return res.json({ ok: false, error: 'مش موجود' });
  res.json({ ok: true, device: { ...pubDevice(d), radios: d.radios || [], ifaces: d.ifaces || [] }, history: (db.history[d.id] || []).slice(-720), incidents: db.incidents.filter(i => i.deviceId === d.id).slice(0, 50), configs: (db.configs[d.id] || []).map((c, i) => ({ i, at: c.at, type: c.type, size: c.size })), children: descendants(d.id).filter(x => x.parentId === d.id).map(x => ({ id: x.id, name: label(x), state: x.state })), path: ancestors(d).map(a => ({ id: a.id, name: label(a), state: a.state })).reverse() });
});
app.post('/api/device', auth('operator'), (req, res) => {
  const b = req.body || {}; let d = b.id ? db.devices[b.id] : null;
  const ip = String(b.ip || d?.ip || '').trim(); if (!isIp(ip)) return res.json({ ok: false, error: 'IP مش صحيح' });
  const dup = Object.values(db.devices).find(x => x.ip === ip && x.id !== d?.id); if (dup) return res.json({ ok: false, error: `الـ IP ده متسجل باسم ${label(dup)}` });
  if (!d) { d = { id: uid(), createdAt: Date.now(), state: 'unknown', tags: [] }; db.devices[d.id] = d; }
  d.ip = ip;
  for (const k of ['name', 'family', 'role', 'siteId', 'notes', 'apiPort']) if (b[k] !== undefined) d[k] = b[k] === '' ? null : b[k];
  if (b.parentId !== undefined) { d.parentId = b.parentId && b.parentId !== d.id && !descendants(d.id).some(x => x.id === b.parentId) ? b.parentId : null; d.parentLocked = !!b.parentId; }
  if (b.tags !== undefined) d.tags = (Array.isArray(b.tags) ? b.tags : String(b.tags).split(/[,،]/)).map(s => String(s).trim()).filter(Boolean);
  if (b.check) d.check = { type: b.check.type || 'auto', port: Number(b.check.port) || null, path: b.check.path || '/' };
  if (b.lat !== undefined) { d.lat = b.lat === '' || b.lat == null ? null : Number(b.lat); d.lng = b.lng === '' || b.lng == null ? null : Number(b.lng); }
  if (b.paused !== undefined) d.paused = !!b.paused;
  if (b.monitorTraffic !== undefined) d.monitorTraffic = !!b.monitorTraffic;
  if (b.watchPorts !== undefined) d.watchPorts = (Array.isArray(b.watchPorts) ? b.watchPorts : String(b.watchPorts).split(',')).map(s => String(s).trim()).filter(Boolean);
  if (b.user !== undefined) { d.user = String(b.user || '').trim() || null; if (!d.user) d.pass = null; }
  if (b.pass) d.pass = enc(b.pass);
  if (!d.family) d.family = 'generic';
  if (!d.role) d.role = 'other';
  audit(req, b.id ? 'تعديل جهاز' : 'إضافة جهاز', `${label(d)} (${d.ip})`);
  saveDb(); res.json({ ok: true, id: d.id });
});
app.post('/api/device/deleteGeneric', auth('admin'), (req, res) => {
  const ids = Object.values(db.devices).filter(d => d.family === 'generic' || !d.family).map(d => d.id);
  for (const id of ids) { for (const x of Object.values(db.devices)) if (x.parentId === id) x.parentId = null; delete db.devices[id]; delete db.history[id]; delete db.configs[id]; delete traffic[id]; }
  audit(req, 'مسح الأجهزة العامة', ids.length + ' جهاز'); saveDb(); res.json({ ok: true, removed: ids.length });
});
app.post('/api/device/delete', auth('admin'), (req, res) => {
  audit(req, 'مسح أجهزة', [].concat(req.body.ids || req.body.id || []).map(id => db.devices[id] ? `${label(db.devices[id])} (${db.devices[id].ip})` : id).join('، '));
  for (const id of [].concat(req.body.ids || req.body.id || [])) { for (const x of Object.values(db.devices)) if (x.parentId === id) x.parentId = db.devices[id]?.parentId || null; delete db.devices[id]; delete db.history[id]; delete db.configs[id]; delete traffic[id]; }
  saveDb(); res.json({ ok: true });
});
app.post('/api/device/bulk', auth('operator'), (req, res) => {
  const b = req.body; const ids = b.ids || []; audit(req, 'تعديل جماعي', `${ids.length} جهاز`);
  for (const id of ids) { const d = db.devices[id]; if (!d) continue;
    if (b.siteId !== undefined) d.siteId = b.siteId || null;
    if (b.role) d.role = b.role;
    if (b.addTag) d.tags = [...new Set([...(d.tags || []), b.addTag])];
    if (b.removeTag) d.tags = (d.tags || []).filter(t => t !== b.removeTag);
    if (b.parentId !== undefined) { if (b.parentId !== id && !descendants(id).some(x => x.id === b.parentId)) { d.parentId = b.parentId || null; d.parentLocked = !!b.parentId; } }
    if (b.paused !== undefined) d.paused = !!b.paused;
  }
  saveDb(); res.json({ ok: true });
});
app.get('/api/device/config', auth('operator'), (req, res) => { const c = (db.configs[req.query.id] || [])[Number(req.query.i)]; res.json(c ? { ok: true, text: dec(c.data), type: c.type, at: c.at } : { ok: false, error: 'مش موجود' }); });
app.post('/api/autoparents', auth('operator'), (req, res) => { if (req.body.reset) for (const d of Object.values(db.devices)) if (!d.parentLocked) d.parentId = null; autoParents(); saveDb(); res.json({ ok: true }); });

app.post('/api/sites', auth('operator'), (req, res) => {
  const b = req.body; let s = db.sites.find(x => x.id === b.id);
  if (!String(b.name || '').trim()) return res.json({ ok: false, error: 'اكتب اسم الموقع' });
  if (!s) { s = { id: uid() }; db.sites.push(s); }
  Object.assign(s, { name: String(b.name).trim(), notes: b.notes || '', lat: b.lat === '' || b.lat == null ? null : Number(b.lat), lng: b.lng === '' || b.lng == null ? null : Number(b.lng), color: b.color || s.color || null });
  saveDb(); res.json({ ok: true, id: s.id });
});
app.post('/api/sites/delete', auth('admin'), (req, res) => { db.sites = db.sites.filter(s => s.id !== req.body.id); for (const d of Object.values(db.devices)) if (d.siteId === req.body.id) d.siteId = null; saveDb(); res.json({ ok: true }); });

app.post('/api/discover', auth('operator'), (req, res) => {
  const ranges = (req.body.ranges || db.settings.ranges).map(String).filter(r => expandRange(r).length);
  if (!ranges.length) return res.json({ ok: false, error: 'اكتب رينج صحيح' });
  const n = ranges.reduce((a, r) => a + expandRange(r).length, 0); if (n > 20000) return res.json({ ok: false, error: 'الرينجات كبيرة أوي (أكتر من 20 ألف IP)' });
  runDiscovery(ranges, { deep: req.body.deep !== false, skipGw: req.body.skipGw !== false, autoMik: req.body.autoMik !== false }); res.json({ ok: true, total: n });
});
app.post('/api/discover/stop', auth('operator'), (req, res) => { stopDiscovery(); res.json({ ok: true }); });
app.get('/api/discover', auth(), (req, res) => res.json({ ok: true, running: disc.running, done: disc.done, total: disc.total, found: disc.running || disc.found.length ? disc.found : (db.discovery?.found || []), at: db.discovery?.at || null, error: disc.error }));
app.post('/api/discover/neighbors', auth('operator'), async (req, res) => res.json({ ok: true, found: await neighborDiscovery() }));
// اكتشاف تلقائي: يلاقي الشبكة المحلية لوحده + يسحب كل الأجهزة من ARP/جيران/DHCP بتاع الراوتر — من غير ما تكتب رينج
app.post('/api/discover/auto', auth('operator'), async (req, res) => {
  if (disc.running) return res.json({ ok: false, error: 'الاكتشاف شغّال بالفعل' });
  // بنعرف الشبكة من المايكروتك مباشرة (ARP + الجيران)، والرينجات بديل لو مفيش راوتر
  let hints = {}, neighborIps = [], apIps = []; try { ({ hints, neighborIps, apIps } = await pullFromRouters(db.settings.ranges.length ? db.settings.ranges : [])); } catch {}
  // لو الراوتر عرّفنا الأجهزة (ARP بعد استبعاد العملاء + الجيران) نستخدمها على طول من غير سكان رينج
  const fromRouter = [...new Set([...neighborIps, ...apIps])];
  // الرينجات: المتظبطة ← شبكة الجهاز ← رينجات الأكسسات المعروفة. ولو الراوتر عرّف الأجهزة، مش محتاجين سكان رينج أصلاً
  const ranges = fromRouter.length ? [] : (db.settings.ranges.length ? db.settings.ranges : (localRanges().length ? localRanges() : OLD_RANGES)).map(String).filter(r => expandRange(r).length);
  const extraIps = fromRouter;
  const total = new Set([...ranges.flatMap(expandRange), ...extraIps]).size;
  if (!total) return res.json({ ok: false, error: 'مش لاقي شبكة — اكتب رينج يدوي من فوق أو دوس «ضيف رينجات الشبكة»' });
  audit(req, 'اكتشاف تلقائي', `${extraIps.length ? `${extraIps.length} من الراوتر` : ranges.join('، ') || '—'}`);
  runDiscovery(ranges, { deep: true, skipGw: true, autoMik: true, extraIps, hints });
  res.json({ ok: true, total, fromRouter: extraIps.length, ranges });
});
app.post('/api/discover/add', auth('operator'), (req, res) => {
  const items = (req.body.items || []).filter(x => isIp(x.ip));
  audit(req, 'إضافة من الاكتشاف', `${items.length} جهاز`);
  const added = addDevices(items, { siteId: req.body.siteId || null, role: req.body.role || null, parentId: req.body.parentId || null, tags: req.body.tags || null });
  for (const d of added) d.discoveredAt = Date.now();
  res.json({ ok: true, added: added.length });
  setTimeout(monitorTick, 500);
});

app.get('/api/incidents', auth(), (req, res) => { let L = db.incidents; if (req.query.open) L = L.filter(i => !i.end); res.json({ ok: true, list: L.slice(0, Number(req.query.limit) || 300) }); });
app.get('/api/inbox', auth(), (req, res) => res.json({ ok: true, list: db.inbox.slice(0, 400) }));
app.post('/api/inbox/read', auth(), (req, res) => { for (const i of db.inbox) if (!req.body.id || i.id === req.body.id) i.read = true; saveDb(); res.json({ ok: true }); });
app.post('/api/inbox/clear', auth('admin'), (req, res) => { db.inbox = []; saveDb(); res.json({ ok: true }); });
app.get('/api/queue', auth(), (req, res) => res.json({ ok: true, list: db.queue.slice(0, 200) }));
app.post('/api/queue/retry', auth('operator'), (req, res) => { for (const q of db.queue) if ((!req.body.id || q.id === req.body.id) && q.status !== 'sent') { q.status = 'pending'; q.next = 0; q.tries = 0; } saveDb(); flushQueue(); res.json({ ok: true }); });
app.post('/api/queue/clear', auth('admin'), (req, res) => { db.queue = db.queue.filter(q => q.status === 'pending'); saveDb(); res.json({ ok: true }); });

app.get('/api/traffic', auth(), (req, res) => {
  const list = Object.values(db.devices).filter(d => d.family === 'mikrotik').map(d => ({ id: d.id, name: label(d), ip: d.ip, monitor: !!d.monitorTraffic, watchPorts: d.watchPorts || [], state: d.state, at: traffic[d.id]?.at || null, error: traffic[d.id]?.error || null,
    ifaces: Object.entries(traffic[d.id]?.ifaces || {}).map(([name, o]) => ({ name, type: o.type, comment: o.comment, running: o.running, disabled: o.disabled, rxBps: o.rxBps || 0, txBps: o.txBps || 0, series: req.query.id === d.id ? o.series : o.series.slice(-30) })) }));
  res.json({ ok: true, list });
});

app.post('/api/ops/run', auth('operator'), async (req, res) => {
  const { action, target, cmd, gapSec } = req.body;
  if (!ACTIONS[action]) return res.json({ ok: false, error: 'أمر مش معروف' });
  if (action === 'command' && req.user.role !== 'admin') return res.json({ ok: false, error: 'أوامر SSH للأدمن بس' });
  const n = resolveTarget(target).filter(d => ACTIONS[action].families.includes(d.family)).length;
  if (!n) return res.json({ ok: false, error: 'مفيش أجهزة مناسبة للأمر ده في الاختيار' });
  const job = action === 'reboot' && req.body.broadcast
    ? await runBroadcast({ ids: resolveTarget(target).map(d => d.id), delaySec: Number(req.body.delaySec) || 30, by: req.user.username })
    : await runJob({ action, target, cmd, gapSec: Number(gapSec ?? 3), by: req.user.username });
  audit(req, `${ACTIONS[action].name}${req.body.broadcast ? ' (للكل مرة واحدة)' : ''}`, `${job.total} جهاز${action === 'command' ? ' — ' + String(cmd || '').slice(0, 120) : ''}`);
  res.json({ ok: true, job: { id: job.id, total: job.total } });
});
app.get('/api/stuck', auth(), (req, res) => res.json({ ok: true, run: stuckRun, data: db.stuck || null, settings: db.settings.stuck }));
app.post('/api/stuck/scan', auth('operator'), (req, res) => { stuckScan(req.user.username); res.json({ ok: true }); });
app.post('/api/stuck/kick', auth('operator'), async (req, res) => {
  const items = req.body.all ? (db.stuck?.list || []).filter(x => !req.body.reason || x.reason === req.body.reason) : (req.body.items || []);
  if (!items.length) return res.json({ ok: false, error: 'مفيش عملاء معلّقين' });
  const r = await kickMany(items); audit(req, 'فصل عملاء معلّقين', `${r.ok} عميل`); res.json({ ok: true, ...r });
});
app.post('/api/stuck/settings', auth('admin'), (req, res) => { const S = db.settings.stuck; const b = req.body; if (b.idleSec != null) S.idleSec = Math.max(30, Number(b.idleSec) || 300); if (b.autoEveryMin != null) S.autoEveryMin = Math.max(0, Number(b.autoEveryMin) || 0); if (b.autoKick != null) S.autoKick = !!b.autoKick; saveDb(); restartTimers(); res.json({ ok: true }); });

/* ---------- المجموعات ---------- */
app.get('/api/groups', auth(), (req, res) => {
  const D = Object.values(db.devices); const G = db.groups;
  const tags = [...new Set([...D.flatMap(d => d.tags || []), ...Object.keys(G.tags)])].sort().map(t => ({ name: t, color: G.tags[t]?.color || '', desc: G.tags[t]?.desc || '', count: D.filter(d => (d.tags || []).includes(t)).length }));
  const roles = Object.entries(ROLES).map(([k, n]) => ({ key: k, name: n, color: G.roles[k]?.color || '', pingSec: db.settings.roleInt[k] || db.settings.intervalSec, alert: db.settings.alerts.roles[k] || 'all', count: D.filter(d => d.role === k).length }));
  const sites = db.sites.map(x => ({ ...x, count: D.filter(d => d.siteId === x.id).length }));
  const firmware = (G.firmware || []).map(g => ({ ...g, count: D.filter(d => fwGroupOf(d)?.id === g.id).length }));
  const fws = {}; for (const d of D) { const f = (d.firmware || '').trim(); if (f) fws[f] = (fws[f] || 0) + 1; }
  res.json({ ok: true, tags, roles, sites, firmware, seenFirmware: Object.entries(fws).sort((a, b) => b[1] - a[1]).slice(0, 40) });
});
app.post('/api/groups', auth('operator'), (req, res) => {
  const b = req.body; const G = db.groups;
  if (b.type === 'tag') { if (!b.name) return res.json({ ok: false, error: 'اكتب الاسم' }); if (b.delete) { delete G.tags[b.name]; for (const d of Object.values(db.devices)) d.tags = (d.tags || []).filter(t => t !== b.name); } else { if (b.rename && b.rename !== b.name) { for (const d of Object.values(db.devices)) d.tags = (d.tags || []).map(t => t === b.name ? b.rename : t); delete G.tags[b.name]; b.name = b.rename; } G.tags[b.name] = { color: b.color || '', desc: b.desc || '' }; } }
  else if (b.type === 'role') { if (!ROLES[b.key]) return res.json({ ok: false, error: 'دور مش معروف' }); G.roles[b.key] = { color: b.color || '' }; if (b.pingSec) db.settings.roleInt[b.key] = Math.max(5, Number(b.pingSec)); if (b.alert) db.settings.alerts.roles[b.key] = b.alert === 'none' ? 'none' : 'all'; }
  else if (b.type === 'firmware') {
    G.firmware = G.firmware || [];
    if (b.delete) G.firmware = G.firmware.filter(g => g.id !== b.id);
    else { if (!String(b.name || '').trim() || !String(b.match || '').trim()) return res.json({ ok: false, error: 'اكتب الاسم والكلمة اللي في السوفت' }); let g = G.firmware.find(x => x.id === b.id); if (!g) { g = { id: uid() }; G.firmware.push(g); } Object.assign(g, { name: String(b.name).trim(), match: String(b.match).trim(), rebootCmd: String(b.rebootCmd || '').trim(), color: b.color || '', desc: b.desc || '' }); }
  } else return res.json({ ok: false, error: 'نوع مش معروف' });
  audit(req, 'مجموعات', `${b.type}: ${b.name || b.key || ''}${b.delete ? ' (مسح)' : ''}`);
  saveDb(); res.json({ ok: true });
});

/* ---------- اختبار Ping ---------- */
app.post('/api/ping/test', auth(), async (req, res) => {
  const target = String(req.body.target || '').trim(); if (!isIp(target)) return res.json({ ok: false, error: 'اكتب IP صحيح' });
  const count = Math.min(100, Math.max(1, Number(req.body.count) || 10)); const mode = req.body.mode === 'tcp' ? 'tcp' : 'icmp'; const port = Number(req.body.port) || 80; const to = Math.min(5000, Math.max(300, Number(req.body.timeout) || 1000));
  const samples = [];
  for (let i = 0; i < count; i++) { const t0 = Date.now(); const r = mode === 'tcp' ? await tcp(target, port, to) : await ping(target, to); samples.push(r == null ? null : Math.round(r * 10) / 10); const w = 400 - (Date.now() - t0); if (w > 0 && i < count - 1) await new Promise(z => setTimeout(z, w)); }
  const ok = samples.filter(x => x != null); const avg = ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null;
  const jitter = ok.length > 1 ? ok.slice(1).reduce((a, x, i) => a + Math.abs(x - ok[i]), 0) / (ok.length - 1) : 0;
  const dev = Object.values(db.devices).find(d => d.ip === target);
  res.json({ ok: true, target, mode, port, samples, sent: count, received: ok.length, loss: Math.round(100 * (count - ok.length) / count), min: ok.length ? Math.min(...ok) : null, max: ok.length ? Math.max(...ok) : null, avg: avg == null ? null : Math.round(avg * 10) / 10, jitter: Math.round(jitter * 10) / 10, device: dev ? { id: dev.id, name: label(dev) } : null });
});

/* ---------- كتم جهاز + سياسات التنبيه ---------- */
app.post('/api/device/mute', auth('operator'), (req, res) => {
  const d = db.devices[req.body.id]; if (!d) return res.json({ ok: false, error: 'مش موجود' });
  const m = Number(req.body.minutes) || 0; d.muteUntil = m > 0 ? Date.now() + m * 60e3 : (m < 0 ? Date.now() + 3650 * 86400e3 : null);
  audit(req, m ? 'كتم تنبيهات جهاز' : 'إلغاء كتم جهاز', `${label(d)} (${d.ip})${m > 0 ? ' — ' + m + ' دقيقة' : m < 0 ? ' — دايمًا' : ''}`); saveDb(); res.json({ ok: true });
});
app.get('/api/alerts/policy', auth(), (req, res) => res.json({ ok: true, alerts: db.settings.alerts, silentGeneric: db.settings.alerts.silentGeneric !== false, roleInt: db.settings.roleInt, l2: db.settings.l2, apcheckAuto: db.settings.apcheck.autoEveryMin || 0, tpl: { down: db.settings.telegram.tplDown, up: db.settings.telegram.tplUp }, notify: { flap: db.settings.telegram.notifyFlap, loop: db.settings.telegram.notifyLoop }, roles: ROLES, muted: Object.values(db.devices).filter(isMutedDev).map(d => ({ id: d.id, name: label(d), ip: d.ip, until: d.muteUntil })) }));
app.post('/api/alerts/policy', auth('admin'), (req, res) => {
  const b = req.body, A = db.settings.alerts, T = db.settings.telegram;
  if (b.flapSec != null) A.flapSec = Math.max(0, Number(b.flapSec) || 0);
  if (b.flapCount != null) A.flapCount = Math.max(2, Number(b.flapCount) || 3);
  if (b.silentGeneric != null) A.silentGeneric = !!b.silentGeneric;
  if (b.roles) for (const [k, v] of Object.entries(b.roles)) if (ROLES[k]) A.roles[k] = v === 'none' ? 'none' : 'all';
  if (b.roleInt) for (const [k, v] of Object.entries(b.roleInt)) if (ROLES[k]) db.settings.roleInt[k] = Math.max(5, Number(v) || 30);
  if (b.l2Every != null) db.settings.l2.autoEveryMin = Math.max(0, Number(b.l2Every) || 0);
  if (b.apEvery != null) db.settings.apcheck.autoEveryMin = Math.max(0, Number(b.apEvery) || 0);
  if (b.tplDown != null) T.tplDown = String(b.tplDown).slice(0, 500) || DEFAULT_SETTINGS.telegram.tplDown;
  if (b.tplUp != null) T.tplUp = String(b.tplUp).slice(0, 500) || DEFAULT_SETTINGS.telegram.tplUp;
  if (b.notifyFlap != null) T.notifyFlap = !!b.notifyFlap; if (b.notifyLoop != null) T.notifyLoop = !!b.notifyLoop;
  audit(req, 'سياسات التنبيه', 'اتعدلت'); saveDb(); restartTimers(); res.json({ ok: true });
});

/* ---------- سجل العمليات + الرسم البياني + الأجهزة اللي ظهرت + الاستهلاك ---------- */
app.get('/api/audit', auth('admin'), (req, res) => res.json({ ok: true, list: db.audit.slice(0, 1000) }));
app.get('/api/series', auth(), (req, res) => { const h = Math.min(168, Number(req.query.hours) || 24); res.json({ ok: true, list: db.series.filter(x => x[0] > Date.now() - h * 3600e3) }); });
app.get('/api/detected', auth(), (req, res) => {
  const ips = new Set(Object.values(db.devices).map(d => d.ip)), macs = new Set(Object.values(db.devices).map(d => d.mac).filter(Boolean));
  res.json({ ok: true, passive: !NATIVE(), list: Object.values(db.detected).map(x => ({ ...x, known: ips.has(x.ip) || (x.mac && macs.has(x.mac)) })).sort((a, b) => (a.known - b.known) || b.lastSeen - a.lastSeen) });
});
app.post('/api/detected/refresh', auth('operator'), async (req, res) => { await neighborsToDetected(); res.json({ ok: true }); });
app.post('/api/detected/clear', auth('admin'), (req, res) => { db.detected = {}; saveDb(); res.json({ ok: true }); });
app.get('/api/usage', auth(), (req, res) => res.json({ ok: true, usage: db.usage[req.query.id] || {} }));
app.post('/api/usage/quota', auth('operator'), (req, res) => { const U = (db.usage[req.body.id] = db.usage[req.body.id] || {}); const u = U[req.body.iface] = U[req.body.iface] || {}; u.quotaGB = Math.max(0, Number(req.body.quotaGB) || 0); u.qAlert = false; saveDb(); res.json({ ok: true }); });

/* ---------- الإعداد الأولي لأي شبكة جديدة ---------- */
// بيقترح رينجات الشبكة من كروت الكمبيوتر نفسه (من .2 لـ .254)
function localRanges() {
  try {
    const out = [];
    for (const list of Object.values(require('os').networkInterfaces())) for (const a of list || []) {
      if (a.family !== 'IPv4' && a.family !== 4) continue; if (a.internal || /^169\.254\./.test(a.address)) continue;
      out.push(a.address.replace(/\.\d+$/, '.2-254'));
    }
    return [...new Set(out)];
  } catch { return []; }
}
// رينجات الأكسسات المعروفة — من غير 10.0.0.x بتاع العملاء — تُستخدم كبديل لما مفيش رينجات متظبطة (مهم على الموبايل)
const OLD_RANGES = [15, 16, 17, 18, 20, 30, 35, 40, 50, 60, 70, 80, 90, 100].map(n => `192.168.${n}.2-254`);
app.get('/api/wizard', auth('admin'), (req, res) => res.json({ ok: true, done: !!db.meta.setupDone, networkName: db.settings.networkName, ranges: db.settings.ranges.length ? db.settings.ranges : localRanges(), suggested: localRanges(), telegram: { chatId: db.settings.telegram.chatId, hasToken: !!db.settings.telegram.token } }));
app.post('/api/wizard', auth('admin'), (req, res) => {
  const b = req.body, S = db.settings;
  if (b.networkName) S.networkName = String(b.networkName).slice(0, 60);
  if (Array.isArray(b.ranges)) S.ranges = b.ranges.map(String).map(x => x.trim()).filter(r => expandRange(r).length);
  if (Array.isArray(b.creds) && b.creds.length) S.creds = b.creds.filter(c => c.user).map(c => ({ family: c.family || 'any', user: String(c.user).trim(), pass: c.pass ? enc(c.pass) : '' }));
  if (b.tgToken) { S.telegram.token = enc(String(b.tgToken).trim()); S.telegram.enabled = true; } if (b.tgChat) S.telegram.chatId = String(b.tgChat).trim();
  if (b.newPass && req.user.username === 'admin') { if (String(b.newPass).length < 5) return res.json({ ok: false, error: 'كلمة السر الجديدة قصيرة' }); req.user.pass = hashPass(b.newPass); }
  db.meta.setupDone = true; audit(req, 'الإعداد الأولي', S.networkName); saveDb();
  if (b.discover && S.ranges.length) runDiscovery(S.ranges, { deep: true, skipGw: true });
  res.json({ ok: true });
});

/* ---------- الدعم الفني: ماك البورده الدائم (جزء factory في الفلاشة) ---------- */
const BOARD_SCAN = `P=$(grep -iE '"(factory|art)"' /proc/mtd | head -1)
N=$(echo "$P" | cut -d: -f1 | tr -dc 0-9)
echo "##PART"; echo "$P"
[ -n "$N" ] || { echo NO_FACTORY; exit 0; }
echo "##FLAGS"; cat /sys/class/mtd/mtd$N/flags 2>/dev/null
echo "##CELLS"; for r in $(find /proc/device-tree -name reg 2>/dev/null | grep -iE 'macaddr|mac-addr|mac@|eeprom@'); do a=$(dirname "$r"); b=$(dirname "$a"); c=$(dirname "$b"); echo "$r|$(cat $b/label 2>/dev/null)$(cat $c/label 2>/dev/null)|$(od -An -tx1 -v "$r" | tr -d ' \\n')"; done
echo "##PROPS"; for r in $(find /proc/device-tree -name 'mtd-mac-address*' 2>/dev/null); do echo "$r|$(od -An -tx1 -v "$r" | tr -d ' \\n')"; done
echo "##NET"; for i in /sys/class/net/*; do [ -f $i/address ] && echo "$(basename $i) $(cat $i/address)"; done
echo "##MD5"; md5sum /dev/mtd$N | cut -c1-32
echo "##HEX"; dd if=/dev/mtd$N bs=1024 count=256 2>/dev/null > /tmp/msc_f.bin; (od -An -tx1 -v /tmp/msc_f.bin 2>/dev/null || hexdump -v -e '1/1 "%02x"' /tmp/msc_f.bin) | tr -d ' \\n'; rm -f /tmp/msc_f.bin
echo; echo "##END"`;
const boardScans = {};
const macOkHex = h => /^[0-9a-f]{12}$/.test(h) && h !== '000000000000' && h !== 'ffffffffffff' && !(parseInt(h.slice(0, 2), 16) & 1);
const fmtMacHex = h => h.match(/../g).join(':');
async function boardScan(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (d.family !== 'openwrt') throw new Error('الأداة دي لأجهزة OpenWrt بس');
  const out = String(await shellOn(d, BOARD_SCAN, 45000));
  if (out.includes('NO_FACTORY')) throw new Error('مالقيتش جزء factory في الفلاشة بتاعة الجهاز ده');
  const sec = n => (out.split('##' + n + '\n')[1] || '').split('\n##')[0].trim();
  const part = sec('PART'); const m = part.match(/^mtd(\d+):\s*([0-9a-f]+)\s+([0-9a-f]+)\s+"([^"]+)"/i);
  if (!m) throw new Error('مش قادر أقرا جدول الفلاشة');
  const mtd = 'mtd' + m[1], size = parseInt(m[2], 16), name = m[4];
  const flags = parseInt(sec('FLAGS') || '0', 16); const writable = !!(flags & 0x400);
  const hex = sec('HEX').replace(/[^0-9a-f]/gi, '').toLowerCase(); const md5 = sec('MD5');
  if (hex.length < 0x400 * 2) throw new Error('قراية factory ماكملتش');
  const at = off => hex.slice(off * 2, off * 2 + 12);
  const cells = new Map();
  for (const l of sec('CELLS').split('\n').filter(Boolean)) {
    const [p, lab, v] = l.split('|'); if (!/factory|art/i.test(lab || '') || !v || v.length < 16) continue;
    const off = parseInt(v.slice(0, 8), 16), len = parseInt(v.slice(8, 16), 16);
    if (/eeprom/i.test(p)) { if (!cells.has(off + 4)) cells.set(off + 4, { kind: 'wifi', why: 'eeprom ' + off.toString(16) }); }
    else if (len === 6) cells.set(off, { kind: 'eth', why: 'DT ' + off.toString(16) });
  }
  for (const l of sec('PROPS').split('\n').filter(Boolean)) { const v = l.split('|')[1] || ''; if (v.length >= 16) { const off = parseInt(v.slice(8, 16), 16); if (off < size) cells.set(off, { kind: 'eth', why: 'mtd-mac-address ' + off.toString(16) }); } }
  for (const base of [0, 0x8000]) { const id2 = hex.slice(base * 2 + 2, base * 2 + 4); if ((id2 === '76' || id2 === '79') && macOkHex(at(base + 4)) && !cells.has(base + 4)) cells.set(base + 4, { kind: 'wifi', why: 'MT' + id2 + hex.slice(base * 2, base * 2 + 2) }); }
  // ماكات الجهاز الحقيقية من الكروت الفعلية — أدق طريقة: ندوّر على الماك ده نفسه جوه factory
  const net = sec('NET').split('\n').filter(Boolean).map(l => { const [n, a] = l.split(' '); return { n, a }; }).filter(x => /^(br-lan|eth\d|lan\d|wan|wlan\d|phy\d)/.test(x.n));
  const baseOf = mac => { const b = mac.toLowerCase().split(':'); b[0] = (parseInt(b[0], 16) & ~2).toString(16).padStart(2, '0'); return b.join(':'); };
  const realMacs = new Set(net.map(x => x.a).filter(a => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(a)).map(a => a.toLowerCase()));
  const realBases = new Set([...realMacs].map(baseOf));
  // دوّر على الماك الحقيقي (وصيغته الأساسية) داخل الفلاشة وحدد مكانه بالظبط
  for (const rm of new Set([...realMacs, ...realBases])) {
    const needle = rm.replace(/:/g, ''); let idx = hex.indexOf(needle);
    while (idx >= 0) { if (idx % 2 === 0) { const off = idx / 2; if (!cells.has(off)) cells.set(off, { kind: realBases.has(rm) ? 'eth' : 'wifi', why: 'مطابق لماك الجهاز' }); } idx = hex.indexOf(needle, idx + 1); }
  }
  const others = new Map();
  for (const x of Object.values(db.devices)) if (x.id !== id) for (const f of [{ mac: x.mac }, ...(x.ifaces || [])]) if (f.mac) others.set(f.mac.toLowerCase(), label(x));
  let list = [...cells.entries()].sort((a, b) => a[0] - b[0]).map(([off, c]) => { const h = at(off); return { off, hex: '0x' + off.toString(16), kind: c.kind, why: c.why, mac: macOkHex(h) ? fmtMacHex(h) : null, dupWith: macOkHex(h) ? others.get(fmtMacHex(h)) || null : null }; }).filter(c => c.mac);
  // أمان: اكتب بس في المكان اللي قيمته ماك الجهاز الفعلي (أو صيغته الأساسية) — مش داتا معايرة في الـ EEPROM
  if (realMacs.size) list = list.filter(c => realMacs.has(c.mac.toLowerCase()) || realBases.has(baseOf(c.mac)));
  if (!list.length) throw new Error('مش قادر أتأكد من مكان ماك البورده في الجهاز ده — القيم اللي في factory مش مطابقة لماك الجهاز الفعلي، فأوقفت الكتابة للأمان (البورده دي غالبًا بتخزّن الماك بطريقة مختلفة).');
  const oui = list.find(c => c.kind === 'eth')?.mac.slice(0, 8) || list[0].mac.slice(0, 8);
  const hx = n => n.toString(16).padStart(2, '0'); let nb, t = 0;
  do { const r = crypto.randomBytes(3); nb = [hx(r[0]), hx(r[1]), hx(r[2] & 0xf0)]; if (++t > 50) throw new Error('مش قادر أعمل ماك جديد'); }
  while ([...Array(16).keys()].some(k => others.has(`${oui}:${nb[0]}:${nb[1]}:${hx(parseInt(nb[2], 16) + k)}`)));
  let e = 0, w = 2;
  for (const c of list) { const k = c.kind === 'eth' ? Math.min(e++, 1) : w++; c.newMac = `${oui}:${nb[0]}:${nb[1]}:${hx(parseInt(nb[2], 16) + k)}`; }
  boardScans[id] = { at: Date.now(), mtd, name, size, md5, hex, list };
  return { ok: true, part: name, mtd, size, writable, list, net, hasOverride: net.some(x => /^8e:/.test(x.a)) };
}
async function boardWrite(id) {
  const d = db.devices[id]; const s = boardScans[id];
  if (!d || !s || Date.now() - s.at > 15 * 60e3) throw new Error('اعمل فحص الأول (الفحص القديم انتهى)');
  try { fs.writeFileSync(path.join(BACKUP_DIR, `factory_${d.ip}_${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.hex`), s.hex); } catch {}
  const oct = mac => mac.split(':').map(b => '\\' + parseInt(b, 16).toString(8).padStart(3, '0')).join('');
  const patch = s.list.map(c => `printf '${oct(c.newMac)}' | dd of=/tmp/msc_n.bin bs=1 seek=${c.off} conv=notrunc 2>/dev/null`).join('\n');
  const cmd = `dd if=/dev/${s.mtd} of=/tmp/msc_o.bin 2>/dev/null
[ "$(md5sum /tmp/msc_o.bin | cut -c1-32)" = "${s.md5}" ] || { echo CHANGED; exit 0; }
cp /tmp/msc_o.bin /tmp/msc_n.bin
${patch}
[ -f /etc/msc-factory-backup.bin ] || cp /tmp/msc_o.bin /etc/msc-factory-backup.bin
mtd -q write /tmp/msc_n.bin ${s.name} 2>&1 || echo MTD_FAIL
dd if=/dev/${s.mtd} of=/tmp/msc_c.bin 2>/dev/null
if [ "$(md5sum /tmp/msc_c.bin | cut -c1-32)" = "$(md5sum /tmp/msc_n.bin | cut -c1-32)" ]; then echo WRITE_OK
 for o in $(uci show network | grep -E "\\.macaddr='8e:" | cut -d= -f1); do uci -q delete $o; done
 for o in $(uci show wireless | grep -E "\\.macaddr='8e:" | cut -d= -f1); do uci -q delete $o; done
 uci commit network; uci commit wireless
elif [ "$(md5sum /tmp/msc_c.bin | cut -c1-32)" = "${s.md5}" ]; then echo NOT_WRITTEN
else echo VERIFY_FAIL; fi
rm -f /tmp/msc_o.bin /tmp/msc_n.bin /tmp/msc_c.bin`;
  const out = String(await shellOn(d, cmd, 60000));
  if (out.includes('CHANGED')) throw new Error('محتوى factory اتغير من وقت الفحص — اعمل فحص تاني');
  if (out.includes('NOT_WRITTEN') || (out.includes('MTD_FAIL') && !out.includes('WRITE_OK'))) throw new Error('جزء factory مقفول (read-only) في السوفت ده، ومحصلش أي تغيير. محتاج سوفت factory فيه مفتوح، أو تغيّره من Breed');
  if (out.includes('VERIFY_FAIL')) { addInbox('crit', d, `⚠ كتابة factory مش مظبوطة على ${label(d)}`, 'ماتعملش ريستارت للجهاز — اضغط «رجّع الأصلي» من الدعم الفني'); throw new Error('الكتابة ماتأكدتش — ماتعملش ريستارت للجهاز، واضغط «رجّع الأصلي» دلوقتي'); }
  if (!out.includes('WRITE_OK')) throw new Error(out.trim().slice(-300) || 'فشل');
  d.macFixedAt = Date.now(); d.newMac = s.list[0].newMac; delete boardScans[id];
  addInbox('info', d, `ماك البورده اتغير لـ ${label(d)}`, `${d.ip} — ${s.list.map(c => `${c.hex}: ${c.mac} ← ${c.newMac}`).join('\n')}\nنسخة الأصل على الجهاز في /etc/msc-factory-backup.bin`);
  saveDb();
  // ريستارت فوري حقيقي (أمر مباشر — مش في الخلفية علشان ميموتش لما SSH يقفل)
  shellOn(d, 'reboot', 8000).catch(() => {});
  return { ok: true, list: s.list };
}
async function boardRestore(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  const out = String(await shellOn(d, `B=/etc/msc-factory-backup.bin; [ -f $B ] || B=/etc/msn-factory-backup.bin; [ -f $B ] || { echo NO_BACKUP; exit 0; }
P=$(grep -iE '"(factory|art)"' /proc/mtd | head -1); L=$(echo "$P" | cut -d'"' -f2); N=$(echo "$P" | cut -d: -f1 | tr -dc 0-9)
mtd -q write $B $L 2>&1
dd if=/dev/mtd$N of=/tmp/msc_c.bin 2>/dev/null
[ "$(md5sum /tmp/msc_c.bin | cut -c1-32)" = "$(md5sum $B | cut -c1-32)" ] && echo RESTORE_OK; rm -f /tmp/msc_c.bin`, 60000));
  if (out.includes('NO_BACKUP')) throw new Error('مفيش نسخة احتياطية على الجهاز ده');
  if (!out.includes('RESTORE_OK')) throw new Error('الإرجاع ماتأكدش: ' + out.trim().slice(-200));
  addInbox('info', d, `رجع factory الأصلي لـ ${label(d)}`, 'اعمل ريستارت للجهاز عشان يرجع للماك القديم'); return { ok: true };
}
app.post('/api/support/scan', auth('operator'), async (req, res) => { try { res.json(await boardScan(req.body.id)); } catch (e) { res.json({ ok: false, error: errAr(e.message) }); } });
app.post('/api/support/write', auth('admin'), async (req, res) => { audit(req, 'ماك البورده الدائم', label(db.devices[req.body.id])); try { res.json(await boardWrite(req.body.id)); } catch (e) { res.json({ ok: false, error: errAr(e.message) }); } });
app.post('/api/support/restore', auth('admin'), async (req, res) => { audit(req, 'رجوع factory الأصلي', label(db.devices[req.body.id])); try { res.json(await boardRestore(req.body.id)); } catch (e) { res.json({ ok: false, error: errAr(e.message) }); } });
app.get('/api/l2', auth(), (req, res) => { const loop = loopReport(); res.json({ ok: true, run: l2Run, at: db.l2?.at || null, scanned: db.l2?.scanned || 0, errors: db.l2?.errors || [], loop, dups: dupClusters() }); });
app.post('/api/l2/scan', auth('operator'), (req, res) => { l2Scan(req.user.username); res.json({ ok: true }); });
app.post('/api/l2/newmac', auth('operator'), async (req, res) => {
  const ids = [].concat(req.body.ids || req.body.id || []); const out = []; audit(req, 'ماك جديد', ids.map(id => db.devices[id] ? label(db.devices[id]) : id).join('، '));
  for (const id of ids) { try { out.push({ id, ok: true, mac: await newMac(id) }); } catch (e) { out.push({ id, ok: false, error: e.message }); } }
  res.json({ ok: true, results: out });
});
app.post('/api/l2/loop', auth('operator'), async (req, res) => { audit(req, 'لوب: ' + req.body.action, `${label(db.devices[req.body.id])}${req.body.port ? ' — ' + req.body.port : ''}`); try { res.json({ ok: true, msg: await loopAction(req.body.id, req.body.action, req.body.port) }); } catch (e) { res.json({ ok: false, error: e.message }); } });
app.get('/api/smart', auth(), (req, res) => { const S = db.settings.smart; const L = smartList(S); const live = smartLast && jobs.find(j => j.id === smartLast.jobId); res.json({ ok: true, settings: S, count: L.length, up: L.filter(d => d.state === 'up').length, last: db.meta.smartLast || null, job: live || null }); });
app.post('/api/smart', auth('admin'), (req, res) => {
  const b = req.body; const S = db.settings.smart;
  if (b.times) S.times = [...new Set(b.times.filter(t => /^\d{2}:\d{2}$/.test(t)))].sort();
  if (b.days) S.days = b.days.map(Number).filter(n => n >= 0 && n <= 6);
  if (b.families) S.families = b.families.filter(f => ACTIONS.reboot.families.includes(f));
  for (const k of ['enabled', 'verify']) if (b[k] != null) S[k] = !!b[k];
  for (const k of ['gapSec', 'minUptimeH', 'delaySec']) if (b[k] != null) S[k] = Math.max(0, Number(b[k]) || 0);
  if (b.mode) S.mode = b.mode === 'chain' ? 'chain' : 'all'; S.delaySec = Math.max(10, S.delaySec || 30);
  if (b.siteId != null) S.siteId = b.siteId;
  audit(req, 'إعدادات الريستارت الذكي', `${S.enabled ? 'شغال' : 'متوقف'} — ${S.times.join('، ')}`);
  saveDb(); res.json({ ok: true });
});
app.post('/api/smart/run', auth('admin'), async (req, res) => { audit(req, 'تشغيل الريستارت الذكي يدوي'); const j = await runSmart(req.user.username); res.json(j ? { ok: true, total: j.total } : { ok: false, error: 'مفيش أجهزة شغالة تتعمل' }); });
app.get('/api/apcheck', auth(), (req, res) => res.json({ ok: true, run: apRun, data: db.apcheck || null, settings: db.settings.apcheck }));
app.post('/api/apcheck/scan', auth('operator'), (req, res) => { apCheck(req.user.username); res.json({ ok: true }); });
// نطق عربي للإشعارات الصوتية (للأجهزة اللي مفيهاش صوت عربي متسطب)
const ttsCache = new Map();
app.get('/api/tts', auth(), async (req, res) => {
  const t = String(req.query.t || '').slice(0, 200).trim(); if (!t) return res.status(400).json({ ok: false });
  try {
    let buf = ttsCache.get(t);
    if (!buf) {
      const r = await fetch('https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl=ar&q=' + encodeURIComponent(t), { headers: { 'User-Agent': 'Mozilla/5.0', Referer: 'https://translate.google.com/' }, signal: AbortSignal.timeout(10000) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      buf = Buffer.from(await r.arrayBuffer()); ttsCache.set(t, buf); if (ttsCache.size > 300) ttsCache.delete(ttsCache.keys().next().value);
    }
    res.setHeader('Content-Type', 'audio/mpeg'); res.setHeader('Cache-Control', 'private, max-age=86400'); res.end(buf);
  } catch (e) { res.status(502).json({ ok: false, error: e.message }); }
});
app.get('/api/ops/jobs', auth(), (req, res) => res.json({ ok: true, live: jobs, history: db.jobs.slice(0, 40) }));
app.get('/api/schedules', auth(), (req, res) => res.json({ ok: true, list: db.schedules }));
app.post('/api/schedules', auth('admin'), (req, res) => {
  const b = req.body; let s = db.schedules.find(x => x.id === b.id);
  if (!/^\d{2}:\d{2}$/.test(b.time || '')) return res.json({ ok: false, error: 'اكتب الوقت صح' });
  if (!s) { s = { id: uid(), createdAt: Date.now() }; db.schedules.push(s); }
  Object.assign(s, { name: String(b.name || 'ريستارت مجدول').trim(), enabled: b.enabled !== false, time: b.time, days: (b.days || []).map(Number), action: b.action || 'reboot', target: b.target || { type: 'all' }, gapSec: Number(b.gapSec ?? 5), cmd: b.cmd || '' });
  saveDb(); res.json({ ok: true });
});
app.post('/api/schedules/delete', auth('admin'), (req, res) => { db.schedules = db.schedules.filter(s => s.id !== req.body.id); saveDb(); res.json({ ok: true }); });
app.post('/api/schedules/run', auth('admin'), async (req, res) => { const s = db.schedules.find(x => x.id === req.body.id); if (!s) return res.json({ ok: false }); const j = await runJob({ action: s.action, target: s.target, cmd: s.cmd, gapSec: s.gapSec, by: req.user.username, name: `يدوي: ${s.name}` }); res.json({ ok: true, job: { id: j.id } }); });

function pubSettings() { const S = structuredClone(db.settings); S.creds = S.creds.map(c => ({ family: c.family, user: c.user, hasPass: !!c.pass })); S.telegram.token = S.telegram.token ? '••••••' : ''; return S; }
app.get('/api/settings', auth('admin'), (req, res) => res.json({ ok: true, settings: pubSettings(), users: db.users.map(u => ({ id: u.id, username: u.username, name: u.name, role: u.role, disabled: !!u.disabled })), installId: db.meta.installId }));
app.post('/api/settings', auth('admin'), (req, res) => {
  const b = req.body.settings || {}; const S = db.settings;
  if (b.networkName != null) S.networkName = String(b.networkName).slice(0, 60);
  for (const k of ['intervalSec', 'timeoutMs', 'failThreshold', 'trafficSec', 'keepBackups']) if (b[k] != null && Number(b[k]) > 0) S[k] = Number(b[k]);
  S.intervalSec = Math.max(10, S.intervalSec); S.trafficSec = Math.max(5, S.trafficSec); S.failThreshold = Math.min(10, Math.max(1, S.failThreshold));
  if (b.autoBackup != null) S.autoBackup = !!b.autoBackup;
  if (Array.isArray(b.ranges)) S.ranges = b.ranges.map(String).map(s => s.trim()).filter(r => expandRange(r).length);
  if (Array.isArray(b.creds)) S.creds = b.creds.filter(c => c.user).map((c, i) => ({ family: c.family || 'any', user: String(c.user).trim(), pass: c.pass ? enc(c.pass) : c.empty ? '' : (c.keep != null && S.creds[c.keep] ? S.creds[c.keep].pass : '') }));
  if (b.telegram) { const T = S.telegram; for (const k of ['enabled', 'notifyDown', 'notifyUp', 'notifyAffected', 'notifyPorts', 'notifyReboot']) if (b.telegram[k] != null) T[k] = !!b.telegram[k]; for (const k of ['chatId', 'quietFrom', 'quietTo']) if (b.telegram[k] != null) T[k] = String(b.telegram[k]).trim(); if (b.telegram.token && b.telegram.token !== '••••••') T.token = enc(b.telegram.token.trim()); }
  audit(req, 'الإعدادات', 'اتعدلت');
  saveDb(); restartTimers(); res.json({ ok: true });
});
app.post('/api/telegram/test', auth('admin'), async (req, res) => res.json(await tgSend(`✅ <b>تجربة تنبيهات ${APP}</b>\n${escH(db.settings.networkName)}\n${CREDIT}`)));
app.post('/api/users', auth('admin'), (req, res) => {
  const b = req.body;
  if (b.delete) { if (b.id === req.user.id) return res.json({ ok: false, error: 'مينفعش تمسح نفسك' }); db.users = db.users.filter(u => u.id !== b.id); saveDb(); return res.json({ ok: true }); }
  let u = db.users.find(x => x.id === b.id);
  const username = String(b.username || '').trim(); if (!u && (username.length < 3 || String(b.password || '').length < 6)) return res.json({ ok: false, error: 'اسم المستخدم 3 حروف وكلمة السر 6 على الأقل' });
  if (db.users.some(x => x.username === username && x.id !== b.id)) return res.json({ ok: false, error: 'اسم المستخدم موجود' });
  if (!u) { u = { id: uid(), createdAt: Date.now() }; db.users.push(u); }
  if (username) u.username = username; u.name = String(b.name || username || u.name); u.role = LEVEL[b.role] != null ? b.role : 'viewer';
  if (u.id === req.user.id) u.role = 'admin';
  u.disabled = u.id === req.user.id ? false : !!b.disabled; if (b.password) u.pass = hashPass(b.password);
  audit(req, 'الحسابات', `${b.delete ? 'مسح' : 'حفظ'} ${b.username || ''}`);
  saveDb(); res.json({ ok: true });
});

app.post('/api/backup/export', auth('admin'), (req, res) => {
  const p = String(req.body.password || ''); if (p.length < 6) return res.json({ ok: false, error: 'كلمة سر الباك أب 6 حروف على الأقل' });
  res.json({ ok: true, name: `MSaeed-Core-${new Date().toISOString().slice(0, 10)}.mscbak`, data: packBackup(p) });
});
app.post('/api/backup/restore', auth('admin'), (req, res) => {
  try { const x = unpackBackup(String(req.body.data || ''), String(req.body.password || '')); localBackup('before-restore'); applyRestore(x); audit(req, 'استرجاع باك أب', 'من ملف'); res.json({ ok: true, restart: !NATIVE() && process.env.MSC_LAUNCHER === '1' }); }
  catch (e) { res.json({ ok: false, error: e.message }); }
});
app.get('/api/backups', auth('admin'), (req, res) => res.json({ ok: true, files: (fs.readdirSync(BACKUP_DIR) || []).filter(f => f.endsWith('.mscbak')).sort().reverse().map(f => ({ f, size: fs.statSync(path.join(BACKUP_DIR, f)).size })) }));
app.post('/api/backups/now', auth('admin'), (req, res) => res.json({ ok: true, f: localBackup('manual') }));
app.post('/api/backups/restore', auth('admin'), (req, res) => {
  try { const f = path.basename(String(req.body.f || '')); const x = unpackBackup(fs.readFileSync(path.join(BACKUP_DIR, f), 'utf8'), KEY.toString('hex')); localBackup('before-restore'); applyRestore(x); res.json({ ok: true }); }
  catch (e) { res.json({ ok: false, error: e.message }); }
});

/* ======================= التحديث التلقائي من GitHub ======================= */
// البرنامج متخزن في فولدر core جوه ريبو M saeed Network (جنبه ومنفصل عنه)
const REPO = 'sm0902556-sketch/msaeed-network';
const UPDATE_BASE = process.env.UPDATE_BASE || `https://raw.githubusercontent.com/${REPO}/main/core/`;
let upd = { checkedAt: 0, latest: null, status: 'idle', error: null };
const verNum = v => String(v || '0').split('.').map(Number).reduce((a, n) => a * 1000 + (n || 0), 0);
async function checkUpdate(apply = true) {
  if (process.env.NO_UPDATE === '1' || NATIVE()) return upd;
  try {
    upd.status = 'checking';
    let base = UPDATE_BASE;
    try {
      const c = await fetch(`https://api.github.com/repos/${REPO}/commits/main`, { headers: { Accept: 'application/vnd.github.sha', 'User-Agent': 'msaeed-core' }, signal: AbortSignal.timeout(15000) });
      if (c.ok) { const sha = (await c.text()).trim(); if (/^[0-9a-f]{40}$/.test(sha)) base = UPDATE_BASE.replace('/main/', `/${sha}/`); }
    } catch {}
    const r = await fetch(base + 'version.json?t=' + Date.now(), { signal: AbortSignal.timeout(15000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const v = await r.json(); Object.assign(upd, { latest: v.version, notes: v.notes || '', checkedAt: Date.now(), error: null });
    if (verNum(v.version) <= verNum(VERSION)) { upd.status = 'uptodate'; return upd; }
    if (!apply) { upd.status = 'available'; return upd; }
    upd.status = 'downloading';
    const got = [];
    for (const [file, hash] of Object.entries(v.files || {})) {
      if (file.includes('..') || path.isAbsolute(file) || file.startsWith('data')) throw new Error('ملف مش مسموح: ' + file);
      const fr = await fetch(base + file + '?v=' + v.version, { signal: AbortSignal.timeout(90000) });
      if (!fr.ok) throw new Error(`${file}: HTTP ${fr.status}`);
      const buf = Buffer.from(await fr.arrayBuffer());
      if (crypto.createHash('sha256').update(buf).digest('hex') !== hash) throw new Error('الملف اتغير في السكة: ' + file);
      got.push([file, buf]);
    }
    for (const [file, buf] of got) { const dst = path.join(__dirname, file); fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.writeFileSync(dst + '.new', buf); fs.renameSync(dst + '.new', dst); }
    upd.status = 'restarting';
    addInbox('info', null, `اتحدث البرنامج لنسخة ${v.version} ✅`, v.notes || ''); saveNow();
    setTimeout(() => process.exit(0), 1500);
  } catch (e) { upd.status = 'error'; upd.error = e.message; upd.checkedAt = Date.now(); }
  return upd;
}
app.get('/api/update', auth(), (req, res) => res.json({ ok: true, version: VERSION, ...upd }));
app.post('/api/update', auth('admin'), async (req, res) => res.json({ ok: true, version: VERSION, ...(await checkUpdate(true)) }));

/* ======================= التشغيل ======================= */
let tL2 = null, tAp = null, tStuck = null, tMon = null, tTraffic = null, tSched = null, tQueue = null;
function restartTimers() {
  clearInterval(tMon); clearInterval(tTraffic); clearInterval(tSched); clearInterval(tQueue);
  tMon = setInterval(monitorTick, 5000);
  tTraffic = setInterval(trafficTick, db.settings.trafficSec * 1000);
  tSched = setInterval(scheduleTick, 20000);
  clearInterval(tStuck); const sm = db.settings.stuck.autoEveryMin; if (sm > 0) tStuck = setInterval(() => stuckScan('auto'), sm * 60e3);
  tQueue = setInterval(flushQueue, 15000);
  clearInterval(tL2); const lm = db.settings.l2.autoEveryMin; if (lm > 0) tL2 = setInterval(() => l2Scan('auto'), lm * 60e3);
  clearInterval(tAp); const am = db.settings.apcheck.autoEveryMin; if (am > 0) tAp = setInterval(() => apCheck('auto'), am * 60e3);
}
function startEngine() { restartTimers(); setTimeout(monitorTick, 1200); setTimeout(trafficTick, 3000); startPassive(); setTimeout(neighborsToDetected, 20000); setInterval(neighborsToDetected, 10 * 60e3); }
function startServer() {
  const srv = app.listen(PORT, '0.0.0.0', () => {
    console.log(`${APP} ${VERSION} شغال على http://localhost:${PORT} — ${CREDIT}`);
    startEngine();
    setInterval(() => checkUpdate(true), 15 * 60e3);
  });
  srv.on('error', e => { console.error(e.code === 'EADDRINUSE' ? `البورت ${PORT} مستخدم — البرنامج شغال بالفعل` : e.message); process.exit(e.code === 'EADDRINUSE' ? 3 : 1); });
}
if (require.main === module) {
  // قبل ما البرنامج يفتح: يشيّك على تحديث وينزّله الأول
  const startup = process.env.NO_UPDATE === '1' ? Promise.resolve() : Promise.race([checkUpdate(true), new Promise(r => setTimeout(r, 20000))]);
  startup.then(() => { if (upd.status !== 'restarting') startServer(); });
  process.on('SIGINT', () => { try { saveNow(); } catch {} process.exit(0); });
}
module.exports = { app, VERSION, startEngine, monitorTick, trafficTick, parseCollect, expandRange, httpFamily, fingerprint, packBackup, unpackBackup, db: () => db };
