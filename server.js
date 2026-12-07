/*
 * M saeed Network — لوحة مراقبة الشبكة
 * المبرمج محمد سعيد — واتساب 01123840671
 *
 * سيرفر واحد بيشتغل جوه الشبكة (كمبيوتر ويندوز أو VM لينكس على الـ ESXi):
 *  - بيفحص رينجات الأكسسات بـ SSH (OpenWrt / Ubiquiti airOS / DD-WRT)
 *  - بيبني شجرة الشبكة (مين ورا مين) تلقائي + تثبيت يدوي
 *  - تنبيهات تليجرام (وقع / رجع / ريستارت / إشارة ضعيفة / رام)
 *  - ترمينال SSH من المتصفح + أوامر جماعية + باك أب
 *  - قراءة اختيارية من المايكروتك (قراءة بس، بدون أي تعديل)
 */
'use strict';
const express = require('express');
const fs = require('fs');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { Client } = require('ssh2');

const VERSION = require('./package.json').version; // رقم النسخة من package.json علشان مايختلفش عن version.json
const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_FILE = path.join(DATA_DIR, 'secret.key');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
fs.mkdirSync(BACKUP_DIR, { recursive: true });

/* ======================= تخزين وتشفير ======================= */
if (!fs.existsSync(KEY_FILE)) fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('hex'));
const KEY = Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
function enc(txt) {
  if (!txt) return '';
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const e = Buffer.concat([c.update(String(txt), 'utf8'), c.final()]);
  return 'enc:' + Buffer.concat([iv, c.getAuthTag(), e]).toString('base64');
}
function dec(v) {
  if (!v || !String(v).startsWith('enc:')) return v || '';
  try {
    const b = Buffer.from(v.slice(4), 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', KEY, b.subarray(0, 12));
    d.setAuthTag(b.subarray(12, 28));
    return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
  } catch { return ''; }
}
function hashPass(p, salt = crypto.randomBytes(16).toString('hex')) {
  return salt + ':' + crypto.scryptSync(String(p), salt, 32).toString('hex');
}
function checkPass(p, h) {
  const [salt, x] = String(h).split(':');
  const y = crypto.scryptSync(String(p), salt, 32).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(x, 'hex'), Buffer.from(y, 'hex'));
}

// رينجات الأكسسات بتاعة الشبكة (زي «فحص عميل معلق»)
const ALL_RANGES = [15, 16, 17, 18, 20, 30, 35, 40, 50, 60, 70, 80, 90, 100].map(n => `192.168.${n}.2-254`);
const DEFAULT_DB = {
  settings: {
    networkName: 'شبكة M saeed',
    ranges: ALL_RANGES.slice(),
    creds: [{ user: 'root', pass: '' }],
    intervalSec: 120,
    weakSignal: -75,
    maxLoad: 2.5,
    maxMemPct: 88,
    telegram: { enabled: false, token: '', chatId: '', quietFrom: '', quietTo: '' },
    mikrotik: { enabled: false, host: '10.0.0.1', port: 8728, user: '', pass: '' },
    stuck: { idleSec: 300, autoKick: false },
    nightly: { enabled: false, times: ['05:00', '17:00'], mode: 'wifi', scope: 'all', ids: [], scanFirst: true, verify: true },
    protect: { dhcpEnabled: true, dhcpEveryMin: 10, allowedDhcp: [], loopEnabled: true },
    report: { enabled: true, time: '08:00', bot: true },
    apProfile: { ssid24: 'M saeed', ssid5: 'M saeed 5G', key: '', ageing: 10, isolate: true, disassocLowAck: false, ch5: 36, txpower: '' },
    license: { key: '' },
    owner: { githubToken: '', repo: 'sm0902556-sketch/msaeed-network', customers: [] },
    theme: 'dark',
  },
  users: [],
  devices: {},
  alerts: [],
  history: {},
  mikrotik: null,
};
let db;
function loadDb() {
  try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch { db = structuredClone(DEFAULT_DB); }
  const base = structuredClone(DEFAULT_DB.settings);
  db.settings = Object.assign(base, db.settings || {});
  for (const k of Object.keys(DEFAULT_DB.settings)) if (typeof DEFAULT_DB.settings[k] === 'object' && !Array.isArray(DEFAULT_DB.settings[k])) db.settings[k] = Object.assign(structuredClone(DEFAULT_DB.settings[k]), db.settings[k] || {});
  // النسخ القديمة كانت بتفحص رينج 90 بس — لو الإعداد لسه على الافتراضي القديم نخليه كل الرينجات
  if (!db.settings.rangesV2) { const R = db.settings.ranges || []; if (!R.length || (R.length === 1 && R[0] === '192.168.90.2-254')) db.settings.ranges = ALL_RANGES.slice(); db.settings.rangesV2 = true; }
  if (!db.installId) db.installId = 'MS-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  db.stuck = db.stuck || []; db.dhcpSeen = db.dhcpSeen || {};
  const N0 = db.settings.nightly; if (N0.time) { if (N0.enabled) N0.times = [N0.time]; delete N0.time; } if (!Array.isArray(N0.times)) N0.times = [];
  for (const k of ['users', 'alerts']) db[k] = db[k] || [];
  for (const k of ['devices', 'history']) db[k] = db[k] || {};
  if (!db.users.length) {
    db.users.push({ id: 1, username: 'admin', name: 'المبرمج محمد سعيد', role: 'admin', pass: hashPass('admin'), mustChange: true });
    console.log('أول تشغيل: اسم المستخدم admin وكلمة المرور admin (غيّرها من الإعدادات)');
  }
}
let saveTimer = null;
function saveDb() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db));
    fs.renameSync(DB_FILE + '.tmp', DB_FILE);
  }, 500);
}
loadDb();

/* ======================= أدوات الشبكة ======================= */
function ipToInt(ip) { return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0; }
function intToIp(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
// يقبل: 192.168.90.0/24  أو  192.168.90.2-254  أو  192.168.90.2-192.168.90.50  أو IP واحد
function expandRange(r) {
  r = String(r).trim(); if (!r) return [];
  const out = [];
  if (r.includes('/')) {
    const [ip, bits] = r.split('/');
    const b = Number(bits); if (b < 16 || b > 32) return [];
    const base = ipToInt(ip) & (b === 32 ? 0xffffffff : (~((1 << (32 - b)) - 1)) >>> 0);
    const size = 2 ** (32 - b);
    for (let i = size > 2 ? 1 : 0; i < (size > 2 ? size - 1 : size); i++) out.push(intToIp((base + i) >>> 0));
  } else if (r.includes('-')) {
    const [a, b] = r.split('-');
    const s = ipToInt(a);
    const e = b.includes('.') ? ipToInt(b) : ((s & 0xffffff00) | Number(b)) >>> 0;
    for (let n = s; n <= e && out.length < 4096; n++) out.push(intToIp(n));
  } else out.push(r);
  return out;
}
function tcpAlive(ip, port = 22, timeout = 900) {
  return new Promise(res => {
    const s = net.connect({ host: ip, port });
    const done = v => { s.destroy(); res(v); };
    s.setTimeout(timeout, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}
async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}
function sshExec(ip, user, pass, cmd, timeout = 15000) {
  return new Promise((resolve, reject) => {
    const c = new Client(); let out = '', err = ''; let finished = false;
    const t = setTimeout(() => { if (!finished) { finished = true; c.end(); reject(new Error('timeout')); } }, timeout);
    c.on('ready', () => {
      c.exec(cmd, (e, st) => {
        if (e) { clearTimeout(t); finished = true; c.end(); return reject(e); }
        st.on('data', d => { out += d; if (out.length > 2e6) st.close(); });
        st.stderr.on('data', d => { err += d; });
        st.on('close', () => { clearTimeout(t); if (!finished) { finished = true; c.end(); resolve(out + (err ? '\n' + err : '')); } });
      });
    });
    c.on('error', e => { clearTimeout(t); if (!finished) { finished = true; reject(e); } });
    c.connect({
      host: ip, port: 22, username: user, password: pass, readyTimeout: 8000,
      tryKeyboard: true,
      algorithms: { serverHostKey: ['ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-256', 'rsa-sha2-512'],
        kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1'] },
    });
    c.on('keyboard-interactive', (n, i, l, p, finish) => finish([pass]));
  });
}

/* ======================= سكربت جمع البيانات ======================= */
const COLLECT = `
if [ -f /etc/openwrt_release ]; then echo "OS=openwrt";
 echo "##HOST"; cat /proc/sys/kernel/hostname
 echo "##BOARD"; ubus call system board 2>/dev/null
 echo "##UPTIME"; cat /proc/uptime
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemAvailable' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null) $([ -e $n/brport ] && echo br || echo -)"; done
 echo "##LOOP"; dmesg 2>/dev/null | grep -iE "own address as source|loop detected|loop on port|storm|blocking state" | tail -25
 echo "##UPL"; gw=$(ip route 2>/dev/null | awk '/default/{print $3; exit}'); [ -z "$gw" ] && gw=$(uci -q get network.lan.gateway); [ -z "$gw" ] && gw=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet /{split($2,a,"/"); split(a[1],b,"."); print b[1]"."b[2]"."b[3]".1"; exit}'); mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); if [ -z "$mac" ] && [ -n "$gw" ]; then ping -c1 -W1 $gw >/dev/null 2>&1; mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); fi; up=""; how=""; [ -n "$mac" ] && up=$(bridge fdb show br br-lan 2>/dev/null | grep -i "$mac" | grep -v self | awk '{print $3; exit}') && [ -n "$up" ] && how=gw; if [ -z "$up" ]; then up=$(bridge fdb show br br-lan 2>/dev/null | grep -v -e self -e permanent | awk '{print $3}' | sort | uniq -c | sort -rn | awk '{print $2; exit}'); how=fdb; fi; if [ -z "$up" ] && command -v brctl >/dev/null 2>&1; then pn=$(brctl showmacs br-lan 2>/dev/null | awk 'NR>1 && $3=="no"{print $1}' | sort | uniq -c | sort -rn | awk '{print $2; exit}'); for p in /sys/class/net/br-lan/brif/*; do [ "$(cat $p/port_no 2>/dev/null)" = "$(printf '0x%x' $pn 2>/dev/null)" ] && up=$(basename $p) && how=brctl; done; fi; if [ -z "$up" ]; then w=""; n=0; for p in /sys/class/net/br-lan/brif/*; do b=$(basename $p); case $b in phy*|wlan*|ath*|ra*|rai*) continue;; esac; [ "$(cat /sys/class/net/$b/operstate 2>/dev/null)" = up ] && { w=$b; n=$((n+1)); }; done; [ $n = 1 ] && up=$w && how=single; fi; echo "$up $how"
 echo "##WIFI"; for i in $(iw dev 2>/dev/null | awk '/Interface/{print $2}'); do echo "@@IF $i"; iwinfo $i info 2>/dev/null; echo "@@ST"; iw dev $i station dump 2>/dev/null | grep -E '^Station|signal:|connected time|tx bitrate|rx bitrate|inactive time'; done
 echo "##END"
elif command -v mca-status >/dev/null 2>&1; then echo "OS=airos";
 echo "##MCA"; mca-status 2>/dev/null
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null) $([ -e $n/brport ] && echo br || echo -)"; done
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemFree|Cached' /proc/meminfo
 echo "##STA"; wstalist 2>/dev/null
 echo "##END"
elif command -v nvram >/dev/null 2>&1; then echo "OS=ddwrt";
 echo "##HOST"; nvram get router_name
 echo "##MODEL"; nvram get DD_BOARD
 echo "##UPTIME"; cat /proc/uptime
 echo "##LOAD"; cat /proc/loadavg
 echo "##MEM"; grep -E 'MemTotal|MemFree' /proc/meminfo
 echo "##MACS"; for n in /sys/class/net/*; do echo "$(basename $n) $(cat $n/address 2>/dev/null) $(cat $n/operstate 2>/dev/null) $([ -e $n/brport ] && echo br || echo -)"; done
 echo "##WL"; for i in $(nvram get wl0_ifname) $(nvram get wl1_ifname); do echo "@@IF $i $(nvram get \${i}_ssid) $(nvram get \${i}_channel)"; wl -i $i assoclist 2>/dev/null | while read a m; do echo "STA $m $(wl -i $i rssi $m 2>/dev/null)"; done; done
 echo "##END"
else echo "OS=linux"; cat /proc/sys/kernel/hostname; echo "##UPTIME"; cat /proc/uptime; echo "##LOAD"; cat /proc/loadavg; echo "##END"; fi
`;

function sections(txt) {
  const s = {}; let cur = '_';
  for (const line of txt.split('\n')) {
    const m = line.match(/^##(\w+)/);
    if (m) { cur = m[1]; s[cur] = []; continue; }
    (s[cur] = s[cur] || []).push(line);
  }
  return s;
}
const normMac = m => String(m || '').toLowerCase().trim();
function parseMacs(lines = []) {
  const res = [];
  for (const l of lines) {
    const [n, m, state, br] = l.trim().split(/\s+/);
    if (m && /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(m) && m !== '00:00:00:00:00:00' && n !== 'lo') res.push({ ifname: n, mac: normMac(m), state: state || null, br: br === 'br' ? true : br === '-' ? false : null });
  }
  return res;
}
function parseMem(lines = []) {
  const v = {}; for (const l of lines) { const m = l.match(/(\w+):\s+(\d+)/); if (m) v[m[1]] = Number(m[2]); }
  const avail = v.MemAvailable ?? ((v.MemFree || 0) + (v.Cached || 0));
  return v.MemTotal ? { totalMb: Math.round(v.MemTotal / 1024), usedPct: Math.round(100 * (1 - avail / v.MemTotal)) } : null;
}
function parseOpenWrt(s) {
  const d = { os: 'OpenWrt' };
  d.hostname = (s.HOST || [])[0]?.trim();
  try { const b = JSON.parse((s.BOARD || []).join('\n')); d.model = b.model; d.firmware = b.release?.description || b.release?.version; } catch {}
  d.uptime = Math.floor(Number((s.UPTIME || ['0'])[0].split(' ')[0]));
  d.load = Number((s.LOAD || ['0'])[0].split(' ')[0]);
  d.mem = parseMem(s.MEM);
  d.ifaces = parseMacs(s.MACS);
  d.loopLines = (s.LOOP || []).map(l => l.trim()).filter(Boolean);
  const upl = ((s.UPL || [])[0] || '').trim().split(/\s+/);
  d.uplink = upl[0] || null; d.uplinkHow = upl[1] || null;
  d.radios = []; let r = null, inSt = false, sta = null;
  for (const l of s.WIFI || []) {
    let m;
    if ((m = l.match(/^@@IF (\S+)/))) { r = { ifname: m[1], stations: [] }; d.radios.push(r); inSt = false; continue; }
    if (!r) continue;
    if (l.startsWith('@@ST')) { inSt = true; continue; }
    if (!inSt) {
      if ((m = l.match(/ESSID:\s+"(.*)"/))) r.ssid = m[1];
      if ((m = l.match(/Access Point:\s+([0-9A-F:]{17})/i))) r.bssid = normMac(m[1]);
      if ((m = l.match(/Mode:\s+(\S+)\s+Channel:\s+(\d+)\s+\(([\d.]+)\s+GHz\)/))) { r.mode = m[1]; r.channel = Number(m[2]); r.band = Number(m[3]) > 4 ? '5G' : '2.4G'; }
      if ((m = l.match(/Tx-Power:\s+(\d+)/))) r.txpower = Number(m[1]);
      if ((m = l.match(/Signal:\s+(-?\d+).*Noise:\s+(-?\d+)/))) { r.signal = Number(m[1]); r.noise = Number(m[2]); }
      if ((m = l.match(/Link Quality:\s+(\d+)\/(\d+)/))) r.quality = Math.round(100 * m[1] / m[2]);
    } else {
      if ((m = l.match(/^Station\s+([0-9a-f:]{17})/i))) { sta = { mac: normMac(m[1]) }; r.stations.push(sta); }
      else if (sta && (m = l.match(/signal:\s+(-?\d+)/))) sta.signal = Number(m[1]);
      else if (sta && (m = l.match(/connected time:\s+(\d+)/))) sta.connected = Number(m[1]);
      else if (sta && (m = l.match(/inactive time:\s+(\d+)/))) sta.inactiveMs = Number(m[1]);
      else if (sta && (m = l.match(/tx bitrate:\s+([\d.]+)/))) sta.tx = Number(m[1]);
      else if (sta && (m = l.match(/rx bitrate:\s+([\d.]+)/))) sta.rx = Number(m[1]);
    }
  }
  return d;
}
function parseAirOS(s) {
  const kv = {};
  for (const l of (s.MCA || []).join(',').split(/[,\n]/)) { const i = l.indexOf('='); if (i > 0) kv[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }
  const d = { os: 'airOS', hostname: kv.deviceName, model: kv.platform, firmware: kv.firmwareVersion, uptime: Number(kv.uptime || 0) };
  d.load = Number((s.LOAD || ['0'])[0].split(' ')[0]);
  d.mem = parseMem(s.MEM);
  d.ifaces = parseMacs(s.MACS);
  const r = { ifname: 'ath0', ssid: kv.essid, mode: kv.wlanOpmode, signal: Number(kv.signal) || undefined, noise: Number(kv.noiseFloor || kv.noise) || undefined,
    channel: Number(kv.channel) || undefined, band: Number(kv.freq) > 4000 ? '5G' : '2.4G', txpower: Number(kv.txPower) || undefined, ccq: Number(kv.ccq) || undefined, stations: [] };
  try { for (const st of JSON.parse((s.STA || []).join('\n'))) r.stations.push({ mac: normMac(st.mac), signal: st.signal, tx: st.tx, rx: st.rx, ip: st.lastip, name: st.name }); } catch {}
  d.radios = [r];
  return d;
}
function parseDDWRT(s) {
  const d = { os: 'DD-WRT', hostname: (s.HOST || [])[0]?.trim(), model: (s.MODEL || [])[0]?.trim() };
  d.uptime = Math.floor(Number((s.UPTIME || ['0'])[0].split(' ')[0]));
  d.load = Number((s.LOAD || ['0'])[0].split(' ')[0]);
  d.mem = parseMem(s.MEM); d.ifaces = parseMacs(s.MACS); d.radios = []; let r = null;
  for (const l of s.WL || []) {
    let m;
    if ((m = l.match(/^@@IF (\S+)\s*(.*?)\s+(\d+)?$/))) { r = { ifname: m[1], ssid: m[2], channel: Number(m[3]) || undefined, stations: [] }; r.band = r.channel > 14 ? '5G' : '2.4G'; d.radios.push(r); }
    else if (r && (m = l.match(/^STA\s+(\S+)\s*(-?\d+)?/))) r.stations.push({ mac: normMac(m[1]), signal: Number(m[2]) || undefined });
  }
  return d;
}
function parseCollect(txt) {
  const os = (txt.match(/OS=(\w+)/) || [])[1];
  const s = sections(txt);
  if (os === 'openwrt') return parseOpenWrt(s);
  if (os === 'airos') return parseAirOS(s);
  if (os === 'ddwrt') return parseDDWRT(s);
  return { os: 'Linux', hostname: (s._ || [])[1], uptime: Math.floor(Number((s.UPTIME || ['0'])[0].split(' ')[0])), load: Number((s.LOAD || ['0'])[0].split(' ')[0]), radios: [], ifaces: [] };
}

/* ======================= الفحص ======================= */
let scanning = false, lastScan = null, scanProgress = { done: 0, total: 0 };
const credOf = d => (d && d.credIdx != null && db.settings.creds[d.credIdx]) ? [d.credIdx] : [];

async function probeDevice(ip, prev) {
  const creds = db.settings.creds;
  const order = [...credOf(prev), ...creds.map((_, i) => i).filter(i => i !== prev?.credIdx)];
  let lastErr = 'no-credentials';
  for (const i of order) {
    try {
      const out = await sshExec(ip, creds[i].user, dec(creds[i].pass), COLLECT, 20000);
      const info = parseCollect(out);
      info.credIdx = i;
      return info;
    } catch (e) {
      lastErr = e.message;
      if (!/auth|password|All configured/i.test(e.message)) break; // مش مشكلة باسورد → ماتجربش الباقي
    }
  }
  return { error: lastErr };
}

function healthOf(d) {
  if (!d.online) return 0;
  let h = 100; const issues = [];
  const S = db.settings;
  if (d.load > S.maxLoad) { h -= 20; issues.push({ lvl: 'warn', t: `حمل عالي على المعالج (${d.load})` }); }
  if (d.mem?.usedPct > S.maxMemPct) { h -= 15; issues.push({ lvl: 'warn', t: `الرام ممتلئة ${d.mem.usedPct}%` }); }
  if (d.uptime != null && d.uptime < 600) { h -= 10; issues.push({ lvl: 'info', t: 'عمل ريستارت من أقل من 10 دقايق' }); }
  if (d.linkSignal != null && d.linkSignal < S.weakSignal) { h -= 25; issues.push({ lvl: 'crit', t: `إشارة الربط ضعيفة ${d.linkSignal} dBm` }); }
  let weak = 0, all = 0;
  for (const r of d.radios || []) for (const st of r.stations) { all++; if (st.signal != null && st.signal < S.weakSignal) weak++; }
  if (all >= 4 && weak / all > 0.4) { h -= 10; issues.push({ lvl: 'warn', t: `${weak} من ${all} عميل إشارتهم ضعيفة` }); }
  if (d.authFail) { h -= 5; issues.push({ lvl: 'warn', t: 'الجهاز شغال بس باسورد SSH مش مظبوط' }); }
  d.issues = issues;
  return Math.max(0, h);
}

function buildTopology() {
  const devs = Object.values(db.devices);
  const macOwner = {};
  for (const d of devs) {
    for (const i of d.ifaces || []) macOwner[i.mac] = d.id;
    for (const r of d.radios || []) if (r.bssid) macOwner[r.bssid] = d.id;
  }
  for (const d of devs) {
    if (d.parentLocked) { d.parentProof = 'manual'; continue; }
    d.parentId = null; d.parentProof = null; d.linkSignal = null; d.linkType = d.linkType || 'lan';
  }
  // أي جهاز ظاهر كمحطة (Station) على راديو جهاز تاني → ده الأب بتاعه (ربط وايرلس)
  for (const ap of devs) {
    for (const r of ap.radios || []) {
      for (const st of r.stations || []) {
        const childId = macOwner[st.mac];
        if (!childId || childId === ap.id) continue;
        const ch = db.devices[childId];
        if (ch.parentLocked) continue;
        ch.parentId = ap.id; ch.parentProof = 'wireless'; ch.linkType = r.band === '5G' ? 'w5' : 'w24'; ch.linkSignal = st.signal ?? null;
      }
    }
  }
  // منع اللفات (cycle)
  for (const d of devs) {
    const seen = new Set([d.id]); let p = d.parentId;
    while (p) { if (seen.has(p)) { d.parentId = null; break; } seen.add(p); p = db.devices[p]?.parentId; }
  }
}

function pushHistory(d) {
  const h = db.history[d.id] = db.history[d.id] || [];
  h.push([Date.now(), d.online ? 1 : 0, d.load ?? null, d.mem?.usedPct ?? null, d.clients ?? 0, d.linkSignal ?? null]);
  const limit = Date.now() - 7 * 86400e3;
  while (h.length && h[0][0] < limit) h.shift();
}

async function runScan() {
  if (scanning) return; scanning = true;
  const S = db.settings;
  try {
    const ips = [...new Set(S.ranges.flatMap(expandRange))];
    for (const d of Object.values(db.devices)) if (!ips.includes(d.ip)) ips.push(d.ip);
    scanProgress = { done: 0, total: ips.length };
    const alive = new Set();
    await pool(ips, 96, async ip => { if (await tcpAlive(ip)) alive.add(ip); scanProgress.done++; });
    const byIp = {}; for (const d of Object.values(db.devices)) byIp[d.ip] = d;

    await pool([...alive], 12, async ip => {
      const prev = byIp[ip];
      const info = await probeDevice(ip, prev);
      const id = prev?.id || ip;
      const d = db.devices[id] = db.devices[id] || { id, ip, firstSeen: Date.now(), isNew: true };
      d.ip = ip; d.lastSeen = Date.now(); d.missed = 0;
      const wasOnline = d.online; d.online = true;
      if (info.error) { d.authFail = /auth|password|All configured/i.test(info.error); d.error = info.error; }
      else {
        const prevUp = d.uptime;
        Object.assign(d, info, { authFail: false, error: null });
        d.mac = (info.ifaces.find(i => i.ifname === 'br-lan') || info.ifaces.find(i => /^eth/.test(i.ifname)) || info.ifaces[0] || {}).mac || d.mac;
        d.clients = (info.radios || []).reduce((a, r) => a + r.stations.length, 0);
        if (prevUp != null && info.uptime < prevUp && wasOnline) addAlert('warn', d, 'reboot', `${label(d)} عمل ريستارت`, `آخر تشغيل من ${fmtDur(info.uptime)}`);
      }
      if (wasOnline === false) addAlert('ok', d, 'up', `${label(d)} رجع شغال ✅`, `كان واقع من ${fmtDur((Date.now() - (d.downSince || Date.now())) / 1000)}`);
      d.downSince = null;
    });

    const newlyDown = [];
    for (const d of Object.values(db.devices)) {
      if (alive.has(d.ip)) continue;
      d.missed = (d.missed || 0) + 1;
      if (d.missed >= 2 && d.online !== false) {
        d.online = false; d.downSince = Date.now(); d.clients = 0; newlyDown.push(d);
      }
    }
    buildTopology();
    chainAlerts(newlyDown);
    computeStuck();
    loopCheck();
    try { dupCheck(); } catch (e) { console.log('dupCheck', e.message); }
    for (const d of Object.values(db.devices)) {
      const old = d.health; d.health = healthOf(d);
      if (d.online && d.linkSignal != null && d.linkSignal < S.weakSignal && !(old < 80)) addAlert('warn', d, 'weak', `إشارة ربط ضعيفة: ${label(d)}`, `${d.linkSignal} dBm`);
      pushHistory(d);
      if (d.isNew && Date.now() - d.firstSeen > 86400e3) d.isNew = false;
    }
    if (S.mikrotik.enabled) await readMikrotik().catch(e => { db.mikrotik = { error: e.message, at: Date.now() }; });
    lastScan = Date.now();
    saveDb();
  } catch (e) { console.error('scan error', e); }
  finally { scanning = false; }
}
const label = d => d.customName || d.hostname || d.ip;
function fmtDur(s) { s = Math.max(0, Math.round(s)); if (s < 60) return s + ' ث'; if (s < 3600) return Math.round(s / 60) + ' د'; if (s < 86400) return (s / 3600).toFixed(1) + ' س'; return (s / 86400).toFixed(1) + ' يوم'; }

/* ======================= مايكروتك (قراءة بس) ======================= */
async function readMikrotik() {
  const { RouterOSAPI } = require('node-routeros');
  const m = db.settings.mikrotik;
  const api = new RouterOSAPI({ host: m.host, port: Number(m.port) || 8728, user: m.user, password: dec(m.pass), timeout: 8 });
  await api.connect();
  try {
    const ifs = await api.write('/interface/print', ['=stats-detail=']);
    const arp = await api.write('/ip/arp/print');
    let hosts = []; try { hosts = await api.write('/interface/bridge/host/print'); } catch {}
    const ident = await api.write('/system/identity/print');
    const res = await api.write('/system/resource/print');
    db.mikrotik = {
      at: Date.now(), name: ident[0]?.name, cpu: Number(res[0]?.['cpu-load']), uptime: res[0]?.uptime, version: res[0]?.version,
      ports: ifs.filter(i => /ether|sfp|combo/.test(i.type || i.name)).map(i => ({ name: i.name, running: i.running === 'true', disabled: i.disabled === 'true', rx: Number(i['rx-byte'] || 0), tx: Number(i['tx-byte'] || 0) })),
    };
    const macPort = {}; for (const h of hosts) macPort[normMac(h['mac-address'])] = h['on-interface'] || h.interface;
    const ipMac = {}; for (const a of arp) ipMac[a.address] = normMac(a['mac-address']);
    for (const d of Object.values(db.devices)) { const mac = d.mac || ipMac[d.ip]; if (mac && macPort[mac]) d.mtPort = macPort[mac]; }
    // حساب الحمل (فرق البايتات بين فحصتين)
    const prev = readMikrotik.prev || {}; const now = Date.now();
    for (const p of db.mikrotik.ports) { const o = prev[p.name]; if (o) { const dt = (now - o.t) / 1000; p.rxMbps = +((p.rx - o.rx) * 8 / dt / 1e6).toFixed(2); p.txMbps = +((p.tx - o.tx) * 8 / dt / 1e6).toFixed(2); } prev[p.name] = { rx: p.rx, tx: p.tx, t: now }; }
    readMikrotik.prev = prev;
  } finally { api.close(); }
}

/* ======================= التنبيهات + تليجرام ======================= */
function inQuiet() {
  const { quietFrom: a, quietTo: b } = db.settings.telegram; if (!a || !b) return false;
  const now = new Date(); const m = now.getHours() * 60 + now.getMinutes();
  const toM = s => { const [h, mm] = s.split(':').map(Number); return h * 60 + (mm || 0); };
  const A = toM(a), B = toM(b); return A <= B ? (m >= A && m < B) : (m >= A || m < B);
}
function addAlert(lvl, d, kind, title, body) {
  const a = { id: crypto.randomUUID(), at: Date.now(), lvl, kind, deviceId: d?.id, title, body, ack: false };
  db.alerts.unshift(a); if (db.alerts.length > 1000) db.alerts.length = 1000;
  const T = db.settings.telegram;
  if (T.enabled && T.token && T.chatId && (lvl === 'crit' || lvl === 'ok' || !inQuiet())) sendTelegram(`<b>${title}</b>\n${body || ''}\n<i>${db.settings.networkName}</i>`);
}
async function sendTelegram(text) {
  const T = db.settings.telegram;
  try {
    const r = await fetch(`https://api.telegram.org/bot${dec(T.token)}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: T.chatId, text, parse_mode: 'HTML' }) });
    const j = await r.json(); return j.ok ? { ok: true } : { ok: false, error: j.description };
  } catch (e) { return { ok: false, error: e.message }; }
}

/* ======================= السيرفر والصلاحيات ======================= */
const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
// الجلسات بتتحفظ في الداتا علشان الدخول مايضيعش لما البرنامج يتحدث أو يعمل ريستارت
db.sessions = db.sessions || {};
for (const [k, v] of Object.entries(db.sessions)) if (!v || v.exp < Date.now()) delete db.sessions[k];
const sessions = {
  get: k => db.sessions[k],
  set: (k, v) => { db.sessions[k] = v; saveDb(); },
  delete: k => { delete db.sessions[k]; saveDb(); },
};
function getUser(req) {
  const tok = (req.headers.cookie || '').match(/noc_s=([a-f0-9]+)/)?.[1];
  const s = tok && sessions.get(tok); if (!s || s.exp < Date.now()) return null;
  return db.users.find(u => u.id === s.uid) || null;
}
const auth = role => (req, res, next) => {
  const u = getUser(req); if (!u) return res.status(401).json({ ok: false, error: 'سجل دخول الأول' });
  if (role === 'admin' && u.role !== 'admin') return res.status(403).json({ ok: false, error: 'الصلاحية للأدمن بس' });
  req.user = u; next();
};
const loginTries = new Map();
app.post('/api/login', (req, res) => {
  const ip = req.socket.remoteAddress; const t = loginTries.get(ip) || { n: 0, until: 0 };
  if (t.until > Date.now()) return res.status(429).json({ ok: false, error: 'محاولات كتير، استنى دقيقة' });
  const u = db.users.find(x => x.username === String(req.body.username || '').trim());
  if (!u || u.disabled || !checkPass(req.body.password || '', u.pass)) {
    t.n++; if (t.n >= 5) { t.until = Date.now() + 60e3; t.n = 0; } loginTries.set(ip, t);
    return res.status(401).json({ ok: false, error: 'اسم المستخدم أو كلمة المرور غلط' });
  }
  loginTries.delete(ip);
  const tok = crypto.randomBytes(24).toString('hex'); sessions.set(tok, { uid: u.id, exp: Date.now() + 30 * 86400e3 });
  res.setHeader('Set-Cookie', `noc_s=${tok}; HttpOnly; Path=/; Max-Age=${30 * 86400}; SameSite=Lax`);
  res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { const tok = (req.headers.cookie || '').match(/noc_s=([a-f0-9]+)/)?.[1]; sessions.delete(tok); res.setHeader('Set-Cookie', 'noc_s=; Path=/; Max-Age=0'); res.json({ ok: true }); });
app.get('/api/me', auth(), (req, res) => res.json({ ok: true, user: { username: req.user.username, name: req.user.name, role: req.user.role, mustChange: !!req.user.mustChange } }));
app.post('/api/me/password', auth(), (req, res) => {
  const p = String(req.body.password || ''); if (p.length < 5) return res.json({ ok: false, error: 'كلمة المرور قصيرة' });
  req.user.pass = hashPass(p); req.user.mustChange = false; saveDb(); res.json({ ok: true });
});

function publicDevice(d) { const { credIdx, error, ...x } = d; return { ...x, error: d.authFail ? 'باسورد SSH غلط' : (d.error || null) }; }
app.get('/api/state', auth(), needLicense, (req, res) => {
  const devs = Object.values(db.devices).map(publicDevice);
  const online = devs.filter(d => d.online).length;
  res.json({
    ok: true, networkName: db.settings.networkName, scanning, scanProgress, lastScan, intervalSec: db.settings.intervalSec, weakSignal: db.settings.weakSignal,
    stats: { total: devs.length, online, offline: devs.length - online, clients: devs.reduce((a, d) => a + (d.clients || 0), 0),
      health: devs.length ? Math.round(devs.reduce((a, d) => a + (d.health || 0), 0) / devs.length) : 100,
      alerts: db.alerts.filter(a => !a.ack && a.lvl !== 'ok').length, stuck: db.stuck.length },
    devices: devs, mikrotik: db.mikrotik, alerts: db.alerts.slice(0, 200), theme: db.settings.theme, owner: OWNER, version: VERSION, updating: ['downloading', 'restarting'].includes(upd.status) ? upd.latest : null,
  });
});
app.post('/api/scan', auth(), needLicense, (req, res) => { runScan(); res.json({ ok: true }); });
app.get('/api/history', auth(), (req, res) => res.json({ ok: true, rows: db.history[req.query.id] || [] }));
app.post('/api/device', auth(), (req, res) => {
  const d = db.devices[req.body.id]; if (!d) return res.json({ ok: false, error: 'مش موجود' });
  const b = req.body;
  if ('customName' in b) d.customName = String(b.customName || '').slice(0, 60);
  if ('role' in b) d.role = b.role;
  if ('linkType' in b) d.linkType = b.linkType;
  if ('parentId' in b) { d.parentId = b.parentId || null; d.parentLocked = !!b.parentId; if (!b.parentId) buildTopology(); }
  if ('hidden' in b) d.hidden = !!b.hidden;
  if ('pos' in b) d.pos = b.pos;
  saveDb(); res.json({ ok: true });
});
app.post('/api/device/delete', auth('admin'), (req, res) => { delete db.devices[req.body.id]; delete db.history[req.body.id]; saveDb(); res.json({ ok: true }); });
app.post('/api/alerts/ack', auth(), (req, res) => { for (const a of db.alerts) if (!req.body.id || a.id === req.body.id) a.ack = true; saveDb(); res.json({ ok: true }); });

function execOn(id, cmd, timeout) {
  const d = db.devices[id]; if (!d) return Promise.reject(new Error('مش موجود'));
  const c = db.settings.creds[d.credIdx ?? 0]; if (!c) return Promise.reject(new Error('مفيش باسورد'));
  return sshExec(d.ip, c.user, dec(c.pass), cmd, timeout);
}
app.post('/api/exec', auth(), needLicense, async (req, res) => {
  try { res.json({ ok: true, out: await execOn(req.body.id, String(req.body.cmd || ''), 30000) }); }
  catch (e) { res.json({ ok: false, error: e.message }); }
});
app.post('/api/bulk', auth(), needLicense, async (req, res) => {
  const ids = (req.body.ids || []).filter(id => db.devices[id]?.online);
  const cmd = String(req.body.cmd || ''); if (!cmd || !ids.length) return res.json({ ok: false, error: 'اختار أجهزة وأمر' });
  const results = await pool(ids, 10, async id => {
    try { return { id, ok: true, out: (await execOn(id, cmd, 30000)).slice(0, 4000) }; } catch (e) { return { id, ok: false, out: e.message }; }
  });
  if (req.body.newRootPass) { // بعد تغيير الباسورد الجماعي نضيفه لقائمة الباسوردات
    db.settings.creds.unshift({ user: 'root', pass: enc(req.body.newRootPass) }); saveDb();
  }
  res.json({ ok: true, results });
});
app.post('/api/backup', auth(), needLicense, async (req, res) => {
  const ids = req.body.ids?.length ? req.body.ids : Object.values(db.devices).filter(d => d.online && d.os === 'OpenWrt').map(d => d.id);
  const results = await pool(ids, 8, async id => {
    try {
      const d = db.devices[id]; const txt = await execOn(id, 'uci export', 30000);
      const f = `${(d.customName || d.hostname || d.ip).replace(/[^\w.-]+/g, '_')}_${d.ip}_${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.uci`;
      fs.writeFileSync(path.join(BACKUP_DIR, f), txt); return { id, ok: true, file: f };
    } catch (e) { return { id, ok: false, error: e.message }; }
  });
  res.json({ ok: true, results });
});
app.get('/api/backups', auth(), (req, res) => res.json({ ok: true, files: fs.readdirSync(BACKUP_DIR).sort().reverse().slice(0, 300).map(f => ({ f, size: fs.statSync(path.join(BACKUP_DIR, f)).size })) }));
app.get('/api/backups/download', auth(), (req, res) => { const f = path.basename(String(req.query.f || '')); res.download(path.join(BACKUP_DIR, f)); });

function publicSettings() {
  const s = structuredClone(db.settings);
  s.creds = s.creds.map(c => ({ user: c.user, pass: c.pass ? '••••' : '' }));
  s.telegram.token = s.telegram.token ? '••••' : ''; s.mikrotik.pass = s.mikrotik.pass ? '••••' : '';
  delete s.owner; delete s.license;
  return s;
}
app.get('/api/settings', auth('admin'), (req, res) => res.json({ ok: true, settings: publicSettings(), users: db.users.map(u => ({ id: u.id, username: u.username, name: u.name, role: u.role, wa: u.wa, disabled: !!u.disabled })) }));
app.post('/api/settings', auth('admin'), (req, res) => {
  const b = req.body, S = db.settings;
  if (b.networkName != null) S.networkName = String(b.networkName).slice(0, 60);
  if (Array.isArray(b.ranges)) S.ranges = b.ranges.map(String).map(s => s.trim()).filter(Boolean);
  if (b.intervalSec) S.intervalSec = Math.max(30, Number(b.intervalSec));
  for (const k of ['weakSignal', 'maxLoad', 'maxMemPct']) if (b[k] != null) S[k] = Number(b[k]);
  if (Array.isArray(b.creds)) S.creds = b.creds.filter(c => c.user).map((c, i) => ({ user: c.user, pass: c.pass === '••••' ? (S.creds[i]?.pass || '') : enc(c.pass) }));
  if (b.telegram) { const t = b.telegram; Object.assign(S.telegram, { enabled: !!t.enabled, chatId: String(t.chatId || ''), quietFrom: t.quietFrom || '', quietTo: t.quietTo || '' }); if (t.token && t.token !== '••••') S.telegram.token = enc(t.token); }
  for (const k of ['stuck', 'nightly', 'protect', 'report', 'apProfile']) if (b[k] && typeof b[k] === 'object') Object.assign(S[k], b[k]);
  if (b.theme) S.theme = b.theme === 'light' ? 'light' : 'dark';
  if (b.mikrotik) { const m = b.mikrotik; Object.assign(S.mikrotik, { enabled: !!m.enabled, host: m.host, port: Number(m.port) || 8728, user: m.user }); if (m.pass && m.pass !== '••••') S.mikrotik.pass = enc(m.pass); }
  saveDb(); restartTimer(); res.json({ ok: true });
});
app.post('/api/telegram/test', auth('admin'), async (req, res) => res.json(await sendTelegram(`✅ تجربة تنبيهات\n${db.settings.networkName}\nM saeed Network — المبرمج محمد سعيد`)));
app.post('/api/users', auth('admin'), (req, res) => {
  const b = req.body;
  if (b.id) {
    const u = db.users.find(x => x.id === b.id); if (!u) return res.json({ ok: false, error: 'مش موجود' });
    if (b.delete) { if (u.id === req.user.id) return res.json({ ok: false, error: 'مينفعش تمسح نفسك' }); db.users = db.users.filter(x => x !== u); }
    else { if (b.name != null) u.name = b.name; if (b.wa != null) u.wa = b.wa; if ('disabled' in b) u.disabled = !!b.disabled; if (b.password) u.pass = hashPass(b.password); }
  } else {
    if (!b.username || !b.password) return res.json({ ok: false, error: 'اكتب اسم مستخدم وكلمة مرور' });
    if (db.users.some(x => x.username === b.username)) return res.json({ ok: false, error: 'الاسم موجود' });
    db.users.push({ id: Math.max(0, ...db.users.map(u => u.id)) + 1, username: b.username, name: b.name || b.username, wa: b.wa || '', role: b.role === 'admin' ? 'admin' : 'tech', pass: hashPass(b.password) });
  }
  saveDb(); res.json({ ok: true });
});

/* ======================= تنبيه السلسلة ======================= */
function ancestors(d) { const out = []; let p = d.parentId, n = 0; while (p && db.devices[p] && n++ < 50) { out.push(db.devices[p]); p = db.devices[p].parentId; } return out; }
function descendants(id) { const out = []; const q = [id]; while (q.length) { const x = q.shift(); for (const d of Object.values(db.devices)) if (d.parentId === x) { out.push(d); q.push(d.id); } } return out; }
function chainAlerts(newlyDown) {
  const groups = new Map();
  for (const d of newlyDown) {
    // أعلى جهاز واقع في السلسلة فوق الجهاز ده = السبب
    let root = d; for (const a of ancestors(d)) { if (a.online === false) root = a; else break; }
    if (!groups.has(root.id)) groups.set(root.id, { root, kids: [] });
    if (root !== d) groups.get(root.id).kids.push(d);
  }
  for (const { root, kids } of groups.values()) {
    const rootIsNew = newlyDown.includes(root);
    if (!rootIsNew && kids.length) { // السبب كان واقع قبل كده، دول وقعوا بسببه
      addAlert('crit', root, 'chain', `${kids.length} جهاز وقعوا ورا ${label(root)}`, kids.map(label).join('، '));
      continue;
    }
    const body = kids.length ? `${root.ip}\nوقع معاه ${kids.length} جهاز وراه: ${kids.slice(0, 15).map(label).join('، ')}${kids.length > 15 ? '…' : ''}` : root.ip;
    for (const k of kids) k.causedBy = root.id;
    root.causedBy = null;
    addAlert('crit', root, 'down', `${label(root)} واقع 🔴`, body);
  }
}

/* ======================= العميل المعلّق ======================= */
function computeStuck() {
  const S = db.settings.stuck; const seen = {};
  const devMacs = new Set(); for (const d of Object.values(db.devices)) for (const i of d.ifaces || []) devMacs.add(i.mac);
  for (const ap of Object.values(db.devices)) {
    if (!ap.online) continue;
    for (const r of ap.radios || []) for (const st of r.stations || []) {
      if (devMacs.has(st.mac)) continue; // ده أكسس مش عميل
      (seen[st.mac] = seen[st.mac] || []).push({ apId: ap.id, ifname: r.ifname, band: r.band, ssid: r.ssid, ...st });
    }
  }
  const list = [];
  for (const [mac, arr] of Object.entries(seen)) {
    if (arr.length > 1) { // نفس العميل ظاهر على أكتر من أكسس → اللي مش بيستخدمه معلّق
      arr.sort((a, b) => (a.inactiveMs ?? 1e9) - (b.inactiveMs ?? 1e9));
      const seenOn = arr.map((x, i) => ({ apId: x.apId, name: label(db.devices[x.apId]), ip: db.devices[x.apId]?.ip, ifname: x.ifname, band: x.band, ssid: x.ssid, signal: x.signal, inactiveMs: x.inactiveMs, connected: x.connected, tx: x.tx, rx: x.rx, active: i === 0 }));
      for (const x of arr.slice(1)) list.push({ mac, ...x, reason: 'dup', reasonAr: `ظاهر على ${arr.length} أكسس في نفس الوقت`, activeOn: arr[0].apId, seenOn });
    } else {
      const x = arr[0];
      if (x.inactiveMs != null && x.inactiveMs > S.idleSec * 1000) list.push({ mac, ...x, reason: 'idle', reasonAr: `مفيش أي داتا من ${fmtDur(x.inactiveMs / 1000)}`, seenOn: [{ apId: x.apId, name: label(db.devices[x.apId]), ip: db.devices[x.apId]?.ip, ifname: x.ifname, band: x.band, ssid: x.ssid, signal: x.signal, inactiveMs: x.inactiveMs, connected: x.connected, tx: x.tx, rx: x.rx, active: false }] });
    }
  }
  db.stuck = list;
  if (S.autoKick) for (const s of list.filter(x => x.reason === 'dup')) kickClient(s.apId, s.ifname, s.mac).catch(() => {});
}
function kickClient(apId, ifname, mac) {
  if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) || !/^[\w.-]+$/.test(ifname)) return Promise.reject(new Error('بيانات غلط'));
  const cmd = `ubus call hostapd.${ifname} del_client '{"addr":"${mac}","reason":5,"deauth":true,"ban_time":0}' 2>/dev/null || iw dev ${ifname} station del ${mac}; echo done`;
  return execOn(apId, cmd, 15000);
}

/* ======================= حماية: لوب و DHCP غريب ======================= */
const dmesgTs = l => { const m = String(l).match(/^\[\s*([\d.]+)\]/); return m ? Number(m[1]) : 0; };
// بيطلع البورت اللي عليه اللوب من سطر الكيرنل
function loopPorts(lines) {
  const ports = new Set();
  for (const l of lines) {
    let m;
    if ((m = l.match(/received packet on (\S+) with own address/i))) ports.add(m[1]);
    else if ((m = l.match(/loop (?:detected )?on (?:port )?(\S+)/i))) ports.add(m[1].replace(/[,:]$/, ''));
  }
  return [...ports];
}
const isLoopLine = l => /own address as source|loop detected|loop on port|storm/i.test(l);

/* ---------- الماكات المكررة (فلاشة متنسخة من جهاز لجهاز) ---------- */
const SKIP_IF = /^(lo|ifb|gre|gretap|ip6|sit|teql|erspan|tun|wg|ppp|veth|docker|dummy|bond|imq)/;
const lineMac = l => (String(l).match(/addr:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})/i) || [])[1]?.toLowerCase() || null;
// مجموعات الأجهزة اللي بتتشارك ماك واحد أو أكتر
function dupClusters() {
  const by = {};
  for (const d of Object.values(db.devices)) {
   // الجهاز الواقع ماكاته قديمة من آخر مرة اتشاف، فمانقارنش غير الأجهزة الشغالة دلوقتي
   if (!d.online) continue;
   // في أجهزة DSA (lan1..lan4) الكارت eth0 داخلي بس ومش بيطلع على الشبكة، فتكرار ماكه مش مشكلة
   const dsa = (d.ifaces || []).some(f => /^lan\d+$/.test(f.ifname));
   for (const f of d.ifaces || []) {
    if (!f.mac || SKIP_IF.test(f.ifname) || /^(00:00:00:00:00:00|ff:ff:ff:ff:ff:ff)$/.test(f.mac)) continue;
    if (dsa && /^eth\d+$/.test(f.ifname)) continue;
    // كارت مش في البريدج ومفيهوش كابل (زي الـ WAN اللي مش مستخدم) مابيطلعش حاجة على الشبكة، فتكراره مش مشكلة
    if (f.br === false && f.state && f.state !== 'up' && f.ifname !== 'br-lan') continue;
    const o = by[f.mac] = by[f.mac] || {}; (o[d.id] = o[d.id] || []).push(f.ifname);
   }
  }
  const cl = {};
  for (const [mac, o] of Object.entries(by)) {
    const ids = Object.keys(o).sort(); if (ids.length < 2) continue;
    const k = ids.join('|'); const c = cl[k] = cl[k] || { key: k, macs: [], devices: ids.map(id => { const d = db.devices[id]; return { id, name: label(d), ip: d.ip, os: d.os, online: !!d.online, newMac: d.newMac || null }; }) };
    c.macs.push({ mac, ifaces: ids.map(id => o[id].join('، ')) });
  }
  return Object.values(cl);
}
const dupMacSet = () => new Set(dupClusters().flatMap(c => c.macs.map(m => m.mac)));
function dupCheck() {
  const C = dupClusters(), seen = db.dupSeen = db.dupSeen || {}, now = {};
  for (const c of C) {
    now[c.key] = seen[c.key] || Date.now();
    if (!seen[c.key]) addAlert('warn', db.devices[c.devices[0].id], 'dupmac', `ماك مكرر على ${c.devices.length} أجهزة 🧬`,
      `${c.devices.map(d => `• ${d.name} (${d.ip})`).join('\n')}\nالماك: ${c.macs[0].mac}${c.macs.length > 1 ? ` و${c.macs.length - 1} كمان` : ''}\nده مش لوب — الأجهزة دي فلاشتها متنسخة من بعض. سيب جهاز واحد على ماكه واضغط «ظبّط الماك» جنب كل جهاز تاني لوحده في صفحة اللوب والـ DHCP`);
  }
  db.dupSeen = now;
}
// ماك جديد للجهاز (نوع "متظبط يدوي" اللي مستحيل يتكرر مع ماك مصنع) على كل الكروت + ريستارت
// ريستارت في الخلفية بطريقة مضمونة (مايتقتلش لما جلسة الـ SSH تقفل)
const REBOOT_BG = `(command -v setsid >/dev/null 2>&1 && setsid sh -c 'sleep 3; reboot' || nohup sh -c 'sleep 3; reboot') </dev/null >/dev/null 2>&1 &`;
async function newMac(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (d.os !== 'OpenWrt') throw new Error('الزرار ده لأجهزة OpenWrt بس');
  if (!d.online) throw new Error('الجهاز مش متصل دلوقتي');
  const known = new Set(Object.values(db.devices).flatMap(x => (x.ifaces || []).map(f => f.mac)));
  const hx = n => n.toString(16).padStart(2, '0');
  let base, lb, tries = 0;
  do {
    const r = crypto.randomBytes(5);
    base = ['8e', hx(r[0]), hx(r[1]), hx(r[2]), hx(r[3])].join(':'); lb = r[4] & 0xe0;
    if (++tries > 50) throw new Error('مش قادر أعمل ماك جديد');
  } while ([...Array(16).keys()].some(k => known.has(`${base}:${hx(lb + k)}`)));
  const mac = k => `${base}:${hx(lb + k)}`;
  const cmd = `for d in br-lan eth0 $(ls /sys/class/net | grep -E '^lan[0-9]+$') wan; do [ -e /sys/class/net/$d ] || continue; s=$(uci show network | sed -n "s/^network\\.\\([^.]*\\)\\.name='$d'$/\\1/p" | head -1); [ -n "$s" ] || { s=$(uci add network device); uci set network.$s.name=$d; }; if [ $d = wan ]; then uci set network.$s.macaddr=${mac(1)}; else uci set network.$s.macaddr=${mac(0)}; fi; done; a=2; b=3; for w in $(uci show wireless 2>/dev/null | sed -n "s/^wireless\\.\\([^.]*\\)=wifi-iface$/\\1/p"); do if [ "$(uci -q get wireless.$w.device)" = radio0 ]; then k=$a; a=$((a+2)); else k=$b; b=$((b+2)); fi; uci set wireless.$w.macaddr=${base}:$(printf %02x $((${lb}+k))); done; uci commit network && uci commit wireless && echo MAC_OK; ${REBOOT_BG}`;
  // لو الاتصال ماتفتحش (الجهاز مشغول/الشبكة تقيلة) نحاول تاني — الأمر مابيتنفذش غير لما الاتصال يفتح
  let out, lastErr;
  for (let i = 0; i < 3 && out == null; i++) {
    try { out = await execOn(id, cmd, 20000); }
    catch (e) {
      lastErr = e; const m = String(e.message || e);
      if (!/not established|connect|timed? ?out|ECONN|EHOST|ENET|refused/i.test(m) || /MAC_OK/.test(m)) break;
      await new Promise(r => setTimeout(r, 4000));
    }
  }
  if (out == null) {
    const m = String(lastErr && lastErr.message || lastErr);
    if (/not established|connect|timed? ?out|ECONN|EHOST|ENET|refused/i.test(m)) throw new Error(`مش قادر أوصل لـ ${label(d)} (${d.ip}) على SSH بعد 3 محاولات. اتأكد إن الجهاز شغال وبيرد (ممكن يكون لسه بيعمل ريستارت)، وجرب تاني بعد دقيقة`);
    throw lastErr;
  }
  if (!out.includes('MAC_OK')) throw new Error(out.trim() || 'فشل');
  d.macFixedAt = Date.now(); d.newMac = mac(0);
  // بعد دقيقة ونص نتأكد إن الأكسس عمل ريستارت فعلاً، ولو لأ نبعتله ريستارت تاني، وبعدها فحص جديد
  setTimeout(async () => {
    let again = false;
    try {
      const up = Number(String(await execOn(id, 'cut -d. -f1 /proc/uptime', 15000)).trim());
      if (up > 120) { again = true; await execOn(id, REBOOT_BG + ' echo ok', 15000); addAlert('info', d, 'dupmac', `ريستارت تاني لـ ${label(d)}`, 'الأكسس ماعملش ريستارت بعد تغيير الماك، فاتبعتله الأمر تاني'); }
    } catch {}
    const go = () => (scanning ? setTimeout(go, 15000) : runScan()); setTimeout(go, again ? 90000 : 5000);
  }, 90000);
  addAlert('info', d, 'dupmac', `ماك جديد لـ ${label(d)}`, `${d.ip} — الماك الجديد ${mac(0)}\nالجهاز بيعمل ريستارت. لو فيه ربط بالماك أو IP Binding على الماك القديم حدّثه`);
  saveDb();
  return { ok: true, mac: mac(0) };
}
function loopCheck() {
  if (!db.settings.protect.loopEnabled) return;
  const upstream = [], dupSet = dupMacSet();
  for (const d of Object.values(db.devices)) {
    if (!d.online || !Array.isArray(d.loopLines)) continue;
    const lines = d.loopLines.filter(isLoopLine).filter(l => !dupSet.has(lineMac(l)));
    // الجهاز عمل ريستارت → الكيرنل بدأ من الأول
    if (d.loopTs != null && d.uptime != null && d.uptime < d.loopTs) d.loopTs = 0;
    const fresh = d.loopTs == null ? [] : lines.filter(l => dmesgTs(l) > d.loopTs);
    if (lines.length) d.loopTs = Math.max(d.loopTs || 0, ...lines.map(dmesgTs)); else if (d.loopTs == null) d.loopTs = 0;
    // تنبيه قديم كان على بورت النت → ده مش لوب في الأكسس نفسه
    // اللوب اللي قبل الأكسس بيتشال لوحده: لو اتظبط الماك بعده، أو مفيش رسايل جديدة من نص ساعة
    if (d.loopUp && ((d.macFixedAt && d.macFixedAt > d.loopUp.at) || Date.now() - d.loopUp.at > 30 * 60e3)) d.loopUp = null;
    if (d.loopAt && d.macFixedAt && d.macFixedAt > d.loopAt) { d.loopAt = null; d.loopInfo = null; }
    if (d.loopInfo && d.uplink && d.loopInfo.ports?.length && d.loopInfo.ports.every(p => p === d.uplink)) { d.loopUp = { at: d.loopAt, lines: d.loopInfo.lines, port: d.uplink }; d.loopAt = null; d.loopInfo = null; }
    if (!fresh.length) continue;
    const ports = loopPorts(fresh);
    const local = ports.filter(p => p !== d.uplink);
    const onUplink = d.uplink && ports.includes(d.uplink);
    if (local.length || (!ports.length && !onUplink)) {
      d.loopAt = Date.now();
      d.loopInfo = { at: Date.now(), lines: fresh.slice(-12), ports: local, count: fresh.length };
      addAlert('crit', d, 'loop', `لوب على ${label(d)} 🔁`, `${d.ip}${local.length ? ` — على بورت ${local.join('، ')}` : ''}\n${fresh.length} رسالة لوب جديدة في سجل الجهاز`);
    }
    if (onUplink) { d.loopUp = { at: Date.now(), lines: fresh.filter(l => l.includes(d.uplink)).slice(-8), port: d.uplink }; upstream.push(d); }
  }
  if (upstream.length) {
    const where = loopSource(upstream);
    addAlert('crit', upstream[0], 'loop-up', `لوب في الشبكة قبل ${upstream.length === 1 ? label(upstream[0]) : upstream.length + ' أكسس'} 🔁`,
      `الأكسس${upstream.length > 1 ? 'ات' : ''} دي بتستقبل باكتاتها راجعة عليها من بورت النت، يعني اللوب مش فيها — اللوب قبلها:\n${upstream.slice(0, 12).map(d => `• ${label(d)} (${d.ip}) — بورت النت ${d.uplink}`).join('\n')}\n📍 ${where}`);
  }
}
// بيحدد مكان اللوب المحتمل: أقرب جهاز مشترك فوق الأكسسات المتأثرة
function loopSource(list) {
  const chains = list.map(d => [d, ...ancestors(d)].map(x => x.id));
  const common = chains[0].find(id => chains.every(c => c.includes(id)) && !list.some(d => d.id === id));
  if (common && db.devices[common]) { const c = db.devices[common]; return `غالباً اللوب عند ${label(c)} (${c.ip}) أو في الكابلات اللي خارجة منه`; }
  const nets = [...new Set(list.map(d => d.ip.split('.').slice(0, 3).join('.') + '.x'))];
  return `غالباً اللوب على المايكروتك أو سويتش رينج ${nets.join('، ')} — أو كابل راجع بين أكسسين في الرينج ده`;
}
// معرفة بورت الأبلينك (اللي جاي منه النت) علشان ماتقفلهوش بالغلط
const UPLINK_CMD = `gw=$(ip route 2>/dev/null | awk '/default/{print $3; exit}'); [ -z "$gw" ] && gw=$(uci -q get network.lan.gateway); [ -z "$gw" ] && gw=$(ip -4 addr show br-lan 2>/dev/null | awk '/inet /{split($2,a,"/"); split(a[1],b,"."); print b[1]"."b[2]"."b[3]".1"; exit}'); mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); if [ -z "$mac" ] && [ -n "$gw" ]; then ping -c1 -W1 $gw >/dev/null 2>&1; mac=$(ip neigh show $gw 2>/dev/null | awk '/lladdr/{print $5; exit}'); fi; up=""; how=""; [ -n "$mac" ] && up=$(bridge fdb show br br-lan 2>/dev/null | grep -i "$mac" | grep -v self | awk '{print $3; exit}') && [ -n "$up" ] && how=gw; if [ -z "$up" ]; then up=$(bridge fdb show br br-lan 2>/dev/null | grep -v -e self -e permanent | awk '{print $3}' | sort | uniq -c | sort -rn | awk '{print $2; exit}'); how=fdb; fi; if [ -z "$up" ] && command -v brctl >/dev/null 2>&1; then pn=$(brctl showmacs br-lan 2>/dev/null | awk 'NR>1 && $3=="no"{print $1}' | sort | uniq -c | sort -rn | awk '{print $2; exit}'); for p in /sys/class/net/br-lan/brif/*; do [ "$(cat $p/port_no 2>/dev/null)" = "$(printf '0x%x' $pn 2>/dev/null)" ] && up=$(basename $p) && how=brctl; done; fi; if [ -z "$up" ]; then w=""; n=0; for p in /sys/class/net/br-lan/brif/*; do b=$(basename $p); case $b in phy*|wlan*|ath*|ra*|rai*) continue;; esac; [ "$(cat /sys/class/net/$b/operstate 2>/dev/null)" = up ] && { w=$b; n=$((n+1)); }; done; [ $n = 1 ] && up=$w && how=single; fi; echo "GW=$gw"; echo "GWMAC=$mac"; echo "UPLINK=$up"; echo "HOW=$how"; for p in /sys/class/net/*; do n=$(basename $p); [ -e $p/brport ] && echo "PORT=$n $(cat $p/operstate)"; done`;
async function loopFix(id, action, port) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (port && !/^[\w.@-]+$/.test(port)) throw new Error('اسم بورت غلط');
  if (action === 'inspect') {
    const out = await execOn(id, UPLINK_CMD + `; echo "##LOG"; dmesg | grep -iE "own address as source|loop|storm|blocking state|disabled state" | tail -30`, 20000);
    const uplink = (out.match(/UPLINK=(\S+)/) || [])[1] || null;
    const ports = [...out.matchAll(/PORT=(\S+) (\S+)/g)].map(m => ({ name: m[1], state: m[2], uplink: m[1] === uplink }));
    const all = (out.split('##LOG')[1] || '').trim().split('\n').filter(Boolean);
    const log = all.filter(isLoopLine).slice(-25); // رسايل اللوب بس، من غير رسايل تشغيل البورتات العادية
    return { uplink, how: (out.match(/HOW=(\S*)/) || [])[1] || null, gw: (out.match(/GW=(\S*)/) || [])[1], ports, log, suspects: loopPorts(log.filter(isLoopLine)) };
  }
  if (action === 'port-down' || action === 'port-up') {
    if (!port) throw new Error('اختار البورت');
    if (action === 'port-down') {
      const info = await loopFix(id, 'inspect');
      if (info.uplink && info.uplink === port) throw new Error(`البورت ${port} هو اللي جاي منه النت للأكسس — لو اتقفل الأكسس هيفصل. اقفل البورت التاني أو شيل الكابل الزيادة بإيدك`);
      if (!info.uplink) throw new Error('مش قادر أعرف بورت النت بتاع الأكسس، فمش هقفل أي بورت علشان الأكسس مايفصلش. شيّك على الكابلات بإيدك أو شغّل STP');
    }
    const out = await execOn(id, `ip link set ${port} ${action === 'port-down' ? 'down' : 'up'} && echo FIX_OK`, 15000);
    if (!out.includes('FIX_OK')) throw new Error(out.trim() || 'فشل');
    d.loopPortDown = action === 'port-down' ? port : null;
    addAlert('info', d, 'loopfix', `${action === 'port-down' ? 'اتقفل' : 'اتفتح'} بورت ${port} على ${label(d)}`, action === 'port-down' ? 'القفل مؤقت لحد ما الأكسس يعمل ريستارت أو تفتحه من البرنامج' : '');
    return { ok: true };
  }
  if (action === 'stp-on') {
    const out = await execOn(id, `sec=$(uci show network | sed -n "s/^network\\.\\([^.=]*\\)\\.name='br-lan'$/\\1/p" | head -1); [ -n "$sec" ] && uci set network.$sec.stp='1' && uci commit network; ip link set br-lan type bridge stp_state 1 2>/dev/null || brctl stp br-lan on; echo FIX_OK`, 15000);
    if (!out.includes('FIX_OK')) throw new Error(out.trim() || 'فشل');
    addAlert('info', d, 'loopfix', `اتشغل STP على ${label(d)}`, 'البريدج هيقفل البورت اللي عامل لوب لوحده');
    return { ok: true };
  }
  throw new Error('أمر مش معروف');
}
let lastDhcp = 0, dhcpRunning = false;
async function dhcpCheck(force) {
  const P = db.settings.protect;
  if (dhcpRunning || (!force && (!P.dhcpEnabled || Date.now() - lastDhcp < P.dhcpEveryMin * 60e3))) return;
  dhcpRunning = true; lastDhcp = Date.now();
  try {
    // جهاز OpenWrt واحد شغال من كل رينج (/24)
    const per = {};
    for (const d of Object.values(db.devices)) if (d.online && d.os === 'OpenWrt' && !d.authFail) { const k = d.ip.split('.').slice(0, 3).join('.'); if (!per[k]) per[k] = d; }
    const cmd = `udhcpc -i br-lan -n -q -R -s /bin/true -t 3 -T 2 -A 1 2>&1 | head -20`;
    await pool(Object.entries(per), 6, async ([net24, d]) => {
      let out = ''; try { out = await execOn(d.id, cmd, 25000); } catch (e) { return; }
      const servers = [...new Set([...out.matchAll(/(?:obtained from|select for [\d.]+,? server|from server)\s*([\d.]+)/gi)].map(m => m[1]))];
      const offered = [...new Set([...out.matchAll(/obtained[^,]*?lease of ([\d.]+)/gi)].map(m => m[1]))];
      db.dhcpSeen[net24] = { at: Date.now(), via: d.id, servers, offered, raw: out.slice(0, 500) };
      for (const s of servers) {
        if (P.allowedDhcp.length && !P.allowedDhcp.includes(s)) addAlert('crit', d, 'dhcp', `DHCP غريب على رينج ${net24}.x ⚠️`, `سيرفر DHCP مش معروف: ${s}\n(الفحص من ${label(d)})`);
      }
    });
    saveDb();
  } finally { dhcpRunning = false; }
}

/* ======================= ريستارت ذكي + ليلي ======================= */
function depth(d) { return ancestors(d).length; }
async function restartDevice(id, mode) {
  const cmd = mode === 'reboot' ? REBOOT_BG + ' echo ok' : 'wifi reload 2>/dev/null || wifi; echo ok';
  return execOn(id, cmd, 15000);
}
let lastNightly = '';
var restartJob = { running: false, stage: '', done: 0, total: 0, at: 0, missing: [] };
async function waitScan() { // يعمل فحص ويستناه يخلص
  while (scanning) await new Promise(r => setTimeout(r, 1000));
  await runScan();
}
async function runScheduledRestart(source) {
  if (restartJob.running) return;
  const N = db.settings.nightly;
  restartJob = { running: true, stage: 'scan', done: 0, total: 0, at: Date.now(), missing: [], source };
  const modeAr = N.mode === 'reboot' ? 'ريستارت كامل' : 'ريستارت الوايرلس';
  try {
    if (N.scanFirst !== false) await waitScan();
    let devs = Object.values(db.devices).filter(d => d.online && !d.authFail);
    if (N.scope === 'ids') devs = devs.filter(d => N.ids.includes(d.id));
    const offBefore = Object.values(db.devices).filter(d => !d.online).map(label);
    devs.sort((a, b) => depth(b) - depth(a)); // من آخر السلسلة لأولها
    restartJob.stage = 'restart'; restartJob.total = devs.length; restartJob.failed = [];
    // الأمر بيتبعت لكل الأجهزة مرة واحدة، وبعدين اللي ماوصلهوش بيتبعتله تاني
    let pending = devs;
    for (let attempt = 1; attempt <= 3 && pending.length; attempt++) {
      restartJob.attempt = attempt;
      const failed = [];
      await pool(pending, 48, async d => { try { await restartDevice(d.id, N.mode); restartJob.done++; } catch { failed.push(d); } });
      pending = failed;
      if (pending.length && attempt < 3) await new Promise(r => setTimeout(r, 15000));
    }
    restartJob.failed = pending.map(label);
    addAlert('info', null, 'nightly', `${source === 'manual' ? 'ريستارت يدوي' : 'الريستارت المجدول'} خلص (${modeAr})`,
      `اتعمل لـ ${restartJob.done} من ${devs.length} جهاز${pending.length ? `\nماوصلهمش الأمر بعد 3 محاولات: ${pending.slice(0, 15).map(label).join('، ')}` : ''}${offBefore.length ? `\nكانوا واقعين قبل الريستارت: ${offBefore.slice(0, 15).join('، ')}` : ''}`);
    if (N.verify !== false) { // نستنى الأجهزة ترجع ونتأكد
      restartJob.stage = 'verify';
      await new Promise(r => setTimeout(r, N.mode === 'reboot' ? 150000 : 45000));
      await waitScan(); await new Promise(r => setTimeout(r, 30000)); await waitScan();
      const ids = new Set(devs.map(d => d.id));
      const missing = Object.values(db.devices).filter(d => ids.has(d.id) && !d.online);
      restartJob.missing = missing.map(label);
      if (missing.length) addAlert('crit', null, 'nightly', `بعد الريستارت: ${missing.length} جهاز مارجعوش 🔴`, missing.slice(0, 20).map(d => `• ${label(d)} — ${d.ip}`).join('\n'));
      else addAlert('ok', null, 'nightly', `بعد الريستارت: كل الأجهزة رجعت ✅`, `${devs.length} جهاز شغالين`);
    }
  } catch (e) { addAlert('warn', null, 'nightly', 'الريستارت المجدول وقف', e.message); }
  finally { restartJob.running = false; restartJob.stage = 'done'; restartJob.finishedAt = Date.now(); }
}
async function nightlyTick() {
  const N = db.settings.nightly; const now = new Date();
  const hm = now.toTimeString().slice(0, 5); const day = now.toDateString();
  if (N.enabled && (N.times || []).includes(hm) && lastNightly !== day + hm) {
    lastNightly = day + hm;
    runScheduledRestart('schedule');
  }
  const R = db.settings.report;
  if (R.enabled && hm === R.time && lastReport !== day) { lastReport = day; sendTelegram(dailyReport()); }
  dhcpCheck(false).catch(() => {});
}
let lastReport = '';

/* ======================= تقرير الصبح + بوت تليجرام ======================= */
function dailyReport() {
  const since = Date.now() - 86400e3; const devs = Object.values(db.devices);
  const downs = db.alerts.filter(a => a.at > since && (a.kind === 'down' || a.kind === 'chain'));
  const reboots = db.alerts.filter(a => a.at > since && a.kind === 'reboot').length;
  const weak = devs.filter(d => d.linkSignal != null).sort((a, b) => a.linkSignal - b.linkSignal).slice(0, 5);
  const busy = devs.filter(d => d.online).sort((a, b) => (b.clients || 0) - (a.clients || 0)).slice(0, 5);
  const off = devs.filter(d => !d.online);
  return [`<b>📊 تقرير الصبح — ${db.settings.networkName}</b>`,
    `الأجهزة: ${devs.length - off.length}/${devs.length} شغال — العملاء دلوقتي: ${devs.reduce((a, d) => a + (d.clients || 0), 0)}`,
    off.length ? `🔴 واقع دلوقتي (${off.length}):\n• ${off.slice(0, 15).map(d => `${label(d)} (${d.ip})`).join('\n• ')}${off.length > 15 ? `\n… و ${off.length - 15} كمان` : ''}` : '✅ مفيش جهاز واقع دلوقتي',
    `آخر 24 ساعة: ${downs.length} وقعة، ${reboots} ريستارت`,
    weak.length ? `📶 أضعف إشارات ربط:\n${weak.map(d => `• ${label(d)} (${d.ip}): ${d.linkSignal} dBm`).join('\n')}` : '',
    busy.length ? `👥 أكتر أكسسات عليها ضغط:\n${busy.map(d => `• ${label(d)} (${d.ip}): ${d.clients || 0} عميل`).join('\n')}` : '',
    `🧲 عملاء معلّقين دلوقتي: ${db.stuck.length}`,
    `<i>M saeed Network — المبرمج محمد سعيد</i>`].filter(Boolean).join('\n');
}
function findDev(q) { q = String(q || '').trim().toLowerCase(); return Object.values(db.devices).find(d => d.ip === q || (d.customName || '').toLowerCase() === q || (d.hostname || '').toLowerCase() === q); }
async function botCommand(text) {
  const [cmd, arg] = text.trim().split(/\s+/, 2);
  const c = cmd.toLowerCase().replace(/@.*/, '');
  if (c === '/start' || c === '/help') return 'الأوامر:\n/status حالة الشبكة\n/down الأجهزة الواقعة\n/stuck العملاء المعلّقين\n/kick كل المعلّقين\n/wifi IP ريستارت وايرلس\n/reboot IP ريستارت جهاز\n/report التقرير\n/scan فحص دلوقتي';
  if (c === '/status') { const d = Object.values(db.devices); const on = d.filter(x => x.online).length; return `✅ ${on}/${d.length} جهاز شغال\n👥 ${d.reduce((a, x) => a + (x.clients || 0), 0)} عميل\n🔔 ${db.alerts.filter(a => !a.ack && a.lvl !== 'ok').length} تنبيه مفتوح`; }
  if (c === '/down') { const off = Object.values(db.devices).filter(d => !d.online); return off.length ? off.map(d => `🔴 ${label(d)} — ${d.ip}`).join('\n') : '✅ مفيش حاجة واقعة'; }
  if (c === '/stuck') return db.stuck.length ? db.stuck.slice(0, 30).map(s => `🧲 ${s.mac} على ${label(db.devices[s.apId] || {})} — ${s.reasonAr}`).join('\n') : '✅ مفيش عملاء معلّقين';
  if (c === '/kick') { let n = 0; for (const s of db.stuck) { try { await kickClient(s.apId, s.ifname, s.mac); n++; } catch {} } return `تم فصل ${n} عميل معلّق`; }
  if (c === '/report') return dailyReport();
  if (c === '/scan') { runScan(); return 'بدأ الفحص…'; }
  if (c === '/wifi' || c === '/reboot') {
    const d = findDev(arg); if (!d) return 'الجهاز مش موجود. اكتب الـ IP بعد الأمر';
    const kids = descendants(d.id).length;
    try { await restartDevice(d.id, c === '/reboot' ? 'reboot' : 'wifi'); } catch (e) { return 'فشل: ' + e.message; }
    return `تم ${c === '/reboot' ? 'ريستارت' : 'ريستارت وايرلس'} ${label(d)}${kids && c === '/reboot' ? `\n⚠️ وراه ${kids} جهاز هيفصلوا لحد ما يرجع` : ''}`;
  }
  return 'أمر مش معروف. اكتب /help';
}
let botOffset = 0, botRunning = false;
async function botLoop() {
  if (botRunning) return; botRunning = true;
  while (true) {
    const T = db.settings.telegram;
    if (!T.enabled || !T.token || !db.settings.report.bot) { await new Promise(r => setTimeout(r, 15000)); continue; }
    try {
      const r = await fetch(`https://api.telegram.org/bot${dec(T.token)}/getUpdates?timeout=25&offset=${botOffset}`);
      const j = await r.json();
      for (const u of j.result || []) {
        botOffset = u.update_id + 1;
        const m = u.message; if (!m?.text) continue;
        if (String(m.chat.id) !== String(T.chatId)) continue; // بس الشات بتاعك
        const reply = await botCommand(m.text).catch(e => 'خطأ: ' + e.message);
        await fetch(`https://api.telegram.org/bot${dec(T.token)}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: T.chatId, text: reply, parse_mode: 'HTML' }) });
      }
    } catch { await new Promise(r => setTimeout(r, 10000)); }
  }
}

/* ======================= برمجة الأكسس بإعداداتك ======================= */
const shq = s => `'${String(s).replace(/'/g, `'\\''`)}'`;
function programScript(p) {
  const L = [];
  L.push(`for s in $(uci show wireless | sed -n "s/^wireless\\.\\([^.=]*\\)=wifi-iface$/\\1/p"); do`);
  L.push(` dev=$(uci -q get wireless.$s.device); band="$(uci -q get wireless.$dev.band)$(uci -q get wireless.$dev.hwmode)"; ch=$(uci -q get wireless.$dev.channel)`);
  L.push(` case "$band" in *5g*|*11a*) is5=1;; *) is5=0; [ -n "$ch" ] && [ "$ch" != auto ] && [ "$ch" -gt 14 ] 2>/dev/null && is5=1;; esac`);
  if (p.ssid24 || p.ssid5) L.push(` if [ $is5 = 1 ]; then ${p.ssid5 ? `uci set wireless.$s.ssid=${shq(p.ssid5)}` : ':'}; else ${p.ssid24 ? `uci set wireless.$s.ssid=${shq(p.ssid24)}` : ':'}; fi`);
  if (p.key) L.push(` uci set wireless.$s.encryption='psk2'; uci set wireless.$s.key=${shq(p.key)}`);
  L.push(` uci set wireless.$s.isolate='${p.isolate ? 1 : 0}'; uci set wireless.$s.disassoc_low_ack='${p.disassocLowAck ? 1 : 0}'`);
  L.push(`done`);
  if (p.ch5) L.push(`for r in $(uci show wireless | sed -n "s/^wireless\\.\\([^.=]*\\)=wifi-device$/\\1/p"); do b="$(uci -q get wireless.$r.band)$(uci -q get wireless.$r.hwmode)"; case "$b" in *5g*|*11a*) uci set wireless.$r.channel='${Number(p.ch5)}';; esac; done`);
  if (p.txpower) L.push(`for r in $(uci show wireless | sed -n "s/^wireless\\.\\([^.=]*\\)=wifi-device$/\\1/p"); do uci set wireless.$r.txpower='${Number(p.txpower)}'; done`);
  if (p.ageing) {
    L.push(`sec=$(uci show network | sed -n "s/^network\\.\\([^.=]*\\)\\.name='br-lan'$/\\1/p" | head -1); [ -n "$sec" ] && uci set network.$sec.ageing_time='${Number(p.ageing)}'`);
    L.push(`ip link set br-lan type bridge ageing_time ${Number(p.ageing) * 100} 2>/dev/null`);
  }
  L.push(`uci commit wireless; uci commit network; wifi reload 2>/dev/null || wifi; echo PROGRAMMED_OK`);
  return L.join('\n');
}

/* ======================= الاشتراكات (بيع البرنامج) ======================= */
const OWNER_HASH = '7f97bdceb99a1aa7c6d252a41fc367ac21fe2191b02042cde215c4f6ee5f67a4';
const ownerKeyOk = k => crypto.createHash('sha256').update(String(k || '').trim()).digest('hex') === OWNER_HASH;
var OWNER = process.env.OWNER === '1' || (fs.existsSync(path.join(DATA_DIR, 'owner.flag')) && ownerKeyOk(fs.readFileSync(path.join(DATA_DIR, 'owner.flag'), 'utf8')));
const LICENSE_URL = process.env.LICENSE_URL || 'https://raw.githubusercontent.com/sm0902556-sketch/msaeed-network/main/licenses.json';
var lic = { ok: OWNER, reason: OWNER ? 'owner' : 'checking', checkedAt: 0 };
async function checkLicense() {
  if (OWNER) { lic = { ok: true, reason: 'owner' }; return; }
  try {
    const r = await fetch(LICENSE_URL + '?t=' + Date.now(), { signal: AbortSignal.timeout(10000) });
    if (r.status === 404) { lic = { ok: false, reason: 'not_registered', checkedAt: Date.now() }; return; }
    const list = await r.json();
    const me = (list.customers || list).find(c => c.id === db.installId);
    if (!me) lic = { ok: false, reason: 'not_registered' };
    else if (!me.active) lic = { ok: false, reason: 'stopped', name: me.name };
    else if (me.expires && new Date(me.expires) < new Date()) lic = { ok: false, reason: 'expired', name: me.name, expires: me.expires };
    else { lic = { ok: true, reason: 'active', name: me.name, expires: me.expires }; db.licOkAt = Date.now(); saveDb(); }
  } catch {
    // من غير نت: يشتغل 7 أيام من آخر تأكيد ناجح
    const grace = db.licOkAt && Date.now() - db.licOkAt < 7 * 86400e3;
    lic = { ok: !!grace, reason: grace ? 'offline_grace' : 'offline' };
  }
  lic.checkedAt = Date.now();
}
function needLicense(req, res, next) { return lic.ok ? next() : res.status(402).json({ ok: false, error: 'البرنامج مش مفعّل', license: lic, installId: db.installId }); }
async function pushLicenses() {
  const O = db.settings.owner; const token = dec(O.githubToken);
  if (!token) throw new Error('حط GitHub Token الأول');
  const url = `https://api.github.com/repos/${O.repo}/contents/licenses.json`;
  const h = { Authorization: `Bearer ${token}`, 'User-Agent': 'msaeed-network', Accept: 'application/vnd.github+json' };
  let sha; const g = await fetch(url, { headers: h }); if (g.ok) sha = (await g.json()).sha;
  const content = Buffer.from(JSON.stringify({ updated: new Date().toISOString(), customers: O.customers.map(({ id, name, active, expires }) => ({ id, name, active, expires })) }, null, 1)).toString('base64');
  const p = await fetch(url, { method: 'PUT', headers: h, body: JSON.stringify({ message: 'تحديث الاشتراكات', content, sha }) });
  if (!p.ok) throw new Error('GitHub: ' + ((await p.json().catch(() => ({}))).message || p.status));
}

/* ======================= API الإضافات ======================= */
app.get('/api/license', (req, res) => res.json({ ok: true, license: lic, installId: db.installId, owner: OWNER, wa: '201123840671' }));
app.post('/api/license/check', async (req, res) => { await checkLicense(); res.json({ ok: true, license: lic }); });
app.post('/api/license/owner', async (req, res) => {
  if (!ownerKeyOk(req.body.key)) return res.json({ ok: false, error: 'كود المالك غلط' });
  fs.writeFileSync(path.join(DATA_DIR, 'owner.flag'), String(req.body.key).trim()); OWNER = true; await checkLicense();
  res.json({ ok: true, license: lic });
});
app.get('/api/stuck', auth(), needLicense, (req, res) => res.json({ ok: true, list: db.stuck, settings: db.settings.stuck }));
app.post('/api/stuck/kick', auth(), needLicense, async (req, res) => {
  const items = req.body.all ? db.stuck : [req.body];
  const results = await pool(items, 8, async s => { try { await kickClient(s.apId, s.ifname, s.mac); return { mac: s.mac, ok: true }; } catch (e) { return { mac: s.mac, ok: false, error: e.message }; } });
  db.stuck = db.stuck.filter(s => !results.some(r => r.ok && r.mac === s.mac));
  res.json({ ok: true, results });
});
app.post('/api/restart', auth(), needLicense, async (req, res) => {
  const d = db.devices[req.body.id]; if (!d) return res.json({ ok: false, error: 'مش موجود' });
  const kids = descendants(d.id);
  if (!req.body.confirm) return res.json({ ok: true, needConfirm: true, kids: kids.map(label) });
  try { await restartDevice(d.id, req.body.mode === 'reboot' ? 'reboot' : 'wifi');
    if (req.body.mode === 'reboot') { const go = () => (scanning ? setTimeout(go, 15000) : runScan()); setTimeout(go, 100000); } // فحص جديد بعد ما الجهاز يقوم
    addAlert('info', d, 'manual', `${req.body.mode === 'reboot' ? 'ريستارت' : 'ريستارت وايرلس'}: ${label(d)}`, `بواسطة ${req.user.name}`); res.json({ ok: true }); }
  catch (e) { res.json({ ok: false, error: e.message }); }
});
app.get('/api/protect', auth(), needLicense, (req, res) => res.json({ ok: true, dhcp: db.dhcpSeen, loops: Object.values(db.devices).filter(d => d.loopAt).map(d => ({ id: d.id, name: label(d), ip: d.ip, at: d.loopAt, info: d.loopInfo || null, portDown: d.loopPortDown || null, os: d.os, uplink: d.uplink || null })),
    upstream: (() => { const L = Object.values(db.devices).filter(d => d.loopUp && Date.now() - d.loopUp.at < 30 * 60e3 && !(d.macFixedAt > d.loopUp.at)); return L.length ? { list: L.map(d => ({ id: d.id, name: label(d), ip: d.ip, port: d.loopUp.port, at: d.loopUp.at, lines: d.loopUp.lines })), where: loopSource(L) } : null; })(), settings: db.settings.protect, running: dhcpRunning, dups: dupClusters() }));
app.post('/api/protect/newmac', auth(), needLicense, async (req, res) => {
  try { res.json(await newMac(req.body.id)); } catch (e) { res.json({ ok: false, error: e.message }); }
});
/* ======================= ماك البورده (factory) ======================= */
// بيقرا جزء factory من الفلاشة، يحدد أماكن الماك فيه، ويكتب ماك جديد في الأماكن دي بس (بعد نسخة احتياطية + تأكيد)
const BOARD_SCAN = `P=$(grep -iE '"(factory|art)"' /proc/mtd | head -1)
N=$(echo "$P" | cut -d: -f1 | tr -dc 0-9)
echo "##PART"; echo "$P"
[ -n "$N" ] || { echo NO_FACTORY; exit 0; }
echo "##FLAGS"; cat /sys/class/mtd/mtd$N/flags 2>/dev/null
echo "##CELLS"; for r in $(find /proc/device-tree -name reg 2>/dev/null | grep -iE 'macaddr|mac-addr|mac@|eeprom@'); do a=$(dirname "$r"); b=$(dirname "$a"); c=$(dirname "$b"); echo "$r|$(cat $b/label 2>/dev/null)$(cat $c/label 2>/dev/null)|$(od -An -tx1 -v "$r" | tr -d ' \\n')"; done
echo "##PROPS"; for r in $(find /proc/device-tree -name 'mtd-mac-address*' 2>/dev/null); do echo "$r|$(od -An -tx1 -v "$r" | tr -d ' \\n')"; done
echo "##NET"; for i in /sys/class/net/*; do [ -f $i/address ] && echo "$(basename $i) $(cat $i/address)"; done
echo "##MD5"; md5sum /dev/mtd$N | cut -c1-32
echo "##HEX"; dd if=/dev/mtd$N bs=1024 count=256 2>/dev/null > /tmp/msn_f.bin; (od -An -tx1 -v /tmp/msn_f.bin 2>/dev/null || hexdump -v -e '1/1 "%02x"' /tmp/msn_f.bin) | tr -d ' \\n'; rm -f /tmp/msn_f.bin
echo; echo "##END"`;
const boardScans = {};
const macOk = h => /^[0-9a-f]{12}$/.test(h) && h !== '000000000000' && h !== 'ffffffffffff' && !(parseInt(h.slice(0, 2), 16) & 1);
const fmtMac = h => h.match(/../g).join(':');
async function boardScan(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  if (d.os !== 'OpenWrt') throw new Error('الأداة دي لأجهزة OpenWrt بس');
  const out = String(await execOn(id, BOARD_SCAN, 45000));
  if (out.includes('NO_FACTORY')) throw new Error('مالقيتش جزء factory في الفلاشة بتاعة الجهاز ده');
  const sec = n => (out.split('##' + n + '\n')[1] || '').split('\n##')[0].trim();
  const part = sec('PART'); const m = part.match(/^mtd(\d+):\s*([0-9a-f]+)\s+([0-9a-f]+)\s+"([^"]+)"/i);
  if (!m) throw new Error('مش قادر أقرا جدول الفلاشة');
  const mtd = 'mtd' + m[1], size = parseInt(m[2], 16), name = m[4];
  const flags = parseInt(sec('FLAGS') || '0', 16); const writable = !!(flags & 0x400);
  const hex = sec('HEX').replace(/[^0-9a-f]/gi, '').toLowerCase(); const md5 = sec('MD5');
  if (hex.length < 0x400 * 2) throw new Error('قراية factory ماكملتش');
  const at = off => hex.slice(off * 2, off * 2 + 12);
  const cells = new Map(); // offset → {kind, why}
  for (const l of sec('CELLS').split('\n').filter(Boolean)) {
    const [p, lab, v] = l.split('|'); if (!/factory|art/i.test(lab || '') || !v || v.length < 16) continue;
    const off = parseInt(v.slice(0, 8), 16), len = parseInt(v.slice(8, 16), 16);
    if (/eeprom/i.test(p)) { if (!cells.has(off + 4)) cells.set(off + 4, { kind: 'wifi', why: 'eeprom ' + off.toString(16) }); }
    else if (len === 6) cells.set(off, { kind: 'eth', why: 'DT ' + off.toString(16) });
  }
  for (const l of sec('PROPS').split('\n').filter(Boolean)) {
    const v = l.split('|')[1] || ''; if (v.length >= 16) { const off = parseInt(v.slice(8, 16), 16); if (off < size) cells.set(off, { kind: 'eth', why: 'mtd-mac-address ' + off.toString(16) }); }
  }
  // راديو MediaTek: أول بايتين = رقم الشيب (03 76 = MT7603 ...)، والماك عند +4
  for (const base of [0, 0x8000]) {
    const id2 = hex.slice(base * 2 + 2, base * 2 + 4);
    if ((id2 === '76' || id2 === '79') && macOk(at(base + 4)) && !cells.has(base + 4)) cells.set(base + 4, { kind: 'wifi', why: 'MT' + id2 + hex.slice(base * 2, base * 2 + 2) });
  }
  const others = new Map();
  for (const x of Object.values(db.devices)) if (x.id !== id) for (const f of [{ mac: x.mac }, ...(x.ifaces || [])]) if (f.mac) others.set(f.mac.toLowerCase(), label(x));
  const list = [...cells.entries()].sort((a, b) => a[0] - b[0]).map(([off, c]) => {
    const h = at(off); return { off, hex: '0x' + off.toString(16), kind: c.kind, why: c.why, mac: macOk(h) ? fmtMac(h) : null, dupWith: macOk(h) ? others.get(fmtMac(h)) || null : null };
  }).filter(c => c.mac);
  if (!list.length) throw new Error('مالقيتش مكان الماك في factory للبورده دي — ابعت صورة للمبرمج');
  // ماك جديد: نفس أول 3 بايت (الشركة) + 3 بايت عشوائي، ومن غير تداخل مع أي جهاز
  const oui = list.find(c => c.kind === 'eth')?.mac.slice(0, 8) || list[0].mac.slice(0, 8);
  const hx = n => n.toString(16).padStart(2, '0'); let nb, t = 0;
  do { const r = crypto.randomBytes(3); nb = [hx(r[0]), hx(r[1]), hx(r[2] & 0xf0)]; if (++t > 50) throw new Error('مش قادر أعمل ماك جديد'); }
  while ([...Array(16).keys()].some(k => others.has(`${oui}:${nb[0]}:${nb[1]}:${hx(parseInt(nb[2], 16) + k)}`)));
  let e = 0, w = 2;
  for (const c of list) { const k = c.kind === 'eth' ? Math.min(e++, 1) : w++; c.newMac = `${oui}:${nb[0]}:${nb[1]}:${hx(parseInt(nb[2], 16) + k)}`; }
  boardScans[id] = { at: Date.now(), mtd, name, size, md5, hex, list };
  const net = sec('NET').split('\n').filter(Boolean).map(l => { const [n, a] = l.split(' '); return { n, a }; }).filter(x => /^(br-lan|eth\d|lan\d|wan|wlan\d|phy\d)/.test(x.n));
  return { ok: true, part: name, mtd, size, writable, list, net, hasOverride: net.some(x => /^8e:/.test(x.a)) };
}
async function boardWrite(id) {
  const d = db.devices[id]; const s = boardScans[id];
  if (!d || !s || Date.now() - s.at > 15 * 60e3) throw new Error('اعمل فحص الأول (الفحص القديم انتهى)');
  // نسخة احتياطية عندنا قبل أي كتابة
  try { fs.mkdirSync(BACKUP_DIR, { recursive: true }); fs.writeFileSync(path.join(BACKUP_DIR, `factory_${d.ip}_${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.bin`), Buffer.from(s.hex, 'hex')); } catch {}
  const oct = mac => mac.split(':').map(b => '\\' + parseInt(b, 16).toString(8).padStart(3, '0')).join('');
  const patch = s.list.map(c => `printf '${oct(c.newMac)}' | dd of=/tmp/msn_n.bin bs=1 seek=${c.off} conv=notrunc 2>/dev/null`).join('\n');
  const cmd = `dd if=/dev/${s.mtd} of=/tmp/msn_o.bin 2>/dev/null
[ "$(md5sum /tmp/msn_o.bin | cut -c1-32)" = "${s.md5}" ] || { echo CHANGED; exit 0; }
cp /tmp/msn_o.bin /tmp/msn_n.bin
${patch}
cp /tmp/msn_o.bin /etc/msn-factory-backup.bin
mtd -q write /tmp/msn_n.bin ${s.name} 2>&1 || echo MTD_FAIL
dd if=/dev/${s.mtd} of=/tmp/msn_c.bin 2>/dev/null
if [ "$(md5sum /tmp/msn_c.bin | cut -c1-32)" = "$(md5sum /tmp/msn_n.bin | cut -c1-32)" ]; then echo WRITE_OK
 for o in $(uci show network | grep -E "\\.macaddr='8e:" | cut -d= -f1); do uci -q delete $o; done
 for o in $(uci show wireless | grep -E "\\.macaddr='8e:" | cut -d= -f1); do uci -q delete $o; done
 uci commit network; uci commit wireless
 ${REBOOT_BG}
elif [ "$(md5sum /tmp/msn_c.bin | cut -c1-32)" = "${s.md5}" ]; then echo NOT_WRITTEN
else echo VERIFY_FAIL; fi
rm -f /tmp/msn_o.bin /tmp/msn_n.bin /tmp/msn_c.bin`;
  const out = String(await execOn(id, cmd, 60000));
  if (out.includes('CHANGED')) throw new Error('محتوى factory اتغير من وقت الفحص — اعمل فحص تاني');
  if (out.includes('NOT_WRITTEN') || out.includes('MTD_FAIL') && !out.includes('WRITE_OK')) throw new Error('جزء factory مقفول (read-only) في السوفت ده، ومحصلش أي تغيير. محتاج سوفت factory فيه مفتوح، أو تغيّره من Breed');
  if (out.includes('VERIFY_FAIL')) { addAlert('crit', d, 'boardmac', `⚠ كتابة factory مش مظبوطة على ${label(d)}`, 'ماتعملش ريستارت للجهاز — رجّع النسخة الاحتياطية من زرار «رجّع الأصلي»'); throw new Error('الكتابة ماتأكدتش — ماتعملش ريستارت للجهاز، واضغط «رجّع الأصلي» دلوقتي'); }
  if (!out.includes('WRITE_OK')) throw new Error(out.trim().slice(-300) || 'فشل');
  d.macFixedAt = Date.now(); d.newMac = s.list[0].newMac; delete boardScans[id];
  addAlert('info', d, 'boardmac', `ماك البورده اتغير لـ ${label(d)}`, `${d.ip} — ${s.list.map(c => `${c.hex}: ${c.mac} ← ${c.newMac}`).join('\n')}\nنسخة الأصل محفوظة في النسخ الاحتياطية وعلى الجهاز /etc/msn-factory-backup.bin`);
  const go = () => (scanning ? setTimeout(go, 15000) : runScan()); setTimeout(go, 100000);
  saveDb();
  return { ok: true, list: s.list };
}
async function boardRestore(id) {
  const d = db.devices[id]; if (!d) throw new Error('الجهاز مش موجود');
  const out = String(await execOn(id, `[ -f /etc/msn-factory-backup.bin ] || { echo NO_BACKUP; exit 0; }
P=$(grep -iE '"(factory|art)"' /proc/mtd | head -1); L=$(echo "$P" | cut -d'"' -f2); N=$(echo "$P" | cut -d: -f1 | tr -dc 0-9)
mtd -q write /etc/msn-factory-backup.bin $L 2>&1
dd if=/dev/mtd$N of=/tmp/msn_c.bin 2>/dev/null
[ "$(md5sum /tmp/msn_c.bin | cut -c1-32)" = "$(md5sum /etc/msn-factory-backup.bin | cut -c1-32)" ] && echo RESTORE_OK; rm -f /tmp/msn_c.bin`, 60000));
  if (out.includes('NO_BACKUP')) throw new Error('مفيش نسخة احتياطية على الجهاز ده');
  if (!out.includes('RESTORE_OK')) throw new Error('الإرجاع ماتأكدش: ' + out.trim().slice(-200));
  addAlert('info', d, 'boardmac', `رجعت factory الأصلي لـ ${label(d)}`, 'اعمل ريستارت للجهاز عشان يرجع للماك القديم');
  return { ok: true };
}
app.post('/api/boardmac/scan', auth(), needLicense, async (req, res) => { try { res.json(await boardScan(req.body.id)); } catch (e) { res.json({ ok: false, error: e.message }); } });
app.post('/api/boardmac/write', auth('admin'), needLicense, async (req, res) => { try { res.json(await boardWrite(req.body.id)); } catch (e) { res.json({ ok: false, error: e.message }); } });
app.post('/api/boardmac/restore', auth('admin'), needLicense, async (req, res) => { try { res.json(await boardRestore(req.body.id)); } catch (e) { res.json({ ok: false, error: e.message }); } });
app.post('/api/protect/dhcp-now', auth(), needLicense, async (req, res) => { await dhcpCheck(true); res.json({ ok: true, dhcp: db.dhcpSeen }); });
app.post('/api/protect/allow', auth('admin'), (req, res) => { const s = String(req.body.server || ''); const A = db.settings.protect.allowedDhcp; if (req.body.remove) db.settings.protect.allowedDhcp = A.filter(x => x !== s); else if (s && !A.includes(s)) A.push(s); saveDb(); res.json({ ok: true }); });
app.post('/api/protect/loop-fix', auth(), needLicense, async (req, res) => {
  try { res.json({ ok: true, ...(await loopFix(req.body.id, req.body.action, req.body.port)) }); } catch (e) { res.json({ ok: false, error: e.message }); }
});
app.get('/api/restart/job', auth(), (req, res) => res.json({ ok: true, job: restartJob }));
app.post('/api/restart/run-now', auth('admin'), needLicense, (req, res) => { if (restartJob.running) return res.json({ ok: false, error: 'فيه ريستارت شغال دلوقتي' }); runScheduledRestart('manual'); res.json({ ok: true }); });
app.post('/api/protect/clear-loop', auth(), (req, res) => { if (req.body.upstream) { for (const d of Object.values(db.devices)) d.loopUp = null; } else { const d = db.devices[req.body.id]; if (d) { d.loopAt = null; d.loopInfo = null; } } saveDb(); res.json({ ok: true }); });
app.get('/api/report/preview', auth(), (req, res) => res.json({ ok: true, text: dailyReport() }));
app.post('/api/report/send', auth('admin'), async (req, res) => res.json(await sendTelegram(dailyReport())));
app.post('/api/program/preview', auth(), (req, res) => res.json({ ok: true, script: programScript({ ...db.settings.apProfile, ...(req.body.profile || {}) }) }));
app.post('/api/program', auth(), needLicense, async (req, res) => {
  const p = { ...db.settings.apProfile, ...(req.body.profile || {}) };
  if (req.body.saveProfile) { db.settings.apProfile = p; saveDb(); }
  const ids = (req.body.ids || []).filter(id => db.devices[id]?.online && db.devices[id]?.os === 'OpenWrt');
  if (!ids.length) return res.json({ ok: false, error: 'اختار أكسسات OpenWrt شغالة' });
  const script = programScript(p);
  const results = await pool(ids, 6, async id => { try { const o = await execOn(id, script, 40000); return { id, name: label(db.devices[id]), ok: o.includes('PROGRAMMED_OK'), out: o.slice(-400) }; } catch (e) { return { id, name: label(db.devices[id]), ok: false, out: e.message }; } });
  res.json({ ok: true, results });
});
app.get('/api/owner', auth('admin'), (req, res) => { if (!OWNER) return res.json({ ok: false, error: 'مش نسخة المالك' }); const O = db.settings.owner; res.json({ ok: true, repo: O.repo, hasToken: !!O.githubToken, customers: O.customers, licenseUrl: LICENSE_URL }); });
app.post('/api/owner', auth('admin'), async (req, res) => {
  if (!OWNER) return res.json({ ok: false, error: 'مش نسخة المالك' });
  const O = db.settings.owner, b = req.body;
  if (b.githubToken) O.githubToken = enc(b.githubToken);
  if (b.repo) O.repo = b.repo;
  if (b.customer) {
    const c = b.customer; const i = O.customers.findIndex(x => x.id === c.id);
    if (c.delete) { if (i >= 0) O.customers.splice(i, 1); }
    else { const v = { id: String(c.id || '').trim().toUpperCase(), name: c.name || '', phone: c.phone || '', active: c.active !== false, expires: c.expires || '', notes: c.notes || '' }; if (!v.id) return res.json({ ok: false, error: 'اكتب كود الجهاز' }); if (i >= 0) O.customers[i] = v; else O.customers.push(v); }
  }
  saveDb();
  if (b.push || b.customer) { try { await pushLicenses(); } catch (e) { return res.json({ ok: true, pushed: false, error: e.message }); } return res.json({ ok: true, pushed: true }); }
  res.json({ ok: true });
});

/* ======================= التحديث الأوتوماتيك من GitHub ======================= */
const UPDATE_BASE = process.env.UPDATE_BASE || 'https://raw.githubusercontent.com/sm0902556-sketch/msaeed-network/main/';
let upd = { checkedAt: 0, latest: null, status: 'idle', error: null };
const verNum = v => String(v || '0').split('.').map(Number).reduce((a, n) => a * 1000 + (n || 0), 0);
async function checkUpdate(apply = true) {
  if (process.env.NO_UPDATE === '1') return upd;
  try {
    upd.status = 'checking';
    // ناخد آخر commit علشان ننزّل من نسخة ثابتة (من غير كاش قديم)
    let base = UPDATE_BASE;
    try {
      const m = UPDATE_BASE.match(/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\//);
      if (m) {
        const c = await fetch(`https://api.github.com/repos/${m[1]}/${m[2]}/commits/${m[3]}`, { headers: { Accept: 'application/vnd.github.sha', 'User-Agent': 'msaeed-network' }, signal: AbortSignal.timeout(15000) });
        if (c.ok) { const sha = (await c.text()).trim(); if (/^[0-9a-f]{40}$/.test(sha)) base = UPDATE_BASE.replace(`/${m[3]}/`, `/${sha}/`); }
      }
    } catch {}
    const r = await fetch(base + 'version.json?t=' + Date.now(), { signal: AbortSignal.timeout(15000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const v = await r.json(); upd.latest = v.version; upd.notes = v.notes || ''; upd.checkedAt = Date.now(); upd.error = null;
    if (verNum(v.version) <= verNum(VERSION)) { upd.status = 'uptodate'; return upd; }
    if (!apply) { upd.status = 'available'; return upd; }
    upd.status = 'downloading';
    const got = [];
    for (const [file, hash] of Object.entries(v.files || {})) {
      if (file.includes('..') || path.isAbsolute(file) || file.startsWith('data')) throw new Error('ملف مش مسموح: ' + file);
      const fr = await fetch(base + file + '?v=' + v.version, { signal: AbortSignal.timeout(60000) });
      if (!fr.ok) throw new Error(`${file}: HTTP ${fr.status}`);
      const buf = Buffer.from(await fr.arrayBuffer());
      if (crypto.createHash('sha256').update(buf).digest('hex') !== hash) throw new Error('الملف اتغير في السكة: ' + file);
      got.push([file, buf]);
    }
    for (const [file, buf] of got) { // نكتب كله مرة واحدة بعد ما نتأكد من كل الملفات
      const dst = path.join(__dirname, file); fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.writeFileSync(dst + '.new', buf); fs.renameSync(dst + '.new', dst);
    }
    upd.status = 'restarting';
    addAlert('info', null, 'update', `اتحدث البرنامج لنسخة ${v.version} ✅`, v.notes || '');
    clearTimeout(saveTimer); fs.writeFileSync(DB_FILE, JSON.stringify(db));
    setTimeout(() => process.exit(0), 1500); // ملف التشغيل بيرجّعه تاني بالنسخة الجديدة
  } catch (e) { upd.status = 'error'; upd.error = e.message; upd.checkedAt = Date.now(); }
  return upd;
}
app.get('/api/update', auth(), (req, res) => res.json({ ok: true, version: VERSION, ...upd }));
app.post('/api/update', auth('admin'), async (req, res) => res.json({ ok: true, version: VERSION, ...(await checkUpdate(true)) }));

let timer = null;
function restartTimer() { clearInterval(timer); timer = setInterval(runScan, db.settings.intervalSec * 1000); }
if (require.main === module) {
  // قبل ما البرنامج يفتح: يشيّك على تحديث وينزّله الأول
  const startup = process.env.NO_UPDATE === '1' ? Promise.resolve() : Promise.race([checkUpdate(true), new Promise(r => setTimeout(r, 20000))]);
  startup.then(() => { if (upd.status === 'restarting') return; startServer(); });
}
function startServer() {
  const srv = app.listen(PORT, '0.0.0.0', () => {
    console.log(`M saeed Network شغال على http://localhost:${PORT}  — المبرمج محمد سعيد 01123840671`);
    checkLicense().then(() => setTimeout(runScan, 1000));
    setInterval(checkLicense, 6 * 3600e3);
    restartTimer(); setInterval(nightlyTick, 20000); botLoop();
    setInterval(() => checkUpdate(true), 10 * 60e3);
  });
  srv.on('error', e => { console.error(e.code === 'EADDRINUSE' ? `البورت ${PORT} مستخدم — البرنامج شغال بالفعل` : e.message); process.exit(e.code === 'EADDRINUSE' ? 3 : 1); });
}
module.exports = { runScan, restartTimer, nightlyTick, botLoop, checkLicense, getLic: () => lic, isOwner: () => OWNER, VERSION, dupClusters, newMac, lineMac, loopSource, loopCheck, loopPorts, app, programScript, chainAlerts, computeStuck, dailyReport, botCommand, parseCollect, expandRange, buildTopology, healthOf, db: () => db };
