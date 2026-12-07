// بيعمل version.json بالبصمات (sha256) — شغّله قبل كل رفع:  node make-version.js "ملاحظات التحديث"
const fs = require('fs'), crypto = require('crypto'), path = require('path');
process.chdir(__dirname);
const FILES = ['server.js', 'package.json', 'public/index.html', 'public/engine.js', 'public/manifest.json', 'public/icon.svg'];
const version = require('./package.json').version;
const files = {}; for (const f of FILES) files[f] = crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
fs.writeFileSync('version.json', JSON.stringify({ version, notes: process.argv[2] || '', files }, null, 1));
console.log('version.json', version);
