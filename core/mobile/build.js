// بيجمّع server.js + البدائل في ملف واحد public/engine.js — شغّله: cd mobile && npm i && node build.js
const path = require('path');
const nm = process.env.MB_NODE_MODULES || path.join(__dirname, 'node_modules');
const empty = ['ssh2', 'node-routeros', 'child_process', 'net', 'http', 'https'];
require(path.join(nm, 'esbuild')).build({
  entryPoints: [path.join(__dirname, 'entry.js')], bundle: true, format: 'iife', platform: 'browser', target: 'es2020',
  outfile: path.join(__dirname, '..', 'public', 'engine.js'), minify: true, legalComments: 'none', nodePaths: [nm],
  plugins: [{ name: 'shims', setup(b) {
    b.onResolve({ filter: /^(stream|string_decoder|util)$/ }, a => ({ path: require.resolve(a.path === 'stream' ? 'stream-browserify' : a.path + '/', { paths: [nm] }) }));
    b.onResolve({ filter: /^(fs|crypto|express|path|ssh2|node-routeros|child_process|net|http|https)$/ }, a => ({ path: a.path, namespace: 'shim' }));
    b.onLoad({ filter: /.*/, namespace: 'shim' }, a => {
      if (a.path === 'path') return { contents: `module.exports = require(${JSON.stringify(path.join(nm, 'path-browserify'))});`, resolveDir: __dirname };
      if (empty.includes(a.path)) return { contents: `module.exports = {};`, resolveDir: __dirname };
      return { contents: `module.exports = require('./shims').${a.path};`, resolveDir: __dirname };
    });
  } }],
  define: { 'require.main': 'undefined', '__dirname': '"/app"' },
  banner: { js: "globalThis.structuredClone=globalThis.structuredClone||(o=>o===undefined?o:JSON.parse(JSON.stringify(o)));globalThis.process=globalThis.process||{env:{},platform:'android',arch:'arm64',version:'v20.0.0',versions:{},browser:true,on(){},once(){},exit(){},emitWarning(){},cwd:()=>'/',nextTick:(f,...a)=>setTimeout(()=>f(...a),0)};" },
}).then(() => console.log('public/engine.js built'), e => { console.error(e.message); process.exit(1); });
