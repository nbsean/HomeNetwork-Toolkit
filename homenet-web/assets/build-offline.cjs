// SPDX-License-Identifier: GPL-3.0-or-later
// Rebuild the browser-only exchange helpers. No runtime dependencies.
const fs = require('node:fs');
const path = require('node:path');
const terser = require('terser');
const pinned = require('./package.json').devDependencies.terser;
if (require('terser/package.json').version !== pinned) throw Error('Use terser ' + pinned);
// Intern static markup and translated labels only. Never decode script text or use eval.
const acorn = require('acorn');
const crypto = require('node:crypto');
const fragments = {};
const dictionary = require('./en.json');
function pool(name, code) {
  const values = new Map();
  const replacements = [];
  const tree = acorn.parse(code, {ecmaVersion: 'latest'});
  function visit(node, parent) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'Literal' && typeof node.value === 'string' &&
        (node.value.length >= 20 && /<\/?[a-z]/i.test(node.value) ||
          node.value.length >= 5 && Object.hasOwn(dictionary, node.value)) &&
        !(parent.type === 'Property' && parent.key === node)) {
      if (!values.has(node.value)) values.set(node.value, values.size);
      replacements.push([node.start, node.end, values.get(node.value)]);
    }
    for (const item of Object.values(node)) {
      if (Array.isArray(item)) item.forEach(n => visit(n, node)); else visit(item, node);
    }
  }
  visit(tree);
  const list = Array.from(values.keys());
  const key = crypto.createHash('sha256').update(JSON.stringify(list)).digest('hex').slice(0,16);
  fragments[name] = {key,list};
  if (code.includes('$h')) throw Error('Reserved identifier in '+name);
  for (const [start,end,id] of replacements.reverse()) {
    code = code.slice(0,start)+'($h['+id+'])'+code.slice(end);
  }
  return '(function($h){\n'+code+'\n})(window.HomeNetFragments["'+key+'"]);';
}
async function build(name, inputs) {
  const sources = inputs.map(f => fs.readFileSync(path.join(__dirname, f), 'utf8'));
  // Preserve the two audited wire-key declarations verbatim and privately scoped.
  let wire = '';
  if (name === 'api.js') sources[0] = sources[0].replace(/^  var (?:VIA_)?SUB_KEY = .*$/gm, line => { wire += line+'\n'; return ''; });
  const result = await terser.minify(sources.join('\n'), {sourceMap: false, compress: {passes: 2}, mangle: true,
    format: {comments: false, max_line_len: 480, wrap_func_args: true}});
  if (name.startsWith('page-') || name === 'app.js') result.code=pool(name,result.code);
  const text = '/* SPDX-License-Identifier: GPL-3.0-or-later */\n' + (wire ? '(function(){\n'+wire+result.code+'\n})();' : result.code) + '\n';
  const file = path.join(__dirname, '..', 'www', name);
  if (process.argv.includes('--check')) {
    if (fs.readFileSync(file, 'utf8') !== text) throw Error('Stale offline helpers');
  } else fs.writeFileSync(file, text);
}
const pages = ['overview', 'routes', 'maintenance', 'inbound', 'vps'].map(id => 'page-' + id + '.js');
Promise.all([build('api.js',['api.js']),build('app.js',['app.js']), build('qr.js', ['qr.js', 'wireguard.js', 'client-profile.js']), build('lang.js', ['lang.js']),
  ...pages.map(page => build(page,page==='page-overview.js'?['review.js',page]:[page]))])
  .then(()=>{
    const file=path.join(__dirname,'markup.json');
    const text=JSON.stringify(Object.fromEntries(['app.js', ...pages].map(name=>[fragments[name].key,fragments[name].list])))+'\n';
    if(process.argv.includes('--check')){
      if(fs.readFileSync(file,'utf8')!==text) throw Error('Stale static markup');
    } else fs.writeFileSync(file,text);
  })
  .catch(e => { console.error(e.message); process.exitCode = 1; });
