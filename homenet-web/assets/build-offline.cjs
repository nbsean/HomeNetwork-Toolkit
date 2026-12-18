// SPDX-License-Identifier: GPL-3.0-or-later
// Rebuild the browser-only exchange helpers. No runtime dependencies.
const fs = require('node:fs');
const path = require('node:path');
const terser = require('terser');
const pinned = require('./package.json').devDependencies.terser;
if (require('terser/package.json').version !== pinned) throw Error('Use terser ' + pinned);
const acorn = require('acorn');
const crypto = require('node:crypto');
const fragments = {};
const dictionary = require('./en.json');
// Keep script code executable as-is. Store only static strings, including
// frequently used property names, in the existing content-addressed table.
async function pool(name, code) {
  const entries = new Map();
  const uses = new Map();
  const local = !name.startsWith('page-') && name !== 'app.js';
  const tree = acorn.parse(code, {ecmaVersion: 'latest'});
  function note(value, start, end, member) {
    if (!entries.has(value)) entries.set(value, []);
    entries.get(value).push({start, end, member});
  }
  // Keep the package audit's protocol and status guards directly readable.
  const guards = new Set(['status','contract','HomeNetMessages','REASON_ZH','acme','acme_status']);
  function visit(n, parent) {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'Identifier' && !(parent?.type === 'MemberExpression' && parent.property === n && !parent.computed) &&
        !(parent?.type === 'Property' && parent.key === n && !parent.computed))
      uses.set(n.name, (uses.get(n.name) || 0) + 1);
    // Computed property names can use the same local as a read. Preserve
    // method syntax, destructuring, and the special object prototype setter.
    if (parent?.type === 'ObjectExpression' && n.type === 'Property' && !n.computed &&
        !n.shorthand && !n.method && n.kind==='init' && n.key.type==='Identifier' &&
        n.key.name!=='__proto__' && !guards.has(n.key.name)) {
      note(n.key.name,n.key.start,n.key.end,true);
    } else if (n.type === 'Literal' && typeof n.value === 'string' && !guards.has(n.value) &&
        !(parent.type === 'Property' && parent.key === n) &&
        !(parent.type === 'ExpressionStatement' && parent.directive)) {
      note(n.value, n.start, n.end, false);
    } else if (n.type === 'MemberExpression' && !n.computed && n.property.type === 'Identifier' && !guards.has(n.property.name)) {
      if (code[n.property.start - 1] !== '.') throw Error('Unexpected property layout in '+name);
      note(n.property.name, n.property.start - (n.optional ? 0 : 1), n.end, true);
    }
    for (const child of Object.values(n)) {
      if (Array.isArray(child)) child.forEach(x => visit(x,n));
      else visit(child,n);
    }
  }
  visit(tree);
  const list = [], edits = [], locals = [];
  if (code.includes('$hn')) throw Error('Reserved identifier in '+name);
  // Avoid locale-dependent ordering.
  const ranked = [...entries].sort(([a,x],[b,y])=>y.length-x.length || (a<b?-1:a>b?1:0));
  // Keep the hottest entries first. Group the rest by suffix so similar
  // HTML and phrases fall inside the same DEFLATE history window.
  if (!local) {
    const tail = ranked.splice(54).map(pair => [Array.from(pair[0]).reverse().join(''), pair]);
    tail.sort(([a],[b]) => a<b?-1:a>b?1:0);
    ranked.push(...tail.map(([,pair])=>pair));
  }
  for (const [value, refs] of ranked) {
    const bytes = Buffer.byteLength(value);
    const known = Object.hasOwn(dictionary,value);
    const savings = refs.reduce((sum,r)=>sum+bytes+(r.member?-1:2),0);
    // Repeated phrases share the translation dictionary. The most
    // frequent aliases need only one byte, others usually need two.
    const cost = (local ? bytes+3 : known ? 1 : bytes/2.5+2) + refs.length*1.75+3;
    if (savings <= cost) continue;
    const id = '$hn'+list.length;
    list.push(value);
    locals.push(id);
    for (const {start,end,member} of refs) edits.push({start,end,text:member?'['+id+']':'('+id+')'});
  }
  const key = crypto.createHash('sha256').update(JSON.stringify(list)).digest('hex').slice(0,16);
  if (!local) fragments[name] = {key,list};
  for (const {start,end,text} of edits.sort((a,b)=>b.start-a.start)) {
    code = code.slice(0,start)+text+code.slice(end);
  }
  // Scripts used independently of the page bundle keep a local table.
  // Preserve short names for high-use local variables in the second
  // pass instead of assigning all one-letter names to fragments.
  const reserved = [...uses.keys()].filter(k=>k.length===1).sort((a,b)=>uses.get(b)-uses.get(a)).slice(0,10);
  // The SPA runs in one document. Keep request, clock, timer and other
  // mutable hooks resolved on each call.
  const builtins = ['Object','Array','Number','String','Boolean','Math','JSON','Set','Map'];
  if (!local) builtins.push('document');
  if (name.startsWith('page-')) builtins.push('window'); // app.js keeps the audited reason lookup explicit.
  const globals = builtins.filter(k => (uses.get(k)-1)*(k.length-2)>4);
  if (globals.length) code = 'const {'+globals.join(',')+'}=globalThis;'+code;
  const data = local ? JSON.stringify(list) : 'window.HomeNetFragments["'+key+'"]';
  const wrapped = '(function(['+locals.join(',')+']){\n'+code+'\n})('+data+');';
  return (await terser.minify(wrapped, {ecma:2020, compress:false, mangle:{reserved}, format:{max_line_len:2000}})).code;
}
async function build(name, inputs) {
  const sources = inputs.map(f => fs.readFileSync(path.join(__dirname, f), 'utf8'));
  // Preserve the two audited wire-key declarations verbatim and privately scoped.
  let wire = '';
  if (name === 'api.js') sources[0] = sources[0].replace(/^  var (?:VIA_)?SUB_KEY = .*$/gm, line => { wire += line+'\n'; return ''; });
  const result = await terser.minify(sources.join('\n'), {sourceMap: false, ecma: 2020, compress: {passes: 5}, mangle: {toplevel: true},
    format: {comments: false, max_line_len: 2000, wrap_func_args: true}});
  result.code=await pool(name,result.code);
  const text = '/* SPDX-License-Identifier: GPL-3.0-or-later */\n' + (wire ? '(function(){\n'+wire+result.code+'\n})();' : result.code) + '\n';
  const file = path.join(__dirname, '..', 'www', name);
  if (process.argv.includes('--check')) {
    if (fs.readFileSync(file, 'utf8') !== text) throw Error('Stale offline helpers');
  } else fs.writeFileSync(file, text);
}
const pages = ['overview', 'routes', 'maintenance', 'inbound', 'vps'].map(id => 'page-' + id + '.js');
Promise.all([build('api.js',['api.js']),build('app.js',['app.js']), build('qr.js', ['qr.js', 'wireguard.js', 'client-profile.js']), build('lang.js', ['lang.js']),
  ...pages.map(page => build(page,page==='page-overview.js'?['review.js',page]:[page]))])
  .then(async()=>{
    // Keep the loader source readable. Minify before embedding the binary
    // literals so that no string splitter can touch their payload.
    const source = fs.readFileSync(path.join(__dirname,'loader.js'),'utf8');
    const loader = await terser.minify(source, {
      ecma:2020, compress:{passes:2}, mangle:{toplevel:true,reserved:['decode','size','enSize']}
    });
    const embedded = '// SPDX-License-Identifier: GPL-3.0-or-later\n'+loader.code
      .replace('decode(DATA_B91,size)', 'decode(DATA_B91, size)')
      .replace('decode(DATA_EN,enSize)', 'decode(DATA_EN, enSize)')+'\n';
    const dest = path.join(__dirname,'loader.min.js');
    if(process.argv.includes('--check')){
      if(fs.readFileSync(dest,'utf8')!==embedded) throw Error('Stale loader');
    } else fs.writeFileSync(dest,embedded);
    const file=path.join(__dirname,'markup.json');
    const text=JSON.stringify(Object.fromEntries(['app.js', ...pages].map(name=>[fragments[name].key,fragments[name].list])))+'\n';
    if(process.argv.includes('--check')){
      if(fs.readFileSync(file,'utf8')!==text) throw Error('Stale static markup');
    } else fs.writeFileSync(file,text);
  })
  .catch(e => { console.error(e.message); process.exitCode = 1; });
