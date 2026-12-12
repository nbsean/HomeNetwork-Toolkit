// SPDX-License-Identifier: GPL-3.0-or-later
// Rebuild the browser-only exchange helpers. No runtime dependencies.
const fs = require('node:fs');
const path = require('node:path');
const terser = require('terser');
if (require('terser/package.json').version !== '5.44.1') throw Error('Use terser 5.44.1');
async function build(name, inputs) {
  const sources = inputs.map(f => fs.readFileSync(path.join(__dirname, f), 'utf8'));
  const result = await terser.minify(sources.join('\n'), {compress: {passes: 2}, mangle: true,
    format: {comments: false, max_line_len: 480, wrap_func_args: true}});
  const text = '/* SPDX-License-Identifier: GPL-3.0-or-later */\n' + result.code + '\n';
  const file = path.join(__dirname, '..', 'www', name);
  if (process.argv.includes('--check')) {
    if (fs.readFileSync(file, 'utf8') !== text) throw Error('Stale offline helpers');
  } else fs.writeFileSync(file, text);
}
const pages = ['overview', 'routes', 'maintenance', 'inbound', 'vps'].map(id => 'page-' + id + '.js');
Promise.all([build('app.js',['app.js']), build('qr.js', ['qr.js', 'wireguard.js', 'client-profile.js']), build('lang.js', ['lang.js']),
  ...pages.map(page => build(page, [page]))])
  .catch(e => { console.error(e.message); process.exitCode = 1; });
