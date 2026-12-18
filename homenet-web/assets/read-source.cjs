// SPDX-License-Identifier: GPL-3.0-or-later
// Expand editor sections within the original closure in both builds and QA.
// Only named, local source files can be included. Nothing loads at runtime.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, name), 'utf8').replace(/\r\n/g, '\n');
module.exports = function source(name) {
  const text = read(name);
  if (name !== 'page-routes.js') return text;
  const pending = new Set(fs.readdirSync(path.join(__dirname, 'routes')).filter(f => f.endsWith('.js')));
  const expanded = text.replace(/^  \/\/ @include routes\/([a-z-]+\.js)\n/gm, (_, file) => {
    if (!pending.delete(file)) throw Error('Missing or duplicate route section: '+file);
    const part = read('routes/'+file);
    const header = '/* SPDX-License-Identifier: GPL-3.0-or-later */\n';
    if (!part.startsWith(header) || !part.endsWith('\n')) throw Error('Invalid route section: '+file);
    return part.slice(header.length);
  });
  if (pending.size || expanded.includes('// @include ')) throw Error('Check the route section list: '+[...pending]);
  return expanded;
};
