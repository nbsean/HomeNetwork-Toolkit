// SPDX-License-Identifier: GPL-3.0-or-later
// Derives the translatable Chinese segments from the shipped console sources
// (shared by tests/lang.test.js and the dictionary maintenance workflow).
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const P = require('./paths.js');

const CJK = /[\u3400-\u9fff]/;

function loadLang() {
  const ctx = { TextDecoder, console };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(P.WWW, 'lang.js'), 'utf8'), ctx, { filename: 'lang.js' });
  vm.runInContext(fs.readFileSync(path.join(P.WWW, 'lang-en.js'), 'utf8'), ctx, { filename: 'lang-en.js' });
  return ctx;
}

/* Chinese text pieces of a JS / HTML source: string literals (tags and
   HTML entities removed) and HTML text / attribute values. Comments are
   skipped. */
function pieces(src, kind) {
  const out = [];
  if (kind === 'html') {
    const body = src.replace(/<!--[\s\S]*?-->/g, '').replace(/<option value="zh">中文<\/option>/, ''); // the language name itself is never translated
    for (const m of body.matchAll(/>([^<]+)</g)) if (CJK.test(m[1])) out.push(m[1]);
    for (const m of body.matchAll(/\s(?:aria-label|title|placeholder)="([^"]*)"/g)) if (CJK.test(m[1])) out.push(m[1]);
    return out;
  }
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  for (const m of code.matchAll(/'((?:[^'\\\n]|\\.)*)'/g)) {
    if (!CJK.test(m[1])) continue;
    let s = m[1].replace(/\\'/g, "'").replace(/&nbsp;/g, ' ');
    // 1. UI attribute values (also when the literal holds only part of the tag)
    for (const a of s.matchAll(/(?:aria-label|title|placeholder)="([^"]*)"/g)) if (CJK.test(a[1])) out.push(a[1]);
    s = s.replace(/(?:aria-label|title|placeholder)="[^"]*"/g, ' ');
    // 2. text between tags; a literal that starts inside an open tag (`" id="x">text`) keeps only what follows `>`
    s = s.replace(/^[^<>]*"[^<>]*>/, '');
    for (const part of s.split(/<[^>]*>|<[^>]*$|^[^<]*>/)) if (CJK.test(part)) out.push(part);
  }
  return out;
}

function sourceKeys() {
  const ctx = loadLang();
  const keys = new Set();
  const messages = JSON.parse(fs.readFileSync(path.join(P.PKG, 'assets', 'messages.json'), 'utf8'));
  for (const table of Object.values(messages)) {
    for (const value of Object.values(table)) {
      for (const k of ctx.HomeNetI18n.keysOf(value)) keys.add(k);
    }
  }
  // Dynamic diagnostics come from the transaction engine rather than a UI template.
  for (const label of ['订阅缓存备份未确认','订阅缓存恢复未确认','存储空间不足','读写或校验失败','目标已变化','无法创建硬链接','更换链接的订阅未确认有可用节点']) keys.add(label);
  const files = [['review.js', 'js'], ['app.js', 'js'], ['page-overview.js', 'js'], ['page-routes.js', 'js'], ['page-inbound.js', 'js'], ['page-vps.js', 'js'], ['page-maintenance.js', 'js'], ['api.js', 'js'], ['index.html', 'html']];
  for (const [f, kind] of files) {
    const content = kind === 'js' ? require('../assets/read-source.cjs')(f) : fs.readFileSync(path.join(P.WWW, f), 'utf8');
    for (const p of pieces(content, kind)) {
      for (const k of ctx.HomeNetI18n.keysOf(p)) keys.add(k);
    }
  }
  return { keys, ctx };
}

module.exports = { sourceKeys, loadLang, pieces, CJK };
