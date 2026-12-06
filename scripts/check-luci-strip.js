#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Zero-dependency proof that the luci-app-homenet build-time strip
// (luci-app-homenet/strip.awk, run by build-ipk.sh) changed no code.
//
// Usage: node scripts/check-luci-strip.js <htdocs dir> <payload www dir>
//
// For every *.js / *.css under <payload www>/luci-static/resources it compares
// the shipped file with luci-app-homenet/htdocs/<same path>:
//   js : both sides are tokenized with comments and whitespace removed; the
//        token sequences must be identical, and so must the "line break before
//        this token" flag of every token (automatic semicolon insertion only
//        depends on whether a line terminator separates two tokens).
//   css: comments removed and whitespace runs collapsed, both sides identical.
// It also asserts that each shipped file is no larger than its source. Exit 1 on
// any difference. Syntax is checked separately (node --check).
'use strict';

const fs = require('fs');
const path = require('path');

const PUNCT = ['>>>=', '...', '===', '!==', '**=', '<<=', '>>=', '>>>', '&&=', '||=', '??=',
  '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=',
  '&=', '|=', '^=', '<<', '>>', '**'];
const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete',
  'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);

function tokenizeJs(src, name) {
  const out = [];
  let i = 0;
  let nl = false;
  const n = src.length;
  const push = (t, kind) => { out.push({ t, kind, nl }); nl = false; };
  const regexAllowed = () => {
    const p = out[out.length - 1];
    if (!p) return true;
    if (p.kind === 'word') return REGEX_AFTER_WORD.has(p.t);
    if (p.kind === 'punct') return !(p.t === ')' || p.t === ']' || p.t === '}');
    return false;
  };
  while (i < n) {
    const c = src[i];
    if (c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029') { nl = true; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      if (e < 0) throw new Error(`${name}: unterminated block comment`);
      if (/[\n\r\u2028\u2029]/.test(src.slice(i, e))) nl = true;
      i = e + 2;
      continue;
    }
    if (c === '\'' || c === '"') {
      let j = i + 1;
      while (j < n && src[j] !== c) {
        if (src[j] === '\\') j++;
        else if (src[j] === '\n') throw new Error(`${name}: newline inside a string literal`);
        j++;
      }
      push(src.slice(i, j + 1), 'str');
      i = j + 1;
      continue;
    }
    if (c === '`') throw new Error(`${name}: template literal outside a comment`);
    if (/[A-Za-z0-9_$\u0080-\uffff\\]/.test(c) || (c === '.' && /[0-9]/.test(src[i + 1] || ''))) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$.\u0080-\uffff\\]/.test(src[j])) {
        if (src[j] === '.' && !/^[0-9]/.test(src.slice(i, j))) break;
        j++;
      }
      push(src.slice(i, j), 'word');
      i = j;
      continue;
    }
    if (c === '/' && regexAllowed()) {
      let j = i + 1;
      let cls = false;
      while (j < n) {
        const d = src[j];
        if (d === '\\') { j += 2; continue; }
        if (d === '\n') throw new Error(`${name}: newline inside a regex literal`);
        if (d === '[') cls = true;
        else if (d === ']') cls = false;
        else if (d === '/' && !cls) break;
        j++;
      }
      j++;
      while (j < n && /[a-z]/.test(src[j])) j++;
      push(src.slice(i, j), 'regex');
      i = j;
      continue;
    }
    const op = PUNCT.find((p) => src.startsWith(p, i)) || c;
    push(op, 'punct');
    i += op.length;
  }
  return out;
}

function normCss(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\s+/g, ' ').trim();
}

function walk(dir) {
  const res = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) res.push(...walk(p));
    else if (/\.(js|css)$/.test(e.name)) res.push(p);
  }
  return res.sort();
}

// v2.1.1: `--pair <source.js> <shipped.js>` compares one file the same way
// (homenet-web strip-www.awk, which also compacts code lines).
function pair(a, b) {
  const sa = JSON.stringify(tokenizeJs(fs.readFileSync(a, 'utf8'), 'src').map((x) => [x.t, x.nl]));
  const sb = JSON.stringify(tokenizeJs(fs.readFileSync(b, 'utf8'), 'out').map((x) => [x.t, x.nl]));
  if (sa !== sb) {
    const ta = JSON.parse(sa), tb = JSON.parse(sb);
    let k = 0;
    while (k < ta.length && k < tb.length && JSON.stringify(ta[k]) === JSON.stringify(tb[k])) k++;
    console.error(`FAIL ${path.basename(a)}: token ${k} differs: src=${JSON.stringify(ta[k])} out=${JSON.stringify(tb[k])}`);
    process.exit(1);
  }
  console.log(`TOKENS_EQUAL ${path.basename(a)} ${JSON.parse(sa).length} tokens`);
}

function main() {
  if (process.argv[2] === '--pair') { pair(process.argv[3], process.argv[4]); return; }
  const [htdocs, www] = process.argv.slice(2);
  if (!htdocs || !www) {
    console.error('usage: check-luci-strip.js <htdocs dir> <payload www dir>');
    process.exit(2);
  }
  const files = walk(path.join(www, 'luci-static', 'resources'));
  if (files.length === 0) { console.error('FAIL: no js/css in payload'); process.exit(1); }
  let fail = 0;
  let srcTotal = 0;
  let outTotal = 0;
  for (const shipped of files) {
    const rel = path.relative(www, shipped).split(path.sep).join('/');
    const source = path.join(htdocs, rel);
    const a = fs.readFileSync(source, 'utf8');
    const b = fs.readFileSync(shipped, 'utf8');
    srcTotal += Buffer.byteLength(a);
    outTotal += Buffer.byteLength(b);
    let verdict;
    try {
      if (rel.endsWith('.js')) {
        const ta = tokenizeJs(a, 'src ' + rel);
        const tb = tokenizeJs(b, 'out ' + rel);
        const sa = JSON.stringify(ta.map((x) => [x.t, x.nl]));
        const sb = JSON.stringify(tb.map((x) => [x.t, x.nl]));
        if (sa !== sb) {
          let k = 0;
          while (k < ta.length && k < tb.length && ta[k].t === tb[k].t && ta[k].nl === tb[k].nl) k++;
          throw new Error(`token ${k} differs: src=${JSON.stringify(ta[k])} out=${JSON.stringify(tb[k])}`);
        }
        verdict = `TOKENS_EQUAL ${ta.length} tokens`;
      } else {
        if (normCss(a) !== normCss(b)) throw new Error('css differs after comment/whitespace normalisation');
        verdict = 'CSS_EQUAL';
      }
      if (Buffer.byteLength(b) > Buffer.byteLength(a)) throw new Error('shipped file larger than its source');
    } catch (e) {
      fail = 1;
      verdict = 'FAIL ' + e.message;
    }
    console.log(`${rel}  ${Buffer.byteLength(a)} -> ${Buffer.byteLength(b)} B  ${verdict}`);
  }
  console.log(`STRIP_TOTAL ${files.length} files ${srcTotal} -> ${outTotal} B (-${srcTotal - outTotal})`);
  if (fail) { console.error('FAIL: stripped payload is not equivalent to htdocs'); process.exit(1); }
  console.log('STRIP_EQUIVALENT');
}

main();
