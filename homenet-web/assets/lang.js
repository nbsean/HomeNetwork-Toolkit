// SPDX-License-Identifier: GPL-3.0-or-later
/* homenet-web zh / en (v1.4 B5). Zero dependencies, no storage.
   The Chinese copy in app.js / api.js / index.html stays the source text.
   In English mode a MutationObserver rewrites rendered text nodes and the
   placeholder / aria-label / title attributes: the text is cut into
   segments at Chinese clause punctuation, and a segment is replaced only
   when it equals a dictionary key exactly (a number at either edge is kept).
   User data (labels, hosts, IDs) therefore never matches and stays as is.
   Subtrees marked translate="no", .mono, pre, code, textarea and inputs are
   never touched. tests/lang.test.js keeps EN equal to the set of Chinese
   segments in the sources (a new hard-coded string fails the build). */
(function (g) {
  'use strict';
  const CJK = /[\u3400-\u9fff]/;
  /* clause delimiters -> English punctuation */
  /* v2.1.1: ' ⟶ ' marks a rule / rule set target: a neutral delimiter, each side translates on its own
     (menu paths such as 「网络 → 防火墙」 keep the plain arrow and translate as one sentence) */
  const DELIM = /(\s·\s|\s⟶\s|：|；|。|，|（|）)/;
  const DELIM_ONLY = /^(\s·\s|\s⟶\s|：|；|。|，|（|）)$/;
  const DELIM_EN = { '：': ': ', '；': '; ', '。': '. ', '，': ', ', '（': ' (', '）': ')' };
  const NUM_HEAD = /^([0-9][0-9.,\-–/]*\s*)(.+)$/;
  const NUM_TAIL = /^(.+?)(\s+[0-9][0-9.,\-–/]*)$/;

  /* segments(text) -> [{t, d}] where d marks a delimiter */
  function segments(text) {
    return String(text).split(DELIM).filter(x => x !== '').map(x => ({ t: x, d: DELIM_ONLY.test(x) }));
  }
  /* the dictionary keys a piece of source text produces (used by the guard test) */
  function keysOf(text) {
    const out = [];
    segments(text).forEach(s => {
      if (s.d) return;
      let k = s.t.trim();
      let m = k.match(NUM_HEAD); if (m && CJK.test(m[2])) k = m[2].trim();
      m = k.match(NUM_TAIL); if (m && CJK.test(m[1])) k = m[1].trim();
      if (CJK.test(k)) out.push(k);
    });
    return out;
  }

  let EN = {};
  let lang = 'zh';
  const orig = new Map(); // node -> original text, [el, attr] key string -> original value

  const has = (k) => Object.prototype.hasOwnProperty.call(EN, k);
  const ASCII = /^[\x00-\x7f\u2013\u2014]*$/; // v1.5.0: "—" / "–" placeholders count as neutral edge tokens
  /* exact segment; else an ASCII run (numbers, names, units) at either edge
     around an exact key; else every Chinese word of a whitespace-separated
     run is an exact key and every other word a number ("已运行 1 天 2 小时").
     Otherwise null (unchanged): user labels such as "QA 节点 1" stay as typed. */
  function word(k) {
    // A translation can also be requested directly, before a language switch.
    if (typeof EN === 'function') EN = EN();
    if (has(k)) return EN[k];
    const sp = [];
    for (let i = 0; i < k.length; i++) if (k[i] === ' ') sp.push(i);
    for (const i of sp) {
      const a = k.slice(0, i), b = k.slice(i + 1);
      if (ASCII.test(a) && has(b)) return a + ' ' + EN[b];
      if (ASCII.test(b) && has(a)) return EN[a] + ' ' + b;
    }
    const toks = k.split(/(\s+)/);
    if (toks.length > 1 && toks.every(t => /^\s*$/.test(t) || /^[0-9][0-9.,]*$/.test(t) || has(t))) return toks.map(t => (has(t) ? EN[t] : t)).join('');
    return null;
  }
  /* English punctuation and casing after segment replacement */
  function polish(s) {
    return s.replace(/、/g, ', ').replace(/\s{2,}/g, ' ').replace(/ ([,.;)])/g, '$1').replace(/ :(?!:)/g, ':')
      .replace(/「|」/g, '"')
      .replace(/; ([A-Z])([a-z])/g, (m, a, b) => '; ' + a.toLowerCase() + b)
      .replace(/^([a-z])(?=[a-z]* [a-z])/, (m, c) => c.toUpperCase()); // a node that starts a sentence (no leading space)
  }
  function tr(text) {
    if (!CJK.test(text)) return lang === 'en' && /\S、\S/.test(text) ? text.replace(/、/g, ', ') : text;
    let changed = false;
    const out = segments(text).map(s => {
      if (s.d) { const e = DELIM_EN[s.t.trim()]; return e !== undefined ? e : s.t; }
      const lead = s.t.match(/^\s*/)[0], tail = s.t.match(/\s*$/)[0], core = s.t.trim();
      if (!CJK.test(core)) return s.t;
      const w = word(core);
      if (w === null) return s.t;
      changed = true;
      return lead + w + tail;
    }).join('');
    if (!changed) return text;
    return polish(out);
  }

  const SKIP = 'script,style,textarea,input,pre,code,.mono,[translate="no"]';
  const ATTRS = ['placeholder', 'aria-label', 'title'];
  function skipped(el) { return !el || (el.closest && el.closest(SKIP)); }
  function doText(n) {
    if (skipped(n.parentElement)) return;
    const v = n.nodeValue;
    if (!CJK.test(v)) return;
    const t = tr(v);
    if (t !== v) { if (!orig.has(n)) orig.set(n, v); n.nodeValue = t; }
  }
  /* placeholder / aria-label / title are UI text even on inputs; values are never touched */
  function doAttrs(el) {
    if (el.nodeType !== 1 || (el.closest && el.closest('[translate="no"],script,style'))) return;
    ATTRS.forEach(a => {
      const v = el.getAttribute && el.getAttribute(a);
      if (!v || !CJK.test(v)) return;
      const t = tr(v);
      if (t !== v) { const key = el; if (!orig.has(key)) orig.set(key, {}); const o = orig.get(key); if (typeof o === 'object' && !(a in o)) o[a] = v; el.setAttribute(a, t); }
    });
  }
  function walk(root) {
    if (lang !== 'en' || !root) return;
    if (root.nodeType === 3) { doText(root); return; }
    if (root.nodeType !== 1 && root.nodeType !== 9) return;
    if (root.nodeType === 1) doAttrs(root);
    const d = root.ownerDocument || root;
    const it = d.createTreeWalker(root, 5 /* ELEMENT | TEXT */);
    let n;
    while ((n = it.nextNode())) { if (n.nodeType === 3) doText(n); else doAttrs(n); }
  }

  let obs = null;
  function setLang(l, doc) {
    doc = doc || g.document;
    lang = l === 'en' ? 'en' : 'zh';
    doc.documentElement.setAttribute('lang', lang === 'en' ? 'en' : 'zh-CN');
    if (lang === 'en') {
      walk(doc.body);
      if (CJK.test(doc.title)) { const t = tr(doc.title); if (t !== doc.title) { orig.set('title', doc.title); doc.title = t; } }
      if (!obs && typeof MutationObserver === 'function') {
        obs = new MutationObserver(ms => ms.forEach(m => {
          if (m.type === 'characterData') doText(m.target);
          else if (m.type === 'attributes') doAttrs(m.target);
          else m.addedNodes.forEach(walk);
        }));
        obs.observe(doc.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
      }
    } else {
      if (obs) { obs.disconnect(); obs = null; }
      orig.forEach((v, k) => {
        if (k === 'title') doc.title = v;
        else if (k.nodeType === 3) { if (k.isConnected) k.nodeValue = v; }
        else if (k.isConnected) Object.keys(v).forEach(a => k.setAttribute(a, v[a]));
      });
      orig.clear();
    }
    return lang;
  }

  g.HomeNetI18n = { segments, keysOf, tr, setLang, lang: () => lang, setDict: (d) => { EN = d; }, deferDict: (load) => { EN = load; } };
})(typeof window !== 'undefined' ? window : globalThis);
