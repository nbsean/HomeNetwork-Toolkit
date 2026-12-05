// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal validator for the JSON Schema subset used in contracts/ (test-only,
// no npm dependency; the backend repository runs a Go twin, see
// contracts/README.md).
// Keywords: type / const / enum / required / properties /
// additionalProperties / items / $ref (local or sibling file), plus the
// annotations listed in KEYS. Any other keyword is an error, so a schema can
// never claim more than this validator checks.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const KEYS = new Set(['$schema', '$id', '$comment', '$defs', 'title', 'description', 'x-contract-version',
  'type', 'const', 'enum', 'required', 'properties', 'additionalProperties', 'items', '$ref']);

function jsonType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  if (typeof v === 'object') return 'object';
  return typeof v; // string, boolean
}

function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }

function load(dir) {
  const set = {};
  for (const f of fs.readdirSync(dir)) if (f.endsWith('.json')) set[f] = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  return set;
}

function resolve(set, cur, ref) {
  const [file, frag = ''] = ref.split('#');
  const name = file || cur;
  let node = set[name];
  if (!node) throw new Error('$ref ' + ref + ': no such contract file');
  for (const part of frag.split('/').filter(Boolean)) {
    node = node[part];
    if (!node || typeof node !== 'object') throw new Error('$ref ' + ref + ': missing ' + part);
  }
  return [name, node];
}

// validate -> '' when valid, else the first violation as "path: reason".
function validate(set, file, sch, v, at) {
  for (const k of Object.keys(sch)) if (!KEYS.has(k)) return at + ': unsupported schema keyword ' + k + ' in ' + file;
  if (typeof sch.$ref === 'string') {
    const [f, target] = resolve(set, file, sch.$ref);
    const m = validate(set, f, target, v, at);
    if (m) return m;
  }
  if (sch.type !== undefined) {
    const want = [].concat(sch.type), got = jsonType(v);
    if (!want.some((t) => t === got || (t === 'number' && got === 'integer'))) return at + ': type ' + got + ', want ' + want.join('|');
  }
  if ('const' in sch && !same(sch.const, v)) return at + ': want const ' + JSON.stringify(sch.const);
  if (Array.isArray(sch.enum) && !sch.enum.some((x) => same(x, v))) return at + ': ' + JSON.stringify(v) + ' not in enum';
  if (jsonType(v) === 'object') {
    for (const r of sch.required || []) if (!(r in v)) return at + ': missing required ' + r;
    const props = sch.properties || {};
    for (const k of Object.keys(v).sort()) {
      if (props[k]) {
        const m = validate(set, file, props[k], v[k], at + '.' + k);
        if (m) return m;
      } else if (sch.additionalProperties === false) {
        return at + ': unexpected key ' + k;
      } else if (sch.additionalProperties && typeof sch.additionalProperties === 'object') {
        const m = validate(set, file, sch.additionalProperties, v[k], at + '.' + k);
        if (m) return m;
      }
    }
  }
  if (Array.isArray(v) && sch.items) {
    for (let i = 0; i < v.length; i++) {
      const m = validate(set, file, sch.items, v[i], at + '[' + i + ']');
      if (m) return m;
    }
  }
  return '';
}

function contracts(dir) {
  const set = load(dir);
  return {
    set,
    check(file, v) {
      if (!set[file]) throw new Error('unknown contract ' + file);
      return validate(set, file, set[file], v, '$');
    },
    // validate v against a schema node resolved inside file (e.g. {$ref: '#/$defs/x'})
    checkNode(file, node, v) {
      if (!set[file]) throw new Error('unknown contract ' + file);
      return validate(set, file, node, v, '$');
    },
    // the declared property schema at a dotted path ("runtime.state",
    // "findings[].code"), following $ref; null when undeclared.
    declared(file, dotted) {
      let [f, node] = [file, set[file]];
      for (const raw of dotted.split('.')) {
        const arr = raw.endsWith('[]');
        const key = arr ? raw.slice(0, -2) : raw;
        while (node && node.$ref) [f, node] = resolve(set, f, node.$ref);
        node = node && node.properties && node.properties[key];
        if (!node) return null;
        if (arr) {
          while (node.$ref) [f, node] = resolve(set, f, node.$ref);
          node = node.items;
          if (!node) return null;
        }
      }
      return node;
    }
  };
}

module.exports = { contracts, validate, jsonType };
