// SPDX-License-Identifier: GPL-3.0-or-later
// node scripts/service-families.cjs path/to/geosite.dat [--stdout|--write]
// Compare selected public domains locally without changing ownership:
// node scripts/service-families.cjs old.dat --domain-diff catalog.txt new.dat [--out delta.json] telegram openai
// MetaCubeX/meta-rules-dat release/geosite.dat (protobuf GeoSiteList).
// The release input is pinned in scripts/service-families.lock.json.
// Domain MRS contains full names and suffixes. Never transfer ownership
// based on a shared CDN, keyword, or regular expression alone.
const fs = require('node:fs');
const crypto = require('node:crypto');
function source(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > 16 * 1024 * 1024) throw Error('invalid catalog size');
  return fs.readFileSync(file);
}
const b = source(process.argv[2]);
function fields(b, cb) {
  let i = 0;
  function n() {
    let x = 0,
      p = 1;
    while (i < b.length) {
      const c = b[i++];
      x += p * (c & 127);
      if (c < 128 && Number.isSafeInteger(x)) return x;
      p *= 128;
    }
    throw Error('bad varint');
  }
  while (i < b.length) {
    const k = n(),
      t = k & 7;
    if (t === 0) cb(k >> 3, n());
    else if (t === 2) {
      const size = n();
      if (size > b.length - i) throw Error('truncated');
      cb(k >> 3, b.subarray(i, i + size));
      i += size;
    } else throw Error('unsupported wire type ' + t);
  }
}
const catalog = fs.readFileSync(process.argv[4] || 'internal/intent/service_names.txt', 'utf8').trim().split(/\s+/);
const names = new Set(catalog);
if (names.size !== catalog.length || catalog.some(id => !/^[a-z0-9][a-z0-9_!.-]*$/.test(id)))
  throw Error('invalid or duplicate service name');
function parseCatalog(b) {
  const services = new Map();
  let ads;
  fields(b, (_, v) => {
    let key;
    const domains = new Set();
    fields(v, (f, v) => {
      if (f === 1) key = v.toString().toLowerCase();
      if (f !== 2) return;
      let t = 0,
        x;
      fields(v, (f, w) => {
        if (f === 1) t = w;
        if (f === 2) x = w.toString();
      });
      if (t === 2 || t === 3) {
        if (!x) throw Error('missing domain');
        domains.add((t === 2 ? '.' : '=') + x);
      }
    });
    if (key === 'category-ads-all') ads = domains;
    if (names.has(key) && domains.size) {
      if (services.has(key)) throw Error('duplicate service in source');
      services.set(key, domains);
    }
  });
  if (services.size !== names.size) throw Error('incomplete service catalog');
  return { services, ads };
}
const { services, ads } = parseCatalog(b);
// Offline comparison of two public GeoSite snapshots. Only selected services
// and bounded examples are exported. Never change the ownership tables here.
if (process.argv[3] === '--domain-diff') {
  const file = process.argv[6] === '--out' ? process.argv[7] : null;
  const ids = process.argv.slice(file ? 8 : 6).sort();
  if (!ids.length || ids.length > 32 || ids.some(id => !names.has(id) || id.length > 96) ||
      ids.length !== new Set(ids).size)
    throw Error('choose 1 to 32 distinct catalog services');
  const next = source(process.argv[5]);
  const other = parseCatalog(next).services;
  function diff(a, b) {
    let count = 0;
    const examples = [];
    for (const item of a) {
      if (b.has(item)) continue;
      count++;
      if (examples.length < 10 && /^[.=][a-z0-9_.-]{1,253}$/i.test(item)) examples.push(item);
    }
    return { count, examples };
  }
  const digest = data => crypto.createHash('sha256').update(data).digest('hex');
  const changes = ids.map(id => ({
    id, added: diff(other.get(id), services.get(id)), removed: diff(services.get(id), other.get(id)),
  }));
  const report = JSON.stringify({ version: 2, before: digest(b), after: digest(next), changes }) + '\n';
  if (!file) process.stdout.write(report);
  else {
    // Only replace a previous domain report. A bad input must never clobber
    // an unrelated JSON file, the catalog, or the last reviewed output.
    if (!/\.json$/i.test(file)) throw Error('expected a .json report');
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (stat) {
      if (!stat.isFile() || stat.nlink !== 1 || stat.size > 262144) throw Error('invalid report path');
      const old = fs.readFileSync(file, 'utf8');
      if (old === report) return;
      const prior = JSON.parse(old);
      if (prior.version !== 2 || !Array.isArray(prior.changes)) throw Error('not a domain report');
    }
    fs.writeFileSync(file, report, { flag: stat ? 'w' : 'wx' });
  }
  return;
}
function covers(domains, x) {
  if (domains.has(x)) return true;
  for (
    let y = x.slice(1);
    y;
    y = y.includes('.') ? y.slice(y.indexOf('.') + 1) : ''
  )
    if (domains.has('.' + y)) return true;
  return false;
}
const parents = new Map();
for (const [p, d] of services) {
  const children = [];
  for (const [c, s] of services) {
    if (s.size < d.size && [...s].every((x) => covers(d, x))) children.push(c);
  }
  if (children.length) parents.set(p, children.sort());
}
const keys = [...parents.keys()].sort();
function rank(k) {
  return parents.has(k) ? 1 + Math.max(...parents.get(k).map(rank)) : 0;
}
if (keys.some((k) => rank(k) > 2))
  throw Error('new hierarchy depth; review compiler precedence');
const rows = keys.map((k) => [k, ...parents.get(k)].join(' ')).join('\n');
// Keep an exception if removing it could expose a different intermediate rule.
if (!ads?.size) throw Error('missing ad domains');
const domestic = new Set(
  [
    ...fs
      .readFileSync('internal/compiler/tables.go', 'utf8')
      .matchAll(/segDomesticApps, 0, "DOMAIN(-SUFFIX)?,([^,]+),DIRECT"/g),
  ].map((m) => (m[1] ? '.' : '=') + m[2]),
);
if (!domestic.size) throw Error('missing domestic rules');
const children = new Set([...parents.values()].flat());
const overlaps = new Map();
const exact = new Map(),
  suffix = new Map();
function index(map, key, id) {
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(id);
}
for (const [id, domains] of [
  ...services,
  ['@ads', ads],
  ['@domestic', domestic],
]) {
  for (const value of domains) {
    index(exact, value.slice(1), id);
    if (value[0] === '.') index(suffix, value.slice(1), id);
  }
}
function link(a, b) {
  if (a !== b && children.has(a)) index(overlaps, a, b);
}
for (const [host, ids] of exact) {
  for (
    let h = host;
    h;
    h = h.includes('.') ? h.slice(h.indexOf('.') + 1) : ''
  ) {
    const matches = h === host ? ids : suffix.get(h);
    if (matches)
      for (const x of ids)
        for (const y of matches) {
          link(x, y);
          link(y, x);
        }
  }
}
// Parent-child intersections are already represented by the coverage rows.
const blocks = [];
for (const id of [...children].sort()) {
  const partial = [...(overlaps.get(id) || [])].filter(
    (key) => !parents.get(key)?.includes(id) && !parents.get(id)?.includes(key),
  );
  if (partial.length) blocks.push(['!' + id, ...partial.sort()].join(' '));
}
const output = rows + '\n' + blocks.join('\n') + '\n';
const path = 'internal/intent/service_families.txt';
if (process.argv[3] === '--stdout') process.stdout.write(output);
else if (!fs.existsSync(path) || fs.readFileSync(path, 'utf8') !== output) {
  if (process.argv[3] !== '--write') throw Error('out of date: ' + path);
  fs.writeFileSync(path, output);
}
console.error(
  services.size,
  'services',
  keys.length,
  'parents',
  crypto.createHash('sha256').update(b).digest('hex'),
);
