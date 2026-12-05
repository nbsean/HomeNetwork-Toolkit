// SPDX-License-Identifier: GPL-3.0-or-later
// node --test: the LuCI 2 view view/homenet/console.js (v1.5.0 PR L) loaded
// the way LuCI's class loader does (function body with the view argument)
// against a fake DOM, a fake L.resource and a fake fetch. No dependencies.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createDocument } = require('./fake-dom.js');

const VIEW = path.join(__dirname, '..', '..', 'luci-app-homenet', 'htdocs', 'luci-static', 'resources', 'view', 'homenet', 'console.js');
const SRC = fs.readFileSync(VIEW, 'utf8');
const PAGE = '<!DOCTYPE html>\n<html><head>\n<link rel="stylesheet" href="app.css">\n</head><body><a class="nav-tab" href="#/routes">x</a>\n' +
  '<script src="qr.js"></script>\n<script src="app.js"></script>\n</body></html>\n';

function load(fetchImpl) {
	const doc = createDocument();
	const fetches = [];
	doc.querySelector = () => null;
	globalThis.document = doc;
	globalThis.window = { innerHeight: 900, pageYOffset: 0, addEventListener() {}, requestAnimationFrame(f) { f(); } };
	/* LuCI L.path(): parts not matching the segment pattern (e.g. with a trailing slash) are dropped */
	globalThis.L = { resource: (...ps) => { const u = ['/luci-static/resources']; ps.forEach((x) => { if (/^(?:[a-zA-Z0-9_.%,;-]+\/)*[a-zA-Z0-9_.%,;-]+$/.test(x)) u.push('/', x); }); if (u.length === 1) u.push('/'); return u.join(''); }, env: { sessionid: 'S'.repeat(32) } };
	globalThis.fetch = (u, init) => { fetches.push({ u, init }); return fetchImpl(u, init); };
	globalThis.E = function (tag, attrs, kids) {
		const n = doc.createElement(tag);
		n.style = {}; n.getBoundingClientRect = () => ({ top: 120 });
		Object.keys(attrs || {}).forEach((k) => { if (attrs[k] != null) n.setAttribute(k, attrs[k]); });
		[].concat(kids || []).forEach((c) => n.appendChild(typeof c === 'string' ? doc.createTextNode(c) : c));
		return n;
	};
	const view = { extend: (o) => o };
	const v = (new Function('view', SRC))(view);
	return { v, fetches };
}

async function render(fetchImpl) {
	const { v, fetches } = load(fetchImpl);
	const node = v.render(await v.load());
	return { node, fetches, byId: (id) => node.find((n) => n.getAttribute && n.getAttribute('id') === id)[0] || null };
}

test('homenet-web present: one srcdoc frame of the same-origin console, assets pointed at its directory', async () => {
	const r = await render(() => Promise.resolve({ ok: true, text: () => Promise.resolve(PAGE) }));
	assert.equal(r.fetches.length, 1);
	assert.equal(r.fetches[0].u, '/luci-static/resources/homenet-web/index.html');
	assert.equal(r.fetches[0].init.credentials, 'same-origin');
	const f = r.byId('hn-console');
	assert.ok(f);
	assert.equal(f.tagName, 'iframe');
	assert.equal(f.getAttribute('src'), null);
	assert.match(f.srcdoc, /href="\/luci-static\/resources\/homenet-web\/app\.css"/);
	assert.match(f.srcdoc, /src="\/luci-static\/resources\/homenet-web\/app\.js"/);
	assert.match(f.srcdoc, /href="#\/routes"/, 'route links untouched');
	assert.ok(!/<base/i.test(f.srcdoc));
	for (const n of r.node.all()) for (const v of Object.values(n.attrs || {})) assert.ok(!String(v).includes('SSSS'), v);
	assert.ok(!f.srcdoc.includes('SSSS'));
	assert.equal(f.style.height, '772px', 'frame fits between header and footer');
});

test('homenet-web absent (404, network error, not a page): install hint, no frame', async () => {
	for (const impl of [() => Promise.resolve({ ok: false, status: 404 }), () => Promise.reject(new Error('net')),
		() => Promise.resolve({ ok: true, text: () => Promise.resolve('not found') })]) {
		const r = await render(impl);
		assert.equal(r.byId('hn-console'), null);
		assert.ok(r.byId('hn-console-missing'));
		assert.match(r.node.textContent, /opkg install \.\/homenet-web_\*_all\.ipk/);
	}
});

test('no save / apply / reset buttons (the console has its own flow)', () => {
	const { v } = load(() => Promise.resolve({ ok: true }));
	assert.equal(v.handleSave, null);
	assert.equal(v.handleSaveApply, null);
	assert.equal(v.handleReset, null);
});