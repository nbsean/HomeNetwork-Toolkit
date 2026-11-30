// Loads the shipped UI modules into a fresh HomeNet namespace per test file.
'use strict';
const path = require('node:path');

const DIR = path.join(__dirname, '..', '..', 'luci-app-homenet', 'htdocs', 'luci-static', 'resources', 'homenet');
const MOCK = path.join(__dirname, '..', '..', 'luci-app-homenet', 'dev', 'mock', 'hn-mock.js');

function load() {
	delete globalThis.HomeNet;
	delete globalThis.HN_DEV_TRANSPORT;
	for (const f of ['hn-core.js', 'hn-qr.js', 'hn-common.js', 'hn-orchestrate.js', 'hn-inbound.js', 'hn-nezha.js', 'hn-app.js']) {
		const p = path.join(DIR, f);
		delete require.cache[p];
		require(p);
	}
	return globalThis.HomeNet;
}

function loadMock() {
	delete require.cache[MOCK];
	return require(MOCK);
}

// Fake /ubus endpoint: handler(object, method, params, sid) returns
// { result: [...] } or { error: {...} }.
function fakeUbus(handler) {
	const log = [];
	const fetch = async (url, init) => {
		const msg = JSON.parse(init.body);
		const [sid, object, method, params] = msg.params;
		log.push({ url, sid, object, method, params, init });
		const out = await handler(object, method, params, sid);
		return { json: async () => Object.assign({ jsonrpc: '2.0', id: msg.id }, out) };
	};
	return { fetch, log };
}

function manualTimers() {
	const q = [];
	return {
		set: (f, ms) => { q.push({ f, ms }); return q.length; },
		clear: () => {},
		pending: q,
		async runNext() { const t = q.shift(); t.f(); await flush(); return t.ms; }
	};
}

async function flush() {
	for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}

module.exports = { load, loadMock, fakeUbus, manualTimers, flush, DIR, MOCK };
