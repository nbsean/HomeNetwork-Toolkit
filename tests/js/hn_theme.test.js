'use strict';
// F10: HN.syncTheme follows the host background (no OS scheme, no data-theme
// guessing). Synthetic window: getComputedStyle reads a per-node bg field,
// requestAnimationFrame and MutationObserver are recorded and run by hand.
const test = require('node:test');
const assert = require('node:assert/strict');
const { load, manualTimers, flush } = require('./load.js');
const { createDocument } = require('./fake-dom.js');

const CLEAR = 'rgba(0, 0, 0, 0)';

function host(bodyBg, htmlBg, legacy) {
	const doc = createDocument();
	const html = doc.createElement('html');
	const body = doc.createElement('body');
	doc.documentElement = html;
	doc.body = body;
	html.appendChild(body);
	html.bg = htmlBg || CLEAR;
	body.bg = bodyBg || CLEAR;
	const frames = [];
	const observers = [];
	const mqListeners = [];
	const win = {
		reads: 0,
		getComputedStyle: (n) => { win.reads++; return { backgroundColor: n.bg || CLEAR }; },
		requestAnimationFrame: (f) => { frames.push(f); return frames.length; },
		matchMedia: (q) => {
			const off = (t, f) => { const i = mqListeners.findIndex((x) => x[0] === t && x[1] === f); if (i >= 0) mqListeners.splice(i, 1); };
			// legacy: Safari < 14 MediaQueryList with only addListener / removeListener.
			return legacy
				? { media: q, addListener: (f) => mqListeners.push(['legacy', f]), removeListener: (f) => off('legacy', f) }
				: { media: q, addEventListener: (t, f) => mqListeners.push([t, f]), removeEventListener: off };
		},
		MutationObserver: class {
			constructor(cb) { this.cb = cb; this.targets = []; this.live = true; observers.push(this); }
			observe(n, o) { this.targets.push([n, o]); }
			disconnect() { this.live = false; this.targets = []; }
		}
	};
	const mount = doc.createElement('div');
	body.appendChild(mount);
	const root = doc.createElement('div');
	root.className = 'hn-root';
	mount.appendChild(root);
	const flushFrames = () => { const n = frames.length; frames.splice(0).forEach((f) => f(1)); return n; };
	const mutate = () => observers.forEach((o) => o.live && o.cb([{ type: 'attributes' }]));
	const scheme = () => mqListeners.slice().forEach(([, f]) => f({ matches: true }));
	return { doc, html, body, mount, root, win, frames, observers, mqListeners, flushFrames, mutate, scheme };
}

const dark = (h) => h.root.className.split(' ').includes('hn-dark');

test('syncTheme: light hosts (#fff, rgb(241,244,245)) leave .hn-root light', () => {
	const HN = load();
	for (const bg of ['rgb(255, 255, 255)', 'rgb(241, 244, 245)']) {
		const h = host(bg);
		h.root.className = 'hn-root hn-dark';
		HN.syncTheme(h.root, h.win);
		assert.equal(dark(h), false, bg);
		assert.equal(h.root.className, 'hn-root', bg);
	}
});

test('syncTheme: dark hosts (#000, #111, #1e1e1e, Argon-like dark) add .hn-dark at once', () => {
	const HN = load();
	for (const bg of ['rgb(0, 0, 0)', 'rgb(17, 17, 17)', 'rgb(30, 30, 30)', 'rgb(39, 43, 49)']) {
		const h = host(bg);
		HN.syncTheme(h.root, h.win);
		assert.equal(dark(h), true, bg);
		assert.equal(h.root.className, 'hn-root hn-dark', bg);
	}
});

test('syncTheme: the nearest opaque ancestor decides; transparent layers are skipped', () => {
	const HN = load();
	// Dark body, light html: body is nearer.
	let h = host('rgb(0, 0, 0)', 'rgb(255, 255, 255)');
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), true);
	// Transparent body, dark html.
	h = host(CLEAR, 'rgb(17, 17, 17)');
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), true);
	// A light card between root and a dark body wins; alpha 0 in rgba() is transparent.
	h = host('rgb(0, 0, 0)');
	h.mount.bg = 'rgba(255, 255, 255, 0.9)';
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), false);
	h.mount.bg = 'rgba(255, 255, 255, 0)';
	h.flushFrames();
	h.mutate();
	h.flushFrames();
	assert.equal(dark(h), true);
	// The root's own background (dark --hn-bg) is never read.
	h = host('rgb(255, 255, 255)');
	h.root.bg = 'rgb(9, 9, 11)';
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), false);
});

test('syncTheme: every ancestor transparent falls back to light', () => {
	const HN = load();
	const h = host(CLEAR, CLEAR);
	h.root.className = 'hn-root hn-dark';
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), false);
	assert.ok(h.win.reads >= 3, 'mount, body and html were all read');
});

// Relative luminance threshold .35: grey 150 = .305 (dark), grey 160 = .352 (light).
test('syncTheme: threshold .35 separates mid greys', () => {
	const HN = load();
	const cases = [['rgb(128, 128, 128)', true], ['rgb(150, 150, 150)', true], ['rgb(160, 160, 160)', false], ['rgb(200, 200, 200)', false]];
	for (const [bg, want] of cases) {
		const h = host(bg);
		HN.syncTheme(h.root, h.win);
		assert.equal(dark(h), want, bg);
	}
});

test('syncTheme: html and body observed for class / data-theme / data-darkmode / data-argon-mode / style; scheme change listened', () => {
	const HN = load();
	const h = host('rgb(255, 255, 255)');
	HN.syncTheme(h.root, h.win);
	assert.equal(h.observers.length, 1);
	const t = h.observers[0].targets;
	assert.deepEqual(t.map((x) => x[0]), [h.html, h.body]);
	for (const [, o] of t) assert.deepEqual(o.attributeFilter, ['class', 'data-theme', 'data-darkmode', 'data-argon-mode', 'style']);
	assert.deepEqual(h.mqListeners.map((x) => x[0]), ['change']);
});

test('syncTheme: an Argon data-argon-mode flip recomputes on the next frame', () => {
	const HN = load();
	const h = host('rgb(241, 244, 245)');
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), false);
	// Argon sets html[data-argon-mode="dark"]; the observer filter must let that through.
	h.html.setAttribute('data-argon-mode', 'dark');
	h.body.bg = 'rgb(39, 43, 49)';
	for (const o of h.observers) if (o.live && o.targets.some(([, opt]) => opt.attributeFilter.includes('data-argon-mode'))) o.cb([{ type: 'attributes', attributeName: 'data-argon-mode' }]);
	assert.equal(h.flushFrames(), 1);
	assert.equal(dark(h), true);
});

test('syncTheme: matchMedia without addEventListener falls back to addListener / removeListener', () => {
	const HN = load();
	const h = host('rgb(255, 255, 255)', null, true);
	HN.syncTheme(h.root, h.win);
	assert.deepEqual(h.mqListeners.map((x) => x[0]), ['legacy']);
	h.body.bg = 'rgb(0, 0, 0)';
	h.scheme();
	assert.equal(h.flushFrames(), 1);
	assert.equal(dark(h), true);
	h.mount.removeChild(h.root);
	h.mutate();
	h.flushFrames();
	assert.deepEqual(h.mqListeners, [], 'removeListener detached the legacy listener');
	assert.equal(h.observers[0].live, false);
});

test('syncTheme: calling again on the same root replaces the previous observer and listener', () => {
	const HN = load();
	const h = host('rgb(255, 255, 255)');
	HN.syncTheme(h.root, h.win);
	HN.syncTheme(h.root, h.win);
	HN.syncTheme(h.root, h.win);
	assert.equal(h.observers.length, 3);
	assert.deepEqual(h.observers.map((o) => o.live), [false, false, true]);
	assert.equal(h.mqListeners.length, 1, 'one scheme listener');
	h.body.bg = 'rgb(0, 0, 0)';
	h.mutate();
	h.scheme();
	assert.equal(h.frames.length, 1, 'one frame for one live watcher');
	h.flushFrames();
	assert.equal(dark(h), true);
});

test('syncTheme: observer and scheme changes recompute on the next frame', () => {
	const HN = load();
	const h = host('rgb(255, 255, 255)');
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), false);
	// Host switches to dark: nothing until the frame runs.
	h.body.bg = 'rgb(0, 0, 0)';
	h.mutate();
	assert.equal(dark(h), false);
	assert.equal(h.flushFrames(), 1);
	assert.equal(dark(h), true);
	// And back to light through a prefers-color-scheme change.
	h.body.bg = 'rgb(241, 244, 245)';
	h.scheme();
	assert.equal(h.flushFrames(), 1);
	assert.equal(dark(h), false);
	assert.equal(h.root.className, 'hn-root');
});

test('syncTheme: bursts are throttled to one recompute per frame', () => {
	const HN = load();
	const h = host('rgb(255, 255, 255)');
	HN.syncTheme(h.root, h.win);
	const before = h.win.reads;
	for (let i = 0; i < 20; i++) h.mutate();
	h.scheme();
	assert.equal(h.frames.length, 1, 'one frame requested for the burst');
	assert.equal(h.win.reads, before, 'nothing read before the frame');
	h.body.bg = 'rgb(17, 17, 17)';
	h.flushFrames();
	assert.equal(dark(h), true);
	// The next change after the frame asks for a new frame.
	h.mutate();
	assert.equal(h.frames.length, 1);
});

test('syncTheme: removing the root disconnects the observer and the scheme listener', () => {
	const HN = load();
	const h = host('rgb(0, 0, 0)');
	HN.syncTheme(h.root, h.win);
	assert.equal(dark(h), true);
	h.mount.removeChild(h.root);
	h.body.bg = 'rgb(255, 255, 255)';
	h.mutate();
	h.flushFrames();
	assert.equal(h.observers[0].live, false);
	assert.deepEqual(h.observers[0].targets, []);
	assert.deepEqual(h.mqListeners, []);
	assert.equal(dark(h), true, 'a detached root is not recomputed');
	// No further frames are requested afterwards.
	h.mutate();
	h.scheme();
	assert.equal(h.frames.length, 0);
});

test('syncTheme: no window (non-browser document) is a no-op', () => {
	const HN = load();
	const doc = createDocument();
	const n = doc.createElement('div');
	n.className = 'hn-root';
	assert.doesNotThrow(() => HN.syncTheme(n));
	assert.equal(n.className, 'hn-root');
});

test('createApp calls syncTheme with the mounted .hn-root', async () => {
	const HN = load();
	const seen = [];
	const orig = HN.syncTheme;
	HN.syncTheme = (n) => { seen.push([n.className, n.parentNode && n.parentNode.className]); return orig(n); };
	const doc = createDocument();
	const mount = doc.createElement('div');
	mount.className = 'hn-mount';
	const api = HN.createApi({ call: async (object) => (object === 'session' ? { access: true } : 3) });
	const a = HN.createApp(mount, { api, page: 'overview', confirm: () => true, timers: manualTimers() });
	await a.ready;
	await flush();
	assert.deepEqual(seen, [['hn-root', 'hn-mount']]);
	assert.equal(mount.find((n) => n.className === 'hn-root').length, 1);
});
