// Minimal DOM stand-in for node --test (no dependencies).
'use strict';

class Node {
	constructor(doc, tag) {
		this.ownerDocument = doc;
		this.tagName = tag;
		this.childNodes = [];
		this.parentNode = null;
		this.attrs = {};
		this.listeners = {};
		this.className = '';
		this.hidden = false;
		this.disabled = false;
		this.value = '';
		this._text = '';
	}
	get firstChild() { return this.childNodes[0] || null; }
	get parentElement() { return this.parentNode; }
	get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return n === this.ownerDocument.documentElement; }
	get classList() {
		const list = () => this.className.split(/\s+/).filter(Boolean);
		return {
			contains: (c) => list().includes(c),
			toggle: (c, on) => { const l = list().filter((x) => x !== c); if (on) l.push(c); this.className = l.join(' '); return !!on; }
		};
	}
	appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.childNodes.push(c); return c; }
	insertBefore(c, ref) {
		if (!ref) return this.appendChild(c);
		if (c.parentNode) c.parentNode.removeChild(c);
		c.parentNode = this;
		this.childNodes.splice(this.childNodes.indexOf(ref), 0, c);
		return c;
	}
	removeChild(c) { this.childNodes.splice(this.childNodes.indexOf(c), 1); c.parentNode = null; return c; }
	setAttribute(k, v) { if (k === 'hidden') this.hidden = true; else if (k === 'value') this.value = v; else this.attrs[k] = String(v); }
	getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
	removeAttribute(k) { delete this.attrs[k]; }
	addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
	dispatch(t, extra) { const ev = Object.assign({ preventDefault() {}, target: this }, extra); return (this.listeners[t] || []).map((f) => f(ev)); }
	click() { return this.dispatch('click')[0]; }
	get textContent() { return this.tagName === '#text' ? this._text : this._text + this.childNodes.map((c) => c.textContent).join(''); }
	set textContent(v) { this.childNodes = []; this._text = String(v); }
	all() { return [this].concat(...this.childNodes.map((c) => c.all())); }
	find(pred) { return this.all().filter(pred); }
}

function createDocument() {
	const listeners = {};
	const doc = {
		listeners,
		addEventListener: (t, f) => { (listeners[t] = listeners[t] || []).push(f); },
		removeEventListener: (t, f) => { listeners[t] = (listeners[t] || []).filter((g) => g !== f); },
		key: (k) => (listeners.keydown || []).slice().forEach((f) => f({ key: k })),
		createElement: (t) => new Node(doc, t),
		createElementNS: (_ns, t) => new Node(doc, t),
		createTextNode: (s) => { const n = new Node(doc, '#text'); n._text = String(s); return n; }
	};
	return doc;
}

module.exports = { createDocument };
