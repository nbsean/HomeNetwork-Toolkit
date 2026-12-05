'use strict';
// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal LuCI 2 runtime stub for QA only (never shipped). It provides just
// what the real view/homenet/console.js uses: E(), view.extend() and
// L.resource() (set by the host page with L.env). The view source is fetched
// unmodified and evaluated the way LuCI's class loader does (function body
// with the required classes as arguments).
(function () {
	function E(tag, attrs, kids) {
		var n = document.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) {
			var v = attrs[k];
			if (typeof v === 'function') n.addEventListener(k, v);
			else if (v != null) n.setAttribute(k, v);
		});
		[].concat(kids || []).forEach(function (c) { n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
		return n;
	}

	var view = { extend: function (o) { return o; } };
	window.E = E;

	fetch('/luci-static/resources/view/homenet/console.js').then(function (r) { return r.text(); }).then(function (src) {
		/* jshint evil:true */
		var v = (new Function('view', src))(view);
		return Promise.resolve(v.load()).then(function (d) { return v.render(d); });
	}).then(function (node) {
		var host = document.getElementById('view');
		while (host.firstChild) host.removeChild(host.firstChild);
		host.appendChild(node);
		host.setAttribute('data-ready', '1');
	});
}());
