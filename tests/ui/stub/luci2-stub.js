'use strict';
// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal LuCI 2 runtime stub for QA only (never shipped). It provides just
// what the real view/homenet/overview.js uses: E(), view.extend() and
// rpc.declare() over /ubus with LuCI's params / expect / reject semantics (a
// non-zero ubus status resolves to the expect default, or rejects with LuCI's
// 'failed with ubus code N' message when reject: true; a JSON-RPC error
// rejects). The
// view source is fetched unmodified and evaluated the way LuCI's class loader
// does (function body with the required classes as arguments). The LuCI 2
// session normally comes from the LuCI login; this stub logs in once with the
// QA fixture account.
(function () {
	var sid = null;
	var seq = 0;

	function post(params) {
		return fetch('/ubus', {
			method: 'POST', headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ jsonrpc: '2.0', id: ++seq, method: 'call', params: params })
		}).then(function (r) { return r.json(); });
	}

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

	// LuCI rpc getStatusText (the subset the card can meet)
	var STATUS = { 4: 'Resource not found', 6: 'Permission denied', 7: 'Request timeout' };

	function sameType(a, b) {
		return Object.prototype.toString.call(a) === Object.prototype.toString.call(b);
	}

	var rpc = {
		declare: function (d) {
			return function () {
				var args = arguments, p = {};
				(d.params || []).forEach(function (k, i) { if (args[i] !== undefined) p[k] = args[i]; });
				return post([ sid, d.object, d.method, p ]).then(function (msg) {
					if (msg.error)
						throw new Error('RPC call to ' + d.object + '/' + d.method + ' failed with error ' + msg.error.code + ': ' + msg.error.message);
					var res = msg.result;
					if (!Array.isArray(res)) throw new Error('bad reply');
					if (d.reject && res[0] !== 0)
						throw new Error('RPC call to ' + d.object + '/' + d.method + ' failed with ubus code ' + res[0] + ': ' + (STATUS[res[0]] || 'Unknown error code'));
					var ret = res.length > 1 ? res[1] : res[0];
					for (var key in (d.expect || {})) {
						if (ret != null && key !== '') ret = ret[key];
						if (ret == null || !sameType(ret, d.expect[key])) ret = d.expect[key];
						break;
					}
					return ret;
				});
			};
		}
	};

	var view = { extend: function (o) { return o; } };
	window.E = E;

	post([ '00000000000000000000000000000000', 'session', 'login', { username: 'root', password: 'qa-fixture-pw' } ]).then(function (msg) {
		sid = msg.result[1].ubus_rpc_session;
		return fetch('/luci-static/resources/view/homenet/overview.js').then(function (r) { return r.text(); });
	}).then(function (src) {
		/* jshint evil:true */
		var v = (new Function('view', 'rpc', src))(view, rpc);
		return Promise.resolve(v.load()).then(function (d) { return v.render(d); });
	}).then(function (node) {
		var host = document.getElementById('view');
		while (host.firstChild) host.removeChild(host.firstChild);
		host.appendChild(node);
		host.setAttribute('data-ready', '1');
	});
}());
