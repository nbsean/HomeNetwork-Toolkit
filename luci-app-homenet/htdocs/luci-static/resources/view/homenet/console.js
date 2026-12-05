'use strict';
'require view';
// SPDX-License-Identifier: GPL-3.0-or-later
//
// HomeNet console inside LuCI 2 (v1.5.0). The full homenet-web interface is
// shown from the same origin (/luci-static/resources/homenet-web/, a link to
// the homenet-web files that luci-app-homenet installs), so it looks exactly
// like the standalone console and neither page's styles touch the other. The
// framed console reads this page's LuCI session (L.env) and ubus path in
// memory, so there is no second login and no extra port.
// Some vendor web servers send X-Frame-Options: DENY for every .html file
// (GL.iNet nginx), which blocks framing the page by URL. The page is
// therefore fetched as text and framed with srcdoc; only its own asset
// references (href="x.css", src="x.js") are pointed at the same-origin
// directory, so the console's #/ links stay inside the framed document.
// Without homenet-web the link is dangling and an install hint is shown.

// L.resource() keeps only path parts matching LuCI's segment pattern (no trailing slash)
var DIR = L.resource('homenet-web') + '/';
var INSTALL_CMD = 'opkg install ./homenet-web_*_all.ipk';

return view.extend({
	load: function() {
		return fetch(DIR + 'index.html', { credentials: 'same-origin', cache: 'no-store' }).then(function(r) {
			return r.ok ? r.text() : null;
		}, function() {
			return null;
		});
	},

	render: function(html) {
		if (typeof html !== 'string' || html.indexOf('<head>') < 0) {
			return E('div', { 'class': 'cbi-section', 'id': 'hn-console-missing' }, [
				E('h2', {}, [ 'HomeNet' ]),
				E('p', {}, [ '安装 homenet-web 以在此使用 HomeNet 控制台：' ]),
				E('p', {}, [ E('code', {}, [ INSTALL_CMD ]) ])
			]);
		}
		var doc = html.replace(/(\s(?:href|src)=")([a-z][a-z0-9-]*\.(?:css|js))"/g, function(m, a, f) { return a + DIR + f + '"'; });
		var frame = E('iframe', {
			'id': 'hn-console',
			'title': 'HomeNet',
			'style': 'display:block;width:100%;border:0;min-height:520px;height:calc(100vh - 140px);background:transparent'
		});
		frame.srcdoc = doc;
		// fill the space between the frame top and the LuCI footer; the console scrolls inside the frame
		// (its dialogs are fixed to the frame viewport, so they stay in view)
		var fit = function() {
			var top = frame.getBoundingClientRect().top + (window.pageYOffset || 0);
			var foot = document.querySelector('footer');
			var h = window.innerHeight - top - (foot ? foot.offsetHeight : 0) - 8;
			frame.style.height = Math.max(420, Math.floor(h)) + 'px';
		};
		window.addEventListener('resize', fit);
		window.requestAnimationFrame(fit);
		frame.addEventListener('load', fit);
		return E('div', { 'id': 'hn-console-wrap', 'style': 'margin:0 -10px' }, [ frame ]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
