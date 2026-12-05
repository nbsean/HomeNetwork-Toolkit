'use strict';
'require view';
// SPDX-License-Identifier: GPL-3.0-or-later
//
// HomeNet console inside LuCI 2 (v1.5.0). The full homenet-web interface is
// framed from the same origin (/luci-static/resources/homenet-web/, a link
// to the homenet-web files that luci-app-homenet installs), so it looks
// exactly like the standalone console and neither page's styles touch the
// other. The framed console reads this page's LuCI session (L.env)
// and ubus path in memory, so there is no second login and no extra port.
// Without homenet-web the link is dangling and an install hint is shown.

var ENTRY = L.resource('homenet-web/index.html');
var INSTALL_CMD = 'opkg install ./homenet-web_*_all.ipk';

return view.extend({
	load: function() {
		return fetch(ENTRY, { method: 'HEAD', credentials: 'same-origin', cache: 'no-store' }).then(function(r) {
			return r.ok;
		}, function() {
			return false;
		});
	},

	render: function(present) {
		if (!present) {
			return E('div', { 'class': 'cbi-section', 'id': 'hn-console-missing' }, [
				E('h2', {}, [ 'HomeNet' ]),
				E('p', {}, [ '安装 homenet-web 以在此使用 HomeNet 控制台：' ]),
				E('p', {}, [ E('code', {}, [ INSTALL_CMD ]) ])
			]);
		}
		var frame = E('iframe', {
			'id': 'hn-console',
			'title': 'HomeNet',
			'src': ENTRY + '#/overview',
			'style': 'display:block;width:100%;border:0;min-height:520px;height:calc(100vh - 140px);background:transparent'
		});
		return E('div', { 'id': 'hn-console-wrap', 'style': 'margin:0 -10px' }, [ frame ]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
