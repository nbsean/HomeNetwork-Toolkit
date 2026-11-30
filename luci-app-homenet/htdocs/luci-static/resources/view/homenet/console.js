'use strict';
'require view';
'require rpc';
// HomeNet console, LuCI 2 shell: load the shared core and mount it.
function add(tag, attrs) {
	return new Promise(function(ok, no) { document.head.appendChild(E(tag, Object.assign({ load: ok, error: no }, attrs))); });
}
return view.extend({
	load: function() {
		add('link', { rel: 'stylesheet', href: L.resource('homenet/hn.css') });
		return ['hn-core', 'hn-qr', 'hn-common', 'hn-orchestrate', 'hn-inbound', 'hn-nezha', 'hn-app'].reduce(function(p, f) {
			return p.then(function() { return add('script', { src: L.resource('homenet/' + f + '.js') }); });
		}, Promise.resolve());
	},
	render: function(box) {
		box = E('div', { 'class': 'hn-mount' });
		window.HomeNet.boot(box, { kind: 'luci2', rpc: rpc });
		return box;
	},
	handleSave: null, handleSaveApply: null, handleReset: null });
