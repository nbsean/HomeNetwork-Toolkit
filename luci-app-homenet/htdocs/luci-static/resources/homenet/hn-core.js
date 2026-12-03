/*
 * HomeNet UI core: ubus clients, in-memory session handling and the method
 * adapter shared by the LuCI 2 and the LuCI 1 shells.
 * Plain ES6, no dependencies, no build step.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (root, factory) {
	var HN = root.HomeNet = root.HomeNet || {};
	factory(HN, root);
	if (typeof module === 'object' && module.exports)
		module.exports = HN;
}(typeof window !== 'undefined' ? window : globalThis, function (HN, root) {
	'use strict';

	var NULL_SID = '00000000000000000000000000000000';
	var RPC_ACCESS_DENIED = -32002;

	// The 22 backend methods and their rpcd ACL group. task_start_vps_cleanup
	// is Contract v2: the UI offers it only when intent_get.contract === 2;
	// an older backend answers ubus "not found" (UI_NOT_INTEGRATED).
	var REAL = {
		status: 'read', audit: 'read', snapshots: 'read', task_status: 'read',
		intent_get: 'read', secret_list: 'read', audit_v4: 'read', render_report: 'read', nezha_status: 'read',
		task_start_probe: 'diag', task_start_nezha_pull: 'diag',
		task_start_sync: 'admin', task_start_apply: 'admin', task_start_rollback: 'admin',
		intent_set: 'admin', secret_set: 'admin', secret_delete: 'admin',
		inbound_rotate: 'admin', inbound_export: 'admin', nezha_import: 'admin',
		task_start_vps_deploy: 'admin', task_start_vps_cleanup: 'admin'
	};

	// Planned methods without a backend yet. They are never sent to rpcd; the
	// adapter answers UI_NOT_INTEGRATED unless a development transport is active.
	// Empty since task_start_vps_deploy became a registered (admin) method.
	var PENDING = [];

	// intent.json data-layer key names (v2.1 schema). They are only used to
	// read and write the intent object and are never rendered; every page
	// module goes through these two constants.
	var SUB_KEY = 'airports'; // intent.json data-layer key (v2.1 schema), never rendered
	var VIA_SUB_KEY = 'airport'; // intent.json data-layer key (v2.1 schema), never rendered

	var TASK_ID = /^t-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/;
	var SID = /^[0-9a-f]{32}$/;
	var FINAL = { succeeded: 1, failed: 1, recovered: 1, recovery_failed: 1, timed_out: 1 };

	// ubus status codes (libubus enum ubus_msg_status).
	var UBUS = {
		1: 'UI_UBUS_INVALID_COMMAND', 2: 'UI_UBUS_INVALID_ARGUMENT', 3: 'UI_NOT_INTEGRATED',
		4: 'UI_UBUS_NOT_FOUND', 5: 'UI_UBUS_NO_DATA', 6: 'UI_DENIED', 7: 'UI_UBUS_TIMEOUT',
		8: 'UI_UBUS_NOT_SUPPORTED', 9: 'UI_UBUS_UNKNOWN', 10: 'UI_UBUS_CONNECTION_FAILED'
	};

	function fail(code, detail) {
		return { ok: false, code: code, detail: detail == null ? null : String(detail) };
	}

	// Normalise one reply. A transport resolves with the method's JSON object,
	// a non-zero ubus status number, or a fail() object of its own. Business
	// errors: `code` first, the older `error` field as fallback.
	function parseReply(reply) {
		if (typeof reply === 'number')
			return fail(UBUS[reply] || 'UI_UBUS_UNKNOWN', 'ubus status ' + reply);
		if (!reply || typeof reply !== 'object' || Array.isArray(reply))
			return fail('UI_BAD_RESPONSE');
		if (reply.ok === true) {
			if (reply.schema_version !== undefined && reply.schema_version !== 1)
				return fail('UI_SCHEMA_MISMATCH');
			return { ok: true, data: reply };
		}
		if (reply.ok === false) {
			var code = (typeof reply.code === 'string' && reply.code) ||
				(typeof reply.error === 'string' && reply.error) || 'UI_UNKNOWN_ERROR';
			var f = fail(code, typeof reply.detail === 'string' ? reply.detail : null);
			// E_VALIDATION: {path, code} only (the backend never echoes values).
			if (Array.isArray(reply.errors))
				f.errors = reply.errors.slice(0, 64).filter(function (e) { return e && typeof e.path === 'string' && typeof e.code === 'string'; })
					.map(function (e) { return { path: e.path, code: e.code }; });
			if (Array.isArray(reply.in_use_by))
				f.in_use_by = reply.in_use_by.filter(function (x) { return typeof x === 'string'; });
			if (typeof reply.reason === 'string')
				f.reason = reply.reason;
			// Contract v2 E_RATE_LIMIT: seconds until the server allows the next call.
			if (typeof reply.retry_after_s === 'number' && reply.retry_after_s >= 0 && reply.retry_after_s <= 3600)
				f.retry_after_s = Math.ceil(reply.retry_after_s);
			return f;
		}
		return fail('UI_BAD_RESPONSE');
	}

	// LuCI 1: JSON-RPC over /ubus. The ubus_rpc_session obtained from
	// session.login lives only in the `sid` closure variable below: it is never
	// written to any persistent browser storage, the DOM or a URL, and it is
	// not reachable from the returned object.
	//
	// -32002 state machine. rpcd answers -32002 both when the session is gone
	// and when a valid session lacks the ACL for one method, so the client
	// asks session.access with the current session to tell them apart:
	//  - access answered (true or false): the session is alive and the ACL
	//    refuses this call -> UI_DENIED, session kept, no login prompt;
	//  - access itself -32002 / ubus NOT_FOUND: the session is gone -> drop
	//    it (state "expired"), log in once and retry once; denied again with
	//    the fresh session -> UI_DENIED, no further login.
	// Concurrent calls share one pending login.
	//
	// Every request has a client-side timeout (AbortController). A timed-out
	// request resolves UI_TIMEOUT and is never re-sent automatically.
	var DEFAULT_TIMEOUT_MS = 20000;

	function withTimeout(start, ms, ctl) {
		return new Promise(function (resolve) {
			var done = false;
			var timer = root.setTimeout(function () {
				if (done) return;
				done = true;
				if (ctl) ctl.abort();
				resolve(fail('UI_TIMEOUT', 'no answer within ' + Math.round(ms / 1000) + ' s'));
			}, ms);
			Promise.resolve().then(start).then(function (v) {
				if (done) return;
				done = true;
				root.clearTimeout(timer);
				resolve(v);
			}, function () {
				if (done) return;
				done = true;
				root.clearTimeout(timer);
				resolve(fail('UI_TRANSPORT'));
			});
		});
	}

	function createQwrtClient(opts) {
		var endpoint = opts.endpoint || '/ubus';
		var doFetch = opts.fetch || function (url, init) { return root.fetch(url, init); };
		var askLogin = opts.onAuthRequired;
		var timeoutMs = opts.timeoutMs || DEFAULT_TIMEOUT_MS;
		var sid = null;
		var state = 'signed_out';
		var pendingLogin = null;
		var seq = 0;
		var DENY = {};

		function rpc(session, object, method, params) {
			var body = JSON.stringify({
				jsonrpc: '2.0', id: ++seq, method: 'call',
				params: [ session, object, method, params || {} ]
			});
			var ctl = typeof root.AbortController === 'function' ? new root.AbortController() : null;
			return withTimeout(function () {
				return doFetch(endpoint, {
					method: 'POST', body: body, credentials: 'same-origin', cache: 'no-store',
					headers: { 'Content-Type': 'application/json' }, signal: ctl ? ctl.signal : undefined
				}).then(function (r) { return r.json(); }).then(function (msg) {
					if (msg && msg.error)
						return msg.error.code === RPC_ACCESS_DENIED ? DENY : fail('UI_RPC_ERROR', msg.error.code);
					var res = msg && msg.result;
					if (!Array.isArray(res) || typeof res[0] !== 'number')
						return fail('UI_BAD_RESPONSE');
					return res[0] === 0 ? (res[1] == null ? {} : res[1]) : res[0];
				});
			}, timeoutMs, ctl);
		}

		// true: the session is gone; false: the session is alive (the -32002
		// was an ACL refusal); a fail() object: the check itself failed.
		function sessionGone(used, object, method) {
			if (object === 'session')
				return Promise.resolve(true);
			return rpc(used, 'session', 'access', { scope: 'ubus', object: object, 'function': method }).then(function (r) {
				if (r === DENY || r === 4)
					return true;
				if (r && typeof r.access === 'boolean')
					return false;
				return r && r.ok === false ? r : fail('UI_BAD_RESPONSE');
			});
		}

		function attempt(n) {
			return Promise.resolve(askLogin ? askLogin(n > 0) : null).then(function (cred) {
				if (!cred)
					return false;
				var user = String(cred.username || '');
				var pass = String(cred.password || '');
				cred = null;
				return rpc(NULL_SID, 'session', 'login', { username: user, password: pass }).then(function (r) {
					pass = null;
					if (r && typeof r.ubus_rpc_session === 'string' && SID.test(r.ubus_rpc_session)) {
						sid = r.ubus_rpc_session;
						return true;
					}
					return n < 2 ? attempt(n + 1) : false;
				});
			});
		}

		function login() {
			if (!pendingLogin) {
				state = 'logging_in';
				pendingLogin = attempt(0).then(function (ok) {
					pendingLogin = null;
					state = ok ? 'active' : 'signed_out';
					return ok;
				});
			}
			return pendingLogin;
		}

		function call(object, method, params) {
			var fresh = false;

			function run() {
				if (sid === null) {
					fresh = true;
					return login().then(function (ok) {
						return ok ? send() : fail('UI_AUTH_REQUIRED');
					});
				}
				return send();
			}

			function send() {
				var used = sid;
				return rpc(used, object, method, params).then(function (r) {
					if (r !== DENY)
						return r;
					if (fresh)
						return fail('UI_DENIED');
					return sessionGone(used, object, method).then(function (gone) {
						if (gone === false)
							return fail('UI_DENIED');
						if (gone !== true)
							return gone;
						fresh = true;
						if (sid === used) {
							sid = null;
							state = 'expired';
						}
						return run();
					});
				});
			}

			return run();
		}

		return {
			kind: 'qwrt',
			call: call,
			state: function () { return state; },
			signOut: function () { sid = null; state = 'signed_out'; }
		};
	}

	// LuCI 2: straight through LuCI's own rpc module and login session.
	// rpc.declare() without `reject` resolves non-zero ubus codes as numbers.
	function createLuci2Client(opts) {
		var rpc = opts.rpc;
		var timeoutMs = opts.timeoutMs || DEFAULT_TIMEOUT_MS;
		var cache = {};

		function call(object, method, params) {
			params = params || {};
			var keys = Object.keys(params).sort();
			var id = object + '\n' + method + '\n' + keys.join(',');
			var fn = cache[id] || (cache[id] = rpc.declare({ object: object, method: method, params: keys }));
			return withTimeout(function () {
				return Promise.resolve(fn.apply(null, keys.map(function (k) { return params[k]; }))).then(function (r) {
					return r == null || r === 0 ? fail('UI_BAD_RESPONSE') : r;
				}, function (e) {
					return /-32002|access denied/i.test(String(e && e.message)) ? fail('UI_DENIED') : fail('UI_TRANSPORT');
				});
			}, timeoutMs, null);
		}

		return { kind: 'luci2', call: call, state: function () { return 'active'; } };
	}

	// The single switch point between the real backend and a development
	// transport. Release packages ship no development transport, so this
	// always returns a real client there.
	function pickTransport(env) {
		var devT = root.HN_DEV_TRANSPORT;
		if (devT && devT.dev === true && typeof devT.call === 'function')
			return devT;
		return env.kind === 'luci2' ? createLuci2Client(env) : createQwrtClient(env);
	}

	function createApi(transport) {
		var dev = transport.dev === true;

		function invoke(method, params) {
			var known = REAL.hasOwnProperty(method) || (dev && PENDING.indexOf(method) >= 0);
			if (!known)
				return Promise.resolve(fail('UI_NOT_INTEGRATED'));
			return Promise.resolve().then(function () {
				return transport.call('homenet', method, params || {});
			}).then(parseReply, function () {
				return fail('UI_TRANSPORT');
			});
		}

		return {
			dev: dev,
			status: function () { return invoke('status'); },
			audit: function () { return invoke('audit'); },
			snapshots: function () { return invoke('snapshots'); },
			taskStatus: function (id) {
				if (typeof id !== 'string' || !TASK_ID.test(id))
					return Promise.resolve(fail('UI_INVALID_TASK_ID'));
				return invoke('task_status', { task_id: id });
			},
			// No params: v1 behaviour. Contract v2 callers pass {scope: 'active'}.
			startProbe: function (params) { return invoke('task_start_probe', params && typeof params === 'object' ? params : {}); },
			startSync: function () { return invoke('task_start_sync', {}); },
			// With a generation_id the backend checks it (E_STALE when it is no
			// longer the active one); the UI never retries without it.
			startApply: function (gen) {
				return invoke('task_start_apply', typeof gen === 'string' && gen ? { generation_id: gen } : {});
			},
			startNezhaPull: function () { return invoke('task_start_nezha_pull', {}); },
			// One-click VPS deploy (admin). The caller builds params at submit
			// time and drops it (with the one-time deploy_pat) right after.
			startVpsDeploy: function (params) { return invoke('task_start_vps_deploy', params || {}); },
			// Contract v2 VPS cleanup (admin); same one-time deploy_pat handling.
			startVpsCleanup: function (params) { return invoke('task_start_vps_cleanup', params || {}); },
			renderReport: function (id) {
				if (typeof id !== 'string' || !TASK_ID.test(id))
					return Promise.resolve(fail('UI_INVALID_TASK_ID'));
				return invoke('render_report', { task_id: id });
			},
			// Any other registered method (configuration, inbound, nezha).
			call: function (method, params) {
				return REAL.hasOwnProperty(method) && method.indexOf('task_') !== 0 ? invoke(method, params) : Promise.resolve(fail('UI_NOT_INTEGRATED'));
			},
			// Rollback only to a name taken from a snapshots listing.
			startRollback: function (name, listing) {
				var list = listing && Array.isArray(listing.snapshots) ? listing.snapshots : [];
				var found = typeof name === 'string' && list.some(function (s) { return s && s.name === name; });
				if (!found)
					return Promise.resolve(fail('UI_INVALID_SNAPSHOT'));
				return invoke('task_start_rollback', { snapshot: name });
			},
			pending: function (method, params) {
				return PENDING.indexOf(method) >= 0 ? invoke(method, params) : Promise.resolve(fail('UI_NOT_INTEGRATED'));
			},
			// true / false / null (unknown). Used only to show or hide controls;
			// rpcd's ACL check on the actual call stays the security boundary.
			can: function (method) {
				return Promise.resolve().then(function () {
					return transport.call('session', 'access', { scope: 'ubus', object: 'homenet', 'function': method });
				}).then(function (r) {
					return r && typeof r.access === 'boolean' ? r.access : null;
				}, function () { return null; });
			}
		};
	}

	// Polling decision for one task_status result:
	// "poll" keep polling, "final" terminal state, "stale" runner gone (shown
	// as status unknown, never as failure), "stop" no further query helps.
	function taskPhase(res) {
		if (!res || !res.ok)
			return res && (res.code === 'E_NOT_FOUND' || res.code === 'E_INVALID_PARAM' ||
				res.code === 'UI_INVALID_TASK_ID' || res.code === 'UI_DENIED' ||
				res.code === 'UI_AUTH_REQUIRED' || res.code === 'UI_NOT_INTEGRATED') ? 'stop' : 'poll';
		var d = res.data;
		// A task ended by its deadline has an unknown outcome (M2): shown as
		// "status unknown", never as success or failure.
		if (FINAL[d.state])
			return d.result_code === 'E_TIMEOUT' ? 'timeout' : 'final';
		if (d.stale === true)
			return 'stale';
		return 'poll';
	}

	function fmtBytes(n) {
		if (typeof n !== 'number' || !isFinite(n) || n < 0)
			return '—';
		if (n < 1024)
			return n + ' B';
		var u = [ 'KiB', 'MiB', 'GiB' ], i = -1;
		do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
		return n.toFixed(1) + ' ' + u[i];
	}

	// Snapshot times (RQ-2): shown in UTC as "YYYY-MM-DD HH:mm". Accepts epoch
	// seconds, RFC3339 and the backend form "2006-01-02 15:04:05.000000000
	// -0700"; the offset is folded into UTC, fraction and zone are dropped.
	// Unparseable input is returned as is, empty input as "—".
	var TIME_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,]\d+)?)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?$/i;

	function fmtTime(x) {
		if (x === null || x === undefined || x === '') return '—';
		var ms, s = String(x).trim(), m;
		if (typeof x === 'number' || /^\d{9,11}$/.test(s)) {
			ms = Number(s) * 1000;
		} else if ((m = TIME_RE.exec(s))) {
			if (+m[2] < 1 || +m[2] > 12 || +m[3] < 1 || +m[3] > 31 || +m[4] > 23 || +m[5] > 59 || +(m[6] || 0) > 59) return String(x);
			var z = (m[7] || 'Z').toUpperCase(), off = 0;
			if (z !== 'Z' && z !== 'UTC') {
				z = z.replace(':', '');
				off = (z.charAt(0) === '-' ? -1 : 1) * (parseInt(z.slice(1, 3), 10) * 60 + parseInt(z.slice(3, 5), 10));
			}
			ms = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
			if (new Date(ms).getUTCDate() !== +m[3]) return String(x);
			ms -= off * 60000;
		} else {
			return String(x);
		}
		var t = new Date(ms);
		if (!isFinite(ms) || isNaN(t.getTime())) return String(x);
		var p = function (n) { return (n < 10 ? '0' : '') + n; };
		return t.getUTCFullYear() + '-' + p(t.getUTCMonth() + 1) + '-' + p(t.getUTCDate()) + ' ' + p(t.getUTCHours()) + ':' + p(t.getUTCMinutes());
	}

	HN.REAL_METHODS = Object.keys(REAL);
	HN.PENDING_METHODS = PENDING.slice();
	HN.SUB_KEY = SUB_KEY;
	HN.VIA_SUB_KEY = VIA_SUB_KEY;
	HN.parseReply = parseReply;
	HN.createQwrtClient = createQwrtClient;
	HN.createLuci2Client = createLuci2Client;
	HN.pickTransport = pickTransport;
	HN.createApi = createApi;
	HN.taskPhase = taskPhase;
	HN.fmtBytes = fmtBytes;
	HN.fmtTime = fmtTime;
	HN.TASK_POLL_MS = 2000;
}));
