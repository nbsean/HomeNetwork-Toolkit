// MOCK：后端尚未实现
// Development preview and tests only. This directory is outside htdocs/ and
// root/, is never listed in the Makefile or build-ipk.sh, and is therefore
// never part of a package. Loading this file is the only way to enable the
// development transport (HN_DEV_TRANSPORT); release pages never load it.
// Every value below is synthetic.
// SPDX-License-Identifier: GPL-3.0-or-later
(function (root) {
	'use strict';

	var NOW = '2026-01-01T00:00:00Z';
	var seq = 0;
	var tasks = {};
	var opts = { pending: false, busy: false, deny: {} };

	function env(method, extra) {
		var out = { ok: true, schema_version: 1, method: method, source: 'mock', collected_at: NOW };
		Object.keys(extra).forEach(function (k) { out[k] = extra[k]; });
		return out;
	}

	function err(method, code, detail) {
		return { ok: false, method: method, code: code, error: code, detail: detail };
	}

	var SNAPS = [
		{ name: 'openclash-backup-20260101-000000-1-aaaaaaaa.tar.gz', size: 20480, mtime: '2026-01-01 00:00:00.000000000 +0000' }
	];

	var handlers = {
		status: function () {
			return env('status', {
				config: { state: '已配置', loaded_state: '已加载', config_path: '/etc/openclash/config/example.yaml' },
				runtime: { state: '运行中', pid: '100', uptime_seconds: '60' },
				memory: { state: '已加载', total_kb: '1000', available_kb: '400' },
				oom: { state: '已加载', count: '0' },
				uci: { core_type: 'Meta', operation_mode: 'fake-ip' },
				tx: { state_present: opts.pending, pending_present: opts.pending, state: '未知', phase: null, generation_id: null, updated_at_utc: null },
				warnings: []
			});
		},
		audit: function () {
			return env('audit', { summary: { pass: 1, warn: 0, fail: 0, unknown: 0 }, findings: [ { id: 'runtime', status: 'pass', detail: 'mock' } ] });
		},
		snapshots: function () {
			return env('snapshots', { dir: '/mock', total: SNAPS.length, truncated: false, latest_epoch: 0, latest_mtime: SNAPS[0].mtime, snapshots: SNAPS });
		},
		task_status: function (p) {
			var t = tasks[p.task_id];
			if (!t) return err('task_status', 'E_NOT_FOUND', 'task not found');
			t.polls++;
			var done = t.polls >= 2;
			return env('task_status', {
				task_id: p.task_id, action: t.action, state: done ? 'succeeded' : 'running', stale: false,
				accepted_at: NOW, started_at: NOW, finished_at: done ? NOW : null, deadline_seconds: 60,
				exit_code: done ? 0 : null, result_code: done ? 'OK' : null, reason: null, generation_id: null,
				log_tail: [ 'mock step ' + t.polls ]
			});
		},
		intent_get: function () {
			return { ok: true, method: 'intent_get', present: true, valid: true, revision: 1, intent: { general: { default_landing_pool: 'pool_a', low_cost_pool: 'pool_b', ipv6: false } } };
		},
		inbound_export: function () {
			return { ok: true, method: 'inbound_export', export_bundle: 'MOCK-EXPORT-PLACEHOLDER' };
		},
		secret_set: function () {
			return { ok: true, method: 'secret_set' };
		}
	};

	function start(method, action) {
		return function () {
			if (opts.busy) return err(method, 'E_BUSY', 'another task is active');
			if (opts.pending && action !== 'rollback') return err(method, 'E_PENDING_TX', 'an unfinished transaction exists');
			var id = 't-20260101T000000Z-' + ('0000000' + (++seq).toString(16)).slice(-8);
			tasks[id] = { action: action, polls: 0 };
			return { ok: true, schema_version: 1, method: method, task_id: id, action: action, state: 'queued', accepted_at: NOW };
		};
	}

	handlers.task_start_probe = start('task_start_probe', 'probe');
	handlers.task_start_sync = start('task_start_sync', 'sync');
	handlers.task_start_apply = start('task_start_apply', 'apply');
	handlers.task_start_rollback = start('task_start_rollback', 'rollback');

	var transport = {
		dev: true,
		kind: 'mock',
		options: opts,
		call: function (object, method, params) {
			if (object === 'session' && method === 'access')
				return Promise.resolve({ access: !opts.deny[params['function']] });
			var fn = object === 'homenet' && handlers[method];
			return Promise.resolve(fn ? fn(params || {}) : 3);
		}
	};

	root.HN_DEV_TRANSPORT = transport;
	if (typeof module === 'object' && module.exports)
		module.exports = transport;
}(typeof window !== 'undefined' ? window : globalThis));
