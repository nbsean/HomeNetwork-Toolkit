'use strict';
'require view';
'require rpc';

var callAudit = rpc.declare({
	object: 'homenet',
	method: 'audit',
	expect: { }
});

var callSnapshots = rpc.declare({
	object: 'homenet',
	method: 'snapshots',
	expect: { }
});

function text(value) {
	if (value === null || value === undefined || value === '')
		return '—';
	return String(value);
}

function boolText(value) {
	if (value === true)
		return '是';
	if (value === false)
		return '否';
	return '未知';
}

function findingBadge(value) {
	var classes = {
		pass: 'label label-success',
		warn: 'label label-warning',
		fail: 'label label-danger',
		unknown: 'label label-default'
	};
	return E('span', { 'class': classes[value] || classes.unknown }, [ text(value) ]);
}

function refreshButton() {
	return E('button', {
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			window.location.reload();
		}
	}, [ '刷新' ]);
}

function table(headers, rows) {
	return E('table', { 'class': 'table' }, [
		E('thead', {}, [
			E('tr', { 'class': 'tr table-titles' }, headers.map(function(header) {
				return E('th', { 'class': 'th' }, [ header ]);
			}))
		]),
		E('tbody', {}, rows)
	]);
}

function section(title, body) {
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, [ title ]),
		body
	]);
}

function sourceHint(source, collectedAt) {
	return E('p', { 'class': 'hint' }, [
		'来源：' + text(source) + ' · 采集时间（UTC）：' + text(collectedAt)
	]);
}

function findingRow(finding) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left' }, [ E('code', {}, [ text(finding.id) ]) ]),
		E('td', { 'class': 'td left' }, [ findingBadge(finding.status) ]),
		E('td', { 'class': 'td left' }, [ text(finding.detail) ])
	]);
}

function snapshotRow(snapshot) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left' }, [ E('code', {}, [ text(snapshot.name) ]) ]),
		E('td', { 'class': 'td left' }, [ text(snapshot.size) ]),
		E('td', { 'class': 'td left' }, [ text(snapshot.mtime) ])
	]);
}

function poolRow(pool) {
	pool = pool || {};
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left' }, [ E('code', {}, [ text(pool.name) ]) ]),
		E('td', { 'class': 'td left' }, [ text(pool.type) ]),
		E('td', { 'class': 'td left' }, [ text(pool.filter) ]),
		E('td', { 'class': 'td left' }, [ text(pool.state) ])
	]);
}

// Resolve a promise into {rejected, value|error} so one failed RPC never
// drags the whole page down (Promise.all would reject on the first error).
function settle(promise) {
	return promise.then(
		function(value) { return { rejected: false, value: value }; },
		function(error) { return { rejected: true, error: error }; }
	);
}

return view.extend({
	load: function() {
		return Promise.all([ settle(callAudit()), settle(callSnapshots()) ]).then(function(results) {
			var audit = results[0];
			var snapshots = results[1];

			var auditError = audit.rejected
				? String((audit.error && audit.error.message) || audit.error || 'RPC 调用失败')
				: ((audit.value && audit.value.ok === false) ? audit.value.error : null);

			var snapshotsError = snapshots.rejected
				? String((snapshots.error && snapshots.error.message) || snapshots.error || 'RPC 调用失败')
				: ((snapshots.value && snapshots.value.ok === false) ? snapshots.value.error : null);

			return {
				audit: audit.value || {},
				auditError: auditError,
				snapshots: snapshots.value || {},
				snapshotsError: snapshotsError
			};
		});
	},

	render: function(data) {
		var audit = (data || {}).audit || {};
		var snapshots = (data || {}).snapshots || {};
		var auditError = (data || {}).auditError || null;
		var snapshotsError = (data || {}).snapshotsError || null;
		var summary = audit.summary || {};
		var findings = audit.findings || [];
		var pools = audit.pools || {};
		var sensitive = audit.sensitive_groups || {};
		var ruleSets = audit.rule_sets || {};
		var ports = audit.ports || {};
		var items = snapshots.snapshots || [];

		return E('div', {}, [
			E('h2', {}, [ '安全审计与快照' ]),
			E('p', {}, [ refreshButton() ]),

			auditError
				? E('p', { 'class': 'alert-message warning' }, [ '审计读取失败：' + text(auditError) ])
				: '',

			section('审计结果', E('div', {}, [
				sourceHint(audit.source, audit.collected_at),
				E('p', {}, [
					'pass：' + text(summary.pass) +
					' · warn：' + text(summary.warn) +
					' · fail：' + text(summary.fail) +
					' · unknown：' + text(summary.unknown)
				]),
				findings.length
					? table([ '检查项', '状态', '说明' ], findings.map(findingRow))
					: E('p', { 'class': 'cbi-section-note' }, [ '暂无审计条目。' ])
			])),

			section('受保护自建池', pools && Object.keys(pools).length
				? table([ '策略组', '类型', '过滤', '状态' ], Object.keys(pools).map(function(key) {
					return poolRow(pools[key]);
				}))
				: E('p', { 'class': 'cbi-section-note' }, [ '运行配置不可读，状态未知。' ])),

			section('敏感组隔离', E('div', {}, [
				E('p', {}, [
					'PayPal：' + boolText((sensitive.paypal || {}).isolated) +
					' · 高风险定制：' + boolText((sensitive.risk || {}).isolated) +
					' · AI 服务：' + boolText((sensitive.ai || {}).isolated)
				])
			])),

			section('规则集与端口', E('div', {}, [
				E('p', {}, [
					'配置文件内规则集：' + text(ruleSets.in_config) +
					' · 磁盘 .mrs：' + text(ruleSets.on_disk) +
					' · 状态：' + text(ruleSets.state)
				]),
				E('p', {}, [
					'mixed-port：' + text(ports.mixed_port) +
					' · 监听：' + text(ports.listening) +
					'（' + text(ports.note) + '）'
				])
			])),

			section('备份快照', E('div', {}, [
				sourceHint(snapshots.source, snapshots.collected_at),
				snapshotsError
					? E('p', { 'class': 'alert-message warning' }, [ '快照读取失败：' + text(snapshotsError) ])
					: E('p', {}, [
						'目录：' + text(snapshots.dir) +
						' · 总数：' + text(snapshots.total) +
						' · 截断：' + (snapshots.truncated === true ? '是' : '否')
					]),
				snapshotsError
					? ''
					: (items.length
						? table([ '快照', '大小（字节）', '修改时间' ], items.map(snapshotRow))
						: E('p', { 'class': 'cbi-section-note' }, [ '暂无快照。' ])),
				E('p', { 'class': 'cbi-section-note' }, [
					'最近快照时间：' + text(snapshots.latest_mtime) +
					'（来自备份目录只读枚举，不读取归档正文）'
				])
			]))
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
