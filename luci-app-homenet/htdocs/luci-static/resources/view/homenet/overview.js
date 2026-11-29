'use strict';
'require view';
'require rpc';

var callStatus = rpc.declare({
	object: 'homenet',
	method: 'status',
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

function stateBadge(value) {
	var classes = {
		'运行中': 'label label-success',
		'已加载': 'label label-success',
		'已配置': 'label label-success',
		'未运行': 'label label-warning',
		'未加载': 'label label-warning',
		'未配置': 'label label-warning',
		'失败': 'label label-danger'
	};
	return E('span', { 'class': classes[value] || 'label label-default' }, [ text(value) ]);
}

function refreshButton() {
	return E('button', {
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			window.location.reload();
		}
	}, [ '刷新' ]);
}

function row(label, content) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '34%' }, [ label ]),
		E('td', { 'class': 'td left' }, [ content ])
	]);
}

function section(title, rows) {
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, [ title ]),
		E('table', { 'class': 'table' }, [ E('tbody', {}, rows) ])
	]);
}

return view.extend({
	load: function() {
		return callStatus().then(function(status) {
			return status || {};
		});
	},

	render: function(status) {
		var s = status || {};

		if (s.ok === false) {
			return E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'HomeNet 运行总览' ]),
				E('p', { 'class': 'alert-message warning' }, [
					'无法读取状态（来源：ubus:homenet）：' + text(s.error)
				])
			]);
		}

		var cfg = s.config || {};
		var runtime = s.runtime || {};
		var memory = s.memory || {};
		var oom = s.oom || {};
		var uci = s.uci || {};
		var tx = s.tx || {};
		var warnings = s.warnings || [];

		return E('div', {}, [
			E('h2', {}, [ 'HomeNet 运行总览' ]),
			E('p', { 'class': 'hint' }, [
				'数据来源：' + text(s.source) +
				' · 采集时间（UTC）：' + text(s.collected_at) +
				' · 本页仅只读展示，不提供写操作。'
			]),
			E('p', {}, [ refreshButton() ]),

			warnings.length
				? E('p', { 'class': 'alert-message warning' }, [ '告警：' + warnings.join('，') ])
				: '',

			section('配置态', [
				row('OpenClash 目录', E('code', {}, [ text(cfg.openclash_dir) ])),
				row('目录状态', stateBadge(cfg.present === true ? '已配置' : '未配置')),
				row('配置状态', stateBadge(cfg.state)),
				row('运行配置路径', E('code', {}, [ text(cfg.config_path) ])),
				row('加载态', stateBadge(cfg.loaded_state)),
				row('secrets.yaml 存在', boolText(cfg.secrets_present)),
				row('secrets.yaml 权限', text(cfg.secrets_mode)),
				row('数据来源', E('code', {}, [ text(cfg.source) ]))
			]),

			section('运行态', [
				row('服务状态', stateBadge(runtime.state)),
				row('核心 PID', text(runtime.pid)),
				row('连续运行（秒）', text(runtime.uptime_seconds)),
				row('数据来源', E('code', {}, [ text(runtime.source) ]))
			]),

			section('内存与 OOM', [
				row('内存状态', stateBadge(memory.state)),
				row('MemTotal（KB）', text(memory.total_kb)),
				row('MemAvailable（KB）', text(memory.available_kb)),
				row('内存数据来源', E('code', {}, [ text(memory.source) ])),
				row('OOM 计数', text(oom.count)),
				row('OOM 状态', stateBadge(oom.state)),
				row('OOM 数据来源', E('code', {}, [ text(oom.source) ]))
			]),

			section('UCI 只读快照', [
				row('enable', text(uci.enable)),
				row('smart_enable', text(uci.smart_enable)),
				row('core_type', text(uci.core_type)),
				row('operation_mode', text(uci.operation_mode)),
				row('mixed_port', text(uci.mixed_port))
			]),

			section('事务状态', [
				row('tx-state.json 存在', boolText(tx.state_present)),
				row('pending 标记存在', boolText(tx.pending_present)),
				row('事务状态', stateBadge(tx.state)),
				row('阶段', text(tx.phase)),
				row('代际 ID', text(tx.generation_id)),
				row('更新时间（UTC）', text(tx.updated_at_utc)),
				row('数据来源', E('code', {}, [ text(tx.source) ]))
			]),

			E('p', { 'class': 'cbi-section-note' }, [
				'说明：tx-state.json / pending 缺失仅表示当前无进行中事务，不作为历史成功证明。'
			])
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
