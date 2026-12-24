'use strict';
'require form';
'require fs';
'require rpc';
'require uci';
'require view';
'require tools.widgets as widgets';

const SERVICE = 'natmap-nn';
const UCI_CONFIG = 'natmap-nn';
const STATUS_PATH = '/var/run/natmap-nn/';
const CLK_TCK = 100;

var NM_STYLE = [
	'.nm-ui { display: flex; flex-direction: column; gap: .85rem; min-width: 0; max-width: 100%; }',
	'.nm-ui, .nm-ui * { box-sizing: border-box; }',
	'.nm-ui .nm-card { border: 1px solid var(--border-color-medium, rgba(127,127,127,.28)); border-radius: 10px; background: var(--background-color-high, rgba(127,127,127,.04)); margin: 0; padding: .15rem .1rem .35rem; min-width: 0; max-width: 100%; overflow: hidden; }',
	'.nm-ui .nm-card > h3 { margin: .7rem .85rem .25rem; font-size: 1rem; font-weight: 600; }',
	'.nm-ui .nm-card > .cbi-section-descr { margin: 0 .85rem .6rem; }',
	'.nm-ui .nm-table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }',
	'.nm-ui table.nm-table { width: 100%; border-collapse: collapse; margin: 0; font-size: .92rem; }',
	'.nm-ui table.nm-table th { text-align: left; padding: .5rem .85rem; font-size: .82rem; font-weight: 600; opacity: .78; border-bottom: 1px solid var(--border-color-low, rgba(127,127,127,.18)); white-space: nowrap; }',
	'.nm-ui table.nm-table td { padding: .5rem .85rem; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); vertical-align: top; word-break: break-word; }',
	'.nm-ui table.nm-table tbody tr:first-child td { border-top: none; }',
	'.nm-ui table.nm-table tbody tr:nth-child(even) td { background: rgba(127,127,127,.045); }',
	'.nm-ui .nm-badge { display: inline-block; padding: .05rem .5rem; border-radius: 999px; border: 1px solid transparent; font-size: .82em; font-weight: 600; line-height: 1.5; white-space: normal; max-width: 100%; overflow-wrap: anywhere; }',
	'.nm-ui .nm-badge-ok { color: var(--success-color-high, #2e7d32); background: rgba(46,125,50,.12); border-color: rgba(46,125,50,.35); }',
	'.nm-ui .nm-badge-bad { color: var(--error-color-high, #c62828); background: rgba(198,40,40,.12); border-color: rgba(198,40,40,.35); }',
	'.nm-ui .nm-mono { font-family: var(--font-family-monospace, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace); font-size: .9em; }',
	'.nm-ui .nm-actions { margin-top: .2rem; }',
	'.nm-ui .nm-items { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: .65rem; padding: 0 .6rem .65rem; }',
	'.nm-ui .nm-item { border: 1px solid var(--border-color-medium, rgba(127,127,127,.26)); border-radius: 8px; background: var(--background-color-high, rgba(127,127,127,.05)); padding: .6rem .75rem; min-width: 0; max-width: 100%; overflow: hidden; overflow-wrap: anywhere; }',
	'.nm-ui .nm-item-head { display: flex; align-items: center; justify-content: space-between; gap: .6rem; margin-bottom: .45rem; font-weight: 600; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }',
	'.nm-ui .nm-item-head > * { min-width: 0; max-width: 100%; }',
	'.nm-ui .nm-kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: .35rem .7rem; }',
	'.nm-ui .nm-kv { min-width: 0; }',
	'.nm-ui .nm-kv-label { display: block; font-size: .75rem; line-height: 1.2; opacity: .75; margin-bottom: .1rem; }',
	'.nm-ui .nm-kv-value { display: block; font-size: .9rem; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }',
	'@media (max-width: 640px) {',
	'  .nm-ui { gap: .7rem; }',
	'  .nm-ui .nm-card > h3 { margin: .65rem .7rem .2rem; }',
	'  .nm-ui .nm-card > .cbi-section-descr { margin: 0 .7rem .55rem; }',
	'  .nm-ui table.nm-table, .nm-ui table.nm-table tbody { display: block; width: 100%; }',
	'  .nm-ui table.nm-table thead { display: none; }',
	'  .nm-ui table.nm-table tr { display: block; border: 1px solid var(--border-color-medium, rgba(127,127,127,.25)); border-radius: 8px; margin: 0 .6rem .6rem; background: var(--background-color-high, rgba(127,127,127,.04)); overflow: hidden; }',
	'  .nm-ui table.nm-table tbody tr:nth-child(even) td { background: transparent; }',
	'  .nm-ui table.nm-table td { display: flex; align-items: flex-start; justify-content: space-between; gap: .85rem; border: none; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); padding: .45rem .7rem; text-align: right; }',
	'  .nm-ui table.nm-table tr td:first-child { border-top: none; }',
	'  .nm-ui table.nm-table td::before { content: attr(data-label); flex: 0 0 38%; text-align: left; font-weight: 600; opacity: .75; word-break: break-word; }',
	'  .nm-ui table.nm-table td > * { min-width: 0; }',
	'  .nm-ui .cbi-section { overflow-x: auto; -webkit-overflow-scrolling: touch; max-width: 100%; }',
	'  .nm-ui table.cbi-section-table { min-width: 640px; max-width: none; }',
	'  .nm-ui .nm-actions .btn { width: 100%; }',
	'  .nm-ui .nm-items { grid-template-columns: 1fr; padding: 0 .55rem .55rem; }',
	'  .nm-ui .nm-kv-grid { grid-template-columns: 1fr; gap: 0; }',
	'  .nm-ui .nm-kv { display: flex; align-items: flex-start; justify-content: space-between; gap: .75rem; padding: .35rem 0; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); }',
	'  .nm-ui .nm-kv:first-child { border-top: none; }',
	'  .nm-ui .nm-kv-label { flex: 0 0 38%; margin-bottom: 0; }',
	'  .nm-ui .nm-kv-value { flex: 1 1 auto; min-width: 0; text-align: right; }',
	'}'
].join('\n');

function nmStyle() {
	return E('style', {}, NM_STYLE);
}

const callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: {}
});

function _parseJson(s) {
	if (!s)
		return {};

	try {
		const o = JSON.parse(s);
		return L.isObject(o) ? o : {};
	}
	catch (e) {
		return {};
	}
}

function _readStartTime(pid) {
	if (!pid || isNaN(parseInt(pid, 10)))
		return Promise.resolve(null);

	return L.resolveDefault(fs.read('/proc/%s/stat'.format(pid)), '').then(function (s) {
		const i = s.lastIndexOf(')');
		if (i < 0)
			return null;

		const f = s.substring(i + 2).trim().split(/\s+/);
		const t = f.length > 19 ? parseInt(f[19], 10) : NaN;
		return isNaN(t) ? null : t;
	});
}

function _formatDuration(sec) {
	if (sec == null || !isFinite(sec) || sec < 0)
		return '';

	sec = Math.floor(sec);
	const d = Math.floor(sec / 86400);
	const h = Math.floor((sec % 86400) / 3600);
	const m = Math.floor((sec % 3600) / 60);
	const s = sec % 60;

	if (d > 0) return '%dd %dh'.format(d, h);
	if (h > 0) return '%dh %dm'.format(h, m);
	if (m > 0) return '%dm %ds'.format(m, s);
	return '%ds'.format(s);
}

function load() {
	return Promise.all([
		L.resolveDefault(callServiceList(SERVICE), {}),
		L.resolveDefault(fs.trimmed('/proc/uptime'), '0 0'),
		L.resolveDefault(uci.load(UCI_CONFIG), null)
	]).then(function (res) {
		const raw = L.isObject(res[0]) ? res[0] : {};
		const svc = (raw[SERVICE] && typeof raw[SERVICE] === 'object') ? raw[SERVICE] : raw;
		const instances = L.isObject(svc.instances) ? svc.instances : {};
		const names = Object.keys(instances);
		const uptime = parseFloat(String(res[1] || '0').split(/\s+/)[0]) || 0;

		return Promise.all(names.map(function (n) {
			const inst = instances[n] || {};
			const pid = parseInt(inst.pid, 10);
			const statusPromise = (inst.running && pid > 0)
				? L.resolveDefault(fs.read(STATUS_PATH + pid + '.json'), '').then(_parseJson)
				: Promise.resolve({});

			return Promise.all([ statusPromise, _readStartTime(inst.pid) ]).then(function (r) {
				return [ n, r[0] || {}, r[1] ];
			});
		})).then(function (rows) {
			const status = {};
			const durations = {};

			for (let row of rows) {
				status[row[0]] = row[1];
				durations[row[0]] = (row[2] != null && uptime > 0)
					? _formatDuration(uptime - row[2] / CLK_TCK) : '';
			}

			return {
				available: names.length > 0,
				instances: instances,
				names: names,
				status: status,
				durations: durations
			};
		});
	});
}

function _badge(text, ok) {
	return E('span', {
		'class': 'nm-badge ' + (ok ? 'nm-badge-ok' : 'nm-badge-bad')
	}, [ (ok ? '\u2713 ' : '\u2717 ') + text ]);
}

function _kv(label, value) {
	return E('div', { 'class': 'nm-kv' }, [
		E('span', { 'class': 'nm-kv-label' }, label),
		E('span', { 'class': 'nm-kv-value' }, [
			String(value == null || value === '' ? '-' : value)
		])
	]);
}

function _renderRuntime(data) {
	var items = data.names.map(function (n) {
		var inst = data.instances[n] || {};
		var st = data.status[n] || {};

		return E('div', { 'class': 'nm-item' }, [
			E('div', { 'class': 'nm-item-head' }, [
				E('span', {}, n),
				_badge(inst.running ? _('Running') : _('Stopped'), !!inst.running)
			]),
			E('div', { 'class': 'nm-kv-grid' }, [
				_kv(_('Protocol'), st.protocol ? st.protocol.toUpperCase() : '-'),
				_kv(_('PID'), inst.pid || '-'),
				_kv(_('Uptime'), data.durations[n] || '-'),
				_kv(_('External IP'), st.ip || '-'),
				_kv(_('External Port'), st.port || '-'),
				_kv(_('IP4P'), st.ip4p || '-'),
				_kv(_('Private Address'), st.private_addr || '-'),
				_kv(_('Bind Port'), st.private_port || '-')
			])
		]);
	});

	var body = items.length > 0
		? E('div', { 'class': 'nm-items' }, items)
		: E('div', { 'class': 'cbi-section-descr' }, _('No running NATMap instances.'));

	return E('div', { 'class': 'nm-card' }, [
		E('h3', {}, [ _('Runtime Status') ]),
		E('div', { 'class': 'cbi-section-descr' },
			_('Mapped addresses are published by natmap-nn into %s.').format('<code>' + STATUS_PATH + '</code>')),
		body
	]);
}

function _statusValue(data, section_id, key) {
	const st = data.status[section_id] || {};
	return st[key] || '-';
}

function _stateValue(data, section_id) {
	const inst = data.instances[section_id];
	return (inst && inst.running) ? _('Running') : _('Stopped');
}

return view.extend({
	load: load,

	render: function (data) {
		let m, s, o;

		m = new form.Map(UCI_CONFIG, _('NATMap'),
			_('Create TCP/UDP port mappings from the ISP NAT public address to this device.') + '<br />' +
			_('Full cone NAT (NAT-1) is required. Open the bind port on the WAN input chain in the firewall.'));

		s = m.section(form.GridSection, SERVICE, _('Mappings'),
			_('Each section is one independent natmap instance. Several mappings can run at the same time.'));
		s.addremove = true;
		s.anonymous = true;

		o = s.option(form.Flag, 'enable', _('Enable'));
		o.editable = true;
		o.modalonly = false;

		o = s.option(form.ListValue, 'udp_mode', _('Protocol'));
		o.default = '1';
		o.value('0', 'TCP');
		o.value('1', 'UDP');
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) {
			let cval = this.cfgvalue(section_id);
			if (cval === null || cval === undefined || cval === '')
				cval = this.default;

			cval = String(cval);
			const i = this.keylist.indexOf(cval);
			return (i >= 0 && this.vallist[i]) ? this.vallist[i] : 'UDP';
		};

		o = s.option(form.Value, 'port', _('Bind port'),
			_('Local port to keep open. A range such as 8000-8100 is also supported.'));
		o.datatype = 'or(port, portrange)';
		o.rmempty = false;
		o.editable = true;
		o.modalonly = false;

		o = s.option(form.DummyValue, '_external_ip', _('External IP'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _statusValue(data, section_id, 'ip'); };

		o = s.option(form.DummyValue, '_external_port', _('External Port'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _statusValue(data, section_id, 'port'); };

		o = s.option(form.DummyValue, '_state', _('State'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _stateValue(data, section_id); };

		o = s.option(form.Value, 'description', _('Description'),
			_('Optional note to identify this mapping.'));
		o.modalonly = true;

		o = s.option(form.ListValue, 'family', _('Restrict to address family'));
		o.modalonly = true;
		o.value('', _('IPv4 and IPv6'));
		o.value('ipv4', _('IPv4 only'));
		o.value('ipv6', _('IPv6 only'));

		o = s.option(widgets.NetworkSelect, 'interface', _('Interface'));
		o.modalonly = true;

		o = s.option(form.Value, 'interval', _('Keep-alive interval'),
			_('Seconds between keep-alive packets. Leave empty to use the natmap default.'));
		o.datatype = 'and(uinteger, min(1))';
		o.modalonly = true;

		o = s.option(form.Value, 'stun_cycle', _('STUN check cycle'),
			_('For UDP mode. Check the mapping every N keep-alive intervals.'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o.depends('udp_mode', '1');

		o = s.option(form.Value, 'stun_server', _('STUN server'),
			_('Host or address, optionally with a port.'));
		o.datatype = 'string';
		o.optional = false;
		o.rmempty = false;
		o.modalonly = true;
		o.default = 'turn.cloudflare.com';

		o = s.option(form.Value, 'http_server', _('HTTP server'),
			_('For TCP mode. A public HTTP server used to hold the bound port.') + '<br />' +
			_('Replace the example.com placeholder with a server you trust.'));
		o.datatype = 'string';
		o.optional = false;
		o.rmempty = false;
		o.modalonly = true;
		o.default = 'example.com';
		o.depends('udp_mode', '0');

		o = s.option(form.Value, 'fwmark', _('Fwmark'),
			_('Mark STUN/HTTP outbound traffic, for example 0x1 or 1.'));
		o.datatype = 'string';
		o.modalonly = true;

		o = s.option(form.Flag, 'port_random', _('Randomly allocation ports'),
			_('With a single bind port natmap uses any free port; with a range it picks a random port inside the range.'));
		o.modalonly = true;

		o = s.option(form.Flag, '_forward_mode', _('Forward mode'),
			_('Let natmap accept incoming connections and forward them to a local target.'));
		o.modalonly = true;
		o.ucioption = 'forward_target';
		o.load = function (section_id) {
			return this.super('load', section_id) ? '1' : '0';
		};
		o.write = function (section_id, formvalue) {};

		o = s.option(form.Value, 'forward_target', _('Forward target'),
			_('Destination host reachable from this device.'));
		o.datatype = 'host';
		o.modalonly = true;
		o.depends('_forward_mode', '1');

		o = s.option(form.Value, 'forward_port', _('Forward target port'),
			_('Destination TCP/UDP port. Set to 0 to reuse the public port.'));
		o.datatype = 'or(port, "0")';
		o.default = '0';
		o.modalonly = true;
		o.depends('_forward_mode', '1');

		o = s.option(form.Value, 'forward_timeout', _('Forward timeout'),
			_('Idle timeout in seconds for forwarded connections.'));
		o.datatype = 'and(uinteger, min(1))';
		o.modalonly = true;
		o.depends('_forward_mode', '1');

		o = s.option(form.Value, 'forward_congestion', _('Congestion control'),
			_('For TCP mode. TCP congestion control algorithm used by natmap.'));
		o.datatype = 'string';
		o.modalonly = true;
		o.depends({ '_forward_mode': '1', 'udp_mode': '0' });

		o = s.option(form.Value, 'notify_script', _('Notify script'),
			_('Executed when the mapped address changes.') + '<br />' +
			_('Arguments: public address, public port, IP4P, bind port, protocol, private address.'));
		o.datatype = 'string';
		o.modalonly = true;

		o = s.option(form.Flag, 'log_stdout', _('Log stdout'));
		o.default = '1';
		o.modalonly = true;

		o = s.option(form.Flag, 'log_stderr', _('Log stderr'));
		o.default = '1';
		o.modalonly = true;

		return m.render().then(function (mapNode) {
			return E('div', { 'class': 'nm-ui' }, [
				nmStyle(),
				_renderRuntime(data),
				mapNode,
				E('div', { 'class': 'cbi-page-actions nm-actions' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-apply',
						'click': function () { location.reload(); }
					}, [ _('Refresh') ])
				])
			]);
		});
	}
});
