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

function _cell(value) {
	return E('td', { 'class': 'td' }, [ value == null ? '' : String(value) ]);
}

function _badge(text, ok) {
	return E('span', {
		'style': 'font-weight:bold;color:var(%s, %s)'.format(
			ok ? '--success-color-high' : '--error-color-high',
			ok ? '#2e7d32' : '#c62828')
	}, [ (ok ? '\u2713 ' : '\u2717 ') + text ]);
}

function _table(headers, rows) {
	const head = E('tr', { 'class': 'tr table-titles' },
		headers.map(function (h) { return E('th', { 'class': 'th' }, [ h ]); }));

	return E('table', { 'class': 'table cbi-section-table' }, [ head ].concat(rows));
}

function _renderRuntime(data) {
	const rows = data.names.map(function (n) {
		const inst = data.instances[n] || {};
		const st = data.status[n] || {};

		return E('tr', { 'class': 'tr' }, [
			_cell(n),
			E('td', { 'class': 'td' }, [
				_badge(inst.running ? _('Running') : _('Stopped'), !!inst.running)
			]),
			_cell(inst.pid || ''),
			_cell(data.durations[n] || ''),
			_cell(st.protocol ? st.protocol.toUpperCase() : ''),
			_cell(st.ip || ''),
			_cell(st.port || ''),
			_cell(st.ip4p || ''),
			_cell(st.private_addr || ''),
			_cell(st.private_port || '')
		]);
	});

	const body = rows.length > 0
		? _table([
			_('Instance'), _('State'), _('PID'), _('Uptime'), _('Protocol'),
			_('External IP'), _('External Port'), _('IP4P'),
			_('Private Address'), _('Bind Port')
		], rows)
		: E('div', { 'class': 'cbi-section-descr' }, _('No running NATMap instances.'));

	return E('div', { 'class': 'cbi-section cbi-tblsection' }, [
		E('h3', {}, [ _('Runtime Status') ]),
		E('div', { 'class': 'cbi-section-descr' },
			_('Mapped addresses are published by natmap-nn into %s.').format('<code>' + STATUS_PATH + '</code>')),
		body
	]);
}

function _statusValue(data, section_id, key) {
	const st = data.status[section_id] || {};
	return st[key] || '';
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

		o = s.option(form.DummyValue, '_ip4p', _('IP4P'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _statusValue(data, section_id, 'ip4p'); };

		o = s.option(form.DummyValue, '_private_addr', _('Private Address'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _statusValue(data, section_id, 'private_addr'); };

		o = s.option(form.DummyValue, '_private_port', _('Actual Bind Port'));
		o.editable = true;
		o.modalonly = false;
		o.textvalue = function (section_id) { return _statusValue(data, section_id, 'private_port'); };

		return m.render().then(function (mapNode) {
			return E('div', {}, [
				_renderRuntime(data),
				mapNode,
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-apply',
						'click': function () { location.reload(); }
					}, [ _('Refresh') ])
				])
			]);
		});
	}
});
