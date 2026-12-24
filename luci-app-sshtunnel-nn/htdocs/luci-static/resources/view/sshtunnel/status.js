'use strict';
'require baseclass';
'require fs';
'require rpc';
'require uci';

/*
 * Shared runtime information for the sshtunnel views.
 *
 * All data is collected through read-only ubus/file ACLs:
 *   - service.list  -> procd instances (running, pid, command)
 *   - log.read      -> recent syslog entries
 *   - /proc/net/tcp, /proc/net/tcp6 -> listening TCP ports
 *   - /proc/<pid>/stat, /proc/uptime -> process uptime
 *
 * Every RPC is wrapped in L.resolveDefault() so a missing ACL grant or an
 * older rpcd degrades to "status unavailable" instead of breaking the whole
 * configuration page.
 */

const callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: [ 'name' ],
	expect: {}
});

const callLogRead = rpc.declare({
	object: 'log',
	method: 'read',
	params: [ 'lines', 'stream', 'oneshot' ],
	expect: { log: [] }
});

const SERVICE_NAME = 'sshtunnel-nn';

/* /proc/<pid>/stat starttime is expressed in clock ticks since boot. Linux
 * exposes USER_HZ, which is 100 on essentially every OpenWrt target. */
const CLK_TCK = 100;

var ST_STYLE = [
	'.st-ui { display: flex; flex-direction: column; gap: .85rem; min-width: 0; max-width: 100%; }',
	'.st-ui, .st-ui * { box-sizing: border-box; }',
	'.st-ui .st-card { border: 1px solid var(--border-color-medium, rgba(127,127,127,.28)); border-radius: 10px; background: var(--background-color-high, rgba(127,127,127,.04)); margin: 0; padding: .15rem .1rem .35rem; min-width: 0; max-width: 100%; overflow: hidden; }',
	'.st-ui .st-card > h3 { margin: .7rem .85rem .25rem; font-size: 1rem; font-weight: 600; }',
	'.st-ui .st-card > .cbi-section-descr { margin: 0 .85rem .6rem; }',
	'.st-ui .st-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: .55rem; }',
	'.st-ui .st-summary-item { border: 1px solid var(--border-color-medium, rgba(127,127,127,.28)); border-radius: 8px; padding: .5rem .7rem; background: var(--background-color-high, rgba(127,127,127,.05)); min-width: 0; max-width: 100%; overflow-wrap: anywhere; }',
	'.st-ui .st-summary-label { display: block; font-size: .78rem; opacity: .75; margin-bottom: .2rem; }',
	'.st-ui .st-summary-value { display: block; font-weight: 600; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }',
	'.st-ui .st-summary-link { grid-column: 1 / -1; display: flex; justify-content: flex-end; }',
	'.st-ui .st-table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }',
	'.st-ui table.st-table { width: 100%; border-collapse: collapse; margin: 0; font-size: .92rem; }',
	'.st-ui table.st-table th { text-align: left; padding: .5rem .85rem; font-size: .82rem; font-weight: 600; opacity: .78; border-bottom: 1px solid var(--border-color-low, rgba(127,127,127,.18)); white-space: nowrap; }',
	'.st-ui table.st-table td { padding: .5rem .85rem; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); vertical-align: top; word-break: break-word; }',
	'.st-ui table.st-table tbody tr:first-child td { border-top: none; }',
	'.st-ui table.st-table tbody tr:nth-child(even) td { background: rgba(127,127,127,.045); }',
	'.st-ui table.st-table.st-wide { min-width: 720px; }',
	'.st-ui table.st-table code { font-size: .88em; word-break: break-all; }',
	'.st-ui .st-badge { display: inline-block; padding: .05rem .5rem; border-radius: 999px; border: 1px solid transparent; font-size: .82em; font-weight: 600; line-height: 1.5; white-space: normal; max-width: 100%; overflow-wrap: anywhere; }',
	'.st-ui .st-badge-ok { color: var(--success-color-high, #2e7d32); background: rgba(46,125,50,.12); border-color: rgba(46,125,50,.35); }',
	'.st-ui .st-badge-bad { color: var(--error-color-high, #c62828); background: rgba(198,40,40,.12); border-color: rgba(198,40,40,.35); }',
	'.st-ui .st-items { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: .65rem; padding: 0 .6rem .65rem; }',
	'.st-ui .st-item { border: 1px solid var(--border-color-medium, rgba(127,127,127,.26)); border-radius: 8px; background: var(--background-color-high, rgba(127,127,127,.05)); padding: .6rem .75rem; min-width: 0; max-width: 100%; overflow: hidden; overflow-wrap: anywhere; }',
	'.st-ui .st-item-head { display: flex; align-items: center; justify-content: space-between; gap: .6rem; margin-bottom: .45rem; font-weight: 600; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }',
	'.st-ui .st-item-head > * { min-width: 0; max-width: 100%; }',
	'.st-ui .st-kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: .35rem .75rem; }',
	'.st-ui .st-kv { min-width: 0; }',
	'.st-ui .st-kv-label { display: block; font-size: .75rem; line-height: 1.2; opacity: .75; margin-bottom: .1rem; }',
	'.st-ui .st-kv-value { display: block; font-size: .9rem; word-break: break-word; overflow-wrap: anywhere; min-width: 0; }',
	'.st-ui .st-block { margin-top: .5rem; padding-top: .45rem; border-top: 1px dashed var(--border-color-low, rgba(127,127,127,.2)); }',
	'.st-ui .st-block-label { font-size: .75rem; opacity: .75; margin-bottom: .2rem; }',
	'.st-ui .st-code-block { display: block; margin: 0; padding: .35rem .45rem; border-radius: 6px; background: rgba(127,127,127,.10); font-family: var(--font-family-monospace, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace); font-size: .82em; line-height: 1.4; white-space: pre-wrap; word-break: break-all; overflow-wrap: anywhere; max-width: 100%; max-height: 9rem; overflow: auto; }',
	'.st-ui .st-log-list { display: flex; flex-direction: column; gap: .45rem; padding: 0 .6rem .6rem; }',
	'.st-ui .st-log-item { border: 1px solid var(--border-color-medium, rgba(127,127,127,.24)); border-radius: 8px; background: var(--background-color-high, rgba(127,127,127,.04)); padding: .45rem .65rem; min-width: 0; max-width: 100%; overflow: hidden; overflow-wrap: anywhere; }',
	'.st-ui .st-log-head { display: flex; flex-wrap: wrap; justify-content: space-between; gap: .35rem .75rem; font-size: .75rem; opacity: .8; margin-bottom: .2rem; }',
	'.st-ui .st-log-msg { display: block; margin: 0; padding: 0; background: none; font-family: var(--font-family-monospace, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace); font-size: .82em; line-height: 1.45; white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere; max-width: 100%; }',
	'@media (max-width: 640px) {',
	'  .st-ui { gap: .7rem; }',
	'  .st-ui .st-card > h3 { margin: .65rem .7rem .2rem; }',
	'  .st-ui .st-card > .cbi-section-descr { margin: 0 .7rem .55rem; }',
	'  .st-ui .st-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem; }',
	'  .st-ui .st-summary-link { justify-content: stretch; }',
	'  .st-ui .st-summary-link .btn { width: 100%; }',
	'  .st-ui .st-items { grid-template-columns: 1fr; padding: 0 .55rem .55rem; }',
	'  .st-ui .st-kv-grid { grid-template-columns: 1fr; gap: 0; }',
	'  .st-ui .st-kv { display: flex; align-items: flex-start; justify-content: space-between; gap: .75rem; padding: .35rem 0; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); }',
	'  .st-ui .st-kv:first-child { border-top: none; }',
	'  .st-ui .st-kv-label { flex: 0 0 38%; margin-bottom: 0; }',
	'  .st-ui .st-kv-value { flex: 1 1 auto; min-width: 0; text-align: right; }',
	'  .st-ui .st-table-wrap { overflow-x: visible; }',
	'  .st-ui table.st-table.st-wide { min-width: 0; }',
	'  .st-ui table.st-table, .st-ui table.st-table tbody { display: block; width: 100%; }',
	'  .st-ui table.st-table thead { display: none; }',
	'  .st-ui table.st-table tr { display: block; border: 1px solid var(--border-color-medium, rgba(127,127,127,.25)); border-radius: 8px; margin: 0 .6rem .6rem; background: var(--background-color-high, rgba(127,127,127,.04)); overflow: hidden; }',
	'  .st-ui table.st-table tbody tr:nth-child(even) td { background: transparent; }',
	'  .st-ui table.st-table td { display: flex; align-items: flex-start; justify-content: space-between; gap: .85rem; border: none; border-top: 1px solid var(--border-color-low, rgba(127,127,127,.14)); padding: .45rem .7rem; text-align: right; }',
	'  .st-ui table.st-table tr td:first-child { border-top: none; }',
	'  .st-ui table.st-table td::before { content: attr(data-label); flex: 0 0 38%; text-align: left; font-weight: 600; opacity: .75; word-break: break-word; }',
	'  .st-ui table.st-table td > * { min-width: 0; }',
	'  .st-ui .st-actions .btn { width: 100%; }',
	'}'
].join('\n');

function _style() {
	return E('style', {}, ST_STYLE);
}

function _parseListeningPorts(lines4, lines6) {
	const ports = new Set();

	for (let line of lines4.concat(lines6)) {
		const f = line.trim().split(/\s+/);
		/* sl local_address rem_address st ... ; st 0A == TCP_LISTEN */
		if (f.length < 4 || f[3] !== '0A')
			continue;

		const local = f[1].split(':');
		if (local.length < 2)
			continue;

		const port = parseInt(local[1], 16);
		if (!isNaN(port))
			ports.add(port);
	}

	return ports;
}

function _readStartTime(pid) {
	if (!pid || isNaN(parseInt(pid, 10)))
		return Promise.resolve(null);

	return L.resolveDefault(fs.read('/proc/%s/stat'.format(pid)), '').then(function (s) {
		/* comm is wrapped in parentheses and may contain spaces, so split
		 * after the last ')' and index from field 3 onwards. Field 22
		 * (starttime) therefore has index 19. */
		const i = s.lastIndexOf(')');
		if (i < 0)
			return null;

		const f = s.substring(i + 2).trim().split(/\s+/);
		const t = f.length > 19 ? parseInt(f[19], 10) : NaN;
		return isNaN(t) ? null : t;
	});
}

/* Keep our own logger output as well as the stderr of the ssh child. procd
 * forwards child stderr to syslog with a "sh[<pid>]:" tag whose pid is the
 * procd instance pid, so those diagnostics can be matched exactly instead of
 * pulling in every unrelated sshd line. */
function _filterLog(entries, pids) {
	if (!Array.isArray(entries))
		return [];

	return entries.filter(function (e) {
		if (!e || typeof e.msg !== 'string')
			return false;
		if (/sshtunnel/i.test(e.msg))
			return true;

		const m = /\bsh\[(\d+)\]:/.exec(e.msg);
		return !!(m && pids && pids.has(m[1]));
	}).map(function (e) {
		return {
			time: e.time,
			priority: e.priority,
			msg: e.msg
		};
	});
}

function _collectTunnels() {
	const out = [];
	const types = [ 'tunnelR', 'tunnelL', 'tunnelD', 'tunnelW' ];

	for (let type of types) {
		uci.sections('sshtunnel', type, function (s, sid) {
			out.push({
				type: type,
				name: sid || s['.name'] || '',
				server: s.server || '',
				enabled: (s.enabled === undefined || s.enabled === null) ? true : (s.enabled !== '0'),
				localaddress: s.localaddress || '',
				localport: s.localport || '',
				remoteaddress: s.remoteaddress || '',
				remoteport: s.remoteport || '',
				vpntype: s.vpntype || '',
				localdev: s.localdev || 'any',
				remotedev: s.remotedev || 'any'
			});
		});
	}

	return out;
}

function _collectServers(tunnels) {
	const out = [];

	uci.sections('sshtunnel', 'server', function (s, sid) {
		const name = sid || s['.name'] || '';
		out.push({
			name: name,
			enabled: (s.enabled === undefined || s.enabled === null) ? true : (s.enabled !== '0'),
			hostname: s.hostname || '',
			user: s.user || '',
			port: s.port || '',
			identityfile: s.IdentityFile || '',
			retrydelay: s.retrydelay || '',
			proxycommand: s.ProxyCommand || '',
			tunnels: tunnels.filter(function (t) { return t.server === name; }).length,
			client: null,
			prog: null
		});
	});

	return out;
}

/* Fallback used when the startup log has already scrolled out of the ring
 * buffer. The procd command is:
 *   /bin/sh -c <watch-script> sshtunnel-watch "$PROG" "$ARGS" ...
 * PROG alone is not enough because /usr/bin/ssh is often a dbclient symlink.
 * The init script passes "-nN" for OpenSSH and "-N" for Dropbear, so ARGS
 * disambiguates the two without executing anything. */
function _clientFromCommand(command) {
	if (!Array.isArray(command))
		return null;

	let prog = '', args = '';
	for (let i = 0; i < command.length - 1; i++) {
		if (command[i] === 'sshtunnel-watch') {
			prog = String(command[i + 1] || '');
			args = String(command[i + 2] || '');
			break;
		}
	}

	if (/\bdbclient\b/.test(prog))
		return 'dropbear';
	if (/\bssh\b/.test(prog)) {
		if (/(^|\s)-nN(\s|$)/.test(args)) return 'openssh';
		if (/(^|\s)-N(\s|$)/.test(args)) return 'dropbear';
	}
	return null;
}

/* The init script logs "server <name>: using <prog> (<client>)" once per
 * instance on start. Prefer that over guessing from the binary path, since
 * /usr/bin/ssh is often a symlink to dbclient. */
function _clientFromLog(logs) {
	for (let i = logs.length - 1; i >= 0; i--) {
		const m = /using\s+(\S+)\s+\((\w+)\)/.exec(logs[i].msg);
		if (m)
			return { client: m[2], prog: m[1] };
	}
	return null;
}

/* The init script logs "server <name>: using <prog> (<client>)" once per
 * instance. Match the server name first so a mixed OpenSSH/Dropbear setup is
 * reported correctly instead of inheriting one global client. */
function _clientFromLogForServer(logs, server) {
	const prefix = 'server ' + server + ': using ';

	for (let i = logs.length - 1; i >= 0; i--) {
		const msg = logs[i].msg || '';
		const idx = msg.indexOf(prefix);
		if (idx < 0)
			continue;

		const m = /^(\S+)\s+\((\w+)\)/.exec(msg.substring(idx + prefix.length));
		if (m)
			return { client: m[2], prog: m[1] };
	}
	return null;
}

function _formatDuration(sec) {
	if (sec == null || !isFinite(sec) || sec < 0)
		return null;

	sec = Math.floor(sec);
	const d = Math.floor(sec / 86400);
	const h = Math.floor((sec % 86400) / 3600);
	const m = Math.floor((sec % 3600) / 60);
	const s = sec % 60;

	if (d > 0) return d + 'd ' + h + 'h';
	if (h > 0) return h + 'h ' + m + 'm';
	if (m > 0) return m + 'm ' + s + 's';
	return s + 's';
}

function _formatTime(ms) {
	if (!ms || isNaN(ms))
		return '';

	try {
		return new Date(Number(ms)).toLocaleString();
	} catch (e) {
		return '';
	}
}

const FACILITIES = [
	'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news',
	'uucp', 'cron', 'authpriv', 'ftp', 'ntp', 'logaudit', 'logalert',
	'clock', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5',
	'local6', 'local7'
];

const SEVERITIES = [
	'emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'
];

function _priorityText(priority) {
	if (priority == null || isNaN(priority))
		return '';

	const p = Number(priority);
	return (FACILITIES[Math.floor(p / 8)] || '?') + '.' + (SEVERITIES[p % 8] || '?');
}

function load() {
	return Promise.all([
		L.resolveDefault(callServiceList(SERVICE_NAME), {}),
		L.resolveDefault(callLogRead(200, false, true), []),
		L.resolveDefault(fs.lines('/proc/net/tcp'), []),
		L.resolveDefault(fs.lines('/proc/net/tcp6'), []),
		L.resolveDefault(fs.trimmed('/proc/uptime'), '0 0'),
		L.resolveDefault(uci.load('sshtunnel'), null)
	]).then(function (res) {
		const svc = (res[0] && res[0][SERVICE_NAME]) || {};
		const instances = (L.isObject(svc.instances)) ? svc.instances : {};
		const names = Object.keys(instances);

		const pids = new Set();
		for (let n of names) {
			const p = parseInt(instances[n].pid, 10);
			if (p > 0)
				pids.add(String(p));
		}

		const logs = _filterLog(res[1], pids);
		const ports = _parseListeningPorts(res[2], res[3]);
		const uptime = parseFloat(String(res[4] || '0').split(/\s+/)[0]) || 0;
		const tunnels = _collectTunnels();
		const servers = _collectServers(tunnels);

		/* Only local/dynamic forwards bind a TCP port on this device. Counting
		 * those is more useful than reporting every system-wide listener. */
		const tunnelListening = new Set();
		for (let t of tunnels) {
			if (!t.enabled || (t.type !== 'tunnelL' && t.type !== 'tunnelD'))
				continue;
			const inst = instances[t.server];
			if (!inst || !inst.running)
				continue;
			const p = parseInt(t.localport, 10);
			if (!isNaN(p) && ports.has(p))
				tunnelListening.add(p);
		}

		return Promise.all(names.map(function (n) {
			return _readStartTime(instances[n].pid).then(function (t) {
				return [ n, t ];
			});
		})).then(function (pairs) {
			const startTimes = {};
			for (let p of pairs)
				startTimes[p[0]] = p[1];

			const detected = _clientFromLog(logs);
			let client = detected ? detected.client : null;
			let prog = detected ? detected.prog : null;

			if (!client) {
				for (let n of names)
					if (!client) client = _clientFromCommand(instances[n].command);
			}

			const clientsByServer = {};
			for (let s of servers) {
				const fromLog = _clientFromLogForServer(logs, s.name);
				const fromCommand = _clientFromCommand(instances[s.name] && instances[s.name].command);
				const detectedServer = fromLog || fromCommand;

				s.client = detectedServer ? detectedServer.client : null;
				s.prog = detectedServer ? detectedServer.prog : null;
				clientsByServer[s.name] = s.client;
			}

			const durations = {};
			for (let n of names) {
				const t = startTimes[n];
				durations[n] = (t != null && uptime > 0)
					? _formatDuration(uptime - t / CLK_TCK) : null;
			}

			return {
				available: names.length > 0 || logs.length > 0,
				service: svc,
				instances: instances,
				names: names,
				logs: logs,
				ports: ports,
				tunnelListening: tunnelListening,
				tunnels: tunnels,
				servers: servers,
				clientsByServer: clientsByServer,
				client: client,
				prog: prog,
				durations: durations
			};
		});
	});
}

function _badge(text, ok) {
	/* The leading symbol keeps the state distinguishable without colour. */
	return E('span', {
		'class': 'st-badge ' + (ok ? 'st-badge-ok' : 'st-badge-bad')
	}, [ (ok ? '\u2713 ' : '\u2717 ') + text ]);
}

/* dom.append() only iterates one array level; flatten nested child arrays
 * so conditional fragments can be composed inline. */
function _flatten(items) {
	const out = [];
	for (let item of items) {
		if (Array.isArray(item))
			out.push(..._flatten(item));
		else if (item !== null && item !== undefined && item !== '')
			out.push(item);
	}
	return out;
}

function _section(title, descr, body) {
	const nodes = [ E('h3', {}, [ title ]) ];
	if (descr)
		nodes.push(E('div', { 'class': 'cbi-section-descr' },
			Array.isArray(descr) ? _flatten(descr) : descr));
	nodes.push(body);
	return E('div', { 'class': 'st-card' }, nodes);
}

function _forwardSpec(t) {
	switch (t.type) {
		case 'tunnelR':
			return '-R %s:%s:%s:%s'.format(
				t.remoteaddress || '*', t.remoteport, t.localaddress, t.localport);
		case 'tunnelL':
			return '-L %s:%s:%s:%s'.format(
				t.localaddress, t.localport, t.remoteaddress, t.remoteport);
		case 'tunnelD':
			return '-D %s:%s'.format(t.localaddress, t.localport);
		case 'tunnelW':
			return '-o Tunnel=%s -w %s:%s'.format(t.vpntype, t.localdev || 'any', t.remotedev || 'any');
		default:
			return '';
	}
}

function _tunnelState(t, data) {
	if (!t.enabled)
		return { text: _('Disabled'), ok: false };

	const inst = data.instances[t.server];
	if (!inst || !inst.running)
		return { text: _('Not running'), ok: false };

	/* Only local and dynamic forwards listen on a local TCP port. Remote
	 * forwards are bound on the peer and VPN tunnels use tun/tap devices,
	 * so neither can be probed locally. */
	if (t.type === 'tunnelR')
		return { text: _('Active (remote side)'), ok: true };
	if (t.type === 'tunnelW')
		return { text: _('Active (tun/tap)'), ok: true };

	const port = parseInt(t.localport, 10);
	if (!isNaN(port) && data.ports.has(port))
		return { text: _('Listening'), ok: true };

	return { text: _('Not listening'), ok: false };
}

function _summaryItem(label, value) {
	return E('div', { 'class': 'st-summary-item' }, [
		E('span', { 'class': 'st-summary-label' }, label),
		E('span', { 'class': 'st-summary-value' }, [
			value && value.nodeType ? value : String(value)
		])
	]);
}

function _kv(label, value) {
	return E('div', { 'class': 'st-kv' }, [
		E('span', { 'class': 'st-kv-label' }, label),
		E('span', { 'class': 'st-kv-value' }, [
			value && value.nodeType ? value :
				String(value == null || value === '' ? '-' : value)
		])
	]);
}

function _codeBlock(label, value) {
	return E('div', { 'class': 'st-block' }, [
		E('div', { 'class': 'st-block-label' }, label),
		E('code', { 'class': 'st-code-block' }, value || '-')
	]);
}

function _clientLabel(client) {
	return (client === 'dropbear') ? 'Dropbear dbclient'
		: (client === 'openssh') ? 'OpenSSH' : _('Unknown');
}

/* Lightweight one-line summary shared by the Servers and SSH Tunnels pages. */
function renderSummary(data) {
	if (!data.available)
		return E('div', { 'class': 'st-ui' }, [
			_style(),
			E('div', { 'class': 'st-card' }, [
				E('div', { 'class': 'cbi-section-descr' }, [
					_('Runtime status unavailable.') + ' ',
					E('a', { 'href': L.url('admin/services/sshtunnel-nn/ssh_status') }, _('Open status page'))
				])
			])
		]);

	const running = data.names.filter(function (n) {
		return data.instances[n] && data.instances[n].running;
	}).length;
	const enabledServers = (data.servers || []).filter(function (s) { return s.enabled; }).length;

	const statusText = running > 0
		? _('Running (%s instance(s))').format(running)
		: _('Not running');

	const clientText = _clientLabel(data.client);

	return E('div', { 'class': 'st-ui' }, [
		_style(),
		E('div', { 'class': 'st-summary' }, [
			_summaryItem(_('Service'), _badge(statusText, running > 0)),
			_summaryItem(_('Servers'), String(enabledServers)),
			_summaryItem(_('Client'), clientText),
			_summaryItem(_('Listening ports'), String(data.tunnelListening.size)),
			_summaryItem(_('Log entries'), String(data.logs.length)),
			E('div', { 'class': 'st-summary-link' }, [
				E('a', {
					'class': 'btn cbi-button cbi-button-neutral',
					'href': L.url('admin/services/sshtunnel-nn/ssh_status')
				}, _('Open status page'))
			])
		])
	]);
}

/* Forwarding status table, reused by the status page and the tunnels page. */
function renderForwardingTable(data) {
	const items = data.tunnels.map(function (t) {
		const state = _tunnelState(t, data);

		return E('div', { 'class': 'st-item' }, [
			E('div', { 'class': 'st-item-head' }, [
				E('span', {}, t.name),
				_badge(state.text, state.ok)
			]),
			E('div', { 'class': 'st-kv-grid' }, [
				_kv(_('Type'), t.type.replace('tunnel', '')),
				_kv(_('Server'), t.server)
			]),
			_codeBlock(_('Forward'), _forwardSpec(t))
		]);
	});

	const body = items.length > 0
		? E('div', { 'class': 'st-items' }, items)
		: E('div', { 'class': 'cbi-section-descr' }, _('No tunnels configured.'));

	return E('div', { 'class': 'st-ui' }, [
		_style(),
		_section(_('Forwarding Status'),
			_('Local and dynamic forwards are checked against the listening TCP ports on this device. Remote forwards are bound on the peer and cannot be probed locally.'),
			body)
	]);
}

/* Full diagnostics page body. */
function renderFull(data) {
	const nodes = [];

	if (!data.available) {
		nodes.push(E('div', { 'class': 'st-card' }, [
			E('h3', {}, [ _('Service Status') ]),
			E('div', { 'class': 'cbi-section-descr' },
				_('Runtime status unavailable. The service may be stopped or the ACL permissions may be missing.'))
		]));
	}

	/* service / instances */
	const icards = data.names.map(function (n) {
		const inst = data.instances[n] || {};
		const cmd = Array.isArray(inst.command) ? inst.command.join(' ') : String(inst.command || '');

		return E('div', { 'class': 'st-item' }, [
			E('div', { 'class': 'st-item-head' }, [
				E('span', {}, n),
				_badge(inst.running ? _('Running') : _('Stopped'), !!inst.running)
			]),
			E('div', { 'class': 'st-kv-grid' }, [
				_kv(_('PID'), inst.pid || '-'),
				_kv(_('Uptime'), data.durations[n] || '-'),
				_kv(_('Client'), data.clientsByServer[n] || _('Unknown'))
			]),
			_codeBlock(_('Command Line'), cmd)
		]);
	});

	const clientText = _clientLabel(data.client);

	const itable = icards.length > 0
		? E('div', { 'class': 'st-items' }, icards)
		: E('div', { 'class': 'cbi-section-descr' }, _('No running instances.'));

	nodes.push(_section(_('Service Status'), [
		E('strong', {}, [ _('Service') + ': ' ]), SERVICE_NAME, ' \u00b7 ',
		E('strong', {}, [ _('Client') + ': ' ]), clientText,
		data.prog ? [ ' \u00b7 ', E('strong', {}, [ _('Program') + ': ' ]), data.prog ] : ''
	], itable));

	/* configured servers */
	const scards = (data.servers || []).map(function (s) {
		return E('div', { 'class': 'st-item' }, [
			E('div', { 'class': 'st-item-head' }, [
				E('span', {}, s.name),
				_badge(s.enabled ? _('Enabled') : _('Disabled'), s.enabled)
			]),
			E('div', { 'class': 'st-kv-grid' }, [
				_kv(_('Hostname'), s.hostname || '-'),
				_kv(_('User'), s.user || 'root'),
				_kv(_('Port'), s.port || '22'),
				_kv(_('Identity Key'), s.identityfile || _('Default')),
				_kv(_('Retry delay'), s.retrydelay ? s.retrydelay + 's' : _('Default')),
				_kv(_('Client'), _clientLabel(s.client))
			]),
			_codeBlock(_('Proxy tunnel command'), s.proxycommand)
		]);
	});

	const stable = scards.length > 0
		? E('div', { 'class': 'st-items' }, scards)
		: E('div', { 'class': 'cbi-section-descr' }, _('No servers configured.'));

	nodes.push(_section(_('Server Configuration'),
		_('Configured servers with detected SSH client and retry settings.'),
		stable));

	nodes.push(renderForwardingTable(data));

	/* recent log */
	const litems = data.logs.slice(-60).reverse().map(function (e) {
		return E('div', { 'class': 'st-log-item' }, [
			E('div', { 'class': 'st-log-head' }, [
				E('span', {}, _formatTime(e.time)),
				E('span', {}, _priorityText(e.priority))
			]),
			E('code', { 'class': 'st-log-msg' }, e.msg)
		]);
	});

	const ltable = litems.length > 0
		? E('div', { 'class': 'st-log-list' }, litems)
		: E('div', { 'class': 'cbi-section-descr' }, _('No log entries found.'));

	nodes.push(_section(_('Recent Log'),
		_('Most recent sshtunnel syslog entries (newest first).'), ltable));

	nodes.push(E('div', { 'class': 'cbi-page-actions st-actions' }, [
		E('button', {
			'class': 'btn cbi-button cbi-button-apply',
			'click': function () { location.reload(); }
		}, [ _('Refresh') ])
	]));

	return E('div', { 'class': 'st-ui' }, [ _style() ].concat(nodes));
}

/* LuCI's require() expects every module factory to yield a baseclass
 * subclass; it instantiates the class and injects that instance into the
 * views which require it. Returning a plain object would fail the
 * Class.isSubclass() check with "factory yields invalid constructor". */
return baseclass.extend({
	load: load,
	renderSummary: renderSummary,
	renderForwardingTable: renderForwardingTable,
	renderFull: renderFull
});
