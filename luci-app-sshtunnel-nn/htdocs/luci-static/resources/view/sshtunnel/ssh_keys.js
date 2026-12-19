'use strict';
'require form';
'require fs';
'require ui';
'require view';

let allSshKeys = {};
let hasSshKeygen = false;

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load() {
		return L.resolveDefault(fs.list('/root/.ssh/'), []).then(function (entries) {
			const tasks = [
				// detect if OpenSSH ssh-keygen is installed
				L.resolveDefault(fs.stat('/usr/bin/ssh-keygen'), {}),
			];
			const sshKeyNames = _findAllPossibleIdKeys(entries);

			// read pub keys and their fingerprints
			for (let sshKeyName of sshKeyNames) {
				const sshPubKeyName = sshKeyName + '.pub';
				tasks.push(Promise.resolve(sshKeyName));
				tasks.push(_loadPublicKey(sshPubKeyName));
				tasks.push(_loadFingerprint(sshPubKeyName));
			}
			return Promise.all(tasks);
		});
	},

	render(data) {
		hasSshKeygen = data[0].type === 'file';
		const sshKeys = _splitSshKeys(data.splice(1));

		let m, s;

		m = new form.Map('sshtunnel', _('SSH Tunnels'),
			_('This configures <a %s>SSH Tunnels</a>.')
				.format('href="https://openwrt.org/docs/guide-user/services/ssh/sshtunnel"')
		);

		s = m.section(form.GridSection, 'sshtunnel', _('SSH Keys'));
		s.render = L.bind(_renderSshKeys, this, sshKeys);

		return m.render();
	},
});

function _findAllPossibleIdKeys(entries) {
	const sshKeyNames = new Set();
	const fileNames = entries.filter(item => item.type === 'file').map(item => item.name);
	for (let fileName of fileNames) {
		// a key file should have a corresponding .pub file
		if (fileName.endsWith('.pub')) {
			const sshKeyName = fileName.slice(0, -4);
			// if such a key exists then add it
			if (fileNames.includes(sshKeyName)) {
				sshKeyNames.add(sshKeyName);
			}
		} else {
			// or at least it should start with id_ e.g. id_dropbear
			if (fileName.startsWith('id_')) {
				const sshKeyName = fileName;
				sshKeyNames.add(sshKeyName);
			}
		}
	}
	return Array.from(sshKeyNames);
}

function _splitSshKeys(sshFiles) {
	const sshKeys = {};
	for (let i = 0; i < sshFiles.length; i += 3) {
		const sshKeyName = sshFiles[i];
		const sshPub = sshFiles[i + 1];
		const fingerprint = sshFiles[i + 2];

		const children = [ E('code', {}, sshPub) ];
		if (fingerprint)
			children.push(E('div', { 'class': 'cbi-section-descr' }, [ fingerprint ]));

		sshKeys[sshKeyName] = E('small', {}, children);
	}
	allSshKeys = sshKeys;
	return sshKeys;
}

function _renderSshKeys(sshKeys) {
	const entries = Object.entries(sshKeys);
	const trs = [];
	for (let i = 0; i < entries.length; i++) {
		trs.push(E('tr', {'class': 'tr'}, [
			E('td', {'class': 'td'}, [entries[i][0]]),
			E('td', {'class': 'td'}, [entries[i][1]])
		]));
	}

	const table = E('table', {'class': 'table cbi-section-table', 'id': 'keys_table'}, [
		E('tr', {'class': 'tr table-titles'}, [
			E('th', {'class': 'th'}, _('Name')),
			E('th', {'class': 'th'}, _('Public Key')),
		])
	].concat(trs));

	const keysBody = (entries.length > 0)
		? table
		: E('div', {'class': 'cbi-section-descr'},
			_('No SSH keys have been found yet. You can generate one below.'));

	const keyGenBtn = E('div', {}, [
		E('h4', _('Generate a new key')),
		E('form', {
			'submit': _handleKeyGenSubmit,
		}, [
			E('label', {}, _('Name') + ': '),
			E('span', {'class': 'control-group'}, [
				E('input', {
					'type': 'text',
					'name': 'keyName',
					'value': 'id_ed25519',
					'pattern': '^[a-zA-Z][a-zA-Z0-9_.@\\-+]+',
					'required': 'required',
					'maxsize': '35',
					'autocomplete': 'off',
				}),
				E('button', {
					'id': 'btnGenerateKey',
					'type': 'submit',
					'class': 'btn cbi-button cbi-button-action',
				}, [_('Generate')])
			])
		])
	]);
	return E('div', {'class': 'cbi-section cbi-tblsection'}, [
		E('h3', _('SSH Keys')),
		E('div', {'class': 'cbi-section-descr'},
			_('Add the pub key to %s or %s.')
				.format('<code>/root/.ssh/authorized_keys</code>', '<code>/etc/dropbear/authorized_keys</code>') + ' ' +
			_('In LuCI you can do that with <a %s>System / Administration / SSH-Keys</a>')
				.format('href="/cgi-bin/luci/admin/system/admin/sshkeys"')
		),
		keysBody, keyGenBtn,
	]);
}

function _handleKeyGenSubmit(event) {
	event.preventDefault();
	let keyName = document.querySelector('input[name="keyName"]').value;
	keyName = keyName.startsWith('id_') ? keyName : 'id_' + keyName;
	if (allSshKeys[keyName]) {
		document.body.scrollTop = document.documentElement.scrollTop = 0;
		ui.addNotification(null, E('p', _('A key with that name already exists.'), 'error'));
		return false;
	}

	let command = '/usr/bin/ssh-keygen';
	let commandArgs = ['-t', 'ed25519', '-q', '-N', '', '-f', '/root/.ssh/' + keyName];
	if (!hasSshKeygen) {
		command = '/usr/bin/dropbearkey';
		commandArgs = ['-t', 'ed25519', '-f', '/root/.ssh/' + keyName];
	}
	fs.exec(command, commandArgs).then(function (res) {
		if (res.code !== 0)
			throw new Error(res.stdout + ' ' + res.stderr);

		// ssh-keygen already creates a 600 private key, but dropbearkey may
		// leave a permissive umask behind. Normalise both files explicitly.
		return fs.exec('/bin/chmod', ['600', '/root/.ssh/' + keyName]);
	}).then(function (res) {
		if (res.code !== 0)
			throw new Error(res.stdout + ' ' + res.stderr);

		if (!hasSshKeygen)
			return { code: 0 };

		return fs.exec('/bin/chmod', ['644', '/root/.ssh/' + keyName + '.pub']);
	}).then(function (res) {
		if (res.code !== 0)
			throw new Error(res.stdout + ' ' + res.stderr);

		// refresh the page to see the new key
		location.reload();
	}).catch(function (e) {
		document.body.scrollTop = document.documentElement.scrollTop = 0;
		ui.addNotification(null, E('p', _('Unable to generate a key: %s').format(e.message)), 'error');
	});
	return false;
}

function _extractPubKeyFromOutput(res) {
	const lines = res.stdout.split('\n');
	for (let line of lines) {
		if (line.startsWith('ssh-')) {
			return line;
		}
	}
	return '';
}

function _loadPublicKey(sshPubKeyName) {
	return fs.read('/root/.ssh/' + sshPubKeyName)
		.catch(() => {
			// If there is no the .pub file then this is probably a Dropbear key e.g. id_dropbear.
			// We can extract it's public key by executing: dropbearkey -y -f /root/.ssh/id_dropbear
			const sshKeyName = sshPubKeyName.substring(0, sshPubKeyName.length - 4);
			return fs.exec('/usr/bin/dropbearkey', ['-y', '-f', '/root/.ssh/' + sshKeyName]).then((res) => {
				if (res.code === 0) {
					return _extractPubKeyFromOutput(res);
				} else {
					console.log('dropbearkey: ' + res.stdout + ' ' + res.stderr);
					return '';
				}
			}).catch(()=> '');
		});
}

function _loadFingerprint(sshPubKeyName) {
	const sshKeyName = sshPubKeyName.substring(0, sshPubKeyName.length - 4);
	const pubPath = '/root/.ssh/' + sshPubKeyName;

	return L.resolveDefault(fs.exec('/usr/bin/ssh-keygen', ['-lf', pubPath]), null).then(function (res) {
		if (res && res.code === 0 && res.stdout) {
			const first = res.stdout.trim().split('\n')[0];
			return first ? _('Fingerprint') + ': ' + first : '';
		}

		// Dropbear keys have no .pub file, but dropbearkey -y prints a
		// "Fingerprint: md5 ..." line together with the public key.
		return L.resolveDefault(fs.exec('/usr/bin/dropbearkey', ['-y', '-f', '/root/.ssh/' + sshKeyName]), null)
			.then(function (res2) {
				if (!res2 || res2.code !== 0)
					return '';
				const m = /Fingerprint:\s*([^\n]+)/i.exec(res2.stdout || '');
				return m ? _('Fingerprint') + ': ' + m[1].trim() : '';
			});
	}).catch(function () {
		return '';
	});
}
