'use strict';
'require baseclass';
'require dom';
'require rpc';
'require ui';

var MAX_DIRECT_TEXT_BYTES = 262144;
var DEFAULT_UPDATE_CRON = '30 3 * * *';
var UPLOAD_PROFILE_PATH = '/tmp/nimbus-upload.json';
var UPLOAD_LIST_PATH = '/tmp/nimbus-upload.txt';
var UPLOAD_BIN_PATH = '/tmp/nimbus-upload.bin';

var callStatus = rpc.declare({
	object: 'luci.nimbus',
	method: 'status'
});

var callApiSecret = rpc.declare({
	object: 'luci.nimbus',
	method: 'api_secret'
});

var callServiceAction = rpc.declare({
	object: 'luci.nimbus',
	method: 'service_action',
	params: [ 'action' ]
});

var callLogRead = rpc.declare({
	object: 'luci.nimbus',
	method: 'log_read',
	params: [ 'lines' ]
});

var callLogClear = rpc.declare({
	object: 'luci.nimbus',
	method: 'log_clear'
});

var callClearCache = rpc.declare({
	object: 'luci.nimbus',
	method: 'clear_cache'
});

var callProfileList = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_list'
});

var callProfileRead = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_read',
	params: [ 'filename' ]
});

var callProfilePreview = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_preview',
	params: [ 'section_id', 'validate' ]
});

var callProfileSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_save',
	params: [ 'filename', 'content', 'from_upload', 'validate' ]
});

var callProfileMetaSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_meta_save',
	params: [
		'section_id',
		'name',
		'type',
		'filename',
		'as_config',
		'url',
		'user_agent',
		'via_proxy',
		'auto_update',
		'update_interval_hours'
	]
});

var callProfileDelete = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_delete',
	params: [ 'section_id' ]
});

var callProfileUpdate = rpc.declare({
	object: 'luci.nimbus',
	method: 'profile_update',
	params: [ 'section_id' ]
});

var callAccessStatus = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_status'
});

var callAccessPolicySave = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_policy_save',
	params: [
		'enabled',
		'default_policy',
		'lan_device_mode',
		'auto_update',
		'update_cron'
	]
});

var callAccessRuleSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_rule_save',
	params: [
		'section_id',
		'name',
		'enabled',
		'match_type',
		'proto',
		'ips',
		'ports',
		'domains',
		'list_id',
		'policy'
	]
});

var callAccessRuleDelete = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_rule_delete',
	params: [ 'section_id' ]
});

var callAccessDeviceSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_device_save',
	params: [
		'section_id',
		'name',
		'enabled',
		'mac',
		'ip',
		'policy'
	]
});

var callAccessDeviceDelete = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_device_delete',
	params: [ 'section_id' ]
});

var callAccessReorder = rpc.declare({
	object: 'luci.nimbus',
	method: 'access_reorder',
	params: [ 'target', 'section_ids' ]
});

var callListSourceSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'list_source_save',
	params: [
		'section_id',
		'name',
		'type',
		'format',
		'enabled',
		'family',
		'filename',
		'url',
		'via_proxy'
	]
});

var callListRead = rpc.declare({
	object: 'luci.nimbus',
	method: 'list_read',
	params: [ 'filename' ]
});

var callListSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'list_save',
	params: [ 'filename', 'content', 'from_upload' ]
});

var callListDelete = rpc.declare({
	object: 'luci.nimbus',
	method: 'list_delete',
	params: [ 'section_id' ]
});

var callListUpdate = rpc.declare({
	object: 'luci.nimbus',
	method: 'list_update',
	params: [ 'section_id' ]
});

var callCoreInfo = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_info'
});

var callCoreCheckUpdate = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_check_update',
	params: [ 'channel' ]
});

var callCoreInstall = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_install',
	params: [ 'channel', 'source', 'download_url', 'digest', 'asset_size' ]
});

var callCoreTaskStatus = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_task_status'
});

var callCoreSwitch = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_switch',
	params: [ 'bin_path' ]
});

var callCoreRemove = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_remove',
	params: [ 'channel' ]
});

var callCoreSettingsSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'core_settings_save',
	params: [ 'bin_dir', 'repo', 'mirror_prefix', 'download_via_proxy' ]
});

var callComposerList = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_list'
});

var callComposerGet = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_get',
	params: [ 'section_id' ]
});

var callComposerPreset = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_preset',
	params: [ 'preset' ]
});

var callComposerCreate = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_create',
	params: [ 'name', 'filename', 'init_mode', 'clone_from', 'import_profile_id', 'content' ]
});

var callComposerNodes = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_nodes',
	params: [ 'section_id', 'node_set_ids', 'composer_json' ]
});

var callComposerPreview = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_preview',
	params: [ 'section_id', 'composer_json', 'validate' ]
});

var callComposerSave = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_save',
	params: [ 'section_id', 'name', 'composer_json', 'validate', 'reload' ]
});

var callComposerDelete = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_delete',
	params: [ 'section_id' ]
});

var callComposerImport = rpc.declare({
	object: 'luci.nimbus',
	method: 'composer_import',
	params: [ 'source', 'profile_id', 'content' ]
});

function resolveComposerJson(opts) {
	var o = opts || {};
	if (typeof o.composer_json === 'string' && o.composer_json.length > 0)
		return o.composer_json;
	if (o.composer && typeof o.composer === 'object')
		return JSON.stringify(o.composer);
	if (o.composer_json != null)
		return String(o.composer_json);
	return '';
}

var callNetworkInterfaceDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { 'interface': [] }
});

var callGetHostHints = rpc.declare({
	object: 'luci-rpc',
	method: 'getHostHints',
	expect: { '': {} }
});

return baseclass.extend({
	MAX_DIRECT_TEXT_BYTES: MAX_DIRECT_TEXT_BYTES,
	DEFAULT_UPDATE_CRON: DEFAULT_UPDATE_CRON,
	UPLOAD_PROFILE_PATH: UPLOAD_PROFILE_PATH,
	UPLOAD_LIST_PATH: UPLOAD_LIST_PATH,
	UPLOAD_BIN_PATH: UPLOAD_BIN_PATH,

	status: function() {
		return callStatus();
	},

	apiSecret: function() {
		return callApiSecret();
	},

	serviceAction: function(action) {
		return callServiceAction(action);
	},

	logRead: function(lines) {
		return callLogRead(lines != null ? lines : 200);
	},

	logClear: function() {
		return callLogClear();
	},

	clearCache: function() {
		return callClearCache();
	},

	profileList: function() {
		return callProfileList();
	},

	profileRead: function(filename) {
		return callProfileRead(filename);
	},

	profilePreview: function(sectionId, validate) {
		return callProfilePreview(sectionId || '', validate !== false);
	},

	profileSave: function(opts) {
		var o = opts || {};
		var fromUpload = o.from_upload === true;
		var validate = o.validate !== false;
		return callProfileSave(
			o.filename || '',
			fromUpload ? '' : (o.content != null ? String(o.content) : ''),
			fromUpload,
			validate
		);
	},

	profileMetaSave: function(meta) {
		var m = meta || {};
		var isSub = m.type === 'subscription';
		var interval;
		if (isSub && m.update_interval_hours != null && m.update_interval_hours !== '')
			interval = parseInt(m.update_interval_hours, 10);

		return callProfileMetaSave(
			m.section_id || '',
			m.name || '',
			m.type || 'local',
			m.filename || '',
			m.as_config === true,
			isSub ? (m.url || '') : '',
			m.user_agent || 'sing-box/nimbus',
			m.via_proxy === true,
			isSub ? (m.auto_update === true) : false,
			interval
		);
	},

	profileDelete: function(sectionId) {
		return callProfileDelete(sectionId);
	},

	profileUpdate: function(sectionId) {
		return callProfileUpdate(sectionId || '');
	},

	accessStatus: function() {
		return callAccessStatus();
	},

	accessPolicySave: function(policy) {
		var p = policy || {};
		return callAccessPolicySave(
			p.enabled !== false,
			p.default_policy || 'proxy',
			p.lan_device_mode || 'default_proxy',
			p.auto_update !== false,
			p.update_cron || DEFAULT_UPDATE_CRON
		);
	},

	accessRuleSave: function(rule) {
		var r = rule || {};
		var toText = function(v) {
			if (Array.isArray(v))
				return v.join('\n');
			return v != null ? String(v) : '';
		};
		return callAccessRuleSave(
			r.section_id || '',
			r.name || '',
			r.enabled !== false,
			r.match_type || 'ip',
			r.proto || 'all',
			toText(r.ips),
			toText(r.ports),
			toText(r.domains),
			r.list_id || '',
			r.policy || 'bypass'
		);
	},

	accessRuleDelete: function(sectionId) {
		return callAccessRuleDelete(sectionId || '');
	},

	accessDeviceSave: function(dev) {
		var d = dev || {};
		return callAccessDeviceSave(
			d.section_id || '',
			d.name || '',
			d.enabled !== false,
			d.mac || '',
			d.ip || '',
			d.policy || 'bypass'
		);
	},

	accessDeviceDelete: function(sectionId) {
		return callAccessDeviceDelete(sectionId || '');
	},

	accessReorder: function(target, sectionIds) {
		var ids = Array.isArray(sectionIds)
			? sectionIds.join(',')
			: (sectionIds != null ? String(sectionIds) : '');
		return callAccessReorder(target || 'rule', ids);
	},

	listSourceSave: function(src) {
		var s = src || {};
		var isLocal = (s.type || 'local') === 'local';
		var fmt = (s.format === 'domain') ? 'domain' : 'ip';
		return callListSourceSave(
			s.section_id || '',
			s.name || '',
			isLocal ? 'local' : 'url',
			fmt,
			s.enabled !== false,
			fmt === 'domain' ? 'auto' : (s.family || 'auto'),
			isLocal ? (s.filename || '') : '',
			isLocal ? '' : (s.url || ''),
			isLocal ? false : (s.via_proxy === true)
		);
	},

	listRead: function(filename) {
		return callListRead(filename);
	},

	listSave: function(opts) {
		var o = opts || {};
		var fromUpload = o.from_upload === true;
		return callListSave(
			o.filename || '',
			fromUpload ? '' : (o.content != null ? String(o.content) : ''),
			fromUpload
		);
	},

	listDelete: function(sectionId) {
		return callListDelete(sectionId);
	},

	listUpdate: function(sectionId) {
		return callListUpdate(sectionId || '');
	},

	coreInfo: function() {
		return callCoreInfo();
	},

	coreCheckUpdate: function(channel) {
		return callCoreCheckUpdate(channel ? String(channel) : 'all');
	},

	coreInstall: function(opts) {
		var o = opts || {};
		var src = o.source || 'github';
		var ch = o.channel ? String(o.channel) : (src === 'upload' ? '' : 'stable');
		return callCoreInstall(
			ch,
			src,
			o.download_url || '',
			o.digest || '',
			o.asset_size || 0
		);
	},

	coreTaskStatus: function() {
		return callCoreTaskStatus();
	},

	coreSwitch: function(binPath) {
		return callCoreSwitch(binPath ? String(binPath) : '');
	},

	coreRemove: function(channel) {
		return callCoreRemove(channel || '');
	},

	coreSettingsSave: function(settings) {
		var s = settings || {};
		return callCoreSettingsSave(
			s.bin_dir != null ? String(s.bin_dir).trim() : '/etc/nimbus/bin',
			s.repo != null ? String(s.repo).trim() : 'SagerNet/sing-box',
			s.mirror_prefix != null ? String(s.mirror_prefix).trim() : '',
			s.download_via_proxy === true
		);
	},

	composerList: function() {
		return callComposerList();
	},

	composerGet: function(sectionId) {
		return callComposerGet(sectionId || '');
	},

	composerPreset: function(preset) {
		return callComposerPreset(preset || 'standard');
	},

	composerCreate: function(opts) {
		var o = opts || {};
		return callComposerCreate(
			o.name || '',
			o.filename ? String(o.filename) : undefined,
			o.init_mode || 'standard',
			o.clone_from ? String(o.clone_from) : undefined,
			o.import_profile_id ? String(o.import_profile_id) : undefined,
			(o.content != null && String(o.content) !== '') ? String(o.content) : undefined
		);
	},

	composerNodes: function(opts) {
		var o = opts || {};
		var compJson = resolveComposerJson(o);
		var ids = Array.isArray(o.node_set_ids)
			? o.node_set_ids.filter(Boolean).join(',')
			: (o.node_set_ids != null ? String(o.node_set_ids) : '');
		return callComposerNodes(
			o.section_id ? String(o.section_id) : undefined,
			ids,
			compJson || undefined
		);
	},

	composerPreview: function(opts) {
		var o = opts || {};
		var compJson = resolveComposerJson(o);
		return callComposerPreview(
			o.section_id ? String(o.section_id) : undefined,
			compJson || undefined,
			o.validate !== false
		);
	},

	composerSave: function(opts) {
		var o = opts || {};
		var trimmedName = (o.name != null) ? String(o.name).trim() : '';
		return callComposerSave(
			o.section_id || '',
			trimmedName ? trimmedName : undefined,
			resolveComposerJson(o),
			o.validate !== false,
			o.reload === true
		);
	},

	composerDelete: function(sectionId) {
		return callComposerDelete(sectionId || '');
	},

	composerImport: function(opts) {
		var o = opts || {};
		return callComposerImport(
			o.source || 'json',
			o.profile_id || '',
			o.content != null ? String(o.content) : ''
		);
	},

	getNetworkInterfaces: function() {
		return callNetworkInterfaceDump();
	},

	getHostHints: function() {
		return callGetHostHints();
	},

	uploadProfileFile: function(btn) {
		return ui.uploadFile(UPLOAD_PROFILE_PATH, btn);
	},

	uploadListFile: function(btn) {
		return ui.uploadFile(UPLOAD_LIST_PATH, btn);
	},

	uploadCoreFile: function(btn) {
		return ui.uploadFile(UPLOAD_BIN_PATH, btn);
	},

	isUploadCancelled: function(err) {
		var msg = err ? String(err.message || err) : '';
		return /cancel|abort/i.test(msg);
	},

	utf8ByteLength: function(str) {
		var text = str != null ? String(str) : '';
		if (typeof TextEncoder !== 'undefined')
			return new TextEncoder().encode(text).length;
		return unescape(encodeURIComponent(text)).length;
	},

	formatLanInterfaces: function(lanInterfaces, lanIfaces) {
		var names = Array.isArray(lanInterfaces) ? lanInterfaces.filter(Boolean) : [];
		var devs = Array.isArray(lanIfaces) ? lanIfaces.filter(Boolean) : [];
		if (names.length > 0 && devs.length > 0)
			return '%s (%s)'.format(names.join(', '), devs.join(', '));
		if (names.length > 0)
			return names.join(', ');
		if (devs.length > 0)
			return devs.join(', ');
		return '';
	},

	formatBytes: function(bytes) {
		var val = Number(bytes || 0);
		if (!isFinite(val) || val < 0)
			return '0 B';
		if (val < 1024)
			return '%d B'.format(val);
		var units = [ 'KiB', 'MiB', 'GiB', 'TiB' ];
		var idx = -1;
		while (val >= 1024 && idx < units.length - 1) {
			val = val / 1024;
			idx++;
		}
		return '%.2f %s'.format(val, units[idx]);
	},

	formatUptime: function(seconds) {
		var s = parseInt(seconds, 10);
		if (isNaN(s) || s < 0)
			return '0s';
		var d = Math.floor(s / 86400);
		var h = Math.floor((s % 86400) / 3600);
		var m = Math.floor((s % 3600) / 60);
		var sec = s % 60;
		var parts = [];
		if (d > 0) parts.push('%dd'.format(d));
		if (h > 0 || d > 0) parts.push('%dh'.format(h));
		if (m > 0 || h > 0 || d > 0) parts.push('%dm'.format(m));
		parts.push('%ds'.format(sec));
		return parts.join(' ');
	},

	formatTimestamp: function(ts) {
		if (!ts)
			return '-';
		var d = new Date(Number(ts) * 1000);
		if (isNaN(d.getTime()))
			return '-';
		return d.toLocaleString();
	},

	formatErrorCode: function(code) {
		var map = {
			'E_INVALID_ARG': _('Invalid argument'),
			'E_NOT_FOUND': _('Resource not found'),
			'E_CONFLICT': _('Resource conflict'),
			'E_VALIDATE_FAILED': _('Validation failed'),
			'E_LOCKED': _('Another operation is in progress'),
			'E_NETWORK': _('Network request failed'),
			'E_DISK_SPACE': _('Insufficient disk space'),
			'E_INTERNAL': _('Internal error')
		};
		return map[code] || code || _('Error');
	},

	formatError: function(errOrRes) {
		if (!errOrRes)
			return _('Unknown error');
		if (typeof errOrRes === 'string')
			return errOrRes;
		var detail = errOrRes.error || errOrRes.message || '';
		if (errOrRes.code) {
			var label = this.formatErrorCode(errOrRes.code);
			return detail ? '%s: %s'.format(label, detail) : label;
		}
		return detail || _('Operation failed');
	},

	notifyError: function(errOrRes) {
		ui.addNotification(null, E('p', this.formatError(errOrRes)), 'error');
	},

	notifyWarning: function(msgOrNode) {
		var content = (typeof msgOrNode === 'string') ? E('p', msgOrNode) : msgOrNode;
		ui.addNotification(null, content, 'warning');
	},

	formatWarning: function(w) {
		if (w && typeof w === 'object')
			return String(w.message || w.code || '');
		return String(w || '');
	},

	notifyWarnings: function(title, warnings) {
		var self = this;
		if (!Array.isArray(warnings) || warnings.length === 0)
			return;
		this.notifyWarning(E('div', {}, [
			E('strong', {}, title),
			E('ul', {}, warnings.map(function(w) {
				return E('li', {}, self.formatWarning(w));
			}))
		]));
	},

	createErrBox: function() {
		var el = E('div', { 'class': 'alert-message error', 'style': 'display:none;' });
		return {
			el: el,
			show: function(msgOrNode) {
				el.style.display = '';
				dom.content(el, (msgOrNode != null && (typeof msgOrNode === 'object' || Array.isArray(msgOrNode)))
					? msgOrNode
					: String(msgOrNode || ''));
			},
			hide: function() {
				el.style.display = 'none';
				dom.content(el, '');
			}
		};
	},

	confirmAction: function(title, message) {
		return new Promise(function(resolve) {
			ui.showModal(title, [
				E('p', {}, message),
				E('div', { 'class': 'right' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function() {
							ui.hideModal();
							resolve(false);
						}
					}, _('Cancel')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ui.hideModal();
							resolve(true);
						}
					}, _('Confirm'))
				])
			]);
		});
	},

	buildApiUrl: function(apiInfo, pathSuffix) {
		if (!apiInfo || !apiInfo.detected || !apiInfo.port)
			return null;
		var scheme = (apiInfo.scheme === 'https') ? 'https' : 'http';
		var rawListen = String(apiInfo.listen || '').trim();
		var host = window.location.hostname || '127.0.0.1';
		if (rawListen && rawListen !== '0.0.0.0' && rawListen !== '::' && rawListen !== '[::]' && rawListen !== '*')
			host = rawListen;
		if (host.indexOf(':') >= 0 && host.charAt(0) !== '[')
			host = '[' + host + ']';
		var suffix = (pathSuffix != null) ? String(pathSuffix) : '/';
		return '%s://%s:%d%s'.format(scheme, host, apiInfo.port, suffix);
	},

	copyWithFeedback: function(btn, text, onError) {
		var self = this;
		return this.copyToClipboard(text).then(function() {
			if (btn) {
				if (btn._nimbusCopyOrig == null)
					btn._nimbusCopyOrig = btn.textContent;
				if (btn._nimbusCopyTimer) {
					clearTimeout(btn._nimbusCopyTimer);
					btn._nimbusCopyTimer = null;
				}
				dom.content(btn, _('Copied!'));
				btn._nimbusCopyTimer = setTimeout(function() {
					btn._nimbusCopyTimer = null;
					if (btn._nimbusCopyOrig != null)
						dom.content(btn, btn._nimbusCopyOrig);
				}, 1800);
			}
			return true;
		}, function() {
			var errMsg = _('Failed to copy to clipboard.');
			if (btn) {
				if (btn._nimbusCopyTimer) {
					clearTimeout(btn._nimbusCopyTimer);
					btn._nimbusCopyTimer = null;
				}
				if (btn._nimbusCopyOrig != null)
					dom.content(btn, btn._nimbusCopyOrig);
			}
			if (typeof onError === 'function')
				onError(errMsg);
			else
				self.notifyError(errMsg);
			return false;
		});
	},

	copyToClipboard: function(text) {
		var val = text != null ? String(text) : '';
		if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function')
			return navigator.clipboard.writeText(val);

		return new Promise(function(resolve, reject) {
			var ta = document.createElement('textarea');
			ta.value = val;
			ta.setAttribute('readonly', '');
			ta.style.position = 'fixed';
			ta.style.left = '-9999px';
			document.body.appendChild(ta);
			ta.select();
			try {
				var ok = document.execCommand('copy');
				document.body.removeChild(ta);
				if (ok)
					resolve();
				else
					reject(new Error('Copy command failed'));
			} catch (e) {
				document.body.removeChild(ta);
				reject(e);
			}
		});
	}
});
