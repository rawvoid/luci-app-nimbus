'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.access_shared as accessShared';

function openDeviceModal(ctx, existing) {
	var isEdit = Boolean(existing && existing.id);
	var d = existing || {};
	var hostHints = ctx.getHostHints();
	var errBox = uiHelpers.createErrBox();

	var nameInput = E('input', {
		'id': 'nimbus-device-name',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': d.name || '',
		'placeholder': _('e.g. Home NAS / Kids Tablet')
	});
	var macInput = E('input', {
		'id': 'nimbus-device-mac',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': d.mac || '',
		'placeholder': 'AA:BB:CC:DD:EE:FF'
	});
	var ipInput = E('input', {
		'id': 'nimbus-device-ip',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': d.ip || '',
		'placeholder': '192.168.1.50'
	});
	var policySelect = E('select', { 'id': 'nimbus-device-policy', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'bypass', 'selected': (d.policy || 'bypass') === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
		E('option', { 'value': 'proxy', 'selected': d.policy === 'proxy' ? 'selected' : null }, _('Proxy (Follow Traffic Rules)')),
		E('option', { 'value': 'block', 'selected': d.policy === 'block' ? 'selected' : null }, _('Block WAN (LAN & Router Allowed)'))
	]);
	var enabledCb = E('input', {
		'id': 'nimbus-device-enabled',
		'type': 'checkbox',
		'checked': (d.enabled !== false) ? 'checked' : null
	});

	var hintKeys = Object.keys(hostHints).sort();
	var hintSelect = E('select', { 'id': 'nimbus-device-hint', 'class': 'cbi-input-select' },
		[ E('option', { 'value': '' }, _('-- Quick Fill from Discovered LAN Hosts --')) ].concat(
			hintKeys.map(function(mac) {
				var info = hostHints[mac] || {};
				var parts = [ mac ];
				if (info.name)
					parts.push(info.name);
				if (Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
					parts.push(info.ipaddrs[0]);
				return E('option', { 'value': mac }, parts.join(' - '));
			})
		)
	);
	var lastAutoName = '';
	var lastAutoIp = '';
	hintSelect.addEventListener('change', function() {
		var mac = hintSelect.value;
		if (!mac || !hostHints[mac])
			return;
		var info = hostHints[mac];
		macInput.value = mac.toUpperCase();
		var curName = nameInput.value.trim();
		if (!curName || curName === lastAutoName) {
			var nextName = info.name || '';
			if (nextName || curName === lastAutoName) {
				nameInput.value = nextName;
				lastAutoName = nextName;
			}
		}
		var curIp = ipInput.value.trim();
		if (!curIp || curIp === lastAutoIp) {
			var nextIp = (Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0) ? info.ipaddrs[0] : '';
			if (nextIp || curIp === lastAutoIp) {
				ipInput.value = nextIp;
				lastAutoIp = nextIp;
			}
		}
	});

	var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Apply'));
	saveBtn.addEventListener('click', function() {
		if (ctx.isBusy())
			return;
		errBox.hide();
		var macTokens = accessShared.splitTokens(macInput.value);
		var ipTokens = accessShared.splitTokens(ipInput.value);

		if (macTokens.length === 0 && ipTokens.length === 0) {
			errBox.show(_('Specify at least a MAC address or an IP/CIDR.'));
			return;
		}

		ctx.setBusy(true);
		saveBtn.disabled = true;
		ctx.renderActiveTab();
		Promise.resolve().then(function() {
			return nimbusApi.accessDeviceSave({
				section_id: isEdit ? d.id : '',
				name: nameInput.value.trim(),
				enabled: enabledCb.checked,
				mac: macTokens.join(', '),
				ip: ipTokens.join(', '),
				policy: policySelect.value
			});
		}).then(function(res) {
			ctx.setBusy(false);
			saveBtn.disabled = false;
			if (!res || res.ok === false) {
				ctx.renderActiveTab();
				errBox.show(nimbusApi.formatError(res));
				return;
			}
			ui.hideModal();
			ctx.tabErrBox.hide();
			accessShared.notifyReloadWarnings(res);
			return ctx.refreshStatus();
		}).catch(function(err) {
			ctx.setBusy(false);
			saveBtn.disabled = false;
			ctx.renderActiveTab();
			errBox.show(nimbusApi.formatError(err));
		});
	});

	var formRows = [];
	if (hintKeys.length > 0)
		formRows.push(uiHelpers.cbiRow(_('Discovered Hosts'), hintSelect, null, 'nimbus-device-hint'));

	formRows.push(
		uiHelpers.cbiRow(_('Description'), nameInput, null, 'nimbus-device-name'),
		uiHelpers.cbiRow(_('MAC Address'), macInput, null, 'nimbus-device-mac'),
		uiHelpers.cbiRow(_('IP / CIDR'), ipInput, null, 'nimbus-device-ip'),
		uiHelpers.cbiRow(
			_('Device Policy'),
			policySelect,
			_('Block WAN prevents internet access while keeping router management (DHCP/DNS/LuCI/SSH) and local LAN subnets reachable.'),
			'nimbus-device-policy'
		),
		uiHelpers.cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-device-enabled' }) ]), null, 'nimbus-device-enabled')
	);

	ui.showModal(isEdit ? _('Edit LAN Device Rule: %s').format(d.name || d.id) : _('Add LAN Device Rule'), [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, formRows),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function toggleDeviceEnabled(ctx, dev) {
	ctx.runBusyMutation(function() {
		return nimbusApi.accessDeviceSave({
			section_id: dev.id,
			name: dev.name,
			enabled: !dev.enabled,
			mac: dev.mac,
			ip: dev.ip,
			policy: dev.policy
		});
	});
}

function deleteDevice(ctx, dev) {
	ctx.confirmAndDelete(
		_('Delete LAN Device Rule'),
		_('Delete LAN device rule "%s"?').format(dev.name || dev.mac || dev.ip || dev.id),
		function() { return nimbusApi.accessDeviceDelete(dev.id); }
	);
}

function renderDevicesTab(ctx) {
	var statusData = ctx.getStatusData();
	var acc = statusData.access || {};
	var devs = statusData.devices || [];
	var policyDraft = ctx.getPolicyDraft();
	var busy = ctx.isBusy();
	var effMode = ('lan_device_mode' in policyDraft) ? policyDraft.lan_device_mode : (acc.lan_device_mode || 'default_proxy');

	var devModeUnsaved = E('span', { 'class': 'label warning', 'style': 'display:none;' }, _('Unsaved Changes'));
	var saveDevModeBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			ctx.savePolicyPatch({ lan_device_mode: modeSelect.value });
		}
	}, _('Save Policy'));
	function syncDevModeDirty() {
		var d = ctx.isPolicyDirty([ 'lan_device_mode' ]);
		saveDevModeBtn.disabled = ctx.isBusy() || !d;
		devModeUnsaved.style.display = d ? '' : 'none';
	}

	var modeSelect = E('select', {
		'id': 'nimbus-dev-unmatched-mode',
		'class': 'cbi-input-select',
		'change': function() { policyDraft.lan_device_mode = modeSelect.value; ctx.tabErrBox.hide(); syncDevModeDirty(); }
	}, [
		E('option', { 'value': 'default_proxy', 'selected': effMode === 'default_proxy' ? 'selected' : null }, _('Proxy Unmatched Devices (Default)')),
		E('option', { 'value': 'default_bypass', 'selected': effMode === 'default_bypass' ? 'selected' : null }, _('Bypass Unmatched Devices (Direct)'))
	]);
	syncDevModeDirty();

	var modeNode = E('div', { 'class': 'cbi-section-node' }, [
		uiHelpers.cbiRow(
			_('Unmatched LAN Devices'),
			modeSelect,
			_('Fallback policy for LAN clients not matched by any enabled device rule below. Devices set to Proxy proceed into Traffic Rules evaluation.'),
			'nimbus-dev-unmatched-mode'
		),
		uiHelpers.cbiRow('', E('div', {}, [ saveDevModeBtn, ' ', devModeUnsaved ]))
	]);

	var createBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'disabled': busy ? 'disabled' : null,
			'click': function() { openDeviceModal(ctx, null); }
		}, _('Add Device Rule'))
	]);

	var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Description')),
		E('th', { 'class': 'th' }, _('MAC Address')),
		E('th', { 'class': 'th' }, _('IP / CIDR')),
		E('th', { 'class': 'th' }, _('Policy')),
		E('th', { 'class': 'th' }, _('Status')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rows = [];

	if (devs.length === 0) {
		rows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No per-device rules configured.')))
		]));
	} else {
		devs.forEach(function(dev, idx) {
			rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell('device', devs, idx),
				E('td', { 'class': 'td', 'data-title': _('Description') }, E('strong', {}, dev.name || '-')),
				E('td', { 'class': 'td', 'data-title': _('MAC Address') }, dev.mac ? E('code', {}, dev.mac) : '-'),
				E('td', { 'class': 'td', 'data-title': _('IP / CIDR') }, dev.ip ? E('code', {}, dev.ip) : '-'),
				E('td', { 'class': 'td', 'data-title': _('Policy') }, accessShared.renderPolicyBadge(dev.policy, true)),
				E('td', { 'class': 'td', 'data-title': _('Status') }, dev.enabled
					? E('span', { 'class': 'label' }, _('Enabled'))
					: E('em', {}, _('Disabled'))),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'disabled': busy ? 'disabled' : null,
						'click': function() { toggleDeviceEnabled(ctx, dev); }
					}, dev.enabled ? _('Disable') : _('Enable')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openDeviceModal(ctx, dev); }
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'disabled': busy ? 'disabled' : null,
						'click': function() { deleteDevice(ctx, dev); }
					}, _('Delete'))
				]))
			]));
		});
	}

	dom.content(ctx.tabPanel, [
		E('h4', {}, _('Default LAN Device Policy')),
		ctx.tabErrBox.el,
		modeNode,
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('LAN Device Rules')),
			E('div', { 'class': 'cbi-section-descr' }, _('Evaluated top-to-bottom before Traffic Rules (First-Match Wins).')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
			]),
			createBar
		])
	]);
}

return baseclass.extend({
	renderDevicesTab: renderDevicesTab
});
