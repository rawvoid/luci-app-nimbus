'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.access_shared as accessShared';

function openRuleModal(ctx, existing) {
	var isEdit = Boolean(existing && existing.id);
	var r = existing || {};
	var sources = ctx.getStatusData().sources || [];
	var errBox = uiHelpers.createErrBox();

	var nameInput = E('input', {
		'id': 'nimbus-rule-name',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': (r && (r.name || r.id)) || '',
		'placeholder': _('e.g. BT Ports Direct / Block Ads')
	});
	var enabledCb = E('input', {
		'id': 'nimbus-rule-enabled',
		'type': 'checkbox',
		'checked': (r.enabled !== false) ? 'checked' : null
	});
	var matchTypeSelect = E('select', { 'id': 'nimbus-rule-match-type', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'ip', 'selected': (r.match_type || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR')),
		E('option', { 'value': 'port', 'selected': r.match_type === 'port' ? 'selected' : null }, _('Port / Port Range')),
		E('option', { 'value': 'ip_port', 'selected': r.match_type === 'ip_port' ? 'selected' : null }, _('IP + Port (AND)')),
		E('option', { 'value': 'domain', 'selected': r.match_type === 'domain' ? 'selected' : null }, _('Domain Suffix (dnsmasq)')),
		E('option', { 'value': 'list', 'selected': r.match_type === 'list' ? 'selected' : null }, _('IP / Domain List (.txt)'))
	]);
	var policySelect = E('select', { 'id': 'nimbus-rule-policy', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'bypass', 'selected': (r.policy || 'bypass') === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
		E('option', { 'value': 'proxy', 'selected': r.policy === 'proxy' ? 'selected' : null }, _('Proxy')),
		E('option', { 'value': 'block', 'selected': r.policy === 'block' ? 'selected' : null }, _('Block (Reject)'))
	]);
	var protoSelect = E('select', { 'id': 'nimbus-rule-proto', 'class': 'cbi-input-select' });

	var ipsArea = E('textarea', {
		'id': 'nimbus-rule-ips',
		'class': 'cbi-input-textarea',
		'rows': '4',
		'spellcheck': 'false',
		'placeholder': '1.1.1.1, 8.8.4.0/24\n2400:3200::/32',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, Array.isArray(r.ips) ? r.ips.join('\n') : (r.ips || ''));

	var portsInput = E('textarea', {
		'id': 'nimbus-rule-ports',
		'class': 'cbi-input-textarea',
		'rows': '3',
		'spellcheck': 'false',
		'placeholder': '80, 443, 6881-6999, 51413',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, Array.isArray(r.ports) ? r.ports.join(', ') : (r.ports || ''));

	var domainsArea = E('textarea', {
		'id': 'nimbus-rule-domains',
		'class': 'cbi-input-textarea',
		'rows': '4',
		'spellcheck': 'false',
		'placeholder': 'apple.com\nicloud.com\nads.example.com',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, Array.isArray(r.domains) ? r.domains.join('\n') : (r.domains || ''));

	var listSelect = E('select', { 'id': 'nimbus-rule-list', 'class': 'cbi-input-select' },
		sources.length > 0
			? sources.map(function(s) {
				var fmtTag = s.format === 'domain' ? _('Domain') : _('IP');
				return E('option', {
					'value': s.id,
					'selected': r.list_id === s.id ? 'selected' : null
				}, '%s [%s]'.format(s.name || s.id, fmtTag));
			})
			: [ E('option', { 'value': '' }, _('-- No IP / Domain Lists Available --')) ]
	);

	var protoHint = E('div', { 'class': 'cbi-value-description' });

	var ipsRow = uiHelpers.cbiRow(
		_('Destination IP / CIDR'),
		ipsArea,
		_('Supports multiple IPv4/IPv6 addresses or CIDRs separated by commas or newlines.'),
		'nimbus-rule-ips'
	);
	var portsRow = uiHelpers.cbiRow(
		_('Destination Ports'),
		portsInput,
		_('Batch ports or ranges separated by commas or newlines, e.g. 80, 443, 6881-6999.'),
		'nimbus-rule-ports'
	);
	var domainsRow = uiHelpers.cbiRow(
		_('Domains'),
		domainsArea,
		_('Matches the domain and all its subdomains via dnsmasq. Higher-priority subdomain rules automatically override broader parent domain rules below.'),
		'nimbus-rule-domains'
	);
	var listRow = uiHelpers.cbiRow(
		_('IP / Domain List'),
		listSelect,
		_('Reference a local .txt or remote URL list managed in the IP & Domain Lists tab.'),
		'nimbus-rule-list'
	);
	var protoRow = uiHelpers.cbiRow(_('Protocol'), [ protoSelect, protoHint ], null, 'nimbus-rule-proto');

	function rebuildProtoOptions(preferredVal) {
		var mtype = matchTypeSelect.value;
		var selSrc = (mtype === 'list') ? ctx.getSourceById(listSelect.value) : null;
		var isDomainOnly = (mtype === 'domain' || (mtype === 'list' && selSrc && selSrc.format === 'domain'));
		var isPortRequired = (mtype === 'port' || mtype === 'ip_port');

		var curVal = preferredVal || protoSelect.value || r.proto || (isPortRequired ? 'tcp_udp' : 'all');
		var opts = [];

		if (isDomainOnly) {
			opts.push([ 'all', _('All Protocols (IP Layer)') ]);
			curVal = 'all';
			protoSelect.disabled = true;
			protoHint.style.display = '';
			dom.content(protoHint, _('Domain rules operate at the DNS / destination IP layer and apply to all L4 protocols.'));
		} else if (isPortRequired) {
			opts.push(
				[ 'tcp_udp', 'TCP + UDP' ],
				[ 'tcp', _('TCP Only') ],
				[ 'udp', _('UDP Only') ]
			);
			if (curVal === 'all')
				curVal = 'tcp_udp';
			protoSelect.disabled = false;
			protoHint.style.display = '';
			dom.content(protoHint, _('Select the transport protocol(s) for port matching.'));
		} else {
			opts.push(
				[ 'all', _('All Protocols') ],
				[ 'tcp_udp', 'TCP + UDP' ],
				[ 'tcp', _('TCP Only') ],
				[ 'udp', _('UDP Only') ]
			);
			protoSelect.disabled = false;
			protoHint.style.display = 'none';
			dom.content(protoHint, '');
		}

		dom.content(protoSelect, opts.map(function(pair) {
			return E('option', {
				'value': pair[0],
				'selected': pair[0] === curVal ? 'selected' : null
			}, pair[1]);
		}));
	}

	function syncMatchFields() {
		var mtype = matchTypeSelect.value;
		ipsRow.style.display = (mtype === 'ip' || mtype === 'ip_port') ? '' : 'none';
		portsRow.style.display = (mtype === 'port' || mtype === 'ip_port') ? '' : 'none';
		domainsRow.style.display = (mtype === 'domain') ? '' : 'none';
		listRow.style.display = (mtype === 'list') ? '' : 'none';
		rebuildProtoOptions(null);
	}

	matchTypeSelect.addEventListener('change', syncMatchFields);
	listSelect.addEventListener('change', function() { rebuildProtoOptions(null); });
	rebuildProtoOptions(r.proto || null);
	syncMatchFields();

	var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Apply'));
	saveBtn.addEventListener('click', function() {
		if (ctx.isBusy())
			return;
		errBox.hide();
		var name = nameInput.value.trim();
		var mtype = matchTypeSelect.value;
		var proto = protoSelect.value;
		var policy = policySelect.value;

		if (!name) {
			errBox.show(_('Rule name is required.'));
			return;
		}

		var ipsTokens = accessShared.splitTokens(ipsArea.value);
		var portsTokens = accessShared.splitTokens(portsInput.value);
		var domTokens = accessShared.splitTokens(domainsArea.value);

		if ((mtype === 'ip' || mtype === 'ip_port') && ipsTokens.length === 0) {
			errBox.show(_('Enter at least one IPv4/IPv6 address or CIDR.'));
			return;
		}
		if ((mtype === 'port' || mtype === 'ip_port') && portsTokens.length === 0) {
			errBox.show(_('Enter at least one port or port range (1–65535).'));
			return;
		}
		if (mtype === 'domain' && domTokens.length === 0) {
			errBox.show(_('Enter at least one valid domain name.'));
			return;
		}
		if (mtype === 'list' && !listSelect.value) {
			errBox.show(_('Please create a list in the "IP & Domain Lists" tab first.'));
			return;
		}

		ctx.setBusy(true);
		saveBtn.disabled = true;
		ctx.renderActiveTab();
		Promise.resolve().then(function() {
			return nimbusApi.accessRuleSave({
				section_id: isEdit ? r.id : '',
				name: name,
				enabled: enabledCb.checked,
				match_type: mtype,
				proto: proto,
				ips: (mtype === 'ip' || mtype === 'ip_port') ? ipsTokens.join('\n') : '',
				ports: (mtype === 'port' || mtype === 'ip_port') ? portsTokens.join(', ') : '',
				domains: (mtype === 'domain') ? domTokens.join('\n') : '',
				list_id: (mtype === 'list') ? listSelect.value : '',
				policy: policy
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

	ui.showModal(isEdit ? _('Edit Traffic Rule: %s').format(r.name || r.id) : _('Add Traffic Rule'), [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, [
			uiHelpers.cbiRow(_('Rule Name'), nameInput, null, 'nimbus-rule-name'),
			uiHelpers.cbiRow(_('Match Type'), matchTypeSelect, null, 'nimbus-rule-match-type'),
			ipsRow,
			portsRow,
			domainsRow,
			listRow,
			protoRow,
			uiHelpers.cbiRow(_('Action Policy'), policySelect, null, 'nimbus-rule-policy'),
			uiHelpers.cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rule-enabled' }) ]), null, 'nimbus-rule-enabled')
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function toggleRuleEnabled(ctx, rule) {
	ctx.runBusyMutation(function() {
		return nimbusApi.accessRuleSave({
			section_id: rule.id,
			name: rule.name || rule.id,
			enabled: !rule.enabled,
			match_type: rule.match_type,
			proto: rule.proto,
			ips: rule.ips,
			ports: rule.ports,
			domains: rule.domains,
			list_id: rule.list_id,
			policy: rule.policy
		});
	});
}

function deleteRule(ctx, rule) {
	ctx.confirmAndDelete(
		_('Delete Traffic Rule'),
		_('Delete traffic rule "%s"?').format(rule.name || rule.id),
		function() { return nimbusApi.accessRuleDelete(rule.id); }
	);
}

function renderRuleTargetSummary(ctx, rule) {
	if (rule.match_type === 'ip')
		return E('code', {}, accessShared.summarizeArrayPreview(rule.ips, 3));
	if (rule.match_type === 'port')
		return E('code', {}, accessShared.summarizeArrayPreview(rule.ports, 4));
	if (rule.match_type === 'ip_port') {
		return [
			E('small', {}, 'IP: '),
			E('code', {}, accessShared.summarizeArrayPreview(rule.ips, 2)),
			E('br'),
			E('small', {}, _('Port') + ': '),
			E('code', {}, accessShared.summarizeArrayPreview(rule.ports, 3))
		];
	}
	if (rule.match_type === 'domain')
		return E('code', {}, accessShared.summarizeArrayPreview(rule.domains, 3));
	if (rule.match_type === 'list') {
		var src = ctx.getSourceById(rule.list_id);
		if (!src)
			return E('em', {}, _('%s (missing)').format(rule.list_id || '-'));
		var badge = src.format === 'domain'
			? _('Domains: %d').format(src.domain_count || 0)
			: _('IPv4: %d / IPv6: %d').format(src.v4_count || 0, src.v6_count || 0);
		return [
			E('strong', {}, src.name || src.id),
			E('br'),
			E('small', {}, badge)
		];
	}
	return '-';
}

function renderRulesTab(ctx) {
	var statusData = ctx.getStatusData();
	var acc = statusData.access || {};
	var rules = statusData.rules || [];
	var policyDraft = ctx.getPolicyDraft();
	var busy = ctx.isBusy();
	var effEnabled = ('enabled' in policyDraft) ? policyDraft.enabled : (acc.enabled !== false);
	var effDefPol = ('default_policy' in policyDraft) ? policyDraft.default_policy : (acc.default_policy || 'proxy');

	var rulePolUnsaved = E('span', { 'class': 'label warning', 'style': 'display:none;' }, _('Unsaved Changes'));
	var savePolBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			ctx.savePolicyPatch({
				enabled: enabledCb.checked,
				default_policy: defaultPolicySel.value
			});
		}
	}, _('Save Policy'));
	function syncRulePolDirty() {
		var d = ctx.isPolicyDirty([ 'enabled', 'default_policy' ]);
		savePolBtn.disabled = ctx.isBusy() || !d;
		rulePolUnsaved.style.display = d ? '' : 'none';
	}

	var enabledCb = E('input', {
		'id': 'nimbus-rules-enabled',
		'type': 'checkbox',
		'checked': effEnabled ? 'checked' : null,
		'change': function() { policyDraft.enabled = enabledCb.checked; ctx.tabErrBox.hide(); syncRulePolDirty(); }
	});
	var defaultPolicySel = E('select', {
		'id': 'nimbus-rules-default-policy',
		'class': 'cbi-input-select',
		'change': function() { policyDraft.default_policy = defaultPolicySel.value; ctx.tabErrBox.hide(); syncRulePolDirty(); }
	}, [
		E('option', { 'value': 'proxy', 'selected': effDefPol === 'proxy' ? 'selected' : null }, _('Proxy (Default)')),
		E('option', { 'value': 'bypass', 'selected': effDefPol === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
		E('option', { 'value': 'block', 'selected': effDefPol === 'block' ? 'selected' : null }, _('Block (Reject)'))
	]);
	syncRulePolDirty();

	var policyNode = E('div', { 'class': 'cbi-section-node' }, [
		uiHelpers.cbiRow(
			_('Enable Traffic Rules'),
			E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rules-enabled' }) ]),
			_('Built-in private, loopback, LAN, and WAN reserved subnets always bypass interception regardless of this switch. Fake-IP ranges always enter sing-box before rule evaluation.'),
			'nimbus-rules-enabled'
		),
		uiHelpers.cbiRow(
			_('Default Unmatched Policy'),
			defaultPolicySel,
			_('Applied to traffic that does not match any enabled rule below. Note: traffic sent to Proxy is still subject to sing-box internal routing rules.'),
			'nimbus-rules-default-policy'
		),
		uiHelpers.cbiRow('', E('div', {}, [ savePolBtn, ' ', rulePolUnsaved ]))
	]);

	var createBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'disabled': busy ? 'disabled' : null,
			'click': function() { openRuleModal(ctx, null); }
		}, _('Add Rule'))
	]);

	var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Name')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Match Target')),
		E('th', { 'class': 'th' }, _('Protocol')),
		E('th', { 'class': 'th' }, _('Action')),
		E('th', { 'class': 'th' }, _('Status')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rows = [];

	if (rules.length === 0) {
		rows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '8' }, E('em', {}, _('No traffic rules configured. All non-reserved traffic follows Default Unmatched Policy.')))
		]));
	} else {
		rules.forEach(function(rule, idx) {
			rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell('rule', rules, idx),
				E('td', { 'class': 'td', 'data-title': _('Name') }, E('strong', {}, rule.name || rule.id)),
				E('td', { 'class': 'td', 'data-title': _('Type') }, accessShared.formatMatchType(rule.match_type)),
				E('td', { 'class': 'td', 'data-title': _('Match Target') }, renderRuleTargetSummary(ctx, rule)),
				E('td', { 'class': 'td', 'data-title': _('Protocol') }, accessShared.formatProtoLabel(rule.proto)),
				E('td', { 'class': 'td', 'data-title': _('Action') }, accessShared.renderPolicyBadge(rule.policy, false)),
				E('td', { 'class': 'td', 'data-title': _('Status') }, rule.enabled
					? E('span', { 'class': 'label' }, _('Enabled'))
					: E('em', {}, _('Disabled'))),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'disabled': busy ? 'disabled' : null,
						'click': function() { toggleRuleEnabled(ctx, rule); }
					}, rule.enabled ? _('Disable') : _('Enable')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openRuleModal(ctx, rule); }
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'disabled': busy ? 'disabled' : null,
						'click': function() { deleteRule(ctx, rule); }
					}, _('Delete'))
				]))
			]));
		});
	}

	dom.content(ctx.tabPanel, [
		E('h4', {}, _('Global Traffic Policy')),
		ctx.tabErrBox.el,
		policyNode,
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('Ordered Traffic Rules')),
			E('div', { 'class': 'cbi-section-descr' }, _('Evaluated top-to-bottom (First-Match Wins).')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
			]),
			createBar
		])
	]);
}

return baseclass.extend({
	renderRulesTab: renderRulesTab
});
