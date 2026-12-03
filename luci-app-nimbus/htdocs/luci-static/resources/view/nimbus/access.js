'use strict';
'require view';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';

function isValidListFilename(name) {
	if (typeof name !== 'string' || !/^[A-Za-z0-9._-]+\.txt$/.test(name))
		return false;
	return (name.indexOf('..') < 0 && name !== '.txt');
}

function isHttpUrl(url) {
	return (typeof url === 'string' && /^https?:\/\/[^\s]+$/.test(url.trim()));
}

function splitTokens(raw) {
	if (Array.isArray(raw))
		return raw.map(function(v) { return String(v || '').trim(); }).filter(Boolean);
	return String(raw || '')
		.split(/[\r\n,;\t ]+/)
		.map(function(s) { return s.trim(); })
		.filter(Boolean);
}

function cbiRow(title, field, descr, forId) {
	var content = Array.isArray(field) ? field.slice() : [ field ];
	if (descr)
		content.push(E('div', { 'class': 'cbi-value-description' }, descr));
	var labelAttrs = { 'class': 'cbi-value-title' };
	if (forId)
		labelAttrs['for'] = forId;
	return E('div', { 'class': 'cbi-value' }, [
		E('label', labelAttrs, title),
		E('div', { 'class': 'cbi-value-field' }, content)
	]);
}

function renderPolicyBadge(policy, isDevice) {
	if (policy === 'bypass')
		return E('span', { 'class': 'label' }, _('Bypass (Direct)'));
	if (policy === 'block')
		return E('span', { 'class': 'label warning' }, isDevice ? _('Block WAN') : _('Block (Reject)'));
	return E('span', { 'class': 'label notice' }, _('Proxy'));
}

function formatMatchType(mtype) {
	var map = {
		'ip': _('IP / CIDR'),
		'port': _('Port / Range'),
		'ip_port': _('IP + Port'),
		'domain': _('Domain Suffix'),
		'list': _('List Source')
	};
	return map[mtype] || mtype || '-';
}

function formatProtoLabel(proto) {
	var map = {
		'all': _('All'),
		'tcp': 'TCP',
		'udp': 'UDP',
		'tcp_udp': 'TCP + UDP'
	};
	return map[proto] || proto || _('All');
}

function summarizeArrayPreview(items, maxShown) {
	var arr = Array.isArray(items) ? items : [];
	if (arr.length === 0)
		return '-';
	var cap = maxShown || 3;
	var head = arr.slice(0, cap).join(', ');
	if (arr.length > cap)
		return _('%s (+%d more)').format(head, arr.length - cap);
	return head;
}

function renderInvalidLinesBox(res) {
	var items = (res && Array.isArray(res.invalid_lines)) ? res.invalid_lines : [];
	if (items.length === 0)
		return E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res));

	return E('div', { 'class': 'alert-message error' }, [
		E('strong', {}, nimbusApi.formatError(res)),
		E('ul', {}, items.map(function(item) {
			return E('li', {}, _('Line %d: "%s" — %s').format(item.line || 0, item.text || '', item.reason || _('invalid entry')));
		}))
	]);
}

function notifyReloadWarnings(res) {
	if (res && Array.isArray(res.warnings) && res.warnings.length > 0) {
		ui.addNotification(null, E('div', {}, [
			E('strong', {}, _('Access Control Warnings:')),
			E('ul', {}, res.warnings.map(function(w) {
				return E('li', {}, String(w));
			}))
		]), 'warning');
	}
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return Promise.all([
			nimbusApi.accessStatus(),
			nimbusApi.getHostHints().catch(function() { return {}; })
		]);
	},

	render: function(loaded) {
		var initialStatus = (loaded && loaded[0]) ? loaded[0] : null;
		var hostHints = (loaded && loaded[1] && typeof loaded[1] === 'object') ? loaded[1] : {};

		if (initialStatus && initialStatus.ok === false)
			nimbusApi.notifyError(initialStatus);

		var statusData = (initialStatus && initialStatus.ok !== false) ? initialStatus : {
			access: {
				enabled: true,
				default_policy: 'proxy',
				lan_device_mode: 'default_proxy',
				auto_update: true,
				update_cron: '30 4 * * *'
			},
			capabilities: { dnsmasq_nftset: true },
			rules: [],
			devices: [],
			sources: []
		};

		var activeTab = 'rules';
		var busy = false;
		var policyDraft = {};

		var bannerBox = E('div', { 'style': 'display:none;' });
		var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
		var tabPanel = E('div', { 'class': 'cbi-section' });

		function getSourceById(id) {
			var list = statusData.sources || [];
			for (var i = 0; i < list.length; i++) {
				if (list[i].id === id)
					return list[i];
			}
			return null;
		}

		function getRuleById(id) {
			var list = statusData.rules || [];
			for (var i = 0; i < list.length; i++) {
				if (list[i].id === id)
					return list[i];
			}
			return null;
		}

		function makeErrBox() {
			var el = E('div', { 'style': 'display:none;' });
			return {
				el: el,
				showNode: function(node) {
					el.style.display = '';
					dom.content(el, node);
				},
				showMsg: function(msg) {
					el.style.display = '';
					dom.content(el, E('div', { 'class': 'alert-message error' }, msg));
				},
				hide: function() {
					el.style.display = 'none';
				}
			};
		}

		function refreshStatus() {
			return nimbusApi.accessStatus().then(function(res) {
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderAll();
					return;
				}
				statusData = res;
				policyDraft = {};
				renderAll();
			}).catch(function(err) {
				nimbusApi.notifyError(err);
				renderAll();
			});
		}

		function runBusyMutation(rpcFn) {
			if (busy)
				return;
			busy = true;
			renderActiveTab();
			rpcFn().then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				notifyReloadWarnings(res);
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function reorderItems(target, list, idx, delta) {
			var items = list || [];
			var targetIdx = idx + delta;
			if (busy || targetIdx < 0 || targetIdx >= items.length)
				return;

			var ids = items.map(function(item) { return item.id; });
			var tmp = ids[idx];
			ids[idx] = ids[targetIdx];
			ids[targetIdx] = tmp;

			runBusyMutation(function() {
				return nimbusApi.accessReorder(target, ids);
			});
		}

		function confirmAndDelete(title, message, rpcFn, hotMsg, plainMsg) {
			if (busy)
				return;
			nimbusApi.confirmAction(title, message).then(function(yes) {
				if (!yes || busy)
					return;
				busy = true;
				renderActiveTab();
				return rpcFn().then(function(res) {
					busy = false;
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
					} else {
						notifyReloadWarnings(res);
						nimbusApi.notifySuccess(res.hot_reloaded ? hotMsg : plainMsg);
					}
					return refreshStatus();
				});
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function savePolicyPatch(patch, successMsg) {
			if (busy)
				return Promise.resolve(false);

			var cur = statusData.access || {};
			var cronExpr = ('update_cron' in patch)
				? String(patch.update_cron || '').trim()
				: String(cur.update_cron || '30 4 * * *').trim();
			if (!cronExpr) {
				nimbusApi.notifyError(_('Cron expression must have 5 valid fields (e.g. "30 4 * * *").'));
				return Promise.resolve(false);
			}

			var next = {
				enabled: ('enabled' in patch) ? patch.enabled : (cur.enabled !== false),
				default_policy: patch.default_policy || cur.default_policy || 'proxy',
				lan_device_mode: patch.lan_device_mode || cur.lan_device_mode || 'default_proxy',
				auto_update: ('auto_update' in patch) ? patch.auto_update : (cur.auto_update !== false),
				update_cron: cronExpr
			};

			Object.keys(patch).forEach(function(k) {
				policyDraft[k] = patch[k];
			});
			busy = true;
			renderActiveTab();

			return nimbusApi.accessPolicySave(next).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return false;
				}
				Object.keys(patch).forEach(function(k) {
					delete policyDraft[k];
				});
				notifyReloadWarnings(res);
				nimbusApi.notifySuccess(successMsg || (res.hot_reloaded
					? _('Access control policy saved and applied in kernel plane.')
					: _('Access control policy saved.')));
				return refreshStatus().then(function() { return true; });
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
				return false;
			});
		}

		function renderBanners() {
			var nodes = [];
			var cap = statusData.capabilities || {};
			var acc = statusData.access || {};
			var rules = statusData.rules || [];

			if (acc.enabled !== false && cap.dnsmasq_nftset === false) {
				var needsNftset = rules.some(function(r) {
					if (!r || r.enabled === false)
						return false;
					if (r.policy !== 'bypass' && r.policy !== 'proxy')
						return false;
					if (r.match_type === 'domain')
						return true;
					if (r.match_type === 'list') {
						var src = getSourceById(r.list_id);
						return Boolean(src && src.format === 'domain');
					}
					return false;
				});
				if (needsNftset) {
					nodes.push(E('div', { 'class': 'alert-message warning' }, [
						E('strong', {}, _('dnsmasq-full Required for Domain Bypass / Proxy:')),
						' ',
						E('span', {}, _('The installed dnsmasq binary was compiled without nftset support. Domain Block (NXDOMAIN) rules still work, but Domain Bypass and Domain Proxy rules require installing dnsmasq-full so resolved IPs can be dynamically populated into nftables sets.'))
					]));
				}
			}

			bannerBox.style.display = nodes.length ? '' : 'none';
			dom.content(bannerBox, nodes);
		}

		function renderTabMenu() {
			var rulesCount = (statusData.rules || []).length;
			var devCount = (statusData.devices || []).length;
			var srcCount = (statusData.sources || []).length;
			var tabs = [
				{ id: 'rules', label: _('Traffic Rules (%d)').format(rulesCount) },
				{ id: 'devices', label: _('LAN Devices (%d)').format(devCount) },
				{ id: 'sources', label: _('List Sources (%d)').format(srcCount) }
			];
			dom.content(tabMenu, tabs.map(function(t) {
				var isAct = (t.id === activeTab);
				return E('li', { 'class': isAct ? 'cbi-tab' : 'cbi-tab-disabled', 'data-tab': t.id }, [
					E('a', {
						'href': '#',
						'click': function(ev) {
							ev.preventDefault();
							if (activeTab !== t.id) {
								activeTab = t.id;
								renderTabMenu();
								renderActiveTab();
							}
						}
					}, t.label)
				]);
			}));
		}

		// ---------------- Tab 1: Traffic Rules ----------------

		function openRuleModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var r = existing || {};
			var sources = statusData.sources || [];
			var errBox = makeErrBox();

			var nameInput = E('input', {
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
			var matchTypeSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'ip', 'selected': (r.match_type || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR')),
				E('option', { 'value': 'port', 'selected': r.match_type === 'port' ? 'selected' : null }, _('Port / Port Range')),
				E('option', { 'value': 'ip_port', 'selected': r.match_type === 'ip_port' ? 'selected' : null }, _('IP + Port (AND)')),
				E('option', { 'value': 'domain', 'selected': r.match_type === 'domain' ? 'selected' : null }, _('Domain Suffix (dnsmasq)')),
				E('option', { 'value': 'list', 'selected': r.match_type === 'list' ? 'selected' : null }, _('List Source (.txt)'))
			]);
			var policySelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'bypass', 'selected': (r.policy || 'bypass') === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
				E('option', { 'value': 'proxy', 'selected': r.policy === 'proxy' ? 'selected' : null }, _('Proxy')),
				E('option', { 'value': 'block', 'selected': r.policy === 'block' ? 'selected' : null }, _('Block (Reject)'))
			]);
			var protoSelect = E('select', { 'class': 'cbi-input-select' });

			var ipsArea = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '4',
				'spellcheck': 'false',
				'placeholder': '1.1.1.1, 8.8.4.0/24\n2400:3200::/32',
				'style': 'width:100%;font-family:monospace;resize:vertical;'
			}, Array.isArray(r.ips) ? r.ips.join('\n') : (r.ips || ''));

			var portsInput = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '3',
				'spellcheck': 'false',
				'placeholder': '80, 443, 6881-6999, 51413',
				'style': 'width:100%;font-family:monospace;resize:vertical;'
			}, Array.isArray(r.ports) ? r.ports.join(', ') : (r.ports || ''));

			var domainsArea = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '4',
				'spellcheck': 'false',
				'placeholder': 'apple.com\nicloud.com\nads.example.com',
				'style': 'width:100%;font-family:monospace;resize:vertical;'
			}, Array.isArray(r.domains) ? r.domains.join('\n') : (r.domains || ''));

			var listSelect = E('select', { 'class': 'cbi-input-select' },
				sources.length > 0
					? sources.map(function(s) {
						var fmtTag = s.format === 'domain' ? _('Domain') : _('IP');
						return E('option', {
							'value': s.id,
							'selected': r.list_id === s.id ? 'selected' : null
						}, '%s [%s]'.format(s.name || s.id, fmtTag));
					})
					: [ E('option', { 'value': '' }, _('-- No List Sources Available --')) ]
			);

			var protoHint = E('div', { 'class': 'cbi-value-description' });

			var ipsRow = cbiRow(
				_('Destination IP / CIDR'),
				ipsArea,
				_('Supports multiple IPv4/IPv6 addresses or CIDRs separated by commas or newlines.')
			);
			var portsRow = cbiRow(
				_('Destination Ports'),
				portsInput,
				_('Batch ports or ranges separated by commas or newlines, e.g. 80, 443, 6881-6999.')
			);
			var domainsRow = cbiRow(
				_('Domains'),
				domainsArea,
				_('Matches the domain and all its subdomains via dnsmasq. Higher-priority subdomain rules automatically override broader parent domain rules below.')
			);
			var listRow = cbiRow(
				_('List Source'),
				listSelect,
				_('Reference a local .txt or remote URL list managed in the List Sources tab.')
			);
			var protoRow = cbiRow(_('Protocol'), [ protoSelect, protoHint ]);

			function rebuildProtoOptions(preferredVal) {
				var mtype = matchTypeSelect.value;
				var selSrc = (mtype === 'list') ? getSourceById(listSelect.value) : null;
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
				errBox.hide();
				var name = nameInput.value.trim();
				var mtype = matchTypeSelect.value;
				var proto = protoSelect.value;
				var policy = policySelect.value;

				if (!name) {
					errBox.showMsg(_('Rule name is required.'));
					return;
				}

				var ipsTokens = splitTokens(ipsArea.value);
				var portsTokens = splitTokens(portsInput.value);
				var domTokens = splitTokens(domainsArea.value);

				if ((mtype === 'ip' || mtype === 'ip_port') && ipsTokens.length === 0) {
					errBox.showMsg(_('Enter at least one IPv4/IPv6 address or CIDR.'));
					return;
				}
				if ((mtype === 'port' || mtype === 'ip_port') && portsTokens.length === 0) {
					errBox.showMsg(_('Enter at least one port or port range (1–65535).'));
					return;
				}
				if (mtype === 'domain' && domTokens.length === 0) {
					errBox.showMsg(_('Enter at least one valid domain name.'));
					return;
				}
				if (mtype === 'list' && !listSelect.value) {
					errBox.showMsg(_('Please create a list source in the "List Sources" tab first.'));
					return;
				}

				saveBtn.disabled = true;
				nimbusApi.accessRuleSave({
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
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						errBox.showMsg(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					notifyReloadWarnings(res);
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('Traffic rule saved and hot-applied in kernel plane.')
						: _('Traffic rule saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					errBox.showMsg(nimbusApi.formatError(err));
				});
			});

			ui.showModal(isEdit ? _('Edit Traffic Rule: %s').format(r.name || r.id) : _('Add Traffic Rule'), [
				errBox.el,
				E('div', { 'class': 'cbi-section-node' }, [
					cbiRow(_('Rule Name'), nameInput),
					cbiRow(_('Match Type'), matchTypeSelect),
					ipsRow,
					portsRow,
					domainsRow,
					listRow,
					protoRow,
					cbiRow(_('Action Policy'), policySelect),
					cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rule-enabled' }) ]), null, 'nimbus-rule-enabled')
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			], 'cbi-modal');
		}

		function toggleRuleEnabled(rule) {
			runBusyMutation(function() {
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

		function deleteRule(rule) {
			confirmAndDelete(
				_('Delete Traffic Rule'),
				_('Delete traffic rule "%s"?').format(rule.name || rule.id),
				function() { return nimbusApi.accessRuleDelete(rule.id); },
				_('Traffic rule deleted and kernel rules updated.'),
				_('Traffic rule deleted.')
			);
		}

		function renderRuleTargetSummary(rule) {
			if (rule.match_type === 'ip')
				return E('code', {}, summarizeArrayPreview(rule.ips, 3));
			if (rule.match_type === 'port')
				return E('code', {}, summarizeArrayPreview(rule.ports, 4));
			if (rule.match_type === 'ip_port') {
				return [
					E('small', {}, 'IP: '),
					E('code', {}, summarizeArrayPreview(rule.ips, 2)),
					E('br'),
					E('small', {}, _('Port') + ': '),
					E('code', {}, summarizeArrayPreview(rule.ports, 3))
				];
			}
			if (rule.match_type === 'domain')
				return E('code', {}, summarizeArrayPreview(rule.domains, 3));
			if (rule.match_type === 'list') {
				var src = getSourceById(rule.list_id);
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

		function renderRulesTab() {
			var acc = statusData.access || {};
			var rules = statusData.rules || [];
			var effEnabled = ('enabled' in policyDraft) ? policyDraft.enabled : (acc.enabled !== false);
			var effDefPol = ('default_policy' in policyDraft) ? policyDraft.default_policy : (acc.default_policy || 'proxy');

			var enabledCb = E('input', {
				'id': 'nimbus-rules-enabled',
				'type': 'checkbox',
				'checked': effEnabled ? 'checked' : null,
				'change': function() { policyDraft.enabled = enabledCb.checked; }
			});
			var defaultPolicySel = E('select', {
				'class': 'cbi-input-select',
				'change': function() { policyDraft.default_policy = defaultPolicySel.value; }
			}, [
				E('option', { 'value': 'proxy', 'selected': effDefPol === 'proxy' ? 'selected' : null }, _('Proxy (Default)')),
				E('option', { 'value': 'bypass', 'selected': effDefPol === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
				E('option', { 'value': 'block', 'selected': effDefPol === 'block' ? 'selected' : null }, _('Block (Reject)'))
			]);
			var savePolBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					savePolBtn.disabled = true;
					savePolicyPatch({
						enabled: enabledCb.checked,
						default_policy: defaultPolicySel.value
					}).then(function() {
						savePolBtn.disabled = false;
					});
				}
			}, _('Save Policy'));

			var policyNode = E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(
					_('Enable Traffic Rules'),
					E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rules-enabled' }) ]),
					_('Built-in private, loopback, LAN, and WAN reserved subnets always bypass interception regardless of this switch. Fake-IP ranges always enter sing-box before rule evaluation.'),
					'nimbus-rules-enabled'
				),
				cbiRow(
					_('Default Unmatched Policy'),
					defaultPolicySel,
					_('Applied to traffic that does not match any enabled rule below. Note: traffic sent to Proxy is still subject to sing-box internal routing rules.')
				),
				cbiRow('', savePolBtn)
			]);

			var createBar = E('div', { 'class': 'cbi-section-create' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'disabled': busy ? 'disabled' : null,
					'click': function() { openRuleModal(null); }
				}, _('Add Rule'))
			]);

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, '#'),
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th' }, _('Type')),
				E('th', { 'class': 'th' }, _('Match Target')),
				E('th', { 'class': 'th' }, _('Protocol')),
				E('th', { 'class': 'th' }, _('Action')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Order & Actions'))
			]);
			var rows = [];

			if (rules.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td center', 'colspan': '8' }, E('em', {}, _('No traffic rules configured. All non-reserved traffic follows Default Unmatched Policy.')))
				]));
			} else {
				rules.forEach(function(rule, idx) {
					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td', 'data-title': '#' }, String(idx + 1)),
						E('td', { 'class': 'td', 'data-title': _('Name') }, E('strong', {}, rule.name || rule.id)),
						E('td', { 'class': 'td', 'data-title': _('Type') }, formatMatchType(rule.match_type)),
						E('td', { 'class': 'td', 'data-title': _('Match Target') }, renderRuleTargetSummary(rule)),
						E('td', { 'class': 'td', 'data-title': _('Protocol') }, formatProtoLabel(rule.proto)),
						E('td', { 'class': 'td', 'data-title': _('Action') }, renderPolicyBadge(rule.policy, false)),
						E('td', { 'class': 'td', 'data-title': _('Status') }, rule.enabled
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Up'),
								'disabled': (busy || idx === 0) ? 'disabled' : null,
								'click': function() { reorderItems('rule', rules, idx, -1); }
							}, '↑'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Down'),
								'disabled': (busy || idx === rules.length - 1) ? 'disabled' : null,
								'click': function() { reorderItems('rule', rules, idx, 1); }
							}, '↓'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button',
								'disabled': busy ? 'disabled' : null,
								'click': function() { toggleRuleEnabled(rule); }
							}, rule.enabled ? _('Disable') : _('Enable')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openRuleModal(rule); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-negative',
								'disabled': busy ? 'disabled' : null,
								'click': function() { deleteRule(rule); }
							}, _('Delete'))
						]))
					]));
				});
			}

			dom.content(tabPanel, [
				E('h4', {}, _('Global Traffic Policy')),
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

		// ---------------- Tab 2: LAN Devices ----------------

		function openDeviceModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var d = existing || {};
			var errBox = makeErrBox();

			var nameInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.name || '',
				'placeholder': _('e.g. Home NAS / Kids Tablet')
			});
			var macInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.mac || '',
				'placeholder': 'AA:BB:CC:DD:EE:FF'
			});
			var ipInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.ip || '',
				'placeholder': '192.168.1.50'
			});
			var policySelect = E('select', { 'class': 'cbi-input-select' }, [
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
			var hintSelect = E('select', { 'class': 'cbi-input-select' },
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
			hintSelect.addEventListener('change', function() {
				var mac = hintSelect.value;
				if (!mac || !hostHints[mac])
					return;
				var info = hostHints[mac];
				macInput.value = mac.toUpperCase();
				if (!nameInput.value.trim() && info.name)
					nameInput.value = info.name;
				if (!ipInput.value.trim() && Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
					ipInput.value = info.ipaddrs[0];
			});

			var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Apply'));
			saveBtn.addEventListener('click', function() {
				errBox.hide();
				var macTokens = splitTokens(macInput.value);
				var ipTokens = splitTokens(ipInput.value);

				if (macTokens.length === 0 && ipTokens.length === 0) {
					errBox.showMsg(_('Specify at least a MAC address or an IP/CIDR.'));
					return;
				}

				saveBtn.disabled = true;
				nimbusApi.accessDeviceSave({
					section_id: isEdit ? d.id : '',
					name: nameInput.value.trim(),
					enabled: enabledCb.checked,
					mac: macTokens.join(', '),
					ip: ipTokens.join(', '),
					policy: policySelect.value
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						errBox.showMsg(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					notifyReloadWarnings(res);
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('LAN device rule saved and applied.')
						: _('LAN device rule saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					errBox.showMsg(nimbusApi.formatError(err));
				});
			});

			var formRows = [];
			if (hintKeys.length > 0)
				formRows.push(cbiRow(_('Discovered Hosts'), hintSelect));

			formRows.push(
				cbiRow(_('Description'), nameInput),
				cbiRow(_('MAC Address'), macInput),
				cbiRow(_('IP / CIDR'), ipInput),
				cbiRow(
					_('Device Policy'),
					policySelect,
					_('Block WAN prevents internet access while keeping router management (DHCP/DNS/LuCI/SSH) and local LAN subnets reachable.')
				),
				cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-device-enabled' }) ]), null, 'nimbus-device-enabled')
			);

			ui.showModal(isEdit ? _('Edit LAN Device Rule: %s').format(d.name || d.id) : _('Add LAN Device Rule'), [
				errBox.el,
				E('div', { 'class': 'cbi-section-node' }, formRows),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			], 'cbi-modal');
		}

		function toggleDeviceEnabled(dev) {
			runBusyMutation(function() {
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

		function deleteDevice(dev) {
			confirmAndDelete(
				_('Delete LAN Device Rule'),
				_('Delete LAN device rule "%s"?').format(dev.name || dev.mac || dev.ip || dev.id),
				function() { return nimbusApi.accessDeviceDelete(dev.id); },
				_('LAN device rule deleted and kernel rules updated.'),
				_('LAN device rule deleted.')
			);
		}

		function renderDevicesTab() {
			var acc = statusData.access || {};
			var devs = statusData.devices || [];
			var effMode = ('lan_device_mode' in policyDraft) ? policyDraft.lan_device_mode : (acc.lan_device_mode || 'default_proxy');

			var modeSelect = E('select', {
				'class': 'cbi-input-select',
				'change': function() { policyDraft.lan_device_mode = modeSelect.value; }
			}, [
				E('option', { 'value': 'default_proxy', 'selected': effMode === 'default_proxy' ? 'selected' : null }, _('Proxy Unmatched Devices (Default)')),
				E('option', { 'value': 'default_bypass', 'selected': effMode === 'default_bypass' ? 'selected' : null }, _('Bypass Unmatched Devices (Direct)'))
			]);
			var saveDevModeBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					saveDevModeBtn.disabled = true;
					savePolicyPatch({ lan_device_mode: modeSelect.value }).then(function() {
						saveDevModeBtn.disabled = false;
					});
				}
			}, _('Save Policy'));

			var modeNode = E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(
					_('Unmatched LAN Devices'),
					modeSelect,
					_('Fallback policy for LAN clients not matched by any enabled device rule below. Devices set to Proxy proceed into Traffic Rules evaluation.')
				),
				cbiRow('', saveDevModeBtn)
			]);

			var createBar = E('div', { 'class': 'cbi-section-create' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'disabled': busy ? 'disabled' : null,
					'click': function() { openDeviceModal(null); }
				}, _('Add Device Rule'))
			]);

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, '#'),
				E('th', { 'class': 'th' }, _('Description')),
				E('th', { 'class': 'th' }, _('MAC Address')),
				E('th', { 'class': 'th' }, _('IP / CIDR')),
				E('th', { 'class': 'th' }, _('Policy')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Order & Actions'))
			]);
			var rows = [];

			if (devs.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No per-device rules configured.')))
				]));
			} else {
				devs.forEach(function(dev, idx) {
					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td', 'data-title': '#' }, String(idx + 1)),
						E('td', { 'class': 'td', 'data-title': _('Description') }, E('strong', {}, dev.name || '-')),
						E('td', { 'class': 'td', 'data-title': _('MAC Address') }, dev.mac ? E('code', {}, dev.mac) : '-'),
						E('td', { 'class': 'td', 'data-title': _('IP / CIDR') }, dev.ip ? E('code', {}, dev.ip) : '-'),
						E('td', { 'class': 'td', 'data-title': _('Policy') }, renderPolicyBadge(dev.policy, true)),
						E('td', { 'class': 'td', 'data-title': _('Status') }, dev.enabled
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Up'),
								'disabled': (busy || idx === 0) ? 'disabled' : null,
								'click': function() { reorderItems('device', devs, idx, -1); }
							}, '↑'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Down'),
								'disabled': (busy || idx === devs.length - 1) ? 'disabled' : null,
								'click': function() { reorderItems('device', devs, idx, 1); }
							}, '↓'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button',
								'disabled': busy ? 'disabled' : null,
								'click': function() { toggleDeviceEnabled(dev); }
							}, dev.enabled ? _('Disable') : _('Enable')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openDeviceModal(dev); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-negative',
								'disabled': busy ? 'disabled' : null,
								'click': function() { deleteDevice(dev); }
							}, _('Delete'))
						]))
					]));
				});
			}

			dom.content(tabPanel, [
				E('h4', {}, _('Default LAN Device Policy')),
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

		// ---------------- Tab 3: List Sources ----------------

		function formatSavedListNotice(filename, res) {
			var fmt = (res && res.format === 'domain') ? 'domain' : 'ip';
			if (fmt === 'domain') {
				return res.hot_reloaded
					? _('Saved "%s" (%d domains) and hot-applied access control.').format(filename, res.domain_count || 0)
					: _('Saved "%s" (%d domains).').format(filename, res.domain_count || 0);
			}
			return res.hot_reloaded
				? _('Saved "%s" (%d IPv4, %d IPv6) and atomically hot-reloaded nftables.').format(filename, res.v4_count || 0, res.v6_count || 0)
				: _('Saved "%s" (%d IPv4, %d IPv6).').format(filename, res.v4_count || 0, res.v6_count || 0);
		}

		function showInvalidUploadModal(filename, res) {
			ui.showModal(_('Validation Failed: %s').format(filename), [
				renderInvalidLinesBox(res),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
				])
			]);
		}

		function handleUploadList(src, btn, onDone) {
			if (busy)
				return;
			busy = true;
			if (btn)
				btn.disabled = true;

			return Promise.resolve().then(function() {
				return nimbusApi.uploadListFile(btn);
			}).then(function() {
				renderActiveTab();
				return nimbusApi.listSave({
					filename: src.filename,
					from_upload: true
				});
			}).then(function(res) {
				busy = false;
				if (btn)
					btn.disabled = false;
				if (!res || res.ok === false) {
					if (res && Array.isArray(res.invalid_lines) && res.invalid_lines.length > 0)
						showInvalidUploadModal(src.filename, res);
					else
						nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				notifyReloadWarnings(res);
				nimbusApi.notifySuccess(formatSavedListNotice(src.filename, res));
				return refreshStatus().then(function() {
					if (onDone)
						onDone(res);
				});
			}).catch(function(err) {
				busy = false;
				if (btn)
					btn.disabled = false;
				renderActiveTab();
				if (!nimbusApi.isUploadCancelled(err))
					nimbusApi.notifyError(err);
			});
		}

		function openLocalEditor(src) {
			nimbusApi.listRead(src.filename).then(function(res) {
				var content = '';
				if (res && res.ok)
					content = res.content || '';
				else if (res && res.code !== 'E_NOT_FOUND') {
					nimbusApi.notifyError(res);
					return;
				}

				var isDomain = (src.format === 'domain');
				var errBox = makeErrBox();
				var textarea = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': '16',
					'spellcheck': 'false',
					'placeholder': isDomain
						? '# example.com\n# 0.0.0.0 ads.example.com\n# ||tracker.example.net^'
						: '# 1.1.8.0/24\n# 2400:3200::/32',
					'style': 'width:100%;font-family:monospace;resize:vertical;'
				}, content);
				var sizeLabel = E('div', { 'class': 'cbi-value-description' });
				var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Hot-Reload'));

				function updateByteCount() {
					var len = nimbusApi.utf8ByteLength(textarea.value);
					var over = len > nimbusApi.MAX_DIRECT_TEXT_BYTES;
					var txt = _('%s / %s direct limit').format(
						nimbusApi.formatBytes(len),
						nimbusApi.formatBytes(nimbusApi.MAX_DIRECT_TEXT_BYTES)
					);
					dom.content(sizeLabel, over ? E('span', { 'class': 'label warning' }, txt) : txt);
				}

				textarea.addEventListener('input', updateByteCount);
				updateByteCount();

				saveBtn.addEventListener('click', function() {
					if (busy)
						return;
					errBox.hide();
					var raw = textarea.value;
					if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
						errBox.showMsg(_('Content exceeds the 256 KiB inline transfer limit. Use "Upload .txt File" instead.'));
						return;
					}

					busy = true;
					saveBtn.disabled = true;
					nimbusApi.listSave({
						filename: src.filename,
						content: raw,
						from_upload: false
					}).then(function(sres) {
						busy = false;
						saveBtn.disabled = false;
						if (!sres || sres.ok === false) {
							errBox.showNode(renderInvalidLinesBox(sres));
							return;
						}
						ui.hideModal();
						notifyReloadWarnings(sres);
						nimbusApi.notifySuccess(formatSavedListNotice(src.filename, sres));
						return refreshStatus();
					}).catch(function(err) {
						busy = false;
						saveBtn.disabled = false;
						errBox.showMsg(nimbusApi.formatError(err));
					});
				});

				ui.showModal(_('Edit List: %s').format(src.filename), [
					E('div', { 'class': 'cbi-section-descr' }, isDomain
						? _('Enter one domain per line (plain domain, hosts "0.0.0.0 domain", or Adblock "||domain^"). Comments beginning with "#", ";", or "//" are supported.')
						: _('Enter one IPv4, IPv6, or CIDR range per line. Comments beginning with "#", ";", or "//" are supported.')),
					errBox.el,
					textarea,
					sizeLabel,
					E('div', { 'class': 'button-row' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'click': function(ev) {
								handleUploadList(src, ev.currentTarget, function() {
									ui.hideModal();
								});
							}
						}, _('Upload .txt File')),
						E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
						saveBtn
					])
				], 'cbi-modal');
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function openSourceModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var s = existing || {};
			var errBox = makeErrBox();

			var nameInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.name || '',
				'placeholder': _('e.g. Custom Direct / Ad Domains')
			});
			var formatSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'ip', 'selected': (s.format || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR List')),
				E('option', { 'value': 'domain', 'selected': s.format === 'domain' ? 'selected' : null }, _('Domain List'))
			]);
			var typeSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'local', 'selected': (s.type || 'local') === 'local' ? 'selected' : null }, _('Local File')),
				E('option', { 'value': 'url', 'selected': s.type === 'url' ? 'selected' : null }, _('Remote URL'))
			]);
			var familySelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'auto', 'selected': (s.family || 'auto') === 'auto' ? 'selected' : null }, _('Auto (IPv4 + IPv6)')),
				E('option', { 'value': 'ipv4', 'selected': s.family === 'ipv4' ? 'selected' : null }, _('IPv4 Only')),
				E('option', { 'value': 'ipv6', 'selected': s.family === 'ipv6' ? 'selected' : null }, _('IPv6 Only'))
			]);
			var enabledCb = E('input', {
				'id': 'nimbus-src-enabled',
				'type': 'checkbox',
				'checked': (s.enabled !== false) ? 'checked' : null
			});
			var fileInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.filename || '',
				'placeholder': 'custom_list.txt'
			});
			var urlInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.url || '',
				'placeholder': 'https://example.com/list.txt'
			});
			var viaProxyCb = E('input', {
				'id': 'nimbus-src-via-proxy',
				'type': 'checkbox',
				'checked': s.via_proxy ? 'checked' : null
			});

			var familyRow = cbiRow(_('Address Family'), familySelect);
			var localRow = cbiRow(
				_('Filename'),
				fileInput,
				_('Stored under /etc/nimbus/lists/local/, e.g. custom_direct.txt.')
			);
			var urlRow = cbiRow(_('Source URL'), urlInput);
			var viaProxyRow = cbiRow(
				_('Fetch via Proxy'),
				E('div', { 'class': 'cbi-checkbox' }, [ viaProxyCb, E('label', { 'for': 'nimbus-src-via-proxy' }) ]),
				null,
				'nimbus-src-via-proxy'
			);

			function syncSourceFields() {
				var isLocal = (typeSelect.value === 'local');
				var isIp = (formatSelect.value === 'ip');
				localRow.style.display = isLocal ? '' : 'none';
				urlRow.style.display = isLocal ? 'none' : '';
				viaProxyRow.style.display = isLocal ? 'none' : '';
				familyRow.style.display = isIp ? '' : 'none';
			}
			typeSelect.addEventListener('change', syncSourceFields);
			formatSelect.addEventListener('change', syncSourceFields);
			syncSourceFields();

			var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save'));
			saveBtn.addEventListener('click', function() {
				errBox.hide();
				var name = nameInput.value.trim();
				var ltype = typeSelect.value;
				var fmt = formatSelect.value;
				var fname = fileInput.value.trim();
				var url = urlInput.value.trim();

				if (!name) {
					errBox.showMsg(_('Source name is required.'));
					return;
				}
				if (ltype === 'local' && !isValidListFilename(fname)) {
					errBox.showMsg(_('Filename must match ^[A-Za-z0-9._-]+\\.txt$ (no path separators or "..").'));
					return;
				}
				if (ltype === 'url' && !isHttpUrl(url)) {
					errBox.showMsg(_('Remote source requires a valid http:// or https:// URL.'));
					return;
				}

				saveBtn.disabled = true;
				nimbusApi.listSourceSave({
					section_id: isEdit ? s.id : '',
					name: name,
					type: ltype,
					format: fmt,
					enabled: enabledCb.checked,
					family: fmt === 'domain' ? 'auto' : familySelect.value,
					filename: ltype === 'local' ? fname : '',
					url: ltype === 'url' ? url : '',
					via_proxy: ltype === 'url' ? viaProxyCb.checked : false
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						errBox.showNode(renderInvalidLinesBox(res));
						return;
					}
					ui.hideModal();
					notifyReloadWarnings(res);
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('List source saved and hot-applied.')
						: _('List source saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					errBox.showMsg(nimbusApi.formatError(err));
				});
			});

			ui.showModal(isEdit ? _('Edit List Source: %s').format(s.name || s.id) : _('Add List Source'), [
				errBox.el,
				E('div', { 'class': 'cbi-section-node' }, [
					cbiRow(_('Name'), nameInput),
					cbiRow(_('Content Format'), formatSelect),
					cbiRow(_('Source Type'), typeSelect),
					familyRow,
					cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-src-enabled' }) ]), null, 'nimbus-src-enabled'),
					localRow,
					urlRow,
					viaProxyRow
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			], 'cbi-modal');
		}

		function runListUpdate(sectionId) {
			if (busy)
				return;
			busy = true;
			renderActiveTab();

			nimbusApi.listUpdate(sectionId || '').then(function(res) {
				busy = false;
				var results = (res && Array.isArray(res.results)) ? res.results : [];
				var updated = 0, unchanged = 0, failed = 0, errs = [];
				results.forEach(function(r) {
					if (r.status === 'updated') updated++;
					else if (r.status === 'unchanged') unchanged++;
					else {
						failed++;
						errs.push('%s: %s'.format(r.id, r.error || _('failed')));
					}
				});
				if (res && res.ok !== false)
					notifyReloadWarnings(res);
				if (!res || (res.ok === false && failed === 0)) {
					nimbusApi.notifyError(res);
				} else if (failed > 0 || res.all_succeeded === false) {
					var warnSummary = res.hot_reloaded
						? _('Remote list update finished: %d updated, %d unchanged, %d failed, kernel sets hot-reloaded.').format(updated, unchanged, failed)
						: _('Remote list update finished: %d updated, %d unchanged, %d failed.').format(updated, unchanged, failed);
					var warnNode = errs.length
						? E('div', {}, [ E('p', {}, warnSummary), E('p', {}, errs.join('; ')) ])
						: E('p', {}, warnSummary);
					ui.addNotification(null, warnNode, 'warning');
				} else {
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('Remote lists updated: %d updated, %d unchanged, kernel sets hot-reloaded.').format(updated, unchanged)
						: _('Remote lists updated: %d updated, %d unchanged.').format(updated, unchanged));
				}
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				return refreshStatus();
			});
		}

		function deleteSource(src) {
			confirmAndDelete(
				_('Delete List Source'),
				_('Delete list source "%s" and its associated file/cache?').format(src.name || src.id),
				function() { return nimbusApi.listDelete(src.id); },
				_('List source deleted and kernel rules updated.'),
				_('List source deleted.')
			);
		}

		function renderSourcesTab() {
			var acc = statusData.access || {};
			var sources = statusData.sources || [];
			var hasUrl = sources.some(function(s) { return s.type === 'url' && s.enabled !== false; });
			var effAuto = ('auto_update' in policyDraft) ? policyDraft.auto_update : (acc.auto_update !== false);
			var effCron = ('update_cron' in policyDraft) ? policyDraft.update_cron : (acc.update_cron || '30 4 * * *');

			var autoCb = E('input', {
				'id': 'nimbus-src-auto',
				'type': 'checkbox',
				'checked': effAuto ? 'checked' : null,
				'change': function() { policyDraft.auto_update = autoCb.checked; }
			});
			var cronInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': effCron,
				'placeholder': '30 4 * * *',
				'input': function() { policyDraft.update_cron = cronInput.value; }
			});
			var saveSchedBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					saveSchedBtn.disabled = true;
					savePolicyPatch({
						auto_update: autoCb.checked,
						update_cron: cronInput.value.trim()
					}, _('Remote list update schedule saved.')).then(function() {
						saveSchedBtn.disabled = false;
					});
				}
			}, _('Save Schedule'));

			var scheduleNode = E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(_('Auto Update Remote Lists'), E('div', { 'class': 'cbi-checkbox' }, [ autoCb, E('label', { 'for': 'nimbus-src-auto' }) ]), null, 'nimbus-src-auto'),
				cbiRow(
					_('Cron Schedule'),
					cronInput,
					_('Standard 5-field cron expression, e.g. 30 4 * * *.')
				),
				cbiRow('', saveSchedBtn)
			]);

			var createBtns = [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'disabled': busy ? 'disabled' : null,
					'click': function() { openSourceModal(null); }
				}, _('Add Source')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'disabled': (busy || !hasUrl) ? 'disabled' : null,
					'click': function() { runListUpdate(''); }
				}, _('Update All Remote Sources'))
			];
			if (busy)
				createBtns.push(E('span', { 'class': 'spinning' }, _('Updating...')));
			var createBar = E('div', { 'class': 'cbi-section-create' }, createBtns);

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th' }, _('Format')),
				E('th', { 'class': 'th' }, _('Type')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th' }, _('Target')),
				E('th', { 'class': 'th' }, _('Entries & File')),
				E('th', { 'class': 'th' }, _('Used By')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
			]);
			var rows = [];

			if (sources.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td center', 'colspan': '8' }, E('em', {}, _('No list sources configured.')))
				]));
			} else {
				sources.forEach(function(src) {
					var targetEl = src.type === 'local'
						? E('code', {}, src.filename || '-')
						: E('span', { 'style': 'display:inline-block;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;', 'title': src.url || '' }, src.url || '-');

					var isDomain = (src.format === 'domain');
					var fmtLabel = isDomain
						? E('span', { 'class': 'label notice' }, _('Domain'))
						: E('span', { 'class': 'label' }, 'IP (%s)'.format(src.family || 'auto'));

					var countLine = isDomain
						? _('Domains: %d').format(src.domain_count || 0)
						: _('IPv4: %d / IPv6: %d').format(src.v4_count || 0, src.v6_count || 0);

					var statsEl = [
						countLine,
						E('br'),
						E('small', {}, src.exists
							? '%s · %s'.format(nimbusApi.formatBytes(src.size_bytes || 0), nimbusApi.formatTimestamp(src.mtime))
							: _('Not cached / missing'))
					];

					var refIds = Array.isArray(src.used_by_rules) ? src.used_by_rules : [];
					var usedByText = refIds.length > 0
						? refIds.map(function(rid) {
							var rr = getRuleById(rid);
							return rr ? (rr.name || rr.id) : rid;
						}).join(', ')
						: _('(unused)');

					var actBtns = [];
					if (src.type === 'local') {
						actBtns.push(
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openLocalEditor(src); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-action',
								'disabled': busy ? 'disabled' : null,
								'click': function(ev) { handleUploadList(src, ev.currentTarget); }
							}, _('Upload .txt'))
						);
					} else {
						actBtns.push(E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'disabled': busy ? 'disabled' : null,
							'click': function() { runListUpdate(src.id); }
						}, _('Update')));
					}

					actBtns.push(
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': busy ? 'disabled' : null,
							'click': function() { openSourceModal(src); }
						}, _('Meta')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'disabled': busy ? 'disabled' : null,
							'click': function() { deleteSource(src); }
						}, _('Delete'))
					);

					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td', 'data-title': _('Name') }, E('strong', {}, src.name || src.id)),
						E('td', { 'class': 'td', 'data-title': _('Format') }, fmtLabel),
						E('td', { 'class': 'td', 'data-title': _('Type') }, src.type === 'local' ? _('Local') : _('Remote URL')),
						E('td', { 'class': 'td', 'data-title': _('Status') }, src.enabled !== false
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td', 'data-title': _('Target') }, targetEl),
						E('td', { 'class': 'td', 'data-title': _('Entries & File') }, statsEl),
						E('td', { 'class': 'td', 'data-title': _('Used By') }, E('small', {}, usedByText)),
						E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, actBtns))
					]));
				});
			}

			dom.content(tabPanel, [
				E('h4', {}, _('Remote List Auto-Update')),
				scheduleNode,
				E('div', { 'class': 'cbi-section cbi-tblsection' }, [
					E('h4', {}, _('List Sources (.txt)')),
					E('div', { 'class': 'cbi-section-descr' },
						_('Manage local or remote IP/CIDR and domain list files referenced by traffic rules. Updates hot-reload nftables/dnsmasq without restarting sing-box.')),
					E('table', { 'class': 'table cbi-section-table' }, [
						E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
						E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
					]),
					createBar
				])
			]);
		}

		function renderActiveTab() {
			if (activeTab === 'devices')
				renderDevicesTab();
			else if (activeTab === 'sources')
				renderSourcesTab();
			else
				renderRulesTab();
		}

		function renderAll() {
			renderBanners();
			renderTabMenu();
			renderActiveTab();
		}

		renderAll();

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Access Control')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Pure kernel-plane traffic rules, LAN device control, and IP/domain list sources powered by nftables and dnsmasq — zero sing-box config injection or restarts.')),
			bannerBox,
			E('div', {}, [
				tabMenu,
				tabPanel
			])
		]);
	}
});
