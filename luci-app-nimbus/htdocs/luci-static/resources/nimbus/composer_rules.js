'use strict';
'require baseclass';
'require dom';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.composer_snippets as snippets';
'require nimbus.composer_model as model';

function renderDnsTab(ctx) {
	var draft = ctx.getDraft();
	var upstreamDns = ctx.getUpstreamDns();
	var dnsTags = model.getKnownDnsTags(draft);
	var finalCombo = snippets.createComboInput(draft.dns.final || '', dnsTags, _('Select or enter DNS server tag'));
	finalCombo.onChange(function() {
		draft.dns.final = finalCombo.getValue();
		ctx.markDirty({ skipTabRender: true });
	});

	var strategySelect = E('select', {
		'id': 'nimbus-dns-strategy',
		'class': 'cbi-input-select',
		'change': function() {
			draft.dns.strategy = strategySelect.value;
			ctx.markDirty({ skipTabRender: true });
		}
	}, snippets.DNS_STRATEGIES.map(function(st) {
		return E('option', {
			'value': st,
			'selected': (draft.dns.strategy || '') === st ? 'selected' : null
		}, st || _('(Default)'));
	}));

	var extraBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			ctx.modals.openExtraJsonModal(
				_('DNS Extra JSON'),
				_('Additional top-level sing-box dns fields (e.g. disable_cache, disable_expire, reverse_mapping, client_subnet).'),
				draft.dns.extra,
				function(obj) { draft.dns.extra = obj; }
			);
		}
	}, _('Extra JSON...'));

	var globalBar = E('div', { 'class': 'cbi-section-node' }, [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Final Server')),
			E('div', { 'class': 'cbi-value-field' }, finalCombo.container)
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-dns-strategy' }, _('Strategy')),
			E('div', { 'class': 'cbi-value-field' }, strategySelect)
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Advanced Options')),
			E('div', { 'class': 'cbi-value-field' }, E('div', {}, extraBtn))
		])
	]);

	function formatDnsTypeHint(t) {
		if (t !== 'local')
			return null;
		if (upstreamDns && upstreamDns.server) {
			var target = upstreamDns.interface
				? '%s (%s)'.format(upstreamDns.server, upstreamDns.interface)
				: upstreamDns.server;
			var text = _('Automatically follows OpenWrt upstream DNS: %s (auto-reloads on ISP DNS changes via hotplug).').format(target);
			if (upstreamDns.side_lan_risk)
				text += ' ' + _('Side-router notice: upstream DNS is in the LAN subnet; ensure your main router does not forward DNS back to this device.');
			return text;
		}
		return _('Automatically follows OpenWrt upstream DNS. No upstream DNS is detected yet; service will wait until network interfaces obtain DNS.');
	}

	// Section A: DNS Servers
	var srvCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				ctx.modals.openTypedItemModal({
					addTitle: _('Add DNS Server'),
					editTitle: _('Edit DNS Server: %s'),
					idPrefix: 'dns',
					list: draft.dns.servers,
					editIndex: null,
					defaultType: 'local',
					typeSuggestions: snippets.DNS_SERVER_TYPES,
					snippets: snippets.DNS_SERVER_SNIPPETS,
					tagPlaceholder: _('Enter unique DNS server tag'),
					typeHintFn: formatDnsTypeHint
				});
			}
		}, _('Add DNS Server'))
	]);

	var srvHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Summary')),
		E('th', { 'class': 'th' }, _('Remark')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var srvRows = [];

	if (draft.dns.servers.length === 0) {
		srvRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '6' }, E('em', {}, _('No DNS servers defined.')))
		]));
	} else {
		draft.dns.servers.forEach(function(srv, idx) {
			var cbId = 'nimbus-dns-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': srv.enabled !== false ? 'checked' : null,
				'change': function() {
					srv.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			srvRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, srv.tag || '-')),
				E('td', { 'class': 'td', 'data-title': _('Type') }, srv.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Summary') }, snippets.summarizeDnsServer(srv, upstreamDns)),
				E('td', { 'class': 'td', 'data-title': _('Remark') }, srv.remark || '-'),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() {
							ctx.modals.openTypedItemModal({
								addTitle: _('Add DNS Server'),
								editTitle: _('Edit DNS Server: %s'),
								idPrefix: 'dns',
								list: draft.dns.servers,
								editIndex: idx,
								defaultType: 'local',
								typeSuggestions: snippets.DNS_SERVER_TYPES,
								snippets: snippets.DNS_SERVER_SNIPPETS,
								tagPlaceholder: _('Enter unique DNS server tag'),
								typeHintFn: formatDnsTypeHint
							});
						}
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ctx.confirmDeleteRow(_('Delete DNS Server'), srv.tag || srv.id, function() {
								draft.dns.servers.splice(idx, 1);
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	// Section B: DNS Rules
	var drCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				ctx.modals.openRuleItemModal({
					scope: 'dns',
					addTitle: _('Add DNS Rule'),
					editTitle: _('Edit DNS Rule'),
					idPrefix: 'dr',
					list: draft.dns.rules,
					editIndex: null,
					targetKey: 'server',
					targetLabel: _('Target Server'),
					targetPlaceholder: _('Select or enter DNS server tag'),
					actionSuggestions: snippets.DNS_RULE_ACTIONS,
					targetSuggestions: model.getKnownDnsTags(draft),
					snippets: snippets.DNS_RULE_SNIPPETS
				});
			}
		}, _('Add DNS Rule'))
	]);

	var drHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Action')),
		E('th', { 'class': 'th' }, _('Target Server')),
		E('th', { 'class': 'th' }, _('Match Summary')),
		E('th', { 'class': 'th' }, _('Remark')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var drRows = [];

	if (draft.dns.rules.length === 0) {
		drRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No DNS rules defined.')))
		]));
	} else {
		draft.dns.rules.forEach(function(r, idx) {
			var cbId = 'nimbus-dr-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': r.enabled !== false ? 'checked' : null,
				'change': function() {
					r.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			drRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell(draft.dns.rules, idx),
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
				E('td', { 'class': 'td', 'data-title': _('Target Server') }, r.server ? E('code', {}, r.server) : '-'),
				E('td', { 'class': 'td', 'data-title': _('Match Summary') }, model.renderRuleMatchSummary(draft, r)),
				E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() {
							ctx.modals.openRuleItemModal({
								scope: 'dns',
								addTitle: _('Add DNS Rule'),
								editTitle: _('Edit DNS Rule'),
								idPrefix: 'dr',
								list: draft.dns.rules,
								editIndex: idx,
								targetKey: 'server',
								targetLabel: _('Target Server'),
								targetPlaceholder: _('Select or enter DNS server tag'),
								actionSuggestions: snippets.DNS_RULE_ACTIONS,
								targetSuggestions: model.getKnownDnsTags(draft),
								snippets: snippets.DNS_RULE_SNIPPETS
							});
						}
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ctx.confirmDeleteRow(_('Delete DNS Rule'), r.remark || r.action || r.id, function() {
								draft.dns.rules.splice(idx, 1);
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	dom.content(ctx.getTabPanel(), [
		E('div', { 'class': 'cbi-section' }, [
			E('h4', {}, _('DNS Settings')),
			globalBar
		]),
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('DNS Servers')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Define upstream DNS servers for sing-box, such as local (auto-following OpenWrt upstream DNS), DoH/DoT, or Fake-IP.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ srvHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, srvRows)
			]),
			srvCreateBar
		]),
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('DNS Rules')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Evaluated top-to-bottom (First-Match Wins) to route domain queries to a target DNS server or action.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ drHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, drRows)
			]),
			drCreateBar
		])
	]);
}

function renderRouteTab(ctx) {
	var draft = ctx.getDraft();
	var outTags = model.getKnownOutboundTags(draft);
	var dnsTags = model.getKnownDnsTags(draft);

	var finalCombo = snippets.createComboInput(draft.route.final || '', outTags, _('Select or enter outbound tag'));
	finalCombo.onChange(function() {
		draft.route.final = finalCombo.getValue();
		ctx.markDirty({ skipTabRender: true });
	});

	var resolverCombo = snippets.createComboInput(draft.route.default_domain_resolver || '', dnsTags, _('Select or enter DNS server tag'));
	resolverCombo.onChange(function() {
		draft.route.default_domain_resolver = resolverCombo.getValue();
		ctx.markDirty({ skipTabRender: true });
	});

	var extraBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			ctx.modals.openExtraJsonModal(
				_('Route Extra JSON'),
				_('Additional top-level sing-box route fields (e.g. auto_detect_interface, default_interface, default_mark).'),
				draft.route.extra,
				function(obj) { draft.route.extra = obj; }
			);
		}
	}, _('Extra JSON...'));

	var globalBar = E('div', { 'class': 'cbi-section-node' }, [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Final Outbound')),
			E('div', { 'class': 'cbi-value-field' }, finalCombo.container)
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Default Domain Resolver')),
			E('div', { 'class': 'cbi-value-field' }, resolverCombo.container)
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Advanced Options')),
			E('div', { 'class': 'cbi-value-field' }, E('div', {}, extraBtn))
		])
	]);

	// Section A: Route Rules
	var rrCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				ctx.modals.openRuleItemModal({
					scope: 'route',
					addTitle: _('Add Route Rule'),
					editTitle: _('Edit Route Rule'),
					idPrefix: 'rr',
					list: draft.route.rules,
					editIndex: null,
					targetKey: 'outbound',
					targetLabel: _('Target Outbound'),
					targetPlaceholder: _('Select or enter outbound tag'),
					actionSuggestions: snippets.ROUTE_RULE_ACTIONS,
					targetSuggestions: model.getKnownOutboundTags(draft),
					snippets: snippets.ROUTE_RULE_SNIPPETS
				});
			}
		}, _('Add Route Rule'))
	]);

	var rrHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Action')),
		E('th', { 'class': 'th' }, _('Target Outbound')),
		E('th', { 'class': 'th' }, _('Match Summary')),
		E('th', { 'class': 'th' }, _('Remark')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rrRows = [];

	if (draft.route.rules.length === 0) {
		rrRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No route rules defined.')))
		]));
	} else {
		draft.route.rules.forEach(function(r, idx) {
			var cbId = 'nimbus-rr-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': r.enabled !== false ? 'checked' : null,
				'change': function() {
					r.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			rrRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell(draft.route.rules, idx),
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
				E('td', { 'class': 'td', 'data-title': _('Target Outbound') }, r.outbound ? E('code', {}, r.outbound) : '-'),
				E('td', { 'class': 'td', 'data-title': _('Match Summary') }, model.renderRuleMatchSummary(draft, r)),
				E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() {
							ctx.modals.openRuleItemModal({
								scope: 'route',
								addTitle: _('Add Route Rule'),
								editTitle: _('Edit Route Rule'),
								idPrefix: 'rr',
								list: draft.route.rules,
								editIndex: idx,
								targetKey: 'outbound',
								targetLabel: _('Target Outbound'),
								targetPlaceholder: _('Select or enter outbound tag'),
								actionSuggestions: snippets.ROUTE_RULE_ACTIONS,
								targetSuggestions: model.getKnownOutboundTags(draft),
								snippets: snippets.ROUTE_RULE_SNIPPETS
							});
						}
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ctx.confirmDeleteRow(_('Delete Route Rule'), r.remark || r.action || r.id, function() {
								draft.route.rules.splice(idx, 1);
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	dom.content(ctx.getTabPanel(), [
		E('div', { 'class': 'cbi-section' }, [
			E('h4', {}, _('Route Settings')),
			globalBar
		]),
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('Route Rules')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Evaluated top-to-bottom (First-Match Wins) for protocol sniffing, DNS hijacking, rejection, or outbound routing.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ rrHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rrRows)
			]),
			rrCreateBar
		])
	]);
}

function renderRuleSetsTab(ctx) {
	var draft = ctx.getDraft();
	var rsCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				ctx.modals.openTypedItemModal({
					addTitle: _('Add Rule Set'),
					editTitle: _('Edit Rule Set: %s'),
					idPrefix: 'rs',
					list: draft.rule_sets,
					editIndex: null,
					defaultType: 'remote',
					typeSuggestions: snippets.RULE_SET_TYPES,
					hideEnabled: true,
					uniqueTag: true,
					showFormat: true,
					formatSuggestions: snippets.RULE_SET_FORMATS,
					snippets: snippets.RULE_SET_SNIPPETS,
					tagPlaceholder: _('Enter unique rule set tag')
				});
			}
		}, _('Add Rule Set'))
	]);

	var rsHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Format')),
		E('th', { 'class': 'th' }, _('Summary')),
		E('th', { 'class': 'th' }, _('Used By')),
		E('th', { 'class': 'th' }, _('Remark')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rsRows = [];

	if (draft.rule_sets.length === 0) {
		rsRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No rule sets defined.')))
		]));
	} else {
		draft.rule_sets.forEach(function(rs, idx) {
			var usedBy = rs.tag ? model.getRulesUsingRuleSet(draft, rs.tag) : [];
			var usedByNodes = [];
			usedBy.forEach(function(u, uIdx) {
				if (uIdx > 0)
					usedByNodes.push(E('br'));
				usedByNodes.push(u.enabled
					? E('span', {}, [ E('strong', {}, u.prefix), u.suffix ])
					: E('em', {}, u.label));
			});
			var usedByCell = usedByNodes.length > 0 ? E('small', {}, usedByNodes) : '-';

			rsRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, rs.tag || '-')),
				E('td', { 'class': 'td', 'data-title': _('Type') }, rs.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Format') }, rs.type === 'inline' ? '-' : (rs.format || '-')),
				E('td', { 'class': 'td', 'data-title': _('Summary') }, snippets.summarizeRuleSet(rs)),
				E('td', { 'class': 'td', 'data-title': _('Used By') }, usedByCell),
				E('td', { 'class': 'td', 'data-title': _('Remark') }, rs.remark || '-'),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() {
							ctx.modals.openTypedItemModal({
								addTitle: _('Add Rule Set'),
								editTitle: _('Edit Rule Set: %s'),
								idPrefix: 'rs',
								list: draft.rule_sets,
								editIndex: idx,
								defaultType: 'remote',
								typeSuggestions: snippets.RULE_SET_TYPES,
								hideEnabled: true,
								uniqueTag: true,
								showFormat: true,
								formatSuggestions: snippets.RULE_SET_FORMATS,
								snippets: snippets.RULE_SET_SNIPPETS,
								tagPlaceholder: _('Enter unique rule set tag')
							});
						}
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							var removedTag = rs.tag;
							var willDisable = [];
							if (removedTag) {
								usedBy.forEach(function(u) {
									if (!u.enabled)
										return;
									var srcRule = (u.scope === 'dns' ? draft.dns.rules : draft.route.rules)[u.index];
									var sim = srcRule ? snippets.removeRuleSetRef(srcRule.config, removedTag) : null;
									if (sim && sim.changed && model.hasEmptyRuleCondition(sim.config))
										willDisable.push(u.label);
								});
							}
							var msg;
							if (usedBy.length === 0) {
								msg = _('Remove "%s" from the Composer draft?').format(rs.tag || rs.id);
							} else if (willDisable.length > 0) {
								msg = _('Remove "%s"? It will be unlinked from rule(s): %s. Rule(s) left without conditions will be disabled: %s.').format(
									rs.tag || rs.id,
									usedBy.map(function(u) { return u.label; }).join(', '),
									willDisable.join(', ')
								);
							} else {
								msg = _('Remove "%s"? It will also be unlinked from rule(s): %s.').format(
									rs.tag || rs.id,
									usedBy.map(function(u) { return u.label; }).join(', ')
								);
							}
							uiHelpers.confirmAction(_('Delete Rule Set'), msg).then(function(yes) {
								if (!yes)
									return;
								draft.rule_sets.splice(idx, 1);
								if (removedTag) {
									[ draft.dns.rules, draft.route.rules ].forEach(function(list) {
										list.forEach(function(r) {
											var res = snippets.removeRuleSetRef(r.config, removedTag);
											if (res.changed) {
												r.config = res.config;
												if (model.hasEmptyRuleCondition(r.config))
													r.enabled = false;
											}
										});
									});
								}
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	dom.content(ctx.getTabPanel(), [
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('Rule Sets (rule_set)')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Shared rule sets (route.rule_set) referenced by both DNS rules and Route rules.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ rsHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rsRows)
			]),
			rsCreateBar
		])
	]);
}

function renderOverrideTab(ctx) {
	var draft = ctx.getDraft();
	var errBox = uiHelpers.createErrBox();
	var initialErr = ctx.getOverrideError();
	if (initialErr)
		errBox.show(initialErr);

	var textarea = E('textarea', {
		'class': 'cbi-input-textarea',
		'rows': '20',
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, ctx.getOverrideText());

	function validateOverrideText() {
		var text = textarea.value;
		ctx.setOverrideText(text);
		var res = snippets.parseJsonObject(text);
		if (res.ok) {
			draft.override = res.value;
			ctx.setOverrideError(null);
			errBox.hide();
		} else {
			ctx.setOverrideError(res.error);
			errBox.show(res.error);
		}
	}

	textarea.addEventListener('input', function() {
		validateOverrideText();
		ctx.markDirty({ skipTabRender: true });
	});

	textarea.addEventListener('blur', validateOverrideText);

	var snipSelect = E('select', { 'class': 'cbi-input-select', 'style': 'width:auto;' }, [
		E('option', { 'value': '' }, _('-- Select Override Snippet --'))
	].concat(snippets.OVERRIDE_SNIPPETS.map(function(s) {
		return E('option', { 'value': s.id }, s.label);
	})));

	var mergeBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			var sid = snipSelect.value;
			if (!sid)
				return;
			var found = null;
			snippets.OVERRIDE_SNIPPETS.forEach(function(s) {
				if (s.id === sid)
					found = s;
			});
			if (!found)
				return;
			var cur = snippets.parseJsonObject(textarea.value);
			if (!cur.ok) {
				ctx.setOverrideError(cur.error);
				errBox.show(cur.error);
				return;
			}
			errBox.hide();
			draft.override = model.mergeOverridePatch(cur.value, model.resolveSnippetTags(draft, found.patch || {}));
			ctx.syncOverrideTextFromDraft();
			textarea.value = ctx.getOverrideText();
			ctx.markDirty({ skipTabRender: true });
		}
	}, _('Insert / Merge Snippet'));

	var formatBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			var cur = snippets.parseJsonObject(textarea.value);
			if (!cur.ok) {
				ctx.setOverrideError(cur.error);
				errBox.show(cur.error);
				return;
			}
			errBox.hide();
			draft.override = cur.value;
			ctx.syncOverrideTextFromDraft();
			textarea.value = ctx.getOverrideText();
		}
	}, _('Format JSON'));

	dom.content(ctx.getTabPanel(), [
		E('div', { 'class': 'cbi-section' }, [
			E('h4', {}, _('Override')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Top-level RFC 7396 JSON Merge Patch applied before dataplane synthesis (null deletes keys; arrays replace). Supports services (api, hysteria-realm), endpoints, http_clients, experimental, ntp, etc.')),
			errBox.el,
			E('div', { 'class': 'cbi-section-node' }, textarea),
			E('div', { 'class': 'cbi-section-create' }, [
				snipSelect,
				' ',
				mergeBtn,
				' ',
				formatBtn
			])
		])
	]);
}

return baseclass.extend({
	renderDnsTab: renderDnsTab,
	renderRouteTab: renderRouteTab,
	renderRuleSetsTab: renderRuleSetsTab,
	renderOverrideTab: renderOverrideTab
});
