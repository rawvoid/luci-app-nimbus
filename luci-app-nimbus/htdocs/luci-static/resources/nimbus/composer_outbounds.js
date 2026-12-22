'use strict';
'require baseclass';
'require dom';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.composer_snippets as snippets';
'require nimbus.composer_model as model';

function renderCountPill(text, opts) {
	var o = opts || {};
	var label = o.warn ? ('⚠ ' + text) : text;
	var cls = o.warn ? 'label warning' : 'label';

	if (typeof o.onClick === 'function') {
		var linkAttrs = {
			'href': '#',
			'class': cls,
			'data-clickable': 'true',
			'click': function(ev) {
				ev.preventDefault();
				o.onClick(ev);
			}
		};
		if (o.title)
			linkAttrs.title = o.title;
		return E('a', linkAttrs, label);
	}

	var spanAttrs = { 'class': cls };
	if (o.title)
		spanAttrs.title = o.title;
	return E('span', spanAttrs, label);
}

function renderUsedByCell(usedBy, onShowAll) {
	if (!Array.isArray(usedBy) || usedBy.length === 0)
		return '-';
	var maxShown = 3;
	var usedByNodes = [];
	usedBy.slice(0, maxShown).forEach(function(u, uIdx) {
		if (uIdx > 0)
			usedByNodes.push(', ');
		var lbl = u.viaWildcard ? '%s (*)'.format(u.tag) : u.tag;
		usedByNodes.push(u.enabled
			? E('span', {}, lbl)
			: E('em', {}, lbl));
	});
	if (usedBy.length > maxShown) {
		var fullList = usedBy.map(function(u) {
			return u.viaWildcard ? '%s (*)'.format(u.tag) : u.tag;
		}).join(', ');
		usedByNodes.push(' ', E('a', {
			'href': '#',
			'title': fullList,
			'click': function(ev) {
				ev.preventDefault();
				if (typeof onShowAll === 'function')
					onShowAll();
			}
		}, _('(+%d more)').format(usedBy.length - maxShown)));
	}
	return E('small', {}, usedByNodes);
}

function renderNodeSetsSection(ctx, shared) {
	var draft = shared.draft;
	var profiles = shared.profiles;
	var nodeCounts = shared.nodeCounts;
	var pmap = shared.pmap;
	var subUrl = shared.subUrl;

	var nsCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() { ctx.modals.openNodeSetModal(null); }
		}, _('Add Node Set'))
	]);
	var nsNodes = [
		E('h4', {}, _('Subscription Node Sets')),
		E('div', { 'class': 'cbi-section-descr' }, [
			E('span', {}, _('Filter and extract proxy nodes from subscriptions or local files by protocol and keyword for outbound groups to reference in order.')),
			' ',
			E('a', { 'href': subUrl }, _('Manage Subscriptions'))
		])
	];

	if (nodeCounts.error) {
		nsNodes.push(E('div', {
			'class': 'alert-message warning'
		}, [
			E('span', {}, _('Failed to evaluate node counts: %s').format(nodeCounts.error)),
			' ',
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': function() {
					ctx.refreshNodeCountsIfNeeded(true);
					renderOutboundsTab(ctx);
				}
			}, _('Retry'))
		]));
	}

	var orphanSets = draft.node_sets.filter(function(ns) {
		return ns && ns.profile_id && !pmap[ns.profile_id];
	});
	if (orphanSets.length > 0) {
		nsNodes.push(E('div', {
			'class': 'alert-message warning'
		}, _('Some node sets reference missing subscription(s): %s').format(
			orphanSets.map(function(ns) { return '%s (%s)'.format(ns.name || ns.id, ns.profile_id); }).join(', ')
		)));
	}

	var nsHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Name & Subscription')),
		E('th', { 'class': 'th' }, _('Nodes')),
		E('th', { 'class': 'th' }, _('Extraction Rules')),
		E('th', { 'class': 'th' }, _('Used By Groups')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var nsRows = [];

	if (draft.node_sets.length === 0) {
		var emptyNodes = [ E('em', {}, _('No node sets configured. Click "Add Node Set" to extract nodes from your subscriptions.')) ];
		if (profiles.length === 0) {
			emptyNodes.push(' ');
			emptyNodes.push(E('a', { 'href': subUrl }, _('Go to Subscriptions')));
		}
		nsRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, emptyNodes)
		]));
	} else {
		draft.node_sets.forEach(function(ns, idx) {
			var cbId = 'nimbus-ns-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': ns.enabled !== false ? 'checked' : null,
				'change': function() {
					if (enCb.checked && (!String(ns.name || '').trim() || !String(ns.profile_id || '').trim())) {
						enCb.checked = false;
						ctx.modals.openNodeSetModal(idx, null, _('Please complete required fields before enabling.'));
						return;
					}
					ns.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			var prof = pmap[ns.profile_id];
			var subLine = prof
				? [
					E('span', {}, prof.name || prof.id),
					' · ',
					E('code', {}, prof.filename || '-'),
					prof.exists ? '' : E('em', {}, ' (' + _('Missing') + ')')
				]
				: [ E('em', {}, _('Missing subscription: %s').format(ns.profile_id || '-')) ];

			var nameCell = [
				E('strong', {}, ns.name || ns.id),
				E('br'),
				E('small', {}, subLine)
			];

			var countCell;
			if (ns.enabled === false) {
				countCell = '-';
			} else if (nodeCounts.loading) {
				countCell = '...';
			} else if (Object.prototype.hasOwnProperty.call(nodeCounts.perSet, ns.id)) {
				var cnt = nodeCounts.perSet[ns.id];
				countCell = renderCountPill(_('%d nodes').format(cnt), {
					warn: cnt === 0,
					title: cnt === 0 ? _('No nodes matched; click to inspect') : _('Click to inspect matched nodes'),
					onClick: function() { ctx.modals.openNodeSetNodesModal(ns); }
				});
			} else {
				countCell = '-';
			}

			var ruleParts = [];
			if (ns.include_regex)
				ruleParts.push(_('Include: /%s/').format(ns.include_regex));
			if (ns.exclude_regex)
				ruleParts.push(_('Exclude: /%s/').format(ns.exclude_regex));
			if (ns.tag_prefix)
				ruleParts.push(_('Prefix: %s').format(ns.tag_prefix));
			if (ns.node_override && Object.keys(ns.node_override).length > 0)
				ruleParts.push(_('Override: %d keys').format(Object.keys(ns.node_override).length));
			var rulesCell = ruleParts.length > 0
				? E('small', {}, ruleParts.join(' · '))
				: E('em', {}, _('All Nodes'));

			var usedBy = model.getGroupsUsingNodeSet(draft, ns.id, ns.enabled !== false);
			var usedByCell = renderUsedByCell(usedBy, function() {
				ctx.modals.openNodeSetGroupsModal(ns, usedBy);
			});

			nsRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell(draft.node_sets, idx),
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Name & Subscription') }, nameCell),
				E('td', { 'class': 'td', 'data-title': _('Nodes') }, countCell),
				E('td', { 'class': 'td', 'data-title': _('Extraction Rules') }, rulesCell),
				E('td', { 'class': 'td', 'data-title': _('Used By Groups') }, usedByCell),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() { ctx.modals.openNodeSetModal(idx); }
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function() { ctx.modals.openNodeSetModal(null, ns); }
					}, _('Clone')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							var directGroups = draft.outbound_groups.filter(function(g) {
								return Array.isArray(g.node_sets) && g.node_sets.indexOf(ns.id) >= 0;
							});
							var msg = directGroups.length > 0
								? _('Remove "%s"? It will also be unlinked from outbound group(s): %s.').format(
									ns.name || ns.id,
									directGroups.map(function(g) { return g.tag || g.id; }).join(', ')
								)
								: _('Remove "%s" from the Composer draft?').format(ns.name || ns.id);
							uiHelpers.confirmAction(_('Delete Node Set'), msg).then(function(yes) {
								if (!yes)
									return;
								draft.node_sets.splice(idx, 1);
								draft.outbound_groups.forEach(function(g) {
									if (Array.isArray(g.node_sets))
										g.node_sets = g.node_sets.filter(function(ref) { return ref !== ns.id; });
								});
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	nsNodes.push(E('table', { 'class': 'table cbi-section-table' }, [
		E('thead', { 'class': 'thead cbi-section-thead' }, [ nsHeadRow ]),
		E('tbody', { 'class': 'tbody cbi-section-tbody' }, nsRows)
	]));
	nsNodes.push(nsCreateBar);
	return E('div', { 'class': 'cbi-section cbi-tblsection' }, nsNodes);
}

function renderOutboundGroupsSection(ctx, shared) {
	var draft = shared.draft;
	var nodeCounts = shared.nodeCounts;
	var defaultExcludeTypes = shared.defaultExcludeTypes;
	var nsMap = shared.nsMap;
	var outMap = shared.outMap;

	var grpCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() { ctx.modals.openGroupModal(null); }
		}, _('Add Group'))
	]);

	var grpHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Members')),
		E('th', { 'class': 'th' }, _('Member Sources')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var grpRows = [];

	if (draft.outbound_groups.length === 0) {
		grpRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No outbound groups defined.')))
		]));
	} else {
		draft.outbound_groups.forEach(function(g, idx) {
			var cbId = 'nimbus-grp-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': g.enabled !== false ? 'checked' : null,
				'change': function() {
					if (enCb.checked && ((g.type !== 'selector' && g.type !== 'urltest') || !String(g.tag || '').trim())) {
						enCb.checked = false;
						ctx.modals.openGroupModal(idx, _('Please complete required fields before enabling.'));
						return;
					}
					g.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			var memberCell;
			if (g.enabled === false) {
				memberCell = '-';
			} else if (nodeCounts.loading) {
				memberCell = '...';
			} else if (Object.prototype.hasOwnProperty.call(nodeCounts.perGroup, g.id)) {
				var gc = nodeCounts.perGroup[g.id];
				if (gc.total === 0) {
					memberCell = renderCountPill(_('%d members').format(0), {
						warn: true,
						title: _('Empty outbound group will fail validation')
					});
				} else if (gc.explicit === 0) {
					memberCell = renderCountPill(_('%d nodes').format(gc.nodes));
				} else if (gc.nodes === 0) {
					memberCell = renderCountPill(_('%d explicit').format(gc.explicit));
				} else {
					memberCell = [
						renderCountPill(_('%d members').format(gc.total)),
						E('br'),
						E('small', {}, _('%d explicit · %d nodes').format(gc.explicit, gc.nodes))
					];
				}
			} else {
				memberCell = '-';
			}

			var explicitList = Array.isArray(g.outbounds) ? g.outbounds : [];
			var spRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
			var nsRefs = Array.isArray(g.node_sets) ? g.node_sets : [];
			var summaryParts = [];
			if (explicitList.length > 0)
				summaryParts.push(_('Explicit: %s').format(explicitList.join(', ')));
			if (spRefs.length > 0) {
				var spDesc = spRefs.indexOf('*') >= 0
					? _('* All proxies')
					: spRefs.map(function(ref) {
						var out = outMap[ref];
						if (!out)
							return '%s (%s)'.format(ref, _('Missing'));
						if (!model.isStandaloneProxyType(out, defaultExcludeTypes))
							return '%s (%s)'.format(out.tag || out.id, _('Non-proxy'));
						return out.tag || out.id;
					}).join(', ');
				summaryParts.push(_('Standalone: %s').format(spDesc));
			}
			if (nsRefs.length > 0) {
				var nsDesc = nsRefs.indexOf('*') >= 0
					? _('* All enabled')
					: nsRefs.map(function(ref) {
						var ns = nsMap[ref];
						return ns ? (ns.name || ns.id) : '%s (%s)'.format(ref, _('Missing'));
					}).join(', ');
				summaryParts.push(_('Node Sets: %s').format(nsDesc));
			}

			var summaryCell = [
				E('span', {}, summaryParts.length ? summaryParts.join(' · ') : '-')
			];
			if (g.remark) {
				summaryCell.push(E('br'));
				summaryCell.push(E('small', {}, g.remark));
			}

			grpRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell(draft.outbound_groups, idx),
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, g.tag || '-')),
				E('td', { 'class': 'td', 'data-title': _('Type') }, g.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Members') }, memberCell),
				E('td', { 'class': 'td', 'data-title': _('Member Sources') }, summaryCell),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() { ctx.modals.openGroupModal(idx); }
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ctx.confirmDeleteRow(_('Delete Group'), g.tag || g.id, function() {
								draft.outbound_groups.splice(idx, 1);
								ctx.markDirty();
							});
						}
					}, _('Delete'))
				]))
			]));
		});
	}

	return E('div', { 'class': 'cbi-section cbi-tblsection' }, [
		E('h4', {}, _('Outbound Groups (selector / urltest)')),
		E('div', { 'class': 'cbi-section-descr' },
			_('Combine subscription node sets and standalone outbounds into manual selection (selector) or auto-benchmark (urltest) policy groups.')),
		E('table', { 'class': 'table cbi-section-table' }, [
			E('thead', { 'class': 'thead cbi-section-thead' }, [ grpHeadRow ]),
			E('tbody', { 'class': 'tbody cbi-section-tbody' }, grpRows)
		]),
		grpCreateBar
	]);
}

function renderStandaloneOutboundsSection(ctx, shared) {
	var draft = shared.draft;
	var defaultExcludeTypes = shared.defaultExcludeTypes;

	function openManualOutboundModal(editIndex, seedItem, initialError) {
		ctx.modals.openTypedItemModal({
			addTitle: _('Add Standalone Outbound'),
			editTitle: _('Edit Outbound: %s'),
			idPrefix: 'out',
			list: draft.outbounds,
			editIndex: editIndex,
			seedItem: seedItem,
			defaultType: 'direct',
			typeSuggestions: snippets.OUTBOUND_TYPES,
			snippets: snippets.OUTBOUND_SNIPPETS,
			tagPlaceholder: _('Enter unique outbound tag'),
			uniqueTag: true,
			initialError: initialError
		});
	}

	var outCreateBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() { openManualOutboundModal(null); }
		}, _('Add Outbound'))
	]);

	var outHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Order')),
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Summary')),
		E('th', { 'class': 'th' }, _('Used By Groups')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var outRows = [];

	if (draft.outbounds.length === 0) {
		outRows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '7' }, E('em', {}, _('No standalone outbounds defined.')))
		]));
	} else {
		draft.outbounds.forEach(function(o, idx) {
			var cbId = 'nimbus-out-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': o.enabled !== false ? 'checked' : null,
				'change': function() {
					if (enCb.checked && (!String(o.type || '').trim() || !String(o.tag || '').trim())) {
						enCb.checked = false;
						openManualOutboundModal(idx, null, _('Please complete required fields before enabling.'));
						return;
					}
					o.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			var tagCell = [ E('code', {}, o.tag || '-') ];
			if (o.remark) {
				tagCell.push(E('br'));
				tagCell.push(E('small', {}, o.remark));
			}

			var outUsedBy = model.getGroupsUsingStandalone(draft, o, defaultExcludeTypes);
			var outUsedByCell = renderUsedByCell(outUsedBy, function() {
				ctx.modals.openStandaloneGroupsModal(o, outUsedBy);
			});

			outRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				ctx.renderOrderCell(draft.outbounds, idx),
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Tag') }, tagCell),
				E('td', { 'class': 'td', 'data-title': _('Type') }, o.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Summary') }, snippets.summarizeOutbound(o)),
				E('td', { 'class': 'td', 'data-title': _('Used By Groups') }, outUsedByCell),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() { openManualOutboundModal(idx); }
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function() { openManualOutboundModal(null, o); }
					}, _('Clone')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							var otag = typeof o.tag === 'string' ? o.tag.trim() : '';
							var explicitGroups = otag
								? draft.outbound_groups.filter(function(g) {
									return Array.isArray(g.outbounds) && g.outbounds.some(function(m) {
										return typeof m === 'string' && m.trim() === otag;
									});
								})
								: [];
							var selectedGroups = o.id
								? draft.outbound_groups.filter(function(g) {
									return Array.isArray(g.standalone_proxies) && g.standalone_proxies.indexOf(o.id) >= 0;
								})
								: [];
							var explicitNames = explicitGroups.map(function(g) { return g.tag || g.id; }).join(', ');
							var selectedNames = selectedGroups.map(function(g) { return g.tag || g.id; }).join(', ');
							var msg;
							if (selectedGroups.length > 0 && explicitGroups.length > 0) {
								msg = _('Remove "%s"? It will be unlinked from Standalone Outbounds of %s, and is still referenced in Explicit Outbounds of %s.').format(
									o.tag || o.id,
									selectedNames,
									explicitNames
								);
							} else if (selectedGroups.length > 0) {
								msg = _('Remove "%s"? It will also be unlinked from outbound group(s): %s.').format(
									o.tag || o.id,
									selectedNames
								);
							} else if (explicitGroups.length > 0) {
								msg = _('Remove "%s"? It is still referenced in Explicit Outbounds of outbound group(s): %s.').format(
									o.tag || o.id,
									explicitNames
								);
							} else {
								msg = _('Remove "%s" from the Composer draft?').format(o.tag || o.id);
							}
							uiHelpers.confirmAction(_('Delete Outbound'), msg).then(function(yes) {
								if (!yes)
									return;
								draft.outbounds.splice(idx, 1);
								if (o.id) {
									draft.outbound_groups.forEach(function(g) {
										if (Array.isArray(g.standalone_proxies))
											g.standalone_proxies = g.standalone_proxies.filter(function(ref) { return ref !== o.id; });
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

	return E('div', { 'class': 'cbi-section cbi-tblsection' }, [
		E('h4', {}, _('Standalone Outbounds')),
		E('div', { 'class': 'cbi-section-descr' },
			_('Individual outbounds such as direct, custom proxy nodes, or upstream proxies that can be referenced by outbound groups or route rules.')),
		E('table', { 'class': 'table cbi-section-table' }, [
			E('thead', { 'class': 'thead cbi-section-thead' }, [ outHeadRow ]),
			E('tbody', { 'class': 'tbody cbi-section-tbody' }, outRows)
		]),
		outCreateBar
	]);
}

function renderOutboundsTab(ctx) {
	ctx.refreshNodeCountsIfNeeded(false);

	var draft = ctx.getDraft();
	var profiles = ctx.getProfiles();
	var shared = {
		draft: draft,
		profiles: profiles,
		nodeCounts: ctx.getNodeCounts(),
		defaultExcludeTypes: ctx.getDefaultExcludeTypes(),
		pmap: model.getProfileMap(profiles),
		nsMap: model.getNodeSetMap(draft),
		outMap: model.getOutboundMap(draft),
		subUrl: L.url('admin', 'services', 'nimbus', 'subscriptions')
	};

	dom.content(ctx.getTabPanel(), [
		renderNodeSetsSection(ctx, shared),
		renderOutboundGroupsSection(ctx, shared),
		renderStandaloneOutboundsSection(ctx, shared)
	]);
}

function renderInboundsTab(ctx) {
	var draft = ctx.getDraft();
	var autoInbounds = ctx.getAutoInbounds();
	var dnsPortNote;
	if (autoInbounds.dns_mode === 'dnsmasq_singbox') {
		dnsPortNote = _('DNS Mode: dnsmasq -> sing-box (port %d)').format(autoInbounds.singbox_dns_port || 5353);
	} else if (autoInbounds.dns_mode === 'dnsmasq_custom') {
		dnsPortNote = _('DNS Mode: %s').format(_('dnsmasq -> Custom Upstreams'));
	} else {
		dnsPortNote = _('DNS Mode: %s').format(autoInbounds.dns_mode || 'none');
	}

	var descrEl = E('div', { 'class': 'cbi-section-descr' }, [
		E('strong', {}, _('Managed Dataplane Inbounds (%s):').format(autoInbounds.proxy_mode || 'tproxy_redirect')),
		' ',
		E('span', {},
			_('Redirect TCP port %d · TPROXY UDP port %d · %s. Nimbus automatically injects missing transparent proxy or DNS inbounds at runtime and reuses matching user-defined ones (conflicting tun inbounds are stripped).')
				.format(autoInbounds.redirect_port || 7891, autoInbounds.tproxy_port || 7892, dnsPortNote))
	]);

	var createBar = E('div', { 'class': 'cbi-section-create' }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'click': function() {
				ctx.modals.openTypedItemModal({
					addTitle: _('Add Inbound'),
					editTitle: _('Edit Inbound: %s'),
					idPrefix: 'in',
					list: draft.inbounds,
					editIndex: null,
					defaultType: 'mixed',
					typeSuggestions: snippets.INBOUND_TYPES,
					snippets: snippets.INBOUND_SNIPPETS,
					tagPlaceholder: _('Enter unique inbound tag')
				});
			}
		}, _('Add Inbound'))
	]);

	var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Enabled')),
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Listen Summary')),
		E('th', { 'class': 'th' }, _('Remark')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rows = [];

	if (draft.inbounds.length === 0) {
		rows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '6' }, E('em', {}, _('No custom inbounds configured.')))
		]));
	} else {
		draft.inbounds.forEach(function(inb, idx) {
			var cbId = 'nimbus-in-en-' + idx;
			var enCb = E('input', {
				'id': cbId,
				'type': 'checkbox',
				'checked': inb.enabled !== false ? 'checked' : null,
				'change': function() {
					inb.enabled = enCb.checked;
					ctx.markDirty();
				}
			});

			rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
				E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, inb.tag || '-')),
				E('td', { 'class': 'td', 'data-title': _('Type') }, inb.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Listen Summary') }, snippets.summarizeInbound(inb)),
				E('td', { 'class': 'td', 'data-title': _('Remark') }, inb.remark || '-'),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-edit',
						'click': function() {
							ctx.modals.openTypedItemModal({
								addTitle: _('Add Inbound'),
								editTitle: _('Edit Inbound: %s'),
								idPrefix: 'in',
								list: draft.inbounds,
								editIndex: idx,
								defaultType: 'mixed',
								typeSuggestions: snippets.INBOUND_TYPES,
								snippets: snippets.INBOUND_SNIPPETS,
								tagPlaceholder: _('Enter unique inbound tag')
							});
						}
					}, _('Edit')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							ctx.confirmDeleteRow(_('Delete Inbound'), inb.tag || inb.id, function() {
								draft.inbounds.splice(idx, 1);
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
			E('h4', {}, _('Custom Inbounds')),
			descrEl,
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
			]),
			createBar
		])
	]);
}

return baseclass.extend({
	renderOutboundsTab: renderOutboundsTab,
	renderInboundsTab: renderInboundsTab
});
