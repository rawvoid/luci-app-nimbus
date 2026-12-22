'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.composer_snippets as snippets';
'require nimbus.composer_model as model';

function createFormatJsonBtn(textarea, errBox, onError) {
	return E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			var parsed = uiHelpers.parseJsonObject(textarea.value);
			if (!parsed.ok) {
				if (typeof onError === 'function')
					onError(parsed.error);
				else if (errBox)
					errBox.show(parsed.error);
				return;
			}
			if (errBox)
				errBox.hide();
			textarea.value = uiHelpers.prettyJson(parsed.value);
		}
	}, _('Format JSON'));
}

function buildSnippetTextarea(initialObj, snippetList, onApplySnippet, errBox, rows, textareaId, snippetSelectId) {
	var taAttrs = {
		'class': 'cbi-input-textarea',
		'rows': String(rows || 10),
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	};
	if (textareaId)
		taAttrs['id'] = textareaId;
	var textarea = E('textarea', taAttrs, uiHelpers.prettyJson(initialObj));

	var snipAttrs = { 'class': 'cbi-input-select' };
	if (snippetSelectId)
		snipAttrs['id'] = snippetSelectId;
	var snipSelect = E('select', snipAttrs, [
		E('option', { 'value': '' }, _('-- Select Snippet --'))
	].concat((snippetList || []).map(function(s) {
		return E('option', { 'value': s.id }, s.label);
	})));

	var applyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			var sid = snipSelect.value;
			if (!sid)
				return;
			var found = null;
			(snippetList || []).forEach(function(s) {
				if (s.id === sid)
					found = s;
			});
			if (!found)
				return;
			if (errBox)
				errBox.hide();
			if (onApplySnippet)
				onApplySnippet(found, textarea);
		}
	}, _('Apply Snippet'));

	var formatBtn = createFormatJsonBtn(textarea, errBox);
	var quickFillRow = uiHelpers.cbiRow(
		_('Quick Fill'),
		E('div', {}, E('div', { 'class': 'control-group' }, [ snipSelect, applyBtn ])),
		null,
		snippetSelectId || null
	);

	return {
		el: [ textarea, E('div', {}, formatBtn) ],
		quickFillRow: quickFillRow,
		textarea: textarea,
		parse: function() {
			return uiHelpers.parseJsonObject(textarea.value);
		}
	};
}

function createModalTabs(tabDefs, initialId) {
	var tabs = Array.isArray(tabDefs) ? tabDefs : [];
	var activeId = initialId || (tabs[0] ? tabs[0].id : '');
	var liMap = {};
	var panelMap = {};

	function applyActive(id) {
		activeId = id;
		tabs.forEach(function(t) {
			var isAct = (t.id === activeId);
			if (liMap[t.id])
				liMap[t.id].className = isAct ? 'cbi-tab' : 'cbi-tab-disabled';
			if (panelMap[t.id]) {
				panelMap[t.id].setAttribute('data-tab-active', isAct ? 'true' : 'false');
				panelMap[t.id].style.display = isAct ? '' : 'none';
			}
		});
	}

	var menuEl = E('ul', { 'class': 'cbi-tabmenu' }, tabs.map(function(t) {
		var li = E('li', { 'class': 'cbi-tab-disabled', 'data-tab': t.id }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					applyActive(t.id);
				}
			}, t.label)
		]);
		liMap[t.id] = li;
		return li;
	}));

	var containerEl = E('div', { 'class': 'cbi-section-node cbi-section-node-tabbed' }, tabs.map(function(t) {
		var panel = E('div', {
			'data-tab': t.id,
			'data-tab-title': t.label,
			'data-tab-active': 'false',
			'style': 'display:none;'
		}, t.content || []);
		panelMap[t.id] = panel;
		return panel;
	}));

	applyActive(activeId);

	return {
		menuEl: menuEl,
		containerEl: containerEl,
		setActive: function(id) {
			if (panelMap[id])
				applyActive(id);
		}
	};
}

function createGroupMemberPicker(cfg) {
	var initialRefs = Array.isArray(cfg.initialRefs) ? cfg.initialRefs : [];
	var isAllMode = initialRefs.indexOf('*') >= 0;
	var invalidRefs = isAllMode ? [] : initialRefs.filter(function(ref) {
		return ref && ref !== '*' && !Object.prototype.hasOwnProperty.call(cfg.choices, ref);
	});
	var initialSelectedIds = isAllMode ? [] : initialRefs.filter(function(ref) {
		return ref && ref !== '*' && Object.prototype.hasOwnProperty.call(cfg.choices, ref);
	});
	var initialMode = isAllMode
		? 'all'
		: ((initialSelectedIds.length > 0 || invalidRefs.length > 0) ? 'selected' : 'none');

	var modeSelect = E('select', { 'id': cfg.modeId, 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'all', 'selected': initialMode === 'all' ? 'selected' : null }, cfg.allLabel),
		E('option', { 'value': 'selected', 'selected': initialMode === 'selected' ? 'selected' : null }, cfg.selectedLabel),
		E('option', { 'value': 'none', 'selected': initialMode === 'none' ? 'selected' : null }, _('Do not include'))
	]);

	var dropdown = cfg.order.length > 0
		? new ui.Dropdown(initialSelectedIds, cfg.choices, {
			multiple: true,
			create: false,
			optional: true,
			sort: cfg.order,
			display_items: 4
		})
		: null;

	var fieldChildren = [];
	if (dropdown)
		fieldChildren.push(dropdown.render());
	else
		fieldChildren.push(E('div', { 'class': 'cbi-value-description' }, cfg.emptyDescr));
	if (invalidRefs.length > 0) {
		fieldChildren.push(E('div', { 'class': 'cbi-value-description' },
			cfg.formatInvalidWarning(invalidRefs)));
	}

	var modeRow = uiHelpers.cbiRow(cfg.modeTitle, modeSelect, cfg.modeDescr, cfg.modeId);
	var selectedRow = uiHelpers.cbiRow(cfg.selectedTitle, fieldChildren, null, null);

	function syncVisibility() {
		selectedRow.style.display = (modeSelect.value === 'selected') ? '' : 'none';
	}
	modeSelect.addEventListener('change', syncVisibility);
	syncVisibility();

	return {
		modeRow: modeRow,
		selectedRow: selectedRow,
		getValue: function() {
			var mode = modeSelect.value;
			if (mode === 'all')
				return [ '*' ];
			if (mode !== 'selected' || !dropdown)
				return [];
			var vals = dropdown.getValue();
			return Array.isArray(vals) ? vals : (vals ? [ vals ] : []);
		}
	};
}

function createConditionCtrl(f, initVal, opts) {
	var removeBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-negative',
		'click': function() { opts.onRemove(f.key); }
	}, _('Remove'));

	var readFn;
	var focusFn;
	var fieldBody;
	var labelFor = null;
	var inputId = 'nimbus-rf-' + f.key;

	if (f.kind === 'dropdown') {
		var dd = snippets.createMultiDropdown(initVal || [], opts.getSuggestions(f, initVal), {
			create: f.create !== false,
			placeholder: f.placeholder,
			customPlaceholder: f.customPlaceholder
		});
		readFn = function() { return { ok: true, value: dd.getValue() }; };
		focusFn = function() {
			if (dd.container && typeof dd.container.focus === 'function')
				dd.container.focus();
		};
		fieldBody = E('div', { 'class': 'control-group' }, [ dd.container, removeBtn ]);
	} else if (f.kind === 'combo') {
		var cb = snippets.createComboInput(initVal || '', opts.getSuggestions(f, initVal), f.placeholder);
		readFn = function() { return { ok: true, value: cb.getValue() }; };
		focusFn = function() {
			if (cb.container && typeof cb.container.focus === 'function')
				cb.container.focus();
		};
		fieldBody = E('div', { 'class': 'control-group' }, [ cb.container, removeBtn ]);
	} else if (f.kind === 'boolean') {
		var chk = E('input', { 'id': inputId, 'type': 'checkbox', 'checked': initVal === true ? 'checked' : null });
		labelFor = inputId;
		readFn = function() { return { ok: true, value: chk.checked }; };
		focusFn = function() { chk.focus(); };
		fieldBody = [
			E('div', { 'class': 'cbi-checkbox' }, [ chk, E('label', { 'for': inputId }) ]),
			' ',
			removeBtn
		];
	} else {
		var textInput = E('input', {
			'id': inputId,
			'type': 'text',
			'class': 'cbi-input-text',
			'value': Array.isArray(initVal) ? initVal.join(', ') : '',
			'placeholder': f.placeholder || ''
		});
		labelFor = inputId;
		focusFn = function() { textInput.focus(); };
		fieldBody = E('div', { 'class': 'control-group' }, [ textInput, removeBtn ]);
		if (f.kind === 'int_list') {
			readFn = function() {
				var tokens = model.parseUniqueList(textInput.value);
				var nums = [];
				for (var i = 0; i < tokens.length; i++) {
					if (!/^[0-9]+$/.test(tokens[i]))
						return { ok: false, error: _('%s contains invalid port "%s" (expected 0-65535).').format(f.label, tokens[i]) };
					var n = parseInt(tokens[i], 10);
					if (isNaN(n) || n < 0 || n > 65535)
						return { ok: false, error: _('%s contains invalid port "%s" (expected 0-65535).').format(f.label, tokens[i]) };
					nums.push(n);
				}
				return { ok: true, value: nums };
			};
		} else {
			readFn = function() { return { ok: true, value: model.parseUniqueList(textInput.value) }; };
		}
	}

	var descr = f.description || '';
	if (f.key === 'rule_set' && !opts.hasRuleSets)
		descr = _('No rule sets defined yet. Add one in the Rule Sets tab.');

	return {
		read: readFn,
		focus: focusFn,
		row: uiHelpers.cbiRow(f.label, E('div', {}, fieldBody), descr || null, labelFor)
	};
}

function renderNodesListBox(res, emptyText) {
	if (!res || res.ok === false)
		return E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res));

	var nodes = Array.isArray(res.nodes) ? res.nodes : [];
	var warnings = Array.isArray(res.warnings) ? res.warnings : [];
	var blocks = [];

	if (warnings.length > 0) {
		blocks.push(E('div', { 'class': 'alert-message warning' }, [
			E('ul', {}, warnings.map(function(w) {
				return E('li', {}, nimbusApi.formatWarning(w));
			}))
		]));
	}

	blocks.push(E('p', {},
		E('small', {}, _('Matched %d node(s).').format(nodes.length))));

	if (nodes.length === 0) {
		blocks.push(E('em', {}, emptyText || _('No nodes matched.')));
	} else {
		var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
			E('th', { 'class': 'th' }, _('Final Tag')),
			E('th', { 'class': 'th' }, _('Original Tag')),
			E('th', { 'class': 'th' }, _('Type')),
			E('th', { 'class': 'th' }, _('Server'))
		]);
		var rows = [];
		nodes.forEach(function(n) {
			var srv = n.server
				? (n.server_port ? '%s:%s'.format(n.server, n.server_port) : String(n.server))
				: '-';
			rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Final Tag') }, E('code', {}, n.tag || '-')),
				E('td', { 'class': 'td', 'data-title': _('Original Tag') }, n.original_tag || '-'),
				E('td', { 'class': 'td', 'data-title': _('Type') }, n.type || '-'),
				E('td', { 'class': 'td', 'data-title': _('Server') }, srv)
			]));
		});
		blocks.push(E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('div', { 'style': 'max-height:240px;overflow-y:auto;' }, [
				E('table', { 'class': 'table cbi-section-table' }, [
					E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
					E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
				])
			])
		]));
	}

	return E('div', {}, blocks);
}

function openPresetsImportModal(ctx) {
	var profiles = ctx.getProfiles();
	var dirty = ctx.isDirty();
	var errBox = uiHelpers.createErrBox();
	var inFlight = false;
	var cancelled = false;

	var modeSelect = E('select', { 'id': 'nimbus-preset-mode', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'standard', 'selected': 'selected' }, _('Standard Router Split')),
		E('option', { 'value': 'blank' }, _('Blank Canvas')),
		E('option', { 'value': 'import_profile' }, _('Import from Subscription / Local File')),
		E('option', { 'value': 'import_json' }, _('Import from Raw sing-box JSON'))
	]);
	var modeHint = E('div', { 'class': 'cbi-value-description' });

	var profileSelect = E('select', { 'id': 'nimbus-preset-profile', 'class': 'cbi-input-select' }, [
		E('option', { 'value': '' }, _('-- Select Profile --'))
	].concat(profiles.map(function(p) {
		var label = p.name ? '%s (%s)'.format(p.name, p.filename) : p.id;
		return E('option', { 'value': p.id }, label);
	})));

	var rawTextarea = E('textarea', {
		'id': 'nimbus-preset-json',
		'class': 'cbi-input-textarea',
		'rows': '8',
		'spellcheck': 'false',
		'placeholder': _('Paste full sing-box JSON object here...'),
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	});

	var profileFieldChildren = [ profileSelect ];
	if (profiles.length === 0) {
		profileFieldChildren.push(E('div', { 'class': 'cbi-value-description' },
			_('No subscriptions or local profiles available yet.')));
	}

	var importProfRow = uiHelpers.cbiRow(_('Source Profile'), profileFieldChildren, null, 'nimbus-preset-profile');
	var importJsonRow = uiHelpers.cbiRow(_('sing-box JSON'), rawTextarea, null, 'nimbus-preset-json');

	var submitBtn = E('button', {
		'type': 'button',
		'class': dirty ? 'btn cbi-button cbi-button-negative' : 'btn cbi-button cbi-button-apply'
	}, dirty ? _('Overwrite Draft') : _('Apply'));

	function syncModeUI() {
		var mode = modeSelect.value;
		errBox.hide();
		importProfRow.style.display = (mode === 'import_profile') ? '' : 'none';
		importJsonRow.style.display = (mode === 'import_json') ? '' : 'none';

		if (mode === 'standard' || mode === 'blank') {
			dom.content(modeHint, _('Load a clean sing-box composer blueprint.'));
		} else if (mode === 'import_profile') {
			dom.content(modeHint, _('Parse an existing subscription or local sing-box JSON file into structured composer items.'));
		} else {
			dom.content(modeHint, _('Convert a raw sing-box JSON configuration into structured composer items.'));
		}

		if (!dirty) {
			var isImport = (mode === 'import_profile' || mode === 'import_json');
			dom.content(submitBtn, isImport ? _('Import') : _('Apply'));
		}
	}

	modeSelect.addEventListener('change', syncModeUI);
	syncModeUI();

	function applyNewDraft(newDraft, warnings) {
		ctx.setDraft(model.normalizeDraft(newDraft));
		ctx.syncOverrideTextFromDraft();
		ctx.markDirty();
		ui.hideModal();
		uiHelpers.notifyWarnings(_('Import Warnings:'), warnings);
	}

	function setBusy(state) {
		inFlight = state;
		submitBtn.disabled = state;
		modeSelect.disabled = state;
		profileSelect.disabled = state;
		rawTextarea.disabled = state;
	}

	var modalEl = null;
	function isModalStale() {
		return cancelled || ctx.isDestroyed() || !modalEl || modalEl.isConnected === false;
	}

	submitBtn.addEventListener('click', function() {
		if (inFlight)
			return;
		errBox.hide();
		var mode = modeSelect.value;

		if (mode === 'standard' || mode === 'blank') {
			setBusy(true);
			nimbusApi.composerPreset(mode).then(function(res) {
				if (isModalStale())
					return;
				setBusy(false);
				if (!res || res.ok === false) {
					errBox.show(nimbusApi.formatError(res));
					return;
				}
				if (res.defaults && typeof res.defaults === 'object') {
					if (Array.isArray(res.defaults.exclude_types))
						ctx.setDefaultExcludeTypes(res.defaults.exclude_types.slice());
					if (Array.isArray(res.defaults.strip_fields))
						ctx.setDefaultStripFields(res.defaults.strip_fields.slice());
				}
				applyNewDraft(model.parseComposerFromPayload(res), []);
			}).catch(function(err) {
				if (isModalStale())
					return;
				setBusy(false);
				errBox.show(nimbusApi.formatError(err));
			});
			return;
		}
		if (mode === 'import_profile') {
			var pid = profileSelect.value;
			if (!pid) {
				errBox.show(_('Please select a profile to import.'));
				return;
			}
			setBusy(true);
			nimbusApi.composerImport({
				source: 'profile',
				profile_id: pid
			}).then(function(res) {
				if (isModalStale())
					return;
				setBusy(false);
				if (!res || res.ok === false) {
					errBox.show(nimbusApi.formatError(res));
					return;
				}
				applyNewDraft(model.parseComposerFromPayload(res), res.warnings);
			}).catch(function(err) {
				if (isModalStale())
					return;
				setBusy(false);
				errBox.show(nimbusApi.formatError(err));
			});
			return;
		}

		var raw = rawTextarea.value;
		if (!raw.trim()) {
			errBox.show(_('Please paste a sing-box JSON configuration.'));
			return;
		}
		if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			errBox.show(_('Content exceeds the 256 KiB inline transfer limit.'));
			return;
		}
		var parsed = uiHelpers.parseJsonObject(raw);
		if (!parsed.ok) {
			errBox.show(parsed.error);
			return;
		}
		setBusy(true);
		nimbusApi.composerImport({
			source: 'json',
			content: raw
		}).then(function(res) {
			if (isModalStale())
				return;
			setBusy(false);
			if (!res || res.ok === false) {
				errBox.show(nimbusApi.formatError(res));
				return;
			}
			applyNewDraft(model.parseComposerFromPayload(res), res.warnings);
		}).catch(function(err) {
			if (isModalStale())
				return;
			setBusy(false);
			errBox.show(nimbusApi.formatError(err));
		});
	});

	var modalNodes = [ errBox.el ];
	if (dirty) {
		modalNodes.push(E('div', { 'class': 'alert-message warning' },
			_('Unsaved draft changes are present. Applying a preset or importing will replace the current draft.')));
	}
	modalNodes.push(
		E('div', { 'class': 'cbi-section-node' }, [
			uiHelpers.cbiRow(_('Initialization'), [ modeSelect, modeHint ], null, 'nimbus-preset-mode'),
			importProfRow,
			importJsonRow
		]),
		E('div', { 'class': 'right' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': function() {
					cancelled = true;
					ui.hideModal();
				}
			}, _('Cancel')),
			' ',
			submitBtn
		])
	);

	modalEl = ui.showModal(_('Presets & Import'), modalNodes, 'cbi-modal');
}

function openNodeSetNodesModal(ctx, ns) {
	if (!ns || !ns.id)
		return;
	var contentBox = E('div', {}, [
		E('p', {}, E('span', { 'class': 'spinning' }, _('Extracting nodes...')))
	]);

	ui.showModal(_('Extracted Nodes: %s').format(ns.name || ns.id), [
		contentBox,
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	], 'cbi-modal');

	var jsonStr = JSON.stringify(model.buildNodesProbePayload(ctx.getDraft()));
	if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
		dom.content(contentBox, E('div', { 'class': 'alert-message error' },
			_('Composer draft exceeds the 256 KiB inline transfer limit.')));
		return;
	}

	nimbusApi.composerNodes({
		section_id: ctx.getComposerId(),
		node_set_ids: ns.id,
		composer_json: jsonStr
	}).then(function(res) {
		dom.content(contentBox, renderNodesListBox(res, _('No nodes matched this node set.')));
	}).catch(function(err) {
		dom.content(contentBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(err)));
	});
}

function openGroupsUsageModal(title, disabledNotice, usedBy, wildcardLabel) {
	var list = Array.isArray(usedBy) ? usedBy : [];
	var blocks = [];
	if (disabledNotice) {
		blocks.push(E('div', { 'class': 'alert-message notice' }, disabledNotice));
	}
	blocks.push(E('p', {},
		E('small', {}, _('Referenced by %d outbound group(s).').format(list.length))));

	var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Tag')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Reference Mode')),
		E('th', { 'class': 'th' }, _('Status'))
	]);
	var rows = list.map(function(u) {
		return E('tr', { 'class': 'tr cbi-section-table-row' }, [
			E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, u.tag)),
			E('td', { 'class': 'td', 'data-title': _('Type') }, u.type || '-'),
			E('td', { 'class': 'td', 'data-title': _('Reference Mode') },
				u.modeLabel || (u.viaWildcard ? wildcardLabel : _('Direct Reference'))),
			E('td', { 'class': 'td', 'data-title': _('Status') }, u.groupEnabled
				? E('span', { 'class': 'label' }, _('Enabled'))
				: E('em', {}, _('Disabled')))
		]);
	});

	blocks.push(E('div', { 'class': 'cbi-section cbi-tblsection' }, [
		E('div', { 'style': 'max-height:240px;overflow-y:auto;' }, [
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
			])
		])
	]));

	ui.showModal(title, [
		E('div', {}, blocks),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	], 'cbi-modal');
}

function openNodeSetGroupsModal(ns, usedBy) {
	var notice = (ns && ns.enabled === false)
		? _('This node set is currently disabled, so its nodes are not injected into these outbound groups.')
		: null;
	openGroupsUsageModal(
		_('Groups Using Node Set: %s').format((ns && (ns.name || ns.id)) || '-'),
		notice,
		usedBy,
		_('* All enabled')
	);
}

function openStandaloneGroupsModal(ctx, o, usedBy) {
	var notice = null;
	var list = Array.isArray(usedBy) ? usedBy : [];
	if (o && o.enabled === false) {
		var hasExplicitRef = list.some(function(u) { return u.hasExplicit; });
		notice = hasExplicitRef
			? _('This standalone outbound is currently disabled. Remove it from Explicit Outbounds or re-enable it to avoid sing-box validation errors.')
			: _('This standalone outbound is currently disabled, so it is not injected into these outbound groups.');
	} else if (o && !model.isStandaloneProxyType(o, ctx.getDefaultExcludeTypes()) && list.some(function(u) { return u.hasSelected; })) {
		notice = _('This standalone outbound is not a proxy node, so it is skipped by Standalone Outbounds selections.');
	}
	openGroupsUsageModal(
		_('Groups Using Outbound: %s').format((o && (o.tag || o.id)) || '-'),
		notice,
		usedBy
	);
}

function openNodeSetModal(ctx, editIndex, seedItem, initialError) {
	var draft = ctx.getDraft();
	var profiles = ctx.getProfiles();
	var defaultExcludeTypes = ctx.getDefaultExcludeTypes();
	var defaultStripFields = ctx.getDefaultStripFields();
	var isEdit = (editIndex != null && editIndex >= 0);
	var base;
	if (isEdit) {
		base = model.defaultNodeSetConfig(draft.node_sets[editIndex], defaultExcludeTypes, defaultStripFields);
	} else {
		var seedCfg;
		if (seedItem && typeof seedItem === 'object' && !Array.isArray(seedItem)) {
			seedCfg = snippets.deepClone(seedItem);
			seedCfg.id = model.makeUniqueNodeSetId(draft);
			seedCfg.name = seedItem.name ? _('%s (Copy)').format(seedItem.name) : '';
		} else {
			seedCfg = {
				id: model.makeUniqueNodeSetId(draft),
				enabled: true
			};
		}
		base = model.defaultNodeSetConfig(seedCfg, defaultExcludeTypes, defaultStripFields);
	}

	var errBox = uiHelpers.createErrBox();
	var testResultBox = E('div', {});
	var pmap = model.getProfileMap(profiles);
	var lastAutoName = '';

	var enabledCb = E('input', { 'id': 'nimbus-ns-enabled', 'type': 'checkbox', 'checked': base.enabled ? 'checked' : null });
	var nsNameInput = E('input', {
		'id': 'nimbus-ns-name',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.name,
		'placeholder': _('Enter node set name')
	});

	var profOptions = [
		E('option', { 'value': '' }, _('-- Select Subscription --'))
	].concat(profiles.map(function(p) {
		var label = p.name ? '%s (%s)'.format(p.name, p.filename) : p.id;
		return E('option', {
			'value': p.id,
			'selected': base.profile_id === p.id ? 'selected' : null
		}, label);
	}));
	if (base.profile_id && !pmap[base.profile_id]) {
		profOptions.push(E('option', {
			'value': base.profile_id,
			'selected': 'selected'
		}, '%s (%s)'.format(base.profile_id, _('Missing'))));
	}

	var profileSelect = E('select', {
		'id': 'nimbus-ns-profile',
		'class': 'cbi-input-select',
		'change': function() {
			var pid = profileSelect.value;
			if (!isEdit && pid && pmap[pid]) {
				var curName = nsNameInput.value.trim();
				if (!curName || curName === lastAutoName) {
					nsNameInput.value = pmap[pid].name || pid;
					lastAutoName = nsNameInput.value;
				}
			}
		}
	}, profOptions);

	var incInput = E('input', {
		'id': 'nimbus-ns-include',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.include_regex,
		'placeholder': _('Optional include regex (e.g. HK|SG|JP)')
	});
	var excInput = E('input', {
		'id': 'nimbus-ns-exclude',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.exclude_regex,
		'placeholder': _('Optional exclude regex (e.g. Traffic|Expire)')
	});
	var prefixInput = E('input', {
		'id': 'nimbus-ns-prefix',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.tag_prefix,
		'placeholder': _('Optional prefix added to extracted tags')
	});
	var excTypesInput = E('input', {
		'id': 'nimbus-ns-exclude-types',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.exclude_types.join(', '),
		'placeholder': defaultExcludeTypes.join(', ')
	});
	var stripInput = E('input', {
		'id': 'nimbus-ns-strip-fields',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': base.strip_fields.join(', '),
		'placeholder': defaultStripFields.join(', ')
	});
	var nodeOvTextarea = E('textarea', {
		'id': 'nimbus-ns-override',
		'class': 'cbi-input-textarea',
		'rows': '5',
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, uiHelpers.prettyJson(base.node_override));

	var hasCustomAdvanced = !model.sameStringList(base.exclude_types, defaultExcludeTypes) ||
		!model.sameStringList(base.strip_fields, defaultStripFields) ||
		Object.keys(base.node_override || {}).length > 0;

	function readNodeSetForm(forTest) {
		var ov = uiHelpers.parseJsonObject(nodeOvTextarea.value);
		if (!ov.ok)
			return { ok: false, error: ov.error, tab: 'advanced' };
		var nameVal = nsNameInput.value.trim();
		var pidVal = profileSelect.value.trim();
		if (forTest) {
			if (!pidVal)
				return { ok: false, error: _('Please select a subscription first.'), tab: 'general' };
		} else if (enabledCb.checked) {
			if (!nameVal)
				return { ok: false, error: _('Node set name is required when enabled.'), tab: 'general' };
			if (!pidVal)
				return { ok: false, error: _('Subscription is required when enabled.'), tab: 'general' };
		}
		return {
			ok: true,
			nodeSet: {
				id: base.id,
				enabled: forTest ? true : enabledCb.checked,
				name: nameVal || (forTest ? base.id : ''),
				profile_id: pidVal,
				tag_prefix: prefixInput.value,
				include_regex: incInput.value,
				exclude_regex: excInput.value,
				exclude_types: model.parseCsvList(excTypesInput.value),
				strip_fields: model.parseCsvList(stripInput.value),
				node_override: ov.value
			}
		};
	}

	var nodeSetTabs = null;

	var testBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			errBox.hide();
			var formRes = readNodeSetForm(true);
			if (!formRes.ok) {
				if (nodeSetTabs && formRes.tab)
					nodeSetTabs.setActive(formRes.tab);
				errBox.show(formRes.error);
				return;
			}
			var tempDraft = snippets.deepClone(model.buildNodesProbePayload(ctx.getDraft()));
			if (isEdit)
				tempDraft.node_sets[editIndex] = formRes.nodeSet;
			else
				tempDraft.node_sets.push(formRes.nodeSet);

			var jsonStr = JSON.stringify(tempDraft);
			if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
				errBox.show(_('Composer draft exceeds the 256 KiB inline transfer limit.'));
				return;
			}

			testBtn.disabled = true;
			dom.content(testResultBox, E('span', { 'class': 'spinning' }, _('Testing extraction...')));
			nimbusApi.composerNodes({
				section_id: ctx.getComposerId(),
				node_set_ids: formRes.nodeSet.id,
				composer_json: jsonStr
			}).then(function(res) {
				testBtn.disabled = false;
				dom.content(testResultBox, renderNodesListBox(res, _('No nodes matched these extraction rules.')));
			}).catch(function(err) {
				testBtn.disabled = false;
				dom.content(testResultBox, '');
				errBox.show(nimbusApi.formatError(err));
			});
		}
	}, _('Test Extract'));

	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			errBox.hide();
			var formRes = readNodeSetForm(false);
			if (!formRes.ok) {
				if (nodeSetTabs && formRes.tab)
					nodeSetTabs.setActive(formRes.tab);
				errBox.show(formRes.error);
				return;
			}
			var curDraft = ctx.getDraft();
			if (isEdit)
				curDraft.node_sets[editIndex] = formRes.nodeSet;
			else
				curDraft.node_sets.push(formRes.nodeSet);
			ctx.markDirty();
			ui.hideModal();
		}
	}, _('Save'));

	var nsFormatBtn = createFormatJsonBtn(nodeOvTextarea, errBox);

	nodeSetTabs = createModalTabs([
		{
			id: 'general',
			label: _('General Settings'),
			content: [
				uiHelpers.cbiRow(
					_('Enabled'),
					E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-ns-enabled' }) ]),
					null,
					'nimbus-ns-enabled'
				),
				uiHelpers.cbiRow(_('Name'), nsNameInput, null, 'nimbus-ns-name'),
				uiHelpers.cbiRow(_('Source Subscription'), profileSelect, null, 'nimbus-ns-profile'),
				uiHelpers.cbiRow(
					_('Include Regex'),
					incInput,
					_('POSIX ERE (case-insensitive) matched against original node tag.'),
					'nimbus-ns-include'
				),
				uiHelpers.cbiRow(_('Exclude Regex'), excInput, null, 'nimbus-ns-exclude'),
				uiHelpers.cbiRow(_('Tag Prefix'), prefixInput, null, 'nimbus-ns-prefix')
			]
		},
		{
			id: 'advanced',
			label: hasCustomAdvanced ? ('%s *'.format(_('Advanced Extraction Options'))) : _('Advanced Extraction Options'),
			content: [
				uiHelpers.cbiRow(_('Exclude Types (CSV)'), excTypesInput, null, 'nimbus-ns-exclude-types'),
				uiHelpers.cbiRow(_('Strip Fields (CSV)'), stripInput, null, 'nimbus-ns-strip-fields'),
				uiHelpers.cbiRow(
					_('Node Override JSON'),
					[ nodeOvTextarea, E('div', {}, nsFormatBtn) ],
					_('RFC 7396 Merge Patch applied to every extracted node (null deletes a field).'),
					'nimbus-ns-override'
				)
			]
		}
	], 'general');

	if (initialError)
		errBox.show(initialError);

	ui.showModal(
		isEdit ? _('Edit Node Set: %s').format(base.name || base.id) : _('Add Node Set'),
		[
			errBox.el,
			nodeSetTabs.menuEl,
			nodeSetTabs.containerEl,
			testResultBox,
			E('div', { 'class': 'right' }, [
				testBtn,
				' ',
				E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
				' ',
				saveBtn
			])
		],
		'cbi-modal'
	);
}

function openGroupModal(ctx, editIndex, initialError) {
	var draft = ctx.getDraft();
	var profiles = ctx.getProfiles();
	var nodeCounts = ctx.getNodeCounts();
	var defaultExcludeTypes = ctx.getDefaultExcludeTypes();
	var isEdit = (editIndex != null && editIndex >= 0);
	var defaultDirect = model.getDefaultDirectTag(draft);
	var g = isEdit
		? snippets.deepClone(draft.outbound_groups[editIndex])
		: {
			id: snippets.makeId('grp'),
			enabled: true,
			type: 'selector',
			tag: '',
			remark: '',
			outbounds: [ defaultDirect ],
			standalone_proxies: [],
			node_sets: [ '*' ],
			config: {}
		};

	var errBox = uiHelpers.createErrBox();
	var enabledCb = E('input', { 'id': 'nimbus-grp-enabled', 'type': 'checkbox', 'checked': g.enabled !== false ? 'checked' : null });
	var curType = (g.type === 'urltest') ? 'urltest' : 'selector';
	var typeSelect = E('select', { 'id': 'nimbus-grp-type', 'class': 'cbi-input-select' }, snippets.GROUP_TYPES.map(function(t) {
		return E('option', { 'value': t, 'selected': curType === t ? 'selected' : null }, t);
	}));
	var tagInput = E('input', {
		'id': 'nimbus-grp-tag',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': g.tag || '',
		'placeholder': _('Enter unique group tag')
	});
	var remarkInput = E('input', {
		'id': 'nimbus-grp-remark',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': g.remark || '',
		'placeholder': _('Optional remark')
	});

	var explicitTextarea = E('textarea', {
		'id': 'nimbus-grp-explicit',
		'class': 'cbi-input-textarea',
		'rows': '2',
		'spellcheck': 'false',
		'placeholder': _('Comma or newline separated outbound tags'),
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, (Array.isArray(g.outbounds) ? g.outbounds : []).join(', '));

	var selfTag = typeof g.tag === 'string' ? g.tag.trim() : '';
	var groupPickTags = [];
	var standalonePickTags = [];
	var seenPickTags = {};
	draft.outbound_groups.forEach(function(item) {
		var t = item && typeof item.tag === 'string' ? item.tag.trim() : '';
		if (t && t !== selfTag && !seenPickTags[t]) {
			seenPickTags[t] = true;
			groupPickTags.push(t);
		}
	});
	draft.outbounds.forEach(function(item) {
		var t = item && typeof item.tag === 'string' ? item.tag.trim() : '';
		if (t && t !== selfTag && !seenPickTags[t]) {
			seenPickTags[t] = true;
			standalonePickTags.push(t);
		}
	});
	var tagPickerChildren = [ E('option', { 'value': '' }, _('+ Pick Existing Tag')) ];
	if (groupPickTags.length > 0) {
		tagPickerChildren.push(E('optgroup', { 'label': _('Outbound Groups') }, groupPickTags.map(function(t) {
			return E('option', { 'value': t }, t);
		})));
	}
	if (standalonePickTags.length > 0) {
		tagPickerChildren.push(E('optgroup', { 'label': _('Standalone Outbounds') }, standalonePickTags.map(function(t) {
			return E('option', { 'value': t }, t);
		})));
	}
	var tagPicker = E('select', {
		'class': 'cbi-input-select',
		'change': function() {
			var picked = tagPicker.value;
			if (!picked)
				return;
			var cur = model.parseUniqueList(explicitTextarea.value);
			if (cur.indexOf(picked) < 0) {
				cur.push(picked);
				explicitTextarea.value = cur.join(', ');
			}
			tagPicker.value = '';
		}
	}, tagPickerChildren);

	var outMap = model.getOutboundMap(draft);
	var standaloneProxyCount = model.getEnabledStandaloneProxyTags(draft, defaultExcludeTypes).length;
	var spChoices = {};
	var spOrder = [];
	draft.outbounds.forEach(function(o) {
		if (!model.isStandaloneProxyType(o, defaultExcludeTypes))
			return;
		var metaParts = [];
		if (o.type)
			metaParts.push(o.type);
		if (o.remark)
			metaParts.push(o.remark);
		var label = o.tag || o.id;
		if (metaParts.length > 0)
			label += ' (%s)'.format(metaParts.join(' · '));
		if (o.enabled === false)
			label += ' [' + _('Disabled') + ']';
		spChoices[o.id] = label;
		spOrder.push(o.id);
	});

	var spPicker = createGroupMemberPicker({
		modeId: 'nimbus-grp-sp-mode',
		modeTitle: _('Standalone Outbounds'),
		modeDescr: _('Dynamically include proxy nodes from Standalone Outbounds (excludes direct/block/dns; disabled entries are skipped).'),
		selectedTitle: _('Selected Proxy Nodes'),
		allLabel: _('All proxy nodes (%d)').format(standaloneProxyCount),
		selectedLabel: _('Selected proxy nodes'),
		emptyDescr: _('No standalone proxy nodes defined yet. Add one in the Standalone Outbounds section.'),
		initialRefs: g.standalone_proxies,
		choices: spChoices,
		order: spOrder,
		formatInvalidWarning: function(invalidRefs) {
			var labels = invalidRefs.map(function(ref) {
				var out = outMap[ref];
				return out ? '%s (%s)'.format(out.tag || ref, out.type || '-') : ref;
			});
			return _('Invalid or non-proxy standalone outbound reference(s) will be removed on save: %s').format(labels.join(', '));
		}
	});
	var getSelectedStandaloneProxies = spPicker.getValue;

	var pmap = model.getProfileMap(profiles);
	var allSetsLabel = (nodeCounts.totalSubNodes !== null)
		? _('All enabled (%d nodes)').format(nodeCounts.totalSubNodes)
		: _('All enabled');
	var nodeSetChoices = {};
	var nodeSetOrder = [];
	draft.node_sets.forEach(function(ns) {
		var p = pmap[ns.profile_id];
		var subLabel = p
			? (p.name || p.id)
			: (ns.profile_id ? '%s (%s)'.format(ns.profile_id, _('Missing')) : '');
		var hasCnt = ns.enabled !== false && Object.prototype.hasOwnProperty.call(nodeCounts.perSet, ns.id);
		var metaParts = [];
		if (subLabel)
			metaParts.push(subLabel);
		if (hasCnt)
			metaParts.push(_('%d nodes').format(nodeCounts.perSet[ns.id]));
		var label = ns.name || ns.id;
		if (metaParts.length > 0)
			label += ' (%s)'.format(metaParts.join(' · '));
		if (ns.enabled === false)
			label += ' [' + _('Disabled') + ']';
		nodeSetChoices[ns.id] = label;
		nodeSetOrder.push(ns.id);
	});

	var nsPicker = createGroupMemberPicker({
		modeId: 'nimbus-grp-ns-mode',
		modeTitle: _('Subscription Node Sets'),
		modeDescr: _('Dynamically include nodes from Subscription Node Sets (disabled sets are skipped).'),
		selectedTitle: _('Selected Node Sets'),
		allLabel: allSetsLabel,
		selectedLabel: _('Selected node sets'),
		emptyDescr: _('No node sets defined yet. Add one in the Subscription Node Sets section.'),
		initialRefs: g.node_sets,
		choices: nodeSetChoices,
		order: nodeSetOrder,
		formatInvalidWarning: function(invalidRefs) {
			return _('Missing node set reference(s) will be removed on save: %s').format(invalidRefs.join(', '));
		}
	});
	var getSelectedNodeSets = nsPicker.getValue;

	var lastSnipTag = null;
	var lastSnipRemark = null;
	var jsonEditor = buildSnippetTextarea(
		g.config || {},
		snippets.GROUP_SNIPPETS,
		function(snip, ta) {
			var curDraft = ctx.getDraft();
			typeSelect.value = snip.type;
			if (!isEdit && (!tagInput.value.trim() || tagInput.value === lastSnipTag)) {
				tagInput.value = snip.tag || '';
				lastSnipTag = tagInput.value;
			}
			if (!isEdit && (!remarkInput.value.trim() || remarkInput.value === lastSnipRemark)) {
				remarkInput.value = snip.remark || '';
				lastSnipRemark = remarkInput.value;
			}
			if (!isEdit && Array.isArray(snip.outbounds))
				explicitTextarea.value = model.resolveSnippetTags(curDraft, snip.outbounds).join(', ');
			ta.value = uiHelpers.prettyJson(model.resolveSnippetTags(curDraft, snip.config || {}));
		},
		errBox,
		8,
		'nimbus-grp-config',
		'nimbus-grp-snippet'
	);

	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			errBox.hide();
			var parsedCfg = jsonEditor.parse();
			if (!parsedCfg.ok) {
				errBox.show(parsedCfg.error);
				return;
			}
			var gtype = typeSelect.value;
			var gtag = tagInput.value.trim();
			if (enabledCb.checked) {
				if (!gtype) {
					errBox.show(_('Group type is required when enabled.'));
					return;
				}
				if (!gtag) {
					errBox.show(_('Group tag is required when enabled.'));
					return;
				}
			}
			var savedGroup = {
				id: g.id || snippets.makeId('grp'),
				enabled: enabledCb.checked,
				type: gtype,
				tag: gtag,
				remark: remarkInput.value.trim(),
				outbounds: model.parseUniqueList(explicitTextarea.value),
				standalone_proxies: getSelectedStandaloneProxies(),
				node_sets: getSelectedNodeSets(),
				config: parsedCfg.value
			};
			var curDraft = ctx.getDraft();
			if (isEdit)
				curDraft.outbound_groups[editIndex] = savedGroup;
			else
				curDraft.outbound_groups.push(savedGroup);
			ctx.markDirty();
			ui.hideModal();
		}
	}, _('Save'));

	if (initialError)
		errBox.show(initialError);

	ui.showModal(isEdit ? _('Edit Outbound Group: %s').format(g.tag || g.id) : _('Add Outbound Group'), [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, [
			jsonEditor.quickFillRow,
			uiHelpers.cbiRow(
				_('Enabled'),
				E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-grp-enabled' }) ]),
				null,
				'nimbus-grp-enabled'
			),
			uiHelpers.cbiRow(_('Type'), typeSelect, null, 'nimbus-grp-type'),
			uiHelpers.cbiRow(_('Tag'), tagInput, null, 'nimbus-grp-tag'),
			uiHelpers.cbiRow(_('Remark'), remarkInput, null, 'nimbus-grp-remark'),
			uiHelpers.cbiRow(
				_('Explicit Outbounds'),
				[ explicitTextarea, E('br'), tagPicker ],
				_('Placed first in exact order (sub-groups, direct, or any pinned/custom outbound tag).'),
				'nimbus-grp-explicit'
			),
			spPicker.modeRow,
			spPicker.selectedRow,
			nsPicker.modeRow,
			nsPicker.selectedRow,
			uiHelpers.cbiRow(_('Config JSON'), jsonEditor.el, null, 'nimbus-grp-config')
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function openTypedItemModal(ctx, cfg) {
	var isEdit = (cfg.editIndex != null && cfg.editIndex >= 0);
	var item;
	if (isEdit) {
		item = snippets.deepClone(cfg.list[cfg.editIndex]);
	} else if (cfg.seedItem) {
		item = snippets.deepClone(cfg.seedItem);
		item.id = snippets.makeId(cfg.idPrefix);
		item.tag = item.tag ? _('%s (Copy)').format(item.tag) : '';
	} else {
		item = {
			id: snippets.makeId(cfg.idPrefix),
			enabled: true,
			type: cfg.defaultType || '',
			tag: '',
			format: cfg.showFormat ? 'binary' : undefined,
			remark: '',
			config: {}
		};
	}

	var hasEnabled = !cfg.hideEnabled;
	var errBox = uiHelpers.createErrBox();
	var enabledCb = hasEnabled
		? E('input', { 'id': 'nimbus-item-enabled', 'type': 'checkbox', 'checked': item.enabled !== false ? 'checked' : null })
		: null;
	var typeCombo = snippets.createComboInput(item.type || '', cfg.typeSuggestions, null);
	var formatCombo = cfg.showFormat
		? snippets.createComboInput(item.format || '', cfg.formatSuggestions, null)
		: null;
	var tagInput = E('input', {
		'id': 'nimbus-item-tag',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': item.tag || '',
		'placeholder': cfg.tagPlaceholder || ''
	});
	var remarkInput = E('input', {
		'id': 'nimbus-item-remark',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': item.remark || '',
		'placeholder': _('Optional remark')
	});

	var formatRow = cfg.showFormat
		? uiHelpers.cbiRow(
			_('Format'),
			formatCombo.container,
			_('Required for remote/local (binary or source); omitted for inline.'),
			null
		)
		: null;

	var typeHintEl = (typeof cfg.typeHintFn === 'function')
		? E('div', { 'class': 'cbi-value-description', 'style': 'display:none;' })
		: null;

	function syncTypeHint() {
		if (!typeHintEl)
			return;
		var hint = cfg.typeHintFn(typeCombo.getValue());
		if (hint) {
			typeHintEl.style.display = '';
			dom.content(typeHintEl, hint);
		} else {
			typeHintEl.style.display = 'none';
			dom.content(typeHintEl, '');
		}
	}

	if (typeHintEl) {
		typeCombo.onChange(syncTypeHint);
		syncTypeHint();
	}

	function syncFormatVisibility() {
		if (!cfg.showFormat || !formatRow)
			return;
		var isInline = (typeCombo.getValue() === 'inline');
		formatRow.style.display = isInline ? 'none' : '';
		if (isInline)
			formatCombo.setValue('');
	}

	if (cfg.showFormat) {
		typeCombo.onChange(syncFormatVisibility);
		syncFormatVisibility();
	}

	var lastSnipTag = null;
	var lastSnipRemark = null;
	var jsonEditor = buildSnippetTextarea(
		item.config || {},
		cfg.snippets,
		function(snip, ta) {
			typeCombo.setValue(snip.type || '');
			if (cfg.showFormat && formatCombo)
				formatCombo.setValue(snip.format || '');
			syncFormatVisibility();
			syncTypeHint();
			if (!isEdit && (!tagInput.value.trim() || tagInput.value === lastSnipTag)) {
				tagInput.value = snip.tag || '';
				lastSnipTag = tagInput.value;
			}
			if (!isEdit && (!remarkInput.value.trim() || remarkInput.value === lastSnipRemark)) {
				remarkInput.value = snip.remark || '';
				lastSnipRemark = remarkInput.value;
			}
			ta.value = uiHelpers.prettyJson(model.resolveSnippetTags(ctx.getDraft(), snip.config || {}));
		},
		errBox,
		10,
		'nimbus-item-config',
		'nimbus-item-snippet'
	);

	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			errBox.hide();
			var parsedCfg = jsonEditor.parse();
			if (!parsedCfg.ok) {
				errBox.show(parsedCfg.error);
				return;
			}
			var itype = typeCombo.getValue();
			var itag = tagInput.value.trim();
			if (!hasEnabled || enabledCb.checked) {
				if (!itype) {
					errBox.show(hasEnabled ? _('Type is required when enabled.') : _('Type is required.'));
					return;
				}
				if (!itag) {
					errBox.show(hasEnabled ? _('Tag is required when enabled.') : _('Tag is required.'));
					return;
				}
			}
			if (cfg.uniqueTag && itag && cfg.list.some(function(other, i) { return i !== cfg.editIndex && other && typeof other.tag === 'string' && other.tag.trim() === itag; })) {
				errBox.show(_('Tag "%s" already exists.').format(itag));
				return;
			}
			var saved = {
				id: item.id || snippets.makeId(cfg.idPrefix),
				type: itype,
				tag: itag,
				remark: remarkInput.value.trim(),
				config: parsedCfg.value
			};
			if (hasEnabled)
				saved.enabled = enabledCb.checked;
			if (cfg.showFormat)
				saved.format = (itype === 'inline') ? '' : formatCombo.getValue();

			if (isEdit)
				cfg.list[cfg.editIndex] = saved;
			else
				cfg.list.push(saved);

			ctx.markDirty();
			ui.hideModal();
		}
	}, _('Save'));

	var formRows = [ jsonEditor.quickFillRow ];
	if (hasEnabled) {
		formRows.push(uiHelpers.cbiRow(
			_('Enabled'),
			E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-item-enabled' }) ]),
			null,
			'nimbus-item-enabled'
		));
	}
	formRows.push(uiHelpers.cbiRow(
		_('Type'),
		typeHintEl ? [ typeCombo.container, typeHintEl ] : typeCombo.container,
		null,
		null
	));
	if (formatRow)
		formRows.push(formatRow);
	formRows.push(
		uiHelpers.cbiRow(_('Tag'), tagInput, null, 'nimbus-item-tag'),
		uiHelpers.cbiRow(_('Remark'), remarkInput, null, 'nimbus-item-remark'),
		uiHelpers.cbiRow(_('Config JSON'), jsonEditor.el, null, 'nimbus-item-config')
	);

	if (cfg.initialError)
		errBox.show(cfg.initialError);

	ui.showModal(isEdit ? cfg.editTitle.format(item.tag || item.id) : cfg.addTitle, [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, formRows),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function openRuleItemModal(ctx, cfg) {
	var scope = cfg.scope || (cfg.targetKey === 'server' ? 'dns' : 'route');
	var isEdit = (cfg.editIndex != null && cfg.editIndex >= 0);
	var rule = isEdit
		? snippets.deepClone(cfg.list[cfg.editIndex])
		: {
			id: snippets.makeId(cfg.idPrefix),
			enabled: true,
			remark: '',
			action: 'route',
			config: {}
		};
	if (!isEdit)
		rule[cfg.targetKey] = '';

	var initialSplit = snippets.splitRuleConfig(rule.config || {}, scope);
	var isLogical = initialSplit.isLogical;
	var fields = snippets.getRuleMatchFields(scope);
	var fieldByKey = {};
	fields.forEach(function(f) {
		fieldByKey[f.key] = f;
	});

	var errBox = uiHelpers.createErrBox();
	var enabledCb = E('input', { 'id': 'nimbus-rule-item-enabled', 'type': 'checkbox', 'checked': rule.enabled !== false ? 'checked' : null });
	var actionCombo = snippets.createComboInput(rule.action || '', cfg.actionSuggestions, null);
	var targetCombo = snippets.createComboInput(rule[cfg.targetKey] || '', cfg.targetSuggestions, cfg.targetPlaceholder || '');
	var remarkInput = E('input', {
		'id': 'nimbus-rule-item-remark',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': rule.remark || '',
		'placeholder': _('Optional remark')
	});

	var targetRow = uiHelpers.cbiRow(cfg.targetLabel, targetCombo.container, null, null);

	function syncTargetVisibility() {
		targetRow.style.display = snippets.ruleActionNeedsTarget(scope, actionCombo.getValue()) ? '' : 'none';
	}
	actionCombo.onChange(syncTargetVisibility);
	syncTargetVisibility();

	var providerCache = {
		protocols: snippets.RULE_PROTOCOLS,
		query_types: snippets.DNS_QUERY_TYPES,
		lan_ips: model.getLanIpSuggestions(ctx.getNetworkInterfaces(), ctx.getHostHints())
	};

	function getSuggestionsForField(f, curVal) {
		var curDraft = ctx.getDraft();
		if (f.provider === 'rule_sets')
			return model.getRuleSetSuggestions(curDraft, curVal);
		if (f.provider === 'inbounds')
			return model.getInboundSuggestions(curDraft, curVal);
		if (f.provider === 'clash_modes')
			return model.getClashModeSuggestions(curDraft, curVal);
		if (f.provider === 'lan_macs')
			return model.getLanMacSuggestions(ctx.getHostHints(), curVal);
		return providerCache[f.provider] || [];
	}

	var activeKeys = [];
	var fieldCtrls = {};
	var showExtraJson = !isLogical && Object.keys(initialSplit.extra || {}).length > 0;

	var conditionsHeading = E('h4', {}, _('Match Conditions'));
	var logicalNoticeRow = E('div', { 'class': 'alert-message notice' },
		_('This rule uses logical mode (nested rules[]). Edit the full rule object in Config JSON below, or use Quick Fill above to switch to a standard rule template.'));
	var emptyHintDescr = E('div', { 'class': 'cbi-section-descr' },
		_('No match conditions (matches all traffic).'));

	var extraTextarea = E('textarea', {
		'id': 'nimbus-rule-item-extra',
		'class': 'cbi-input-textarea',
		'rows': isLogical ? '10' : '6',
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, uiHelpers.prettyJson(initialSplit.extra));

	var formatBtn = createFormatJsonBtn(extraTextarea, errBox, errBox.showAndScroll);

	var extraRemoveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-negative',
		'click': function() {
			errBox.hide();
			showExtraJson = false;
			extraTextarea.value = '{}';
			renderConditions();
		}
	}, _('Remove'));

	var extraJsonLabel = E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-extra' }, isLogical ? _('Config JSON') : _('Extra JSON'));
	var extraJsonDescr = E('div', { 'class': 'cbi-value-description' },
		_('Additional sing-box rule fields not listed above (e.g. invert, network, port_range, disable_cache, rewrite_ttl).'));

	var extraJsonRow = E('div', { 'class': 'cbi-value' }, [
		extraJsonLabel,
		E('div', { 'class': 'cbi-value-field' }, [
			extraTextarea,
			E('div', {}, [ formatBtn, ' ', extraRemoveBtn ]),
			extraJsonDescr
		])
	]);

	var addCondSelect = E('select', {
		'id': 'nimbus-rule-item-add-cond',
		'class': 'cbi-input-select',
		'change': function() {
			var picked = addCondSelect.value;
			addCondSelect.value = '';
			if (!picked)
				return;
			errBox.hide();
			if (picked === '__extra_json__') {
				showExtraJson = true;
				renderConditions();
				if (typeof extraTextarea.focus === 'function')
					extraTextarea.focus();
				return;
			}
			var f = fieldByKey[picked];
			if (!f || activeKeys.indexOf(picked) >= 0)
				return;
			var defaultVal = (f.kind === 'boolean') ? true : undefined;
			fieldCtrls[picked] = createConditionCtrl(f, defaultVal, {
				onRemove: removeConditionKey,
				getSuggestions: getSuggestionsForField,
				hasRuleSets: ctx.getDraft().rule_sets.length > 0
			});
			activeKeys.push(picked);
			renderConditions();
			if (fieldCtrls[picked] && typeof fieldCtrls[picked].focus === 'function')
				fieldCtrls[picked].focus();
		}
	});

	var addCondRow = uiHelpers.cbiRow(_('Add Condition'), addCondSelect, null, 'nimbus-rule-item-add-cond');

	var conditionsNode = E('div', { 'class': 'cbi-section-node' });

	function removeConditionKey(key) {
		errBox.hide();
		var pos = activeKeys.indexOf(key);
		if (pos >= 0)
			activeKeys.splice(pos, 1);
		delete fieldCtrls[key];
		renderConditions();
	}

	function rebuildAddSelect() {
		var nodes = [ E('option', { 'value': '' }, _('+ Add Match Condition...')) ];
		var hasAvailable = false;

		snippets.RULE_MATCH_GROUPS.forEach(function(grp) {
			var opts = [];
			fields.forEach(function(f) {
				if (f.group === grp.id && activeKeys.indexOf(f.key) < 0)
					opts.push(E('option', { 'value': f.key }, f.label));
			});
			if (opts.length > 0) {
				hasAvailable = true;
				nodes.push(E('optgroup', { 'label': grp.label }, opts));
			}
		});

		if (!showExtraJson) {
			hasAvailable = true;
			nodes.push(E('optgroup', { 'label': _('Advanced') }, [
				E('option', { 'value': '__extra_json__' }, _('Extra JSON'))
			]));
		}

		dom.content(addCondSelect, nodes);
		addCondSelect.value = '';
		return hasAvailable;
	}

	function renderConditions() {
		dom.content(extraJsonLabel, isLogical ? _('Config JSON') : _('Extra JSON'));
		extraJsonDescr.style.display = isLogical ? 'none' : '';
		extraRemoveBtn.style.display = isLogical ? 'none' : '';
		extraTextarea.rows = isLogical ? 10 : 6;

		var children = [ conditionsHeading ];
		if (isLogical) {
			children.push(logicalNoticeRow);
			children.push(extraJsonRow);
		} else {
			if (activeKeys.length === 0 && !showExtraJson)
				children.push(emptyHintDescr);
			activeKeys.forEach(function(k) {
				if (fieldCtrls[k] && fieldCtrls[k].row)
					children.push(fieldCtrls[k].row);
			});
			if (showExtraJson)
				children.push(extraJsonRow);
			if (rebuildAddSelect())
				children.push(addCondRow);
		}
		dom.content(conditionsNode, children);
	}

	function loadSplitIntoConditions(splitObj, forceKeys) {
		isLogical = splitObj.isLogical;
		activeKeys = [];
		fieldCtrls = {};
		if (!isLogical) {
			var forced = Array.isArray(forceKeys) ? forceKeys : [];
			fields.forEach(function(f) {
				var hasVal = Object.prototype.hasOwnProperty.call(splitObj.values, f.key);
				if (hasVal || forced.indexOf(f.key) >= 0) {
					fieldCtrls[f.key] = createConditionCtrl(f, hasVal ? splitObj.values[f.key] : undefined, {
						onRemove: removeConditionKey,
						getSuggestions: getSuggestionsForField,
						hasRuleSets: ctx.getDraft().rule_sets.length > 0
					});
					activeKeys.push(f.key);
				}
			});
		}
		extraTextarea.value = uiHelpers.prettyJson(splitObj.extra);
		showExtraJson = !isLogical && Object.keys(splitObj.extra || {}).length > 0;
		renderConditions();
	}

	loadSplitIntoConditions(initialSplit);

	// Top Quick Fill (Snippet) bar
	var lastSnipRemark = null;
	var snipSelect = E('select', { 'id': 'nimbus-rule-item-snippet', 'class': 'cbi-input-select' }, [
		E('option', { 'value': '' }, _('-- Select Snippet --'))
	].concat((cfg.snippets || []).map(function(s) {
		return E('option', { 'value': s.id }, s.label);
	})));

	var applySnipBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			var sid = snipSelect.value;
			if (!sid)
				return;
			var found = null;
			(cfg.snippets || []).forEach(function(s) {
				if (s.id === sid)
					found = s;
			});
			if (!found)
				return;
			errBox.hide();
			var curDraft = ctx.getDraft();
			actionCombo.setValue(found.action || '');
			targetCombo.setValue(model.resolveSnippetTags(curDraft, found[cfg.targetKey] || ''));
			syncTargetVisibility();
			if (!isEdit && (!remarkInput.value.trim() || remarkInput.value === lastSnipRemark)) {
				remarkInput.value = found.remark || '';
				lastSnipRemark = remarkInput.value;
			}
			var resolvedCfg = snippets.resolveRuleSetSnippetConfig(
				model.resolveSnippetTags(curDraft, found.config || {}),
				model.getRuleSetTags(curDraft)
			);
			var nextSplit = snippets.splitRuleConfig(resolvedCfg, scope);
			var keepEmptyRuleSet = !nextSplit.isLogical &&
				found.config && Object.prototype.hasOwnProperty.call(found.config, 'rule_set') &&
				fieldByKey.rule_set && !Object.prototype.hasOwnProperty.call(nextSplit.values, 'rule_set');
			loadSplitIntoConditions(nextSplit, keepEmptyRuleSet ? [ 'rule_set' ] : null);
			if (keepEmptyRuleSet && fieldCtrls.rule_set && typeof fieldCtrls.rule_set.focus === 'function')
				fieldCtrls.rule_set.focus();
		}
	}, _('Apply Snippet'));

	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			errBox.hide();
			var extraObj = {};
			if (isLogical || showExtraJson) {
				var parsedExtra = uiHelpers.parseJsonObject(extraTextarea.value);
				if (!parsedExtra.ok) {
					errBox.showAndScroll(parsedExtra.error);
					return;
				}
				extraObj = parsedExtra.value;
			}
			var values = {};
			if (!isLogical) {
				for (var i = 0; i < activeKeys.length; i++) {
					var key = activeKeys[i];
					var ctrl = fieldCtrls[key];
					if (!ctrl)
						continue;
					var res = ctrl.read();
					if (!res.ok) {
						errBox.showAndScroll(res.error);
						return;
					}
					values[key] = res.value;
				}
			}
			if (enabledCb.checked && !isLogical && activeKeys.indexOf('rule_set') >= 0 &&
				(!Array.isArray(values.rule_set) || values.rule_set.length === 0)) {
				errBox.showAndScroll(_('Select at least one rule set, or remove the Rule Sets condition.'));
				return;
			}
			var merged = snippets.mergeRuleConfig(values, extraObj, scope, isLogical);
			if (!merged.ok) {
				errBox.showAndScroll(merged.error);
				return;
			}
			var act = actionCombo.getValue();
			if (enabledCb.checked && (!act || [ 'route', 'bypass', 'reject', 'predefined', 'evaluate', 'respond' ].indexOf(act) >= 0) &&
				model.hasEmptyRuleCondition(merged.value)) {
				errBox.showAndScroll(_('Add at least one match condition for this action. Use Final routing for catch-all traffic.'));
				return;
			}
			var saved = {
				id: rule.id || snippets.makeId(cfg.idPrefix),
				enabled: enabledCb.checked,
				remark: remarkInput.value.trim(),
				action: act,
				config: merged.value
			};
			saved[cfg.targetKey] = snippets.ruleActionNeedsTarget(scope, act) ? targetCombo.getValue() : '';

			if (isEdit)
				cfg.list[cfg.editIndex] = saved;
			else
				cfg.list.push(saved);

			ctx.markDirty();
			ui.hideModal();
		}
	}, _('Save'));

	ui.showModal(isEdit ? cfg.editTitle : cfg.addTitle, [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, [
			uiHelpers.cbiRow(
				_('Quick Fill'),
				E('div', {}, E('div', { 'class': 'control-group' }, [ snipSelect, applySnipBtn ])),
				null,
				'nimbus-rule-item-snippet'
			),
			uiHelpers.cbiRow(
				_('Enabled'),
				E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rule-item-enabled' }) ]),
				null,
				'nimbus-rule-item-enabled'
			),
			uiHelpers.cbiRow(_('Action'), actionCombo.container, null, null),
			targetRow,
			uiHelpers.cbiRow(_('Remark'), remarkInput, null, 'nimbus-rule-item-remark')
		]),
		conditionsNode,
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function openExtraJsonModal(ctx, title, descr, currentObj, onApply) {
	var errBox = uiHelpers.createErrBox();
	var textarea = E('textarea', {
		'class': 'cbi-input-textarea',
		'rows': '12',
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, uiHelpers.prettyJson(currentObj || {}));

	var formatBtn = createFormatJsonBtn(textarea, errBox);

	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			errBox.hide();
			var parsed = uiHelpers.parseJsonObject(textarea.value);
			if (!parsed.ok) {
				errBox.show(parsed.error);
				return;
			}
			onApply(parsed.value);
			ctx.markDirty();
			ui.hideModal();
		}
	}, _('Save'));

	ui.showModal(title, [
		errBox.el,
		E('div', { 'class': 'cbi-section-descr' }, descr),
		textarea,
		E('div', {}, formatBtn),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

return baseclass.extend({
	openPresetsImportModal: openPresetsImportModal,
	openNodeSetNodesModal: openNodeSetNodesModal,
	openNodeSetGroupsModal: openNodeSetGroupsModal,
	openStandaloneGroupsModal: openStandaloneGroupsModal,
	openNodeSetModal: openNodeSetModal,
	openGroupModal: openGroupModal,
	openTypedItemModal: openTypedItemModal,
	openRuleItemModal: openRuleItemModal,
	openExtraJsonModal: openExtraJsonModal
});
