'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.composer_snippets as snippets';

function parseCsvList(str) {
	return String(str || '')
		.split(/[\n,]+/)
		.map(function(s) { return s.trim(); })
		.filter(Boolean);
}

function parseUniqueList(str) {
	var seen = {};
	var out = [];
	parseCsvList(str).forEach(function(item) {
		if (!seen[item]) {
			seen[item] = true;
			out.push(item);
		}
	});
	return out;
}

function ensureUniqueItemIds(list, prefix, sanitizeForCsv) {
	var seen = {};
	(Array.isArray(list) ? list : []).forEach(function(item) {
		if (!item || typeof item !== 'object')
			return;
		var id = typeof item.id === 'string' ? item.id.trim() : '';
		if (sanitizeForCsv && (id === '*' || /[\s,]/.test(id)))
			id = '';
		if (!id || seen[id]) {
			do {
				id = snippets.makeId(prefix);
			} while (seen[id]);
		}
		seen[id] = true;
		item.id = id;
	});
}

function normalizeRefList(arr) {
	if (!Array.isArray(arr))
		return [];
	var out = [];
	var seen = {};
	for (var i = 0; i < arr.length; i++) {
		var ref = typeof arr[i] === 'string' ? arr[i].trim() : '';
		if (!ref)
			continue;
		if (ref === '*')
			return [ '*' ];
		if (!seen[ref]) {
			seen[ref] = true;
			out.push(ref);
		}
	}
	return out;
}

function normalizeDraft(raw) {
	var d = (raw && typeof raw === 'object' && !Array.isArray(raw))
		? snippets.deepClone(raw)
		: {};

	d.schema_version = 1;
	d.node_sets = Array.isArray(d.node_sets) ? d.node_sets : [];
	d.inbounds = Array.isArray(d.inbounds) ? d.inbounds : [];
	d.outbound_groups = Array.isArray(d.outbound_groups) ? d.outbound_groups : [];
	d.outbounds = Array.isArray(d.outbounds) ? d.outbounds : [];
	ensureUniqueItemIds(d.node_sets, 'ns', true);
	ensureUniqueItemIds(d.outbound_groups, 'grp', false);
	ensureUniqueItemIds(d.outbounds, 'out', true);
	d.outbound_groups.forEach(function(g) {
		if (g && typeof g === 'object') {
			g.standalone_proxies = normalizeRefList(g.standalone_proxies);
			g.node_sets = normalizeRefList(g.node_sets);
		}
	});

	d.dns = (d.dns && typeof d.dns === 'object' && !Array.isArray(d.dns)) ? d.dns : {};
	d.dns.final = typeof d.dns.final === 'string' ? d.dns.final : '';
	d.dns.strategy = typeof d.dns.strategy === 'string' ? d.dns.strategy : '';
	d.dns.extra = (d.dns.extra && typeof d.dns.extra === 'object' && !Array.isArray(d.dns.extra)) ? d.dns.extra : {};
	d.dns.servers = Array.isArray(d.dns.servers) ? d.dns.servers : [];
	d.dns.rules = Array.isArray(d.dns.rules) ? d.dns.rules : [];

	d.rule_sets = Array.isArray(d.rule_sets) ? d.rule_sets : [];

	d.route = (d.route && typeof d.route === 'object' && !Array.isArray(d.route)) ? d.route : {};
	d.route.final = typeof d.route.final === 'string' ? d.route.final : '';
	d.route.default_domain_resolver = typeof d.route.default_domain_resolver === 'string' ? d.route.default_domain_resolver : '';
	d.route.extra = (d.route.extra && typeof d.route.extra === 'object' && !Array.isArray(d.route.extra)) ? d.route.extra : {};
	d.route.rules = Array.isArray(d.route.rules) ? d.route.rules : [];

	d.override = (d.override && typeof d.override === 'object' && !Array.isArray(d.override)) ? d.override : {};
	return d;
}

function parseComposerFromPayload(payload) {
	if (payload && typeof payload.composer_json === 'string' && payload.composer_json.trim()) {
		try {
			var parsed = JSON.parse(payload.composer_json);
			if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
				return normalizeDraft(parsed);
		} catch (e) {
		}
	}
	return normalizeDraft(payload ? payload.composer : null);
}

function sameStringList(a, b) {
	if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length)
		return false;
	for (var i = 0; i < a.length; i++) {
		if (a[i] !== b[i])
			return false;
	}
	return true;
}

function defaultNodeSetConfig(existing, defaultExcludeTypes, defaultStripFields) {
	var s = (existing && typeof existing === 'object') ? existing : {};
	return {
		id: typeof s.id === 'string' && s.id.trim() ? s.id.trim() : snippets.makeId('ns'),
		enabled: s.enabled !== false,
		name: typeof s.name === 'string' ? s.name : '',
		profile_id: typeof s.profile_id === 'string' ? s.profile_id : '',
		tag_prefix: typeof s.tag_prefix === 'string' ? s.tag_prefix : '',
		include_regex: typeof s.include_regex === 'string' ? s.include_regex : '',
		exclude_regex: typeof s.exclude_regex === 'string' ? s.exclude_regex : '',
		exclude_types: Array.isArray(s.exclude_types) ? s.exclude_types.slice() : defaultExcludeTypes.slice(),
		strip_fields: Array.isArray(s.strip_fields) ? s.strip_fields.slice() : defaultStripFields.slice(),
		node_override: (s.node_override && typeof s.node_override === 'object' && !Array.isArray(s.node_override))
			? snippets.deepClone(s.node_override)
			: {}
	};
}

function mergeOverridePatch(target, patch) {
	if (patch === null || typeof patch !== 'object' || Array.isArray(patch))
		return snippets.deepClone(patch);

	var out = (target && typeof target === 'object' && !Array.isArray(target))
		? snippets.deepClone(target)
		: {};

	Object.keys(patch).forEach(function(k) {
		var pv = patch[k];
		var tv = out[k];
		if (pv === null) {
			out[k] = null;
		} else if (Array.isArray(pv) && Array.isArray(tv)) {
			var merged = tv.map(snippets.deepClone);
			pv.forEach(function(item) {
				if (item && typeof item === 'object' && typeof item.tag === 'string' && item.tag) {
					var idx = -1;
					for (var i = 0; i < merged.length; i++) {
						if (merged[i] && typeof merged[i] === 'object' && merged[i].tag === item.tag) {
							idx = i;
							break;
						}
					}
					if (idx >= 0) {
						var nextItem = snippets.deepClone(item);
						var prevItem = merged[idx];
						if (prevItem && typeof prevItem === 'object' &&
							typeof prevItem.secret === 'string' && prevItem.secret.trim() &&
							prevItem.secret !== 'change-me' && nextItem.secret === 'change-me') {
							nextItem.secret = prevItem.secret;
						}
						merged[idx] = nextItem;
					} else {
						merged.push(snippets.deepClone(item));
					}
				} else {
					merged.push(snippets.deepClone(item));
				}
			});
			out[k] = merged;
		} else if (typeof pv === 'object' && !Array.isArray(pv)) {
			out[k] = mergeOverridePatch(tv, pv);
		} else if (k === 'secret' && pv === 'change-me' && typeof tv === 'string' && tv.trim() && tv !== 'change-me') {
			out[k] = tv;
		} else {
			out[k] = snippets.deepClone(pv);
		}
	});
	return out;
}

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

function buildSnippetTextarea(initialObj, snippetList, onApplySnippet, errBox, rows, textareaId, snippetSelectId) {
	var taAttrs = {
		'class': 'cbi-input-textarea',
		'rows': String(rows || 10),
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	};
	if (textareaId)
		taAttrs['id'] = textareaId;
	var textarea = E('textarea', taAttrs, snippets.prettyJson(initialObj));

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

	var formatBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			var parsed = snippets.parseJsonObject(textarea.value);
			if (!parsed.ok) {
				if (errBox)
					errBox.show(parsed.error);
				return;
			}
			if (errBox)
				errBox.hide();
			textarea.value = snippets.prettyJson(parsed.value);
		}
	}, _('Format JSON'));

	var quickFillRow = E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title', 'for': snippetSelectId || null }, _('Quick Fill')),
		E('div', { 'class': 'cbi-value-field' }, E('div', {}, E('div', { 'class': 'control-group' }, [
			snipSelect,
			applyBtn
		])))
	]);

	var wrapper = [
		textarea,
		E('div', {}, formatBtn)
	];

	return {
		el: wrapper,
		quickFillRow: quickFillRow,
		textarea: textarea,
		parse: function() {
			return snippets.parseJsonObject(textarea.value);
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

function showComposerPreviewModal(title, previewArgs) {
	var copyErrBox = nimbusApi.createErrBox();
	var bodyBox = E('div', {}, [
		E('p', {}, E('span', { 'class': 'spinning' }, _('Synthesizing configuration and running sing-box check...')))
	]);
	var effectiveText = '';
	var composedText = '';
	var previewTab = 'effective';

	var copyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'disabled': 'disabled',
		'click': function(ev) {
			var text = (previewTab === 'composed') ? composedText : effectiveText;
			copyErrBox.hide();
			nimbusApi.copyWithFeedback(ev.currentTarget, text, copyErrBox.show);
		}
	}, _('Copy JSON'));

	ui.showModal(title || _('Preview & Check'), [
		copyErrBox.el,
		bodyBox,
		E('div', { 'class': 'right' }, [
			copyBtn,
			' ',
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	], 'cbi-modal');

	return nimbusApi.composerPreview(previewArgs).then(function(res) {
		if (!res || res.ok === false) {
			dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res)));
			return;
		}

		effectiveText = res.effective_json || snippets.prettyJson(res.effective || {});
		composedText = res.composed_json || snippets.prettyJson(res.composed || {});
		copyBtn.disabled = false;

		var statusBadge;
		if (res.checked) {
			statusBadge = [
				E('span', {}, _('sing-box check:')),
				' ',
				res.check_ok
					? E('span', { 'class': 'label success' }, _('Passed'))
					: E('span', { 'class': 'label warning' }, _('Failed'))
			];
		} else {
			statusBadge = E('em', {}, _('Preview Only (sing-box binary not installed)'));
		}

		var sum = res.summary || {};
		var summaryLine = E('small', {},
			_('%d node sets · %d nodes · %d groups · %d inbounds · %d DNS · %d rules · %d rule sets').format(
				sum.node_sets || 0,
				sum.extracted_nodes || 0,
				sum.groups || 0,
				sum.inbounds || 0,
				sum.dns_servers || 0,
				sum.route_rules || 0,
				sum.rule_sets || 0
			));

		var previewTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '17',
			'readonly': 'readonly',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, effectiveText);

		var effLi = E('li', { 'class': 'cbi-tab', 'data-tab': 'effective' }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					previewTab = 'effective';
					effLi.className = 'cbi-tab';
					compLi.className = 'cbi-tab-disabled';
					previewTextarea.value = effectiveText;
				}
			}, _('Effective Runtime JSON (Stage B)'))
		]);
		var compLi = E('li', { 'class': 'cbi-tab-disabled', 'data-tab': 'composed' }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					previewTab = 'composed';
					effLi.className = 'cbi-tab-disabled';
					compLi.className = 'cbi-tab';
					previewTextarea.value = composedText;
				}
			}, _('Composed JSON (Stage A)'))
		]);

		var blocks = [
			E('p', {}, (Array.isArray(statusBadge) ? statusBadge : [ statusBadge ]).concat([
				' ',
				summaryLine
			]))
		];

		if (res.checked && !res.check_ok && res.check_error) {
			blocks.push(E('div', { 'class': 'alert-message error' }, [
				E('strong', {}, _('Validation Error:')),
				E('pre', { 'style': 'white-space:pre-wrap;word-break:break-word;' }, res.check_error)
			]));
		}

		if (Array.isArray(res.warnings) && res.warnings.length > 0) {
			blocks.push(E('div', { 'class': 'alert-message warning' }, [
				E('strong', {}, _('Warnings:')),
				E('ul', {}, res.warnings.map(function(w) {
					return E('li', {}, nimbusApi.formatWarning(w));
				}))
			]));
		}

		blocks.push(E('ul', { 'class': 'cbi-tabmenu' }, [ effLi, compLi ]));
		blocks.push(E('div', { 'class': 'cbi-section-node cbi-section-node-tabbed' }, previewTextarea));

		dom.content(bodyBox, blocks);
	}).catch(function(err) {
		dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(err)));
	});
}

function renderWorkspace(opts) {
	var options = opts || {};
	var initComp = options.initialComposerData || {};
	var initProf = options.initialProfileList || {};
	var composerId = options.sectionId || initComp.id || '';
	var composerName = initComp.name || composerId;
	var composerFilename = initComp.filename || '';
	var isActive = Boolean(initComp.active);

	var draft = parseComposerFromPayload(initComp);
	var profiles = (Array.isArray(initProf.profiles) && initProf.profiles.length > 0)
		? initProf.profiles.slice()
		: (Array.isArray(initComp.profiles) ? initComp.profiles.slice() : []);
	var autoInbounds = initComp.auto_inbounds || {
		proxy_mode: 'tproxy_redirect',
		redirect_port: 7891,
		tproxy_port: 7892,
		dns_mode: 'none',
		singbox_dns_port: 5353
	};
	var upstreamDns = initComp.upstream_dns || null;
	var backendDefaults = (initComp.defaults && typeof initComp.defaults === 'object') ? initComp.defaults : {};
	var defaultExcludeTypes = Array.isArray(backendDefaults.exclude_types) ? backendDefaults.exclude_types.slice() : [];
	var defaultStripFields = Array.isArray(backendDefaults.strip_fields) ? backendDefaults.strip_fields.slice() : [];
	var hostHints = (options.initialHostHints && typeof options.initialHostHints === 'object') ? options.initialHostHints : {};
	var networkInterfaces = Array.isArray(options.initialInterfaces) ? options.initialInterfaces : [];

	var savedExists = Boolean(initComp.exists);
	var savedMtime = initComp.mtime || null;
	var dirty = false;
	var draftRev = 0;
	var busy = false;
	var destroyed = false;
	var unloadAttached = false;
	var VALID_TABS = [ 'outbounds', 'inbounds', 'dns', 'route', 'rule_sets', 'override' ];
	var activeTab = (options.initialTab && VALID_TABS.indexOf(options.initialTab) >= 0) ? options.initialTab : 'outbounds';
	if (typeof options.onTabChange === 'function')
		options.onTabChange(activeTab);

	var overrideText = snippets.prettyJson(draft.override);
	var overrideError = null;

	var nameInput = E('input', {
		'id': 'nimbus-composer-name',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': composerName,
		'placeholder': _('e.g. Main Router')
	});
	var filenameCode = E('code', {}, composerFilename || '-');
	var headerMetaEl = E('div', { 'class': 'cbi-section-node' }, [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-composer-name' }, _('Configuration Name')),
			E('div', { 'class': 'cbi-value-field' }, [
				nameInput,
				E('div', { 'class': 'cbi-value-description' }, [
					_('File:'),
					' ',
					filenameCode
				])
			])
		])
	]);
	var headerDescrEl = E('p', {});
	var headerActionsEl = E('div', { 'class': 'cbi-section-create' });
	var headerErrBox = nimbusApi.createErrBox();

	function showHeaderError(msg) {
		headerErrBox.show(msg);
		if (headerErrBox.el && typeof headerErrBox.el.scrollIntoView === 'function')
			headerErrBox.el.scrollIntoView({ block: 'nearest' });
	}

	var headerBox = E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, _('Composer')),
		headerErrBox.el,
		headerMetaEl,
		headerDescrEl,
		headerActionsEl
	]);
	var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
	var tabPanel = E('div', { 'class': 'cbi-section' });
	var rootEl = E('div', {}, [
		headerBox,
		tabMenu,
		tabPanel
	]);

	nameInput.addEventListener('input', function() {
		composerName = nameInput.value;
		headerErrBox.hide();
		markDirty({ skipTabRender: true });
	});

	var TABS = [
		{ id: 'outbounds', label: _('Outbounds') },
		{ id: 'inbounds', label: _('Inbounds') },
		{ id: 'dns', label: _('DNS') },
		{ id: 'route', label: _('Route') },
		{ id: 'rule_sets', label: _('Rule Sets') },
		{ id: 'override', label: _('Override') }
	];

	function handleBeforeUnload(ev) {
		if (destroyed || !dirty || !rootEl || rootEl.isConnected === false) {
			setBeforeUnload(false);
			return;
		}
		ev.preventDefault();
		ev.returnValue = '';
		return '';
	}

	function setBeforeUnload(attach) {
		if (attach && !unloadAttached) {
			window.addEventListener('beforeunload', handleBeforeUnload);
			unloadAttached = true;
		} else if (!attach && unloadAttached) {
			window.removeEventListener('beforeunload', handleBeforeUnload);
			unloadAttached = false;
		}
	}

	function syncOverrideTextFromDraft() {
		overrideText = snippets.prettyJson(draft.override);
		overrideError = null;
	}

	function markDirty(optsDirty) {
		dirty = true;
		draftRev++;
		setBeforeUnload(true);
		renderHeader();
		if (!optsDirty || !optsDirty.skipTabRender)
			renderActiveTab();
	}

	function getProfileMap() {
		var map = {};
		profiles.forEach(function(p) {
			if (p && p.id)
				map[p.id] = p;
		});
		return map;
	}

	function getKnownDnsTags() {
		var tags = [];
		var seen = {};
		draft.dns.servers.forEach(function(s) {
			if (s && s.tag && !seen[s.tag]) {
				seen[s.tag] = true;
				tags.push(s.tag);
			}
		});
		return tags;
	}

	function getKnownOutboundTags() {
		var tags = [];
		var seen = {};
		function add(t) {
			if (t && !seen[t]) {
				seen[t] = true;
				tags.push(t);
			}
		}
		draft.outbound_groups.forEach(function(g) { add(g.tag); });
		draft.outbounds.forEach(function(o) { add(o.tag); });
		return tags;
	}

	function getDefaultDirectTag() {
		var found = '';
		draft.outbounds.some(function(o) {
			if (o && o.enabled !== false && o.type === 'direct' && o.tag) {
				found = o.tag;
				return true;
			}
			return false;
		});
		if (!found) {
			draft.outbounds.some(function(o) {
				if (o && o.type === 'direct' && o.tag) {
					found = o.tag;
					return true;
				}
				return false;
			});
		}
		return found || snippets.DEFAULT_DIRECT_TAG;
	}

	function getDefaultProxyTag() {
		var found = '';
		draft.outbound_groups.some(function(g) {
			if (g && g.enabled !== false && g.type === 'selector' && g.tag) {
				found = g.tag;
				return true;
			}
			return false;
		});
		if (!found) {
			draft.outbound_groups.some(function(g) {
				if (g && g.enabled !== false && g.tag) {
					found = g.tag;
					return true;
				}
				return false;
			});
		}
		return found || snippets.DEFAULT_PROXY_TAG;
	}

	function getDefaultAutoTag() {
		var found = '';
		draft.outbound_groups.some(function(g) {
			if (g && g.enabled !== false && g.type === 'urltest' && g.tag) {
				found = g.tag;
				return true;
			}
			return false;
		});
		return found || snippets.DEFAULT_AUTO_TAG;
	}

	function resolveSnippetTags(val) {
		if (typeof val === 'string') {
			if (val === snippets.DEFAULT_DIRECT_TAG)
				return getDefaultDirectTag();
			if (val === snippets.DEFAULT_PROXY_TAG)
				return getDefaultProxyTag();
			if (val === snippets.DEFAULT_AUTO_TAG)
				return getDefaultAutoTag();
			return val;
		}
		if (Array.isArray(val))
			return val.map(resolveSnippetTags);
		if (val && typeof val === 'object') {
			var out = {};
			Object.keys(val).forEach(function(k) {
				out[k] = resolveSnippetTags(val[k]);
			});
			return out;
		}
		return val;
	}

	function getNodeSetMap() {
		var map = {};
		draft.node_sets.forEach(function(ns) {
			if (ns && ns.id)
				map[ns.id] = ns;
		});
		return map;
	}

	function getOutboundMap() {
		var map = {};
		draft.outbounds.forEach(function(o) {
			if (o && o.id)
				map[o.id] = o;
		});
		return map;
	}

	function ipv4ToNetworkCidr(ip, mask) {
		var m = parseInt(mask, 10);
		if (isNaN(m) || m < 0 || m > 32)
			return null;
		var parts = String(ip || '').trim().split('.');
		if (parts.length !== 4)
			return null;
		var num = 0;
		for (var i = 0; i < 4; i++) {
			if (!/^[0-9]+$/.test(parts[i]))
				return null;
			var oct = parseInt(parts[i], 10);
			if (isNaN(oct) || oct < 0 || oct > 255)
				return null;
			num = ((num << 8) | oct) >>> 0;
		}
		var maskBits = (m === 0) ? 0 : ((0xFFFFFFFF << (32 - m)) >>> 0);
		var net = (num & maskBits) >>> 0;
		return [
			(net >>> 24) & 255,
			(net >>> 16) & 255,
			(net >>> 8) & 255,
			net & 255
		].join('.') + '/' + m;
	}

	function isLinkLocalOrLoopbackIp(ip) {
		var s = String(ip || '').trim().toLowerCase();
		if (!s || s === '::1' || s.indexOf('127.') === 0)
			return true;
		return /^fe[89ab][0-9a-f]:/.test(s);
	}

	function getLanIpSuggestions() {
		var out = [];
		var seen = {};
		function add(val, label) {
			var v = String(val || '').trim();
			if (!v || seen[v])
				return;
			seen[v] = true;
			out.push({ value: v, label: label || v });
		}

		networkInterfaces.forEach(function(iface) {
			if (!iface || !iface.interface || iface.interface === 'lo' || /^wan/i.test(iface.interface))
				return;
			(Array.isArray(iface['ipv4-address']) ? iface['ipv4-address'] : []).forEach(function(a) {
				if (!a || !a.address || isLinkLocalOrLoopbackIp(a.address))
					return;
				var cidr = ipv4ToNetworkCidr(a.address, a.mask);
				if (cidr)
					add(cidr, '%s (%s)'.format(cidr, iface.interface));
			});
			(Array.isArray(iface['ipv6-prefix-assignment']) ? iface['ipv6-prefix-assignment'] : []).forEach(function(p) {
				if (!p || !p.address || p.mask == null || isLinkLocalOrLoopbackIp(p.address))
					return;
				var cidr6 = '%s/%s'.format(p.address, p.mask);
				add(cidr6, '%s (%s)'.format(cidr6, iface.interface));
			});
		});

		Object.keys(hostHints).sort().forEach(function(mac) {
			var info = hostHints[mac] || {};
			var meta = [];
			if (info.name)
				meta.push(info.name);
			meta.push(mac.toUpperCase());
			var suffix = meta.join(' · ');

			(Array.isArray(info.ipaddrs) ? info.ipaddrs : []).forEach(function(ip) {
				if (!isLinkLocalOrLoopbackIp(ip))
					add(ip, '%s (%s)'.format(ip, suffix));
			});
			(Array.isArray(info.ip6addrs) ? info.ip6addrs : []).forEach(function(ip6) {
				if (!isLinkLocalOrLoopbackIp(ip6))
					add(ip6, '%s (%s)'.format(ip6, suffix));
			});
		});

		return out;
	}

	function getLanMacSuggestions(selectedMacs) {
		var out = [];
		var seenLower = {};
		var selectedByLower = {};
		snippets.normalizeStringList(selectedMacs).forEach(function(m) {
			var low = m.toLowerCase();
			if (!selectedByLower[low])
				selectedByLower[low] = m;
		});
		Object.keys(hostHints).sort().forEach(function(mac) {
			var up = String(mac || '').trim().toUpperCase();
			var low = up.toLowerCase();
			if (!up || seenLower[low])
				return;
			seenLower[low] = true;
			var val = selectedByLower[low] || up;
			var info = hostHints[mac] || {};
			var meta = [];
			if (info.name)
				meta.push(info.name);
			if (Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
				meta.push(info.ipaddrs[0]);
			out.push({
				value: val,
				label: meta.length ? '%s (%s)'.format(val, meta.join(' · ')) : val
			});
		});
		return out;
	}

	function getRuleSetTags() {
		var tags = [];
		draft.rule_sets.forEach(function(rs) {
			if (rs && rs.tag && tags.indexOf(rs.tag) < 0)
				tags.push(rs.tag);
		});
		return tags;
	}

	function getRuleSetSuggestions(selectedTags) {
		var out = [];
		var seen = {};
		draft.rule_sets.forEach(function(rs) {
			if (!rs || !rs.tag || seen[rs.tag])
				return;
			seen[rs.tag] = true;
			var lbl = rs.remark ? '%s (%s)'.format(rs.tag, rs.remark) : rs.tag;
			out.push({ value: rs.tag, label: lbl });
		});
		snippets.normalizeStringList(selectedTags).forEach(function(tag) {
			if (!seen[tag]) {
				seen[tag] = true;
				out.push({ value: tag, label: '%s [%s]'.format(tag, _('Missing')) });
			}
		});
		return out;
	}

	function getInboundSuggestions(selectedTags) {
		var out = [];
		var seen = {};
		draft.inbounds.forEach(function(inb) {
			if (!inb || !inb.tag || seen[inb.tag])
				return;
			seen[inb.tag] = true;
			var lbl = inb.remark ? '%s (%s)'.format(inb.tag, inb.remark) : inb.tag;
			if (inb.enabled === false)
				lbl += ' [' + _('Disabled') + ']';
			out.push({ value: inb.tag, label: lbl });
		});
		snippets.normalizeStringList(selectedTags).forEach(function(tag) {
			if (!seen[tag]) {
				seen[tag] = true;
				out.push({ value: tag, label: tag });
			}
		});
		return out;
	}

	function getClashModeSuggestions(currentMode) {
		var out = [];
		var seen = {};
		function add(m) {
			var s = String(m || '').trim();
			if (s && !seen[s]) {
				seen[s] = true;
				out.push(s);
			}
		}
		var clashApi = draft.override && draft.override.experimental && draft.override.experimental.clash_api;
		if (clashApi && typeof clashApi.default_mode === 'string')
			add(clashApi.default_mode);
		snippets.CLASH_MODES.forEach(add);
		add(currentMode);
		return out;
	}

	function getRulesUsingRuleSet(tag) {
		var t = String(tag || '').trim();
		if (!t)
			return [];
		var used = [];
		function scan(list, scope) {
			var prefix = (scope === 'dns') ? 'DNS' : _('Route');
			(Array.isArray(list) ? list : []).forEach(function(r, idx) {
				var refs = snippets.extractRuleSetRefs(r && r.config);
				if (refs.indexOf(t) >= 0) {
					var suffix = r.remark
						? ': %s'.format(r.remark)
						: ' #%d'.format(idx + 1);
					used.push({
						scope: scope,
						index: idx,
						prefix: prefix,
						suffix: suffix,
						label: prefix + suffix,
						enabled: r.enabled !== false
					});
				}
			});
		}
		scan(draft.dns.rules, 'dns');
		scan(draft.route.rules, 'route');
		return used;
	}

	var RULE_NON_MATCH_KEYS = [
		'invert', 'rcode', 'answer', 'ns', 'extra',
		'method', 'no_drop', 'disable_cache', 'rewrite_ttl',
		'client_subnet', 'strategy', 'override_address', 'override_port'
	];

	function hasEmptyRuleCondition(cfg) {
		if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg))
			return true;
		if (cfg.type === 'logical') {
			return !Array.isArray(cfg.rules) || cfg.rules.length === 0 || cfg.rules.some(function(sub) {
				return hasEmptyRuleCondition(sub);
			});
		}
		return !Object.keys(cfg).some(function(k) {
			return RULE_NON_MATCH_KEYS.indexOf(k) < 0;
		});
	}

	function renderRuleMatchSummary(rule) {
		var summary = snippets.summarizeRule(rule);
		var refs = snippets.extractRuleSetRefs(rule && rule.config);
		if (refs.length === 0)
			return summary;

		var definedTags = getRuleSetTags();
		var missing = refs.filter(function(tag) {
			return definedTags.indexOf(tag) < 0;
		});
		if (missing.length === 0)
			return summary;

		return [
			E('span', {}, summary),
			E('br'),
			E('small', {}, E('em', {}, _('Missing rule set: %s').format(missing.join(', '))))
		];
	}

	function isStandaloneProxyType(o) {
		return Boolean(
			o &&
			typeof o.type === 'string' && o.type.trim() &&
			typeof o.tag === 'string' && o.tag.trim() &&
			defaultExcludeTypes.indexOf(o.type.trim()) < 0
		);
	}

	function isStandaloneProxy(o) {
		return Boolean(o && o.enabled !== false && isStandaloneProxyType(o));
	}

	function getEnabledStandaloneProxyTags() {
		var seen = {};
		var tags = [];
		draft.outbounds.forEach(function(o) {
			if (!isStandaloneProxy(o))
				return;
			var t = o.tag.trim();
			if (!seen[t]) {
				seen[t] = true;
				tags.push(t);
			}
		});
		return tags;
	}

	function getGroupsUsingNodeSet(nodeSetId, isSetEnabled) {
		var attached = [];
		draft.outbound_groups.forEach(function(g) {
			var refs = Array.isArray(g.node_sets) ? g.node_sets : [];
			var hasWildcard = isSetEnabled && refs.indexOf('*') >= 0;
			var hasDirect = refs.indexOf(nodeSetId) >= 0;
			if (hasDirect || hasWildcard) {
				attached.push({
					tag: g.tag || g.id,
					type: g.type || '-',
					enabled: isSetEnabled && g.enabled !== false,
					groupEnabled: g.enabled !== false,
					viaWildcard: hasWildcard && !hasDirect
				});
			}
		});
		return attached;
	}

	function getGroupsUsingStandalone(o) {
		var attached = [];
		if (!o || typeof o !== 'object')
			return attached;
		var tag = typeof o.tag === 'string' ? o.tag.trim() : '';
		var isEnabled = (o.enabled !== false);
		var isProxy = isStandaloneProxy(o);
		draft.outbound_groups.forEach(function(g) {
			var explicitList = Array.isArray(g.outbounds) ? g.outbounds : [];
			var spRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
			var hasExplicit = Boolean(tag && explicitList.some(function(m) {
				return typeof m === 'string' && m.trim() === tag;
			}));
			var hasSelected = Boolean(o.id && spRefs.indexOf(o.id) >= 0);
			var hasWildcard = isProxy && spRefs.indexOf('*') >= 0;
			if (hasExplicit || hasSelected || hasWildcard) {
				var modeLabel;
				if (hasExplicit && hasSelected)
					modeLabel = '%s + %s'.format(_('Explicit Outbound'), _('Selected Proxy'));
				else if (hasExplicit)
					modeLabel = _('Explicit Outbound');
				else if (hasSelected)
					modeLabel = _('Selected Proxy');
				else
					modeLabel = _('* All proxies');

				var effectiveEnabled = hasExplicit
					? (isEnabled && g.enabled !== false)
					: (isProxy && g.enabled !== false);

				attached.push({
					tag: g.tag || g.id,
					type: g.type || '-',
					enabled: effectiveEnabled,
					groupEnabled: g.enabled !== false,
					viaWildcard: hasWildcard && !hasExplicit && !hasSelected,
					hasExplicit: hasExplicit,
					hasSelected: hasSelected,
					modeLabel: modeLabel
				});
			}
		});
		return attached;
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

	function computeStats() {
		var nodeSets = draft.node_sets.filter(function(ns) { return ns && ns.enabled !== false; }).length;
		var groups = draft.outbound_groups.filter(function(g) { return g.enabled !== false; }).length;
		var manualOutbounds = draft.outbounds.filter(function(o) { return o.enabled !== false; }).length;
		var rules = draft.route.rules.filter(function(r) { return r.enabled !== false; }).length;
		return {
			nodeSets: nodeSets,
			groups: groups,
			manualOutbounds: manualOutbounds,
			rules: rules
		};
	}

	function validateBeforeComposerSend() {
		headerErrBox.hide();
		if (overrideError) {
			switchTab('override');
			var ovTa = tabPanel.querySelector('textarea');
			if (ovTa && typeof ovTa.focus === 'function')
				ovTa.focus();
			if (tabPanel && typeof tabPanel.scrollIntoView === 'function')
				tabPanel.scrollIntoView({ block: 'nearest' });
			return false;
		}
		var prettyStr = JSON.stringify(draft, null, 2) + '\n';
		if (nimbusApi.utf8ByteLength(prettyStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			showHeaderError(_('Composer configuration exceeds the 256 KiB inline transfer limit.'));
			return false;
		}
		return JSON.stringify(draft);
	}

	var nodeCounts = {
		key: '',
		loading: false,
		error: null,
		totalSubNodes: null,
		perSet: {},
		perGroup: {}
	};
	var countsReqSeq = 0;

	function buildNodesProbePayload(srcDraft) {
		var d = srcDraft || draft;
		var payload = {
			schema_version: 1,
			node_sets: d.node_sets,
			outbound_groups: d.outbound_groups,
			outbounds: d.outbounds
		};
		if (d.override && Array.isArray(d.override.endpoints) && d.override.endpoints.length > 0)
			payload.override = { endpoints: d.override.endpoints };
		return payload;
	}

	function getNodeCountKey() {
		var epTags = (draft.override && Array.isArray(draft.override.endpoints))
			? draft.override.endpoints.map(function(ep) {
				return (ep && typeof ep === 'object' && typeof ep.tag === 'string') ? ep.tag : '';
			})
			: [];
		return JSON.stringify({
			ns: draft.node_sets,
			grp: draft.outbound_groups.map(function(g) {
				return [ g.id, g.enabled !== false, g.type, g.tag, g.outbounds, g.standalone_proxies, g.node_sets ];
			}),
			out: draft.outbounds.map(function(o) {
				return [ o.id, o.enabled !== false, o.type, o.tag ];
			}),
			ep: epTags,
			prof: profiles.map(function(p) {
				return [ p.id, Boolean(p.exists), p.filename || '', p.mtime || 0, p.size_bytes || 0 ];
			})
		});
	}

	function computeLocalGroupCounts() {
		var perGroup = {};
		var outMap = getOutboundMap();
		var standaloneProxyTags = getEnabledStandaloneProxyTags();
		draft.outbound_groups.forEach(function(g) {
			var seen = {};
			var explicitCnt = 0;
			var nodeCnt = 0;
			(Array.isArray(g.outbounds) ? g.outbounds : []).forEach(function(tag) {
				if (typeof tag === 'string' && tag.trim() && !seen[tag]) {
					seen[tag] = true;
					explicitCnt++;
				}
			});
			var spRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
			if (spRefs.indexOf('*') >= 0) {
				standaloneProxyTags.forEach(function(t) {
					if (!seen[t]) {
						seen[t] = true;
						nodeCnt++;
					}
				});
			} else {
				spRefs.forEach(function(oid) {
					var o = outMap[oid];
					if (isStandaloneProxy(o)) {
						var t = o.tag.trim();
						if (!seen[t]) {
							seen[t] = true;
							nodeCnt++;
						}
					}
				});
			}
			perGroup[g.id] = { explicit: explicitCnt, nodes: nodeCnt, total: explicitCnt + nodeCnt };
		});
		return perGroup;
	}

	function refreshNodeCountsIfNeeded(force) {
		var key = getNodeCountKey();
		if (!force && nodeCounts.key === key)
			return;
		nodeCounts.key = key;

		var hasEnabledSet = draft.node_sets.some(function(ns) {
			return ns && ns.enabled !== false;
		});
		if (!hasEnabledSet) {
			countsReqSeq++;
			nodeCounts.loading = false;
			nodeCounts.error = null;
			nodeCounts.totalSubNodes = 0;
			nodeCounts.perSet = {};
			nodeCounts.perGroup = computeLocalGroupCounts();
			return;
		}

		var jsonStr = JSON.stringify(buildNodesProbePayload(draft));
		if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			countsReqSeq++;
			nodeCounts.loading = false;
			nodeCounts.error = _('Composer draft exceeds the 256 KiB inline transfer limit.');
			nodeCounts.totalSubNodes = null;
			nodeCounts.perSet = {};
			nodeCounts.perGroup = {};
			return;
		}

		var seq = ++countsReqSeq;
		nodeCounts.loading = true;
		nodeCounts.error = null;
		nodeCounts.totalSubNodes = null;
		nodeCounts.perSet = {};
		nodeCounts.perGroup = {};
		nimbusApi.composerNodes({
			section_id: composerId,
			composer_json: jsonStr
		}).then(function(res) {
			if (destroyed || seq !== countsReqSeq)
				return;
			nodeCounts.loading = false;
			if (res && res.ok !== false) {
				nodeCounts.error = null;
				nodeCounts.totalSubNodes = Array.isArray(res.nodes) ? res.nodes.length : 0;
				nodeCounts.perSet = (res.per_set_counts && typeof res.per_set_counts === 'object') ? res.per_set_counts : {};
				nodeCounts.perGroup = (res.per_group_counts && typeof res.per_group_counts === 'object') ? res.per_group_counts : {};
			} else {
				nodeCounts.error = nimbusApi.formatError(res);
				nodeCounts.totalSubNodes = null;
				nodeCounts.perSet = {};
				nodeCounts.perGroup = {};
			}
			if (activeTab === 'outbounds')
				renderOutboundsTab();
		}).catch(function(err) {
			if (destroyed || seq !== countsReqSeq)
				return;
			nodeCounts.loading = false;
			nodeCounts.error = nimbusApi.formatError(err);
			nodeCounts.totalSubNodes = null;
			nodeCounts.perSet = {};
			nodeCounts.perGroup = {};
			if (activeTab === 'outbounds')
				renderOutboundsTab();
		});
	}

	function saveComposer(reload, saveOpts) {
		if (busy)
			return Promise.resolve(false);
		headerErrBox.hide();
		var trimmedName = String(composerName || '').trim();
		if (!trimmedName) {
			showHeaderError(_('Configuration name cannot be empty.'));
			nameInput.focus();
			return Promise.resolve(false);
		}
		var jsonStr = validateBeforeComposerSend();
		if (!jsonStr)
			return Promise.resolve(false);

		var saveRev = draftRev;
		busy = true;
		renderHeader();

		return nimbusApi.composerSave({
			section_id: composerId,
			name: trimmedName,
			composer_json: jsonStr,
			validate: true,
			reload: reload === true
		}).then(function(res) {
			busy = false;
			if (destroyed)
				return false;
			var draftUnchanged = (draftRev === saveRev);
			if (!res || res.ok === false) {
				var persisted = Boolean(res && res.reload_required === true && res.reloaded === false && res.mtime != null);
				if (persisted) {
					savedExists = true;
					savedMtime = res.mtime || savedMtime;
					if (draftUnchanged) {
						composerName = res.name || trimmedName;
						nameInput.value = composerName;
						draft = parseComposerFromPayload(res);
						nodeCounts.key = '';
						syncOverrideTextFromDraft();
						dirty = false;
						setBeforeUnload(false);
					}
					nimbusApi.notifyError(_('Composer "%s" was saved to disk, but service reload failed: %s').format(
						res.name || trimmedName, nimbusApi.formatError(res)));
					nimbusApi.notifyWarnings(_('Composer Warnings:'), res.warnings);
					renderHeader();
					if (draftUnchanged)
						renderActiveTab();
					if ((!saveOpts || !saveOpts.skipOnSaved) && typeof options.onSaved === 'function')
						options.onSaved(res);
					return false;
				}
				nimbusApi.notifyError(res);
				if (res)
					nimbusApi.notifyWarnings(_('Composer Warnings:'), res.warnings);
				renderHeader();
				return false;
			}

			savedExists = true;
			savedMtime = res.mtime || Math.floor(Date.now() / 1000);
			if (draftUnchanged) {
				composerName = res.name || trimmedName;
				nameInput.value = composerName;
				draft = parseComposerFromPayload(res);
				nodeCounts.key = '';
				syncOverrideTextFromDraft();
				dirty = false;
				setBeforeUnload(false);
			} else {
				nimbusApi.notifyWarning(_('Previous changes were saved, but newer edits remain unsaved.'));
			}

			if (!saveOpts || !saveOpts.silentSuccess) {
				var savedLabel = draftUnchanged ? composerName : (res.name || trimmedName);
				if (reload && res.reloaded && res.state === 'waiting')
					nimbusApi.notifyWarning(_('Composer "%s" saved and validated. Waiting for OpenWrt upstream DNS; service will start automatically once available.').format(savedLabel));
				else if (reload && !isActive)
					nimbusApi.notifyWarning(_('Composer "%s" saved and validated. Select it as Active Configuration in Settings to apply.').format(savedLabel));
			}

			var extraWarnings = (Array.isArray(res.warnings) ? res.warnings : []).filter(function(w) {
				if (reload && res.reloaded && res.state === 'waiting' &&
					w && typeof w === 'object' && w.code === 'W_UPSTREAM_DNS_PENDING')
					return false;
				return true;
			});
			nimbusApi.notifyWarnings(_('Composer Warnings:'), extraWarnings);

			renderHeader();
			if (draftUnchanged)
				renderActiveTab();
			if ((!saveOpts || !saveOpts.skipOnSaved) && typeof options.onSaved === 'function')
				options.onSaved(res);
			return true;
		}).catch(function(err) {
			busy = false;
			if (!destroyed) {
				nimbusApi.notifyError(err);
				renderHeader();
			}
			return false;
		});
	}

	function resetComposer() {
		if (busy)
			return Promise.resolve(false);
		headerErrBox.hide();
		var resetRev = draftRev;
		busy = true;
		renderHeader();

		return nimbusApi.composerGet(composerId).then(function(res) {
			busy = false;
			if (destroyed)
				return false;
			if (!res || res.ok === false) {
				nimbusApi.notifyError(res);
				renderHeader();
				return false;
			}
			if (Array.isArray(res.profiles))
				profiles = res.profiles.slice();
			if (res.auto_inbounds)
				autoInbounds = res.auto_inbounds;
			if (res.upstream_dns !== undefined)
				upstreamDns = res.upstream_dns || null;
			if (res.defaults && typeof res.defaults === 'object') {
				if (Array.isArray(res.defaults.exclude_types))
					defaultExcludeTypes = res.defaults.exclude_types.slice();
				if (Array.isArray(res.defaults.strip_fields))
					defaultStripFields = res.defaults.strip_fields.slice();
			}
			isActive = Boolean(res.active);
			savedExists = Boolean(res.exists);
			savedMtime = res.mtime || null;
			if (draftRev !== resetRev) {
				nimbusApi.notifyWarning(_('Reset was skipped because the draft changed while reloading.'));
				renderHeader();
				return false;
			}
			composerName = res.name || composerId;
			composerFilename = res.filename || composerFilename;
			nameInput.value = composerName;
			dom.content(filenameCode, composerFilename || '-');
			draft = parseComposerFromPayload(res);
			nodeCounts.key = '';
			syncOverrideTextFromDraft();
			dirty = false;
			setBeforeUnload(false);
			renderHeader();
			renderActiveTab();
			return true;
		}).catch(function(err) {
			busy = false;
			if (!destroyed) {
				nimbusApi.notifyError(err);
				renderHeader();
			}
			return false;
		});
	}

	function openPreviewModal() {
		var jsonStr = validateBeforeComposerSend();
		if (!jsonStr)
			return;
		showComposerPreviewModal(_('Preview & Check: %s').format(composerName || composerId), {
			section_id: composerId,
			composer_json: jsonStr,
			validate: true
		});
	}

	function openPresetsImportModal() {
		var errBox = nimbusApi.createErrBox();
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

		var importProfRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-preset-profile' }, _('Source Profile')),
			E('div', { 'class': 'cbi-value-field' }, profileFieldChildren)
		]);
		var importJsonRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-preset-json' }, _('sing-box JSON')),
			E('div', { 'class': 'cbi-value-field' }, rawTextarea)
		]);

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
			draft = normalizeDraft(newDraft);
			syncOverrideTextFromDraft();
			markDirty();
			ui.hideModal();
			nimbusApi.notifyWarnings(_('Import Warnings:'), warnings);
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
			return cancelled || destroyed || !modalEl || modalEl.isConnected === false;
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
							defaultExcludeTypes = res.defaults.exclude_types.slice();
						if (Array.isArray(res.defaults.strip_fields))
							defaultStripFields = res.defaults.strip_fields.slice();
					}
					applyNewDraft(parseComposerFromPayload(res), []);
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
					applyNewDraft(parseComposerFromPayload(res), res.warnings);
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
			var parsed = snippets.parseJsonObject(raw);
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
				applyNewDraft(parseComposerFromPayload(res), res.warnings);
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
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-preset-mode' }, _('Initialization')),
					E('div', { 'class': 'cbi-value-field' }, [
						modeSelect,
						modeHint
					])
				]),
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

	function renderHeader() {
		var stats = computeStats();
		var statusBadge;
		if (dirty)
			statusBadge = E('span', { 'class': 'label warning' }, _('Unsaved Changes'));
		else if (!savedExists)
			statusBadge = E('em', {}, _('Not Saved Yet'));
		else
			statusBadge = E('span', { 'class': 'label notice' }, _('Synced'));

		var statsText = _('%d node sets · %d groups · %d standalone outbounds · %d rules').format(
			stats.nodeSets,
			stats.groups,
			stats.manualOutbounds,
			stats.rules
		);

		var metaItems = [];
		if (isActive)
			metaItems.push(E('span', { 'class': 'label success' }, _('Active')), ' ');
		metaItems.push(statusBadge, ' ', E('span', {}, statsText));
		if (savedExists && savedMtime)
			metaItems.push(' · ', E('span', {}, _('Saved: %s').format(nimbusApi.formatTimestamp(savedMtime))));
		if (busy)
			metaItems.push(' ', E('span', { 'class': 'spinning' }, _('Processing...')));

		dom.content(headerDescrEl, metaItems);

		var actionBtns = [];
		if (typeof options.onBack === 'function') {
			actionBtns.push(E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': busy ? 'disabled' : null,
				'click': function() { options.onBack(); }
			}, _('Back to Configurations')), ' ');
		}
		actionBtns.push(
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': busy ? 'disabled' : null,
				'click': openPresetsImportModal
			}, _('Presets & Import')),
			' ',
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': busy ? 'disabled' : null,
				'click': openPreviewModal
			}, _('Preview & Check'))
		);

		dom.content(headerActionsEl, actionBtns);
	}

	function renderTabMenu() {
		dom.content(tabMenu, TABS.map(function(t) {
			var isActive = (t.id === activeTab);
			return E('li', { 'class': isActive ? 'cbi-tab' : 'cbi-tab-disabled', 'data-tab': t.id }, [
				E('a', {
					'href': '#',
					'click': function(ev) {
						ev.preventDefault();
						switchTab(t.id);
					}
				}, t.label)
			]);
		}));
	}

	function switchTab(tabId) {
		if (activeTab === tabId)
			return;
		activeTab = tabId;
		if (typeof options.onTabChange === 'function')
			options.onTabChange(activeTab);
		renderTabMenu();
		renderActiveTab();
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

	function makeUniqueNodeSetId() {
		var nsMap = getNodeSetMap();
		var id = snippets.makeId('ns');
		while (nsMap[id])
			id = snippets.makeId('ns');
		return id;
	}

	function openNodeSetNodesModal(ns) {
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

		var jsonStr = JSON.stringify(buildNodesProbePayload(draft));
		if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			dom.content(contentBox, E('div', { 'class': 'alert-message error' },
				_('Composer draft exceeds the 256 KiB inline transfer limit.')));
			return;
		}

		nimbusApi.composerNodes({
			section_id: composerId,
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

	function openStandaloneGroupsModal(o, usedBy) {
		var notice = null;
		var list = Array.isArray(usedBy) ? usedBy : [];
		if (o && o.enabled === false) {
			var hasExplicitRef = list.some(function(u) { return u.hasExplicit; });
			notice = hasExplicitRef
				? _('This standalone outbound is currently disabled. Remove it from Explicit Outbounds or re-enable it to avoid sing-box validation errors.')
				: _('This standalone outbound is currently disabled, so it is not injected into these outbound groups.');
		} else if (o && !isStandaloneProxyType(o) && list.some(function(u) { return u.hasSelected; })) {
			notice = _('This standalone outbound is not a proxy node, so it is skipped by Standalone Outbounds selections.');
		}
		openGroupsUsageModal(
			_('Groups Using Outbound: %s').format((o && (o.tag || o.id)) || '-'),
			notice,
			usedBy
		);
	}

	function openNodeSetModal(editIndex, seedItem, initialError) {
		var isEdit = (editIndex != null && editIndex >= 0);
		var base = isEdit
			? defaultNodeSetConfig(draft.node_sets[editIndex], defaultExcludeTypes, defaultStripFields)
			: defaultNodeSetConfig(seedItem ? Object.assign({}, seedItem, {
				id: makeUniqueNodeSetId(),
				name: seedItem.name ? _('%s (Copy)').format(seedItem.name) : ''
			}) : {
				id: makeUniqueNodeSetId(),
				enabled: true
			}, defaultExcludeTypes, defaultStripFields);

		var errBox = nimbusApi.createErrBox();
		var testResultBox = E('div', {});
		var pmap = getProfileMap();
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
		}, snippets.prettyJson(base.node_override));

		var hasCustomAdvanced = !sameStringList(base.exclude_types, defaultExcludeTypes) ||
			!sameStringList(base.strip_fields, defaultStripFields) ||
			Object.keys(base.node_override || {}).length > 0;

		function readNodeSetForm(forTest) {
			var ov = snippets.parseJsonObject(nodeOvTextarea.value);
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
					exclude_types: parseCsvList(excTypesInput.value),
					strip_fields: parseCsvList(stripInput.value),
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
				var tempDraft = snippets.deepClone(buildNodesProbePayload(draft));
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
					section_id: composerId,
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
				if (isEdit)
					draft.node_sets[editIndex] = formRes.nodeSet;
				else
					draft.node_sets.push(formRes.nodeSet);
				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		var nsFormatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': function() {
				var res = snippets.parseJsonObject(nodeOvTextarea.value);
				if (!res.ok) {
					errBox.show(res.error);
					return;
				}
				errBox.hide();
				nodeOvTextarea.value = snippets.prettyJson(res.value);
			}
		}, _('Format JSON'));

		nodeSetTabs = createModalTabs([
			{
				id: 'general',
				label: _('General Settings'),
				content: [
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-enabled' }, _('Enabled')),
						E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-ns-enabled' }) ]))
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-name' }, _('Name')),
						E('div', { 'class': 'cbi-value-field' }, nsNameInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-profile' }, _('Source Subscription')),
						E('div', { 'class': 'cbi-value-field' }, profileSelect)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-include' }, _('Include Regex')),
						E('div', { 'class': 'cbi-value-field' }, [
							incInput,
							E('div', { 'class': 'cbi-value-description' }, _('POSIX ERE (case-insensitive) matched against original node tag.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-exclude' }, _('Exclude Regex')),
						E('div', { 'class': 'cbi-value-field' }, excInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-prefix' }, _('Tag Prefix')),
						E('div', { 'class': 'cbi-value-field' }, prefixInput)
					])
				]
			},
			{
				id: 'advanced',
				label: hasCustomAdvanced ? ('%s *'.format(_('Advanced Extraction Options'))) : _('Advanced Extraction Options'),
				content: [
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-exclude-types' }, _('Exclude Types (CSV)')),
						E('div', { 'class': 'cbi-value-field' }, excTypesInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-strip-fields' }, _('Strip Fields (CSV)')),
						E('div', { 'class': 'cbi-value-field' }, stripInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-override' }, _('Node Override JSON')),
						E('div', { 'class': 'cbi-value-field' }, [
							nodeOvTextarea,
							E('div', {}, nsFormatBtn),
							E('div', { 'class': 'cbi-value-description' }, _('RFC 7396 Merge Patch applied to every extracted node (null deletes a field).'))
						])
					])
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
				E('div', { 'class': 'button-row' }, [
					testBtn,
					E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
					saveBtn
				])
			],
			'cbi-modal'
		);
	}

	function moveArrayItem(arr, idx, delta) {
		var nextIdx = idx + delta;
		if (!Array.isArray(arr) || idx < 0 || idx >= arr.length || nextIdx < 0 || nextIdx >= arr.length)
			return;
		var tmp = arr[idx];
		arr[idx] = arr[nextIdx];
		arr[nextIdx] = tmp;
		markDirty();
	}

	function renderOrderCell(arr, idx) {
		return E('td', { 'class': 'td nowrap', 'data-title': _('Order') }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'title': _('Move Up'),
				'disabled': idx === 0 ? 'disabled' : null,
				'click': function() { moveArrayItem(arr, idx, -1); }
			}, '↑'),
			' ',
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'title': _('Move Down'),
				'disabled': idx === arr.length - 1 ? 'disabled' : null,
				'click': function() { moveArrayItem(arr, idx, 1); }
			}, '↓')
		]);
	}

	function confirmDeleteRow(title, label, onConfirmed) {
		nimbusApi.confirmAction(
			title,
			_('Remove "%s" from the Composer draft?').format(label)
		).then(function(yes) {
			if (yes)
				onConfirmed();
		});
	}

	function openGroupModal(editIndex, initialError) {
		var isEdit = (editIndex != null && editIndex >= 0);
		var defaultDirect = getDefaultDirectTag();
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

		var errBox = nimbusApi.createErrBox();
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
				var cur = parseUniqueList(explicitTextarea.value);
				if (cur.indexOf(picked) < 0) {
					cur.push(picked);
					explicitTextarea.value = cur.join(', ');
				}
				tagPicker.value = '';
			}
		}, tagPickerChildren);

		var outMap = getOutboundMap();
		var standaloneProxyCount = getEnabledStandaloneProxyTags().length;
		var initialSpRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
		var isSpAllMode = initialSpRefs.indexOf('*') >= 0;

		var invalidSpRefs = isSpAllMode ? [] : initialSpRefs.filter(function(ref) {
			return ref && ref !== '*' && (!outMap[ref] || !isStandaloneProxyType(outMap[ref]));
		});
		var initialSpSelectedIds = isSpAllMode ? [] : initialSpRefs.filter(function(ref) {
			return ref && ref !== '*' && Boolean(outMap[ref]) && isStandaloneProxyType(outMap[ref]);
		});
		var initialSpMode = isSpAllMode
			? 'all'
			: ((initialSpSelectedIds.length > 0 || invalidSpRefs.length > 0) ? 'selected' : 'none');

		var spModeSelect = E('select', { 'id': 'nimbus-grp-sp-mode', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'all', 'selected': initialSpMode === 'all' ? 'selected' : null },
				_('All proxy nodes (%d)').format(standaloneProxyCount)),
			E('option', { 'value': 'selected', 'selected': initialSpMode === 'selected' ? 'selected' : null },
				_('Selected proxy nodes')),
			E('option', { 'value': 'none', 'selected': initialSpMode === 'none' ? 'selected' : null },
				_('Do not include'))
		]);

		var spChoices = {};
		var spOrder = [];
		draft.outbounds.forEach(function(o) {
			if (!isStandaloneProxyType(o))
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

		var spDropdown = spOrder.length > 0
			? new ui.Dropdown(initialSpSelectedIds, spChoices, {
				multiple: true,
				create: false,
				optional: true,
				sort: spOrder,
				display_items: 4
			})
			: null;

		var spFieldChildren = [];
		if (spDropdown) {
			spFieldChildren.push(spDropdown.render());
		} else {
			spFieldChildren.push(E('div', { 'class': 'cbi-value-description' },
				_('No standalone proxy nodes defined yet. Add one in the Standalone Outbounds section.')));
		}
		if (invalidSpRefs.length > 0) {
			var invalidSpLabels = invalidSpRefs.map(function(ref) {
				var out = outMap[ref];
				return out ? '%s (%s)'.format(out.tag || ref, out.type || '-') : ref;
			});
			spFieldChildren.push(E('div', { 'class': 'cbi-value-description' },
				_('Invalid or non-proxy standalone outbound reference(s) will be removed on save: %s').format(invalidSpLabels.join(', '))));
		}

		var selectedSpRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Selected Proxy Nodes')),
			E('div', { 'class': 'cbi-value-field' }, spFieldChildren)
		]);

		function syncSpPickerState() {
			selectedSpRow.style.display = (spModeSelect.value === 'selected') ? '' : 'none';
		}
		spModeSelect.addEventListener('change', syncSpPickerState);
		syncSpPickerState();

		function getSelectedStandaloneProxies() {
			var mode = spModeSelect.value;
			if (mode === 'all')
				return [ '*' ];
			if (mode !== 'selected' || !spDropdown)
				return [];
			var vals = spDropdown.getValue();
			return Array.isArray(vals) ? vals : (vals ? [ vals ] : []);
		}

		var pmap = getProfileMap();
		var initialNodeSets = Array.isArray(g.node_sets) ? g.node_sets : [];
		var isAllMode = initialNodeSets.indexOf('*') >= 0;

		var nodeSetMap = getNodeSetMap();
		var missingNodeSetIds = isAllMode ? [] : initialNodeSets.filter(function(ref) {
			return ref && ref !== '*' && !nodeSetMap[ref];
		});
		var initialSelectedIds = isAllMode ? [] : initialNodeSets.filter(function(ref) {
			return ref && ref !== '*' && Boolean(nodeSetMap[ref]);
		});
		var initialNsMode = isAllMode
			? 'all'
			: ((initialSelectedIds.length > 0 || missingNodeSetIds.length > 0) ? 'selected' : 'none');

		var allSetsLabel = (nodeCounts.totalSubNodes !== null)
			? _('All enabled (%d nodes)').format(nodeCounts.totalSubNodes)
			: _('All enabled');

		var nsModeSelect = E('select', { 'id': 'nimbus-grp-ns-mode', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'all', 'selected': initialNsMode === 'all' ? 'selected' : null }, allSetsLabel),
			E('option', { 'value': 'selected', 'selected': initialNsMode === 'selected' ? 'selected' : null }, _('Selected node sets')),
			E('option', { 'value': 'none', 'selected': initialNsMode === 'none' ? 'selected' : null }, _('Do not include'))
		]);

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

		var nodeSetDropdown = nodeSetOrder.length > 0
			? new ui.Dropdown(initialSelectedIds, nodeSetChoices, {
				multiple: true,
				create: false,
				optional: true,
				sort: nodeSetOrder,
				display_items: 4
			})
			: null;

		var missingRefsHint = missingNodeSetIds.length > 0
			? E('div', { 'class': 'cbi-value-description' },
				_('Missing node set reference(s) will be removed on save: %s').format(missingNodeSetIds.join(', ')))
			: null;

		var nodeSetsFieldChildren = [];
		if (nodeSetDropdown) {
			nodeSetsFieldChildren.push(nodeSetDropdown.render());
		} else {
			nodeSetsFieldChildren.push(E('div', { 'class': 'cbi-value-description' },
				_('No node sets defined yet. Add one in the Subscription Node Sets section.')));
		}
		if (missingRefsHint)
			nodeSetsFieldChildren.push(missingRefsHint);

		var selectedNodeSetsRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Selected Node Sets')),
			E('div', { 'class': 'cbi-value-field' }, nodeSetsFieldChildren)
		]);

		function syncNodeSetPickerState() {
			selectedNodeSetsRow.style.display = (nsModeSelect.value === 'selected') ? '' : 'none';
		}
		nsModeSelect.addEventListener('change', syncNodeSetPickerState);
		syncNodeSetPickerState();

		function getSelectedNodeSets() {
			var mode = nsModeSelect.value;
			if (mode === 'all')
				return [ '*' ];
			if (mode !== 'selected' || !nodeSetDropdown)
				return [];
			var vals = nodeSetDropdown.getValue();
			return Array.isArray(vals) ? vals : (vals ? [ vals ] : []);
		}

		var lastSnipTag = null;
		var lastSnipRemark = null;
		var jsonEditor = buildSnippetTextarea(
			g.config || {},
			snippets.GROUP_SNIPPETS,
			function(snip, ta) {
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
					explicitTextarea.value = resolveSnippetTags(snip.outbounds).join(', ');
				ta.value = snippets.prettyJson(resolveSnippetTags(snip.config || {}));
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
					outbounds: parseUniqueList(explicitTextarea.value),
					standalone_proxies: getSelectedStandaloneProxies(),
					node_sets: getSelectedNodeSets(),
					config: parsedCfg.value
				};
				if (isEdit)
					draft.outbound_groups[editIndex] = savedGroup;
				else
					draft.outbound_groups.push(savedGroup);
				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		if (initialError)
			errBox.show(initialError);

		ui.showModal(isEdit ? _('Edit Outbound Group: %s').format(g.tag || g.id) : _('Add Outbound Group'), [
			errBox.el,
			E('div', { 'class': 'cbi-section-node' }, [
				jsonEditor.quickFillRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-enabled' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-grp-enabled' }) ]))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-type' }, _('Type')),
					E('div', { 'class': 'cbi-value-field' }, typeSelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-tag' }, _('Tag')),
					E('div', { 'class': 'cbi-value-field' }, tagInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-remark' }, _('Remark')),
					E('div', { 'class': 'cbi-value-field' }, remarkInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-explicit' }, _('Explicit Outbounds')),
					E('div', { 'class': 'cbi-value-field' }, [
						explicitTextarea,
						E('br'),
						tagPicker,
						E('div', { 'class': 'cbi-value-description' }, _('Placed first in exact order (sub-groups, direct, or any pinned/custom outbound tag).'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-sp-mode' }, _('Standalone Outbounds')),
					E('div', { 'class': 'cbi-value-field' }, [
						spModeSelect,
						E('div', { 'class': 'cbi-value-description' },
							_('Dynamically include proxy nodes from Standalone Outbounds (excludes direct/block/dns; disabled entries are skipped).'))
					])
				]),
				selectedSpRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-ns-mode' }, _('Subscription Node Sets')),
					E('div', { 'class': 'cbi-value-field' }, [
						nsModeSelect,
						E('div', { 'class': 'cbi-value-description' },
							_('Dynamically include nodes from Subscription Node Sets (disabled sets are skipped).'))
					])
				]),
				selectedNodeSetsRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-config' }, _('Config JSON')),
					E('div', { 'class': 'cbi-value-field' }, jsonEditor.el)
				])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
				' ',
				saveBtn
			])
		], 'cbi-modal');
	}

	function openTypedItemModal(cfg) {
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
		var errBox = nimbusApi.createErrBox();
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
			? E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Format')),
				E('div', { 'class': 'cbi-value-field' }, [
					formatCombo.container,
					E('div', { 'class': 'cbi-value-description' }, _('Required for remote/local (binary or source); omitted for inline.'))
				])
			])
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
				ta.value = snippets.prettyJson(resolveSnippetTags(snip.config || {}));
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

				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		var formRows = [ jsonEditor.quickFillRow ];
		if (hasEnabled) {
			formRows.push(E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-item-enabled' }, _('Enabled')),
				E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-item-enabled' }) ]))
			]));
		}
		formRows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Type')),
			E('div', { 'class': 'cbi-value-field' }, typeHintEl ? [ typeCombo.container, typeHintEl ] : typeCombo.container)
		]));
		if (formatRow)
			formRows.push(formatRow);
		formRows.push(
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-item-tag' }, _('Tag')),
				E('div', { 'class': 'cbi-value-field' }, tagInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-item-remark' }, _('Remark')),
				E('div', { 'class': 'cbi-value-field' }, remarkInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-item-config' }, _('Config JSON')),
				E('div', { 'class': 'cbi-value-field' }, jsonEditor.el)
			])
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

	function openRuleItemModal(cfg) {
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

		var errBox = nimbusApi.createErrBox();
		function showModalError(msg) {
			errBox.show(msg);
			if (errBox.el && typeof errBox.el.scrollIntoView === 'function')
				errBox.el.scrollIntoView({ block: 'nearest' });
		}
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

		var targetRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, cfg.targetLabel),
			E('div', { 'class': 'cbi-value-field' }, targetCombo.container)
		]);

		function syncTargetVisibility() {
			targetRow.style.display = snippets.ruleActionNeedsTarget(scope, actionCombo.getValue()) ? '' : 'none';
		}
		actionCombo.onChange(syncTargetVisibility);
		syncTargetVisibility();

		var providerCache = {
			protocols: snippets.RULE_PROTOCOLS,
			query_types: snippets.DNS_QUERY_TYPES,
			lan_ips: getLanIpSuggestions()
		};

		function getSuggestionsForField(f, curVal) {
			if (f.provider === 'rule_sets')
				return getRuleSetSuggestions(curVal);
			if (f.provider === 'inbounds')
				return getInboundSuggestions(curVal);
			if (f.provider === 'clash_modes')
				return getClashModeSuggestions(curVal);
			if (f.provider === 'lan_macs')
				return getLanMacSuggestions(curVal);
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
		}, snippets.prettyJson(initialSplit.extra));

		var formatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': function() {
				var parsed = snippets.parseJsonObject(extraTextarea.value);
				if (!parsed.ok) {
					showModalError(parsed.error);
					return;
				}
				errBox.hide();
				extraTextarea.value = snippets.prettyJson(parsed.value);
			}
		}, _('Format JSON'));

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
				fieldCtrls[picked] = createConditionCtrl(f, defaultVal);
				activeKeys.push(picked);
				renderConditions();
				if (fieldCtrls[picked] && typeof fieldCtrls[picked].focus === 'function')
					fieldCtrls[picked].focus();
			}
		});

		var addCondRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-add-cond' }, _('Add Condition')),
			E('div', { 'class': 'cbi-value-field' }, addCondSelect)
		]);

		var conditionsNode = E('div', { 'class': 'cbi-section-node' });

		function removeConditionKey(key) {
			errBox.hide();
			var pos = activeKeys.indexOf(key);
			if (pos >= 0)
				activeKeys.splice(pos, 1);
			delete fieldCtrls[key];
			renderConditions();
		}

		function createConditionCtrl(f, initVal) {
			var removeBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-negative',
				'click': function() { removeConditionKey(f.key); }
			}, _('Remove'));

			var readFn;
			var focusFn;
			var fieldBody;
			var labelFor = null;
			var inputId = 'nimbus-rf-' + f.key;

			if (f.kind === 'dropdown') {
				var dd = snippets.createMultiDropdown(initVal || [], getSuggestionsForField(f, initVal), {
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
				var cb = snippets.createComboInput(initVal || '', getSuggestionsForField(f, initVal), f.placeholder);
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
						var tokens = parseUniqueList(textInput.value);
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
					readFn = function() { return { ok: true, value: parseUniqueList(textInput.value) }; };
				}
			}

			var fieldChildren = [ E('div', {}, fieldBody) ];
			var descr = f.description || '';
			if (f.key === 'rule_set' && draft.rule_sets.length === 0)
				descr = _('No rule sets defined yet. Add one in the Rule Sets tab.');
			if (descr)
				fieldChildren.push(E('div', { 'class': 'cbi-value-description' }, descr));

			return {
				read: readFn,
				focus: focusFn,
				row: E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': labelFor }, f.label),
					E('div', { 'class': 'cbi-value-field' }, fieldChildren)
				])
			};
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
						fieldCtrls[f.key] = createConditionCtrl(f, hasVal ? splitObj.values[f.key] : undefined);
						activeKeys.push(f.key);
					}
				});
			}
			extraTextarea.value = snippets.prettyJson(splitObj.extra);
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
				actionCombo.setValue(found.action || '');
				targetCombo.setValue(resolveSnippetTags(found[cfg.targetKey] || ''));
				syncTargetVisibility();
				if (!isEdit && (!remarkInput.value.trim() || remarkInput.value === lastSnipRemark)) {
					remarkInput.value = found.remark || '';
					lastSnipRemark = remarkInput.value;
				}
				var resolvedCfg = snippets.resolveRuleSetSnippetConfig(
					resolveSnippetTags(found.config || {}),
					getRuleSetTags()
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
					var parsedExtra = snippets.parseJsonObject(extraTextarea.value);
					if (!parsedExtra.ok) {
						showModalError(parsedExtra.error);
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
							showModalError(res.error);
							return;
						}
						values[key] = res.value;
					}
				}
				if (enabledCb.checked && !isLogical && activeKeys.indexOf('rule_set') >= 0 &&
					(!Array.isArray(values.rule_set) || values.rule_set.length === 0)) {
					showModalError(_('Select at least one rule set, or remove the Rule Sets condition.'));
					return;
				}
				var merged = snippets.mergeRuleConfig(values, extraObj, scope, isLogical);
				if (!merged.ok) {
					showModalError(merged.error);
					return;
				}
				var act = actionCombo.getValue();
				if (enabledCb.checked && (!act || [ 'route', 'bypass', 'reject', 'predefined', 'evaluate', 'respond' ].indexOf(act) >= 0) &&
					hasEmptyRuleCondition(merged.value)) {
					showModalError(_('Add at least one match condition for this action. Use Final routing for catch-all traffic.'));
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

				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		ui.showModal(isEdit ? cfg.editTitle : cfg.addTitle, [
			errBox.el,
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-snippet' }, _('Quick Fill')),
					E('div', { 'class': 'cbi-value-field' }, E('div', {}, E('div', { 'class': 'control-group' }, [
						snipSelect,
						applySnipBtn
					])))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-enabled' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rule-item-enabled' }) ]))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Action')),
					E('div', { 'class': 'cbi-value-field' }, actionCombo.container)
				]),
				targetRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-remark' }, _('Remark')),
					E('div', { 'class': 'cbi-value-field' }, remarkInput)
				])
			]),
			conditionsNode,
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
				' ',
				saveBtn
			])
		], 'cbi-modal');
	}

	function openExtraJsonModal(title, descr, currentObj, onApply) {
		var errBox = nimbusApi.createErrBox();
		var textarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '12',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, snippets.prettyJson(currentObj || {}));

		var formatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': function() {
				var parsed = snippets.parseJsonObject(textarea.value);
				if (!parsed.ok) {
					errBox.show(parsed.error);
					return;
				}
				errBox.hide();
				textarea.value = snippets.prettyJson(parsed.value);
			}
		}, _('Format JSON'));

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				errBox.hide();
				var parsed = snippets.parseJsonObject(textarea.value);
				if (!parsed.ok) {
					errBox.show(parsed.error);
					return;
				}
				onApply(parsed.value);
				markDirty();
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

	function renderOutboundsTab() {
		refreshNodeCountsIfNeeded(false);

		var pmap = getProfileMap();
		var nsMap = getNodeSetMap();
		var outMap = getOutboundMap();
		var subUrl = L.url('admin', 'services', 'nimbus', 'subscriptions');

		// Section A: Subscription Node Sets
		var nsCreateBar = E('div', { 'class': 'cbi-section-create' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-add',
				'click': function() { openNodeSetModal(null); }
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
						refreshNodeCountsIfNeeded(true);
						renderOutboundsTab();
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
							openNodeSetModal(idx, null, _('Please complete required fields before enabling.'));
							return;
						}
						ns.enabled = enCb.checked;
						markDirty();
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
						onClick: function() { openNodeSetNodesModal(ns); }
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

				var usedBy = getGroupsUsingNodeSet(ns.id, ns.enabled !== false);
				var usedByCell = renderUsedByCell(usedBy, function() {
					openNodeSetGroupsModal(ns, usedBy);
				});

				nsRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					renderOrderCell(draft.node_sets, idx),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Name & Subscription') }, nameCell),
					E('td', { 'class': 'td', 'data-title': _('Nodes') }, countCell),
					E('td', { 'class': 'td', 'data-title': _('Extraction Rules') }, rulesCell),
					E('td', { 'class': 'td', 'data-title': _('Used By Groups') }, usedByCell),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() { openNodeSetModal(idx); }
						}, _('Edit')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-neutral',
							'click': function() { openNodeSetModal(null, ns); }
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
								nimbusApi.confirmAction(_('Delete Node Set'), msg).then(function(yes) {
									if (!yes)
										return;
									draft.node_sets.splice(idx, 1);
									draft.outbound_groups.forEach(function(g) {
										if (Array.isArray(g.node_sets))
											g.node_sets = g.node_sets.filter(function(ref) { return ref !== ns.id; });
									});
									markDirty();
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
		var nsSection = E('div', { 'class': 'cbi-section cbi-tblsection' }, nsNodes);

		// Section B: Outbound Groups
		var grpCreateBar = E('div', { 'class': 'cbi-section-create' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-add',
				'click': function() { openGroupModal(null); }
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
							openGroupModal(idx, _('Please complete required fields before enabling.'));
							return;
						}
						g.enabled = enCb.checked;
						markDirty();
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
							if (!isStandaloneProxyType(out))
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
					renderOrderCell(draft.outbound_groups, idx),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, g.tag || '-')),
					E('td', { 'class': 'td', 'data-title': _('Type') }, g.type || '-'),
					E('td', { 'class': 'td', 'data-title': _('Members') }, memberCell),
					E('td', { 'class': 'td', 'data-title': _('Member Sources') }, summaryCell),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() { openGroupModal(idx); }
						}, _('Edit')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								confirmDeleteRow(_('Delete Group'), g.tag || g.id, function() {
									draft.outbound_groups.splice(idx, 1);
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		var grpSection = E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('Outbound Groups (selector / urltest)')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Combine subscription node sets and standalone outbounds into manual selection (selector) or auto-benchmark (urltest) policy groups.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ grpHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, grpRows)
			]),
			grpCreateBar
		]);

		// Section C: Standalone Outbounds
		function openManualOutboundModal(editIndex, seedItem, initialError) {
			openTypedItemModal({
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
						markDirty();
					}
				});

				var tagCell = [ E('code', {}, o.tag || '-') ];
				if (o.remark) {
					tagCell.push(E('br'));
					tagCell.push(E('small', {}, o.remark));
				}

				var outUsedBy = getGroupsUsingStandalone(o);
				var outUsedByCell = renderUsedByCell(outUsedBy, function() {
					openStandaloneGroupsModal(o, outUsedBy);
				});

				outRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					renderOrderCell(draft.outbounds, idx),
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
								nimbusApi.confirmAction(_('Delete Outbound'), msg).then(function(yes) {
									if (!yes)
										return;
									draft.outbounds.splice(idx, 1);
									if (o.id) {
										draft.outbound_groups.forEach(function(g) {
											if (Array.isArray(g.standalone_proxies))
												g.standalone_proxies = g.standalone_proxies.filter(function(ref) { return ref !== o.id; });
										});
									}
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		var outSection = E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('Standalone Outbounds')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Individual outbounds such as direct, custom proxy nodes, or upstream proxies that can be referenced by outbound groups or route rules.')),
			E('table', { 'class': 'table cbi-section-table' }, [
				E('thead', { 'class': 'thead cbi-section-thead' }, [ outHeadRow ]),
				E('tbody', { 'class': 'tbody cbi-section-tbody' }, outRows)
			]),
			outCreateBar
		]);

		dom.content(tabPanel, [ nsSection, grpSection, outSection ]);
	}

	function renderInboundsTab() {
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
					openTypedItemModal({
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
						markDirty();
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
								openTypedItemModal({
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
								confirmDeleteRow(_('Delete Inbound'), inb.tag || inb.id, function() {
									draft.inbounds.splice(idx, 1);
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		dom.content(tabPanel, [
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

	function renderDnsTab() {
		var dnsTags = getKnownDnsTags();
		var finalCombo = snippets.createComboInput(draft.dns.final || '', dnsTags, _('Select or enter DNS server tag'));
		finalCombo.onChange(function() {
			draft.dns.final = finalCombo.getValue();
			markDirty({ skipTabRender: true });
		});

		var strategySelect = E('select', {
			'id': 'nimbus-dns-strategy',
			'class': 'cbi-input-select',
			'change': function() {
				draft.dns.strategy = strategySelect.value;
				markDirty({ skipTabRender: true });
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
				openExtraJsonModal(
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
				E('div', { 'class': 'cbi-value-field' }, extraBtn)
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
					openTypedItemModal({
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
						markDirty();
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
								openTypedItemModal({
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
								confirmDeleteRow(_('Delete DNS Server'), srv.tag || srv.id, function() {
									draft.dns.servers.splice(idx, 1);
									markDirty();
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
					openRuleItemModal({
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
						targetSuggestions: getKnownDnsTags(),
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
						markDirty();
					}
				});

				drRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					renderOrderCell(draft.dns.rules, idx),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
					E('td', { 'class': 'td', 'data-title': _('Target Server') }, r.server ? E('code', {}, r.server) : '-'),
					E('td', { 'class': 'td', 'data-title': _('Match Summary') }, renderRuleMatchSummary(r)),
					E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() {
								openRuleItemModal({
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
									targetSuggestions: getKnownDnsTags(),
									snippets: snippets.DNS_RULE_SNIPPETS
								});
							}
						}, _('Edit')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								confirmDeleteRow(_('Delete DNS Rule'), r.remark || r.action || r.id, function() {
									draft.dns.rules.splice(idx, 1);
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		dom.content(tabPanel, [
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

	function renderRouteTab() {
		var outTags = getKnownOutboundTags();
		var dnsTags = getKnownDnsTags();

		var finalCombo = snippets.createComboInput(draft.route.final || '', outTags, _('Select or enter outbound tag'));
		finalCombo.onChange(function() {
			draft.route.final = finalCombo.getValue();
			markDirty({ skipTabRender: true });
		});

		var resolverCombo = snippets.createComboInput(draft.route.default_domain_resolver || '', dnsTags, _('Select or enter DNS server tag'));
		resolverCombo.onChange(function() {
			draft.route.default_domain_resolver = resolverCombo.getValue();
			markDirty({ skipTabRender: true });
		});

		var extraBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': function() {
				openExtraJsonModal(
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
				E('div', { 'class': 'cbi-value-field' }, extraBtn)
			])
		]);

		// Section A: Route Rules
		var rrCreateBar = E('div', { 'class': 'cbi-section-create' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-add',
				'click': function() {
					openRuleItemModal({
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
						targetSuggestions: getKnownOutboundTags(),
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
						markDirty();
					}
				});

				rrRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					renderOrderCell(draft.route.rules, idx),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
					E('td', { 'class': 'td', 'data-title': _('Target Outbound') }, r.outbound ? E('code', {}, r.outbound) : '-'),
					E('td', { 'class': 'td', 'data-title': _('Match Summary') }, renderRuleMatchSummary(r)),
					E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() {
								openRuleItemModal({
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
									targetSuggestions: getKnownOutboundTags(),
									snippets: snippets.ROUTE_RULE_SNIPPETS
								});
							}
						}, _('Edit')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								confirmDeleteRow(_('Delete Route Rule'), r.remark || r.action || r.id, function() {
									draft.route.rules.splice(idx, 1);
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		dom.content(tabPanel, [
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

	function renderRuleSetsTab() {
		var rsCreateBar = E('div', { 'class': 'cbi-section-create' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-add',
				'click': function() {
					openTypedItemModal({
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
				var usedBy = rs.tag ? getRulesUsingRuleSet(rs.tag) : [];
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
								openTypedItemModal({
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
										if (sim && sim.changed && hasEmptyRuleCondition(sim.config))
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
								nimbusApi.confirmAction(_('Delete Rule Set'), msg).then(function(yes) {
									if (!yes)
										return;
									draft.rule_sets.splice(idx, 1);
									if (removedTag) {
										[ draft.dns.rules, draft.route.rules ].forEach(function(list) {
											list.forEach(function(r) {
												var res = snippets.removeRuleSetRef(r.config, removedTag);
												if (res.changed) {
													r.config = res.config;
													if (hasEmptyRuleCondition(r.config))
														r.enabled = false;
												}
											});
										});
									}
									markDirty();
								});
							}
						}, _('Delete'))
					]))
				]));
			});
		}

		dom.content(tabPanel, [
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

	function renderOverrideTab() {
		var errBox = nimbusApi.createErrBox();
		if (overrideError)
			errBox.show(overrideError);

		var textarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '20',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, overrideText);

		function validateOverrideText() {
			overrideText = textarea.value;
			var res = snippets.parseJsonObject(overrideText);
			if (res.ok) {
				draft.override = res.value;
				overrideError = null;
				errBox.hide();
			} else {
				overrideError = res.error;
				errBox.show(res.error);
			}
		}

		textarea.addEventListener('input', function() {
			validateOverrideText();
			markDirty({ skipTabRender: true });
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
					overrideError = cur.error;
					errBox.show(cur.error);
					return;
				}
				errBox.hide();
				draft.override = mergeOverridePatch(cur.value, resolveSnippetTags(found.patch || {}));
				syncOverrideTextFromDraft();
				textarea.value = overrideText;
				markDirty({ skipTabRender: true });
			}
		}, _('Insert / Merge Snippet'));

		var formatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'click': function() {
				var cur = snippets.parseJsonObject(textarea.value);
				if (!cur.ok) {
					overrideError = cur.error;
					errBox.show(cur.error);
					return;
				}
				errBox.hide();
				draft.override = cur.value;
				syncOverrideTextFromDraft();
				textarea.value = overrideText;
			}
		}, _('Format JSON'));

		dom.content(tabPanel, [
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

	function renderActiveTab() {
		switch (activeTab) {
		case 'outbounds':
			renderOutboundsTab();
			break;
		case 'inbounds':
			renderInboundsTab();
			break;
		case 'dns':
			renderDnsTab();
			break;
		case 'route':
			renderRouteTab();
			break;
		case 'rule_sets':
			renderRuleSetsTab();
			break;
		case 'override':
			renderOverrideTab();
			break;
		default:
			renderOutboundsTab();
			break;
		}
	}

	renderHeader();
	renderTabMenu();
	renderActiveTab();

	if (typeof options.onController === 'function') {
		options.onController({
			isDirty: function() {
				return dirty;
			},
			isBusy: function() {
				return busy;
			},
			save: function(reload) {
				return saveComposer(reload === true);
			},
			reset: function() {
				return resetComposer();
			},
			destroy: function() {
				destroyed = true;
				setBeforeUnload(false);
			}
		});
	}

	return rootEl;
}

return baseclass.extend({
	renderWorkspace: renderWorkspace,
	showPreviewModal: showComposerPreviewModal
});
