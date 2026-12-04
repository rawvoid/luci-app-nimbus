'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.composer_snippets as snippets';

var DEFAULT_EXCLUDE_TYPES = [ 'selector', 'urltest', 'direct', 'block', 'dns' ];
var DEFAULT_STRIP_FIELDS = [ 'domain_resolver', 'routing_mark' ];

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

function normalizeDraft(raw) {
	var d = (raw && typeof raw === 'object' && !Array.isArray(raw))
		? snippets.deepClone(raw)
		: snippets.createBlankPreset();

	d.schema_version = 1;
	d.node_sets = Array.isArray(d.node_sets) ? d.node_sets : [];
	d.inbounds = Array.isArray(d.inbounds) ? d.inbounds : [];
	d.outbound_groups = Array.isArray(d.outbound_groups) ? d.outbound_groups : [];
	d.outbounds = Array.isArray(d.outbounds) ? d.outbounds : [];
	ensureUniqueItemIds(d.node_sets, 'ns', true);
	ensureUniqueItemIds(d.outbound_groups, 'grp', false);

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

function defaultNodeSetConfig(existing) {
	var s = (existing && typeof existing === 'object') ? existing : {};
	return {
		id: typeof s.id === 'string' && s.id.trim() ? s.id.trim() : snippets.makeId('ns'),
		enabled: s.enabled !== false,
		name: typeof s.name === 'string' ? s.name : '',
		profile_id: typeof s.profile_id === 'string' ? s.profile_id : '',
		tag_prefix: typeof s.tag_prefix === 'string' ? s.tag_prefix : '',
		include_regex: typeof s.include_regex === 'string' ? s.include_regex : '',
		exclude_regex: typeof s.exclude_regex === 'string' ? s.exclude_regex : '',
		exclude_types: Array.isArray(s.exclude_types) ? s.exclude_types.slice() : DEFAULT_EXCLUDE_TYPES.slice(),
		strip_fields: Array.isArray(s.strip_fields) ? s.strip_fields.slice() : DEFAULT_STRIP_FIELDS.slice(),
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
					if (idx >= 0)
						merged[idx] = snippets.deepClone(item);
					else
						merged.push(snippets.deepClone(item));
				} else {
					merged.push(snippets.deepClone(item));
				}
			});
			out[k] = merged;
		} else if (typeof pv === 'object' && !Array.isArray(pv)) {
			out[k] = mergeOverridePatch(tv, pv);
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

function showModalError(errBox, msg) {
	errBox.style.display = '';
	dom.content(errBox, E('div', { 'class': 'alert-message error' }, msg));
}

function hideModalError(errBox) {
	errBox.style.display = 'none';
	dom.content(errBox, '');
}

function buildSnippetTextarea(initialObj, snippetList, onApplySnippet, errBox, rows) {
	var textarea = E('textarea', {
		'class': 'cbi-input-textarea',
		'rows': String(rows || 10),
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, snippets.prettyJson(initialObj));

	var snipSelect = E('select', { 'class': 'cbi-input-select' }, [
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
				hideModalError(errBox);
			if (onApplySnippet)
				onApplySnippet(found, textarea);
		}
	}, _('Apply Snippet'));

	var formatBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button',
		'click': function() {
			var parsed = snippets.parseJsonObject(textarea.value);
			if (!parsed.ok) {
				if (errBox)
					showModalError(errBox, parsed.error);
				return;
			}
			if (errBox)
				hideModalError(errBox);
			textarea.value = snippets.prettyJson(parsed.value);
		}
	}, _('Format JSON'));

	var wrapper = [
		textarea,
		E('br'),
		E('div', { 'class': 'control-group' }, [
			snipSelect,
			applyBtn,
			formatBtn
		])
	];

	return {
		el: wrapper,
		textarea: textarea,
		parse: function() {
			return snippets.parseJsonObject(textarea.value);
		}
	};
}

function showComposerPreviewModal(title, previewArgs) {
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
		'click': function() {
			var text = (previewTab === 'composed') ? composedText : effectiveText;
			nimbusApi.copyToClipboard(text).then(function() {
				nimbusApi.notifySuccess(_('JSON copied to clipboard.'));
			}, function() {
				nimbusApi.notifyError(_('Failed to copy to clipboard.'));
			});
		}
	}, _('Copy JSON'));

	ui.showModal(title || _('Preview & Check'), [
		bodyBox,
		E('div', { 'class': 'right' }, [
			copyBtn,
			' ',
			E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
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
			statusBadge = res.check_ok
				? E('span', { 'class': 'label' }, _('sing-box check: Passed'))
				: E('span', { 'class': 'label warning' }, _('sing-box check: Failed'));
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
			E('p', {}, [
				statusBadge,
				' ',
				summaryLine
			])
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
					return E('li', {}, w);
				}))
			]));
		}

		blocks.push(E('ul', { 'class': 'cbi-tabmenu' }, [ effLi, compLi ]));
		blocks.push(E('p', {}, previewTextarea));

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

	var savedExists = Boolean(initComp.exists);
	var savedMtime = initComp.mtime || null;
	var dirty = false;
	var busy = false;
	var destroyed = false;
	var unloadAttached = false;
	var activeTab = 'outbounds';

	var overrideText = snippets.prettyJson(draft.override);
	var overrideError = null;

	var nameInput = E('input', {
		'type': 'text',
		'class': 'cbi-input-text',
		'value': composerName,
		'placeholder': _('e.g. Main Router')
	});
	var filenameCode = E('code', {}, composerFilename || '-');
	var headerMetaEl = E('div', { 'class': 'cbi-section-node' }, [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Configuration Name')),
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
	var headerDescrEl = E('div', { 'class': 'cbi-section-descr' });
	var headerActionsEl = E('div', { 'class': 'cbi-section-create' });

	var headerBox = E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, _('Composer')),
		headerMetaEl,
		headerDescrEl,
		headerActionsEl
	]);
	var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
	var tabPanel = E('div', { 'class': 'cbi-section' });
	var rootEl = E('div', { 'class': 'cbi-map nimbus-composer-workspace' }, [
		headerBox,
		E('div', {}, [
			tabMenu,
			tabPanel
		])
	]);

	nameInput.addEventListener('input', function() {
		composerName = nameInput.value;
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

	function getKnownOutboundTags(excludeTag) {
		var tags = [];
		var seen = {};
		function add(t) {
			if (t && t !== excludeTag && !seen[t]) {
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

	function getGroupsUsingNodeSet(nodeSetId, isSetEnabled) {
		var attached = [];
		draft.outbound_groups.forEach(function(g) {
			var refs = Array.isArray(g.node_sets) ? g.node_sets : [];
			var hasWildcard = isSetEnabled && refs.indexOf('*') >= 0;
			var hasDirect = refs.indexOf(nodeSetId) >= 0;
			if (hasDirect || hasWildcard) {
				attached.push({
					tag: g.tag || g.id,
					enabled: isSetEnabled && g.enabled !== false,
					viaWildcard: hasWildcard && !hasDirect
				});
			}
		});
		return attached;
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
		if (overrideError) {
			nimbusApi.notifyError(_('Override JSON contains syntax errors: %s').format(overrideError));
			switchTab('override');
			return false;
		}
		var prettyStr = JSON.stringify(draft, null, 2) + '\n';
		if (nimbusApi.utf8ByteLength(prettyStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			nimbusApi.notifyError(_('Composer configuration exceeds the 256 KiB inline transfer limit.'));
			return false;
		}
		return JSON.stringify(draft);
	}

	var nodeCounts = {
		key: '',
		loading: false,
		error: null,
		perSet: {},
		perGroup: {}
	};
	var countsReqSeq = 0;

	function buildNodesProbePayload(srcDraft) {
		var d = srcDraft || draft;
		return {
			schema_version: 1,
			node_sets: d.node_sets,
			outbound_groups: d.outbound_groups,
			outbounds: d.outbounds
		};
	}

	function getNodeCountKey() {
		return JSON.stringify({
			ns: draft.node_sets,
			grp: draft.outbound_groups.map(function(g) {
				return [ g.id, g.enabled !== false, g.type, g.tag, g.outbounds, g.node_sets ];
			}),
			out: draft.outbounds.map(function(o) {
				return [ o.enabled !== false, o.type, o.tag ];
			}),
			prof: profiles.map(function(p) {
				return [ p.id, Boolean(p.exists), p.filename || '', p.mtime || 0, p.size_bytes || 0 ];
			})
		});
	}

	function computeStaticGroupCounts() {
		var perGroup = {};
		draft.outbound_groups.forEach(function(g) {
			var seen = {};
			var cnt = 0;
			(Array.isArray(g.outbounds) ? g.outbounds : []).forEach(function(tag) {
				var t = String(tag || '').trim();
				if (t && !seen[t]) {
					seen[t] = true;
					cnt++;
				}
			});
			perGroup[g.id] = { static: cnt, nodes: 0, total: cnt };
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
			nodeCounts.perSet = {};
			nodeCounts.perGroup = computeStaticGroupCounts();
			return;
		}

		var jsonStr = JSON.stringify(buildNodesProbePayload(draft));
		if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
			countsReqSeq++;
			nodeCounts.loading = false;
			nodeCounts.error = _('Composer draft exceeds the 256 KiB inline transfer limit.');
			nodeCounts.perSet = {};
			nodeCounts.perGroup = {};
			return;
		}

		var seq = ++countsReqSeq;
		nodeCounts.loading = true;
		nodeCounts.error = null;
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
				nodeCounts.perSet = (res.per_set_counts && typeof res.per_set_counts === 'object') ? res.per_set_counts : {};
				nodeCounts.perGroup = (res.per_group_counts && typeof res.per_group_counts === 'object') ? res.per_group_counts : {};
			} else {
				nodeCounts.key = '';
				nodeCounts.error = nimbusApi.formatError(res);
				nodeCounts.perSet = {};
				nodeCounts.perGroup = {};
			}
			if (activeTab === 'outbounds')
				renderOutboundsTab();
		}).catch(function(err) {
			if (destroyed || seq !== countsReqSeq)
				return;
			nodeCounts.loading = false;
			nodeCounts.key = '';
			nodeCounts.error = nimbusApi.formatError(err);
			nodeCounts.perSet = {};
			nodeCounts.perGroup = {};
			if (activeTab === 'outbounds')
				renderOutboundsTab();
		});
	}

	function saveComposer(reload, saveOpts) {
		if (busy)
			return Promise.resolve(false);
		var trimmedName = String(composerName || '').trim();
		if (!trimmedName) {
			nimbusApi.notifyError(_('Configuration name cannot be empty.'));
			return Promise.resolve(false);
		}
		var jsonStr = validateBeforeComposerSend();
		if (!jsonStr)
			return Promise.resolve(false);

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
			if (!res || res.ok === false) {
				nimbusApi.notifyError(res);
				if (res && Array.isArray(res.warnings) && res.warnings.length > 0) {
					ui.addNotification(null, E('ul', {}, res.warnings.map(function(w) {
						return E('li', {}, w);
					})), 'warning');
				}
				renderHeader();
				return false;
			}

			composerName = res.name || trimmedName;
			nameInput.value = composerName;
			draft = parseComposerFromPayload(res);
			nodeCounts.key = '';
			syncOverrideTextFromDraft();
			dirty = false;
			savedExists = true;
			savedMtime = res.mtime || Math.floor(Date.now() / 1000);
			setBeforeUnload(false);

			if (!saveOpts || !saveOpts.silentSuccess) {
				if (reload && res.reloaded && res.state === 'waiting')
					ui.addNotification(null, E('p', _('Composer "%s" saved and validated. Waiting for OpenWrt upstream DNS; service will start automatically once available.').format(composerName)), 'warning');
				else if (reload && res.reloaded)
					nimbusApi.notifySuccess(_('Composer "%s" saved, validated, and applied.').format(composerName));
				else if (reload && !isActive)
					nimbusApi.notifySuccess(_('Composer "%s" saved and validated. Select it as Active Configuration in Settings to apply.').format(composerName));
				else if (res.reload_required)
					nimbusApi.notifySuccess(_('Composer "%s" saved and validated. Reload service to apply changes.').format(composerName));
				else if (res.checked)
					nimbusApi.notifySuccess(_('Composer "%s" saved and validated with sing-box.').format(composerName));
				else
					nimbusApi.notifySuccess(_('Composer "%s" saved.').format(composerName));
			}

			if (Array.isArray(res.warnings) && res.warnings.length > 0) {
				ui.addNotification(null, E('div', {}, [
					E('strong', {}, _('Composer Warnings:')),
					E('ul', {}, res.warnings.map(function(w) {
						return E('li', {}, w);
					}))
				]), 'warning');
			}

			renderHeader();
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
			composerName = res.name || composerId;
			composerFilename = res.filename || composerFilename;
			isActive = Boolean(res.active);
			nameInput.value = composerName;
			dom.content(filenameCode, composerFilename || '-');
			draft = parseComposerFromPayload(res);
			if (Array.isArray(res.profiles))
				profiles = res.profiles.slice();
			if (res.auto_inbounds)
				autoInbounds = res.auto_inbounds;
			if (res.upstream_dns !== undefined)
				upstreamDns = res.upstream_dns || null;
			savedExists = Boolean(res.exists);
			savedMtime = res.mtime || null;
			nodeCounts.key = '';
			syncOverrideTextFromDraft();
			dirty = false;
			setBeforeUnload(false);
			nimbusApi.notifySuccess(_('Unsaved changes discarded.'));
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
		var errBox = E('div', { 'style': 'display:none;' });
		var confirmBox = E('div', { 'style': 'display:none;' });
		var pendingReplaceFn = null;

		var profileSelect = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '' }, _('-- Select Profile --'))
		].concat(profiles.map(function(p) {
			var label = p.name ? '%s (%s)'.format(p.name, p.filename) : p.id;
			return E('option', { 'value': p.id }, label);
		})));

		var rawTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '8',
			'spellcheck': 'false',
			'placeholder': _('Paste full sing-box JSON object here...'),
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		});

		function applyNewDraft(newDraft, warnings) {
			draft = normalizeDraft(newDraft);
			syncOverrideTextFromDraft();
			markDirty();
			ui.hideModal();
			nimbusApi.notifySuccess(_('Composer draft replaced. Click "Save" or "Save & Apply" to persist changes.'));
			if (Array.isArray(warnings) && warnings.length > 0) {
				ui.addNotification(null, E('div', {}, [
					E('strong', {}, _('Import Warnings:')),
					E('ul', {}, warnings.map(function(w) {
						return E('li', {}, w);
					}))
				]), 'warning');
			}
		}

		function requestReplace(actionLabel, executor) {
			hideModalError(errBox);
			if (!dirty) {
				executor();
				return;
			}
			pendingReplaceFn = executor;
			confirmBox.style.display = '';
			dom.content(confirmBox, E('div', { 'class': 'alert-message warning' }, [
				E('p', {},
					_('You have unsaved changes. Confirm "%s" to overwrite the current draft?').format(actionLabel)),
				E('div', { 'class': 'cbi-section-create' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-negative',
						'click': function() {
							confirmBox.style.display = 'none';
							var fn = pendingReplaceFn;
							pendingReplaceFn = null;
							if (fn)
								fn();
						}
					}, _('Overwrite Draft')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'click': function() {
							confirmBox.style.display = 'none';
							pendingReplaceFn = null;
						}
					}, _('Cancel'))
				])
			]));
		}

		var importProfBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'disabled': profiles.length === 0 ? 'disabled' : null,
			'click': function() {
				var pid = profileSelect.value;
				if (!pid) {
					showModalError(errBox, _('Please select a profile to import.'));
					return;
				}
				requestReplace(_('Import Profile'), function() {
					importProfBtn.disabled = true;
					nimbusApi.composerImport({
						source: 'profile',
						profile_id: pid
					}).then(function(res) {
						importProfBtn.disabled = false;
						if (!res || res.ok === false) {
							showModalError(errBox, nimbusApi.formatError(res));
							return;
						}
						applyNewDraft(parseComposerFromPayload(res), res.warnings);
					}).catch(function(err) {
						importProfBtn.disabled = false;
						showModalError(errBox, nimbusApi.formatError(err));
					});
				});
			}
		}, _('Import Profile'));

		var importJsonBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': function() {
				var raw = rawTextarea.value;
				if (!raw.trim()) {
					showModalError(errBox, _('Please paste a sing-box JSON configuration.'));
					return;
				}
				if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
					showModalError(errBox, _('Content exceeds the 256 KiB inline transfer limit.'));
					return;
				}
				var parsed = snippets.parseJsonObject(raw);
				if (!parsed.ok) {
					showModalError(errBox, parsed.error);
					return;
				}
				requestReplace(_('Import Raw JSON'), function() {
					importJsonBtn.disabled = true;
					nimbusApi.composerImport({
						source: 'json',
						content: raw
					}).then(function(res) {
						importJsonBtn.disabled = false;
						if (!res || res.ok === false) {
							showModalError(errBox, nimbusApi.formatError(res));
							return;
						}
						applyNewDraft(parseComposerFromPayload(res), res.warnings);
					}).catch(function(err) {
						importJsonBtn.disabled = false;
						showModalError(errBox, nimbusApi.formatError(err));
					});
				});
			}
		}, _('Import JSON'));

		ui.showModal(_('Presets & Import'), [
			errBox,
			confirmBox,
			dirty ? E('div', { 'class': 'alert-message warning' },
				_('Unsaved draft changes are present. Applying a preset or importing will replace the current draft.')) : '',
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Starter Presets')),
				E('div', { 'class': 'cbi-section-descr' },
					_('Load a clean sing-box composer blueprint.')),
				E('div', { 'class': 'cbi-section-create' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-apply',
						'click': function() {
							requestReplace(_('Standard Router Split'), function() {
								applyNewDraft(snippets.createStandardPreset(), []);
							});
						}
					}, _('Standard Router Split')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'click': function() {
							requestReplace(_('Blank Canvas'), function() {
								applyNewDraft(snippets.createBlankPreset(), []);
							});
						}
					}, _('Blank Canvas'))
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Import from Existing Profile')),
				E('div', { 'class': 'control-group' }, [
					profileSelect,
					importProfBtn
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Import from Raw sing-box JSON')),
				E('p', {}, rawTextarea),
				E('div', { 'class': 'cbi-section-create' }, [ importJsonBtn ])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
			])
		], 'cbi-modal');
	}

	function renderHeader() {
		var stats = computeStats();
		var statusBadge;
		if (dirty)
			statusBadge = E('span', { 'class': 'label notice' }, _('Unsaved Changes'));
		else if (!savedExists)
			statusBadge = E('em', {}, _('Not Saved Yet'));
		else
			statusBadge = E('span', { 'class': 'label' }, _('Synced'));

		var statsText = _('%d node sets · %d groups · %d standalone outbounds · %d rules').format(
			stats.nodeSets,
			stats.groups,
			stats.manualOutbounds,
			stats.rules
		);

		var metaItems = [];
		if (isActive)
			metaItems.push(E('span', { 'class': 'label' }, _('Active')), ' ');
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
				'class': 'btn cbi-button cbi-button-action',
				'disabled': busy ? 'disabled' : null,
				'click': function() { options.onBack(); }
			}, _('Back to Config List')));
		}
		actionBtns.push(
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'disabled': busy ? 'disabled' : null,
				'click': openPresetsImportModal
			}, _('Presets / Import')),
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
					return E('li', {}, w);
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
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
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

	function openNodeSetModal(editIndex, seedItem) {
		var isEdit = (editIndex != null && editIndex >= 0);
		var base = isEdit
			? defaultNodeSetConfig(draft.node_sets[editIndex])
			: defaultNodeSetConfig(seedItem ? Object.assign({}, seedItem, {
				id: makeUniqueNodeSetId(),
				name: seedItem.name ? _('%s (Copy)').format(seedItem.name) : ''
			}) : {
				id: makeUniqueNodeSetId(),
				enabled: true
			});

		var errBox = E('div', { 'style': 'display:none;' });
		var testResultBox = E('div', {});
		var pmap = getProfileMap();
		var lastAutoName = '';

		var enabledCb = E('input', { 'id': 'nimbus-ns-enabled', 'type': 'checkbox', 'checked': base.enabled ? 'checked' : null });
		var nsNameInput = E('input', {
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
			'type': 'text',
			'class': 'cbi-input-text',
			'value': base.include_regex,
			'placeholder': _('Optional include regex (e.g. HK|SG|JP)')
		});
		var excInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': base.exclude_regex,
			'placeholder': _('Optional exclude regex (e.g. Traffic|Expire)')
		});
		var prefixInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': base.tag_prefix,
			'placeholder': _('Optional prefix added to extracted tags')
		});
		var excTypesInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': base.exclude_types.join(', '),
			'placeholder': DEFAULT_EXCLUDE_TYPES.join(', ')
		});
		var stripInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': base.strip_fields.join(', '),
			'placeholder': DEFAULT_STRIP_FIELDS.join(', ')
		});
		var nodeOvTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '5',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, snippets.prettyJson(base.node_override));

		var hasCustomAdvanced = !sameStringList(base.exclude_types, DEFAULT_EXCLUDE_TYPES) ||
			!sameStringList(base.strip_fields, DEFAULT_STRIP_FIELDS) ||
			Object.keys(base.node_override || {}).length > 0;

		function readNodeSetForm(forTest) {
			var ov = snippets.parseJsonObject(nodeOvTextarea.value);
			if (!ov.ok)
				return { ok: false, error: ov.error };
			var nameVal = nsNameInput.value.trim();
			var pidVal = profileSelect.value.trim();
			if (forTest) {
				if (!pidVal)
					return { ok: false, error: _('Please select a subscription first.') };
			} else if (enabledCb.checked) {
				if (!nameVal)
					return { ok: false, error: _('Node set name is required when enabled.') };
				if (!pidVal)
					return { ok: false, error: _('Subscription is required when enabled.') };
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

		var testBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': function() {
				hideModalError(errBox);
				var formRes = readNodeSetForm(true);
				if (!formRes.ok) {
					showModalError(errBox, formRes.error);
					return;
				}
				var tempDraft = snippets.deepClone(buildNodesProbePayload(draft));
				if (isEdit)
					tempDraft.node_sets[editIndex] = formRes.nodeSet;
				else
					tempDraft.node_sets.push(formRes.nodeSet);

				var jsonStr = JSON.stringify(tempDraft);
				if (nimbusApi.utf8ByteLength(jsonStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
					showModalError(errBox, _('Composer draft exceeds the 256 KiB inline transfer limit.'));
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
					showModalError(errBox, nimbusApi.formatError(err));
				});
			}
		}, _('Test Extract'));

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				hideModalError(errBox);
				var formRes = readNodeSetForm(false);
				if (!formRes.ok) {
					showModalError(errBox, formRes.error);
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

		var advancedDetails = E('details', {
			'open': hasCustomAdvanced ? 'open' : null
		}, [
			E('summary', {}, E('strong', {}, _('Advanced Extraction Options'))),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Exclude Types (CSV)')),
					E('div', { 'class': 'cbi-value-field' }, excTypesInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Strip Fields (CSV)')),
					E('div', { 'class': 'cbi-value-field' }, stripInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Node Override (JSON)')),
					E('div', { 'class': 'cbi-value-field' }, [
						nodeOvTextarea,
						E('br'),
						E('div', { 'class': 'control-group' }, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button',
								'click': function() {
									var res = snippets.parseJsonObject(nodeOvTextarea.value);
									if (!res.ok) {
										showModalError(errBox, res.error);
										return;
									}
									hideModalError(errBox);
									nodeOvTextarea.value = snippets.prettyJson(res.value);
								}
							}, _('Format JSON'))
						]),
						E('div', { 'class': 'cbi-value-description' }, _('RFC 7396 Merge Patch applied to every extracted node (null deletes a field).'))
					])
				])
			])
		]);

		ui.showModal(
			isEdit ? _('Edit Node Set: %s').format(base.name || base.id) : _('Add Node Set'),
			[
				errBox,
				E('div', { 'class': 'cbi-section-node' }, [
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-ns-enabled' }, _('Enabled')),
						E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-ns-enabled' }) ]))
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, _('Name')),
						E('div', { 'class': 'cbi-value-field' }, nsNameInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, _('Source Subscription')),
						E('div', { 'class': 'cbi-value-field' }, profileSelect)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, _('Include Regex')),
						E('div', { 'class': 'cbi-value-field' }, [
							incInput,
							E('div', { 'class': 'cbi-value-description' }, _('POSIX ERE (case-insensitive) matched against original node tag.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, _('Exclude Regex')),
						E('div', { 'class': 'cbi-value-field' }, excInput)
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, _('Tag Prefix')),
						E('div', { 'class': 'cbi-value-field' }, prefixInput)
					])
				]),
				advancedDetails,
				testResultBox,
				E('div', { 'class': 'button-row' }, [
					testBtn,
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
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

	function confirmDeleteRow(title, label, onConfirmed) {
		nimbusApi.confirmAction(
			title,
			_('Remove "%s" from the Composer draft?').format(label)
		).then(function(yes) {
			if (yes)
				onConfirmed();
		});
	}

	function openGroupModal(editIndex) {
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
				node_sets: [ '*' ],
				config: {}
			};

		var errBox = E('div', { 'style': 'display:none;' });
		var enabledCb = E('input', { 'id': 'nimbus-grp-enabled', 'type': 'checkbox', 'checked': g.enabled !== false ? 'checked' : null });
		var curType = (g.type === 'urltest') ? 'urltest' : 'selector';
		var typeSelect = E('select', { 'class': 'cbi-input-select' }, snippets.GROUP_TYPES.map(function(t) {
			return E('option', { 'value': t, 'selected': curType === t ? 'selected' : null }, t);
		}));
		var tagInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': g.tag || '',
			'placeholder': _('Enter unique group tag')
		});
		var remarkInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': g.remark || '',
			'placeholder': _('Optional remark')
		});

		var staticTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '2',
			'spellcheck': 'false',
			'placeholder': _('Comma or newline separated outbound tags'),
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, (Array.isArray(g.outbounds) ? g.outbounds : []).join(', '));

		var tagPicker = E('select', {
			'class': 'cbi-input-select',
			'change': function() {
				var picked = tagPicker.value;
				if (!picked)
					return;
				var cur = parseUniqueList(staticTextarea.value);
				if (cur.indexOf(picked) < 0) {
					cur.push(picked);
					staticTextarea.value = cur.join(', ');
				}
				tagPicker.value = '';
			}
		}, [
			E('option', { 'value': '' }, _('+ Pick Existing Tag'))
		].concat(getKnownOutboundTags(g.tag).map(function(t) {
			return E('option', { 'value': t }, t);
		})));

		var pmap = getProfileMap();
		var initialNodeSets = Array.isArray(g.node_sets) ? g.node_sets : [];
		var isAllMode = initialNodeSets.indexOf('*') >= 0;

		var allSetsCb = E('input', {
			'id': 'nimbus-grp-all-sets',
			'type': 'checkbox',
			'checked': isAllMode ? 'checked' : null
		});

		var nodeSetMap = getNodeSetMap();
		var missingNodeSetIds = isAllMode ? [] : initialNodeSets.filter(function(ref) {
			return ref && ref !== '*' && !nodeSetMap[ref];
		});
		var initialSelectedIds = isAllMode ? [] : initialNodeSets.filter(function(ref) {
			return ref && ref !== '*' && Boolean(nodeSetMap[ref]);
		});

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

		var nodeSetsRow = E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Node Sets')),
			E('div', { 'class': 'cbi-value-field' }, nodeSetsFieldChildren)
		]);

		function syncNodeSetPickerState() {
			nodeSetsRow.style.display = allSetsCb.checked ? 'none' : '';
		}
		allSetsCb.addEventListener('change', syncNodeSetPickerState);
		syncNodeSetPickerState();

		function getSelectedNodeSets() {
			if (allSetsCb.checked)
				return [ '*' ];
			if (!nodeSetDropdown)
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
					staticTextarea.value = resolveSnippetTags(snip.outbounds).join(', ');
				ta.value = snippets.prettyJson(resolveSnippetTags(snip.config || {}));
			},
			errBox,
			8
		);

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				hideModalError(errBox);
				var parsedCfg = jsonEditor.parse();
				if (!parsedCfg.ok) {
					showModalError(errBox, parsedCfg.error);
					return;
				}
				var gtype = typeSelect.value;
				var gtag = tagInput.value.trim();
				if (enabledCb.checked) {
					if (!gtype) {
						showModalError(errBox, _('Group type is required when enabled.'));
						return;
					}
					if (!gtag) {
						showModalError(errBox, _('Group tag is required when enabled.'));
						return;
					}
				}
				var savedGroup = {
					id: g.id || snippets.makeId('grp'),
					enabled: enabledCb.checked,
					type: gtype,
					tag: gtag,
					remark: remarkInput.value.trim(),
					outbounds: parseUniqueList(staticTextarea.value),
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

		var allSetsFieldChildren = [
			E('div', { 'class': 'cbi-checkbox' }, [ allSetsCb, E('label', { 'for': 'nimbus-grp-all-sets' }) ])
		];
		if (nodeSetOrder.length === 0) {
			allSetsFieldChildren.push(E('div', { 'class': 'cbi-value-description' },
				_('No node sets defined yet. Add one in the Subscription Node Sets section.')));
		}

		ui.showModal(isEdit ? _('Edit Outbound Group: %s').format(g.tag || g.id) : _('Add Outbound Group'), [
			errBox,
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-enabled' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-grp-enabled' }) ]))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Type')),
					E('div', { 'class': 'cbi-value-field' }, typeSelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Tag')),
					E('div', { 'class': 'cbi-value-field' }, tagInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Remark')),
					E('div', { 'class': 'cbi-value-field' }, remarkInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Static Outbounds')),
					E('div', { 'class': 'cbi-value-field' }, [
						staticTextarea,
						E('br'),
						tagPicker,
						E('div', { 'class': 'cbi-value-description' }, _('Included before matched subscription nodes.'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-grp-all-sets' }, _('Include all enabled node sets (*)')),
					E('div', { 'class': 'cbi-value-field' }, allSetsFieldChildren)
				]),
				nodeSetsRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Config JSON')),
					E('div', { 'class': 'cbi-value-field' }, jsonEditor.el)
				])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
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

		var errBox = E('div', { 'style': 'display:none;' });
		var enabledCb = E('input', { 'id': 'nimbus-item-enabled', 'type': 'checkbox', 'checked': item.enabled !== false ? 'checked' : null });
		var typeCombo = snippets.createComboInput(item.type || '', cfg.typeSuggestions, null);
		var formatCombo = cfg.showFormat
			? snippets.createComboInput(item.format || '', cfg.formatSuggestions, null)
			: null;
		var tagInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': item.tag || '',
			'placeholder': cfg.tagPlaceholder || ''
		});
		var remarkInput = E('input', {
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
			10
		);

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				hideModalError(errBox);
				var parsedCfg = jsonEditor.parse();
				if (!parsedCfg.ok) {
					showModalError(errBox, parsedCfg.error);
					return;
				}
				var itype = typeCombo.getValue();
				var itag = tagInput.value.trim();
				if (enabledCb.checked) {
					if (!itype) {
						showModalError(errBox, _('Type is required when enabled.'));
						return;
					}
					if (!itag) {
						showModalError(errBox, _('Tag is required when enabled.'));
						return;
					}
				}
				var saved = {
					id: item.id || snippets.makeId(cfg.idPrefix),
					enabled: enabledCb.checked,
					type: itype,
					tag: itag,
					remark: remarkInput.value.trim(),
					config: parsedCfg.value
				};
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

		var formRows = [
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-item-enabled' }, _('Enabled')),
				E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-item-enabled' }) ]))
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Type')),
				E('div', { 'class': 'cbi-value-field' }, typeHintEl ? [ typeCombo.container, typeHintEl ] : typeCombo.container)
			])
		];
		if (formatRow)
			formRows.push(formatRow);
		formRows.push(
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Tag')),
				E('div', { 'class': 'cbi-value-field' }, tagInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Remark')),
				E('div', { 'class': 'cbi-value-field' }, remarkInput)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Config JSON')),
				E('div', { 'class': 'cbi-value-field' }, jsonEditor.el)
			])
		);

		ui.showModal(isEdit ? cfg.editTitle.format(item.tag || item.id) : cfg.addTitle, [
			errBox,
			E('div', { 'class': 'cbi-section-node' }, formRows),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
				' ',
				saveBtn
			])
		], 'cbi-modal');
	}

	function openRuleItemModal(cfg) {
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

		var errBox = E('div', { 'style': 'display:none;' });
		var enabledCb = E('input', { 'id': 'nimbus-rule-item-enabled', 'type': 'checkbox', 'checked': rule.enabled !== false ? 'checked' : null });
		var actionCombo = snippets.createComboInput(rule.action || '', cfg.actionSuggestions, null);
		var targetCombo = snippets.createComboInput(rule[cfg.targetKey] || '', cfg.targetSuggestions, cfg.targetPlaceholder || '');
		var remarkInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': rule.remark || '',
			'placeholder': _('Optional remark')
		});

		var lastSnipRemark = null;
		var jsonEditor = buildSnippetTextarea(
			rule.config || {},
			cfg.snippets,
			function(snip, ta) {
				actionCombo.setValue(snip.action || '');
				targetCombo.setValue(resolveSnippetTags(snip[cfg.targetKey] || ''));
				if (!isEdit && (!remarkInput.value.trim() || remarkInput.value === lastSnipRemark)) {
					remarkInput.value = snip.remark || '';
					lastSnipRemark = remarkInput.value;
				}
				ta.value = snippets.prettyJson(resolveSnippetTags(snip.config || {}));
			},
			errBox,
			10
		);

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				hideModalError(errBox);
				var parsedCfg = jsonEditor.parse();
				if (!parsedCfg.ok) {
					showModalError(errBox, parsedCfg.error);
					return;
				}
				var saved = {
					id: rule.id || snippets.makeId(cfg.idPrefix),
					enabled: enabledCb.checked,
					remark: remarkInput.value.trim(),
					action: actionCombo.getValue(),
					config: parsedCfg.value
				};
				saved[cfg.targetKey] = targetCombo.getValue();

				if (isEdit)
					cfg.list[cfg.editIndex] = saved;
				else
					cfg.list.push(saved);

				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		ui.showModal(isEdit ? cfg.editTitle : cfg.addTitle, [
			errBox,
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-rule-item-enabled' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-rule-item-enabled' }) ]))
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Action')),
					E('div', { 'class': 'cbi-value-field' }, actionCombo.container)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, cfg.targetLabel),
					E('div', { 'class': 'cbi-value-field' }, targetCombo.container)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Remark')),
					E('div', { 'class': 'cbi-value-field' }, remarkInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Match Config JSON')),
					E('div', { 'class': 'cbi-value-field' }, jsonEditor.el)
				])
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
				' ',
				saveBtn
			])
		], 'cbi-modal');
	}

	function openExtraJsonModal(title, descr, currentObj, onApply) {
		var errBox = E('div', { 'style': 'display:none;' });
		var textarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '12',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, snippets.prettyJson(currentObj || {}));

		var formatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button',
			'click': function() {
				var parsed = snippets.parseJsonObject(textarea.value);
				if (!parsed.ok) {
					showModalError(errBox, parsed.error);
					return;
				}
				hideModalError(errBox);
				textarea.value = snippets.prettyJson(parsed.value);
			}
		}, _('Format JSON'));

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() {
				hideModalError(errBox);
				var parsed = snippets.parseJsonObject(textarea.value);
				if (!parsed.ok) {
					showModalError(errBox, parsed.error);
					return;
				}
				onApply(parsed.value);
				markDirty();
				ui.hideModal();
			}
		}, _('Save'));

		ui.showModal(title, [
			errBox,
			E('div', { 'class': 'cbi-section-descr' }, descr),
			textarea,
			E('div', { 'class': 'button-row' }, [
				formatBtn,
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
				saveBtn
			])
		], 'cbi-modal');
	}

	function renderOutboundsTab() {
		refreshNodeCountsIfNeeded(false);

		var pmap = getProfileMap();
		var nsMap = getNodeSetMap();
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
			}, _('Failed to evaluate node counts: %s').format(nodeCounts.error)));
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
							nimbusApi.notifyError(_('Please complete required fields before enabling.'));
							openNodeSetModal(idx);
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
				var usedByNodes = [];
				usedBy.forEach(function(u, uIdx) {
					if (uIdx > 0)
						usedByNodes.push(' ');
					var lbl = u.viaWildcard ? '%s (*)'.format(u.tag) : u.tag;
					usedByNodes.push(u.enabled
						? E('span', { 'class': 'label' }, lbl)
						: E('em', {}, lbl));
				});
				var usedByCell = usedByNodes.length > 0 ? usedByNodes : '-';

				nsRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					E('td', { 'class': 'td', 'data-title': _('Order'), 'style': 'white-space:nowrap;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === 0 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.node_sets, idx, -1); }
						}, '↑'),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === draft.node_sets.length - 1 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.node_sets, idx, 1); }
						}, '↓')
					]),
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
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'click': function() { openNodeSetModal(null, ns); }
						}, _('Clone')),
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
			E('th', { 'class': 'th' }, _('Static & Node Sets')),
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
							nimbusApi.notifyError(_('Please complete required fields before enabling.'));
							openGroupModal(idx);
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
						memberCell = renderCountPill('0', {
							warn: true,
							title: _('Empty outbound group will fail validation')
						});
					} else if (gc.static === 0) {
						memberCell = renderCountPill(_('%d nodes').format(gc.nodes));
					} else if (gc.nodes === 0) {
						memberCell = renderCountPill(_('%d static').format(gc.static));
					} else {
						memberCell = [
							renderCountPill(String(gc.total)),
							E('br'),
							E('small', {}, _('%d static · %d nodes').format(gc.static, gc.nodes))
						];
					}
				} else {
					memberCell = '-';
				}

				var staticList = Array.isArray(g.outbounds) ? g.outbounds : [];
				var nsRefs = Array.isArray(g.node_sets) ? g.node_sets : [];
				var summaryParts = [];
				if (staticList.length > 0)
					summaryParts.push(_('Static: %s').format(staticList.join(', ')));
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
					E('td', { 'class': 'td', 'data-title': _('Order'), 'style': 'white-space:nowrap;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === 0 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.outbound_groups, idx, -1); }
						}, '↑'),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === draft.outbound_groups.length - 1 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.outbound_groups, idx, 1); }
						}, '↓')
					]),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, g.tag || '-')),
					E('td', { 'class': 'td', 'data-title': _('Type') }, g.type || '-'),
					E('td', { 'class': 'td', 'data-title': _('Members') }, memberCell),
					E('td', { 'class': 'td', 'data-title': _('Static & Node Sets') }, summaryCell),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() { openGroupModal(idx); }
						}, _('Edit')),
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
		function openManualOutboundModal(editIndex, seedItem) {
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
				tagPlaceholder: _('Enter unique outbound tag')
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
			E('th', { 'class': 'th' }, _('Enabled')),
			E('th', { 'class': 'th' }, _('Tag')),
			E('th', { 'class': 'th' }, _('Type')),
			E('th', { 'class': 'th' }, _('Summary')),
			E('th', { 'class': 'th' }, _('Remark')),
			E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
		]);
		var outRows = [];

		if (draft.outbounds.length === 0) {
			outRows.push(E('tr', { 'class': 'tr placeholder' }, [
				E('td', { 'class': 'td center', 'colspan': '6' }, E('em', {}, _('No standalone outbounds defined.')))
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
							nimbusApi.notifyError(_('Please complete required fields before enabling.'));
							openManualOutboundModal(idx);
							return;
						}
						o.enabled = enCb.checked;
						markDirty();
					}
				});

				outRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, o.tag || '-')),
					E('td', { 'class': 'td', 'data-title': _('Type') }, o.type || '-'),
					E('td', { 'class': 'td', 'data-title': _('Summary') }, snippets.summarizeOutbound(o)),
					E('td', { 'class': 'td', 'data-title': _('Remark') }, o.remark || '-'),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() { openManualOutboundModal(idx); }
						}, _('Edit')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'click': function() { openManualOutboundModal(null, o); }
						}, _('Clone')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								confirmDeleteRow(_('Delete Outbound'), o.tag || o.id, function() {
									draft.outbounds.splice(idx, 1);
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
			'class': 'btn cbi-button',
			'click': function() {
				openExtraJsonModal(
					_('Advanced DNS JSON (dns.extra)'),
					_('Additional top-level sing-box dns fields (e.g. disable_cache, disable_expire, reverse_mapping, client_subnet).'),
					draft.dns.extra,
					function(obj) { draft.dns.extra = obj; }
				);
			}
		}, _('Advanced DNS JSON...'));

		var globalBar = E('div', { 'class': 'cbi-section-node' }, [
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Final Server')),
				E('div', { 'class': 'cbi-value-field' }, finalCombo.container)
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Strategy')),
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
					E('td', { 'class': 'td', 'data-title': _('Order'), 'style': 'white-space:nowrap;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === 0 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.dns.rules, idx, -1); }
						}, '↑'),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === draft.dns.rules.length - 1 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.dns.rules, idx, 1); }
						}, '↓')
					]),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
					E('td', { 'class': 'td', 'data-title': _('Target Server') }, r.server ? E('code', {}, r.server) : '-'),
					E('td', { 'class': 'td', 'data-title': _('Match Summary') }, snippets.summarizeRule(r)),
					E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() {
								openRuleItemModal({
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
			'class': 'btn cbi-button',
			'click': function() {
				openExtraJsonModal(
					_('Advanced Route JSON (route.extra)'),
					_('Additional top-level sing-box route fields (e.g. auto_detect_interface, default_interface, default_mark).'),
					draft.route.extra,
					function(obj) { draft.route.extra = obj; }
				);
			}
		}, _('Advanced Route JSON...'));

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
					E('td', { 'class': 'td', 'data-title': _('Order'), 'style': 'white-space:nowrap;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === 0 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.route.rules, idx, -1); }
						}, '↑'),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': idx === draft.route.rules.length - 1 ? 'disabled' : null,
							'click': function() { moveArrayItem(draft.route.rules, idx, 1); }
						}, '↓')
					]),
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Action') }, r.action || '-'),
					E('td', { 'class': 'td', 'data-title': _('Target Outbound') }, r.outbound ? E('code', {}, r.outbound) : '-'),
					E('td', { 'class': 'td', 'data-title': _('Match Summary') }, snippets.summarizeRule(r)),
					E('td', { 'class': 'td', 'data-title': _('Remark') }, r.remark || '-'),
					E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'click': function() {
								openRuleItemModal({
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
						showFormat: true,
						formatSuggestions: snippets.RULE_SET_FORMATS,
						snippets: snippets.RULE_SET_SNIPPETS,
						tagPlaceholder: _('Enter unique rule set tag')
					});
				}
			}, _('Add Rule Set'))
		]);

		var rsHeadRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
			E('th', { 'class': 'th' }, _('Enabled')),
			E('th', { 'class': 'th' }, _('Tag')),
			E('th', { 'class': 'th' }, _('Type')),
			E('th', { 'class': 'th' }, _('Format')),
			E('th', { 'class': 'th' }, _('Summary')),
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
				var cbId = 'nimbus-rs-en-' + idx;
				var enCb = E('input', {
					'id': cbId,
					'type': 'checkbox',
					'checked': rs.enabled !== false ? 'checked' : null,
					'change': function() {
						rs.enabled = enCb.checked;
						markDirty();
					}
				});

				rsRows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
					E('td', { 'class': 'td', 'data-title': _('Enabled') }, E('div', { 'class': 'cbi-checkbox' }, [ enCb, E('label', { 'for': cbId }) ])),
					E('td', { 'class': 'td', 'data-title': _('Tag') }, E('code', {}, rs.tag || '-')),
					E('td', { 'class': 'td', 'data-title': _('Type') }, rs.type || '-'),
					E('td', { 'class': 'td', 'data-title': _('Format') }, rs.type === 'inline' ? '-' : (rs.format || '-')),
					E('td', { 'class': 'td', 'data-title': _('Summary') }, snippets.summarizeRuleSet(rs)),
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
									showFormat: true,
									formatSuggestions: snippets.RULE_SET_FORMATS,
									snippets: snippets.RULE_SET_SNIPPETS,
									tagPlaceholder: _('Enter unique rule set tag')
								});
							}
						}, _('Edit')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'click': function() {
								confirmDeleteRow(_('Delete Rule Set'), rs.tag || rs.id, function() {
									draft.rule_sets.splice(idx, 1);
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
		var errBox = E('div', {
			'style': overrideError ? '' : 'display:none;'
		}, overrideError ? E('div', { 'class': 'alert-message error' }, overrideError) : '');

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
				hideModalError(errBox);
			} else {
				overrideError = res.error;
				showModalError(errBox, res.error);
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
					showModalError(errBox, cur.error);
					return;
				}
				hideModalError(errBox);
				draft.override = mergeOverridePatch(cur.value, resolveSnippetTags(found.patch || {}));
				syncOverrideTextFromDraft();
				textarea.value = overrideText;
				markDirty({ skipTabRender: true });
			}
		}, _('Insert / Merge Snippet'));

		var formatBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button',
			'click': function() {
				var cur = snippets.parseJsonObject(textarea.value);
				if (!cur.ok) {
					overrideError = cur.error;
					showModalError(errBox, cur.error);
					return;
				}
				hideModalError(errBox);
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
				errBox,
				E('p', {}, textarea),
				E('div', { 'class': 'cbi-section-create' }, [
					mergeBtn,
					snipSelect,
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
			updateData: function(freshProfileList, freshComposerData) {
				if (destroyed)
					return;
				if (freshProfileList && Array.isArray(freshProfileList.profiles))
					profiles = freshProfileList.profiles.slice();
				else if (freshComposerData && Array.isArray(freshComposerData.profiles))
					profiles = freshComposerData.profiles.slice();

				if (freshComposerData && typeof freshComposerData === 'object') {
					if (freshComposerData.auto_inbounds)
						autoInbounds = freshComposerData.auto_inbounds;
					if (freshComposerData.upstream_dns !== undefined)
						upstreamDns = freshComposerData.upstream_dns || null;
					isActive = Boolean(freshComposerData.active);
					if (!dirty) {
						composerName = freshComposerData.name || composerName;
						composerFilename = freshComposerData.filename || composerFilename;
						nameInput.value = composerName;
						dom.content(filenameCode, composerFilename || '-');
						draft = parseComposerFromPayload(freshComposerData);
						savedExists = Boolean(freshComposerData.exists);
						savedMtime = freshComposerData.mtime || null;
						syncOverrideTextFromDraft();
					}
				}
				nodeCounts.key = '';
				renderHeader();
				renderActiveTab();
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
