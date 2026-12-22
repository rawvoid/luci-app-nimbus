'use strict';
'require baseclass';
'require dom';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.composer_snippets as snippets';
'require nimbus.composer_model as model';
'require nimbus.composer_modals as modals';
'require nimbus.composer_outbounds as outboundsTab';
'require nimbus.composer_rules as rulesTab';

function renderWorkspace(opts) {
	var options = opts || {};
	var initComp = options.initialComposerData || {};
	var initProf = options.initialProfileList || {};
	var composerId = options.sectionId || initComp.id || '';
	var composerName = initComp.name || composerId;
	var composerFilename = initComp.filename || '';
	var isActive = Boolean(initComp.active);

	var draft = model.parseComposerFromPayload(initComp);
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

	var nodeCounts = {
		key: '',
		loading: false,
		error: null,
		totalSubNodes: null,
		perSet: {},
		perGroup: {}
	};
	var countsReqSeq = 0;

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
	var headerErrBox = uiHelpers.createErrBox();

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

	function renderOrderCell(arr, idx) {
		return uiHelpers.renderOrderCell(idx, arr.length, false, function(delta) {
			if (model.moveArrayItem(arr, idx, delta))
				markDirty();
		});
	}

	function confirmDeleteRow(title, label, onConfirmed) {
		uiHelpers.confirmAction(
			title,
			_('Remove "%s" from the Composer draft?').format(label)
		).then(function(yes) {
			if (yes)
				onConfirmed();
		});
	}

	function refreshNodeCountsIfNeeded(force) {
		var key = model.getNodeCountKey(draft, profiles);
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
			nodeCounts.perGroup = model.computeLocalGroupCounts(draft, defaultExcludeTypes);
			return;
		}

		var jsonStr = JSON.stringify(model.buildNodesProbePayload(draft));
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
				outboundsTab.renderOutboundsTab(ctx);
		}).catch(function(err) {
			if (destroyed || seq !== countsReqSeq)
				return;
			nodeCounts.loading = false;
			nodeCounts.error = nimbusApi.formatError(err);
			nodeCounts.totalSubNodes = null;
			nodeCounts.perSet = {};
			nodeCounts.perGroup = {};
			if (activeTab === 'outbounds')
				outboundsTab.renderOutboundsTab(ctx);
		});
	}

	function validateBeforeSend() {
		headerErrBox.hide();
		var check = model.validateBeforeComposerSend(draft, overrideError);
		if (!check.ok) {
			if (check.reason === 'override_error') {
				switchTab('override');
				var ovTa = tabPanel.querySelector('textarea');
				if (ovTa && typeof ovTa.focus === 'function')
					ovTa.focus();
				if (tabPanel && typeof tabPanel.scrollIntoView === 'function')
					tabPanel.scrollIntoView({ block: 'nearest' });
			} else if (check.error) {
				showHeaderError(check.error);
			}
			return false;
		}
		return check.json;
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
		var jsonStr = validateBeforeSend();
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
						draft = model.parseComposerFromPayload(res);
						nodeCounts.key = '';
						syncOverrideTextFromDraft();
						dirty = false;
						setBeforeUnload(false);
					}
					uiHelpers.notifyError(_('Composer "%s" was saved to disk, but service reload failed: %s').format(
						res.name || trimmedName, nimbusApi.formatError(res)));
					uiHelpers.notifyWarnings(_('Composer Warnings:'), res.warnings);
					renderHeader();
					if (draftUnchanged)
						renderActiveTab();
					if ((!saveOpts || !saveOpts.skipOnSaved) && typeof options.onSaved === 'function')
						options.onSaved(res);
					return false;
				}
				uiHelpers.notifyError(res);
				if (res)
					uiHelpers.notifyWarnings(_('Composer Warnings:'), res.warnings);
				renderHeader();
				return false;
			}

			savedExists = true;
			savedMtime = res.mtime || Math.floor(Date.now() / 1000);
			if (draftUnchanged) {
				composerName = res.name || trimmedName;
				nameInput.value = composerName;
				draft = model.parseComposerFromPayload(res);
				nodeCounts.key = '';
				syncOverrideTextFromDraft();
				dirty = false;
				setBeforeUnload(false);
			} else {
				uiHelpers.notifyWarning(_('Previous changes were saved, but newer edits remain unsaved.'));
			}

			if (!saveOpts || !saveOpts.silentSuccess) {
				var savedLabel = draftUnchanged ? composerName : (res.name || trimmedName);
				if (reload && res.reloaded && res.state === 'waiting')
					uiHelpers.notifyWarning(_('Composer "%s" saved and validated. Waiting for OpenWrt upstream DNS; service will start automatically once available.').format(savedLabel));
				else if (reload && !isActive)
					uiHelpers.notifyWarning(_('Composer "%s" saved and validated. Select it as Active Configuration in Settings to apply.').format(savedLabel));
			}

			var extraWarnings = (Array.isArray(res.warnings) ? res.warnings : []).filter(function(w) {
				if (reload && res.reloaded && res.state === 'waiting' &&
					w && typeof w === 'object' && w.code === 'W_UPSTREAM_DNS_PENDING')
					return false;
				return true;
			});
			uiHelpers.notifyWarnings(_('Composer Warnings:'), extraWarnings);

			renderHeader();
			if (draftUnchanged)
				renderActiveTab();
			if ((!saveOpts || !saveOpts.skipOnSaved) && typeof options.onSaved === 'function')
				options.onSaved(res);
			return true;
		}).catch(function(err) {
			busy = false;
			if (!destroyed) {
				uiHelpers.notifyError(err);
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
				uiHelpers.notifyError(res);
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
				uiHelpers.notifyWarning(_('Reset was skipped because the draft changed while reloading.'));
				renderHeader();
				return false;
			}
			composerName = res.name || composerId;
			composerFilename = res.filename || composerFilename;
			nameInput.value = composerName;
			dom.content(filenameCode, composerFilename || '-');
			draft = model.parseComposerFromPayload(res);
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
				uiHelpers.notifyError(err);
				renderHeader();
			}
			return false;
		});
	}

	function openPreviewModal() {
		var jsonStr = validateBeforeSend();
		if (!jsonStr)
			return;
		if (typeof options.showPreviewModal === 'function') {
			options.showPreviewModal({
				title: _('Preview & Check: %s').format(composerName || composerId),
				previewArgs: {
					section_id: composerId,
					composer_json: jsonStr,
					validate: true
				}
			});
		}
	}

	var ctx = {
		getDraft: function() { return draft; },
		setDraft: function(nextDraft) { draft = nextDraft; },
		getComposerId: function() { return composerId; },
		getProfiles: function() { return profiles; },
		getAutoInbounds: function() { return autoInbounds; },
		getUpstreamDns: function() { return upstreamDns; },
		getDefaultExcludeTypes: function() { return defaultExcludeTypes; },
		setDefaultExcludeTypes: function(arr) { defaultExcludeTypes = arr; },
		getDefaultStripFields: function() { return defaultStripFields; },
		setDefaultStripFields: function(arr) { defaultStripFields = arr; },
		getHostHints: function() { return hostHints; },
		getNetworkInterfaces: function() { return networkInterfaces; },
		isDirty: function() { return dirty; },
		isDestroyed: function() { return destroyed; },
		getNodeCounts: function() { return nodeCounts; },
		getOverrideText: function() { return overrideText; },
		setOverrideText: function(t) { overrideText = t; },
		getOverrideError: function() { return overrideError; },
		setOverrideError: function(e) { overrideError = e; },
		syncOverrideTextFromDraft: syncOverrideTextFromDraft,
		markDirty: markDirty,
		refreshNodeCountsIfNeeded: refreshNodeCountsIfNeeded,
		renderOrderCell: renderOrderCell,
		confirmDeleteRow: confirmDeleteRow,
		getTabPanel: function() { return tabPanel; },
		modals: null
	};

	ctx.modals = {
		openPresetsImportModal: function() { modals.openPresetsImportModal(ctx); },
		openNodeSetNodesModal: function(ns) { modals.openNodeSetNodesModal(ctx, ns); },
		openNodeSetGroupsModal: function(ns, usedBy) { modals.openNodeSetGroupsModal(ns, usedBy); },
		openStandaloneGroupsModal: function(o, usedBy) { modals.openStandaloneGroupsModal(ctx, o, usedBy); },
		openNodeSetModal: function(editIndex, seedItem, initialError) {
			modals.openNodeSetModal(ctx, editIndex, seedItem, initialError);
		},
		openGroupModal: function(editIndex, initialError) { modals.openGroupModal(ctx, editIndex, initialError); },
		openTypedItemModal: function(cfg) { modals.openTypedItemModal(ctx, cfg); },
		openRuleItemModal: function(cfg) { modals.openRuleItemModal(ctx, cfg); },
		openExtraJsonModal: function(title, descr, currentObj, onApply) {
			modals.openExtraJsonModal(ctx, title, descr, currentObj, onApply);
		}
	};

	function renderHeader() {
		var stats = model.computeStats(draft);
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
				'click': ctx.modals.openPresetsImportModal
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
			var isTabActive = (t.id === activeTab);
			return E('li', { 'class': isTabActive ? 'cbi-tab' : 'cbi-tab-disabled', 'data-tab': t.id }, [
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

	function renderActiveTab() {
		switch (activeTab) {
		case 'outbounds':
			outboundsTab.renderOutboundsTab(ctx);
			break;
		case 'inbounds':
			outboundsTab.renderInboundsTab(ctx);
			break;
		case 'dns':
			rulesTab.renderDnsTab(ctx);
			break;
		case 'route':
			rulesTab.renderRouteTab(ctx);
			break;
		case 'rule_sets':
			rulesTab.renderRuleSetsTab(ctx);
			break;
		case 'override':
			rulesTab.renderOverrideTab(ctx);
			break;
		default:
			outboundsTab.renderOutboundsTab(ctx);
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
	renderWorkspace: renderWorkspace
});
