'use strict';
'require view';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';

function prettyJson(obj) {
	return JSON.stringify(obj || {}, null, 2);
}

function parseJsonObject(raw) {
	var text = String(raw == null ? '' : raw).trim();
	if (!text)
		return { ok: true, value: {} };
	try {
		var parsed = JSON.parse(text);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
			return { ok: false, error: _('Value must be a JSON object.') };
		return { ok: true, value: parsed };
	} catch (e) {
		return { ok: false, error: _('Invalid JSON syntax: %s').format(e && e.message ? e.message : String(e)) };
	}
}

function showPreviewModal(opts) {
	var isComposer = (opts && opts.mode === 'composer');
	var profile = isComposer ? null : (opts && opts.profile ? opts.profile : {});
	var title = isComposer
		? (opts.title || _('Preview & Check'))
		: _('Preview & Check: %s').format(profile.name || profile.id);
	var copyErrBox = uiHelpers.createErrBox();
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
			var text = (isComposer && previewTab === 'composed') ? composedText : effectiveText;
			copyErrBox.hide();
			uiHelpers.copyWithFeedback(ev.currentTarget, text, copyErrBox.show);
		}
	}, _('Copy JSON'));

	ui.showModal(title, [
		copyErrBox.el,
		bodyBox,
		E('div', { 'class': 'right' }, [
			copyBtn,
			' ',
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	], 'cbi-modal');

	var reqPromise = isComposer
		? nimbusApi.composerPreview(opts.previewArgs)
		: nimbusApi.profilePreview(profile.id, true);

	return reqPromise.then(function(res) {
		if (!res || res.ok === false) {
			dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res)));
			return;
		}

		effectiveText = res.effective_json || prettyJson(res.effective || {});
		copyBtn.disabled = false;

		var trailingNode;
		if (isComposer) {
			composedText = res.composed_json || prettyJson(res.composed || {});
			var sum = res.summary || {};
			trailingNode = E('small', {},
				_('%d node sets · %d nodes · %d groups · %d inbounds · %d DNS · %d rules · %d rule sets').format(
					sum.node_sets || 0,
					sum.extracted_nodes || 0,
					sum.groups || 0,
					sum.inbounds || 0,
					sum.dns_servers || 0,
					sum.route_rules || 0,
					sum.rule_sets || 0
				));
		} else {
			trailingNode = profile.filename || '-';
		}

		var blocks = uiHelpers.renderPreviewResultBlocks(res, trailingNode);
		var previewTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '17',
			'readonly': 'readonly',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, effectiveText);

		if (isComposer) {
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
			blocks.push(E('ul', { 'class': 'cbi-tabmenu' }, [ effLi, compLi ]));
			blocks.push(E('div', { 'class': 'cbi-section-node cbi-section-node-tabbed' }, previewTextarea));
		} else {
			blocks.push(E('h4', {}, _('Effective Runtime JSON (Stage B)')));
			blocks.push(previewTextarea);
		}

		dom.content(bodyBox, blocks);
	}).catch(function(err) {
		dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(err)));
	});
}

return view.extend({
	load: function() {
		return Promise.all([
			nimbusApi.composerList(),
			nimbusApi.profileList()
		]);
	},

	addFooter: function() {
		var frag = this.super('addFooter', []);
		var actions = null;
		if (frag) {
			if (frag.nodeType === 1)
				actions = frag;
			else if (typeof frag.querySelector === 'function')
				actions = frag.querySelector('.cbi-page-actions') || frag.firstElementChild || null;
		}
		this._footerEl = actions;
		if (typeof this._syncFooter === 'function')
			this._syncFooter();
		return frag;
	},

	handleSave: function() {
		if (this._composerCtrl && typeof this._composerCtrl.save === 'function')
			return this._composerCtrl.save(false);
		return Promise.resolve();
	},

	handleSaveApply: function() {
		if (this._composerCtrl && typeof this._composerCtrl.save === 'function')
			return this._composerCtrl.save(true);
		return Promise.resolve();
	},

	handleReset: function() {
		if (this._composerCtrl && typeof this._composerCtrl.reset === 'function')
			return this._composerCtrl.reset();
		return Promise.resolve();
	},

	render: function(initialData) {
		var self = this;
		var rawComposers = (initialData && initialData[0]) ? initialData[0] : null;
		var rawProfiles = (initialData && initialData[1]) ? initialData[1] : null;
		if (rawComposers && rawComposers.ok === false)
			uiHelpers.notifyError(rawComposers);
		if (rawProfiles && rawProfiles.ok === false)
			uiHelpers.notifyError(rawProfiles);

		var composerListData = (rawComposers && rawComposers.ok !== false)
			? rawComposers
			: { active_profile: '', composers: [] };
		var profileListData = (rawProfiles && rawProfiles.ok !== false)
			? rawProfiles
			: { active_profile: '', profiles: [] };

		var editingId = null;
		var busy = false;
		self._composerCtrl = null;

		var composersSection = E('div', { 'class': 'cbi-section cbi-tblsection' });
		var standaloneSection = E('div', { 'class': 'cbi-section cbi-tblsection' });
		var editorWrap = E('div', { 'style': 'display:none;' });

		self._syncFooter = function() {
			if (self._footerEl && self._footerEl.style)
				self._footerEl.style.display = editingId ? '' : 'none';
		};

		function destroyEditorCtrl() {
			if (self._composerCtrl && typeof self._composerCtrl.destroy === 'function')
				self._composerCtrl.destroy();
			self._composerCtrl = null;
		}

		function refreshLists() {
			return Promise.all([
				nimbusApi.composerList(),
				nimbusApi.profileList()
			]).then(function(results) {
				var cRes = results[0];
				var pRes = results[1];
				if (cRes && cRes.ok !== false)
					composerListData = cRes;
				else if (cRes && cRes.ok === false)
					uiHelpers.notifyError(cRes);

				if (pRes && pRes.ok !== false)
					profileListData = pRes;
				else if (pRes && pRes.ok === false)
					uiHelpers.notifyError(pRes);

				renderListViews();
			}).catch(function(err) {
				uiHelpers.notifyError(err);
			});
		}

		function setEditorHash(sectionId, tabId) {
			if (!window.history || typeof window.history.replaceState !== 'function')
				return;
			var next = sectionId ? ('#' + encodeURIComponent(sectionId) + (tabId ? '/' + encodeURIComponent(tabId) : '')) : (window.location.pathname + window.location.search);
			window.history.replaceState(null, '', next);
		}

		function parseEditorHash() {
			var h = String(window.location.hash || '').replace(/^#/, '');
			if (!h)
				return null;
			var slash = h.indexOf('/');
			var id = slash >= 0 ? h.slice(0, slash) : h;
			var tab = slash >= 0 ? h.slice(slash + 1) : '';
			try {
				id = decodeURIComponent(id);
				tab = tab ? decodeURIComponent(tab) : '';
			} catch (e) {
				return null;
			}
			return id ? { id: id, tab: tab } : null;
		}

		function closeEditor() {
			var finish = function() {
				destroyEditorCtrl();
				editingId = null;
				setEditorHash(null, null);
				dom.content(editorWrap, '');
				editorWrap.style.display = 'none';
				composersSection.style.display = '';
				standaloneSection.style.display = '';
				self._syncFooter();
				return refreshLists();
			};

			if (self._composerCtrl && typeof self._composerCtrl.isDirty === 'function' && self._composerCtrl.isDirty()) {
				return uiHelpers.confirmAction(
					_('Discard Unsaved Changes'),
					_('You have unsaved changes in this Composer configuration. Discard them and return to the list?')
				).then(function(yes) {
					if (yes)
						return finish();
				});
			}
			return finish();
		}

		function openEditor(sectionId, initialTab) {
			if (busy)
				return Promise.resolve();
			busy = true;
			renderListViews();

			return Promise.all([
				nimbusApi.composerGet(sectionId),
				nimbusApi.profileList(),
				nimbusApi.getHostHints().catch(function() { return {}; }),
				nimbusApi.getNetworkInterfaces().catch(function() { return []; }),
				L.require('nimbus.composer')
			]).then(function(results) {
				busy = false;
				var cRes = results[0];
				var pRes = results[1];
				var hostHints = (results[2] && typeof results[2] === 'object') ? results[2] : {};
				var netIfaces = Array.isArray(results[3]) ? results[3] : [];
				var composerView = results[4];
				if (!cRes || cRes.ok === false) {
					uiHelpers.notifyError(cRes);
					renderListViews();
					return;
				}
				if (pRes && pRes.ok !== false)
					profileListData = pRes;

				destroyEditorCtrl();
				editingId = sectionId;
				var ws = composerView.renderWorkspace({
					sectionId: sectionId,
					initialTab: initialTab || 'outbounds',
					initialComposerData: cRes,
					initialProfileList: profileListData,
					initialHostHints: hostHints,
					initialInterfaces: netIfaces,
					showPreviewModal: function(previewOpts) {
						showPreviewModal({
							mode: 'composer',
							title: previewOpts.title,
							previewArgs: previewOpts.previewArgs
						});
					},
					onTabChange: function(tabId) {
						setEditorHash(sectionId, tabId);
					},
					onBack: function() {
						closeEditor();
					},
					onController: function(ctrl) {
						self._composerCtrl = ctrl;
					},
					onSaved: function() {
						refreshLists();
					}
				});

				dom.content(editorWrap, ws);
				composersSection.style.display = 'none';
				standaloneSection.style.display = 'none';
				editorWrap.style.display = '';
				self._syncFooter();
			}).catch(function(err) {
				busy = false;
				uiHelpers.notifyError(err);
				renderListViews();
			});
		}

		function openCreateModal(presetOpts) {
			var opts = presetOpts || {};
			var isClone = Boolean(opts.cloneFrom);
			var allProfiles = profileListData.profiles || [];
			var errBox = uiHelpers.createErrBox();

			var nameInput = E('input', {
				'id': 'nimbus-comp-create-name',
				'type': 'text',
				'class': 'cbi-input-text',
				'value': opts.defaultName || '',
				'placeholder': _('e.g. Main Router')
			});
			var fileInput = E('input', {
				'id': 'nimbus-comp-create-file',
				'type': 'text',
				'class': 'cbi-input-text',
				'value': '',
				'placeholder': _('Auto-generated if empty, e.g. main_router.json')
			});

			var initSelect = E('select', { 'id': 'nimbus-comp-create-init', 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'standard', 'selected': (!opts.initMode || opts.initMode === 'standard') ? 'selected' : null }, _('Standard Router Split')),
				E('option', { 'value': 'blank', 'selected': opts.initMode === 'blank' ? 'selected' : null }, _('Blank Canvas')),
				E('option', { 'value': 'import_profile', 'selected': opts.initMode === 'import_profile' ? 'selected' : null }, _('Import from Subscription / Local File')),
				E('option', { 'value': 'import_json', 'selected': opts.initMode === 'import_json' ? 'selected' : null }, _('Import from Raw sing-box JSON'))
			]);

			var profSelect = E('select', { 'id': 'nimbus-comp-create-prof', 'class': 'cbi-input-select' }, [
				E('option', { 'value': '' }, _('-- Select Profile --'))
			].concat(allProfiles.map(function(p) {
				var label = p.name ? '%s (%s)'.format(p.name, p.filename) : p.id;
				return E('option', {
					'value': p.id,
					'selected': (opts.importProfileId && opts.importProfileId === p.id) ? 'selected' : null
				}, label);
			})));

			var jsonTextarea = E('textarea', {
				'id': 'nimbus-comp-create-json',
				'class': 'cbi-input-textarea',
				'rows': '8',
				'spellcheck': 'false',
				'placeholder': _('Paste full sing-box JSON object here...'),
				'style': 'width:100%;font-family:monospace;resize:vertical;'
			});

			var importProfRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-comp-create-prof' }, _('Source Profile')),
				E('div', { 'class': 'cbi-value-field' }, profSelect)
			]);
			var importJsonRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-comp-create-json' }, _('sing-box JSON')),
				E('div', { 'class': 'cbi-value-field' }, jsonTextarea)
			]);

			function syncModeRows() {
				var mode = isClone ? 'clone' : initSelect.value;
				importProfRow.style.display = (mode === 'import_profile') ? '' : 'none';
				importJsonRow.style.display = (mode === 'import_json') ? '' : 'none';
			}
			initSelect.addEventListener('change', syncModeRows);
			syncModeRows();

			var createBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save'
			}, isClone ? _('Clone') : _('Create'));

			createBtn.addEventListener('click', function() {
				errBox.hide();
				var name = nameInput.value.trim();
				var fname = fileInput.value.trim();
				var mode = isClone ? 'clone' : initSelect.value;

				if (!name) {
					errBox.show(_('Configuration name is required.'));
					return;
				}
				if (fname && !uiHelpers.isValidJsonFilename(fname)) {
					errBox.show(_('Filename must match ^[A-Za-z0-9._-]+\\.json$ (no path separators or "..").'));
					return;
				}

				var payload = {
					name: name,
					filename: fname || undefined,
					init_mode: mode
				};

				if (mode === 'clone') {
					payload.clone_from = opts.cloneFrom;
				} else if (mode === 'import_profile') {
					var pid = profSelect.value;
					if (!pid) {
						errBox.show(_('Please select a profile to import.'));
						return;
					}
					payload.import_profile_id = pid;
				} else if (mode === 'import_json') {
					var raw = jsonTextarea.value;
					if (!raw.trim()) {
						errBox.show(_('Please paste a sing-box JSON configuration.'));
						return;
					}
					if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
						errBox.show(_('Content exceeds the 256 KiB inline transfer limit.'));
						return;
					}
					var parsed = parseJsonObject(raw);
					if (!parsed.ok) {
						errBox.show(parsed.error);
						return;
					}
					payload.content = raw;
				}

				createBtn.disabled = true;
				nimbusApi.composerCreate(payload).then(function(res) {
					createBtn.disabled = false;
					if (!res || res.ok === false) {
						errBox.show(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					uiHelpers.notifyWarnings(_('Import Warnings:'), res.warnings);
					if (isClone)
						return refreshLists();
					return refreshLists().then(function() {
						return openEditor(res.section_id);
					});
				}).catch(function(err) {
					createBtn.disabled = false;
					errBox.show(nimbusApi.formatError(err));
				});
			});

			var formRows = [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-comp-create-name' }, _('Name')),
					E('div', { 'class': 'cbi-value-field' }, nameInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-comp-create-file' }, _('Filename')),
					E('div', { 'class': 'cbi-value-field' }, [
						fileInput,
						E('div', { 'class': 'cbi-value-description' }, _('Stored under /etc/nimbus/composers/. Leave empty to auto-generate.'))
					])
				])
			];

			if (isClone) {
				formRows.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Clone Source')),
					E('div', { 'class': 'cbi-value-field' }, E('div', {}, E('strong', {}, opts.cloneSourceName || opts.cloneFrom)))
				]));
			} else {
				formRows.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-comp-create-init' }, _('Initialization')),
					E('div', { 'class': 'cbi-value-field' }, initSelect)
				]));
				formRows.push(importProfRow);
				formRows.push(importJsonRow);
			}

			ui.showModal(
				isClone
					? _('Clone Composer: %s').format(opts.cloneSourceName || opts.cloneFrom)
					: _('Add Composer Configuration'),
				[
					errBox.el,
					E('div', { 'class': 'cbi-section-node' }, formRows),
					E('div', { 'class': 'right' }, [
						E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
						' ',
						createBtn
					])
				],
				'cbi-modal'
			);
		}

		function deleteComposer(comp) {
			if (busy)
				return Promise.resolve();
			return uiHelpers.confirmAction(
				_('Delete Composer Configuration'),
				_('Delete Composer "%s" (%s) and its JSON file?').format(comp.name || comp.id, comp.filename)
			).then(function(yes) {
				if (!yes || busy)
					return;
				busy = true;
				renderListViews();
				return nimbusApi.composerDelete(comp.id).then(function(res) {
					if (!res || res.ok === false)
						uiHelpers.notifyError(res);
					return refreshLists().then(function() {
						busy = false;
						renderListViews();
					});
				});
			}).catch(function(err) {
				busy = false;
				renderListViews();
				uiHelpers.notifyError(err);
			});
		}

		function renderComposersSection() {
			var composers = composerListData.composers || [];
			var settingsUrl = L.url('admin', 'services', 'nimbus', 'settings');

			var createBtns = [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-add',
					'disabled': busy ? 'disabled' : null,
					'click': function() { openCreateModal(); }
				}, _('Add Composer'))
			];
			if (busy)
				createBtns.push(' ', E('span', { 'class': 'spinning' }, _('Processing...')));
			var createBar = E('div', { 'class': 'cbi-section-create' }, createBtns);

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th' }, _('Filename')),
				E('th', { 'class': 'th' }, _('Summary')),
				E('th', { 'class': 'th' }, _('Last Updated')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
			]);
			var rows = [];

			if (composers.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td center', 'colspan': '5' },
						E('em', {}, _('No Composer configurations yet. Click "Add Composer" to create one.')))
				]));
			} else {
				composers.forEach(function(c) {
					var nameCell = [ E('strong', {}, c.name || c.id) ];
					if (c.active)
						nameCell.push(' ', E('span', { 'class': 'label success' }, _('Active')));

					var sum = c.summary || {};
					var summaryEl;
					if (c.invalid) {
						summaryEl = [ E('span', { 'class': 'label warning' }, _('Invalid')) ];
						if (c.error)
							summaryEl.push(E('br'), E('small', {}, String(c.error)));
					} else if (c.exists) {
						summaryEl = E('small', {}, _('%d node sets · %d nodes · %d groups · %d rules').format(
							sum.node_sets || 0,
							sum.extracted_nodes || 0,
							sum.groups || 0,
							sum.route_rules || 0
						));
					} else {
						summaryEl = E('em', {}, _('Missing'));
					}

					var actBtns = [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-edit',
							'disabled': busy ? 'disabled' : null,
							'click': function() { openEditor(c.id); }
						}, _('Edit')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'disabled': (busy || !c.exists || c.invalid) ? 'disabled' : null,
							'click': function() {
								showPreviewModal({
									mode: 'composer',
									title: _('Preview & Check: %s').format(c.name || c.id),
									previewArgs: {
										section_id: c.id,
										validate: true
									}
								});
							}
						}, _('Preview & Check')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-neutral',
							'disabled': (busy || !c.exists || c.invalid) ? 'disabled' : null,
							'click': function() {
								openCreateModal({
									cloneFrom: c.id,
									cloneSourceName: c.name || c.id,
									defaultName: _('%s (Copy)').format(c.name || c.id)
								});
							}
						}, _('Clone')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'disabled': (busy || c.active) ? 'disabled' : null,
							'title': c.active ? _('Cannot delete while selected as Active Configuration in Settings.') : null,
							'click': function() { deleteComposer(c); }
						}, _('Delete'))
					];

					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td', 'data-title': _('Name') }, nameCell),
						E('td', { 'class': 'td', 'data-title': _('Filename') }, E('code', {}, c.filename || '-')),
						E('td', { 'class': 'td', 'data-title': _('Summary') }, summaryEl),
						E('td', { 'class': 'td', 'data-title': _('Last Updated') }, c.mtime ? nimbusApi.formatTimestamp(c.mtime) : '-'),
						E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, actBtns))
					]));
				});
			}

			dom.content(composersSection, [
				E('h3', {}, _('Composer Configurations')),
				E('div', { 'class': 'cbi-section-descr' }, [
					E('span', {}, _('Maintain multiple structured sing-box Composer blueprints under /etc/nimbus/composers/. Select the active configuration in:')),
					' ',
					E('a', { 'href': settingsUrl }, _('Settings'))
				]),
				E('table', { 'class': 'table cbi-section-table' }, [
					E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
					E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
				]),
				createBar
			]);
		}

		function renderStandaloneSection() {
			var standalone = (profileListData.profiles || []).filter(function(p) {
				return Boolean(p && p.as_config);
			});
			var subUrl = L.url('admin', 'services', 'nimbus', 'subscriptions');
			var settingsUrl = L.url('admin', 'services', 'nimbus', 'settings');

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th' }, _('Type')),
				E('th', { 'class': 'th' }, _('Filename')),
				E('th', { 'class': 'th' }, _('File Status')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
			]);
			var rows = [];

			if (standalone.length === 0) {
				rows.push(E('tr', { 'class': 'tr placeholder' }, [
					E('td', { 'class': 'td center', 'colspan': '5' }, E('em', {}, [
						_('No standalone subscriptions or local JSON configurations enabled. Enable "Allow as Active Configuration" in:'),
						' ',
						E('a', { 'href': subUrl }, _('Subscriptions'))
					]))
				]));
			} else {
				standalone.forEach(function(p) {
					var nameCell = [ E('strong', {}, p.name || p.id) ];
					if (p.active)
						nameCell.push(' ', E('span', { 'class': 'label success' }, _('Active')));

					var fileCell = p.exists
						? [
							nimbusApi.formatBytes(p.size_bytes || 0),
							E('br'),
							E('small', {}, nimbusApi.formatTimestamp(p.mtime))
						]
						: E('em', {}, _('Missing'));

					var actBtns = [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'disabled': (busy || !p.exists) ? 'disabled' : null,
							'click': function() { showPreviewModal({ mode: 'standalone', profile: p }); }
						}, _('Preview & Check')),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-neutral',
							'disabled': (busy || !p.exists) ? 'disabled' : null,
							'click': function() {
								openCreateModal({
									initMode: 'import_profile',
									importProfileId: p.id,
									defaultName: _('%s (Composer)').format(p.name || p.id)
								});
							}
						}, _('Import to Composer'))
					];

					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td', 'data-title': _('Name') }, nameCell),
						E('td', { 'class': 'td', 'data-title': _('Type') }, p.type === 'subscription' ? _('Subscription') : _('Local')),
						E('td', { 'class': 'td', 'data-title': _('Filename') }, E('code', {}, p.filename || '-')),
						E('td', { 'class': 'td', 'data-title': _('File Status') }, fileCell),
						E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, actBtns))
					]));
				});
			}

			dom.content(standaloneSection, [
				E('h3', {}, _('Standalone Subscriptions & Local Files')),
				E('div', { 'class': 'cbi-section-descr' }, [
					E('span', {}, _('Complete sing-box JSON files with "Allow as Active Configuration" enabled. Manage or activate in:')),
					' ',
					E('a', { 'href': subUrl }, _('Subscriptions')),
					E('span', {}, ' / '),
					E('a', { 'href': settingsUrl }, _('Settings'))
				]),
				E('table', { 'class': 'table cbi-section-table' }, [
					E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
					E('tbody', { 'class': 'tbody cbi-section-tbody' }, rows)
				])
			]);
		}

		function renderListViews() {
			renderComposersSection();
			renderStandaloneSection();
		}

		renderListViews();

		var initHash = parseEditorHash();
		if (initHash) {
			if ((composerListData.composers || []).some(function(c) { return c && c.id === initHash.id; }))
				openEditor(initHash.id, initHash.tab);
			else
				setEditorHash(null, null);
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Configurations')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Manage multiple sing-box Composer configurations and inspect standalone profiles. Editing any configuration never changes which configuration is currently active.')),
			composersSection,
			standaloneSection,
			editorWrap
		]);
	}
});
