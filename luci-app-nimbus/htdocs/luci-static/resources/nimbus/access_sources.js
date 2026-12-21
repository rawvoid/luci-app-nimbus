'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.access_shared as accessShared';

function showInvalidUploadModal(filename, res) {
	ui.showModal(_('Validation Failed: %s').format(filename), [
		accessShared.renderInvalidLinesBox(res),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	]);
}

function handleUploadList(ctx, src, btn) {
	if (ctx.isBusy())
		return;
	ctx.setBusy(true);
	if (btn)
		btn.disabled = true;

	return Promise.resolve().then(function() {
		return uiHelpers.uploadListFile(btn);
	}).then(function() {
		ctx.renderActiveTab();
		return nimbusApi.listSave({
			filename: src.filename,
			from_upload: true
		});
	}).then(function(res) {
		ctx.setBusy(false);
		if (btn)
			btn.disabled = false;
		if (!res || res.ok === false) {
			if (res && Array.isArray(res.invalid_lines) && res.invalid_lines.length > 0)
				showInvalidUploadModal(src.filename, res);
			else
				uiHelpers.notifyError(res);
			ctx.renderActiveTab();
			return;
		}
		accessShared.notifyReloadWarnings(res);
		return ctx.refreshStatus();
	}).catch(function(err) {
		ctx.setBusy(false);
		if (btn)
			btn.disabled = false;
		ctx.renderActiveTab();
		if (!nimbusApi.isUploadCancelled(err))
			uiHelpers.notifyError(err);
	});
}

function openLocalEditor(ctx, src) {
	nimbusApi.listRead(src.filename).then(function(res) {
		var content = '';
		if (res && res.ok)
			content = res.content || '';
		else if (res && res.code !== 'E_NOT_FOUND') {
			uiHelpers.notifyError(res);
			return;
		}

		var isDomain = (src.format === 'domain');
		uiHelpers.openTextEditorModal({
			title: _('Edit List Content: %s').format(src.filename),
			description: isDomain
				? _('Enter one domain per line (plain domain, hosts "0.0.0.0 domain", or Adblock "||domain^"). Comments beginning with "#", ";", or "//" are supported.')
				: _('Enter one IPv4, IPv6, or CIDR range per line. Comments beginning with "#", ";", or "//" are supported.'),
			content: content,
			rows: 16,
			placeholder: isDomain
				? '# example.com\n# 0.0.0.0 ads.example.com\n# ||tracker.example.net^'
				: '# 1.1.8.0/24\n# 2400:3200::/32',
			saveLabel: _('Save & Hot-Reload'),
			uploadLabel: _('Upload .txt File'),
			isBusy: function() { return ctx.isBusy(); },
			onUpload: function() {
				handleUploadList(ctx, src, null);
			},
			onSave: function(raw, editorCtx) {
				if (ctx.isBusy())
					return;
				if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
					editorCtx.errBox.show(_('Content exceeds the 256 KiB inline transfer limit. Use "Upload .txt File" instead.'));
					return;
				}

				ctx.setBusy(true);
				editorCtx.saveBtn.disabled = true;
				ctx.renderActiveTab();
				return Promise.resolve().then(function() {
					return nimbusApi.listSave({
						filename: src.filename,
						content: raw,
						from_upload: false
					});
				}).then(function(sres) {
					ctx.setBusy(false);
					editorCtx.saveBtn.disabled = false;
					if (!sres || sres.ok === false) {
						ctx.renderActiveTab();
						editorCtx.errBox.show(accessShared.renderInvalidLinesContent(sres));
						return;
					}
					editorCtx.close();
					ctx.tabErrBox.hide();
					accessShared.notifyReloadWarnings(sres);
					return ctx.refreshStatus();
				}).catch(function(err) {
					ctx.setBusy(false);
					editorCtx.saveBtn.disabled = false;
					ctx.renderActiveTab();
					editorCtx.errBox.show(nimbusApi.formatError(err));
				});
			}
		});
	}).catch(function(err) {
		uiHelpers.notifyError(err);
	});
}

function openSourceModal(ctx, existing) {
	var isEdit = Boolean(existing && existing.id);
	var s = existing || {};
	var errBox = uiHelpers.createErrBox();

	var nameInput = E('input', {
		'id': 'nimbus-src-name',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': s.name || '',
		'placeholder': _('e.g. Custom Direct / Ad Domains')
	});
	var formatSelect = E('select', { 'id': 'nimbus-src-format', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'ip', 'selected': (s.format || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR List')),
		E('option', { 'value': 'domain', 'selected': s.format === 'domain' ? 'selected' : null }, _('Domain List'))
	]);
	var typeSelect = E('select', { 'id': 'nimbus-src-type', 'class': 'cbi-input-select' }, [
		E('option', { 'value': 'local', 'selected': (s.type || 'local') === 'local' ? 'selected' : null }, _('Local File')),
		E('option', { 'value': 'url', 'selected': s.type === 'url' ? 'selected' : null }, _('Remote URL'))
	]);
	var familySelect = E('select', { 'id': 'nimbus-src-family', 'class': 'cbi-input-select' }, [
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
		'id': 'nimbus-src-file',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': s.filename || '',
		'placeholder': 'custom_list.txt'
	});
	var urlInput = E('input', {
		'id': 'nimbus-src-url',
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

	var familyRow = uiHelpers.cbiRow(_('Address Family'), familySelect, null, 'nimbus-src-family');
	var localRow = uiHelpers.cbiRow(
		_('Filename'),
		fileInput,
		_('Stored under /etc/nimbus/lists/local/, e.g. custom_direct.txt.'),
		'nimbus-src-file'
	);
	var urlRow = uiHelpers.cbiRow(_('List URL'), urlInput, null, 'nimbus-src-url');
	var viaProxyRow = uiHelpers.cbiRow(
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
		if (ctx.isBusy())
			return;
		errBox.hide();
		var name = nameInput.value.trim();
		var ltype = typeSelect.value;
		var fmt = formatSelect.value;
		var fname = fileInput.value.trim();
		var url = urlInput.value.trim();

		if (!name) {
			errBox.show(_('List name is required.'));
			return;
		}
		if (ltype === 'local' && !uiHelpers.isValidListFilename(fname)) {
			errBox.show(_('Filename must match ^[A-Za-z0-9._-]+\\.txt$ (no path separators or "..").'));
			return;
		}
		if (ltype === 'url' && !uiHelpers.isHttpUrl(url)) {
			errBox.show(_('Remote list requires a valid http:// or https:// URL.'));
			return;
		}

		ctx.setBusy(true);
		saveBtn.disabled = true;
		ctx.renderActiveTab();
		Promise.resolve().then(function() {
			return nimbusApi.listSourceSave({
				section_id: isEdit ? s.id : '',
				name: name,
				type: ltype,
				format: fmt,
				enabled: enabledCb.checked,
				family: fmt === 'domain' ? 'auto' : familySelect.value,
				filename: ltype === 'local' ? fname : '',
				url: ltype === 'url' ? url : '',
				via_proxy: ltype === 'url' ? viaProxyCb.checked : false
			});
		}).then(function(res) {
			ctx.setBusy(false);
			saveBtn.disabled = false;
			if (!res || res.ok === false) {
				ctx.renderActiveTab();
				errBox.show(accessShared.renderInvalidLinesContent(res));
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

	ui.showModal(isEdit ? _('Edit List: %s').format(s.name || s.id) : _('Add List'), [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, [
			uiHelpers.cbiRow(_('Name'), nameInput, null, 'nimbus-src-name'),
			uiHelpers.cbiRow(_('Content Format'), formatSelect, null, 'nimbus-src-format'),
			uiHelpers.cbiRow(_('Source Type'), typeSelect, null, 'nimbus-src-type'),
			familyRow,
			uiHelpers.cbiRow(_('Enabled'), E('div', { 'class': 'cbi-checkbox' }, [ enabledCb, E('label', { 'for': 'nimbus-src-enabled' }) ]), null, 'nimbus-src-enabled'),
			localRow,
			urlRow,
			viaProxyRow
		]),
		E('div', { 'class': 'right' }, [
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Cancel')),
			' ',
			saveBtn
		])
	], 'cbi-modal');
}

function runListUpdate(ctx, sectionId) {
	if (ctx.isBusy())
		return;
	ctx.tabErrBox.hide();
	ctx.setBusy(true);
	ctx.renderActiveTab();

	return Promise.resolve().then(function() {
		return nimbusApi.listUpdate(sectionId || '');
	}).then(function(res) {
		ctx.setBusy(false);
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
			accessShared.notifyReloadWarnings(res);
		if (!res || (res.ok === false && failed === 0)) {
			uiHelpers.notifyError(res);
		} else if (failed > 0 || res.all_succeeded === false) {
			var warnSummary = res.hot_reloaded
				? _('Remote list update finished: %d updated, %d unchanged, %d failed, kernel sets hot-reloaded.').format(updated, unchanged, failed)
				: _('Remote list update finished: %d updated, %d unchanged, %d failed.').format(updated, unchanged, failed);
			var warnNode = errs.length
				? E('div', {}, [ E('p', {}, warnSummary), E('p', {}, errs.join('; ')) ])
				: E('p', {}, warnSummary);
			uiHelpers.notifyWarning(warnNode);
		}
		return ctx.refreshStatus();
	}).catch(function(err) {
		ctx.setBusy(false);
		uiHelpers.notifyError(err);
		return ctx.refreshStatus();
	});
}

function deleteSource(ctx, src) {
	ctx.confirmAndDelete(
		_('Delete List'),
		_('Delete list "%s" and its associated file/cache?').format(src.name || src.id),
		function() { return nimbusApi.listDelete(src.id); }
	);
}

function renderSourcesTab(ctx) {
	var statusData = ctx.getStatusData();
	var acc = statusData.access || {};
	var sources = statusData.sources || [];
	var policyDraft = ctx.getPolicyDraft();
	var busy = ctx.isBusy();
	var hasUrl = sources.some(function(s) { return s.type === 'url' && s.enabled !== false; });
	var effAuto = ('auto_update' in policyDraft) ? policyDraft.auto_update : (acc.auto_update !== false);
	var effCron = ('update_cron' in policyDraft) ? policyDraft.update_cron : (acc.update_cron || nimbusApi.DEFAULT_UPDATE_CRON);

	var schedUnsaved = E('span', { 'class': 'label warning', 'style': 'display:none;' }, _('Unsaved Changes'));
	var saveSchedBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save',
		'click': function() {
			ctx.savePolicyPatch({
				auto_update: autoCb.checked,
				update_cron: cronInput.value.trim()
			}, cronInput);
		}
	}, _('Save Schedule'));
	function syncSchedDirty() {
		var d = ctx.isPolicyDirty([ 'auto_update', 'update_cron' ]);
		saveSchedBtn.disabled = ctx.isBusy() || !d;
		schedUnsaved.style.display = d ? '' : 'none';
	}

	var autoCb = E('input', {
		'id': 'nimbus-src-auto',
		'type': 'checkbox',
		'checked': effAuto ? 'checked' : null,
		'change': function() { policyDraft.auto_update = autoCb.checked; ctx.tabErrBox.hide(); syncSchedDirty(); }
	});
	var cronInput = E('input', {
		'id': 'nimbus-src-cron',
		'type': 'text',
		'class': 'cbi-input-text',
		'value': effCron,
		'placeholder': nimbusApi.DEFAULT_UPDATE_CRON,
		'input': function() { policyDraft.update_cron = cronInput.value; ctx.tabErrBox.hide(); syncSchedDirty(); }
	});
	syncSchedDirty();

	var scheduleNode = E('div', { 'class': 'cbi-section-node' }, [
		uiHelpers.cbiRow(_('Auto Update Remote Lists'), E('div', { 'class': 'cbi-checkbox' }, [ autoCb, E('label', { 'for': 'nimbus-src-auto' }) ]), null, 'nimbus-src-auto'),
		uiHelpers.cbiRow(
			_('Cron Schedule'),
			cronInput,
			_('Standard 5-field cron expression, e.g. 30 3 * * *.'),
			'nimbus-src-cron'
		),
		uiHelpers.cbiRow('', E('div', {}, [ saveSchedBtn, ' ', schedUnsaved ]))
	]);

	var createBtns = [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-add',
			'disabled': busy ? 'disabled' : null,
			'click': function() { openSourceModal(ctx, null); }
		}, _('Add List')),
		' ',
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'disabled': (busy || !hasUrl) ? 'disabled' : null,
			'click': function() { runListUpdate(ctx, ''); }
		}, _('Update All Remote Lists'))
	];
	if (busy)
		createBtns.push(' ', E('span', { 'class': 'spinning' }, _('Updating...')));
	var createBar = E('div', { 'class': 'cbi-section-create' }, createBtns);

	var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
		E('th', { 'class': 'th' }, _('Name')),
		E('th', { 'class': 'th' }, _('Format')),
		E('th', { 'class': 'th' }, _('Type')),
		E('th', { 'class': 'th' }, _('Status')),
		E('th', { 'class': 'th' }, _('File / URL')),
		E('th', { 'class': 'th' }, _('Entries & File')),
		E('th', { 'class': 'th' }, _('Used By')),
		E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
	]);
	var rows = [];

	if (sources.length === 0) {
		rows.push(E('tr', { 'class': 'tr placeholder' }, [
			E('td', { 'class': 'td center', 'colspan': '8' }, E('em', {}, _('No IP / domain lists configured.')))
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
					var rr = ctx.getRuleById(rid);
					return rr ? (rr.name || rr.id) : rid;
				}).join(', ')
				: _('(unused)');

			var actBtns = [];
			if (src.type === 'local') {
				actBtns.push(
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openLocalEditor(ctx, src); }
					}, _('Edit Content')),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'disabled': busy ? 'disabled' : null,
						'click': function(ev) { handleUploadList(ctx, src, ev.currentTarget); }
					}, _('Upload .txt'))
				);
			} else {
				actBtns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'disabled': busy ? 'disabled' : null,
					'click': function() { runListUpdate(ctx, src.id); }
				}, _('Update')));
			}

			actBtns.push(
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-edit',
					'disabled': busy ? 'disabled' : null,
					'click': function() { openSourceModal(ctx, src); }
				}, _('Edit')),
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-negative',
					'disabled': busy ? 'disabled' : null,
					'click': function() { deleteSource(ctx, src); }
				}, _('Delete'))
			);

			rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Name') }, E('strong', {}, src.name || src.id)),
				E('td', { 'class': 'td', 'data-title': _('Format') }, fmtLabel),
				E('td', { 'class': 'td', 'data-title': _('Type') }, src.type === 'local' ? _('Local') : _('Remote URL')),
				E('td', { 'class': 'td', 'data-title': _('Status') }, src.enabled !== false
					? E('span', { 'class': 'label' }, _('Enabled'))
					: E('em', {}, _('Disabled'))),
				E('td', { 'class': 'td', 'data-title': _('File / URL') }, targetEl),
				E('td', { 'class': 'td', 'data-title': _('Entries & File') }, statsEl),
				E('td', { 'class': 'td', 'data-title': _('Used By') }, E('small', {}, usedByText)),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, actBtns))
			]));
		});
	}

	dom.content(ctx.tabPanel, [
		E('h4', {}, _('Remote List Auto-Update')),
		ctx.tabErrBox.el,
		scheduleNode,
		E('div', { 'class': 'cbi-section cbi-tblsection' }, [
			E('h4', {}, _('IP & Domain Lists (.txt)')),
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

return baseclass.extend({
	renderSourcesTab: renderSourcesTab
});
