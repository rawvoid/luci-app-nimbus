'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';

function isValidJsonFilename(name) {
	if (typeof name !== 'string' || !/^[A-Za-z0-9._-]+\.json$/.test(name))
		return false;
	return (name.indexOf('..') < 0 && name !== '.json');
}

function isValidListFilename(name) {
	if (typeof name !== 'string' || !/^[A-Za-z0-9._-]+\.txt$/.test(name))
		return false;
	return (name.indexOf('..') < 0 && name !== '.txt');
}

function isHttpUrl(url) {
	return (typeof url === 'string' && /^https?:\/\/[^\s]+$/.test(url.trim()));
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

function renderOrderCell(idx, total, disabled, onMove) {
	return E('td', { 'class': 'td nowrap', 'data-title': _('Order') }, [
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'title': _('Move Up'),
			'disabled': (disabled || idx === 0) ? 'disabled' : null,
			'click': function() { onMove(-1); }
		}, '↑'),
		' ',
		E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral',
			'title': _('Move Down'),
			'disabled': (disabled || idx === total - 1) ? 'disabled' : null,
			'click': function() { onMove(1); }
		}, '↓')
	]);
}

function notifyError(errOrRes) {
	ui.addNotification(null, E('p', nimbusApi.formatError(errOrRes)), 'error');
}

function notifyWarning(msgOrNode) {
	var content = (typeof msgOrNode === 'string') ? E('p', msgOrNode) : msgOrNode;
	ui.addNotification(null, content, 'warning');
}

function notifyWarnings(title, warnings) {
	if (!Array.isArray(warnings) || warnings.length === 0)
		return;
	notifyWarning(E('div', {}, [
		E('strong', {}, title),
		E('ul', {}, warnings.map(function(w) {
			return E('li', {}, nimbusApi.formatWarning(w));
		}))
	]));
}

function createErrBox() {
	var el = E('div', { 'class': 'alert-message error', 'style': 'display:none;' });
	return {
		el: el,
		show: function(msgOrNode) {
			el.style.display = '';
			dom.content(el, (msgOrNode != null && (typeof msgOrNode === 'object' || Array.isArray(msgOrNode)))
				? msgOrNode
				: String(msgOrNode || ''));
		},
		hide: function() {
			el.style.display = 'none';
			dom.content(el, '');
		}
	};
}

function confirmAction(title, message) {
	return new Promise(function(resolve) {
		ui.showModal(title, [
			E('p', {}, message),
			E('div', { 'class': 'right' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'click': function() {
						ui.hideModal();
						resolve(false);
					}
				}, _('Cancel')),
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-negative',
					'click': function() {
						ui.hideModal();
						resolve(true);
					}
				}, _('Confirm'))
			])
		]);
	});
}

function copyToClipboard(text) {
	var val = text != null ? String(text) : '';
	if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function')
		return navigator.clipboard.writeText(val);

	return new Promise(function(resolve, reject) {
		var ta = document.createElement('textarea');
		ta.value = val;
		ta.setAttribute('readonly', '');
		ta.style.position = 'fixed';
		ta.style.left = '-9999px';
		document.body.appendChild(ta);
		ta.select();
		try {
			var ok = document.execCommand('copy');
			document.body.removeChild(ta);
			if (ok)
				resolve();
			else
				reject(new Error('Copy command failed'));
		} catch (e) {
			document.body.removeChild(ta);
			reject(e);
		}
	});
}

function copyWithFeedback(btn, text, onError) {
	return copyToClipboard(text).then(function() {
		if (btn) {
			if (btn._nimbusCopyOrig == null)
				btn._nimbusCopyOrig = btn.textContent;
			if (btn._nimbusCopyTimer) {
				clearTimeout(btn._nimbusCopyTimer);
				btn._nimbusCopyTimer = null;
			}
			dom.content(btn, _('Copied!'));
			btn._nimbusCopyTimer = setTimeout(function() {
				btn._nimbusCopyTimer = null;
				if (btn._nimbusCopyOrig != null)
					dom.content(btn, btn._nimbusCopyOrig);
			}, 1800);
		}
		return true;
	}, function() {
		var errMsg = _('Failed to copy to clipboard.');
		if (btn) {
			if (btn._nimbusCopyTimer) {
				clearTimeout(btn._nimbusCopyTimer);
				btn._nimbusCopyTimer = null;
			}
			if (btn._nimbusCopyOrig != null)
				dom.content(btn, btn._nimbusCopyOrig);
		}
		if (typeof onError === 'function')
			onError(errMsg);
		else
			notifyError(errMsg);
		return false;
	});
}

function renderByteLimitStatus(targetEl, text, maxBytes) {
	var limit = maxBytes || nimbusApi.MAX_DIRECT_TEXT_BYTES;
	var len = nimbusApi.utf8ByteLength(text);
	var over = len > limit;
	var txt = _('%s / %s direct limit').format(
		nimbusApi.formatBytes(len),
		nimbusApi.formatBytes(limit)
	);
	dom.content(targetEl, over ? [ E('span', { 'class': 'label warning' }, _('Over Limit')), ' ', txt ] : txt);
}

function openTextEditorModal(opts) {
	var o = opts || {};
	var initialContent = (o.content != null) ? String(o.content) : '';
	var errBox = createErrBox();
	var textarea = E('textarea', {
		'class': 'cbi-input-textarea',
		'rows': String(o.rows || 16),
		'spellcheck': 'false',
		'placeholder': o.placeholder || null,
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	}, initialContent);
	// Snapshot normalized textarea value so untouched CRLF files are not flagged as dirty.
	var baselineContent = textarea.value;
	var sizeLabel = E('div', { 'class': 'cbi-value-description' });
	var saveBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-save'
	}, o.saveLabel || _('Save'));

	function updateSize() {
		renderByteLimitStatus(sizeLabel, textarea.value, nimbusApi.MAX_DIRECT_TEXT_BYTES);
	}
	textarea.addEventListener('input', updateSize);
	updateSize();

	saveBtn.addEventListener('click', function() {
		if (typeof o.isBusy === 'function' && o.isBusy())
			return;
		errBox.hide();
		Promise.resolve(o.onSave(textarea.value, {
			errBox: errBox,
			saveBtn: saveBtn,
			textarea: textarea,
			close: ui.hideModal
		})).catch(function(err) {
			saveBtn.disabled = false;
			errBox.show(nimbusApi.formatError(err));
		});
	});

	var footerBtns = [];
	if (typeof o.onUpload === 'function') {
		footerBtns.push(E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': function() {
				if (typeof o.isBusy === 'function' && o.isBusy())
					return;
				var dirty = (textarea.value !== baselineContent);
				if (!dirty) {
					ui.hideModal();
					o.onUpload(null);
					return;
				}
				// LuCI confirmAction replaces the open modal; re-open editor if user cancels.
				confirmAction(
					_('Discard Unsaved Changes?'),
					_('Uploading a file will discard your unsaved edits in the editor. Continue?')
				).then(function(yes) {
					if (yes)
						o.onUpload(null);
					else
						showEditorModal();
				});
			}
		}, o.uploadLabel || _('Upload File')));
		footerBtns.push(' ');
	}

	footerBtns.push(E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': ui.hideModal
	}, _('Cancel')));
	footerBtns.push(' ');
	footerBtns.push(saveBtn);

	var body = [];
	if (o.description)
		body.push(E('div', { 'class': 'cbi-section-descr' }, o.description));
	body.push(errBox.el, textarea, sizeLabel);
	if (Array.isArray(o.extraNodes)) {
		o.extraNodes.forEach(function(n) {
			if (n)
				body.push(n);
		});
	}
	body.push(E('div', { 'class': 'right' }, footerBtns));

	function showEditorModal() {
		ui.showModal(o.title || _('Edit'), body, 'cbi-modal');
	}

	showEditorModal();
}

function renderPreviewResultBlocks(res, trailingNode) {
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

	var headNodes = Array.isArray(statusBadge) ? statusBadge.slice() : [ statusBadge ];
	if (trailingNode != null) {
		headNodes.push(
			' ',
			(typeof trailingNode === 'string') ? E('code', {}, trailingNode || '-') : trailingNode
		);
	}

	var blocks = [ E('p', {}, headNodes) ];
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
	return blocks;
}

return baseclass.extend({
	isValidJsonFilename: isValidJsonFilename,
	isValidListFilename: isValidListFilename,
	isHttpUrl: isHttpUrl,
	cbiRow: cbiRow,
	renderOrderCell: renderOrderCell,
	notifyError: notifyError,
	notifyWarning: notifyWarning,
	notifyWarnings: notifyWarnings,
	createErrBox: createErrBox,
	confirmAction: confirmAction,
	copyWithFeedback: copyWithFeedback,
	openTextEditorModal: openTextEditorModal,
	renderPreviewResultBlocks: renderPreviewResultBlocks,

	uploadProfileFile: function(btn) {
		return ui.uploadFile(nimbusApi.UPLOAD_PROFILE_PATH, btn);
	},

	uploadListFile: function(btn) {
		return ui.uploadFile(nimbusApi.UPLOAD_LIST_PATH, btn);
	},

	uploadCoreFile: function(btn) {
		return ui.uploadFile(nimbusApi.UPLOAD_BIN_PATH, btn);
	}
});
