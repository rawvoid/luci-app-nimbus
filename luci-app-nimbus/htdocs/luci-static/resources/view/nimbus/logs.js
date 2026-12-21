'use strict';
'require view';
'require dom';
'require poll';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return nimbusApi.logRead(200);
	},

	render: function(initialData) {
		if (initialData && initialData.ok === false)
			uiHelpers.notifyError(initialData);

		var logData = (initialData && initialData.ok !== false)
			? initialData
			: { ok: true, content: '', size_bytes: 0, truncated: false };
		var lineCount = 200;
		var autoScroll = true;
		var inFlight = false;
		var pendingRefresh = false;
		var pendingNotify = false;
		var clearing = false;

		var metaLabel = E('div', { 'class': 'cbi-section-descr' });
		var logPre = E('textarea', {
			'class': 'cbi-input-textarea',
			'readonly': 'readonly',
			'rows': '24',
			'wrap': 'off',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		});

		var linesSelect = E('select', { 'class': 'cbi-input-select', 'style': 'width:auto;' }, [
			E('option', { 'value': '100' }, _('Last 100 lines')),
			E('option', { 'value': '200', 'selected': 'selected' }, _('Last 200 lines')),
			E('option', { 'value': '500' }, _('Last 500 lines')),
			E('option', { 'value': '1000' }, _('Last 1000 lines')),
			E('option', { 'value': '2000' }, _('Last 2000 lines'))
		]);

		var scrollCb = E('input', { 'id': 'nimbus-log-autoscroll', 'type': 'checkbox', 'checked': 'checked' });

		function scrollToBottom() {
			logPre.scrollTop = logPre.scrollHeight;
		}

		function renderLogContent(res, isInitial) {
			logData = res || { ok: true, content: '', size_bytes: 0, truncated: false };
			var nextText = logData.content || _('(Log file is empty)');

			if (logPre.value !== nextText) {
				var prevTop = logPre.scrollTop;
				logPre.value = nextText;
				if (autoScroll)
					scrollToBottom();
				else
					logPre.scrollTop = prevTop;
			} else if (autoScroll && isInitial) {
				scrollToBottom();
			}

			if (isInitial && autoScroll && typeof window.requestAnimationFrame === 'function') {
				window.requestAnimationFrame(function() {
					if (autoScroll)
						scrollToBottom();
				});
			}

			var meta = _('File size: %s').format(nimbusApi.formatBytes(logData.size_bytes || 0));
			if (logData.truncated)
				meta += ' · ' + _('Showing trailing %d lines').format(lineCount);
			dom.content(metaLabel, meta);
		}

		function finishRefresh() {
			inFlight = false;
			if (pendingRefresh) {
				var nextNotify = pendingNotify;
				pendingRefresh = false;
				pendingNotify = false;
				return refreshLog(nextNotify, false);
			}
		}

		function refreshLog(notifyErrors, queueIfBusy) {
			if (inFlight) {
				if (queueIfBusy) {
					pendingRefresh = true;
					if (notifyErrors)
						pendingNotify = true;
				}
				return Promise.resolve();
			}
			inFlight = true;
			return nimbusApi.logRead(lineCount).then(function(res) {
				if (!res || res.ok === false) {
					if (notifyErrors)
						uiHelpers.notifyError(res);
				} else {
					renderLogContent(res, false);
				}
				return finishRefresh();
			}, function(err) {
				if (notifyErrors)
					uiHelpers.notifyError(err);
				return finishRefresh();
			});
		}

		linesSelect.addEventListener('change', function() {
			var n = parseInt(linesSelect.value, 10);
			if (!isNaN(n) && n >= 1 && n <= 2000)
				lineCount = n;
			refreshLog(true, true);
		});

		scrollCb.addEventListener('change', function() {
			autoScroll = scrollCb.checked;
			if (autoScroll)
				scrollToBottom();
		});

		var clearBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-negative',
			'click': function() {
				if (clearing)
					return;
				uiHelpers.confirmAction(
					_('Clear Logs'),
					_('Truncate /var/log/nimbus.log to 0 bytes?')
				).then(function(yes) {
					if (!yes || clearing)
						return;
					clearing = true;
					clearBtn.disabled = true;
					return nimbusApi.logClear().then(function(res) {
						clearing = false;
						clearBtn.disabled = false;
						if (!res || res.ok === false)
							uiHelpers.notifyError(res);
						return refreshLog(true, true);
					});
				}).catch(function(err) {
					clearing = false;
					clearBtn.disabled = false;
					uiHelpers.notifyError(err);
				});
			}
		}, _('Clear Logs'));

		renderLogContent(logData, true);

		poll.add(function() {
			return refreshLog(false, false);
		}, 3);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Logs')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Live viewer for /var/log/nimbus.log in tmpfs (automatically rotated above 512 KiB).')),
			E('div', { 'class': 'cbi-section' }, [
				metaLabel,
				E('p', {}, logPre),
				E('div', { 'class': 'cbi-section-create' }, [
					linesSelect,
					' ',
					clearBtn,
					' ',
					E('div', { 'class': 'cbi-checkbox' }, [
						scrollCb,
						E('label', { 'for': 'nimbus-log-autoscroll' })
					]),
					E('label', { 'for': 'nimbus-log-autoscroll' }, _('Auto-scroll'))
				])
			])
		]);
	}
});
