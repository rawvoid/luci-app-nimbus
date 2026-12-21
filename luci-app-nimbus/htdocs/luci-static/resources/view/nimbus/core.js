'use strict';
'require view';
'require dom';
'require poll';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';

var ACTIVE_STATES = [
	'checking_space',
	'downloading',
	'verifying',
	'installing',
	'reloading'
];

function isTaskActive(state) {
	return ACTIVE_STATES.indexOf(state) >= 0;
}

function formatTaskState(state) {
	var labels = {
		'idle': _('Idle'),
		'checking_space': _('Checking Disk Space'),
		'downloading': _('Downloading'),
		'verifying': _('Verifying'),
		'installing': _('Installing Binary'),
		'reloading': _('Reloading Service'),
		'done': _('Completed'),
		'failed': _('Failed')
	};
	return labels[state] || state || _('Unknown');
}

function formatChannelName(channel) {
	return (channel === 'prerelease') ? _('Prerelease') : _('Stable');
}

function formatReleaseType(relType) {
	if (relType === 'prerelease')
		return _('Prerelease');
	if (relType === 'stable')
		return _('Stable');
	return _('Unknown');
}

function normalizeAbsDir(val) {
	var s = String(val || '').trim();
	if (!s || s.charAt(0) !== '/' || /[\r\n\t]/.test(s))
		return null;
	s = s.replace(/\/+/g, '/');
	if (s.length > 1)
		s = s.replace(/\/+$/, '');
	if (!s || s === '/')
		return null;
	var parts = s.slice(1).split('/');
	for (var i = 0; i < parts.length; i++) {
		if (!parts[i] || parts[i] === '.' || parts[i] === '..')
			return null;
	}
	return s;
}

function formatPublishedDate(isoStr) {
	if (!isoStr)
		return '';
	var s = String(isoStr).trim();
	var m = /^(\d{4}-\d{2}-\d{2})/.exec(s);
	return m ? m[1] : s;
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return Promise.all([
			nimbusApi.coreInfo(),
			nimbusApi.coreTaskStatus().catch(function() {
				return { ok: true, state: 'idle', progress: 0 };
			})
		]);
	},

	render: function(data) {
		var info = (data && data[0] && data[0].ok !== false) ? data[0] : {};
		var task = (data && data[1]) ? data[1] : { state: 'idle', progress: 0 };
		var showTaskBanner = isTaskActive(task.state);
		var updatesByChannel = {
			stable: null,
			prerelease: null
		};

		var checkingUpdate = false;
		var switchingBin = '';
		var savingSettings = false;
		var startingInstall = false;
		var removingChannel = '';
		var taskPollFn = null;
		var taskPollInFlight = false;

		var savedSettings = normalizeLoadedSettings(info.settings);

		var channelsSection = E('div', { 'class': 'cbi-section cbi-tblsection' });
		var settingsSection = E('div', { 'class': 'cbi-section' });
		var progressBox = E('div', { 'style': 'display:none;' });
		var settingsErrBox = uiHelpers.createErrBox();

		function showSettingsError(msg) {
			settingsErrBox.show(msg);
			if (settingsErrBox.el && typeof settingsErrBox.el.scrollIntoView === 'function')
				settingsErrBox.el.scrollIntoView({ block: 'nearest' });
		}

		var dirInput = E('input', {
			'id': 'nimbus-core-dir',
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.bin_dir,
			'placeholder': '/etc/nimbus/bin'
		});
		var repoInput = E('input', {
			'id': 'nimbus-core-repo',
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.repo,
			'placeholder': 'SagerNet/sing-box'
		});
		var mirrorInput = E('input', {
			'id': 'nimbus-core-mirror',
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.mirror_prefix,
			'placeholder': 'https://ghfast.top'
		});
		[ dirInput, repoInput, mirrorInput ].forEach(function(inp) {
			inp.addEventListener('input', function() {
				settingsErrBox.hide();
				syncSettingsButtonState();
			});
		});
		var proxyCb = E('input', {
			'id': 'nimbus-core-via-proxy',
			'type': 'checkbox',
			'checked': savedSettings.download_via_proxy ? 'checked' : null
		});
		proxyCb.addEventListener('change', function() {
			settingsErrBox.hide();
			syncSettingsButtonState();
		});
		var settingsUnsavedBadge = E('span', {
			'class': 'label warning',
			'style': 'display:none;'
		}, _('Unsaved Changes'));
		var settingsSaveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() { handleSaveSettings(); }
		}, _('Save Settings'));

		function normalizeLoadedSettings(raw) {
			var s = raw || {};
			return {
				bin_dir: s.bin_dir || '/etc/nimbus/bin',
				repo: s.repo || 'SagerNet/sing-box',
				mirror_prefix: s.mirror_prefix || '',
				download_via_proxy: Boolean(s.download_via_proxy)
			};
		}

		function syncSettingsInputs(settingsObj) {
			savedSettings = normalizeLoadedSettings(settingsObj);
			dirInput.value = savedSettings.bin_dir;
			repoInput.value = savedSettings.repo;
			mirrorInput.value = savedSettings.mirror_prefix;
			proxyCb.checked = savedSettings.download_via_proxy;
		}

		function readFormSettings() {
			return {
				bin_dir: dirInput.value.trim(),
				repo: repoInput.value.trim(),
				mirror_prefix: mirrorInput.value.trim(),
				download_via_proxy: Boolean(proxyCb.checked)
			};
		}

		function isSettingsDirty() {
			var cur = readFormSettings();
			return (
				cur.bin_dir !== savedSettings.bin_dir ||
				cur.repo !== savedSettings.repo ||
				cur.mirror_prefix !== savedSettings.mirror_prefix ||
				cur.download_via_proxy !== savedSettings.download_via_proxy
			);
		}

		function validateFormSettings(cur) {
			if (!normalizeAbsDir(cur.bin_dir))
				return _('Core directory must be a valid absolute directory path (e.g. /etc/nimbus/bin).');
			if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cur.repo))
				return _('Repository must match owner/repo format (e.g. SagerNet/sing-box).');
			if (cur.mirror_prefix && !uiHelpers.isHttpUrl(cur.mirror_prefix))
				return _('Mirror prefix must be empty or start with http:// or https://.');
			return null;
		}

		function isAnyBusy() {
			return Boolean(
				isTaskActive(task.state) ||
				checkingUpdate ||
				startingInstall ||
				switchingBin ||
				savingSettings ||
				removingChannel
			);
		}

		function syncSettingsButtonState() {
			var dirty = isSettingsDirty();
			settingsSaveBtn.disabled = isAnyBusy() || !dirty;
			settingsUnsavedBadge.style.display = dirty ? '' : 'none';
			dom.content(settingsSaveBtn, savingSettings ? _('Saving...') : _('Save Settings'));
		}

		function stopTaskPolling() {
			if (taskPollFn) {
				poll.remove(taskPollFn);
				taskPollFn = null;
			}
		}

		function refreshInfo(syncInputs) {
			return nimbusApi.coreInfo().then(function(res) {
				if (!res || res.ok === false) {
					if (res)
						uiHelpers.notifyError(res);
					return;
				}
				info = res;
				if (syncInputs || !isSettingsDirty())
					syncSettingsInputs(res.settings);

				var slots = res.slots || {};
				[ 'stable', 'prerelease' ].forEach(function(ch) {
					var upd = updatesByChannel[ch];
					var sl = slots[ch];
					if (upd && upd.ok && sl) {
						upd.installed_version = sl.version || null;
						upd.update_available = (!sl.version || sl.version !== upd.latest_version);
					}
				});

				renderChannelsSection();
				syncSettingsButtonState();
			}).catch(function(err) {
				uiHelpers.notifyError(err);
			});
		}

		function startTaskPolling() {
			if (taskPollFn)
				return;

			taskPollFn = function() {
				if (taskPollInFlight)
					return Promise.resolve();
				taskPollInFlight = true;

				return nimbusApi.coreTaskStatus().then(function(st) {
					taskPollInFlight = false;
					if (!st || st.ok === false && !st.state)
						return;
					task = st;
					renderProgress();
					if (!isTaskActive(st.state)) {
						stopTaskPolling();
						if (st.state === 'done') {
							showTaskBanner = false;
							renderProgress();
						}
						refreshInfo(false);
					}
				}, function() {
					taskPollInFlight = false;
				});
			};

			poll.add(taskPollFn, 1);
		}

		function commitSettings(opts) {
			var o = opts || {};
			settingsErrBox.hide();
			var cur = readFormSettings();
			var vErr = validateFormSettings(cur);
			if (vErr) {
				showSettingsError(vErr);
				return Promise.resolve(false);
			}

			var invalidateUpdates = (
				cur.bin_dir !== savedSettings.bin_dir ||
				cur.repo !== savedSettings.repo ||
				cur.mirror_prefix !== savedSettings.mirror_prefix
			);
			savingSettings = true;
			renderChannelsSection();
			syncSettingsButtonState();

			return nimbusApi.coreSettingsSave(cur).then(function(res) {
				if (!res || res.ok === false) {
					savingSettings = false;
					syncSettingsButtonState();
					showSettingsError(nimbusApi.formatError(res));
					renderChannelsSection();
					return false;
				}
				savedSettings = normalizeLoadedSettings(cur);
				if (invalidateUpdates) {
					updatesByChannel.stable = null;
					updatesByChannel.prerelease = null;
				}
				if (o.warnOnState) {
					if (res.reloaded && res.state === 'waiting') {
						uiHelpers.notifyWarning(
							_('Core settings saved. Waiting for OpenWrt upstream DNS; service will start automatically once available.')
						);
					} else if (res.core_missing) {
						uiHelpers.notifyWarning(
							_('Core directory updated. Install a sing-box binary into the new directory before reloading the service.')
						);
					}
				}
				return refreshInfo(Boolean(o.syncInputs)).then(function() {
					savingSettings = false;
					renderChannelsSection();
					syncSettingsButtonState();
					return true;
				});
			}).catch(function(err) {
				savingSettings = false;
				syncSettingsButtonState();
				renderChannelsSection();
				showSettingsError(nimbusApi.formatError(err));
				return false;
			});
		}

		function ensureSettingsSaved() {
			settingsErrBox.hide();
			if (!isSettingsDirty())
				return Promise.resolve(true);
			return commitSettings({ syncInputs: false, warnOnState: false });
		}

		function handleSaveSettings() {
			if (isAnyBusy())
				return Promise.resolve(false);
			return commitSettings({ syncInputs: true, warnOnState: true });
		}

		function handleCheckUpdates() {
			if (isAnyBusy())
				return;

			ensureSettingsSaved().then(function(ok) {
				if (!ok)
					return;

				checkingUpdate = true;
				renderChannelsSection();
				syncSettingsButtonState();

				return nimbusApi.coreCheckUpdate('all').then(function(res) {
					checkingUpdate = false;
					if (!res || res.ok === false) {
						uiHelpers.notifyError(res);
						renderChannelsSection();
						syncSettingsButtonState();
						return;
					}
					if (res.channels) {
						updatesByChannel.stable = res.channels.stable || null;
						updatesByChannel.prerelease = res.channels.prerelease || null;
					} else if (res.channel) {
						updatesByChannel[res.channel] = res;
					}
					renderChannelsSection();
					syncSettingsButtonState();
				}).catch(function(err) {
					checkingUpdate = false;
					uiHelpers.notifyError(err);
					renderChannelsSection();
					syncSettingsButtonState();
				});
			});
		}

		function runInstallRequest(channel, source) {
			var upd = (source === 'github' && channel) ? updatesByChannel[channel] : null;
			var dlUrl = (upd && upd.ok && upd.asset && upd.asset.download_url) ? upd.asset.download_url : '';
			var dg = (upd && upd.ok && upd.asset && upd.asset.digest) ? upd.asset.digest : '';
			var assetSize = (upd && upd.ok && upd.asset && upd.asset.size_bytes > 0) ? upd.asset.size_bytes : 0;

			return nimbusApi.coreInstall({
				channel: channel || '',
				source: source,
				download_url: dlUrl,
				digest: dg,
				asset_size: assetSize
			}).then(function(res) {
				startingInstall = false;
				if (!res || res.ok === false) {
					uiHelpers.notifyError(res);
					renderChannelsSection();
					syncSettingsButtonState();
					return;
				}
				showTaskBanner = true;
				task = {
					ok: true,
					channel: res.channel || channel || null,
					state: 'checking_space',
					progress: 5,
					message: _('Starting core installation...'),
					error: null
				};
				renderProgress();
				renderChannelsSection();
				syncSettingsButtonState();
				startTaskPolling();
			}).catch(function(err) {
				startingInstall = false;
				renderChannelsSection();
				syncSettingsButtonState();
				uiHelpers.notifyError(err);
			});
		}

		function triggerInstall(channel, source) {
			if (isAnyBusy())
				return Promise.resolve();
			startingInstall = true;
			renderChannelsSection();
			syncSettingsButtonState();

			var prep = (source === 'github') ? ensureSettingsSaved() : Promise.resolve(true);
			return prep.then(function(ok) {
				if (!ok) {
					startingInstall = false;
					renderChannelsSection();
					syncSettingsButtonState();
					return;
				}
				return runInstallRequest(channel, source);
			}).catch(function(err) {
				startingInstall = false;
				renderChannelsSection();
				syncSettingsButtonState();
				uiHelpers.notifyError(err);
			});
		}

		function handleUploadCore(btn) {
			if (isAnyBusy())
				return Promise.resolve();

			startingInstall = true;
			renderChannelsSection();
			syncSettingsButtonState();

			return ensureSettingsSaved().then(function(ok) {
				if (!ok) {
					startingInstall = false;
					renderChannelsSection();
					syncSettingsButtonState();
					return;
				}

				return uiHelpers.uploadCoreFile(btn).then(function() {
					return runInstallRequest('', 'upload');
				});
			}).catch(function(err) {
				startingInstall = false;
				renderChannelsSection();
				syncSettingsButtonState();
				if (!nimbusApi.isUploadCancelled(err))
					uiHelpers.notifyError(err);
			});
		}

		function handleSwitchCore(binPath, displayLabel) {
			if (isAnyBusy() || !binPath)
				return;

			switchingBin = binPath;
			renderChannelsSection();
			syncSettingsButtonState();

			nimbusApi.coreSwitch(binPath).then(function(res) {
				if (!res || res.ok === false) {
					switchingBin = '';
					uiHelpers.notifyError(res);
					renderChannelsSection();
					syncSettingsButtonState();
					return;
				}
				if (res.reloaded && res.state === 'waiting') {
					uiHelpers.notifyWarning(
						_('Switched active core to %s (%s). Waiting for OpenWrt upstream DNS; service will start automatically once available.').format(displayLabel || binPath, res.version || '')
					);
				}
				return refreshInfo(false).then(function() {
					switchingBin = '';
					renderChannelsSection();
					syncSettingsButtonState();
				});
			}).catch(function(err) {
				switchingBin = '';
				uiHelpers.notifyError(err);
				renderChannelsSection();
				syncSettingsButtonState();
			});
		}

		function handleRemoveSlot(slot) {
			if (isAnyBusy() || !slot || !slot.exists || slot.deletable === false)
				return;

			var label = '%s · %s'.format(_('Managed'), formatChannelName(slot.channel));
			var confirmMsg = slot.active
				? _('Delete active %s core binary (%s) to free disk space? Active core will be cleared; click "Activate" on an installed core to activate it again.').format(label, slot.bin_path || '')
				: _('Delete %s core binary (%s) to free disk space?').format(label, slot.bin_path || '');
			uiHelpers.confirmAction(
				_('Delete Core Binary'),
				confirmMsg
			).then(function(yes) {
				if (!yes)
					return;

				removingChannel = slot.channel;
				renderChannelsSection();
				syncSettingsButtonState();

				return nimbusApi.coreRemove(slot.channel).then(function(res) {
					if (!res || res.ok === false) {
						removingChannel = '';
						uiHelpers.notifyError(res);
						renderChannelsSection();
						syncSettingsButtonState();
						return;
					}
					return refreshInfo(false).then(function() {
						removingChannel = '';
						renderChannelsSection();
						syncSettingsButtonState();
					});
				});
			}).catch(function(err) {
				removingChannel = '';
				uiHelpers.notifyError(err);
				renderChannelsSection();
				syncSettingsButtonState();
			});
		}

		function renderProgress() {
			var state = task.state || 'idle';
			if (!showTaskBanner || state === 'idle') {
				progressBox.style.display = 'none';
				dom.content(progressBox, []);
				return;
			}
			progressBox.style.display = '';

			var pct = Math.max(0, Math.min(100, parseInt(task.progress || 0, 10) || 0));
			var isErr = (state === 'failed');
			var chPrefix = task.channel ? '[%s] '.format(formatChannelName(task.channel)) : '';

			dom.content(progressBox, [
				E('div', { 'class': isErr ? 'alert-message error' : 'alert-message notice' }, [
					E('p', {}, [
						E('strong', {}, '%s%s (%d%%)'.format(chPrefix, formatTaskState(state), pct)),
						task.message ? ' — ' : '',
						task.message ? E('small', {}, task.message) : ''
					]),
					E('div', {
						'class': 'cbi-progressbar',
						'title': '%d%%'.format(pct)
					}, [
						E('div', { 'style': 'width:%d%%;'.format(pct) })
					]),
					isErr ? E('p', {}, task.error || _('Core installation failed.')) : ''
				])
			]);
		}

		function renderVersionCell(entry) {
			if (!entry.exists)
				return E('em', {}, _('Not Installed'));
			if (!entry.executable)
				return E('span', { 'class': 'label warning' }, _('Not Executable'));
			var verMeta = [];
			if (entry.environment)
				verMeta.push(entry.environment);
			if (entry.revision)
				verMeta.push(String(entry.revision).slice(0, 8));
			var nodes = [
				E('strong', {}, E('code', {}, entry.version || _('unknown')))
			];
			if (verMeta.length > 0)
				nodes.push(E('br'), E('small', {}, verMeta.join(' · ')));
			return nodes;
		}

		function renderFileCell(entry) {
			return entry.exists
				? [
					nimbusApi.formatBytes(entry.size_bytes || 0),
					E('br'),
					E('small', {}, nimbusApi.formatTimestamp(entry.mtime))
				]
				: '-';
		}

		function buildSystemRow(sysCore) {
			var isActive = Boolean(sysCore.active);
			var busy = isAnyBusy();
			var titleLabel = '%s · %s'.format(_('System'), formatReleaseType(sysCore.release_type));

			var coreCell = [ E('strong', {}, titleLabel) ];
			if (isActive)
				coreCell.push(' ', E('span', { 'class': 'label success' }, _('Active')));
			coreCell.push(
				E('br'),
				E('small', {}, E('code', { 'style': 'word-break:break-all;' }, sysCore.bin_path || '-'))
			);

			var actContent = '-';
			if (!isActive) {
				var canSwitch = Boolean(sysCore.exists && sysCore.executable);
				actContent = E('div', {}, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-apply',
						'disabled': (busy || !canSwitch) ? 'disabled' : null,
						'click': function() { handleSwitchCore(sysCore.bin_path, titleLabel); }
					}, switchingBin === sysCore.bin_path ? _('Switching...') : _('Activate'))
				]);
			}

			return E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Core') }, coreCell),
				E('td', { 'class': 'td', 'data-title': _('Installed Version') }, renderVersionCell(sysCore)),
				E('td', { 'class': 'td', 'data-title': _('File Status') }, renderFileCell(sysCore)),
				E('td', { 'class': 'td', 'data-title': _('Latest Release') }, E('em', {}, _('System managed'))),
				E('td', { 'class': 'td right cbi-section-actions' }, actContent)
			]);
		}

		function buildManagedRow(channelKey) {
			var slots = info.slots || {};
			var slot = slots[channelKey] || {
				managed: true,
				channel: channelKey,
				active: false,
				deletable: false,
				exists: false,
				executable: false,
				bin_path: (savedSettings.bin_dir || '/etc/nimbus/bin') + '/sing-box-' + channelKey,
				version: null,
				size_bytes: 0,
				mtime: null
			};
			var isActive = Boolean(slot.active);
			var upd = updatesByChannel[channelKey];
			var busy = isAnyBusy();
			var titleLabel = '%s · %s'.format(_('Managed'), formatChannelName(channelKey));

			var coreCell = [ E('strong', {}, titleLabel) ];
			if (isActive)
				coreCell.push(' ', E('span', { 'class': 'label success' }, _('Active')));
			coreCell.push(
				E('br'),
				E('small', {}, E('code', { 'style': 'word-break:break-all;' }, slot.bin_path || '-'))
			);

			var remoteCell = '-';
			if (upd) {
				if (upd.ok === false) {
					remoteCell = (upd.code === 'E_NOT_FOUND')
						? E('em', {}, _('No matching release'))
						: E('em', { 'title': nimbusApi.formatError(upd) }, _('Check failed'));
				} else {
					var relBadge = upd.update_available
						? E('span', { 'class': 'label notice' }, _('Update Available'))
						: E('span', { 'class': 'label' }, _('Up to Date'));
					var pubDate = formatPublishedDate(upd.published_at);
					var metaNodes = [];
					if (pubDate)
						metaNodes.push(E('span', {}, pubDate));
					if (upd.asset && upd.asset.size_bytes > 0) {
						if (metaNodes.length > 0)
							metaNodes.push(E('span', {}, ' · '));
						metaNodes.push(E('span', {}, nimbusApi.formatBytes(upd.asset.size_bytes)));
					}
					if (upd.release_url && /^https?:\/\//i.test(String(upd.release_url).trim())) {
						if (metaNodes.length > 0)
							metaNodes.push(E('span', {}, ' · '));
						metaNodes.push(E('a', {
							'href': String(upd.release_url).trim(),
							'target': '_blank',
							'rel': 'noopener noreferrer'
						}, _('Release Notes')));
					}
					remoteCell = [
						E('code', {}, upd.latest_version || '-'),
						' ',
						relBadge
					];
					if (metaNodes.length > 0)
						remoteCell.push(E('br'), E('small', {}, metaNodes));
				}
			}

			var actBtns = [];
			if (!isActive && slot.exists) {
				var canSwitch = Boolean(slot.executable);
				actBtns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'disabled': (busy || !canSwitch) ? 'disabled' : null,
					'click': function() { handleSwitchCore(slot.bin_path, titleLabel); }
				}, switchingBin === slot.bin_path ? _('Switching...') : _('Activate')));
			}

			var ghBtnLabel = !slot.exists ? _('Install') : _('Update');
			var ghBtnClass = (!slot.exists || (upd && upd.ok && upd.update_available))
				? 'btn cbi-button cbi-button-action'
				: 'btn cbi-button cbi-button-neutral';

			if (actBtns.length > 0)
				actBtns.push(' ');
			actBtns.push(E('button', {
				'type': 'button',
				'class': ghBtnClass,
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					triggerInstall(channelKey, 'github');
				}
			}, ghBtnLabel));

			if (slot.exists) {
				var delDisabled = busy || slot.deletable === false;
				actBtns.push(' ', E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-negative',
					'disabled': delDisabled ? 'disabled' : null,
					'title': (slot.deletable === false)
						? _('Stop the service or switch to another core before deleting.')
						: null,
					'click': function() { handleRemoveSlot(slot); }
				}, _('Delete')));
			}

			return E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Core') }, coreCell),
				E('td', { 'class': 'td', 'data-title': _('Installed Version') }, renderVersionCell(slot)),
				E('td', { 'class': 'td', 'data-title': _('File Status') }, renderFileCell(slot)),
				E('td', { 'class': 'td', 'data-title': _('Latest Release') }, remoteCell),
				E('td', { 'class': 'td right cbi-section-actions' }, E('div', {}, actBtns))
			]);
		}

		function renderChannelsSection() {
			var arch = info.arch || {};
			var disk = info.disk || {};
			var busy = isAnyBusy();
			var sysCores = Array.isArray(info.system_cores) ? info.system_cores : [];

			var archSummary = E('p', {}, [
				E('span', {}, _('Arch:')),
				' ',
				E('code', {}, arch.openwrt_arch || '-'),
				E('span', {}, ' → '),
				E('code', {}, arch.preferred_suffix || '-'),
				E('span', {}, '  ·  '),
				E('span', {}, _('Free Space: %s (/tmp: %s)').format(
					nimbusApi.formatBytes((disk.target_free_kb || 0) * 1024),
					nimbusApi.formatBytes((disk.tmp_free_kb || 0) * 1024)
				))
			]);

			var statusAlert = null;
			if (!info.active_bin) {
				statusAlert = E('div', { 'class': 'alert-message warning' },
					_('No active sing-box core is configured. Select an installed core or install a managed binary below before starting the service.'));
			} else if (info.active_missing) {
				statusAlert = E('div', { 'class': 'alert-message error' }, [
					E('span', {}, _('The configured active core binary is missing or not executable:')),
					' ',
					E('code', { 'style': 'word-break:break-all;' }, info.active_bin)
				]);
			}

			var createBtns = [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'disabled': busy ? 'disabled' : null,
					'click': handleCheckUpdates
				}, checkingUpdate ? _('Checking...') : _('Check for Updates')),
				' ',
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral',
					'disabled': busy ? 'disabled' : null,
					'title': _('Upload a local .tar.gz archive or sing-box binary; its version is automatically detected and placed into the Stable or Prerelease slot.'),
					'click': function(ev) { handleUploadCore(ev.currentTarget); }
				}, _('Upload Core'))
			];
			if (checkingUpdate || startingInstall || switchingBin || savingSettings || removingChannel)
				createBtns.push(' ', E('span', { 'class': 'spinning' }, _('Processing...')));
			var createBar = E('div', { 'class': 'cbi-section-create' }, createBtns);

			var headRow = E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
				E('th', { 'class': 'th' }, _('Core')),
				E('th', { 'class': 'th' }, _('Installed Version')),
				E('th', { 'class': 'th' }, _('File Status')),
				E('th', { 'class': 'th' }, _('Latest Release')),
				E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
			]);
			var bodyRows = [];
			sysCores.forEach(function(sc) {
				bodyRows.push(buildSystemRow(sc));
			});
			bodyRows.push(buildManagedRow('stable'));
			bodyRows.push(buildManagedRow('prerelease'));

			var sectionChildren = [
				E('h3', {}, _('Available Cores')),
				E('div', { 'class': 'cbi-section-descr' },
					_('Switch between detected system sing-box binaries and Nimbus-managed Stable or Prerelease slots. System binaries are read-only and never modified or deleted by Nimbus.')),
				archSummary
			];
			if (statusAlert)
				sectionChildren.push(statusAlert);
			sectionChildren.push(
				progressBox,
				E('table', { 'class': 'table cbi-section-table' }, [
					E('thead', { 'class': 'thead cbi-section-thead' }, [ headRow ]),
					E('tbody', { 'class': 'tbody cbi-section-tbody' }, bodyRows)
				]),
				createBar
			);

			dom.content(channelsSection, sectionChildren);
		}

		function renderSettingsSection() {
			dom.content(settingsSection, [
				E('h3', {}, _('Core Download & Path Settings')),
				settingsErrBox.el,
				E('div', { 'class': 'cbi-section-node' }, [
					uiHelpers.cbiRow(
						_('Core Directory'),
						dirInput,
						_('Directory storing Nimbus-managed sing-box-stable and sing-box-prerelease binaries (may point to external storage or /tmp).'),
						'nimbus-core-dir'
					),
					uiHelpers.cbiRow(
						_('GitHub Repository'),
						repoInput,
						null,
						'nimbus-core-repo'
					),
					uiHelpers.cbiRow(
						_('GitHub Mirror Prefix'),
						mirrorInput,
						_('Optional http(s):// prefix prepended to GitHub asset download URLs.'),
						'nimbus-core-mirror'
					),
					uiHelpers.cbiRow(
						_('Download via Proxy'),
						E('div', { 'class': 'cbi-checkbox' }, [ proxyCb, E('label', { 'for': 'nimbus-core-via-proxy' }) ]),
						_('Route GitHub API queries and asset downloads through an active local proxy inbound when available.'),
						'nimbus-core-via-proxy'
					),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title' }, ''),
						E('div', { 'class': 'cbi-value-field' }, E('div', {}, [ settingsSaveBtn, ' ', settingsUnsavedBadge ]))
					])
				])
			]);
		}

		renderProgress();
		renderChannelsSection();
		renderSettingsSection();
		syncSettingsButtonState();

		if (isTaskActive(task.state))
			startTaskPolling();

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Core')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Use a pre-installed system sing-box binary or maintain Nimbus-managed Stable and Prerelease cores side-by-side via GitHub downloads and local uploads.')),
			channelsSection,
			settingsSection
		]);
	}
});
