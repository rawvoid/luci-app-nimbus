'use strict';
'require view';
'require dom';
'require poll';
'require ui';
'require nimbus.api as nimbusApi';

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

function cbiRow(title, field, descr) {
	var content = Array.isArray(field) ? field.slice() : [ field ];
	if (descr)
		content.push(E('div', { 'class': 'cbi-value-description' }, descr));
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, content)
	]);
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
		var switchingChannel = '';
		var savingSettings = false;
		var removingChannel = '';
		var taskPollFn = null;
		var taskPollInFlight = false;

		var savedSettings = normalizeLoadedSettings(info.settings);

		var channelsSection = E('div', { 'class': 'cbi-section' });
		var settingsSection = E('div', { 'class': 'cbi-section' });
		var progressBox = E('div', { 'style': 'margin-bottom:12px;' });

		var dirInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.bin_dir,
			'placeholder': '/etc/nimbus/bin'
		});
		var repoInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.repo,
			'placeholder': 'SagerNet/sing-box'
		});
		var mirrorInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'value': savedSettings.mirror_prefix,
			'placeholder': 'https://ghfast.top'
		});
		var proxyCb = E('input', {
			'type': 'checkbox',
			'checked': savedSettings.download_via_proxy ? 'checked' : null
		});
		var settingsSaveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save',
			'click': function() { handleSaveSettings(true); }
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
			if (cur.mirror_prefix && !/^https?:\/\/[^\s]+$/.test(cur.mirror_prefix))
				return _('Mirror prefix must be empty or start with http:// or https://.');
			return null;
		}

		function isAnyBusy() {
			return Boolean(
				isTaskActive(task.state) ||
				checkingUpdate ||
				switchingChannel ||
				savingSettings ||
				removingChannel
			);
		}

		function syncSettingsButtonState() {
			settingsSaveBtn.disabled = isAnyBusy();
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
						nimbusApi.notifyError(res);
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
				nimbusApi.notifyError(err);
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
						refreshInfo(false).then(function() {
							renderChannelsSection();
							syncSettingsButtonState();
						});
						var chLabel = st.channel ? formatChannelName(st.channel) : '';
						if (st.state === 'done') {
							nimbusApi.notifySuccess(
								chLabel
									? _('sing-box %s (%s) installed successfully.').format(st.installed_version || '', chLabel)
									: _('sing-box core %s installed successfully.').format(st.installed_version || '')
							);
						} else if (st.state === 'failed') {
							nimbusApi.notifyError(st.error || _('Core installation failed.'));
						}
					}
				}, function() {
					taskPollInFlight = false;
				});
			};

			poll.add(taskPollFn, 1);
		}

		function ensureSettingsSaved() {
			if (!isSettingsDirty())
				return Promise.resolve(true);

			var cur = readFormSettings();
			var vErr = validateFormSettings(cur);
			if (vErr) {
				nimbusApi.notifyError(vErr);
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
				savingSettings = false;
				syncSettingsButtonState();
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderChannelsSection();
					return false;
				}
				savedSettings = normalizeLoadedSettings(cur);
				if (invalidateUpdates) {
					updatesByChannel.stable = null;
					updatesByChannel.prerelease = null;
				}
				return refreshInfo(false).then(function() {
					return true;
				});
			}).catch(function(err) {
				savingSettings = false;
				syncSettingsButtonState();
				renderChannelsSection();
				nimbusApi.notifyError(err);
				return false;
			});
		}

		function handleSaveSettings(showToast) {
			if (isAnyBusy())
				return Promise.resolve(false);

			var cur = readFormSettings();
			var vErr = validateFormSettings(cur);
			if (vErr) {
				nimbusApi.notifyError(vErr);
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
				savingSettings = false;
				syncSettingsButtonState();
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderChannelsSection();
					return false;
				}
				savedSettings = normalizeLoadedSettings(cur);
				if (invalidateUpdates) {
					updatesByChannel.stable = null;
					updatesByChannel.prerelease = null;
				}
				if (showToast) {
					if (res.reloaded && res.state === 'waiting') {
						ui.addNotification(
							null,
							E('p', _('Core settings saved. Waiting for OpenWrt upstream DNS; service will start automatically once available.')),
							'warning'
						);
					} else if (res.reloaded) {
						nimbusApi.notifySuccess(_('Core settings saved and service reloaded.'));
					} else if (res.core_missing) {
						ui.addNotification(
							null,
							E('p', _('Core directory updated. Install a sing-box binary into the new directory before reloading the service.')),
							'warning'
						);
					} else {
						nimbusApi.notifySuccess(_('Core settings saved.'));
					}
				}
				return refreshInfo(true).then(function() {
					return true;
				});
			}).catch(function(err) {
				savingSettings = false;
				syncSettingsButtonState();
				renderChannelsSection();
				nimbusApi.notifyError(err);
				return false;
			});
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
						nimbusApi.notifyError(res);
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
					nimbusApi.notifyError(err);
					renderChannelsSection();
					syncSettingsButtonState();
				});
			});
		}

		function triggerInstall(channel, source) {
			var prep = (source === 'github') ? ensureSettingsSaved() : Promise.resolve(true);
			prep.then(function(ok) {
				if (!ok)
					return;

				var upd = (source === 'github') ? updatesByChannel[channel] : null;
				var dlUrl = (upd && upd.ok && upd.asset && upd.asset.download_url) ? upd.asset.download_url : '';
				var dg = (upd && upd.ok && upd.asset && upd.asset.digest) ? upd.asset.digest : '';

				return nimbusApi.coreInstall({
					channel: channel,
					source: source,
					download_url: dlUrl,
					digest: dg
				}).then(function(res) {
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
						return;
					}
					showTaskBanner = true;
					task = {
						ok: true,
						channel: channel,
						state: 'checking_space',
						progress: 5,
						message: _('Starting core installation...'),
						error: null
					};
					renderProgress();
					renderChannelsSection();
					syncSettingsButtonState();
					startTaskPolling();
				});
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function handleUploadCore(channel, btn) {
			if (isAnyBusy())
				return;

			ensureSettingsSaved().then(function(ok) {
				if (!ok)
					return;

				return nimbusApi.uploadCoreFile(btn).then(function() {
					triggerInstall(channel, 'upload');
				});
			}).catch(function(err) {
				if (!nimbusApi.isUploadCancelled(err))
					nimbusApi.notifyError(err);
			});
		}

		function handleSwitchChannel(channel) {
			if (isAnyBusy())
				return;

			switchingChannel = channel;
			renderChannelsSection();
			syncSettingsButtonState();

			nimbusApi.coreSwitch(channel).then(function(res) {
				switchingChannel = '';
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderChannelsSection();
					syncSettingsButtonState();
					return;
				}
				var label = formatChannelName(channel);
				if (res.reloaded && res.state === 'waiting') {
					ui.addNotification(
						null,
						E('p', _('Switched active core to %s (%s). Waiting for OpenWrt upstream DNS; service will start automatically once available.').format(label, res.version || '')),
						'warning'
					);
				} else {
					nimbusApi.notifySuccess(
						res.reloaded
							? _('Switched active core to %s (%s) and reloaded service.').format(label, res.version || '')
							: _('Switched active core to %s (%s).').format(label, res.version || '')
					);
				}
				return refreshInfo(false);
			}).catch(function(err) {
				switchingChannel = '';
				nimbusApi.notifyError(err);
				renderChannelsSection();
				syncSettingsButtonState();
			});
		}

		function handleRemoveSlot(slot) {
			if (isAnyBusy() || !slot || slot.active)
				return;

			var label = formatChannelName(slot.channel);
			nimbusApi.confirmAction(
				_('Delete Core Binary'),
				_('Delete %s core binary (%s) to free disk space?').format(label, slot.bin_path || '')
			).then(function(yes) {
				if (!yes)
					return;

				removingChannel = slot.channel;
				renderChannelsSection();
				syncSettingsButtonState();

				return nimbusApi.coreRemove(slot.channel).then(function(res) {
					removingChannel = '';
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
						renderChannelsSection();
						syncSettingsButtonState();
						return;
					}
					nimbusApi.notifySuccess(_('%s core binary deleted.').format(label));
					return refreshInfo(false);
				});
			}).catch(function(err) {
				removingChannel = '';
				nimbusApi.notifyError(err);
				renderChannelsSection();
				syncSettingsButtonState();
			});
		}

		function renderProgress() {
			var state = task.state || 'idle';
			if (!showTaskBanner || state === 'idle') {
				dom.content(progressBox, []);
				return;
			}

			var pct = Math.max(0, Math.min(100, parseInt(task.progress || 0, 10) || 0));
			var isErr = (state === 'failed');
			var chPrefix = task.channel ? '[%s] '.format(formatChannelName(task.channel)) : '';

			dom.content(progressBox, [
				E('div', { 'class': isErr ? 'alert-message error' : 'alert-message notice', 'style': 'margin-bottom:0;' }, [
					E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap;' }, [
						E('strong', {}, '%s%s (%d%%)'.format(chPrefix, formatTaskState(state), pct)),
						E('small', { 'style': 'opacity:0.85;' }, task.message || '')
					]),
					E('div', {
						'class': 'cbi-progressbar',
						'title': '%d%%'.format(pct)
					}, [
						E('div', { 'style': 'width:%d%%;'.format(pct) })
					]),
					isErr && task.error ? E('div', { 'style': 'margin-top:6px;' }, task.error) : ''
				])
			]);
		}

		function buildChannelRow(channelKey) {
			var slots = info.slots || {};
			var activeCh = info.active_channel || 'stable';
			var slot = slots[channelKey] || {
				channel: channelKey,
				active: (activeCh === channelKey),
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

			var titleBadges = [ E('strong', {}, formatChannelName(channelKey)) ];
			if (isActive)
				titleBadges.push(E('span', { 'class': 'label' }, _('Active')));

			var channelCell = E('div', {}, [
				E('div', { 'style': 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' }, titleBadges),
				E('small', { 'style': 'opacity:0.75;word-break:break-all;' }, E('code', {}, slot.bin_path || '-'))
			]);

			var verCell;
			if (!slot.exists) {
				verCell = E('em', { 'style': 'opacity:0.75;' }, _('Not Installed'));
			} else if (!slot.executable) {
				verCell = E('strong', {}, _('Not Executable'));
			} else {
				var verMeta = [];
				if (slot.environment)
					verMeta.push(slot.environment);
				if (slot.revision)
					verMeta.push(String(slot.revision).slice(0, 8));
				var verChildren = [
					E('strong', { 'style': 'font-family:monospace;' }, slot.version || _('unknown'))
				];
				if (verMeta.length > 0) {
					verChildren.push(E('div', {}, [
						E('small', { 'style': 'opacity:0.75;' }, verMeta.join(' · '))
					]));
				}
				verCell = E('div', {}, verChildren);
			}

			var fileCell = slot.exists
				? E('div', {}, [
					E('div', {}, nimbusApi.formatBytes(slot.size_bytes || 0)),
					E('small', { 'style': 'opacity:0.75;' }, nimbusApi.formatTimestamp(slot.mtime))
				])
				: '-';

			var remoteCell = E('span', { 'style': 'opacity:0.6;' }, '-');
			if (upd) {
				if (upd.ok === false) {
					remoteCell = (upd.code === 'E_NOT_FOUND')
						? E('em', { 'style': 'opacity:0.75;' }, _('No matching release'))
						: E('em', { 'title': nimbusApi.formatError(upd) }, _('Check failed'));
				} else {
					var relBadge = upd.update_available
						? E('span', { 'class': 'label notice' }, _('Update Available'))
						: E('span', { 'class': 'label' }, _('Up to Date'));
					var pubDate = formatPublishedDate(upd.published_at);
					var metaNodes = [];
					if (pubDate)
						metaNodes.push(E('span', {}, pubDate));
					if (upd.release_url && /^https?:\/\//i.test(String(upd.release_url).trim())) {
						if (metaNodes.length > 0)
							metaNodes.push(E('span', {}, ' · '));
						metaNodes.push(E('a', {
							'href': String(upd.release_url).trim(),
							'target': '_blank',
							'rel': 'noopener noreferrer'
						}, _('Release Notes')));
					}
					var remoteChildren = [
						E('div', { 'style': 'display:flex;align-items:center;gap:6px;flex-wrap:wrap;' }, [
							E('code', {}, upd.latest_version || '-'),
							relBadge
						])
					];
					if (metaNodes.length > 0) {
						remoteChildren.push(E('div', {}, [
							E('small', { 'style': 'opacity:0.75;' }, metaNodes)
						]));
					}
					remoteCell = E('div', {}, remoteChildren);
				}
			}

			var actBtns = [];
			if (!isActive) {
				var canSwitch = Boolean(slot.exists && slot.executable);
				actBtns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-apply',
					'disabled': (busy || !canSwitch) ? 'disabled' : null,
					'title': !canSwitch ? _('Install this channel first before switching.') : null,
					'click': function() { handleSwitchChannel(channelKey); }
				}, switchingChannel === channelKey ? _('Switching...') : _('Use This Version')));
			}

			var ghBtnLabel = !slot.exists
				? _('Install from GitHub')
				: ((upd && upd.ok && upd.update_available && upd.latest_version)
					? _('Update to %s').format(upd.latest_version)
					: _('Update from GitHub'));
			var ghBtnClass = (!slot.exists || (upd && upd.ok && upd.update_available))
				? 'btn cbi-button cbi-button-action'
				: 'btn cbi-button cbi-button-neutral';

			actBtns.push(E('button', {
				'type': 'button',
				'class': ghBtnClass,
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					triggerInstall(channelKey, 'github');
				}
			}, ghBtnLabel));

			actBtns.push(E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
				'disabled': busy ? 'disabled' : null,
				'title': _('Upload a local .tar.gz archive or sing-box binary into this slot'),
				'click': function(ev) { handleUploadCore(channelKey, ev.currentTarget); }
			}, _('Upload')));

			if (!isActive && slot.exists) {
				actBtns.push(E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-negative',
					'disabled': busy ? 'disabled' : null,
					'click': function() { handleRemoveSlot(slot); }
				}, _('Delete')));
			}

			return E('tr', { 'class': 'tr cbi-section-table-row' }, [
				E('td', { 'class': 'td', 'data-title': _('Channel') }, channelCell),
				E('td', { 'class': 'td', 'data-title': _('Installed Version') }, verCell),
				E('td', { 'class': 'td', 'data-title': _('File Status') }, fileCell),
				E('td', { 'class': 'td', 'data-title': _('Latest Release') }, remoteCell),
				E('td', { 'class': 'td right', 'data-title': _('Actions') }, E('div', {
					'style': 'display:flex;gap:4px;justify-content:flex-end;flex-wrap:wrap;'
				}, actBtns))
			]);
		}

		function renderChannelsSection() {
			var arch = info.arch || {};
			var disk = info.disk || {};
			var busy = isAnyBusy();

			var archSummary = E('small', { 'style': 'opacity:0.85;' }, [
				E('span', {}, _('Arch: ')),
				E('code', {}, arch.openwrt_arch || '-'),
				E('span', {}, ' → '),
				E('code', {}, arch.preferred_suffix || '-'),
				E('span', {}, '  ·  '),
				E('span', {}, _('Free Space: %s (/tmp: %s)').format(
					nimbusApi.formatBytes((disk.target_free_kb || 0) * 1024),
					nimbusApi.formatBytes((disk.tmp_free_kb || 0) * 1024)
				))
			]);

			var toolbar = E('div', {
				'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;'
			}, [
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'disabled': busy ? 'disabled' : null,
						'click': handleCheckUpdates
					}, checkingUpdate ? _('Checking...') : _('Check for Updates')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'disabled': busy ? 'disabled' : null,
						'click': function() { refreshInfo(false); }
					}, _('Refresh')),
					(checkingUpdate || switchingChannel || savingSettings || removingChannel)
						? E('span', { 'class': 'spinning' }, _('Processing...'))
						: ''
				]),
				archSummary
			]);

			var tableRows = [
				E('tr', { 'class': 'tr cbi-section-table-titles' }, [
					E('th', { 'class': 'th' }, _('Channel')),
					E('th', { 'class': 'th' }, _('Installed Version')),
					E('th', { 'class': 'th' }, _('File Status')),
					E('th', { 'class': 'th' }, _('Latest Release')),
					E('th', { 'class': 'th right' }, _('Actions'))
				]),
				buildChannelRow('stable'),
				buildChannelRow('prerelease')
			];

			dom.content(channelsSection, [
				E('h3', {}, _('Core Channels')),
				E('div', { 'class': 'cbi-section-descr' },
					_('Manage Stable and Prerelease sing-box binaries independently. Updating an inactive channel does not interrupt the running service.')),
				toolbar,
				progressBox,
				E('div', { 'style': 'overflow-x:auto;' }, [
					E('table', { 'class': 'table cbi-section-table' }, tableRows)
				])
			]);
		}

		function renderSettingsSection() {
			dom.content(settingsSection, [
				E('h3', {}, _('Core Download & Path Settings')),
				cbiRow(
					_('Core Directory'),
					dirInput,
					_('Directory storing sing-box-stable and sing-box-prerelease (may point to external storage or /tmp).')
				),
				cbiRow(
					_('GitHub Repository'),
					repoInput
				),
				cbiRow(
					_('GitHub Mirror Prefix'),
					mirrorInput,
					_('Optional http(s):// prefix prepended to GitHub asset download URLs.')
				),
				cbiRow(
					_('Download via Proxy'),
					proxyCb,
					_('Route GitHub API queries and asset downloads through an active local proxy inbound when available.')
				),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' }, [ settingsSaveBtn ])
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
				_('Maintain Stable and Prerelease sing-box cores side-by-side, switch the active version safely, or install via GitHub and local .tar.gz / binary uploads.')),
			channelsSection,
			settingsSection
		]);
	}
});
