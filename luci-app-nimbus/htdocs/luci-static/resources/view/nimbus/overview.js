'use strict';
'require view';
'require dom';
'require poll';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';

function renderStateBadge(state) {
	switch (state) {
	case 'running':
		return E('span', { 'class': 'label success' }, _('Running'));
	case 'preparing':
		return E('span', { 'class': 'label notice' }, _('Preparing'));
	case 'waiting':
		return E('span', { 'class': 'label notice' }, _('Waiting DNS'));
	case 'lockdown':
		return E('span', { 'class': 'label warning' }, _('Lockdown'));
	default:
		return E('span', { 'class': 'label' }, _('Stopped'));
	}
}

function formatProxyMode(mode) {
	if (!mode || mode === 'tproxy_redirect')
		return _('TPROXY + Redirect (TCP REDIRECT + UDP TPROXY)');
	return String(mode);
}

function formatListenAddress(listen, port) {
	var host = listen ? String(listen).trim() : '';
	if (!host)
		return '-';
	if (host.indexOf(':') >= 0 && host.charAt(0) !== '[')
		host = '[' + host + ']';
	return (port != null) ? '%s:%s'.format(host, port) : host;
}

function formatDefaultPolicy(policy) {
	if (policy === 'bypass')
		return _('Bypass');
	if (policy === 'block')
		return _('Block');
	return _('Proxy');
}

function renderKeyValueRows(rows) {
	return E('table', { 'class': 'table' }, [
		E('tbody', {}, rows.map(function(row) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, row[0]),
				E('td', { 'class': 'td left' }, row[1])
			]);
		}))
	]);
}

function showSecretModal(title, apiUrl, secretVal, hasSecret) {
	var masked = true;
	var secretText = secretVal || '';
	var errBox = uiHelpers.createErrBox();
	var secretInput = E('input', {
		'id': 'nimbus-api-secret',
		'type': 'password',
		'class': 'cbi-input-password',
		'readonly': 'readonly',
		'style': 'font-family:monospace;',
		'value': secretText
	});

	var urlFieldChildren = [
		E('code', { 'style': 'word-break:break-all;' }, apiUrl || '-')
	];
	if (apiUrl) {
		urlFieldChildren.push(' ', E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': function(ev) {
				errBox.hide();
				uiHelpers.copyWithFeedback(ev.currentTarget, apiUrl, errBox.show);
			}
		}, _('Copy')));
	}

	var rows = [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Endpoint URL')),
			E('div', { 'class': 'cbi-value-field' }, E('div', {}, urlFieldChildren))
		])
	];

	if (hasSecret && secretText) {
		rows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-api-secret' }, _('API Secret')),
			E('div', { 'class': 'cbi-value-field' }, E('div', {}, [
				E('div', { 'class': 'control-group' }, [
					secretInput,
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral',
						'click': function(ev) {
							masked = !masked;
							secretInput.type = masked ? 'password' : 'text';
							dom.content(ev.currentTarget, masked ? _('Show') : _('Hide'));
						}
					}, _('Show')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': function(ev) {
							errBox.hide();
							uiHelpers.copyWithFeedback(ev.currentTarget, secretText, errBox.show);
						}
					}, _('Copy'))
				])
			]))
		]));
	} else {
		rows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('API Secret')),
			E('div', { 'class': 'cbi-value-field' }, E('div', {}, E('em', {},
				hasSecret ? _('Secret is not available in the current runtime configuration.') : _('No API secret is configured.'))))
		]));
	}

	ui.showModal(title, [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, rows),
		E('div', { 'class': 'right' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'click': ui.hideModal
			}, _('Close'))
		])
	], 'cbi-modal');
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return nimbusApi.status();
	},

	render: function(initialStatus) {
		var status = initialStatus || {};
		var actionPending = false;
		var pollInFlight = false;
		var showStartPrereqAlerts = false;

		var alertsBox = E('div', { 'id': 'nimbus-alerts', 'style': 'display:none;' });
		var statusBox = E('div', { 'class': 'cbi-section' });
		var apisBox = E('div', { 'class': 'cbi-section', 'style': 'display:none;' });
		var countersBox = E('div', { 'class': 'cbi-section', 'style': 'display:none;' });
		var dataplaneBox = E('div', { 'class': 'cbi-section', 'style': 'display:none;' });

		function getMissingPrereqs(st) {
			var core = (st && st.core) || {};
			var missing = [];
			if (!st || !st.enabled) {
				missing.push(E('li', {}, [
					E('span', {}, _('Nimbus service is currently disabled in Settings.')),
					' ',
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'settings') }, _('Go to Settings'))
				]));
			}
			if (!core.bin_path) {
				missing.push(E('li', {}, [
					E('span', {}, _('No active sing-box core is configured yet.')),
					' ',
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'core') }, _('Go to Core Management'))
				]));
			} else if (!core.installed) {
				missing.push(E('li', {}, [
					E('span', {}, _('Configured sing-box core binary (%s) is missing or not executable.').format(core.bin_path)),
					' ',
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'core') }, _('Go to Core Management'))
				]));
			}
			if (!st || !st.active_profile) {
				missing.push(E('li', {}, [
					E('span', {}, _('No active sing-box configuration is selected.')),
					' ',
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'settings') }, _('Go to Settings'))
				]));
			} else if (st.active_kind === 'composer' && !(st.composer && st.composer.initialized)) {
				missing.push(E('li', {}, [
					E('span', {}, _('Selected Composer configuration file is missing or not initialized.')),
					' ',
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'config') }, _('Go to Configurations'))
				]));
			}
			return missing;
		}

		function notifyActionError(res) {
			if (!res || res.ok === false) {
				var errText = (res && res.error) ? String(res.error) : '';
				if (!errText || status.last_error !== errText)
					uiHelpers.notifyError(res);
			}
		}

		function runAction(action) {
			if (actionPending)
				return;
			actionPending = true;
			if (action === 'stop')
				showStartPrereqAlerts = false;
			renderAll(status);

			var prep = (action === 'stop')
				? Promise.resolve(null)
				: nimbusApi.status().catch(function() { return null; });

			prep.then(function(fresh) {
				var cur = (fresh && fresh.ok !== false) ? fresh : status;
				if (action !== 'stop') {
					var missing = getMissingPrereqs(cur);
					if (missing.length > 0) {
						actionPending = false;
						showStartPrereqAlerts = true;
						renderAll(cur);
						return;
					}
					showStartPrereqAlerts = false;
				}
				return nimbusApi.serviceAction(action).then(function(res) {
					actionPending = false;
					return refreshStatus().then(function() {
						notifyActionError(res);
					});
				});
			}).catch(function(err) {
				actionPending = false;
				uiHelpers.notifyError(err);
				return refreshStatus();
			});
		}

		function handleClearCache() {
			if (actionPending)
				return;
			var isActive = (status.state === 'running' || status.state === 'preparing' || (status.process && status.process.running));
			var msg = isActive
				? _('Clear the sing-box cache (selected outbounds, rule-set cache, and Fake-IP state)? sing-box will restart briefly to apply.')
				: _('Clear the persisted sing-box cache (selected outbounds, rule-set cache, and Fake-IP state)?');

			uiHelpers.confirmAction(_('Clear sing-box Cache'), msg).then(function(confirmed) {
				if (!confirmed || actionPending)
					return;
				actionPending = true;
				renderAll(status);
				return nimbusApi.clearCache().then(function(res) {
					actionPending = false;
					return refreshStatus().then(function() {
						notifyActionError(res);
					});
				});
			}).catch(function(err) {
				actionPending = false;
				uiHelpers.notifyError(err);
				return refreshStatus();
			});
		}

		function openSecretCredentials(kind, apiInfo, apiUrl) {
			nimbusApi.apiSecret().then(function(res) {
				if (!res || res.ok === false) {
					uiHelpers.notifyError(res);
					return;
				}
				var secret = kind === 'singbox' ? res.singbox_api_secret : res.clash_api_secret;
				var title = kind === 'singbox' ? _('sing-box Native API Credentials') : _('Clash API Credentials');
				showSecretModal(title, apiUrl, secret, apiInfo.has_secret);
			}).catch(function(err) {
				uiHelpers.notifyError(err);
			});
		}

		function renderAlerts(st) {
			var nodes = [];
			var eff = st.effective || {};
			var isStaticGuard = (st.static_guard === true);
			var isInPlaceLockdown = (st.state === 'lockdown' && !isStaticGuard);
			var isLockdownDns = (isInPlaceLockdown && eff.dns_mode === 'dnsmasq_singbox');
			var isLockdownProxyLocal = (isInPlaceLockdown && eff.proxy_local === true);
			var isWaiting = (st.state === 'waiting');
			var logsUrl = L.url('admin', 'services', 'nimbus', 'logs');

			if (isWaiting) {
				var waitChildren = [
					E('p', {}, [
						E('strong', {}, _('Waiting for Upstream DNS:')),
						' ',
						E('span', {}, _('Active configuration uses "local" upstream DNS, but no upstream DNS has been obtained from OpenWrt network interfaces yet. Nimbus will start automatically via hotplug once upstream DNS is available.'))
					])
				];
				if (!st.fail_open) {
					waitChildren.push(E('p', {}, [
						E('strong', {}, _('Fail-Closed Guard Active:')),
						' ',
						E('span', {}, _('LAN forwarding and LAN DNS queries are held closed while waiting so no IP or DNS leaks when WAN comes up. Router management (SSH and LuCI) remains accessible.'))
					]));
				}
				nodes.push(E('div', { 'class': 'alert-message warning' }, waitChildren));
			}

			if (st.state === 'lockdown') {
				var lockChildren = [
					E('p', {}, isStaticGuard
						? [
							E('strong', {}, _('Fail-Closed Static Guard Active:')),
							' ',
							E('span', {}, _('LAN forwarding and LAN DNS queries are blocked to prevent IP and DNS leaks. Router management (SSH and LuCI) and router-local internet access remain available for recovery.')),
							' ',
							E('a', { 'href': logsUrl }, _('View Logs'))
						]
						: [
							E('strong', {}, _('Fail-Closed Lockdown Active:')),
							' ',
							E('span', {}, _('Existing proxy firewall rules remain enforced to prevent IP leaks (bypassed traffic continues directly). Router management (SSH and LuCI) remains accessible.')),
							' ',
							E('a', { 'href': logsUrl }, _('View Logs'))
						])
				];
				if (isLockdownDns) {
					lockChildren.push(E('p', {}, [
						E('strong', {}, _('Router DNS Notice:')),
						' ',
						E('span', {}, _('DNS mode is set to "dnsmasq_singbox", so dnsmasq remains pointed at 127.0.0.1 to prevent DNS leaks. The router itself cannot resolve external domains (for core or subscription updates) until you click "Stop" to restore dnsmasq.'))
					]));
				}
				if (isLockdownProxyLocal) {
					lockChildren.push(E('p', {}, [
						E('strong', {}, _('Router Outbound Notice:')),
						' ',
						E('span', {}, _('Router outbound proxy is enabled, so router-initiated traffic matching proxy rules remains blocked to prevent IP leaks. Click "Stop" to restore direct router outbound access (for core or subscription updates).'))
					]));
				}
				nodes.push(E('div', { 'class': 'alert-message error' }, lockChildren));
			}

			if (st.last_error) {
				nodes.push(E('div', { 'class': 'alert-message error' }, [
					E('strong', {}, _('Last Error:')),
					' ',
					E('span', {}, st.last_error),
					' ',
					E('a', { 'href': logsUrl }, _('View Logs'))
				]));
			}

			var missingPrereqs = getMissingPrereqs(st);
			if (missingPrereqs.length === 0)
				showStartPrereqAlerts = false;
			if (showStartPrereqAlerts && missingPrereqs.length > 0) {
				nodes.push(E('div', { 'class': 'alert-message warning' }, [
					E('strong', {}, _('Service Prerequisites Missing:')),
					E('ul', {}, missingPrereqs)
				]));
			}

			var extraWarnings = (st.warnings || []).filter(function(w) {
				var code = (w && typeof w === 'object') ? w.code : '';
				if (isLockdownDns && code === 'W_LOCKDOWN_DNS')
					return false;
				if (isLockdownProxyLocal && code === 'W_LOCKDOWN_PROXY_LOCAL')
					return false;
				if (isWaiting && code === 'W_UPSTREAM_DNS_PENDING')
					return false;
				return true;
			});
			if (extraWarnings.length > 0) {
				nodes.push(E('div', { 'class': 'alert-message warning' }, [
					E('strong', {}, _('Warnings:')),
					E('ul', {}, extraWarnings.map(function(w) {
						return E('li', {}, nimbusApi.formatWarning(w));
					}))
				]));
			}

			alertsBox.style.display = nodes.length ? '' : 'none';
			dom.content(alertsBox, nodes);
		}

		function renderStatusAndOverview(st) {
			var state = st.state || 'stopped';
			var proc = st.process || {};
			var core = st.core || {};
			var acc = st.access || {};
			var settingsUrl = L.url('admin', 'services', 'nimbus', 'settings');
			var configUrl = L.url('admin', 'services', 'nimbus', 'config');
			var subsUrl = L.url('admin', 'services', 'nimbus', 'subscriptions');
			var coreUrl = L.url('admin', 'services', 'nimbus', 'core');
			var accessUrl = L.url('admin', 'services', 'nimbus', 'access');

			var btnStart = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-apply',
				'disabled': (actionPending || state === 'running' || state === 'preparing') ? 'disabled' : null,
				'click': function() { runAction('start'); }
			}, _('Start'));

			var btnStop = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-negative',
				'disabled': (actionPending || state === 'stopped') ? 'disabled' : null,
				'click': function() { runAction('stop'); }
			}, _('Stop'));

			var btnRestart = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'disabled': (actionPending || state === 'stopped') ? 'disabled' : null,
				'click': function() { runAction('restart'); }
			}, _('Restart'));

			var btnReload = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': (actionPending || state === 'stopped') ? 'disabled' : null,
				'click': function() { runAction('reload'); }
			}, _('Reload'));

			var statusContent = actionPending
				? [ renderStateBadge(state), ' ', E('span', { 'class': 'spinning' }, _('Applying action...')) ]
				: renderStateBadge(state);

			var enabledContent = st.enabled
				? _('Enabled')
				: [ E('em', {}, _('Disabled')), ' — ', E('a', { 'href': settingsUrl }, _('Go to Settings')) ];

			var activeContent;
			if (st.active_profile) {
				var activeName = st.active_name || st.active_profile;
				if (st.active_kind === 'composer') {
					activeContent = [
						E('a', { 'href': configUrl }, activeName),
						' [%s]'.format(_('Composer'))
					];
				} else if (st.active_kind === 'profile') {
					activeContent = [
						E('a', { 'href': subsUrl }, activeName),
						' [%s]'.format(_('Standalone Profile'))
					];
				} else {
					activeContent = [
						E('span', {}, '%s [%s]'.format(activeName, _('Unavailable'))),
						' — ',
						E('a', { 'href': settingsUrl }, _('Go to Settings'))
					];
				}
			} else {
				activeContent = [
					E('em', {}, _('None')),
					' — ',
					E('a', { 'href': settingsUrl }, _('Go to Settings'))
				];
			}

			var coreOriginLabel = core.managed ? _('Managed') : _('System');
			var coreReleaseLabel;
			if (core.managed) {
				coreReleaseLabel = (core.channel === 'prerelease') ? _('Prerelease') : _('Stable');
			} else if (core.release_type === 'prerelease') {
				coreReleaseLabel = _('Prerelease');
			} else if (core.release_type === 'stable') {
				coreReleaseLabel = _('Stable');
			} else {
				coreReleaseLabel = _('Unknown');
			}
			var coreTagLabel = '%s · %s'.format(coreOriginLabel, coreReleaseLabel);
			var coreContent;
			if (core.installed) {
				coreContent = [
					E('a', { 'href': coreUrl }, '%s [%s]'.format(core.version || _('unknown'), coreTagLabel)),
					' ',
					E('code', { 'style': 'word-break:break-all;' }, core.bin_path || '-')
				];
			} else if (core.bin_path) {
				coreContent = [
					E('span', { 'class': 'label warning' }, _('Missing')),
					' ',
					E('code', { 'style': 'word-break:break-all;' }, core.bin_path),
					' — ',
					E('a', { 'href': coreUrl }, _('Go to Core Management'))
				];
			} else {
				coreContent = [
					E('em', {}, _('Not configured')),
					' — ',
					E('a', { 'href': coreUrl }, _('Go to Core Management'))
				];
			}

			var accessContent;
			if (acc.enabled === false) {
				accessContent = E('a', { 'href': accessUrl }, _('Disabled'));
			} else {
				var accDetail = _('Default: %s · Rules: %d · Devices: %d (IPv4: %d, IPv6: %d, Domains: %d)').format(
					formatDefaultPolicy(acc.default_policy),
					acc.rule_count || 0,
					acc.device_count || 0,
					acc.v4_count || 0,
					acc.v6_count || 0,
					acc.domain_count || 0
				);
				if (acc.lan_device_mode === 'default_bypass')
					accDetail = '%s · %s'.format(accDetail, _('Bypass Unmatched Devices (Direct)'));
				accessContent = [
					E('a', { 'href': accessUrl }, _('Enabled')),
					' · ',
					E('span', {}, accDetail)
				];
			}

			var rows = [
				[ _('Status'), statusContent ],
				[ _('Actions'), [ btnStart, ' ', btnStop, ' ', btnRestart, ' ', btnReload ] ]
			];

			if (proc.running) {
				rows.push(
					[ _('Process'), _('Running (PID %d)').format(proc.pid) ],
					[ _('Uptime'), nimbusApi.formatUptime(proc.uptime) ],
					[ _('Memory (RSS)'), nimbusApi.formatBytes((proc.rss_kb || 0) * 1024) ]
				);
			} else if (state !== 'stopped') {
				rows.push([ _('Process'), _('Not running') ]);
			}

			rows.push(
				[ _('Boot / UCI Enabled'), enabledContent ],
				[ _('Active Configuration'), activeContent ]
			);

			if (st.active_kind === 'composer') {
				var comp = st.composer || {};
				var compLabel = (comp && comp.initialized)
					? _('%d node sets · %d nodes · %d groups').format(
						comp.node_sets || 0,
						comp.extracted_nodes || 0,
						comp.groups || 0
					)
					: _('Not initialized');
				rows.push([ _('Composer Summary'), compLabel ]);
			}

			var cache = st.cache || {};
			var hasCache = (cache.source === 'runtime' || cache.source === 'persisted');
			var cacheLabel;
			if (cache.source === 'runtime')
				cacheLabel = nimbusApi.formatBytes(cache.size || 0);
			else if (cache.source === 'persisted')
				cacheLabel = '%s (%s)'.format(nimbusApi.formatBytes(cache.size || 0), _('Persisted'));
			else
				cacheLabel = E('em', {}, _('Empty'));

			var btnClearCache = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'disabled': (actionPending || !hasCache) ? 'disabled' : null,
				'click': handleClearCache
			}, _('Clear Cache'));

			var cacheContent = [ cacheLabel, ' ', btnClearCache ];

			rows.push(
				[ _('Network Topology'), st.topology === 'side' ? _('Side Router (Auto)') : _('Main Router (Auto)') ],
				[ _('Proxy Mode'), formatProxyMode(st.proxy_mode) ],
				[ _('Failure Policy'), st.fail_open ? _('Fail-Open (Direct Fallback)') : _('Fail-Closed (Lockdown)') ],
				[ _('sing-box Core'), coreContent ],
				[ _('Access Control'), accessContent ],
				[ _('sing-box Cache'), cacheContent ]
			);

			dom.content(statusBox, [
				E('h3', {}, _('Service Status')),
				renderKeyValueRows(rows)
			]);
		}

		function renderDataplane(st) {
			var state = st.state || 'stopped';
			if (state === 'stopped') {
				dataplaneBox.style.display = 'none';
				dom.content(dataplaneBox, []);
				return;
			}

			var eff = st.effective || {};
			var src = eff.inbound_sources || {};
			var fk = eff.fakeip || {};

			function fmtPortSource(port, s) {
				if (!port)
					return '-';
				var tag = s === 'user' ? _('user inbound') : (s === 'auto' ? _('auto-injected') : '');
				return tag ? '%d (%s)'.format(port, tag) : String(port);
			}

			var fakeipParts = [];
			if (fk.ipv4 && fk.ipv4.length)
				fakeipParts.push('IPv4: ' + fk.ipv4.join(', '));
			if (fk.ipv6 && fk.ipv6.length)
				fakeipParts.push('IPv6: ' + fk.ipv6.join(', '));

			var dnsText;
			if (eff.dns_mode === 'dnsmasq_singbox') {
				dnsText = eff.dns_port
					? _('dnsmasq -> sing-box (127.0.0.1:%d)').format(eff.dns_port)
					: _('dnsmasq -> Local sing-box DNS');
			} else if (eff.dns_mode === 'dnsmasq_custom') {
				dnsText = _('dnsmasq -> Custom Upstreams');
			} else if (eff.dns_mode && eff.dns_mode !== 'none') {
				dnsText = eff.dns_mode;
			} else {
				dnsText = _('Do Not Manage (Keep Existing dnsmasq)');
			}

			var proxyLocalText = _('Disabled');
			if (eff.proxy_local === true) {
				proxyLocalText = (eff.skgid != null)
					? _('%s (skgid %d)').format(_('Enabled'), eff.skgid)
					: _('%s (SO_MARK only)').format(_('Enabled'));
			}

			var upstreamDnsText = null;
			if (state === 'running' && eff.local_dns_source === 'wan' && eff.local_dns_server) {
				upstreamDnsText = eff.local_dns_interface
					? '%s (%s)'.format(eff.local_dns_server, eff.local_dns_interface)
					: eff.local_dns_server;
			} else if (state === 'waiting') {
				upstreamDnsText = _('Waiting for OpenWrt interface DNS');
			}

			var lanText = nimbusApi.formatLanInterfaces(eff.lan_interfaces, eff.lan_ifaces) || '-';

			var dpRows = [
				[ _('LAN Interfaces'), lanText ]
			];
			if (Array.isArray(eff.wan_interfaces) && eff.wan_interfaces.length > 0)
				dpRows.push([ _('WAN Interfaces'), eff.wan_interfaces.join(', ') ]);
			dpRows.push(
				[ _('TCP Redirect Port'), fmtPortSource(eff.redirect_port, src.redirect) ],
				[ _('UDP TPROXY Port'), fmtPortSource(eff.tproxy_port, src.tproxy) ],
				[ _('Outbound Mark'), eff.outbound_mark || '-' ],
				[ _('Router Outbound Proxy'), proxyLocalText ],
				[ _('DNS Takeover'), dnsText ]
			);
			if (upstreamDnsText)
				dpRows.push([ _('Upstream Direct DNS'), upstreamDnsText ]);
			dpRows.push([ _('Fake-IP Ranges'), fakeipParts.length ? fakeipParts.join(' | ') : _('None detected') ]);

			dataplaneBox.style.display = '';
			dom.content(dataplaneBox, [
				E('h3', {}, _('Effective Data Plane')),
				renderKeyValueRows(dpRows)
			]);
		}

		function renderCounters(st) {
			var state = st.state || 'stopped';
			if (state === 'stopped' || (state === 'waiting' && st.fail_open) || (state === 'preparing' && !st.static_guard)) {
				countersBox.style.display = 'none';
				dom.content(countersBox, []);
				return;
			}

			var cnt = st.counters || {};
			var rows = [];
			if (st.static_guard === true) {
				rows.push([ _('Lockdown Rejected'), _('%d packets').format(cnt.lockdown_rejected_packets || 0) ]);
			} else {
				rows = [
					[ _('TCP Proxied'), _('%d packets (%s)').format(cnt.tcp_packets || 0, nimbusApi.formatBytes(cnt.tcp_bytes || 0)) ],
					[ _('UDP Proxied'), _('%d packets (%s)').format(cnt.udp_packets || 0, nimbusApi.formatBytes(cnt.udp_bytes || 0)) ],
					[ _('Access Control Blocked'), _('%d packets (%s)').format(cnt.acl_blocked_packets || 0, nimbusApi.formatBytes(cnt.acl_blocked_bytes || 0)) ]
				];
				if ((cnt.lockdown_rejected_packets || 0) > 0)
					rows.push([ _('Lockdown Rejected'), _('%d packets').format(cnt.lockdown_rejected_packets || 0) ]);
			}

			countersBox.style.display = '';
			dom.content(countersBox, [
				E('h3', {}, _('nftables Traffic Counters')),
				renderKeyValueRows(rows)
			]);
		}

		function renderApiCard(title, kind, apiInfo, uiPathSuffix, openLabel) {
			var apiUrl = nimbusApi.buildApiUrl(apiInfo, '');
			var openUrl = nimbusApi.buildApiUrl(apiInfo, uiPathSuffix);
			var flags = [];
			if (apiInfo.loopback_only)
				flags.push(E('span', { 'class': 'label notice' }, _('Loopback Only')));
			if (apiInfo.no_secret)
				flags.push(E('span', { 'class': 'label notice' }, _('No Secret')));
			if (apiInfo.has_secret)
				flags.push(E('span', { 'class': 'label success' }, _('Secret Protected')));

			var buttons = [];
			var canOpen = (kind === 'singbox')
				? (apiInfo.dashboard_enabled && !apiInfo.loopback_only && openUrl)
				: (apiInfo.external_ui && !apiInfo.loopback_only && openUrl);

			if (canOpen) {
				buttons.push(E('a', {
					'class': 'btn cbi-button cbi-button-apply',
					'href': openUrl,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, openLabel));
			}

			buttons.push(E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': function() { openSecretCredentials(kind, apiInfo, apiUrl); }
			}, _('Reveal / Copy Credentials')));

			var flagNodes = [];
			flags.forEach(function(el, i) {
				if (i > 0)
					flagNodes.push(' ');
				flagNodes.push(el);
			});

			var btnNodes = [];
			buttons.forEach(function(el, i) {
				if (i > 0)
					btnNodes.push(' ');
				btnNodes.push(el);
			});

			var rows = [
				[ _('Listen Address'), formatListenAddress(apiInfo.listen, apiInfo.port) ],
				[ _('Status Flags'), flagNodes.length ? flagNodes : '-' ]
			];
			if (kind === 'singbox') {
				rows.push([ _('Built-in Dashboard'), apiInfo.dashboard_enabled ? _('Enabled (%s)').format(apiInfo.dashboard_path || '/dashboard/') : _('Disabled') ]);
			} else {
				rows.push([ _('External UI'), apiInfo.external_ui ? _('Configured') : _('Disabled') ]);
			}
			rows.push([ _('Actions'), btnNodes ]);

			return E('div', { 'class': 'cbi-section' }, [
				E('h4', {}, title),
				renderKeyValueRows(rows)
			]);
		}

		function renderApis(st) {
			if ((st.state || 'stopped') !== 'running') {
				apisBox.style.display = 'none';
				dom.content(apisBox, []);
				return;
			}

			var apis = st.apis || {};
			var sb = apis.singbox_api || {};
			var ca = apis.clash_api || {};
			var cards = [];

			if (sb.detected)
				cards.push(renderApiCard(_('sing-box Native API'), 'singbox', sb, sb.dashboard_path || '/dashboard/', _('Open Dashboard')));
			if (ca.detected)
				cards.push(renderApiCard(_('Clash API'), 'clash', ca, '/ui/', _('Open External UI')));

			apisBox.style.display = '';
			if (cards.length > 0) {
				dom.content(apisBox, [ E('h3', {}, _('Control APIs & Dashboards')) ].concat(cards));
			} else {
				dom.content(apisBox, [
					E('h3', {}, _('Control APIs & Dashboards')),
					E('div', { 'class': 'cbi-section-descr' }, _('Not configured in the active configuration.'))
				]);
			}
		}

		var lastKeys = {
			alerts: null,
			status: null,
			apis: null,
			counters: null,
			dataplane: null
		};

		function updateSectionIfChanged(keyName, slice, renderFn, st) {
			var nextKey = JSON.stringify(slice);
			if (lastKeys[keyName] === nextKey)
				return;
			lastKeys[keyName] = nextKey;
			renderFn(st);
		}

		function renderAll(st) {
			status = st || {};
			updateSectionIfChanged('alerts', [
				status.state, status.static_guard, status.enabled, status.fail_open,
				status.last_error, status.warnings, status.effective,
				status.core && status.core.bin_path,
				status.core && status.core.installed,
				status.active_profile, status.active_kind,
				status.composer && status.composer.initialized,
				showStartPrereqAlerts
			], renderAlerts, status);
			updateSectionIfChanged('status', [
				status.state, status.enabled, status.fail_open,
				status.topology, status.proxy_mode, status.active_profile,
				status.active_kind, status.active_name, status.core, status.process,
				status.cache, status.access, status.composer, actionPending
			], renderStatusAndOverview, status);
			updateSectionIfChanged('apis', [ status.state, status.apis ], renderApis, status);
			updateSectionIfChanged('counters', [
				status.state, status.fail_open, status.static_guard, status.counters
			], renderCounters, status);
			updateSectionIfChanged('dataplane', [
				status.state, status.effective
			], renderDataplane, status);
		}

		function refreshStatus() {
			return nimbusApi.status().then(function(st) {
				if (st && st.ok !== false)
					renderAll(st);
				else
					renderAll(status);
			}).catch(function() {
				renderAll(status);
			});
		}

		renderAll(status);

		poll.add(function() {
			if (pollInFlight || actionPending)
				return Promise.resolve();
			pollInFlight = true;
			return nimbusApi.status().then(function(st) {
				pollInFlight = false;
				if (st && st.ok !== false)
					renderAll(st);
			}, function() {
				pollInFlight = false;
			});
		}, 3);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Overview')),
			alertsBox,
			statusBox,
			apisBox,
			countersBox,
			dataplaneBox
		]);
	}
});
