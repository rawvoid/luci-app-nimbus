'use strict';
'require view';
'require dom';
'require poll';
'require ui';
'require nimbus.api as nimbusApi';

function renderStateBadge(state) {
	switch (state) {
	case 'running':
		return E('span', { 'class': 'label' }, _('Running'));
	case 'preparing':
		return E('span', { 'class': 'label notice' }, _('Preparing'));
	case 'waiting':
		return E('span', { 'class': 'label notice' }, _('Waiting for Upstream DNS'));
	case 'lockdown':
		return E('span', { 'class': 'label warning' }, _('Lockdown'));
	default:
		return E('em', {}, _('Stopped'));
	}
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

function showSecretModal(title, url, secretVal, hasSecret) {
	var masked = true;
	var secretText = secretVal || '';
	var errBox = nimbusApi.createErrBox();
	var secretInput = E('input', {
		'id': 'nimbus-api-secret',
		'type': 'password',
		'class': 'cbi-input-text',
		'readonly': 'readonly',
		'style': 'font-family:monospace;',
		'value': secretText
	});

	var urlFieldChildren = [
		E('code', { 'style': 'word-break:break-all;' }, url || '-')
	];
	if (url) {
		urlFieldChildren.push(' ', E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'click': function(ev) {
				errBox.hide();
				nimbusApi.copyWithFeedback(ev.currentTarget, url, errBox.show);
			}
		}, _('Copy')));
	}

	var rows = [
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Endpoint URL')),
			E('div', { 'class': 'cbi-value-field' }, urlFieldChildren)
		])
	];

	if (hasSecret && secretText) {
		rows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title', 'for': 'nimbus-api-secret' }, _('API Secret')),
			E('div', { 'class': 'cbi-value-field' }, [
				E('div', { 'class': 'control-group' }, [
					secretInput,
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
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
							nimbusApi.copyWithFeedback(ev.currentTarget, secretText, errBox.show);
						}
					}, _('Copy'))
				])
			])
		]));
	} else {
		rows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('API Secret')),
			E('div', { 'class': 'cbi-value-field' }, E('em', {},
				hasSecret ? _('Secret is not available in the current runtime configuration.') : _('No API secret is configured.')))
		]));
	}

	ui.showModal(title, [
		errBox.el,
		E('div', { 'class': 'cbi-section-node' }, rows),
		E('div', { 'class': 'right' }, [
			E('button', {
				'type': 'button',
				'class': 'btn cbi-button',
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
		var controlBox = E('div', { 'class': 'cbi-section' });
		var telemetryBox = E('div', { 'class': 'cbi-section' });
		var dataplaneBox = E('div', { 'class': 'cbi-section' });
		var countersBox = E('div', { 'class': 'cbi-section' });
		var apisBox = E('div', { 'class': 'cbi-section' });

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
			if (!core.installed) {
				missing.push(E('li', {}, [
					E('span', {}, _('sing-box core binary is not installed yet.')),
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
					E('a', { 'href': L.url('admin', 'services', 'nimbus', 'config') }, _('Go to Config'))
				]));
			}
			return missing;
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
						if (!res || res.ok === false) {
							var errText = (res && res.error) ? String(res.error) : '';
							if (!errText || status.last_error !== errText)
								nimbusApi.notifyError(res);
						}
					});
				});
			}).catch(function(err) {
				actionPending = false;
				nimbusApi.notifyError(err);
				return refreshStatus();
			});
		}

		function openSecretCredentials(kind, apiInfo, url) {
			nimbusApi.apiSecret().then(function(res) {
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					return;
				}
				var secret = kind === 'singbox' ? res.singbox_api_secret : res.clash_api_secret;
				var title = kind === 'singbox' ? _('sing-box Native API Credentials') : _('Clash API Credentials');
				showSecretModal(title, url, secret, apiInfo.has_secret);
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function renderAlerts(st) {
			var nodes = [];
			var eff = st.effective || {};
			var isLockdownDns = (st.state === 'lockdown' && eff.dns_mode === 'dnsmasq_singbox');
			var isWaiting = (st.state === 'waiting');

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
						E('span', {}, _('Non-bypass LAN forwarding is held closed while waiting so no traffic leaks when WAN comes up. Router management (SSH and LuCI) remains accessible.'))
					]));
					if (eff.dns_mode === 'dnsmasq_singbox') {
						waitChildren.push(E('p', {}, [
							E('strong', {}, _('Router DNS Notice:')),
							' ',
							E('span', {}, _('DNS mode is set to "dnsmasq_singbox", so dnsmasq remains pointed at 127.0.0.1 to prevent DNS leaks. The router itself cannot resolve external domains (for core or subscription updates) until you click "Stop" to restore dnsmasq.'))
						]));
					}
				}
				nodes.push(E('div', { 'class': 'alert-message warning' }, waitChildren));
			}

			if (st.state === 'lockdown') {
				var lockChildren = [
					E('p', {}, [
						E('strong', {}, _('Fail-Closed Lockdown Active:')),
						' ',
						E('span', {}, _('Non-bypass LAN forwarding traffic is blocked to prevent IP leaks. Router management (SSH and LuCI) remains accessible.'))
					])
				];
				if (isLockdownDns) {
					lockChildren.push(E('p', {}, [
						E('strong', {}, _('Router DNS Notice:')),
						' ',
						E('span', {}, _('DNS mode is set to "dnsmasq_singbox", so dnsmasq remains pointed at 127.0.0.1 to prevent DNS leaks. The router itself cannot resolve external domains (for core or subscription updates) until you click "Stop" to restore dnsmasq.'))
					]));
				}
				nodes.push(E('div', { 'class': 'alert-message error' }, lockChildren));
			}

			if (st.last_error) {
				nodes.push(E('div', { 'class': 'alert-message error' }, [
					E('strong', {}, _('Last Error:')),
					' ',
					E('span', {}, st.last_error)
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
				if (isLockdownDns && String(w).indexOf('LOCKDOWN active while dns.mode="dnsmasq_singbox"') >= 0)
					return false;
				if (isWaiting && String(w).indexOf('No upstream DNS detected from OpenWrt network interfaces yet') >= 0)
					return false;
				return true;
			});
			if (extraWarnings.length > 0) {
				nodes.push(E('div', { 'class': 'alert-message warning' }, [
					E('strong', {}, _('Warnings:')),
					E('ul', {}, extraWarnings.map(function(w) {
						return E('li', {}, String(w));
					}))
				]));
			}

			alertsBox.style.display = nodes.length ? '' : 'none';
			dom.content(alertsBox, nodes);
		}

		function renderControlAndTelemetry(st) {
			var state = st.state || 'stopped';
			var proc = st.process || {};
			var core = st.core || {};
			var activeLabel = _('None');
			if (st.active_profile) {
				var activeKindText = (st.active_kind === 'composer')
					? _('Composer')
					: (st.active_kind === 'profile' ? _('Standalone Profile') : _('Unavailable'));
				activeLabel = '%s [%s]'.format(st.active_name || st.active_profile, activeKindText);
			}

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

			dom.content(controlBox, [
				E('h3', {}, _('Service Status')),
				renderKeyValueRows([
					[ _('Status'), statusContent ]
				]),
				E('div', { 'class': 'cbi-section-create' }, [
					btnStart, btnStop, btnRestart, btnReload
				])
			]);

			var coreChannelLabel = (core.channel === 'prerelease') ? _('Prerelease') : _('Stable');
			var coreText = core.installed
				? '%s [%s] (%s)'.format(core.version || _('unknown'), coreChannelLabel, core.bin_path || '-')
				: '%s [%s] (%s)'.format(_('Not installed'), coreChannelLabel, core.bin_path || '-');

			var procText = proc.running
				? _('Running (PID %d)').format(proc.pid)
				: _('Not running');

			var isComposerActive = (st.active_kind === 'composer');
			var comp = st.composer || {};
			var compLabel = (comp && comp.initialized)
				? _('%d node sets · %d nodes · %d groups').format(
					comp.node_sets || 0,
					comp.extracted_nodes || 0,
					comp.groups || 0
				)
				: _('Not initialized');

			var telemetryRows = [
				[ _('Boot / UCI Enabled'), st.enabled ? _('Enabled') : _('Disabled') ],
				[ _('Active Configuration'), activeLabel ]
			];
			if (isComposerActive)
				telemetryRows.push([ _('Composer Summary'), compLabel ]);
			telemetryRows.push(
				[ _('Network Topology'), st.topology === 'side' ? _('Side Router') : _('Main Router') ],
				[ _('Proxy Mode'), st.proxy_mode || 'tproxy_redirect' ],
				[ _('Failure Policy'), st.fail_open ? _('Fail-Open (Direct Fallback)') : _('Fail-Closed (Lockdown)') ],
				[ _('sing-box Core'), coreText ],
				[ _('Process'), procText ],
				[ _('Uptime'), proc.running ? nimbusApi.formatUptime(proc.uptime) : '-' ],
				[ _('Memory (RSS)'), proc.running ? nimbusApi.formatBytes((proc.rss_kb || 0) * 1024) : '-' ]
			);

			dom.content(telemetryBox, [
				E('h3', {}, _('Runtime Overview')),
				renderKeyValueRows(telemetryRows)
			]);
		}

		function renderDataplane(st) {
			var eff = st.effective || {};
			var src = eff.inbound_sources || {};
			var fk = eff.fakeip || {};
			var acc = st.access || {};

			function fmtPortSource(port, s) {
				if (!port)
					return '-';
				var tag = s === 'user' ? _('user inbound') : (s === 'auto' ? _('auto-injected') : '');
				return tag ? '%d (%s)'.format(port, tag) : String(port);
			}

			function fmtDefaultPolicy(p) {
				if (p === 'bypass')
					return _('Bypass');
				if (p === 'block')
					return _('Block');
				return _('Proxy');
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

			var accessText = _('%s · Default: %s · Rules: %d · Devices: %d (IPv4: %d, IPv6: %d, Domains: %d)').format(
				acc.enabled !== false ? _('Enabled') : _('Disabled'),
				fmtDefaultPolicy(acc.default_policy),
				acc.rule_count || 0,
				acc.device_count || 0,
				acc.v4_count || 0,
				acc.v6_count || 0,
				acc.domain_count || 0
			);

			var upstreamDnsText = null;
			if (st.state === 'running' && eff.local_dns_source === 'wan' && eff.local_dns_server) {
				upstreamDnsText = eff.local_dns_interface
					? '%s (%s)'.format(eff.local_dns_server, eff.local_dns_interface)
					: eff.local_dns_server;
			} else if (st.state === 'waiting') {
				upstreamDnsText = _('Waiting for OpenWrt interface DNS');
			}

			var dpRows = [
				[ _('TCP Redirect Port'), fmtPortSource(eff.redirect_port, src.redirect) ],
				[ _('UDP TPROXY Port'), fmtPortSource(eff.tproxy_port, src.tproxy) ],
				[ _('Outbound Mark'), eff.outbound_mark || '-' ],
				[ _('Router Outbound Proxy'), proxyLocalText ],
				[ _('DNS Takeover'), dnsText ]
			];
			if (upstreamDnsText)
				dpRows.push([ _('Upstream Direct DNS'), upstreamDnsText ]);
			dpRows.push(
				[ _('Fake-IP Ranges'), fakeipParts.length ? fakeipParts.join(' | ') : _('None detected') ],
				[ _('Access Control'), accessText ]
			);

			dom.content(dataplaneBox, [
				E('h3', {}, _('Effective Data Plane & Access Control')),
				renderKeyValueRows(dpRows)
			]);
		}

		function renderCounters(st) {
			var cnt = st.counters || {};
			var rows = [
				[ _('TCP Proxied'), _('%d packets (%s)').format(cnt.tcp_packets || 0, nimbusApi.formatBytes(cnt.tcp_bytes || 0)) ],
				[ _('UDP Proxied'), _('%d packets (%s)').format(cnt.udp_packets || 0, nimbusApi.formatBytes(cnt.udp_bytes || 0)) ],
				[ _('Access Control Blocked'), _('%d packets (%s)').format(cnt.acl_blocked_packets || 0, nimbusApi.formatBytes(cnt.acl_blocked_bytes || 0)) ],
				[ _('Lockdown Rejected'), _('%d packets').format(cnt.lockdown_rejected_packets || 0) ]
			];
			if ((cnt.tun_packets || 0) > 0 || (cnt.tun_bytes || 0) > 0) {
				rows.splice(2, 0, [
					_('TUN Proxied'),
					_('%d packets (%s)').format(cnt.tun_packets || 0, nimbusApi.formatBytes(cnt.tun_bytes || 0))
				]);
			}

			dom.content(countersBox, [
				E('h3', {}, _('nftables Traffic Counters')),
				renderKeyValueRows(rows)
			]);
		}

		function renderApiCard(title, kind, apiInfo, pathSuffix, openLabel) {
			if (!apiInfo || !apiInfo.detected) {
				return E('div', { 'class': 'cbi-section' }, [
					E('h4', {}, title),
					E('div', { 'class': 'cbi-section-descr' }, _('Not configured in the active configuration.'))
				]);
			}

			var url = nimbusApi.buildApiUrl(apiInfo, pathSuffix);
			var flags = [];
			if (apiInfo.loopback_only)
				flags.push(E('span', { 'class': 'label notice' }, _('Loopback Only')));
			if (apiInfo.no_secret)
				flags.push(E('span', { 'class': 'label notice' }, _('No Secret Configured')));
			if (apiInfo.has_secret)
				flags.push(E('span', { 'class': 'label' }, _('Secret Protected')));

			var buttons = [];
			var canOpen = (kind === 'singbox')
				? (apiInfo.dashboard_enabled && !apiInfo.loopback_only && url)
				: (apiInfo.external_ui && !apiInfo.loopback_only && url);

			if (canOpen) {
				buttons.push(E('a', {
					'class': 'btn cbi-button cbi-button-apply',
					'href': url,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, openLabel));
			}

			buttons.push(E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'click': function() { openSecretCredentials(kind, apiInfo, url); }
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
				[ _('Listen Address'), '%s:%s'.format(apiInfo.listen || '-', apiInfo.port != null ? apiInfo.port : '-') ],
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
			var apis = st.apis || {};
			var sb = apis.singbox_api || {};
			var ca = apis.clash_api || {};

			dom.content(apisBox, [
				E('h3', {}, _('Control APIs & Dashboards')),
				renderApiCard(_('sing-box Native API'), 'singbox', sb, sb.dashboard_path || '/dashboard/', _('Open Dashboard')),
				renderApiCard(_('Clash API'), 'clash', ca, '/ui/', _('Open External UI'))
			]);
		}

		function renderAll(st) {
			status = st || {};
			renderAlerts(status);
			renderControlAndTelemetry(status);
			renderDataplane(status);
			renderCounters(status);
			renderApis(status);
		}

		function refreshStatus() {
			return nimbusApi.status().then(function(st) {
				if (st && st.ok !== false)
					renderAll(st);
			}).catch(function() {});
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
			controlBox,
			telemetryBox,
			countersBox,
			dataplaneBox,
			apisBox
		]);
	}
});
