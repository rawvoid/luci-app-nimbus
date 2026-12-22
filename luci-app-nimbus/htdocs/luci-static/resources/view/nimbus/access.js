'use strict';
'require view';
'require dom';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.access_shared as accessShared';
'require nimbus.access_rules as accessRules';
'require nimbus.access_devices as accessDevices';
'require nimbus.access_sources as accessSources';

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return Promise.all([
			nimbusApi.accessStatus(),
			nimbusApi.getHostHints().catch(function() { return {}; })
		]);
	},

	render: function(loaded) {
		var initialStatus = (loaded && loaded[0]) ? loaded[0] : null;
		var hostHints = (loaded && loaded[1] && typeof loaded[1] === 'object') ? loaded[1] : {};

		if (initialStatus && initialStatus.ok === false)
			uiHelpers.notifyError(initialStatus);

		var statusData = (initialStatus && initialStatus.ok !== false) ? initialStatus : {
			access: {
				enabled: true,
				default_policy: 'proxy',
				lan_device_mode: 'default_proxy',
				auto_update: true,
				update_cron: nimbusApi.DEFAULT_UPDATE_CRON
			},
			capabilities: { dnsmasq_nftset: true },
			rules: [],
			devices: [],
			sources: []
		};

		var VALID_TABS = [ 'rules', 'devices', 'sources' ];
		var initHashTab = String(window.location.hash || '').replace(/^#/, '');
		var activeTab = VALID_TABS.indexOf(initHashTab) >= 0 ? initHashTab : 'rules';
		var busy = false;
		var policyDraft = {};
		var tabErrBox = uiHelpers.createErrBox();

		var bannerBox = E('div', { 'style': 'display:none;' });
		var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
		var tabPanel = E('div', { 'class': 'cbi-section' });

		function isPolicyDirty(keys) {
			var cur = statusData.access || {};
			var defaults = {
				enabled: cur.enabled !== false,
				default_policy: cur.default_policy || 'proxy',
				lan_device_mode: cur.lan_device_mode || 'default_proxy',
				auto_update: cur.auto_update !== false,
				update_cron: cur.update_cron || nimbusApi.DEFAULT_UPDATE_CRON
			};
			return keys.some(function(k) {
				if (!(k in policyDraft))
					return false;
				if (k === 'update_cron')
					return String(policyDraft[k] || '').trim() !== String(defaults[k] || '').trim();
				return policyDraft[k] !== defaults[k];
			});
		}

		function setActiveTabHash(tabId) {
			if (!window.history || typeof window.history.replaceState !== 'function')
				return;
			window.history.replaceState(null, '', '#' + tabId);
		}

		function showTabError(msg) {
			tabErrBox.show(msg);
			if (tabErrBox.el && typeof tabErrBox.el.scrollIntoView === 'function')
				tabErrBox.el.scrollIntoView({ block: 'nearest' });
		}

		function getSourceById(id) {
			var list = statusData.sources || [];
			for (var i = 0; i < list.length; i++) {
				if (list[i].id === id)
					return list[i];
			}
			return null;
		}

		function getRuleById(id) {
			var list = statusData.rules || [];
			for (var i = 0; i < list.length; i++) {
				if (list[i].id === id)
					return list[i];
			}
			return null;
		}

		function refreshStatus() {
			return nimbusApi.accessStatus().then(function(res) {
				if (!res || res.ok === false) {
					uiHelpers.notifyError(res);
					renderAll();
					return;
				}
				statusData = res;
				renderAll();
			}).catch(function(err) {
				uiHelpers.notifyError(err);
				renderAll();
			});
		}

		function runBusyMutation(rpcFn) {
			if (busy)
				return;
			tabErrBox.hide();
			busy = true;
			renderActiveTab();
			Promise.resolve().then(rpcFn).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					uiHelpers.notifyError(res);
					renderActiveTab();
					return;
				}
				accessShared.notifyReloadWarnings(res);
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				uiHelpers.notifyError(err);
				renderActiveTab();
			});
		}

		function reorderItems(target, list, idx, delta) {
			var items = list || [];
			var targetIdx = idx + delta;
			if (busy || targetIdx < 0 || targetIdx >= items.length)
				return;

			var ids = items.map(function(item) { return item.id; });
			var tmp = ids[idx];
			ids[idx] = ids[targetIdx];
			ids[targetIdx] = tmp;

			runBusyMutation(function() {
				return nimbusApi.accessReorder(target, ids);
			});
		}

		function renderOrderCell(target, list, idx) {
			return uiHelpers.renderOrderCell(idx, list.length, busy, function(delta) {
				reorderItems(target, list, idx, delta);
			});
		}

		function confirmAndDelete(title, message, rpcFn) {
			if (busy)
				return;
			uiHelpers.confirmAction(title, message).then(function(yes) {
				if (!yes || busy)
					return;
				tabErrBox.hide();
				busy = true;
				renderActiveTab();
				return Promise.resolve().then(rpcFn).then(function(res) {
					busy = false;
					if (!res || res.ok === false)
						uiHelpers.notifyError(res);
					else
						accessShared.notifyReloadWarnings(res);
					return refreshStatus();
				});
			}).catch(function(err) {
				busy = false;
				uiHelpers.notifyError(err);
				renderActiveTab();
			});
		}

		function savePolicyPatch(patch, focusEl) {
			if (busy)
				return Promise.resolve(false);

			tabErrBox.hide();
			var cur = statusData.access || {};
			var cronExpr = ('update_cron' in patch)
				? String(patch.update_cron || '').trim()
				: String(cur.update_cron || nimbusApi.DEFAULT_UPDATE_CRON).trim();
			if (!cronExpr) {
				showTabError(_('Cron expression must have 5 valid fields (e.g. "30 3 * * *").'));
				if (focusEl && typeof focusEl.focus === 'function')
					focusEl.focus();
				return Promise.resolve(false);
			}

			var next = {
				enabled: ('enabled' in patch) ? patch.enabled : (cur.enabled !== false),
				default_policy: patch.default_policy || cur.default_policy || 'proxy',
				lan_device_mode: patch.lan_device_mode || cur.lan_device_mode || 'default_proxy',
				auto_update: ('auto_update' in patch) ? patch.auto_update : (cur.auto_update !== false),
				update_cron: cronExpr
			};

			Object.keys(patch).forEach(function(k) {
				policyDraft[k] = patch[k];
			});
			busy = true;
			renderActiveTab();

			return Promise.resolve().then(function() {
				return nimbusApi.accessPolicySave(next);
			}).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					renderActiveTab();
					showTabError(nimbusApi.formatError(res));
					return false;
				}
				Object.keys(patch).forEach(function(k) {
					delete policyDraft[k];
				});
				accessShared.notifyReloadWarnings(res);
				return refreshStatus().then(function() { return true; });
			}).catch(function(err) {
				busy = false;
				renderActiveTab();
				showTabError(nimbusApi.formatError(err));
				return false;
			});
		}

		function renderBanners() {
			var nodes = [];
			var cap = statusData.capabilities || {};
			var acc = statusData.access || {};
			var rules = statusData.rules || [];

			if (acc.enabled !== false && cap.dnsmasq_nftset === false) {
				var needsNftset = rules.some(function(r) {
					if (!r || r.enabled === false)
						return false;
					if (r.policy !== 'bypass' && r.policy !== 'proxy')
						return false;
					if (r.match_type === 'domain')
						return true;
					if (r.match_type === 'list') {
						var src = getSourceById(r.list_id);
						return Boolean(src && src.format === 'domain');
					}
					return false;
				});
				if (needsNftset) {
					nodes.push(E('div', { 'class': 'alert-message warning' }, [
						E('strong', {}, _('dnsmasq-full Required for Domain Bypass / Proxy:')),
						' ',
						E('span', {}, _('The installed dnsmasq binary was compiled without nftset support. Domain Block (NXDOMAIN) rules still work, but Domain Bypass and Domain Proxy rules require installing dnsmasq-full so resolved IPs can be dynamically populated into nftables sets.'))
					]));
				}
			}

			bannerBox.style.display = nodes.length ? '' : 'none';
			dom.content(bannerBox, nodes);
		}

		function renderTabMenu() {
			var rulesCount = (statusData.rules || []).length;
			var devCount = (statusData.devices || []).length;
			var srcCount = (statusData.sources || []).length;
			var tabs = [
				{ id: 'rules', label: _('Traffic Rules (%d)').format(rulesCount) },
				{ id: 'devices', label: _('LAN Devices (%d)').format(devCount) },
				{ id: 'sources', label: _('IP & Domain Lists (%d)').format(srcCount) }
			];
			dom.content(tabMenu, tabs.map(function(t) {
				var isAct = (t.id === activeTab);
				return E('li', { 'class': isAct ? 'cbi-tab' : 'cbi-tab-disabled', 'data-tab': t.id }, [
					E('a', {
						'href': '#',
						'click': function(ev) {
							ev.preventDefault();
							if (activeTab !== t.id) {
								activeTab = t.id;
								setActiveTabHash(activeTab);
								tabErrBox.hide();
								renderTabMenu();
								renderActiveTab();
							}
						}
					}, t.label)
				]);
			}));
		}

		var ctx = {
			getStatusData: function() { return statusData; },
			getHostHints: function() { return hostHints; },
			isBusy: function() { return busy; },
			setBusy: function(val) { busy = Boolean(val); },
			getPolicyDraft: function() { return policyDraft; },
			tabErrBox: tabErrBox,
			tabPanel: tabPanel,
			isPolicyDirty: isPolicyDirty,
			getSourceById: getSourceById,
			getRuleById: getRuleById,
			refreshStatus: refreshStatus,
			runBusyMutation: runBusyMutation,
			renderOrderCell: renderOrderCell,
			confirmAndDelete: confirmAndDelete,
			savePolicyPatch: savePolicyPatch,
			renderActiveTab: renderActiveTab
		};

		function renderActiveTab() {
			if (activeTab === 'devices')
				accessDevices.renderDevicesTab(ctx);
			else if (activeTab === 'sources')
				accessSources.renderSourcesTab(ctx);
			else
				accessRules.renderRulesTab(ctx);
		}

		function renderAll() {
			renderBanners();
			renderTabMenu();
			renderActiveTab();
		}

		renderAll();

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Nimbus Access Control')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Kernel-plane traffic rules, LAN device control, and IP/domain lists powered by nftables and dnsmasq — zero sing-box restarts. Policy and rule changes apply to new connections only.')),
			bannerBox,
			E('div', {}, [
				tabMenu,
				tabPanel
			])
		]);
	}
});
