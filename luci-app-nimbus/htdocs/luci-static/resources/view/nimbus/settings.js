'use strict';
'require view';
'require form';
'require uci';
'require nimbus.api as nimbusApi';

function parseHexU32(val) {
	if (typeof val !== 'string')
		return null;
	var s = val.trim();
	if (!/^(0[xX])?[0-9a-fA-F]+$/.test(s))
		return null;
	var n = parseInt(s, 16);
	if (isNaN(n) || n < 1 || n > 0xffffffff)
		return null;
	return n;
}

function delayMs(ms) {
	return new Promise(function(resolve) {
		setTimeout(resolve, ms);
	});
}

function reloadWithRetry(attemptsLeft) {
	return nimbusApi.serviceAction('reload').then(function(res) {
		if (res && res.ok === false && res.code === 'E_LOCKED' && attemptsLeft > 0) {
			return delayMs(800).then(function() {
				return reloadWithRetry(attemptsLeft - 1);
			});
		}
		if (!res || res.ok === false)
			nimbusApi.notifyError(res);
		else if (res && res.state === 'waiting')
			nimbusApi.notifyWarning(_('Configuration applied. Service is waiting for upstream DNS from OpenWrt network interfaces.'));
	}).catch(function(err) {
		nimbusApi.notifyError(err);
	});
}

function waitForProcdReload(attemptsLeft) {
	return delayMs(700).then(function() {
		return nimbusApi.status();
	}).then(function(st) {
		if (st && st.state === 'preparing' && attemptsLeft > 0)
			return waitForProcdReload(attemptsLeft - 1);
		if (st && st.state === 'lockdown' && st.last_error)
			nimbusApi.notifyError(st.last_error);
		else if (st && st.state === 'waiting')
			nimbusApi.notifyWarning(_('Configuration applied. Service is waiting for upstream DNS from OpenWrt network interfaces.'));
	}).catch(function() {
	});
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('nimbus'),
			nimbusApi.getNetworkInterfaces().catch(function() { return []; })
		]);
	},

	render: function(data) {
		var ifaces = Array.isArray(data[1]) ? data[1] : [];

		var ifaceNames = [];
		var dynamicIfaces = {};
		ifaces.forEach(function(item) {
			if (!item || !item.interface)
				return;
			if (item.dynamic === true)
				dynamicIfaces[item.interface] = true;
			if (ifaceNames.indexOf(item.interface) < 0)
				ifaceNames.push(item.interface);
		});
		if (ifaceNames.indexOf('lan') < 0)
			ifaceNames.push('lan');

		var m = new form.Map(
			'nimbus',
			_('Nimbus Settings'),
			_('Configure global routing topology, transparent proxy ports, and DNS takeover. Manage IP, port, domain, and per-device rules in Access Control.')
		);

		// 1. Global Settings
		var sGlobal = m.section(form.NamedSection, 'global', 'main', _('Global Settings'));
		sGlobal.anonymous = true;
		sGlobal.addremove = false;

		var o;
		o = sGlobal.option(form.Flag, 'enabled', _('Enable Service'));
		o.default = '0';
		o.rmempty = false;

		var oActiveProfile = sGlobal.option(form.ListValue, 'active_profile', _('Active Configuration'),
			_('Select a Composer configuration or a standalone Subscription / Local file (with "Allow as Active Config" enabled).'));
		oActiveProfile.optional = true;
		oActiveProfile.rmempty = true;
		oActiveProfile.value('', _('-- Select Configuration --'));
		var addedActiveIds = {};
		uci.sections('nimbus', 'composer', function(sec) {
			var label = '%s [%s]'.format(sec.name || sec['.name'], _('Composer'));
			oActiveProfile.value(sec['.name'], label);
			addedActiveIds[sec['.name']] = true;
		});
		uci.sections('nimbus', 'profile', function(sec) {
			if (sec.as_config !== '1')
				return;
			var kindLabel = (sec.type === 'subscription') ? _('Subscription') : _('Local');
			var label = '%s [%s]'.format(sec.name || sec['.name'], kindLabel);
			oActiveProfile.value(sec['.name'], label);
			addedActiveIds[sec['.name']] = true;
		});
		var curActiveId = uci.get('nimbus', 'global', 'active_profile');
		if (curActiveId && !addedActiveIds[curActiveId]) {
			var curSec = uci.get('nimbus', curActiveId);
			var curLabel = '%s [%s]'.format((curSec && curSec.name) ? curSec.name : curActiveId, _('Unavailable'));
			oActiveProfile.value(curActiveId, curLabel);
		}

		var oTopology = sGlobal.option(form.ListValue, 'topology', _('Network Topology'));
		oTopology.value('main', _('Main Router'));
		oTopology.value('side', _('Side Router (Bypass Gateway)'));
		oTopology.default = 'main';

		o = sGlobal.option(form.ListValue, 'proxy_mode', _('Proxy Mode'));
		o.value('tproxy_redirect', _('TPROXY + Redirect (TCP REDIRECT + UDP TPROXY)'));
		o.default = 'tproxy_redirect';

		o = sGlobal.option(form.Flag, 'fail_open', _('Fail-Open on Error'),
			_('When disabled (default), service failure switches to Fail-Closed Lockdown blocking non-bypass LAN forwarding while keeping router SSH/LuCI reachable.'));
		o.default = '0';
		o.rmempty = false;

		var normalizeIfaceList = function(value) {
			if (value == null || value === '')
				return [];
			var items = Array.isArray(value) ? value : [ value ];
			var out = [];
			for (var i = 0; i < items.length; i++) {
				var item = String(items[i] || '').trim();
				if (item && out.indexOf(item) < 0)
					out.push(item);
			}
			return out;
		};

		var findIfaceOverlap = function(section_id, value, otherOpt) {
			var curTopo = String(oTopology.formvalue(section_id) || uci.get('nimbus', 'global', 'topology') || 'main').trim();
			if (curTopo !== 'main' || !otherOpt)
				return null;
			var mine = normalizeIfaceList(value);
			var others = normalizeIfaceList(otherOpt.formvalue(section_id));
			for (var i = 0; i < mine.length; i++) {
				if (others.indexOf(mine[i]) >= 0)
					return mine[i];
			}
			return null;
		};

		var bindIfaceValidation = function(opt, getOther) {
			opt.validate = function(section_id, value) {
				var items = normalizeIfaceList(value);
				for (var i = 0; i < items.length; i++) {
					var item = items[i];
					if (item === '.' || item === '..' || item.length > 64 || !/^[A-Za-z0-9_.+-]+$/.test(item))
						return _('Invalid interface name "%s": must be 1–64 characters matching [A-Za-z0-9_.+-].').format(item);
				}
				var dup = findIfaceOverlap(section_id, items, getOther());
				return dup ? _('Interface "%s" cannot appear in both LAN Interfaces and WAN Interfaces.').format(dup) : true;
			};
			opt.parse = function(section_id) {
				if (this.isActive(section_id)) {
					var dup = findIfaceOverlap(section_id, this.formvalue(section_id), getOther());
					if (dup)
						return Promise.reject(new TypeError(
							_('Interface "%s" cannot appear in both LAN Interfaces and WAN Interfaces.').format(dup)
						));
				}
				return form.DynamicList.prototype.parse.call(this, section_id);
			};
		};

		var oLanIfaces, oWanIfaces;
		oLanIfaces = sGlobal.option(form.DynamicList, 'lan_interfaces', _('LAN Interfaces'));
		oLanIfaces.default = 'lan';
		bindIfaceValidation(oLanIfaces, function() { return oWanIfaces; });
		ifaceNames.forEach(function(name) {
			if (name !== 'loopback' && !dynamicIfaces[name] && !/^wan\d*$/i.test(name))
				oLanIfaces.value(name);
		});

		oWanIfaces = sGlobal.option(form.DynamicList, 'wan_interfaces', _('WAN Interfaces'),
			_('Logical WAN interfaces whose public IPv4/IPv6 prefixes are automatically bypassed in Main Router topology. Missing interfaces are ignored, and dynamic PPPoE IPv6 interfaces (such as wan_6) are discovered automatically.'));
		oWanIfaces.depends('topology', 'main');
		bindIfaceValidation(oWanIfaces, function() { return oLanIfaces; });
		ifaceNames.forEach(function(name) {
			if (name !== 'loopback' && name !== 'lan' && !dynamicIfaces[name])
				oWanIfaces.value(name);
		});

		var oProxyLocal = sGlobal.option(form.Flag, 'proxy_local', _('Proxy Router Outbound Traffic'),
			_('Intercept TCP/UDP connections initiated by the router itself (honoring Access Control bypass rules).'));
		oProxyLocal.default = '0';
		oProxyLocal.rmempty = false;

		o = sGlobal.option(form.ListValue, 'log_level', _('Log Level'));
		[ 'trace', 'debug', 'info', 'warn', 'error', 'fatal', 'panic' ].forEach(function(lvl) {
			o.value(lvl, lvl);
		});
		o.default = 'warn';

		o = sGlobal.option(form.Value, 'gomemlimit', _('Go Memory Limit (GOMEMLIMIT)'),
			_('Use "auto" (40% of MemTotal, clamped 32MiB–256MiB) or an explicit binary value using B, KiB, MiB, GiB, or TiB (e.g. 128MiB).'));
		o.default = 'auto';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var v = String(value || '').trim();
			if (v === 'auto' || /^[0-9]+(B|KiB|MiB|GiB|TiB)$/.test(v))
				return true;
			return _('Must be "auto" or a binary Go memory limit using B, KiB, MiB, GiB, or TiB (e.g. 128MiB).');
		};

		// 2. Data Plane & Routing
		var sProxy = m.section(form.NamedSection, 'proxy', 'proxy', _('Data Plane & Routing'));
		sProxy.anonymous = true;
		sProxy.addremove = false;

		var oRedirPort = sProxy.option(form.Value, 'redirect_port', _('TCP Redirect Port'));
		oRedirPort.datatype = 'range(1024,65535)';
		oRedirPort.default = '7891';
		oRedirPort.rmempty = false;

		var oTproxyPort = sProxy.option(form.Value, 'tproxy_port', _('UDP TPROXY Port'));
		oTproxyPort.datatype = 'range(1024,65535)';
		oTproxyPort.default = '7892';
		oTproxyPort.rmempty = false;
		oTproxyPort.validate = function(section_id, value) {
			if (String(value).trim() === String(oRedirPort.formvalue(section_id)).trim())
				return _('TPROXY port must differ from TCP Redirect port.');
			return true;
		};

		var oOutMark = sProxy.option(form.Value, 'outbound_mark', _('Outbound Anti-Loop Mark'),
			_('Injected into route.default_mark when unset in the active configuration.'));
		oOutMark.default = '0xff';
		oOutMark.rmempty = false;
		oOutMark.validate = function(section_id, value) {
			if (parseHexU32(value) == null)
				return _('Must be a non-zero 32-bit hexadecimal mark (e.g. 0xff).');
			return true;
		};

		var oProxyMark = sProxy.option(form.Value, 'proxy_mark', _('UDP TPROXY Routing Mark'));
		oProxyMark.default = '0x1';
		oProxyMark.rmempty = false;
		oProxyMark.validate = function(section_id, value) {
			var pm = parseHexU32(value);
			if (pm == null)
				return _('Must be a non-zero 32-bit hexadecimal mark (e.g. 0x1).');
			var om = parseHexU32(oOutMark.formvalue(section_id));
			if (om != null && pm === om)
				return _('TPROXY routing mark must differ from outbound anti-loop mark.');
			return true;
		};

		o = sProxy.option(form.Value, 'route_table', _('Policy Route Table ID'));
		o.datatype = 'range(1,252)';
		o.default = '100';
		o.rmempty = false;

		// 3. DNS Management
		var sDns = m.section(form.NamedSection, 'dns', 'dns', _('DNS Management'));
		sDns.anonymous = true;
		sDns.addremove = false;

		var oDnsMode = sDns.option(form.ListValue, 'mode', _('DNS Mode'),
			_('Original dnsmasq settings are backed up before takeover and restored automatically when stopped or set to "Do Not Manage".'));
		oDnsMode.value('none', _('Do Not Manage (Keep Existing dnsmasq)'));
		oDnsMode.value('dnsmasq_singbox', _('dnsmasq -> Local sing-box DNS'));
		oDnsMode.value('dnsmasq_custom', _('dnsmasq -> Custom Upstreams'));
		oDnsMode.default = 'none';

		var oDnsPort = sDns.option(form.Value, 'singbox_dns_port', _('sing-box DNS Listen Port'));
		oDnsPort.datatype = 'range(1024,65535)';
		oDnsPort.default = '5353';
		oDnsPort.depends('mode', 'dnsmasq_singbox');
		oDnsPort.validate = function(section_id, value) {
			if (oDnsMode.formvalue(section_id) !== 'dnsmasq_singbox')
				return true;
			var p = String(value || '').trim();
			if (!p)
				return _('DNS listen port is required.');
			var rp = String(oRedirPort.formvalue('proxy') || uci.get('nimbus', 'proxy', 'redirect_port') || '7891').trim();
			var tp = String(oTproxyPort.formvalue('proxy') || uci.get('nimbus', 'proxy', 'tproxy_port') || '7892').trim();
			if (p === rp || p === tp) {
				return _('DNS port must not collide with TCP Redirect or UDP TPROXY port.');
			}
			return true;
		};

		o = sDns.option(form.DynamicList, 'custom_servers', _('Custom Upstream Servers'),
			_('Upstream DNS servers written to dnsmasq (format: IP or IP#port, e.g. 127.0.0.1#5335).'));
		o.depends('mode', 'dnsmasq_custom');
		o.validate = function(section_id, value) {
			if (oDnsMode.formvalue(section_id) !== 'dnsmasq_custom')
				return true;
			var items = Array.isArray(value)
				? value
				: (value != null && String(value).trim() !== '' ? [ String(value).trim() ] : []);
			if (items.length === 0)
				return _('At least one custom DNS upstream server is required.');
			for (var i = 0; i < items.length; i++) {
				var entry = String(items[i] || '').trim();
				if (!entry || /\s/.test(entry))
					return _('DNS upstream entry cannot be empty or contain spaces.');
			}
			return true;
		};

		o = sDns.option(form.Flag, 'hijack_lan_dns', _('Hijack LAN External DNS (Port 53)'),
			_('Redirect external TCP/UDP port 53 queries from proxied LAN devices to router dnsmasq (:53). LAN/private DNS, router-local queries, and bypassed/blocked devices are unaffected.'));
		o.default = '0';
		o.rmempty = false;

		return m.render();
	},

	handleSaveApply: function(ev, mode) {
		var self = this;
		return nimbusApi.status().catch(function() { return null; }).then(function(preSt) {
			var wasRunning = Boolean(preSt && preSt.state === 'running');
			return self.super('handleSaveApply', [ ev, mode ]).then(function() {
				if (wasRunning)
					return waitForProcdReload(8);
				return uci.load('nimbus').then(function() {
					var wantEnabled = (uci.get('nimbus', 'global', 'enabled') === '1');
					var inStandby = Boolean(preSt && (preSt.state === 'lockdown' || preSt.state === 'waiting'));
					if (wantEnabled || inStandby)
						return reloadWithRetry(8);
				});
			});
		});
	}
});
