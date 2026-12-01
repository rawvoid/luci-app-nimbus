'use strict';
'require view';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';

var IGNORED_HOSTS_NAMES = {
	'0.0.0.0': true,
	'127.0.0.1': true,
	'255.255.255.255': true,
	'localhost': true,
	'localhost.localdomain': true,
	'local': true,
	'broadcasthost': true,
	'ip6-localhost': true,
	'ip6-loopback': true,
	'ip6-localnet': true,
	'ip6-mcastprefix': true,
	'ip6-allnodes': true,
	'ip6-allrouters': true,
	'ip6-allhosts': true
};

var CRON_BOUNDS = [
	[ 0, 59 ],
	[ 0, 23 ],
	[ 1, 31 ],
	[ 1, 12 ],
	[ 0, 7 ]
];

function isValidListFilename(name) {
	if (typeof name !== 'string' || !/^[A-Za-z0-9._-]+\.txt$/.test(name))
		return false;
	return (name.indexOf('..') < 0 && name !== '.txt');
}

function isHttpUrl(url) {
	return (typeof url === 'string' && /^https?:\/\/[^\s]+$/.test(url.trim()));
}

function isValidCronExpr(expr) {
	if (typeof expr !== 'string')
		return false;
	var s = expr.trim();
	if (!s || /[\r\n]/.test(s))
		return false;
	var parts = s.split(/\s+/);
	if (parts.length !== 5)
		return false;
	for (var fi = 0; fi < 5; fi++) {
		var lo = CRON_BOUNDS[fi][0];
		var hi = CRON_BOUNDS[fi][1];
		var maxSpan = (hi - lo) + 1;
		var items = parts[fi].split(',');
		if (!items.length)
			return false;
		for (var ii = 0; ii < items.length; ii++) {
			var item = items[ii];
			if (!item)
				return false;
			var sp = item.split('/');
			if (sp.length > 2)
				return false;
			var base = sp[0];
			var hasStep = (sp.length === 2);
			if (hasStep) {
				if (!/^[1-9][0-9]*$/.test(sp[1]))
					return false;
				var stp = parseInt(sp[1], 10);
				if (isNaN(stp) || stp < 1 || stp > maxSpan)
					return false;
			}
			if (base === '*') {
				continue;
			} else if (base.indexOf('-') >= 0) {
				var rp = base.split('-');
				if (rp.length !== 2 || !/^[0-9]+$/.test(rp[0]) || !/^[0-9]+$/.test(rp[1]))
					return false;
				var a = parseInt(rp[0], 10), b = parseInt(rp[1], 10);
				if (isNaN(a) || isNaN(b) || a < lo || b > hi || a > b)
					return false;
			} else {
				if (hasStep || !/^[0-9]+$/.test(base))
					return false;
				var v = parseInt(base, 10);
				if (isNaN(v) || v < lo || v > hi)
					return false;
			}
		}
	}
	return true;
}

function splitTokens(raw) {
	if (Array.isArray(raw))
		return raw.map(function(v) { return String(v || '').trim(); }).filter(Boolean);
	return String(raw || '')
		.split(/[\r\n,;\t ]+/)
		.map(function(s) { return s.trim(); })
		.filter(Boolean);
}

function stripComment(line) {
	var s = String(line || '').replace(/\r+$/, '');
	var h = s.indexOf('#');
	if (h >= 0) s = s.slice(0, h);
	var sc = s.indexOf(';');
	if (sc >= 0) s = s.slice(0, sc);
	var sl = s.match(/^(.*?)(?:[ \t]|^)\/\/.*$/);
	if (sl) s = sl[1];
	return s.trim();
}

function parseIpv4Bytes(addr) {
	var octets = String(addr || '').split('.');
	if (octets.length !== 4)
		return null;
	var out = [];
	for (var i = 0; i < 4; i++) {
		if (!/^[0-9]{1,3}$/.test(octets[i]))
			return null;
		var n = parseInt(octets[i], 10);
		if (n < 0 || n > 255)
			return null;
		out.push(n);
	}
	return out;
}

function parseIpv6Bytes(addr) {
	var s = String(addr || '');
	if (!s || s.indexOf(':') < 0 || s.indexOf(':::') >= 0)
		return null;
	var dbl = s.split('::');
	if (dbl.length > 2)
		return null;

	function expandGroups(part, allowV4Tail) {
		if (!part)
			return [];
		var segs = part.split(':');
		var bytes = [];
		for (var i = 0; i < segs.length; i++) {
			var seg = segs[i];
			if (!seg)
				return null;
			if (allowV4Tail && i === segs.length - 1 && seg.indexOf('.') >= 0) {
				var v4b = parseIpv4Bytes(seg);
				if (!v4b)
					return null;
				bytes.push(v4b[0], v4b[1], v4b[2], v4b[3]);
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(seg))
					return null;
				var val = parseInt(seg, 16);
				bytes.push((val >> 8) & 0xff, val & 0xff);
			}
		}
		return bytes;
	}

	if (dbl.length === 1) {
		var full = expandGroups(dbl[0], true);
		return (full && full.length === 16) ? full : null;
	}

	var left = expandGroups(dbl[0], false);
	var right = expandGroups(dbl[1], true);
	if (!left || !right || (left.length + right.length) > 14)
		return null;
	var pad = [];
	while ((left.length + pad.length + right.length) < 16)
		pad.push(0);
	return left.concat(pad, right);
}

function isIpv4OrCidr(token) {
	var parts = String(token || '').split('/');
	if (parts.length > 2 || !parseIpv4Bytes(parts[0]))
		return false;
	if (parts.length === 2) {
		if (!/^[0-9]{1,2}$/.test(parts[1]))
			return false;
		var p = parseInt(parts[1], 10);
		if (p < 1 || p > 32)
			return false;
	}
	return true;
}

function isIpv6OrCidr(token) {
	var parts = String(token || '').split('/');
	if (parts.length > 2 || !parseIpv6Bytes(parts[0]))
		return false;
	if (parts.length === 2) {
		if (!/^[0-9]{1,3}$/.test(parts[1]))
			return false;
		var p = parseInt(parts[1], 10);
		if (p < 1 || p > 128)
			return false;
	}
	return true;
}

var RESERVED_V4_CIDRS = [
	[ [ 0, 0, 0, 0 ], 8 ],
	[ [ 10, 0, 0, 0 ], 8 ],
	[ [ 100, 64, 0, 0 ], 10 ],
	[ [ 127, 0, 0, 0 ], 8 ],
	[ [ 169, 254, 0, 0 ], 16 ],
	[ [ 172, 16, 0, 0 ], 12 ],
	[ [ 192, 0, 0, 0 ], 24 ],
	[ [ 192, 0, 2, 0 ], 24 ],
	[ [ 192, 168, 0, 0 ], 16 ],
	[ [ 198, 18, 0, 0 ], 15 ],
	[ [ 198, 51, 100, 0 ], 24 ],
	[ [ 203, 0, 113, 0 ], 24 ],
	[ [ 224, 0, 0, 0 ], 4 ],
	[ [ 240, 0, 0, 0 ], 4 ]
];

var RESERVED_V6_CIDRS = [
	[ [ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 ], 128 ],
	[ [ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 ], 128 ],
	[ [ 0,0,0,0,0,0,0,0,0,0,255,255,0,0,0,0 ], 96 ],
	[ [ 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 ], 64 ],
	[ [ 32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,0 ], 32 ],
	[ [ 252,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 ], 7 ],
	[ [ 254,128,0,0,0,0,0,0,0,0,0,0,0,0,0,0 ], 10 ],
	[ [ 255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 ], 8 ]
];

function cidrBytesMatchPrefix(a, b, bits) {
	var full = Math.floor(bits / 8);
	for (var i = 0; i < full; i++) {
		if (a[i] !== b[i])
			return false;
	}
	var rem = bits % 8;
	if (rem > 0) {
		var mask = (0xff << (8 - rem)) & 0xff;
		if ((a[full] & mask) !== (b[full] & mask))
			return false;
	}
	return true;
}

function isReservedListCidr(bytes, prefix, tbl) {
	for (var i = 0; i < tbl.length; i++) {
		var minP = Math.min(prefix, tbl[i][1]);
		if (cidrBytesMatchPrefix(bytes, tbl[i][0], minP))
			return true;
	}
	return false;
}

function stripEndpointPort(tok) {
	if (tok.charAt(0) === '[') {
		var m6 = tok.match(/^\[([^\]]+)\](?::([0-9]{1,5}))?$/);
		if (!m6)
			return null;
		if (m6[2]) {
			var p6 = parseInt(m6[2], 10);
			if (p6 < 1 || p6 > 65535)
				return null;
		}
		return m6[1];
	}
	if (tok.indexOf('/') < 0) {
		var m4 = tok.match(/^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$/);
		if (m4) {
			var p4 = parseInt(m4[2], 10);
			if (p4 < 1 || p4 > 65535)
				return null;
			return m4[1];
		}
	}
	return tok;
}

function normalizeDomainToken(raw) {
	var s = String(raw || '').trim().toLowerCase();
	if (!s)
		return null;
	if (s.slice(0, 7) === 'domain:')
		s = s.slice(7);
	else if (s.slice(0, 5) === 'full:')
		s = s.slice(5);
	if (s.slice(0, 2) === '*.' || s.slice(0, 2) === '+.')
		s = s.slice(2);
	else if (s.charAt(0) === '.')
		s = s.slice(1);
	var pm = s.match(/^([a-z0-9._-]+):([0-9]{1,5})$/);
	if (pm)
		s = pm[1];
	if (s.slice(-1) === '.')
		s = s.slice(0, -1);
	if (!s || s.length > 253 || s.indexOf('..') >= 0)
		return null;
	if (isIpv4OrCidr(s) || s.indexOf(':') >= 0)
		return null;
	var labels = s.split('.');
	if (labels.length < 2)
		return null;
	for (var i = 0; i < labels.length; i++) {
		var lb = labels[i];
		if (!lb || lb.length > 63 || lb.charAt(0) === '-' || lb.slice(-1) === '-')
			return null;
		if (!/^[a-z0-9_-]+$/.test(lb))
			return null;
	}
	var tld = labels[labels.length - 1];
	if (tld.length < 2 || !/^[a-z]+$/.test(tld))
		return null;
	return s;
}

function isValidPortOrRange(token) {
	var m = String(token || '').trim().match(/^([0-9]{1,5})(?:-([0-9]{1,5}))?$/);
	if (!m)
		return false;
	var p1 = parseInt(m[1], 10);
	var p2 = m[2] ? parseInt(m[2], 10) : p1;
	return (p1 >= 1 && p1 <= 65535 && p2 >= 1 && p2 <= 65535 && p1 <= p2);
}

function isValidMac(token) {
	return /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(String(token || '').trim());
}

function previewCleanList(rawText, format, family) {
	var fmt = (format === 'domain') ? 'domain' : 'ip';
	var v4 = [], v6 = [], domains = [], ignored = 0, invalid = [];
	var seen = {};
	var lines = String(rawText || '').split('\n');

	for (var i = 0; i < lines.length; i++) {
		var raw = lines[i].replace(/\r+$/, '').trim();
		if (!raw) {
			ignored++;
			continue;
		}
		var tok = stripComment(raw);
		if (!tok) {
			ignored++;
			continue;
		}

		if (fmt === 'domain') {
			if (tok.charAt(0) === '!' || tok.charAt(0) === '[' || tok.slice(0, 2) === '@@') {
				ignored++;
				continue;
			}
			var hm = tok.match(/^(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255|::1|::|fe80:[^ \t]*|ff0[02]:[^ \t]*)[ \t]+([^ \t]+)$/);
			var cand = hm ? hm[2] : tok;
			if (hm && IGNORED_HOSTS_NAMES[cand.toLowerCase()]) {
				ignored++;
				continue;
			}
			var abp = cand.match(/^\|\|([A-Za-z0-9._-]+)\^(?:\$[A-Za-z0-9_,=-]+)?$/) || cand.match(/^\|\|([A-Za-z0-9._-]+)$/);
			if (abp)
				cand = abp[1];
			var domNorm = normalizeDomainToken(cand);
			if (domNorm) {
				if (!seen[domNorm]) {
					seen[domNorm] = true;
					domains.push(domNorm);
				}
			} else {
				invalid.push({ line: i + 1, text: tok });
			}
			continue;
		}

		var stripped = stripEndpointPort(tok.toLowerCase());
		if (!stripped) {
			invalid.push({ line: i + 1, text: tok });
			continue;
		}
		var ipParts = stripped.split('/');
		var b4 = parseIpv4Bytes(ipParts[0]);
		if (b4) {
			var p4 = (ipParts.length === 2 && /^[0-9]{1,2}$/.test(ipParts[1])) ? parseInt(ipParts[1], 10) : (ipParts.length === 1 ? 32 : -1);
			if (p4 < 8 || p4 > 32 || isReservedListCidr(b4, p4, RESERVED_V4_CIDRS) || family === 'ipv6') {
				invalid.push({ line: i + 1, text: tok });
				continue;
			}
			if (!seen[stripped]) {
				seen[stripped] = true;
				v4.push(stripped);
			}
			continue;
		}
		var b6 = parseIpv6Bytes(ipParts[0]);
		if (b6) {
			var p6 = (ipParts.length === 2 && /^[0-9]{1,3}$/.test(ipParts[1])) ? parseInt(ipParts[1], 10) : (ipParts.length === 1 ? 128 : -1);
			if (p6 < 16 || p6 > 128 || isReservedListCidr(b6, p6, RESERVED_V6_CIDRS) || family === 'ipv4') {
				invalid.push({ line: i + 1, text: tok });
				continue;
			}
			if (!seen[stripped]) {
				seen[stripped] = true;
				v6.push(stripped);
			}
			continue;
		}
		invalid.push({ line: i + 1, text: tok });
	}

	var cleanedList = (fmt === 'domain') ? domains : v4.concat(v6);
	return {
		format: fmt,
		v4: v4,
		v6: v6,
		domains: domains,
		ignored: ignored,
		invalid: invalid,
		cleaned: cleanedList.join('\n')
	};
}

function renderPolicyBadge(policy, isDevice) {
	if (policy === 'bypass')
		return E('span', { 'class': 'label' }, _('Bypass (Direct)'));
	if (policy === 'block')
		return E('strong', { 'style': 'color:#c62828;' }, isDevice ? _('Block WAN') : _('Block (Reject)'));
	return E('span', { 'class': 'label notice' }, _('Proxy'));
}

function formatMatchType(mtype) {
	var map = {
		'ip': _('IP / CIDR'),
		'port': _('Port / Range'),
		'ip_port': _('IP + Port'),
		'domain': _('Domain Suffix'),
		'list': _('List Source')
	};
	return map[mtype] || mtype || '-';
}

function formatProtoLabel(proto) {
	var map = {
		'all': _('All'),
		'tcp': 'TCP',
		'udp': 'UDP',
		'tcp_udp': 'TCP + UDP'
	};
	return map[proto] || proto || _('All');
}

function summarizeArrayPreview(items, maxShown) {
	var arr = Array.isArray(items) ? items : [];
	if (arr.length === 0)
		return '-';
	var cap = maxShown || 3;
	var head = arr.slice(0, cap).join(', ');
	if (arr.length > cap)
		return _('%s (+%d more)').format(head, arr.length - cap);
	return head;
}

function renderInvalidLinesBox(res) {
	var items = (res && Array.isArray(res.invalid_lines)) ? res.invalid_lines : [];
	if (items.length === 0)
		return E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res));

	return E('div', { 'class': 'alert-message error' }, [
		E('strong', {}, nimbusApi.formatError(res)),
		E('ul', { 'style': 'margin:6px 0 0 18px;' }, items.map(function(item) {
			return E('li', {}, _('Line %d: "%s" — %s').format(item.line || 0, item.text || '', item.reason || _('invalid entry')));
		}))
	]);
}

function notifyReloadWarnings(res) {
	if (res && Array.isArray(res.warnings) && res.warnings.length > 0) {
		ui.addNotification(null, E('div', {}, [
			E('strong', {}, _('Access Control Warnings:')),
			E('ul', { 'style': 'margin:4px 0 0 18px;' }, res.warnings.map(function(w) {
				return E('li', {}, String(w));
			}))
		]), 'warning');
	}
}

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
			nimbusApi.notifyError(initialStatus);

		var statusData = (initialStatus && initialStatus.ok !== false) ? initialStatus : {
			access: {
				enabled: true,
				default_policy: 'proxy',
				lan_device_mode: 'default_proxy',
				auto_update: true,
				update_cron: '30 4 * * *'
			},
			capabilities: { dnsmasq_nftset: true },
			rules: [],
			devices: [],
			sources: []
		};

		var activeTab = 'rules';
		var busy = false;

		var bannerBox = E('div', {});
		var tabMenu = E('ul', { 'class': 'cbi-tabmenu' });
		var tabPanel = E('div', {});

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

		var policyDraft = {};

		function refreshStatus(resetDraft) {
			if (resetDraft)
				policyDraft = {};
			return nimbusApi.accessStatus().then(function(res) {
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					return;
				}
				statusData = res;
				renderAll();
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function savePolicyPatch(patch, successMsg) {
			var cur = statusData.access || {};
			var next = {
				enabled: ('enabled' in patch) ? patch.enabled : (cur.enabled !== false),
				default_policy: patch.default_policy || cur.default_policy || 'proxy',
				lan_device_mode: patch.lan_device_mode || cur.lan_device_mode || 'default_proxy',
				auto_update: ('auto_update' in patch) ? patch.auto_update : (cur.auto_update !== false),
				update_cron: patch.update_cron || cur.update_cron || '30 4 * * *'
			};
			if (!isValidCronExpr(next.update_cron)) {
				nimbusApi.notifyError(_('Cron expression must have 5 valid fields (e.g. "30 4 * * *").'));
				return Promise.resolve(false);
			}
			return nimbusApi.accessPolicySave(next).then(function(res) {
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					return false;
				}
				Object.keys(patch).forEach(function(k) {
					delete policyDraft[k];
				});
				notifyReloadWarnings(res);
				nimbusApi.notifySuccess(successMsg || (res.hot_reloaded
					? _('Access control policy saved and applied in kernel plane.')
					: _('Access control policy saved.')));
				return refreshStatus().then(function() { return true; });
			}).catch(function(err) {
				nimbusApi.notifyError(err);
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
						E('strong', {}, _('dnsmasq-full Required for Domain Bypass / Proxy: ')),
						E('span', {}, _('The installed dnsmasq binary was compiled without nftset support. Domain Block (NXDOMAIN) rules still work, but Domain Bypass and Domain Proxy rules require installing dnsmasq-full so resolved IPs can be dynamically populated into nftables sets.'))
					]));
				}
			}

			dom.content(bannerBox, nodes);
		}

		function renderTabMenu() {
			var rulesCount = (statusData.rules || []).length;
			var devCount = (statusData.devices || []).length;
			var srcCount = (statusData.sources || []).length;
			var tabs = [
				{ id: 'rules', label: _('Traffic Rules (%d)').format(rulesCount) },
				{ id: 'devices', label: _('LAN Devices (%d)').format(devCount) },
				{ id: 'sources', label: _('List Sources (%d)').format(srcCount) }
			];
			dom.content(tabMenu, tabs.map(function(t) {
				var isAct = (t.id === activeTab);
				return E('li', { 'class': isAct ? 'cbi-tab' : 'cbi-tab-disabled' }, [
					E('a', {
						'href': '#',
						'click': function(ev) {
							ev.preventDefault();
							if (activeTab !== t.id) {
								activeTab = t.id;
								renderTabMenu();
								renderActiveTab();
							}
						}
					}, t.label)
				]);
			}));
		}

		// ---------------- Tab 1: Traffic Rules ----------------

		function openRuleModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var r = existing || {};
			var sources = statusData.sources || [];
			var errBox = E('div', { 'style': 'display:none;' });

			var nameInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': r.name || '',
				'placeholder': _('e.g. BT Ports Direct / Block Ads')
			});
			var enabledCb = E('input', {
				'type': 'checkbox',
				'checked': (r.enabled !== false) ? 'checked' : null
			});
			var matchTypeSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'ip', 'selected': (r.match_type || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR')),
				E('option', { 'value': 'port', 'selected': r.match_type === 'port' ? 'selected' : null }, _('Port / Port Range')),
				E('option', { 'value': 'ip_port', 'selected': r.match_type === 'ip_port' ? 'selected' : null }, _('IP + Port (AND)')),
				E('option', { 'value': 'domain', 'selected': r.match_type === 'domain' ? 'selected' : null }, _('Domain Suffix (dnsmasq)')),
				E('option', { 'value': 'list', 'selected': r.match_type === 'list' ? 'selected' : null }, _('List Source (.txt)'))
			]);
			var policySelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'bypass', 'selected': (r.policy || 'bypass') === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
				E('option', { 'value': 'proxy', 'selected': r.policy === 'proxy' ? 'selected' : null }, _('Proxy')),
				E('option', { 'value': 'block', 'selected': r.policy === 'block' ? 'selected' : null }, _('Block (Reject)'))
			]);
			var protoSelect = E('select', { 'class': 'cbi-input-select' });

			var ipsArea = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '4',
				'spellcheck': 'false',
				'placeholder': '1.1.1.1, 8.8.4.0/24\n2400:3200::/32',
				'style': 'width:100%;font-family:monospace;font-size:12px;'
			}, Array.isArray(r.ips) ? r.ips.join('\n') : (r.ips || ''));

			var portsInput = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '3',
				'spellcheck': 'false',
				'placeholder': '80, 443, 6881-6999, 51413',
				'style': 'width:100%;font-family:monospace;font-size:12px;'
			}, Array.isArray(r.ports) ? r.ports.join(', ') : (r.ports || ''));

			var domainsArea = E('textarea', {
				'class': 'cbi-input-textarea',
				'rows': '4',
				'spellcheck': 'false',
				'placeholder': 'apple.com\nicloud.com\nads.example.com',
				'style': 'width:100%;font-family:monospace;font-size:12px;'
			}, Array.isArray(r.domains) ? r.domains.join('\n') : (r.domains || ''));

			var listSelect = E('select', { 'class': 'cbi-input-select' },
				sources.length > 0
					? sources.map(function(s) {
						var fmtTag = s.format === 'domain' ? _('Domain') : _('IP');
						return E('option', {
							'value': s.id,
							'selected': r.list_id === s.id ? 'selected' : null
						}, '%s [%s]'.format(s.name || s.id, fmtTag));
					})
					: [ E('option', { 'value': '' }, _('-- No List Sources Available --')) ]
			);

			var protoHint = E('div', { 'class': 'cbi-value-description' });

			var ipsRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Destination IP / CIDR')),
				E('div', { 'class': 'cbi-value-field' }, [
					ipsArea,
					E('div', { 'class': 'cbi-value-description' }, _('Supports multiple IPv4/IPv6 addresses or CIDRs separated by commas or newlines.'))
				])
			]);
			var portsRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Destination Ports')),
				E('div', { 'class': 'cbi-value-field' }, [
					portsInput,
					E('div', { 'class': 'cbi-value-description' }, _('Batch ports or ranges separated by commas or newlines, e.g. 80, 443, 6881-6999.'))
				])
			]);
			var domainsRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Domains')),
				E('div', { 'class': 'cbi-value-field' }, [
					domainsArea,
					E('div', { 'class': 'cbi-value-description' }, _('Matches the domain and all its subdomains via dnsmasq. Higher-priority subdomain rules automatically override broader parent domain rules below.'))
				])
			]);
			var listRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('List Source')),
				E('div', { 'class': 'cbi-value-field' }, [
					listSelect,
					E('div', { 'class': 'cbi-value-description' }, _('Reference a local .txt or remote URL list managed in the List Sources tab.'))
				])
			]);
			var protoRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Protocol')),
				E('div', { 'class': 'cbi-value-field' }, [
					protoSelect,
					protoHint
				])
			]);

			function rebuildProtoOptions(preferredVal) {
				var mtype = matchTypeSelect.value;
				var selSrc = (mtype === 'list') ? getSourceById(listSelect.value) : null;
				var isDomainOnly = (mtype === 'domain' || (mtype === 'list' && selSrc && selSrc.format === 'domain'));
				var isPortRequired = (mtype === 'port' || mtype === 'ip_port');

				var curVal = preferredVal || protoSelect.value || r.proto || (isPortRequired ? 'tcp_udp' : 'all');
				var opts = [];

				if (isDomainOnly) {
					opts.push([ 'all', _('All Protocols (IP Layer)') ]);
					curVal = 'all';
					protoSelect.disabled = true;
					dom.content(protoHint, _('Domain rules operate at the DNS / destination IP layer and apply to all L4 protocols.'));
				} else if (isPortRequired) {
					opts.push(
						[ 'tcp_udp', 'TCP + UDP' ],
						[ 'tcp', _('TCP Only') ],
						[ 'udp', _('UDP Only') ]
					);
					if (curVal === 'all')
						curVal = 'tcp_udp';
					protoSelect.disabled = false;
					dom.content(protoHint, _('Select the transport protocol(s) for port matching.'));
				} else {
					opts.push(
						[ 'all', _('All Protocols') ],
						[ 'tcp_udp', 'TCP + UDP' ],
						[ 'tcp', _('TCP Only') ],
						[ 'udp', _('UDP Only') ]
					);
					protoSelect.disabled = false;
					dom.content(protoHint, '');
				}

				dom.content(protoSelect, opts.map(function(pair) {
					return E('option', {
						'value': pair[0],
						'selected': pair[0] === curVal ? 'selected' : null
					}, pair[1]);
				}));
			}

			function syncMatchFields() {
				var mtype = matchTypeSelect.value;
				ipsRow.style.display = (mtype === 'ip' || mtype === 'ip_port') ? '' : 'none';
				portsRow.style.display = (mtype === 'port' || mtype === 'ip_port') ? '' : 'none';
				domainsRow.style.display = (mtype === 'domain') ? '' : 'none';
				listRow.style.display = (mtype === 'list') ? '' : 'none';
				rebuildProtoOptions(null);
			}

			matchTypeSelect.addEventListener('change', syncMatchFields);
			listSelect.addEventListener('change', function() { rebuildProtoOptions(null); });
			rebuildProtoOptions(r.proto || null);
			syncMatchFields();

			function showFormErr(msg) {
				errBox.style.display = 'block';
				dom.content(errBox, E('div', { 'class': 'alert-message error' }, msg));
			}

			var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Apply'));
			saveBtn.addEventListener('click', function() {
				errBox.style.display = 'none';
				var name = nameInput.value.trim();
				var mtype = matchTypeSelect.value;
				var proto = protoSelect.value;
				var policy = policySelect.value;

				if (!name) {
					showFormErr(_('Rule name is required.'));
					return;
				}

				var ipsTokens = splitTokens(ipsArea.value);
				var portsTokens = splitTokens(portsInput.value);
				var domTokens = splitTokens(domainsArea.value);

				if (mtype === 'ip' || mtype === 'ip_port') {
					if (ipsTokens.length === 0) {
						showFormErr(_('Enter at least one IPv4/IPv6 address or CIDR.'));
						return;
					}
					for (var i = 0; i < ipsTokens.length; i++) {
						if (!isIpv4OrCidr(ipsTokens[i]) && !isIpv6OrCidr(ipsTokens[i])) {
							showFormErr(_('Invalid IP or CIDR: "%s" (default /0 is not allowed).').format(ipsTokens[i]));
							return;
						}
					}
				}

				if (mtype === 'port' || mtype === 'ip_port') {
					if (portsTokens.length === 0) {
						showFormErr(_('Enter at least one port or port range (1–65535).'));
						return;
					}
					for (var j = 0; j < portsTokens.length; j++) {
						if (!isValidPortOrRange(portsTokens[j])) {
							showFormErr(_('Invalid port or range: "%s" (expected 1-65535 or start-end).').format(portsTokens[j]));
							return;
						}
					}
				}

				if (mtype === 'domain') {
					if (domTokens.length === 0) {
						showFormErr(_('Enter at least one valid domain name.'));
						return;
					}
					for (var k = 0; k < domTokens.length; k++) {
						if (!normalizeDomainToken(domTokens[k])) {
							showFormErr(_('Invalid domain name: "%s".').format(domTokens[k]));
							return;
						}
					}
				}

				if (mtype === 'list' && !listSelect.value) {
					showFormErr(_('Please create a list source in the "List Sources" tab first.'));
					return;
				}

				saveBtn.disabled = true;
				nimbusApi.accessRuleSave({
					section_id: isEdit ? r.id : '',
					name: name,
					enabled: enabledCb.checked,
					match_type: mtype,
					proto: proto,
					ips: (mtype === 'ip' || mtype === 'ip_port') ? ipsTokens.join('\n') : '',
					ports: (mtype === 'port' || mtype === 'ip_port') ? portsTokens.join(', ') : '',
					domains: (mtype === 'domain') ? domTokens.join('\n') : '',
					list_id: (mtype === 'list') ? listSelect.value : '',
					policy: policy
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						showFormErr(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					notifyReloadWarnings(res);
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('Traffic rule saved and hot-applied in kernel plane.')
						: _('Traffic rule saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					showFormErr(nimbusApi.formatError(err));
				});
			});

			ui.showModal(isEdit ? _('Edit Traffic Rule: %s').format(r.name || r.id) : _('Add Traffic Rule'), [
				errBox,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Rule Name')),
					E('div', { 'class': 'cbi-value-field' }, nameInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Match Type')),
					E('div', { 'class': 'cbi-value-field' }, matchTypeSelect)
				]),
				ipsRow,
				portsRow,
				domainsRow,
				listRow,
				protoRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Action Policy')),
					E('div', { 'class': 'cbi-value-field' }, policySelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, enabledCb)
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			]);
		}

		function moveRule(idx, delta) {
			var rules = statusData.rules || [];
			var targetIdx = idx + delta;
			if (busy || targetIdx < 0 || targetIdx >= rules.length)
				return;

			var ids = rules.map(function(r) { return r.id; });
			var tmp = ids[idx];
			ids[idx] = ids[targetIdx];
			ids[targetIdx] = tmp;

			busy = true;
			renderActiveTab();
			nimbusApi.accessReorder('rule', ids).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				notifyReloadWarnings(res);
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function toggleRuleEnabled(rule) {
			if (busy)
				return;
			busy = true;
			renderActiveTab();
			nimbusApi.accessRuleSave({
				section_id: rule.id,
				name: rule.name,
				enabled: !rule.enabled,
				match_type: rule.match_type,
				proto: rule.proto,
				ips: rule.ips,
				ports: rule.ports,
				domains: rule.domains,
				list_id: rule.list_id,
				policy: rule.policy
			}).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				notifyReloadWarnings(res);
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function deleteRule(rule) {
			if (busy)
				return;
			nimbusApi.confirmAction(
				_('Delete Traffic Rule'),
				_('Delete traffic rule "%s"?').format(rule.name || rule.id)
			).then(function(yes) {
				if (!yes || busy)
					return;
				busy = true;
				renderActiveTab();
				return nimbusApi.accessRuleDelete(rule.id).then(function(res) {
					busy = false;
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
					} else {
						notifyReloadWarnings(res);
						nimbusApi.notifySuccess(res.hot_reloaded
							? _('Traffic rule deleted and kernel rules updated.')
							: _('Traffic rule deleted.'));
					}
					return refreshStatus();
				});
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function renderRuleTargetSummary(rule) {
			if (rule.match_type === 'ip')
				return E('code', {}, summarizeArrayPreview(rule.ips, 3));
			if (rule.match_type === 'port')
				return E('code', {}, summarizeArrayPreview(rule.ports, 4));
			if (rule.match_type === 'ip_port') {
				return E('div', {}, [
					E('div', {}, [ E('small', { 'style': 'opacity:0.7;' }, 'IP: '), E('code', {}, summarizeArrayPreview(rule.ips, 2)) ]),
					E('div', {}, [ E('small', { 'style': 'opacity:0.7;' }, _('Port') + ': '), E('code', {}, summarizeArrayPreview(rule.ports, 3)) ])
				]);
			}
			if (rule.match_type === 'domain')
				return E('code', {}, summarizeArrayPreview(rule.domains, 3));
			if (rule.match_type === 'list') {
				var src = getSourceById(rule.list_id);
				if (!src)
					return E('em', {}, _('%s (missing)').format(rule.list_id || '-'));
				var badge = src.format === 'domain'
					? _('Domains: %d').format(src.domain_count || 0)
					: _('IPv4: %d / IPv6: %d').format(src.v4_count || 0, src.v6_count || 0);
				return E('div', {}, [
					E('strong', {}, src.name || src.id),
					E('div', {}, E('small', { 'style': 'opacity:0.75;' }, badge))
				]);
			}
			return '-';
		}

		function renderRulesTab() {
			var acc = statusData.access || {};
			var rules = statusData.rules || [];
			var effEnabled = ('enabled' in policyDraft) ? policyDraft.enabled : (acc.enabled !== false);
			var effDefPol = ('default_policy' in policyDraft) ? policyDraft.default_policy : (acc.default_policy || 'proxy');

			var enabledCb = E('input', {
				'type': 'checkbox',
				'checked': effEnabled ? 'checked' : null,
				'change': function() { policyDraft.enabled = enabledCb.checked; }
			});
			var defaultPolicySel = E('select', {
				'class': 'cbi-input-select',
				'change': function() { policyDraft.default_policy = defaultPolicySel.value; }
			}, [
				E('option', { 'value': 'proxy', 'selected': effDefPol === 'proxy' ? 'selected' : null }, _('Proxy (Default)')),
				E('option', { 'value': 'bypass', 'selected': effDefPol === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
				E('option', { 'value': 'block', 'selected': effDefPol === 'block' ? 'selected' : null }, _('Block (Reject)'))
			]);
			var savePolBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					savePolBtn.disabled = true;
					savePolicyPatch({
						enabled: enabledCb.checked,
						default_policy: defaultPolicySel.value
					}).then(function() {
						savePolBtn.disabled = false;
					});
				}
			}, _('Save Policy'));

			var policySection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Global Traffic Policy')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Enable Traffic Rules')),
					E('div', { 'class': 'cbi-value-field' }, [
						enabledCb,
						E('div', { 'class': 'cbi-value-description' }, _('Built-in private, loopback, LAN, and WAN reserved subnets always bypass interception regardless of this switch. Fake-IP ranges always enter sing-box before rule evaluation.'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Default Unmatched Policy')),
					E('div', { 'class': 'cbi-value-field' }, [
						defaultPolicySel,
						E('div', { 'class': 'cbi-value-description' }, _('Applied to traffic that does not match any enabled rule below. Note: traffic sent to Proxy is still subject to sing-box internal routing rules.'))
					])
				]),
				E('div', { 'style': 'margin-top:8px;' }, savePolBtn)
			]);

			var toolbar = E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;' }, [
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-add',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openRuleModal(null); }
					}, _('Add Rule')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'disabled': busy ? 'disabled' : null,
						'click': function() { refreshStatus(true); }
					}, _('Refresh'))
				]),
				E('small', { 'style': 'opacity:0.8;' }, _('Evaluated top-to-bottom (First-Match Wins).'))
			]);

			var rows = [
				E('tr', { 'class': 'tr cbi-section-table-titles' }, [
					E('th', { 'class': 'th', 'style': 'width:48px;' }, '#'),
					E('th', { 'class': 'th' }, _('Name')),
					E('th', { 'class': 'th' }, _('Type')),
					E('th', { 'class': 'th' }, _('Match Target')),
					E('th', { 'class': 'th' }, _('Protocol')),
					E('th', { 'class': 'th' }, _('Action')),
					E('th', { 'class': 'th' }, _('Status')),
					E('th', { 'class': 'th right' }, _('Order & Actions'))
				])
			];

			if (rules.length === 0) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td center', 'colspan': '8' }, _('No traffic rules configured. All non-reserved traffic follows Default Unmatched Policy.'))
				]));
			} else {
				rules.forEach(function(rule, idx) {
					rows.push(E('tr', {
						'class': 'tr cbi-section-table-row',
						'style': rule.enabled ? '' : 'opacity:0.6;'
					}, [
						E('td', { 'class': 'td' }, String(idx + 1)),
						E('td', { 'class': 'td' }, E('strong', {}, rule.name || rule.id)),
						E('td', { 'class': 'td' }, formatMatchType(rule.match_type)),
						E('td', { 'class': 'td' }, renderRuleTargetSummary(rule)),
						E('td', { 'class': 'td' }, formatProtoLabel(rule.proto)),
						E('td', { 'class': 'td' }, renderPolicyBadge(rule.policy, false)),
						E('td', { 'class': 'td' }, rule.enabled
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td right' }, E('div', { 'style': 'display:flex;gap:4px;justify-content:flex-end;flex-wrap:wrap;' }, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Up'),
								'disabled': (busy || idx === 0) ? 'disabled' : null,
								'click': function() { moveRule(idx, -1); }
							}, '↑'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Down'),
								'disabled': (busy || idx === rules.length - 1) ? 'disabled' : null,
								'click': function() { moveRule(idx, 1); }
							}, '↓'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button',
								'disabled': busy ? 'disabled' : null,
								'click': function() { toggleRuleEnabled(rule); }
							}, rule.enabled ? _('Disable') : _('Enable')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openRuleModal(rule); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-negative',
								'disabled': busy ? 'disabled' : null,
								'click': function() { deleteRule(rule); }
							}, _('Delete'))
						]))
					]));
				});
			}

			var tableSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Ordered Traffic Rules')),
				toolbar,
				E('table', { 'class': 'table cbi-section-table' }, rows)
			]);

			dom.content(tabPanel, [ policySection, tableSection ]);
		}

		// ---------------- Tab 2: LAN Devices ----------------

		function openDeviceModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var d = existing || {};
			var errBox = E('div', { 'style': 'display:none;' });

			var nameInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.name || '',
				'placeholder': _('e.g. Home NAS / Kids Tablet')
			});
			var macInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.mac || '',
				'placeholder': 'AA:BB:CC:DD:EE:FF'
			});
			var ipInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': d.ip || '',
				'placeholder': '192.168.1.50'
			});
			var policySelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'bypass', 'selected': (d.policy || 'bypass') === 'bypass' ? 'selected' : null }, _('Bypass (Direct)')),
				E('option', { 'value': 'proxy', 'selected': d.policy === 'proxy' ? 'selected' : null }, _('Proxy (Follow Traffic Rules)')),
				E('option', { 'value': 'block', 'selected': d.policy === 'block' ? 'selected' : null }, _('Block WAN (LAN & Router Allowed)'))
			]);
			var enabledCb = E('input', {
				'type': 'checkbox',
				'checked': (d.enabled !== false) ? 'checked' : null
			});

			var hintKeys = Object.keys(hostHints).sort();
			var hintSelect = E('select', { 'class': 'cbi-input-select' },
				[ E('option', { 'value': '' }, _('-- Quick Fill from Discovered LAN Hosts --')) ].concat(
					hintKeys.map(function(mac) {
						var info = hostHints[mac] || {};
						var parts = [ mac ];
						if (info.name)
							parts.push(info.name);
						if (Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
							parts.push(info.ipaddrs[0]);
						return E('option', { 'value': mac }, parts.join(' - '));
					})
				)
			);
			hintSelect.addEventListener('change', function() {
				var mac = hintSelect.value;
				if (!mac || !hostHints[mac])
					return;
				var info = hostHints[mac];
				macInput.value = mac.toUpperCase();
				if (!nameInput.value.trim() && info.name)
					nameInput.value = info.name;
				if (!ipInput.value.trim() && Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
					ipInput.value = info.ipaddrs[0];
			});

			function showFormErr(msg) {
				errBox.style.display = 'block';
				dom.content(errBox, E('div', { 'class': 'alert-message error' }, msg));
			}

			var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Apply'));
			saveBtn.addEventListener('click', function() {
				errBox.style.display = 'none';
				var macTokens = splitTokens(macInput.value);
				var ipTokens = splitTokens(ipInput.value);

				if (macTokens.length === 0 && ipTokens.length === 0) {
					showFormErr(_('Specify at least a MAC address or an IP/CIDR.'));
					return;
				}
				for (var i = 0; i < macTokens.length; i++) {
					if (!isValidMac(macTokens[i])) {
						showFormErr(_('Invalid MAC address: "%s" (expected XX:XX:XX:XX:XX:XX).').format(macTokens[i]));
						return;
					}
				}
				for (var j = 0; j < ipTokens.length; j++) {
					if (!isIpv4OrCidr(ipTokens[j]) && !isIpv6OrCidr(ipTokens[j])) {
						showFormErr(_('Invalid IP or CIDR: "%s".').format(ipTokens[j]));
						return;
					}
				}

				saveBtn.disabled = true;
				nimbusApi.accessDeviceSave({
					section_id: isEdit ? d.id : '',
					name: nameInput.value.trim(),
					enabled: enabledCb.checked,
					mac: macTokens.join(', '),
					ip: ipTokens.join(', '),
					policy: policySelect.value
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						showFormErr(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('LAN device rule saved and applied.')
						: _('LAN device rule saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					showFormErr(nimbusApi.formatError(err));
				});
			});

			var modalItems = [ errBox ];
			if (hintKeys.length > 0) {
				modalItems.push(E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Discovered Hosts')),
					E('div', { 'class': 'cbi-value-field' }, hintSelect)
				]));
			}
			modalItems.push(
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Description')),
					E('div', { 'class': 'cbi-value-field' }, nameInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('MAC Address')),
					E('div', { 'class': 'cbi-value-field' }, macInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('IP / CIDR')),
					E('div', { 'class': 'cbi-value-field' }, ipInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Device Policy')),
					E('div', { 'class': 'cbi-value-field' }, [
						policySelect,
						E('div', { 'class': 'cbi-value-description' }, _('Block WAN prevents internet access while keeping router management (DHCP/DNS/LuCI/SSH) and local LAN subnets reachable.'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, enabledCb)
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			);

			ui.showModal(isEdit ? _('Edit LAN Device Rule: %s').format(d.name || d.id) : _('Add LAN Device Rule'), modalItems);
		}

		function moveDevice(idx, delta) {
			var devs = statusData.devices || [];
			var targetIdx = idx + delta;
			if (busy || targetIdx < 0 || targetIdx >= devs.length)
				return;

			var ids = devs.map(function(d) { return d.id; });
			var tmp = ids[idx];
			ids[idx] = ids[targetIdx];
			ids[targetIdx] = tmp;

			busy = true;
			renderActiveTab();
			nimbusApi.accessReorder('device', ids).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function toggleDeviceEnabled(dev) {
			if (busy)
				return;
			busy = true;
			renderActiveTab();
			nimbusApi.accessDeviceSave({
				section_id: dev.id,
				name: dev.name,
				enabled: !dev.enabled,
				mac: dev.mac,
				ip: dev.ip,
				policy: dev.policy
			}).then(function(res) {
				busy = false;
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					renderActiveTab();
					return;
				}
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function deleteDevice(dev) {
			if (busy)
				return;
			nimbusApi.confirmAction(
				_('Delete LAN Device Rule'),
				_('Delete LAN device rule "%s"?').format(dev.name || dev.mac || dev.ip || dev.id)
			).then(function(yes) {
				if (!yes || busy)
					return;
				busy = true;
				renderActiveTab();
				return nimbusApi.accessDeviceDelete(dev.id).then(function(res) {
					busy = false;
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
					} else {
						notifyReloadWarnings(res);
						nimbusApi.notifySuccess(res.hot_reloaded
							? _('LAN device rule deleted and kernel rules updated.')
							: _('LAN device rule deleted.'));
					}
					return refreshStatus();
				});
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function renderDevicesTab() {
			var acc = statusData.access || {};
			var devs = statusData.devices || [];
			var effMode = ('lan_device_mode' in policyDraft) ? policyDraft.lan_device_mode : (acc.lan_device_mode || 'default_proxy');

			var modeSelect = E('select', {
				'class': 'cbi-input-select',
				'change': function() { policyDraft.lan_device_mode = modeSelect.value; }
			}, [
				E('option', { 'value': 'default_proxy', 'selected': effMode === 'default_proxy' ? 'selected' : null }, _('Proxy Unmatched Devices (Default)')),
				E('option', { 'value': 'default_bypass', 'selected': effMode === 'default_bypass' ? 'selected' : null }, _('Bypass Unmatched Devices (Direct)'))
			]);
			var saveDevModeBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					saveDevModeBtn.disabled = true;
					savePolicyPatch({ lan_device_mode: modeSelect.value }).then(function() {
						saveDevModeBtn.disabled = false;
					});
				}
			}, _('Save Policy'));

			var modeSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Default LAN Device Policy')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Unmatched LAN Devices')),
					E('div', { 'class': 'cbi-value-field' }, [
						modeSelect,
						E('div', { 'class': 'cbi-value-description' }, _('Fallback policy for LAN clients not matched by any enabled device rule below. Devices set to Proxy proceed into Traffic Rules evaluation.'))
					])
				]),
				E('div', { 'style': 'margin-top:8px;' }, saveDevModeBtn)
			]);

			var toolbar = E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;' }, [
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-add',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openDeviceModal(null); }
					}, _('Add Device Rule')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'disabled': busy ? 'disabled' : null,
						'click': function() { refreshStatus(true); }
					}, _('Refresh'))
				]),
				E('small', { 'style': 'opacity:0.8;' }, _('Evaluated top-to-bottom before Traffic Rules (First-Match Wins).'))
			]);

			var rows = [
				E('tr', { 'class': 'tr cbi-section-table-titles' }, [
					E('th', { 'class': 'th', 'style': 'width:48px;' }, '#'),
					E('th', { 'class': 'th' }, _('Description')),
					E('th', { 'class': 'th' }, _('MAC Address')),
					E('th', { 'class': 'th' }, _('IP / CIDR')),
					E('th', { 'class': 'th' }, _('Policy')),
					E('th', { 'class': 'th' }, _('Status')),
					E('th', { 'class': 'th right' }, _('Order & Actions'))
				])
			];

			if (devs.length === 0) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td center', 'colspan': '7' }, _('No per-device rules configured.'))
				]));
			} else {
				devs.forEach(function(dev, idx) {
					rows.push(E('tr', {
						'class': 'tr cbi-section-table-row',
						'style': dev.enabled ? '' : 'opacity:0.6;'
					}, [
						E('td', { 'class': 'td' }, String(idx + 1)),
						E('td', { 'class': 'td' }, E('strong', {}, dev.name || '-')),
						E('td', { 'class': 'td' }, dev.mac ? E('code', {}, dev.mac) : '-'),
						E('td', { 'class': 'td' }, dev.ip ? E('code', {}, dev.ip) : '-'),
						E('td', { 'class': 'td' }, renderPolicyBadge(dev.policy, true)),
						E('td', { 'class': 'td' }, dev.enabled
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td right' }, E('div', { 'style': 'display:flex;gap:4px;justify-content:flex-end;flex-wrap:wrap;' }, [
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Up'),
								'disabled': (busy || idx === 0) ? 'disabled' : null,
								'click': function() { moveDevice(idx, -1); }
							}, '↑'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'title': _('Move Down'),
								'disabled': (busy || idx === devs.length - 1) ? 'disabled' : null,
								'click': function() { moveDevice(idx, 1); }
							}, '↓'),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button',
								'disabled': busy ? 'disabled' : null,
								'click': function() { toggleDeviceEnabled(dev); }
							}, dev.enabled ? _('Disable') : _('Enable')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openDeviceModal(dev); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-negative',
								'disabled': busy ? 'disabled' : null,
								'click': function() { deleteDevice(dev); }
							}, _('Delete'))
						]))
					]));
				});
			}

			var tableSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('LAN Device Rules')),
				toolbar,
				E('table', { 'class': 'table cbi-section-table' }, rows)
			]);

			dom.content(tabPanel, [ modeSection, tableSection ]);
		}

		// ---------------- Tab 3: List Sources ----------------

		function formatSavedListNotice(filename, res) {
			var fmt = (res && res.format === 'domain') ? 'domain' : 'ip';
			if (fmt === 'domain') {
				return res.hot_reloaded
					? _('Saved "%s" (%d domains) and hot-applied access control.').format(filename, res.domain_count || 0)
					: _('Saved "%s" (%d domains).').format(filename, res.domain_count || 0);
			}
			return res.hot_reloaded
				? _('Saved "%s" (%d IPv4, %d IPv6) and atomically hot-reloaded nftables.').format(filename, res.v4_count || 0, res.v6_count || 0)
				: _('Saved "%s" (%d IPv4, %d IPv6).').format(filename, res.v4_count || 0, res.v6_count || 0);
		}

		function showInvalidUploadModal(filename, res) {
			ui.showModal(_('Validation Failed: %s').format(filename), [
				renderInvalidLinesBox(res),
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
				])
			]);
		}

		function handleUploadList(src, btn, onDone) {
			nimbusApi.uploadListFile(btn).then(function() {
				return nimbusApi.listSave({
					filename: src.filename,
					from_upload: true
				});
			}).then(function(res) {
				if (!res || res.ok === false) {
					if (res && Array.isArray(res.invalid_lines) && res.invalid_lines.length > 0)
						showInvalidUploadModal(src.filename, res);
					else
						nimbusApi.notifyError(res);
					return;
				}
				notifyReloadWarnings(res);
				nimbusApi.notifySuccess(formatSavedListNotice(src.filename, res));
				return refreshStatus().then(function() {
					if (onDone)
						onDone(res);
				});
			}).catch(function(err) {
				if (!nimbusApi.isUploadCancelled(err))
					nimbusApi.notifyError(err);
			});
		}

		function openLocalEditor(src) {
			nimbusApi.listRead(src.filename).then(function(res) {
				var content = '';
				if (res && res.ok)
					content = res.content || '';
				else if (res && res.code !== 'E_NOT_FOUND') {
					nimbusApi.notifyError(res);
					return;
				}

				var isDomain = (src.format === 'domain');
				var errBox = E('div', { 'style': 'display:none;' });
				var textarea = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': '16',
					'spellcheck': 'false',
					'placeholder': isDomain
						? '# example.com\n# 0.0.0.0 ads.example.com\n# ||tracker.example.net^'
						: '# 1.1.8.0/24\n# 2400:3200::/32',
					'style': 'width:100%;font-family:monospace;font-size:12px;resize:vertical;'
				}, content);
				var sizeLabel = E('small', { 'style': 'opacity:0.75;' });
				var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save & Hot-Reload'));

				function updateByteCount() {
					var len = nimbusApi.utf8ByteLength(textarea.value);
					var over = len > nimbusApi.MAX_DIRECT_TEXT_BYTES;
					var txt = _('%s / %s direct limit').format(
						nimbusApi.formatBytes(len),
						nimbusApi.formatBytes(nimbusApi.MAX_DIRECT_TEXT_BYTES)
					);
					sizeLabel.style.opacity = over ? '1' : '0.75';
					dom.content(sizeLabel, over ? E('strong', {}, txt) : txt);
				}

				textarea.addEventListener('input', updateByteCount);
				updateByteCount();

				saveBtn.addEventListener('click', function() {
					errBox.style.display = 'none';
					var raw = textarea.value;
					if (nimbusApi.utf8ByteLength(raw) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
						errBox.style.display = 'block';
						dom.content(errBox, E('div', { 'class': 'alert-message error' },
							_('Content exceeds the 256 KiB inline transfer limit. Use "Upload .txt File" instead.')));
						return;
					}

					saveBtn.disabled = true;
					nimbusApi.listSave({
						filename: src.filename,
						content: raw,
						from_upload: false
					}).then(function(sres) {
						saveBtn.disabled = false;
						if (!sres || sres.ok === false) {
							errBox.style.display = 'block';
							dom.content(errBox, renderInvalidLinesBox(sres));
							return;
						}
						ui.hideModal();
						notifyReloadWarnings(sres);
						nimbusApi.notifySuccess(formatSavedListNotice(src.filename, sres));
						return refreshStatus();
					}).catch(function(err) {
						saveBtn.disabled = false;
						errBox.style.display = 'block';
						dom.content(errBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(err)));
					});
				});

				ui.showModal(_('Edit List: %s').format(src.filename), [
					E('p', { 'class': 'cbi-section-descr' }, isDomain
						? _('Enter one domain per line (plain domain, hosts "0.0.0.0 domain", or Adblock "||domain^"). Comments beginning with "#", ";", or "//" are supported.')
						: _('Enter one IPv4, IPv6, or CIDR range per line. Comments beginning with "#", ";", or "//" are supported.')),
					errBox,
					textarea,
					E('div', { 'style': 'margin:6px 0 12px;' }, sizeLabel),
					E('div', { 'style': 'display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;' }, [
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'click': function(ev) {
								handleUploadList(src, ev.currentTarget, function() {
									ui.hideModal();
								});
							}
						}, _('Upload .txt File')),
						E('div', { 'style': 'display:flex;gap:8px;' }, [
							E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
							saveBtn
						])
					])
				]);
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function openCleanedPreview(src) {
			nimbusApi.listRead(src.filename).then(function(res) {
				if (!res || res.ok === false) {
					nimbusApi.notifyError(res);
					return;
				}
				var parsed = previewCleanList(res.content || '', src.format || 'ip', src.family || 'auto');
				var badges = (parsed.format === 'domain')
					? [ E('span', { 'class': 'label' }, _('Domains: %d').format(parsed.domains.length)) ]
					: [
						E('span', { 'class': 'label' }, _('IPv4: %d').format(parsed.v4.length)),
						E('span', { 'class': 'label notice' }, _('IPv6: %d').format(parsed.v6.length))
					];
				badges.push(E('em', {}, _('Ignored / Comments: %d').format(parsed.ignored)));
				if (parsed.invalid.length > 0)
					badges.push(E('strong', {}, _('Invalid: %d').format(parsed.invalid.length)));

				var body = [
					E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;' }, badges)
				];

				if (parsed.invalid.length > 0) {
					body.push(E('div', { 'class': 'alert-message warning' }, [
						E('strong', {}, _('Unrecognized Lines (skipped):')),
						E('ul', { 'style': 'margin:4px 0 0 18px;' }, parsed.invalid.slice(0, 10).map(function(it) {
							return E('li', {}, _('Line %d: %s').format(it.line, it.text));
						}))
					]));
				}

				body.push(E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': '14',
					'readonly': 'readonly',
					'style': 'width:100%;font-family:monospace;font-size:12px;'
				}, parsed.cleaned || _('(empty)')));

				body.push(E('div', { 'class': 'right', 'style': 'margin-top:10px;display:flex;justify-content:flex-end;gap:8px;' }, [
					parsed.cleaned ? E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': function() {
							nimbusApi.copyToClipboard(parsed.cleaned).then(function() {
								nimbusApi.notifySuccess(_('Cleaned list entries copied to clipboard.'));
							}, function() {
								nimbusApi.notifyError(_('Failed to copy to clipboard.'));
							});
						}
					}, _('Copy Cleaned')) : '',
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close'))
				]));

				ui.showModal(_('Cleaned Preview: %s').format(src.filename), body);
			}).catch(function(err) {
				nimbusApi.notifyError(err);
			});
		}

		function openSourceModal(existing) {
			var isEdit = Boolean(existing && existing.id);
			var s = existing || {};
			var errBox = E('div', { 'style': 'display:none;' });

			var nameInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.name || '',
				'placeholder': _('e.g. Custom Direct / Ad Domains')
			});
			var formatSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'ip', 'selected': (s.format || 'ip') === 'ip' ? 'selected' : null }, _('IP / CIDR List')),
				E('option', { 'value': 'domain', 'selected': s.format === 'domain' ? 'selected' : null }, _('Domain List'))
			]);
			var typeSelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'local', 'selected': (s.type || 'local') === 'local' ? 'selected' : null }, _('Local File')),
				E('option', { 'value': 'url', 'selected': s.type === 'url' ? 'selected' : null }, _('Remote URL'))
			]);
			var familySelect = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'auto', 'selected': (s.family || 'auto') === 'auto' ? 'selected' : null }, _('Auto (IPv4 + IPv6)')),
				E('option', { 'value': 'ipv4', 'selected': s.family === 'ipv4' ? 'selected' : null }, _('IPv4 Only')),
				E('option', { 'value': 'ipv6', 'selected': s.family === 'ipv6' ? 'selected' : null }, _('IPv6 Only'))
			]);
			var enabledCb = E('input', {
				'type': 'checkbox',
				'checked': (s.enabled !== false) ? 'checked' : null
			});
			var fileInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.filename || '',
				'placeholder': 'custom_list.txt'
			});
			var urlInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': s.url || '',
				'placeholder': 'https://example.com/list.txt'
			});
			var viaProxyCb = E('input', {
				'type': 'checkbox',
				'checked': s.via_proxy ? 'checked' : null
			});

			var familyRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Address Family')),
				E('div', { 'class': 'cbi-value-field' }, familySelect)
			]);
			var localRow = E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Filename')),
				E('div', { 'class': 'cbi-value-field' }, [
					fileInput,
					E('div', { 'class': 'cbi-value-description' }, _('Stored under /etc/nimbus/lists/local/, e.g. custom_direct.txt.'))
				])
			]);
			var urlBox = E('div', {}, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Source URL')),
					E('div', { 'class': 'cbi-value-field' }, urlInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Fetch via Proxy')),
					E('div', { 'class': 'cbi-value-field' }, viaProxyCb)
				])
			]);

			function syncSourceFields() {
				var isLocal = (typeSelect.value === 'local');
				var isIp = (formatSelect.value === 'ip');
				localRow.style.display = isLocal ? '' : 'none';
				urlBox.style.display = isLocal ? 'none' : 'block';
				familyRow.style.display = isIp ? '' : 'none';
			}
			typeSelect.addEventListener('change', syncSourceFields);
			formatSelect.addEventListener('change', syncSourceFields);
			syncSourceFields();

			function showFormErr(msg) {
				errBox.style.display = 'block';
				dom.content(errBox, E('div', { 'class': 'alert-message error' }, msg));
			}

			var saveBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save' }, _('Save'));
			saveBtn.addEventListener('click', function() {
				errBox.style.display = 'none';
				var name = nameInput.value.trim();
				var ltype = typeSelect.value;
				var fmt = formatSelect.value;
				var fname = fileInput.value.trim();
				var url = urlInput.value.trim();

				if (!name) {
					showFormErr(_('Source name is required.'));
					return;
				}
				if (ltype === 'local' && !isValidListFilename(fname)) {
					showFormErr(_('Filename must match ^[A-Za-z0-9._-]+\\.txt$ (no path separators or "..").'));
					return;
				}
				if (ltype === 'url' && !isHttpUrl(url)) {
					showFormErr(_('Remote source requires a valid http:// or https:// URL.'));
					return;
				}

				saveBtn.disabled = true;
				nimbusApi.listSourceSave({
					section_id: isEdit ? s.id : '',
					name: name,
					type: ltype,
					format: fmt,
					enabled: enabledCb.checked,
					family: fmt === 'domain' ? 'auto' : familySelect.value,
					filename: ltype === 'local' ? fname : '',
					url: ltype === 'url' ? url : '',
					via_proxy: ltype === 'url' ? viaProxyCb.checked : false
				}).then(function(res) {
					saveBtn.disabled = false;
					if (!res || res.ok === false) {
						showFormErr(nimbusApi.formatError(res));
						return;
					}
					ui.hideModal();
					notifyReloadWarnings(res);
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('List source saved and hot-applied.')
						: _('List source saved.'));
					return refreshStatus();
				}).catch(function(err) {
					saveBtn.disabled = false;
					showFormErr(nimbusApi.formatError(err));
				});
			});

			ui.showModal(isEdit ? _('Edit List Source: %s').format(s.name || s.id) : _('Add List Source'), [
				errBox,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Name')),
					E('div', { 'class': 'cbi-value-field' }, nameInput)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Content Format')),
					E('div', { 'class': 'cbi-value-field' }, formatSelect)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Source Type')),
					E('div', { 'class': 'cbi-value-field' }, typeSelect)
				]),
				familyRow,
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Enabled')),
					E('div', { 'class': 'cbi-value-field' }, enabledCb)
				]),
				localRow,
				urlBox,
				E('div', { 'class': 'right' }, [
					E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Cancel')),
					' ',
					saveBtn
				])
			]);
		}

		function runListUpdate(sectionId) {
			if (busy)
				return;
			busy = true;
			renderActiveTab();

			nimbusApi.listUpdate(sectionId || '').then(function(res) {
				busy = false;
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
				if (!res || (res.ok === false && failed === 0)) {
					nimbusApi.notifyError(res);
				} else if (failed > 0 || res.all_succeeded === false) {
					var warnSummary = res.hot_reloaded
						? _('Remote list update finished: %d updated, %d unchanged, %d failed, kernel sets hot-reloaded.').format(updated, unchanged, failed)
						: _('Remote list update finished: %d updated, %d unchanged, %d failed.').format(updated, unchanged, failed);
					var warnNode = errs.length
						? E('div', {}, [ E('p', {}, warnSummary), E('p', {}, errs.join('; ')) ])
						: E('p', {}, warnSummary);
					ui.addNotification(null, warnNode, 'warning');
				} else {
					nimbusApi.notifySuccess(res.hot_reloaded
						? _('Remote lists updated: %d updated, %d unchanged, kernel sets hot-reloaded.').format(updated, unchanged)
						: _('Remote lists updated: %d updated, %d unchanged.').format(updated, unchanged));
				}
				return refreshStatus();
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				return refreshStatus();
			});
		}

		function deleteSource(src) {
			if (busy)
				return;
			nimbusApi.confirmAction(
				_('Delete List Source'),
				_('Delete list source "%s" and its associated file/cache?').format(src.name || src.id)
			).then(function(yes) {
				if (!yes || busy)
					return;
				busy = true;
				renderActiveTab();
				return nimbusApi.listDelete(src.id).then(function(res) {
					busy = false;
					if (!res || res.ok === false) {
						nimbusApi.notifyError(res);
					} else {
						notifyReloadWarnings(res);
						nimbusApi.notifySuccess(res.hot_reloaded
							? _('List source deleted and kernel rules updated.')
							: _('List source deleted.'));
					}
					return refreshStatus();
				});
			}).catch(function(err) {
				busy = false;
				nimbusApi.notifyError(err);
				renderActiveTab();
			});
		}

		function renderSourcesTab() {
			var acc = statusData.access || {};
			var sources = statusData.sources || [];
			var hasUrl = sources.some(function(s) { return s.type === 'url' && s.enabled !== false; });
			var effAuto = ('auto_update' in policyDraft) ? policyDraft.auto_update : (acc.auto_update !== false);
			var effCron = ('update_cron' in policyDraft) ? policyDraft.update_cron : (acc.update_cron || '30 4 * * *');

			var autoCb = E('input', {
				'type': 'checkbox',
				'checked': effAuto ? 'checked' : null,
				'change': function() { policyDraft.auto_update = autoCb.checked; }
			});
			var cronInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'value': effCron,
				'placeholder': '30 4 * * *',
				'input': function() { policyDraft.update_cron = cronInput.value; }
			});
			var saveSchedBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'disabled': busy ? 'disabled' : null,
				'click': function() {
					saveSchedBtn.disabled = true;
					savePolicyPatch({
						auto_update: autoCb.checked,
						update_cron: cronInput.value.trim()
					}, _('Remote list update schedule saved.')).then(function() {
						saveSchedBtn.disabled = false;
					});
				}
			}, _('Save Schedule'));

			var scheduleSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Remote List Auto-Update')),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Auto Update Remote Lists')),
					E('div', { 'class': 'cbi-value-field' }, autoCb)
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Cron Schedule')),
					E('div', { 'class': 'cbi-value-field' }, [
						cronInput,
						E('div', { 'class': 'cbi-value-description' }, _('Standard 5-field cron expression, e.g. 30 4 * * *.'))
					])
				]),
				E('div', { 'style': 'margin-top:8px;' }, saveSchedBtn)
			]);

			var toolbar = E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;' }, [
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-add',
						'disabled': busy ? 'disabled' : null,
						'click': function() { openSourceModal(null); }
					}, _('Add Source')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'disabled': (busy || !hasUrl) ? 'disabled' : null,
						'click': function() { runListUpdate(''); }
					}, _('Update All Remote Sources')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'disabled': busy ? 'disabled' : null,
						'click': function() { refreshStatus(true); }
					}, _('Refresh'))
				]),
				busy ? E('span', { 'class': 'spinning' }, _('Updating...')) : ''
			]);

			var rows = [
				E('tr', { 'class': 'tr cbi-section-table-titles' }, [
					E('th', { 'class': 'th' }, _('Name')),
					E('th', { 'class': 'th' }, _('Format')),
					E('th', { 'class': 'th' }, _('Type')),
					E('th', { 'class': 'th' }, _('Status')),
					E('th', { 'class': 'th' }, _('Target')),
					E('th', { 'class': 'th' }, _('Entries & File')),
					E('th', { 'class': 'th' }, _('Used By')),
					E('th', { 'class': 'th right' }, _('Actions'))
				])
			];

			if (sources.length === 0) {
				rows.push(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td center', 'colspan': '8' }, _('No list sources configured.'))
				]));
			} else {
				sources.forEach(function(src) {
					var targetEl = src.type === 'local'
						? E('code', {}, src.filename || '-')
						: E('span', { 'style': 'display:inline-block;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;', 'title': src.url || '' }, src.url || '-');

					var isDomain = (src.format === 'domain');
					var fmtLabel = isDomain
						? E('span', { 'class': 'label notice' }, _('Domain'))
						: E('span', { 'class': 'label' }, 'IP (%s)'.format(src.family || 'auto'));

					var countLine = isDomain
						? _('Domains: %d').format(src.domain_count || 0)
						: _('IPv4: %d / IPv6: %d').format(src.v4_count || 0, src.v6_count || 0);

					var statsEl = E('div', {}, [
						E('div', {}, countLine),
						E('small', { 'style': 'opacity:0.75;' }, src.exists
							? '%s · %s'.format(nimbusApi.formatBytes(src.size_bytes || 0), nimbusApi.formatTimestamp(src.mtime))
							: _('Not cached / missing'))
					]);

					var refIds = Array.isArray(src.used_by_rules) ? src.used_by_rules : [];
					var usedByText = refIds.length > 0
						? refIds.map(function(rid) {
							var rr = getRuleById(rid);
							return rr ? (rr.name || rr.id) : rid;
						}).join(', ')
						: _('(unused)');

					var actBtns = [];
					if (src.type === 'local') {
						actBtns.push(
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-edit',
								'disabled': busy ? 'disabled' : null,
								'click': function() { openLocalEditor(src); }
							}, _('Edit')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral',
								'disabled': (busy || !src.exists) ? 'disabled' : null,
								'click': function() { openCleanedPreview(src); }
							}, _('Preview')),
							E('button', {
								'type': 'button',
								'class': 'btn cbi-button cbi-button-action',
								'disabled': busy ? 'disabled' : null,
								'click': function(ev) { handleUploadList(src, ev.currentTarget); }
							}, _('Upload .txt'))
						);
					} else {
						actBtns.push(E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-action',
							'disabled': busy ? 'disabled' : null,
							'click': function() { runListUpdate(src.id); }
						}, _('Update')));
					}

					actBtns.push(
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button',
							'disabled': busy ? 'disabled' : null,
							'click': function() { openSourceModal(src); }
						}, _('Meta')),
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-negative',
							'disabled': busy ? 'disabled' : null,
							'click': function() { deleteSource(src); }
						}, _('Delete'))
					);

					rows.push(E('tr', { 'class': 'tr cbi-section-table-row' }, [
						E('td', { 'class': 'td' }, E('strong', {}, src.name || src.id)),
						E('td', { 'class': 'td' }, fmtLabel),
						E('td', { 'class': 'td' }, src.type === 'local' ? _('Local') : _('Remote URL')),
						E('td', { 'class': 'td' }, src.enabled !== false
							? E('span', { 'class': 'label' }, _('Enabled'))
							: E('em', {}, _('Disabled'))),
						E('td', { 'class': 'td' }, targetEl),
						E('td', { 'class': 'td' }, statsEl),
						E('td', { 'class': 'td' }, E('small', {}, usedByText)),
						E('td', { 'class': 'td right' }, E('div', { 'style': 'display:flex;gap:4px;justify-content:flex-end;flex-wrap:wrap;' }, actBtns))
					]));
				});
			}

			var listSection = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('List Sources (.txt)')),
				toolbar,
				E('table', { 'class': 'table cbi-section-table' }, rows)
			]);

			dom.content(tabPanel, [ scheduleSection, listSection ]);
		}

		function renderActiveTab() {
			if (activeTab === 'devices')
				renderDevicesTab();
			else if (activeTab === 'sources')
				renderSourcesTab();
			else
				renderRulesTab();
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
				_('Pure kernel-plane traffic rules, LAN device control, and IP/domain list sources powered by nftables and dnsmasq — zero sing-box config injection or restarts.')),
			bannerBox,
			tabMenu,
			tabPanel
		]);
	}
});
