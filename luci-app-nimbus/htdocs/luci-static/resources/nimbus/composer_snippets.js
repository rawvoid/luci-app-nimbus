'use strict';
'require baseclass';
'require ui';

var idSeq = 0;

var DEFAULT_PROXY_TAG = '🚀 Proxy';
var DEFAULT_AUTO_TAG = '⚡ Auto';
var DEFAULT_ANTHROPIC_TAG = '🤖 Anthropic';
var DEFAULT_OPENAI_TAG = '💬 OpenAI';
var DEFAULT_GOOGLE_TAG = '🔍 Google';
var DEFAULT_APPLE_TAG = '🍎 Apple';
var DEFAULT_MICROSOFT_TAG = '🪟 Microsoft';
var DEFAULT_DIRECT_TAG = '🎯 Direct';

var INBOUND_TYPES = [
	'mixed', 'socks', 'http', 'redirect', 'tproxy', 'direct', 'tun',
	'vless', 'vmess', 'shadowsocks', 'trojan', 'hysteria2', 'anytls'
];

var OUTBOUND_TYPES = [
	'direct', 'vless', 'vmess', 'trojan', 'shadowsocks',
	'hysteria2', 'anytls', 'tuic', 'naive', 'socks', 'http', 'ssh', 'tor'
];

var GROUP_TYPES = [ 'selector', 'urltest' ];

var DNS_SERVER_TYPES = [
	'udp', 'tcp', 'tls', 'https', 'h3', 'quic',
	'fakeip', 'hosts', 'local', 'dhcp', 'resolved', 'tailscale'
];

var DNS_RULE_ACTIONS = [
	'route', 'evaluate', 'respond', 'route-options', 'reject', 'predefined'
];

var ROUTE_RULE_ACTIONS = [
	'route', 'route-options', 'bypass', 'reject', 'hijack-dns', 'sniff', 'resolve'
];

var RULE_SET_TYPES = [ 'remote', 'local', 'inline' ];

var RULE_SET_FORMATS = [ 'binary', 'source' ];

var DNS_STRATEGIES = [ '', 'prefer_ipv4', 'prefer_ipv6', 'ipv4_only', 'ipv6_only' ];

var RULE_PROTOCOLS = [
	'dns', 'quic', 'tls', 'http', 'bittorrent', 'stun', 'ssh', 'dtls', 'rdp', 'ntp'
];

var DNS_QUERY_TYPES = [
	'A', 'AAAA', 'HTTPS', 'SVCB', 'CNAME', 'TXT', 'MX', 'NS', 'PTR', 'SRV', 'SOA'
];

var CLASH_MODES = [ 'Rule', 'Global', 'Direct' ];

var TARGETLESS_ROUTE_ACTIONS = [ 'sniff', 'hijack-dns', 'reject', 'route-options', 'resolve' ];
var TARGETLESS_DNS_ACTIONS = [ 'reject', 'respond', 'predefined', 'route-options' ];

var RULE_MATCH_GROUPS = [
	{ id: 'common', label: _('Common') },
	{ id: 'domain', label: _('Domain') },
	{ id: 'network', label: _('IP & Port') },
	{ id: 'source', label: _('Source & Context') }
];

var RULE_MATCH_FIELDS = [
	{
		key: 'rule_set',
		label: _('Rule Sets'),
		group: 'common',
		kind: 'dropdown',
		scopes: [ 'dns', 'route' ],
		provider: 'rule_sets',
		create: true,
		placeholder: _('Select or enter rule set tags'),
		customPlaceholder: _('Add rule set tag...')
	},
	{
		key: 'protocol',
		label: _('Protocol'),
		group: 'common',
		kind: 'dropdown',
		scopes: [ 'route' ],
		provider: 'protocols',
		create: true,
		placeholder: _('Select or enter protocols'),
		customPlaceholder: _('Add protocol...')
	},
	{
		key: 'query_type',
		label: _('Query Type'),
		group: 'common',
		kind: 'dropdown',
		scopes: [ 'dns' ],
		provider: 'query_types',
		create: true,
		placeholder: _('Select or enter DNS query types'),
		customPlaceholder: _('Add query type...')
	},
	{
		key: 'ip_is_private',
		label: _('Match Private IP'),
		group: 'common',
		kind: 'boolean',
		scopes: [ 'route' ]
	},
	{
		key: 'clash_mode',
		label: _('Clash Mode'),
		group: 'common',
		kind: 'combo',
		scopes: [ 'dns', 'route' ],
		provider: 'clash_modes',
		placeholder: _('Select or enter Clash mode')
	},
	{
		key: 'domain_suffix',
		label: _('Domain Suffix'),
		group: 'domain',
		kind: 'string_list',
		scopes: [ 'dns', 'route' ],
		placeholder: 'google.com, github.com'
	},
	{
		key: 'domain',
		label: _('Exact Domain'),
		group: 'domain',
		kind: 'string_list',
		scopes: [ 'dns', 'route' ],
		placeholder: 'example.com, api.example.com'
	},
	{
		key: 'domain_keyword',
		label: _('Domain Keyword'),
		group: 'domain',
		kind: 'string_list',
		scopes: [ 'dns', 'route' ],
		placeholder: 'google, openai'
	},
	{
		key: 'domain_regex',
		label: _('Domain Regex'),
		group: 'domain',
		kind: 'string_list',
		scopes: [ 'dns', 'route' ],
		placeholder: '^ads\\..*'
	},
	{
		key: 'ip_cidr',
		label: _('Destination IP / CIDR'),
		group: 'network',
		kind: 'string_list',
		scopes: [ 'route' ],
		placeholder: '1.1.1.1/32, 8.8.4.0/24'
	},
	{
		key: 'port',
		label: _('Destination Port'),
		group: 'network',
		kind: 'int_list',
		scopes: [ 'route' ],
		placeholder: '53, 80, 443'
	},
	{
		key: 'source_ip_cidr',
		label: _('Source IP / CIDR'),
		group: 'source',
		kind: 'dropdown',
		scopes: [ 'dns', 'route' ],
		provider: 'lan_ips',
		create: true,
		placeholder: _('Select or enter IP/CIDR'),
		customPlaceholder: _('Add IP or CIDR...'),
		description: _('Choose discovered LAN subnets or devices, or enter custom source IP/CIDR entries.')
	},
	{
		key: 'source_mac_address',
		label: _('Source MAC Address'),
		group: 'source',
		kind: 'dropdown',
		scopes: [ 'dns', 'route' ],
		provider: 'lan_macs',
		create: true,
		placeholder: _('Select or enter MAC'),
		customPlaceholder: _('Add MAC address...'),
		description: _('Choose discovered LAN devices or enter custom source MAC addresses.')
	},
	{
		key: 'inbound',
		label: _('Inbound'),
		group: 'source',
		kind: 'dropdown',
		scopes: [ 'dns', 'route' ],
		provider: 'inbounds',
		create: true,
		placeholder: _('Select or enter inbound tags'),
		customPlaceholder: _('Add inbound tag...')
	}
];

var INBOUND_SNIPPETS = [
	{
		id: 'mixed',
		label: _('mixed (LAN Mixed Proxy)'),
		type: 'mixed',
		tag: 'mixed-in',
		remark: _('LAN Mixed Proxy'),
		config: {
			listen: '::',
			listen_port: 7890
		}
	},
	{
		id: 'socks',
		label: _('socks (SOCKS5 Proxy)'),
		type: 'socks',
		tag: 'socks-in',
		remark: _('LAN SOCKS5 Proxy'),
		config: {
			listen: '::',
			listen_port: 1080
		}
	},
	{
		id: 'redirect',
		label: _('redirect (TCP Transparent)'),
		type: 'redirect',
		tag: 'redirect-in',
		remark: _('Custom TCP Redirect'),
		config: {
			listen: '::',
			listen_port: 7891
		}
	},
	{
		id: 'tproxy',
		label: _('tproxy (UDP Transparent)'),
		type: 'tproxy',
		tag: 'tproxy-in',
		remark: _('Custom UDP TPROXY'),
		config: {
			listen: '::',
			listen_port: 7892,
			network: 'udp'
		}
	}
];

var OUTBOUND_SNIPPETS = [
	{
		id: 'direct',
		label: _('direct'),
		type: 'direct',
		tag: DEFAULT_DIRECT_TAG,
		remark: _('Direct'),
		config: {}
	},
	{
		id: 'hysteria2',
		label: _('hysteria2'),
		type: 'hysteria2',
		tag: 'hy2-node',
		remark: _('Hysteria2 Node'),
		config: {
			server: 'example.com',
			server_port: 443,
			password: 'your-password',
			up_mbps: 100,
			down_mbps: 100,
			tls: {
				enabled: true,
				server_name: 'example.com'
			}
		}
	},
	{
		id: 'vless_tls',
		label: _('vless+tls'),
		type: 'vless',
		tag: 'vless-node',
		remark: _('VLESS + TLS'),
		config: {
			server: 'example.com',
			server_port: 443,
			uuid: '00000000-0000-0000-0000-000000000000',
			flow: 'xtls-rprx-vision',
			tls: {
				enabled: true,
				server_name: 'example.com',
				utls: {
					enabled: true,
					fingerprint: 'chrome'
				}
			}
		}
	},
	{
		id: 'anytls',
		label: _('anytls'),
		type: 'anytls',
		tag: 'anytls-node',
		remark: _('AnyTLS Node'),
		config: {
			server: 'example.com',
			server_port: 443,
			password: 'your-password',
			idle_session_check_interval: '30s',
			idle_session_timeout: '30s',
			min_idle_session: 5,
			tls: {
				enabled: true,
				server_name: 'example.com'
			}
		}
	},
	{
		id: 'shadowsocks',
		label: _('shadowsocks'),
		type: 'shadowsocks',
		tag: 'ss-node',
		remark: _('Shadowsocks Node'),
		config: {
			server: 'example.com',
			server_port: 8388,
			method: '2022-blake3-aes-128-gcm',
			password: 'your-base64-password'
		}
	}
];

var GROUP_SNIPPETS = [
	{
		id: 'selector',
		label: _('selector (Manual Select)'),
		type: 'selector',
		tag: DEFAULT_PROXY_TAG,
		remark: _('Manual Select'),
		outbounds: [ DEFAULT_AUTO_TAG, DEFAULT_DIRECT_TAG ],
		config: {}
	},
	{
		id: 'urltest',
		label: _('urltest (Auto Best)'),
		type: 'urltest',
		tag: DEFAULT_AUTO_TAG,
		remark: _('Auto Best'),
		outbounds: [],
		config: {
			url: 'https://www.gstatic.com/generate_204',
			interval: '5m',
			tolerance: 50
		}
	}
];

var DNS_SERVER_SNIPPETS = [
	{
		id: 'local_upstream',
		label: _('local (Auto Upstream DNS)'),
		type: 'local',
		tag: 'dns-direct',
		remark: _('Upstream Direct DNS'),
		config: {}
	},
	{
		id: 'udp_223',
		label: _('udp (223.5.5.5)'),
		type: 'udp',
		tag: 'dns-direct',
		remark: _('Direct DNS'),
		config: {
			server: '223.5.5.5'
		}
	},
	{
		id: 'https_8888',
		label: _('https (8.8.8.8 DoH)'),
		type: 'https',
		tag: 'dns-proxy',
		remark: _('Proxy DoH'),
		config: {
			server: '8.8.8.8',
			detour: DEFAULT_PROXY_TAG
		}
	},
	{
		id: 'tls_dot',
		label: _('tls (DoT)'),
		type: 'tls',
		tag: 'dns-dot',
		remark: _('DNS over TLS'),
		config: {
			server: '8.8.8.8',
			server_port: 853,
			detour: DEFAULT_PROXY_TAG
		}
	},
	{
		id: 'fakeip',
		label: _('fakeip'),
		type: 'fakeip',
		tag: 'dns-fakeip',
		remark: _('Fake-IP Pool'),
		config: {
			inet4_range: '198.18.0.0/15',
			inet6_range: 'fc00::/18'
		}
	}
];

var DNS_RULE_SNIPPETS = [
	{
		id: 'cn_ruleset',
		label: _('China Rule Set -> dns-direct'),
		action: 'route',
		server: 'dns-direct',
		remark: _('China domains direct'),
		config: {
			rule_set: [ 'geosite-geolocation-cn' ]
		}
	},
	{
		id: 'fakeip_aaaa',
		label: _('A/AAAA -> dns-fakeip'),
		action: 'route',
		server: 'dns-fakeip',
		remark: _('Fake-IP A/AAAA'),
		config: {
			query_type: [ 'A', 'AAAA' ]
		}
	},
	{
		id: 'reject_https',
		label: _('Reject HTTPS/SVCB'),
		action: 'reject',
		server: '',
		remark: _('Reject HTTPS/SVCB queries'),
		config: {
			query_type: [ 'HTTPS', 'SVCB' ]
		}
	},
	{
		id: 'logical_dns',
		label: _('Logical Rule'),
		action: 'route',
		server: 'dns-direct',
		remark: _('Logical DNS Rule'),
		config: {
			type: 'logical',
			mode: 'and',
			rules: [
				{ domain_suffix: [ '.cn' ] },
				{ query_type: [ 'A', 'AAAA' ] }
			]
		}
	}
];

var ROUTE_RULE_SNIPPETS = [
	{
		id: 'sniff',
		label: _('sniff'),
		action: 'sniff',
		outbound: '',
		remark: _('Protocol Sniff'),
		config: {}
	},
	{
		id: 'hijack_dns',
		label: _('hijack-dns'),
		action: 'hijack-dns',
		outbound: '',
		remark: _('Hijack DNS'),
		config: {
			protocol: 'dns'
		}
	},
	{
		id: 'private_direct',
		label: _('Private IP -> Direct'),
		action: 'route',
		outbound: DEFAULT_DIRECT_TAG,
		remark: _('Private IP Direct'),
		config: {
			ip_is_private: true
		}
	},
	{
		id: 'ruleset_direct',
		label: _('Rule Set -> Direct'),
		action: 'route',
		outbound: DEFAULT_DIRECT_TAG,
		remark: _('Rule Set Direct'),
		config: {
			rule_set: [ 'geosite-geolocation-cn', 'geoip-cn' ]
		}
	},
	{
		id: 'reject_quic',
		label: _('Reject QUIC'),
		action: 'reject',
		outbound: '',
		remark: _('Reject QUIC'),
		config: {
			protocol: 'quic'
		}
	},
	{
		id: 'logical_route',
		label: _('Logical Rule'),
		action: 'route',
		outbound: DEFAULT_DIRECT_TAG,
		remark: _('Logical Route Rule'),
		config: {
			type: 'logical',
			mode: 'and',
			rules: [
				{ ip_is_private: false },
				{ rule_set: [ 'geosite-geolocation-cn' ] }
			]
		}
	}
];

var RULE_SET_SNIPPETS = [
	{
		id: 'remote_geosite_cn',
		label: _('remote (geosite-geolocation-cn, http_client)'),
		type: 'remote',
		tag: 'geosite-geolocation-cn',
		format: 'binary',
		remark: _('China Domain Rule Set'),
		config: {
			url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-cn.srs',
			http_client: {
				detour: DEFAULT_PROXY_TAG
			},
			update_interval: '1d'
		}
	},
	{
		id: 'remote_geoip_cn',
		label: _('remote (geoip-cn, http_client)'),
		type: 'remote',
		tag: 'geoip-cn',
		format: 'binary',
		remark: _('China IP Rule Set'),
		config: {
			url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs',
			http_client: {
				detour: DEFAULT_PROXY_TAG
			},
			update_interval: '1d'
		}
	},
	{
		id: 'local_srs',
		label: _('local (.srs)'),
		type: 'local',
		tag: 'local-rules',
		format: 'binary',
		remark: _('Local Binary Rule Set'),
		config: {
			path: '/etc/nimbus/rule-sets/custom.srs'
		}
	},
	{
		id: 'inline_rules',
		label: _('inline'),
		type: 'inline',
		tag: 'inline-rules',
		format: '',
		remark: _('Inline Domain Rules'),
		config: {
			rules: [
				{ domain_suffix: [ '.example.com' ] }
			]
		}
	}
];

var OVERRIDE_SNIPPETS = [
	{
		id: 'native_api',
		label: _('Native sing-box API + Dashboard'),
		patch: {
			services: [
				{
					type: 'api',
					tag: 'api',
					listen: '::',
					listen_port: 9091,
					secret: 'change-me',
					dashboard: true
				}
			]
		}
	},
	{
		id: 'cache_file',
		label: _('Cache File + Fake-IP Store'),
		patch: {
			experimental: {
				cache_file: {
					enabled: true,
					store_fakeip: true
				}
			}
		}
	},
	{
		id: 'hysteria_realm',
		label: _('Hysteria Realm Service'),
		patch: {
			services: [
				{
					type: 'hysteria-realm',
					tag: 'hy-realm',
					listen: '::',
					listen_port: 8443,
					users: [
						{
							name: 'user1',
							token: 'secret',
							max_realms: 4
						}
					]
				}
			]
		}
	},
	{
		id: 'clash_api',
		label: _('Clash API'),
		patch: {
			experimental: {
				clash_api: {
					external_controller: '0.0.0.0:9090',
					secret: 'change-me',
					external_ui: 'dashboard'
				}
			}
		}
	},
	{
		id: 'http_clients',
		label: _('HTTP Clients'),
		patch: {
			http_clients: [
				{
					tag: 'proxy-client',
					detour: DEFAULT_PROXY_TAG
				}
			]
		}
	}
];

function deepClone(v) {
	if (v === null || typeof v !== 'object')
		return v;
	if (Array.isArray(v))
		return v.map(deepClone);
	var out = {};
	Object.keys(v).forEach(function(k) {
		out[k] = deepClone(v[k]);
	});
	return out;
}

function makeId(prefix) {
	idSeq++;
	return '%s_%s_%s'.format(prefix || 'item', Date.now().toString(36), idSeq.toString(36));
}

function prettyJson(obj) {
	return JSON.stringify(obj != null ? obj : {}, null, 2);
}

function parseJsonObject(str) {
	var text = str != null ? String(str).trim() : '';
	if (!text)
		return { ok: true, value: {} };
	try {
		var parsed = JSON.parse(text);
		if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
			return { ok: false, error: _('Value must be a JSON object.') };
		return { ok: true, value: parsed };
	} catch (e) {
		return { ok: false, error: _('Invalid JSON syntax: %s').format(e.message) };
	}
}

function createComboInput(value, suggestions, placeholder) {
	var choices = {};
	(Array.isArray(suggestions) ? suggestions : []).forEach(function(item) {
		var v = '';
		var lbl = '';
		if (item && typeof item === 'object') {
			v = item.value != null ? String(item.value) : '';
			lbl = item.label != null ? String(item.label) : '';
		} else if (item != null) {
			v = String(item);
		}
		if (!v || Object.prototype.hasOwnProperty.call(choices, v))
			return;
		choices[v] = lbl || v;
	});

	var initVal = (value != null && String(value).trim() !== '') ? String(value).trim() : null;
	var opts = { sort: false };
	if (placeholder)
		opts.select_placeholder = String(placeholder);

	var widget = new ui.Combobox(initVal, choices, opts);
	var el = widget.render();

	return {
		container: el,
		widget: widget,
		getValue: function() {
			var v = widget.getValue();
			return (v != null) ? String(v).trim() : '';
		},
		setValue: function(val) {
			var s = (val != null) ? String(val).trim() : '';
			widget.setValue(s || null);
		},
		onChange: function(fn) {
			el.addEventListener('cbi-dropdown-change', fn);
		}
	};
}

function normalizeStringList(raw) {
	var src = Array.isArray(raw) ? raw : (raw != null && raw !== '' ? [ raw ] : []);
	var seen = {};
	var out = [];
	src.forEach(function(item) {
		if (item == null)
			return;
		var s = String(item).trim();
		if (s && !seen[s]) {
			seen[s] = true;
			out.push(s);
		}
	});
	return out;
}

function createMultiDropdown(values, suggestions, opts) {
	var o = opts || {};
	var choices = {};
	var order = [];

	function addChoiceEntry(val, lbl) {
		var v = (val != null) ? String(val).trim() : '';
		if (!v || Object.prototype.hasOwnProperty.call(choices, v))
			return;
		choices[v] = (lbl != null && String(lbl).trim()) ? String(lbl) : v;
		order.push(v);
	}

	(Array.isArray(suggestions) ? suggestions : []).forEach(function(item) {
		if (item && typeof item === 'object')
			addChoiceEntry(item.value, item.label);
		else
			addChoiceEntry(item, item);
	});

	var initVals = normalizeStringList(values);
	initVals.forEach(function(v) {
		addChoiceEntry(v, v);
	});

	var ddOpts = {
		multiple: true,
		create: o.create !== false,
		optional: true,
		sort: order.slice(),
		display_items: o.displayItems || 4
	};
	if (o.placeholder)
		ddOpts.select_placeholder = String(o.placeholder);
	if (o.customPlaceholder)
		ddOpts.custom_placeholder = String(o.customPlaceholder);

	var widget = new ui.Dropdown(initVals, choices, ddOpts);
	var el = widget.render();

	return {
		container: el,
		widget: widget,
		getValue: function() {
			return normalizeStringList(widget.getValue());
		}
	};
}

function ruleActionNeedsTarget(scope, action) {
	var act = String(action || '').trim();
	if (!act)
		return true;
	var targetless = (scope === 'dns') ? TARGETLESS_DNS_ACTIONS : TARGETLESS_ROUTE_ACTIONS;
	return targetless.indexOf(act) < 0;
}

function getRuleMatchFields(scope) {
	var s = (scope === 'dns') ? 'dns' : 'route';
	return RULE_MATCH_FIELDS.filter(function(f) {
		return f.scopes.indexOf(s) >= 0;
	});
}

function splitRuleConfig(configObj, scope) {
	var src = (configObj && typeof configObj === 'object' && !Array.isArray(configObj))
		? deepClone(configObj)
		: {};
	if (src.type === 'logical') {
		return {
			isLogical: true,
			values: {},
			extra: src
		};
	}

	var fields = getRuleMatchFields(scope);
	var managed = {};
	var values = {};

	fields.forEach(function(f) {
		managed[f.key] = true;
		if (!Object.prototype.hasOwnProperty.call(src, f.key) || src[f.key] == null)
			return;
		var raw = src[f.key];
		var val;
		if (f.kind === 'boolean') {
			val = (raw === true);
		} else if (f.kind === 'combo') {
			val = (typeof raw === 'string') ? raw.trim() : String(raw).trim();
		} else if (f.kind === 'int_list') {
			var arr = Array.isArray(raw) ? raw : [ raw ];
			val = arr
				.map(function(n) { return parseInt(n, 10); })
				.filter(function(n) { return !isNaN(n); });
		} else {
			val = normalizeStringList(raw);
		}

		var nonEmpty = (f.kind === 'boolean')
			? val === true
			: (Array.isArray(val) ? val.length > 0 : Boolean(val));
		if (nonEmpty)
			values[f.key] = val;
	});

	var extra = {};
	Object.keys(src).forEach(function(k) {
		if (!managed[k])
			extra[k] = src[k];
	});

	return {
		isLogical: false,
		values: values,
		extra: extra
	};
}

function mergeRuleConfig(values, extraObj, scope, isLogical) {
	var extra = (extraObj && typeof extraObj === 'object' && !Array.isArray(extraObj))
		? deepClone(extraObj)
		: {};
	if (isLogical)
		return { ok: true, value: extra };

	var fields = getRuleMatchFields(scope);
	var vals = (values && typeof values === 'object') ? values : {};
	var hasAnyNative = false;
	var merged = {};

	for (var i = 0; i < fields.length; i++) {
		var f = fields[i];
		if (Object.prototype.hasOwnProperty.call(extra, f.key)) {
			return {
				ok: false,
				error: _('Field "%s" has a native match condition; add it from Add Condition instead of Extra Match JSON.').format(f.key)
			};
		}
		var v = vals[f.key];
		if (f.kind === 'boolean') {
			if (v === true) {
				merged[f.key] = true;
				hasAnyNative = true;
			}
		} else if (f.kind === 'combo') {
			var s = (v != null) ? String(v).trim() : '';
			if (s) {
				merged[f.key] = s;
				hasAnyNative = true;
			}
		} else if (f.kind === 'int_list') {
			if (Array.isArray(v) && v.length > 0) {
				merged[f.key] = v.slice();
				hasAnyNative = true;
			}
		} else {
			var list = normalizeStringList(v);
			if (list.length > 0) {
				merged[f.key] = list;
				hasAnyNative = true;
			}
		}
	}

	if (extra.type === 'logical' && hasAnyNative) {
		return {
			ok: false,
			error: _('Logical rules cannot be combined with top-level match fields; clear the match fields above or edit as a logical rule.')
		};
	}

	Object.keys(extra).forEach(function(k) {
		merged[k] = extra[k];
	});

	return { ok: true, value: merged };
}

function extractRuleSetRefs(configObj) {
	var out = [];
	var seen = {};
	function walk(node) {
		if (!node || typeof node !== 'object')
			return;
		if (Object.prototype.hasOwnProperty.call(node, 'rule_set')) {
			normalizeStringList(node.rule_set).forEach(function(tag) {
				if (!seen[tag]) {
					seen[tag] = true;
					out.push(tag);
				}
			});
		}
		if (Array.isArray(node.rules))
			node.rules.forEach(walk);
	}
	walk(configObj);
	return out;
}

function removeRuleSetRef(configObj, tagToRemove) {
	var target = String(tagToRemove || '').trim();
	var changed = false;

	function walk(node) {
		if (!node || typeof node !== 'object' || Array.isArray(node))
			return node;
		var copy = deepClone(node);
		if (target && Object.prototype.hasOwnProperty.call(copy, 'rule_set')) {
			var cur = normalizeStringList(copy.rule_set);
			var next = cur.filter(function(t) { return t !== target; });
			if (next.length !== cur.length) {
				changed = true;
				if (next.length === 0)
					delete copy.rule_set;
				else
					copy.rule_set = next;
			}
		}
		if (Array.isArray(copy.rules)) {
			copy.rules = copy.rules.map(walk);
		}
		return copy;
	}

	var result = walk(configObj);
	return { changed: changed, config: result };
}

function resolveRuleSetSnippetConfig(configObj, existingTags) {
	var tags = normalizeStringList(existingTags);
	var known = {};
	tags.forEach(function(t) { known[t] = true; });

	function walk(node, isSubRule) {
		if (!node || typeof node !== 'object' || Array.isArray(node))
			return node;
		var copy = deepClone(node);
		if (Object.prototype.hasOwnProperty.call(copy, 'rule_set')) {
			var filtered = normalizeStringList(copy.rule_set).filter(function(t) {
				return Boolean(known[t]);
			});
			if (filtered.length > 0) {
				copy.rule_set = filtered;
			} else if (isSubRule && tags.length > 0) {
				copy.rule_set = [ tags[0] ];
			} else {
				delete copy.rule_set;
			}
		}
		if (Array.isArray(copy.rules)) {
			copy.rules = copy.rules.map(function(sub) {
				return walk(sub, true);
			});
		}
		return copy;
	}

	return walk(configObj, false);
}

function createBlankPreset() {
	return {
		schema_version: 1,
		node_sets: [],
		inbounds: [],
		outbound_groups: [
			{
				id: 'grp_proxy',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_PROXY_TAG,
				remark: 'Main Proxy',
				outbounds: [ DEFAULT_DIRECT_TAG ],
				node_sets: [ '*' ],
				config: {}
			}
		],
		outbounds: [
			{
				id: 'out_direct',
				enabled: true,
				type: 'direct',
				tag: DEFAULT_DIRECT_TAG,
				remark: 'Direct',
				config: {}
			}
		],
		dns: {
			final: 'dns-direct',
			strategy: '',
			extra: {},
			servers: [
				{
					id: 'dns_direct',
					enabled: true,
					type: 'local',
					tag: 'dns-direct',
					remark: 'Upstream Direct DNS',
					config: {}
				}
			],
			rules: []
		},
		rule_sets: [],
		route: {
			final: DEFAULT_PROXY_TAG,
			default_domain_resolver: 'dns-direct',
			extra: {},
			rules: []
		},
		override: {}
	};
}

function createStandardPreset() {
	return {
		schema_version: 1,
		node_sets: [],
		inbounds: [
			{
				id: 'in_mixed',
				enabled: true,
				type: 'mixed',
				tag: 'mixed-in',
				remark: 'LAN Mixed Proxy',
				config: {
					listen: '::',
					listen_port: 7890
				}
			}
		],
		outbound_groups: [
			{
				id: 'grp_proxy',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_PROXY_TAG,
				remark: 'Manual Select',
				outbounds: [ DEFAULT_AUTO_TAG, DEFAULT_DIRECT_TAG ],
				node_sets: [ '*' ],
				config: {}
			},
			{
				id: 'grp_auto',
				enabled: true,
				type: 'urltest',
				tag: DEFAULT_AUTO_TAG,
				remark: 'Auto Best',
				outbounds: [],
				node_sets: [ '*' ],
				config: {
					url: 'https://www.gstatic.com/generate_204',
					interval: '5m',
					tolerance: 50
				}
			},
			{
				id: 'grp_anthropic',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_ANTHROPIC_TAG,
				remark: 'Anthropic Services',
				outbounds: [],
				node_sets: [ '*' ],
				config: {}
			},
			{
				id: 'grp_openai',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_OPENAI_TAG,
				remark: 'OpenAI Services',
				outbounds: [],
				node_sets: [ '*' ],
				config: {}
			},
			{
				id: 'grp_google',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_GOOGLE_TAG,
				remark: 'Google Services',
				outbounds: [],
				node_sets: [ '*' ],
				config: {}
			},
			{
				id: 'grp_apple',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_APPLE_TAG,
				remark: 'Apple Services',
				outbounds: [],
				node_sets: [ '*' ],
				config: {}
			},
			{
				id: 'grp_microsoft',
				enabled: true,
				type: 'selector',
				tag: DEFAULT_MICROSOFT_TAG,
				remark: 'Microsoft Services',
				outbounds: [],
				node_sets: [ '*' ],
				config: {}
			}
		],
		outbounds: [
			{
				id: 'out_direct',
				enabled: true,
				type: 'direct',
				tag: DEFAULT_DIRECT_TAG,
				remark: 'Direct',
				config: {}
			}
		],
		dns: {
			final: 'dns-proxy',
			strategy: '',
			extra: {
				reverse_mapping: true
			},
			servers: [
				{
					id: 'dns_direct',
					enabled: true,
					type: 'local',
					tag: 'dns-direct',
					remark: 'Upstream Direct DNS',
					config: {}
				},
				{
					id: 'dns_proxy',
					enabled: true,
					type: 'https',
					tag: 'dns-proxy',
					remark: 'Proxy DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_PROXY_TAG
					}
				},
				{
					id: 'dns_anthropic',
					enabled: true,
					type: 'https',
					tag: 'dns-anthropic',
					remark: 'Anthropic DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_ANTHROPIC_TAG
					}
				},
				{
					id: 'dns_openai',
					enabled: true,
					type: 'https',
					tag: 'dns-openai',
					remark: 'OpenAI DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_OPENAI_TAG
					}
				},
				{
					id: 'dns_google',
					enabled: true,
					type: 'https',
					tag: 'dns-google',
					remark: 'Google DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_GOOGLE_TAG
					}
				},
				{
					id: 'dns_apple',
					enabled: true,
					type: 'https',
					tag: 'dns-apple',
					remark: 'Apple DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_APPLE_TAG
					}
				},
				{
					id: 'dns_microsoft',
					enabled: true,
					type: 'https',
					tag: 'dns-microsoft',
					remark: 'Microsoft DoH',
					config: {
						server: '8.8.8.8',
						detour: DEFAULT_MICROSOFT_TAG
					}
				}
			],
			rules: [
				{
					id: 'dr_private',
					enabled: true,
					remark: 'Private domains direct',
					action: 'route',
					server: 'dns-direct',
					config: {
						rule_set: [ 'geosite-private' ]
					}
				},
				{
					id: 'dr_services_no_ipv6',
					enabled: true,
					remark: 'Service groups IPv4 only',
					action: 'predefined',
					server: '',
					config: {
						rule_set: [
							'geosite-anthropic',
							'geosite-openai',
							'geosite-google',
							'geosite-apple',
							'geosite-microsoft'
						],
						query_type: [ 'AAAA', 'HTTPS', 'SVCB' ],
						rcode: 'NOERROR'
					}
				},
				{
					id: 'dr_anthropic',
					enabled: true,
					remark: 'Anthropic domains via Anthropic DoH',
					action: 'route',
					server: 'dns-anthropic',
					config: {
						rule_set: [ 'geosite-anthropic' ]
					}
				},
				{
					id: 'dr_openai',
					enabled: true,
					remark: 'OpenAI domains via OpenAI DoH',
					action: 'route',
					server: 'dns-openai',
					config: {
						rule_set: [ 'geosite-openai' ]
					}
				},
				{
					id: 'dr_google',
					enabled: true,
					remark: 'Google domains via Google DoH',
					action: 'route',
					server: 'dns-google',
					config: {
						rule_set: [ 'geosite-google' ]
					}
				},
				{
					id: 'dr_apple',
					enabled: true,
					remark: 'Apple domains via Apple DoH',
					action: 'route',
					server: 'dns-apple',
					config: {
						rule_set: [ 'geosite-apple' ]
					}
				},
				{
					id: 'dr_microsoft',
					enabled: true,
					remark: 'Microsoft domains via Microsoft DoH',
					action: 'route',
					server: 'dns-microsoft',
					config: {
						rule_set: [ 'geosite-microsoft' ]
					}
				},
				{
					id: 'dr_cn',
					enabled: true,
					remark: 'China domains direct (dual-stack)',
					action: 'route',
					server: 'dns-direct',
					config: {
						rule_set: [ 'geosite-geolocation-cn' ]
					}
				},
				{
					id: 'dr_no_ipv6',
					enabled: true,
					remark: 'Non-CN domains IPv4 only',
					action: 'predefined',
					server: '',
					config: {
						query_type: [ 'AAAA', 'HTTPS', 'SVCB' ],
						rcode: 'NOERROR'
					}
				}
			]
		},
		rule_sets: [
			{
				id: 'rs_geosite_private',
				enabled: true,
				type: 'remote',
				tag: 'geosite-private',
				format: 'binary',
				remark: 'Private Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_anthropic',
				enabled: true,
				type: 'remote',
				tag: 'geosite-anthropic',
				format: 'binary',
				remark: 'Anthropic Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-anthropic.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_openai',
				enabled: true,
				type: 'remote',
				tag: 'geosite-openai',
				format: 'binary',
				remark: 'OpenAI Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_google',
				enabled: true,
				type: 'remote',
				tag: 'geosite-google',
				format: 'binary',
				remark: 'Google Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_apple',
				enabled: true,
				type: 'remote',
				tag: 'geosite-apple',
				format: 'binary',
				remark: 'Apple Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-apple.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_microsoft',
				enabled: true,
				type: 'remote',
				tag: 'geosite-microsoft',
				format: 'binary',
				remark: 'Microsoft Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-microsoft.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geosite_cn',
				enabled: true,
				type: 'remote',
				tag: 'geosite-geolocation-cn',
				format: 'binary',
				remark: 'China Domain Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-cn.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			},
			{
				id: 'rs_geoip_cn',
				enabled: true,
				type: 'remote',
				tag: 'geoip-cn',
				format: 'binary',
				remark: 'China IP Rule Set',
				config: {
					url: 'https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs',
					http_client: {
						detour: DEFAULT_PROXY_TAG
					},
					update_interval: '1d'
				}
			}
		],
		route: {
			final: DEFAULT_PROXY_TAG,
			default_domain_resolver: 'dns-direct',
			extra: {},
			rules: [
				{
					id: 'rr_sniff',
					enabled: true,
					remark: 'Protocol Sniff',
					action: 'sniff',
					outbound: '',
					config: {}
				},
				{
					id: 'rr_dns',
					enabled: true,
					remark: 'Hijack DNS',
					action: 'hijack-dns',
					outbound: '',
					config: {
						protocol: 'dns'
					}
				},
				{
					id: 'rr_private',
					enabled: true,
					remark: 'Private IP Direct',
					action: 'route',
					outbound: DEFAULT_DIRECT_TAG,
					config: {
						ip_is_private: true
					}
				},
				{
					id: 'rr_private_domain',
					enabled: true,
					remark: 'Private Domain Direct',
					action: 'route',
					outbound: DEFAULT_DIRECT_TAG,
					config: {
						rule_set: [ 'geosite-private' ]
					}
				},
				{
					id: 'rr_services_reject_udp',
					enabled: true,
					remark: 'Reject Service Groups QUIC/STUN',
					action: 'reject',
					outbound: '',
					config: {
						rule_set: [
							'geosite-anthropic',
							'geosite-openai',
							'geosite-google',
							'geosite-apple',
							'geosite-microsoft'
						],
						protocol: [ 'quic', 'stun' ]
					}
				},
				{
					id: 'rr_anthropic',
					enabled: true,
					remark: 'Anthropic Services',
					action: 'route',
					outbound: DEFAULT_ANTHROPIC_TAG,
					config: {
						rule_set: [ 'geosite-anthropic' ]
					}
				},
				{
					id: 'rr_openai',
					enabled: true,
					remark: 'OpenAI Services',
					action: 'route',
					outbound: DEFAULT_OPENAI_TAG,
					config: {
						rule_set: [ 'geosite-openai' ]
					}
				},
				{
					id: 'rr_google',
					enabled: true,
					remark: 'Google Services',
					action: 'route',
					outbound: DEFAULT_GOOGLE_TAG,
					config: {
						rule_set: [ 'geosite-google' ]
					}
				},
				{
					id: 'rr_apple',
					enabled: true,
					remark: 'Apple Services',
					action: 'route',
					outbound: DEFAULT_APPLE_TAG,
					config: {
						rule_set: [ 'geosite-apple' ]
					}
				},
				{
					id: 'rr_microsoft',
					enabled: true,
					remark: 'Microsoft Services',
					action: 'route',
					outbound: DEFAULT_MICROSOFT_TAG,
					config: {
						rule_set: [ 'geosite-microsoft' ]
					}
				},
				{
					id: 'rr_cn',
					enabled: true,
					remark: 'China Traffic Direct',
					action: 'route',
					outbound: DEFAULT_DIRECT_TAG,
					config: {
						rule_set: [ 'geosite-geolocation-cn', 'geoip-cn' ]
					}
				},
				{
					id: 'rr_reject_quic_stun',
					enabled: true,
					remark: 'Reject Non-CN QUIC/STUN',
					action: 'reject',
					outbound: '',
					config: {
						protocol: [ 'quic', 'stun' ]
					}
				}
			]
		},
		override: {
			services: [
				{
					type: 'api',
					tag: 'api',
					listen: '::',
					listen_port: 9091,
					dashboard: true
				}
			],
			experimental: {
				cache_file: {
					enabled: true
				}
			}
		}
	};
}

function formatHostPort(host, port) {
	var h = host != null ? String(host) : '';
	var p = port != null && port !== '' ? String(port) : '';
	if (h && p) {
		if (h.indexOf(':') >= 0 && h.charAt(0) !== '[')
			return '[%s]:%s'.format(h, p);
		return '%s:%s'.format(h, p);
	}
	if (h)
		return h;
	if (p)
		return ':%s'.format(p);
	return '';
}

function formatCompactVal(val) {
	if (Array.isArray(val)) {
		if (val.length <= 3)
			return val.join(', ');
		return '%s (+%d)'.format(val.slice(0, 3).join(', '), val.length - 3);
	}
	if (val && typeof val === 'object')
		return '{...}';
	return String(val);
}

function summarizeInbound(item) {
	var c = (item && item.config && typeof item.config === 'object') ? item.config : {};
	var parts = [];
	var ep = formatHostPort(c.listen, c.listen_port);
	if (ep)
		parts.push(ep);
	else if (c.interface_name)
		parts.push(String(c.interface_name));
	if (c.network)
		parts.push('(%s)'.format(Array.isArray(c.network) ? c.network.join(',') : String(c.network)));
	if (c.address != null)
		parts.push(formatCompactVal(c.address));
	if (parts.length === 0) {
		var keys = Object.keys(c);
		if (keys.length === 0)
			return '-';
		return keys.slice(0, 3).map(function(k) { return '%s=%s'.format(k, formatCompactVal(c[k])); }).join(' · ');
	}
	return parts.join(' ');
}

function summarizeOutbound(item) {
	var c = (item && item.config && typeof item.config === 'object') ? item.config : {};
	var parts = [];
	var ep = formatHostPort(c.server, c.server_port);
	if (ep)
		parts.push(ep);
	if (c.detour)
		parts.push(_('via %s').format(c.detour));
	if (c.bind_interface)
		parts.push(_('dev:%s').format(c.bind_interface));
	if (parts.length === 0) {
		var keys = Object.keys(c);
		if (keys.length === 0)
			return '-';
		return keys.slice(0, 3).map(function(k) { return '%s=%s'.format(k, formatCompactVal(c[k])); }).join(' · ');
	}
	return parts.join(' · ');
}

function summarizeDnsServer(item, upstreamDns) {
	var c = (item && item.config && typeof item.config === 'object') ? item.config : {};
	if (item && item.type === 'local') {
		if (upstreamDns && upstreamDns.server) {
			return upstreamDns.interface
				? _('Auto upstream · %s (%s)').format(upstreamDns.server, upstreamDns.interface)
				: _('Auto upstream · %s').format(upstreamDns.server);
		}
		return _('Auto upstream (waiting for interface DNS)');
	}
	if (item && item.type === 'fakeip') {
		var ranges = [ c.inet4_range, c.inet6_range ].filter(Boolean);
		return ranges.length ? ranges.join(', ') : '-';
	}
	var parts = [];
	var ep = formatHostPort(c.server, c.server_port);
	if (ep)
		parts.push(ep + (c.path ? String(c.path) : ''));
	if (c.detour)
		parts.push(_('via %s').format(c.detour));
	if (c.interface)
		parts.push(_('dev:%s').format(c.interface));
	if (parts.length === 0) {
		var keys = Object.keys(c);
		if (keys.length === 0)
			return '-';
		return keys.slice(0, 3).map(function(k) { return '%s=%s'.format(k, formatCompactVal(c[k])); }).join(' · ');
	}
	return parts.join(' · ');
}

function summarizeRule(rule) {
	var c = (rule && rule.config && typeof rule.config === 'object') ? rule.config : {};
	if (c.type === 'logical') {
		var subCount = Array.isArray(c.rules) ? c.rules.length : 0;
		return _('logical (%s, %d sub-rules)').format(c.mode || 'and', subCount);
	}
	var keys = Object.keys(c);
	if (keys.length === 0)
		return _('All');
	var preferred = [
		'inbound', 'clash_mode', 'protocol', 'network', 'query_type', 'rule_set',
		'domain', 'domain_suffix', 'domain_keyword', 'domain_regex',
		'ip_cidr', 'ip_is_private', 'port', 'port_range', 'source_ip_cidr', 'source_mac_address'
	];
	var ordered = [];
	preferred.forEach(function(k) {
		if (Object.prototype.hasOwnProperty.call(c, k))
			ordered.push(k);
	});
	keys.forEach(function(k) {
		if (ordered.indexOf(k) < 0)
			ordered.push(k);
	});
	var shown = ordered.slice(0, 3).map(function(k) {
		return '%s: %s'.format(k, formatCompactVal(c[k]));
	});
	if (ordered.length > 3)
		shown.push('+%d'.format(ordered.length - 3));
	return shown.join(' · ');
}

function summarizeRuleSet(item) {
	var c = (item && item.config && typeof item.config === 'object') ? item.config : {};
	if (item && item.type === 'inline') {
		var count = Array.isArray(c.rules) ? c.rules.length : 0;
		return _('%d inline rules').format(count);
	}
	if (item && item.type === 'local')
		return c.path || '-';
	var parts = [];
	if (c.url)
		parts.push(String(c.url));
	if (c.http_client && c.http_client.detour)
		parts.push(_('via %s').format(c.http_client.detour));
	if (c.update_interval)
		parts.push(String(c.update_interval));
	return parts.length ? parts.join(' · ') : '-';
}

return baseclass.extend({
	DEFAULT_PROXY_TAG: DEFAULT_PROXY_TAG,
	DEFAULT_AUTO_TAG: DEFAULT_AUTO_TAG,
	DEFAULT_ANTHROPIC_TAG: DEFAULT_ANTHROPIC_TAG,
	DEFAULT_OPENAI_TAG: DEFAULT_OPENAI_TAG,
	DEFAULT_GOOGLE_TAG: DEFAULT_GOOGLE_TAG,
	DEFAULT_APPLE_TAG: DEFAULT_APPLE_TAG,
	DEFAULT_MICROSOFT_TAG: DEFAULT_MICROSOFT_TAG,
	DEFAULT_DIRECT_TAG: DEFAULT_DIRECT_TAG,

	INBOUND_TYPES: INBOUND_TYPES,
	OUTBOUND_TYPES: OUTBOUND_TYPES,
	GROUP_TYPES: GROUP_TYPES,
	DNS_SERVER_TYPES: DNS_SERVER_TYPES,
	DNS_RULE_ACTIONS: DNS_RULE_ACTIONS,
	ROUTE_RULE_ACTIONS: ROUTE_RULE_ACTIONS,
	RULE_SET_TYPES: RULE_SET_TYPES,
	RULE_SET_FORMATS: RULE_SET_FORMATS,
	DNS_STRATEGIES: DNS_STRATEGIES,
	RULE_PROTOCOLS: RULE_PROTOCOLS,
	DNS_QUERY_TYPES: DNS_QUERY_TYPES,
	CLASH_MODES: CLASH_MODES,
	RULE_MATCH_GROUPS: RULE_MATCH_GROUPS,
	RULE_MATCH_FIELDS: RULE_MATCH_FIELDS,

	INBOUND_SNIPPETS: INBOUND_SNIPPETS,
	OUTBOUND_SNIPPETS: OUTBOUND_SNIPPETS,
	GROUP_SNIPPETS: GROUP_SNIPPETS,
	DNS_SERVER_SNIPPETS: DNS_SERVER_SNIPPETS,
	DNS_RULE_SNIPPETS: DNS_RULE_SNIPPETS,
	ROUTE_RULE_SNIPPETS: ROUTE_RULE_SNIPPETS,
	RULE_SET_SNIPPETS: RULE_SET_SNIPPETS,
	OVERRIDE_SNIPPETS: OVERRIDE_SNIPPETS,

	createBlankPreset: createBlankPreset,
	createStandardPreset: createStandardPreset,
	createComboInput: createComboInput,
	createMultiDropdown: createMultiDropdown,
	normalizeStringList: normalizeStringList,
	ruleActionNeedsTarget: ruleActionNeedsTarget,
	getRuleMatchFields: getRuleMatchFields,
	splitRuleConfig: splitRuleConfig,
	mergeRuleConfig: mergeRuleConfig,
	extractRuleSetRefs: extractRuleSetRefs,
	removeRuleSetRef: removeRuleSetRef,
	resolveRuleSetSnippetConfig: resolveRuleSetSnippetConfig,
	prettyJson: prettyJson,
	parseJsonObject: parseJsonObject,
	summarizeInbound: summarizeInbound,
	summarizeOutbound: summarizeOutbound,
	summarizeDnsServer: summarizeDnsServer,
	summarizeRule: summarizeRule,
	summarizeRuleSet: summarizeRuleSet,
	makeId: makeId,
	deepClone: deepClone
});
