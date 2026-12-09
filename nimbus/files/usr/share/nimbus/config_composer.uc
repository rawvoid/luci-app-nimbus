'use strict';

import * as fs from 'fs';
import * as common from 'common';

const SCHEMA_VERSION = 1;
const DEFAULT_EXCLUDE_TYPES = [ 'selector', 'urltest', 'direct', 'block', 'dns' ];
const DEFAULT_STRIP_FIELDS = [ 'domain_resolver', 'routing_mark' ];
const DEFAULT_PROXY_TAG = '🚀 Proxy';
const DEFAULT_AUTO_TAG = '⚡ Auto';
const DEFAULT_ANTHROPIC_TAG = '🤖 Anthropic';
const DEFAULT_OPENAI_TAG = '💬 OpenAI';
const DEFAULT_GOOGLE_TAG = '🔍 Google';
const DEFAULT_APPLE_TAG = '🍎 Apple';
const DEFAULT_MICROSOFT_TAG = '🪟 Microsoft';
const DEFAULT_DIRECT_TAG = '🎯 Direct';

function fail(code, error, extra) {
	return {
		ok: false,
		code: code || common.ERR_VALIDATE_FAILED,
		error: error,
		...(extra || {})
	};
}

function deep_clone(v) {
	if (type(v) == 'array') {
		let arr = [];
		for (let item in v)
			push(arr, deep_clone(item));
		return arr;
	}
	if (type(v) == 'object') {
		let obj = {};
		for (let k, val in v)
			obj[k] = deep_clone(val);
		return obj;
	}
	return v;
}

function merge_patch(target, patch) {
	if (type(patch) != 'object')
		return deep_clone(patch);

	let result = (type(target) == 'object') ? deep_clone(target) : {};
	for (let k, v in patch) {
		if (v === null)
			delete result[k];
		else
			result[k] = merge_patch(result[k], v);
	}
	return result;
}

function canonical_json(v) {
	let t = type(v);
	if (t == 'array') {
		let parts = [];
		for (let item in v)
			push(parts, canonical_json(item));
		return '[' + join(',', parts) + ']';
	}
	if (t == 'object') {
		let ks = sort(keys(v));
		let parts = [];
		for (let k in ks)
			push(parts, sprintf('%J:%s', k, canonical_json(v[k])));
		return '{' + join(',', parts) + '}';
	}
	return sprintf('%J', v);
}

function create_empty_composer() {
	return {
		schema_version: SCHEMA_VERSION,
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

function create_standard_preset() {
	return {
		schema_version: SCHEMA_VERSION,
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

function compile_regex(pattern, field_label) {
	if (pattern == null)
		return null;
	if (type(pattern) != 'string')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s must be a string', field_label || 'regex'));
	if (length(trim(pattern)) == 0)
		return null;

	try {
		return regexp(pattern, 'i');
	} catch (e) {
		return fail(common.ERR_VALIDATE_FAILED,
			sprintf('invalid regular expression in %s ("%s"): %s',
				field_label || 'regex', pattern, e?.message || ('' + e)));
	}
}

function is_regex_err(re) {
	return (type(re) == 'object' && re.ok === false);
}

function parse_bool(val, fallback, label) {
	if (val == null)
		return { ok: true, value: fallback };
	if (val === true || val === '1' || val === 1)
		return { ok: true, value: true };
	if (val === false || val === '0' || val === 0)
		return { ok: true, value: false };
	return fail(common.ERR_VALIDATE_FAILED, sprintf('%s must be a boolean', label));
}

function parse_str(val, fallback, label) {
	if (val == null)
		return { ok: true, value: fallback };
	if (type(val) != 'string')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s must be a string', label));
	return { ok: true, value: val };
}

function parse_obj(val, label) {
	if (val == null)
		return { ok: true, value: {} };
	if (type(val) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s must be a JSON object', label));
	return { ok: true, value: deep_clone(val) };
}

function parse_str_array(val, fallback, label) {
	if (val == null)
		return { ok: true, value: [ ...fallback ] };
	if (type(val) != 'array')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s must be an array of strings', label));
	let out = [];
	for (let item in val) {
		if (type(item) != 'string')
			return fail(common.ERR_VALIDATE_FAILED, sprintf('%s items must be strings', label));
		push(out, item);
	}
	return { ok: true, value: out };
}

function pick_str(primary, secondary, fallback) {
	if (primary != null && primary !== '')
		return primary;
	if (secondary != null && secondary !== '')
		return secondary;
	return fallback;
}

function normalize_typed_item(item, idx, prefix, opts) {
	let options = opts || {};
	let label = options.label || prefix;
	if (type(item) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s[%d] must be an object', label, idx));

	let has_enabled = (options.has_enabled !== false);
	let en_val = true;
	if (has_enabled) {
		let en = parse_bool(item.enabled, true, sprintf('%s[%d].enabled', label, idx));
		if (!en.ok)
			return en;
		en_val = en.value;
	}

	let cfg = parse_obj(item.config, sprintf('%s[%d].config', label, idx));
	if (!cfg.ok)
		return cfg;

	let id_r = parse_str(item.id, sprintf('%s_%d', prefix, idx + 1), sprintf('%s[%d].id', label, idx));
	if (!id_r.ok)
		return id_r;
	let id_val = length(trim(id_r.value)) > 0 ? trim(id_r.value) : sprintf('%s_%d', prefix, idx + 1);

	let rem_r = parse_str(item.remark, '', sprintf('%s[%d].remark', label, idx));
	if (!rem_r.ok)
		return rem_r;

	let raw_type = pick_str(item.type, cfg.value.type, '');
	let type_r = parse_str(raw_type, '', sprintf('%s[%d].type', label, idx));
	if (!type_r.ok)
		return type_r;
	let item_type = trim(type_r.value);
	if (exists(cfg.value, 'type'))
		delete cfg.value.type;

	let raw_tag = pick_str(item.tag, cfg.value.tag, '');
	let tag_r = parse_str(raw_tag, '', sprintf('%s[%d].tag', label, idx));
	if (!tag_r.ok)
		return tag_r;
	let item_tag = trim(tag_r.value);
	if (exists(cfg.value, 'tag'))
		delete cfg.value.tag;

	if (en_val) {
		let when_en = has_enabled ? ' when enabled' : '';
		if (length(item_type) == 0)
			return fail(common.ERR_VALIDATE_FAILED, sprintf('%s[%d].type is required%s', label, idx, when_en));
		if (options.allowed_types && index(options.allowed_types, item_type) < 0)
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('%s[%d].type "%s" must be one of: %s', label, idx, item_type, join(', ', options.allowed_types)));
		if (length(item_tag) == 0)
			return fail(common.ERR_VALIDATE_FAILED, sprintf('%s[%d].tag is required%s', label, idx, when_en));
	} else if (options.allowed_types && length(item_type) > 0 && index(options.allowed_types, item_type) < 0) {
		return fail(common.ERR_VALIDATE_FAILED,
			sprintf('%s[%d].type "%s" must be one of: %s', label, idx, item_type, join(', ', options.allowed_types)));
	}

	let out = {
		id: id_val,
		type: item_type,
		tag: item_tag,
		remark: rem_r.value,
		config: cfg.value
	};
	if (has_enabled)
		out.enabled = en_val;
	return { ok: true, item: out };
}

function normalize_rule_item(item, idx, prefix, target_key, label) {
	if (type(item) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('%s[%d] must be an object', label, idx));

	let en = parse_bool(item.enabled, true, sprintf('%s[%d].enabled', label, idx));
	if (!en.ok)
		return en;

	let cfg = parse_obj(item.config, sprintf('%s[%d].config', label, idx));
	if (!cfg.ok)
		return cfg;

	let id_r = parse_str(item.id, sprintf('%s_%d', prefix, idx + 1), sprintf('%s[%d].id', label, idx));
	if (!id_r.ok)
		return id_r;
	let id_val = length(trim(id_r.value)) > 0 ? trim(id_r.value) : sprintf('%s_%d', prefix, idx + 1);

	let rem_r = parse_str(item.remark, '', sprintf('%s[%d].remark', label, idx));
	if (!rem_r.ok)
		return rem_r;

	let raw_act = pick_str(item.action, cfg.value.action, '');
	let act_r = parse_str(raw_act, '', sprintf('%s[%d].action', label, idx));
	if (!act_r.ok)
		return act_r;
	if (exists(cfg.value, 'action'))
		delete cfg.value.action;

	let raw_tgt = pick_str(item[target_key], cfg.value[target_key], '');
	let tgt_r = parse_str(raw_tgt, '', sprintf('%s[%d].%s', label, idx, target_key));
	if (!tgt_r.ok)
		return tgt_r;
	if (exists(cfg.value, target_key))
		delete cfg.value[target_key];

	return {
		ok: true,
		item: {
			id: id_val,
			enabled: en.value,
			remark: rem_r.value,
			action: trim(act_r.value),
			[target_key]: trim(tgt_r.value),
			config: cfg.value
		}
	};
}

function normalize_composer(raw) {
	if (type(raw) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, 'composer configuration must be a JSON object');

	let schema_ver = SCHEMA_VERSION;
	if (exists(raw, 'schema_version') && raw.schema_version != null) {
		if (type(raw.schema_version) != 'int' || raw.schema_version != SCHEMA_VERSION)
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('unsupported composer schema_version: %s', '' + raw.schema_version));
		schema_ver = raw.schema_version;
	}

	// node_sets
	let norm_node_sets = [];
	let seen_ns_ids = {};
	if (exists(raw, 'node_sets') && raw.node_sets != null) {
		if (type(raw.node_sets) != 'array')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.node_sets must be an array');

		for (let i = 0; i < length(raw.node_sets); i++) {
			let ns = raw.node_sets[i];
			if (type(ns) != 'object')
				return fail(common.ERR_VALIDATE_FAILED, sprintf('composer.node_sets[%d] must be an object', i));

			let id_r = parse_str(ns.id, sprintf('ns_%d', i + 1), sprintf('node_sets[%d].id', i));
			if (!id_r.ok)
				return id_r;
			let id_val = length(trim(id_r.value)) > 0 ? trim(id_r.value) : sprintf('ns_%d', i + 1);
			if (id_val == '*')
				return fail(common.ERR_VALIDATE_FAILED, sprintf('node_sets[%d].id cannot be "*"', i));
			if (match(id_val, /[ \t\r\n,]/))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('node_sets[%d].id cannot contain whitespace or commas', i));
			if (exists(seen_ns_ids, id_val))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('duplicate node_sets id "%s"', id_val));
			seen_ns_ids[id_val] = true;

			let en = parse_bool(ns.enabled, true, sprintf('node_sets[%d].enabled', i));
			if (!en.ok)
				return en;

			let name_r = parse_str(ns.name, '', sprintf('node_sets[%d].name', i));
			if (!name_r.ok)
				return name_r;
			let ns_name = trim(name_r.value);

			let pid_r = parse_str(ns.profile_id, '', sprintf('node_sets[%d].profile_id', i));
			if (!pid_r.ok)
				return pid_r;
			let ns_pid = trim(pid_r.value);

			if (en.value) {
				if (length(ns_name) == 0)
					return fail(common.ERR_VALIDATE_FAILED, sprintf('node_sets[%d].name is required when enabled', i));
				if (length(ns_pid) == 0)
					return fail(common.ERR_VALIDATE_FAILED, sprintf('node_sets[%d].profile_id is required when enabled', i));
			}

			let pfx = parse_str(ns.tag_prefix, '', sprintf('node_sets[%d].tag_prefix', i));
			if (!pfx.ok)
				return pfx;

			let inc = parse_str(ns.include_regex, '', sprintf('node_sets[%d].include_regex', i));
			if (!inc.ok)
				return inc;
			let re_inc = compile_regex(inc.value, sprintf('node_sets[%d].include_regex', i));
			if (is_regex_err(re_inc))
				return re_inc;

			let exc = parse_str(ns.exclude_regex, '', sprintf('node_sets[%d].exclude_regex', i));
			if (!exc.ok)
				return exc;
			let re_exc = compile_regex(exc.value, sprintf('node_sets[%d].exclude_regex', i));
			if (is_regex_err(re_exc))
				return re_exc;

			let ext = parse_str_array(ns.exclude_types, DEFAULT_EXCLUDE_TYPES, sprintf('node_sets[%d].exclude_types', i));
			if (!ext.ok)
				return ext;

			let stf = parse_str_array(ns.strip_fields, DEFAULT_STRIP_FIELDS, sprintf('node_sets[%d].strip_fields', i));
			if (!stf.ok)
				return stf;

			let nov = parse_obj(ns.node_override, sprintf('node_sets[%d].node_override', i));
			if (!nov.ok)
				return nov;

			push(norm_node_sets, {
				id: id_val,
				enabled: en.value,
				name: ns_name,
				profile_id: ns_pid,
				tag_prefix: pfx.value,
				include_regex: inc.value,
				exclude_regex: exc.value,
				exclude_types: ext.value,
				strip_fields: stf.value,
				node_override: nov.value
			});
		}
	}

	// inbounds
	let norm_inbounds = [];
	if (exists(raw, 'inbounds') && raw.inbounds != null) {
		if (type(raw.inbounds) != 'array')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.inbounds must be an array');
		for (let i = 0; i < length(raw.inbounds); i++) {
			let res = normalize_typed_item(raw.inbounds[i], i, 'in', { label: 'composer.inbounds' });
			if (!res.ok)
				return res;
			push(norm_inbounds, res.item);
		}
	}

	// outbound_groups
	let norm_groups = [];
	let seen_grp_ids = {};
	if (exists(raw, 'outbound_groups') && raw.outbound_groups != null) {
		if (type(raw.outbound_groups) != 'array')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.outbound_groups must be an array');
		for (let i = 0; i < length(raw.outbound_groups); i++) {
			let g_raw = raw.outbound_groups[i];
			let base = normalize_typed_item(g_raw, i, 'grp', {
				label: 'composer.outbound_groups',
				allowed_types: [ 'selector', 'urltest' ]
			});
			if (!base.ok)
				return base;
			if (exists(seen_grp_ids, base.item.id))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('duplicate outbound_groups id "%s"', base.item.id));
			seen_grp_ids[base.item.id] = true;

			let st_out = parse_str_array(g_raw.outbounds, [], sprintf('composer.outbound_groups[%d].outbounds', i));
			if (!st_out.ok)
				return st_out;

			let ns_refs_r = parse_str_array(g_raw.node_sets, [], sprintf('composer.outbound_groups[%d].node_sets', i));
			if (!ns_refs_r.ok)
				return ns_refs_r;

			let norm_g_ns = [];
			let seen_g_ns = {};
			let has_star = false;
			for (let ref in ns_refs_r.value) {
				let r = trim(ref);
				if (length(r) == 0)
					continue;
				if (r == '*') {
					has_star = true;
					break;
				}
				if (!exists(seen_g_ns, r)) {
					seen_g_ns[r] = true;
					push(norm_g_ns, r);
				}
			}
			if (has_star)
				norm_g_ns = [ '*' ];

			push(norm_groups, {
				id: base.item.id,
				enabled: base.item.enabled,
				type: base.item.type,
				tag: base.item.tag,
				remark: base.item.remark,
				outbounds: st_out.value,
				node_sets: norm_g_ns,
				config: base.item.config
			});
		}
	}

	// outbounds
	let norm_outbounds = [];
	if (exists(raw, 'outbounds') && raw.outbounds != null) {
		if (type(raw.outbounds) != 'array')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.outbounds must be an array');
		for (let i = 0; i < length(raw.outbounds); i++) {
			let res = normalize_typed_item(raw.outbounds[i], i, 'out', { label: 'composer.outbounds' });
			if (!res.ok)
				return res;
			push(norm_outbounds, res.item);
		}
	}

	// dns
	let norm_dns = { final: '', strategy: '', extra: {}, servers: [], rules: [] };
	if (exists(raw, 'dns') && raw.dns != null) {
		if (type(raw.dns) != 'object')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.dns must be an object');

		let dfinal = parse_str(raw.dns.final, '', 'composer.dns.final');
		if (!dfinal.ok)
			return dfinal;
		let dstrat = parse_str(raw.dns.strategy, '', 'composer.dns.strategy');
		if (!dstrat.ok)
			return dstrat;
		let dextra = parse_obj(raw.dns.extra, 'composer.dns.extra');
		if (!dextra.ok)
			return dextra;

		norm_dns.final = dfinal.value;
		norm_dns.strategy = dstrat.value;
		norm_dns.extra = dextra.value;

		if (exists(raw.dns, 'servers') && raw.dns.servers != null) {
			if (type(raw.dns.servers) != 'array')
				return fail(common.ERR_VALIDATE_FAILED, 'composer.dns.servers must be an array');
			for (let i = 0; i < length(raw.dns.servers); i++) {
				let res = normalize_typed_item(raw.dns.servers[i], i, 'dns', { label: 'composer.dns.servers' });
				if (!res.ok)
					return res;
				push(norm_dns.servers, res.item);
			}
		}

		if (exists(raw.dns, 'rules') && raw.dns.rules != null) {
			if (type(raw.dns.rules) != 'array')
				return fail(common.ERR_VALIDATE_FAILED, 'composer.dns.rules must be an array');
			for (let i = 0; i < length(raw.dns.rules); i++) {
				let res = normalize_rule_item(raw.dns.rules[i], i, 'dr', 'server', 'composer.dns.rules');
				if (!res.ok)
					return res;
				push(norm_dns.rules, res.item);
			}
		}
	}

	// rule_sets
	let norm_rule_sets = [];
	let seen_rs_tags = {};
	if (exists(raw, 'rule_sets') && raw.rule_sets != null) {
		if (type(raw.rule_sets) != 'array')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.rule_sets must be an array');
		for (let i = 0; i < length(raw.rule_sets); i++) {
			let rs_raw = raw.rule_sets[i];
			let base = normalize_typed_item(rs_raw, i, 'rs', { label: 'composer.rule_sets', has_enabled: false });
			if (!base.ok)
				return base;
			if (exists(seen_rs_tags, base.item.tag))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('duplicate rule_sets tag "%s"', base.item.tag));
			seen_rs_tags[base.item.tag] = true;

			let raw_fmt = pick_str(rs_raw.format, base.item.config.format, '');
			let fmt_r = parse_str(raw_fmt, '', sprintf('composer.rule_sets[%d].format', i));
			if (!fmt_r.ok)
				return fmt_r;
			if (exists(base.item.config, 'format'))
				delete base.item.config.format;

			push(norm_rule_sets, {
				...base.item,
				format: trim(fmt_r.value)
			});
		}
	}

	// route
	let norm_route = { final: '', default_domain_resolver: '', extra: {}, rules: [] };
	if (exists(raw, 'route') && raw.route != null) {
		if (type(raw.route) != 'object')
			return fail(common.ERR_VALIDATE_FAILED, 'composer.route must be an object');

		let rfinal = parse_str(raw.route.final, '', 'composer.route.final');
		if (!rfinal.ok)
			return rfinal;
		let rddr = parse_str(raw.route.default_domain_resolver, '', 'composer.route.default_domain_resolver');
		if (!rddr.ok)
			return rddr;
		let rextra = parse_obj(raw.route.extra, 'composer.route.extra');
		if (!rextra.ok)
			return rextra;

		norm_route.final = rfinal.value;
		norm_route.default_domain_resolver = rddr.value;
		norm_route.extra = rextra.value;

		if (exists(raw.route, 'rules') && raw.route.rules != null) {
			if (type(raw.route.rules) != 'array')
				return fail(common.ERR_VALIDATE_FAILED, 'composer.route.rules must be an array');
			for (let i = 0; i < length(raw.route.rules); i++) {
				let res = normalize_rule_item(raw.route.rules[i], i, 'rr', 'outbound', 'composer.route.rules');
				if (!res.ok)
					return res;
				push(norm_route.rules, res.item);
			}
		}
	}

	// override
	let ov_r = parse_obj(raw.override, 'composer.override');
	if (!ov_r.ok)
		return ov_r;

	return {
		ok: true,
		composer: {
			schema_version: schema_ver,
			node_sets: norm_node_sets,
			inbounds: norm_inbounds,
			outbound_groups: norm_groups,
			outbounds: norm_outbounds,
			dns: norm_dns,
			rule_sets: norm_rule_sets,
			route: norm_route,
			override: ov_r.value
		}
	};
}

function read_composer(path) {
	if (type(path) != 'string' || length(trim(path)) == 0)
		return null;
	let raw = common.read_json(path);
	if (raw == null)
		return null;
	let norm = normalize_composer(raw);
	return norm.ok ? norm.composer : null;
}

function save_composer(composer, path) {
	if (type(path) != 'string' || length(trim(path)) == 0)
		return fail(common.ERR_INVALID_ARG, 'composer file path is required');

	let norm = normalize_composer(composer);
	if (!norm.ok)
		return norm;

	let text = sprintf('%.2J\n', norm.composer);
	let st_old = fs.lstat(path);
	if (st_old && st_old.type != 'file')
		return fail(common.ERR_INVALID_ARG, sprintf('composer path is not a regular file: %s', path));
	if (st_old && st_old.type == 'file') {
		let old_text = fs.readfile(path);
		if (old_text === text) {
			return {
				ok: true,
				changed: false,
				mtime: st_old.mtime,
				composer: norm.composer
			};
		}
	}

	if (!common.atomic_write(path, text, 0600))
		return fail(common.ERR_INTERNAL, sprintf('failed to save composer file: %s', path));

	let st_new = fs.stat(path);
	return {
		ok: true,
		changed: true,
		mtime: st_new ? st_new.mtime : time(),
		composer: norm.composer
	};
}

function tag_entry_matches_fp(entry, fp) {
	return (type(entry) == 'object' && entry.reserved === false && entry.fp === fp);
}

function extract_source_nodes(doc, source_cfg, existing_tags_map, opts) {
	let raw_arr = null;
	if (type(doc) == 'array')
		raw_arr = doc;
	else if (type(doc) == 'object' && type(doc.outbounds) == 'array')
		raw_arr = doc.outbounds;
	else
		return fail(common.ERR_VALIDATE_FAILED, 'source document must be a JSON array of outbounds or an object with outbounds array');

	let src = (type(source_cfg) == 'object') ? source_cfg : {};
	let options = opts || {};
	let tag_prefix = (type(src.tag_prefix) == 'string') ? src.tag_prefix : '';
	let exclude_types = (type(src.exclude_types) == 'array') ? src.exclude_types : DEFAULT_EXCLUDE_TYPES;
	let strip_fields = (type(src.strip_fields) == 'array') ? src.strip_fields : DEFAULT_STRIP_FIELDS;
	let node_override = (type(src.node_override) == 'object') ? src.node_override : null;

	let re_inc = compile_regex(src.include_regex ?? '', 'node_set.include_regex');
	if (is_regex_err(re_inc))
		return re_inc;

	let re_exc = compile_regex(src.exclude_regex ?? '', 'node_set.exclude_regex');
	if (is_regex_err(re_exc))
		return re_exc;

	let tags_map = (type(existing_tags_map) == 'object') ? existing_tags_map : {};
	let profile_tag_map = (type(options.profile_tag_map) == 'object') ? options.profile_tag_map : null;
	let peer_orig_tags = (type(options.peer_orig_tags) == 'object') ? options.peer_orig_tags : null;
	let tag_map = {};
	let staged = [];
	let staged_orig_set = {};
	let total_raw = length(raw_arr);
	let filtered_out = 0;

	for (let item in raw_arr) {
		if (type(item) != 'object' ||
			type(item.type) != 'string' || length(trim(item.type)) == 0 ||
			type(item.tag) != 'string' || length(trim(item.tag)) == 0) {
			filtered_out++;
			continue;
		}

		if (index(exclude_types, item.type) >= 0) {
			filtered_out++;
			continue;
		}

		let original_tag = item.tag;
		if (re_inc && !match(original_tag, re_inc)) {
			filtered_out++;
			continue;
		}
		if (re_exc && match(original_tag, re_exc)) {
			filtered_out++;
			continue;
		}

		let node = deep_clone(item);
		for (let f in strip_fields)
			delete node[f];

		if (node_override && length(keys(node_override)) > 0)
			node = merge_patch(node, node_override);

		node.type = item.type;
		delete node.tag;
		staged_orig_set[original_tag] = true;
		push(staged, {
			original_tag: original_tag,
			base_tag: tag_prefix + original_tag,
			raw_detour: (type(node.detour) == 'string') ? node.detour : null,
			node: node
		});
	}

	// Process detour targets before dependents so final_tag & fp are settled before dedup
	let proc_order = [];
	let resolved_orig = {};
	let done_idx = {};
	let remaining = length(staged);
	while (remaining > 0) {
		let progressed = false;
		for (let i = 0; i < length(staged); i++) {
			if (exists(done_idx, i))
				continue;
			let e = staged[i];
			let waits_on_sibling = (e.raw_detour != null &&
				e.raw_detour != e.original_tag &&
				exists(staged_orig_set, e.raw_detour) &&
				!exists(resolved_orig, e.raw_detour));
			if (waits_on_sibling)
				continue;
			done_idx[i] = true;
			resolved_orig[e.original_tag] = true;
			push(proc_order, i);
			remaining--;
			progressed = true;
		}
		if (!progressed) {
			for (let i = 0; i < length(staged); i++) {
				if (!exists(done_idx, i)) {
					done_idx[i] = true;
					push(proc_order, i);
				}
			}
			break;
		}
	}

	let results = [];
	let warnings = [];
	let pending_detours = [];

	for (let idx in proc_order) {
		let entry = staged[idx];
		let node = entry.node;
		let peer_pending = false;

		if (entry.raw_detour != null) {
			if (exists(tag_map, entry.raw_detour)) {
				node.detour = tag_map[entry.raw_detour];
			} else if (profile_tag_map && exists(profile_tag_map, entry.raw_detour)) {
				node.detour = profile_tag_map[entry.raw_detour];
			} else if (peer_orig_tags && exists(peer_orig_tags, entry.raw_detour)) {
				node.detour = tag_prefix + entry.raw_detour;
				peer_pending = true;
			}
		}

		let fp = canonical_json(node);
		let base_tag = entry.base_tag;
		let final_tag = base_tag;
		let reused = false;

		if (exists(tags_map, base_tag)) {
			if (tag_entry_matches_fp(tags_map[base_tag], fp)) {
				reused = true;
			} else {
				let seq = 2;
				while (exists(tags_map, sprintf('%s #%d', base_tag, seq))) {
					let cand = sprintf('%s #%d', base_tag, seq);
					if (tag_entry_matches_fp(tags_map[cand], fp)) {
						final_tag = cand;
						reused = true;
						break;
					}
					seq++;
				}
				if (!reused) {
					final_tag = sprintf('%s #%d', base_tag, seq);
					push(warnings, sprintf('duplicate outbound tag "%s" renamed to "%s"', base_tag, final_tag));
				}
			}
		}

		if (!reused)
			tags_map[final_tag] = { reserved: false, fp: fp };

		if (!exists(tag_map, entry.original_tag))
			tag_map[entry.original_tag] = final_tag;
		if (profile_tag_map && !exists(profile_tag_map, entry.original_tag))
			profile_tag_map[entry.original_tag] = final_tag;

		node.tag = final_tag;
		if (!reused && peer_pending)
			push(pending_detours, { node: node, raw_detour: entry.raw_detour });

		results[idx] = {
			reused: reused,
			node: node,
			meta: {
				original_tag: entry.original_tag,
				tag: final_tag,
				type: node.type,
				server: node.server ?? null,
				server_port: node.server_port ?? null
			}
		};
	}

	let nodes = [];
	let meta_nodes = [];
	let seen_meta_tags = {};
	for (let i = 0; i < length(staged); i++) {
		let r = results[i];
		if (!r)
			continue;
		if (!r.reused)
			push(nodes, r.node);
		if (!exists(seen_meta_tags, r.meta.tag)) {
			seen_meta_tags[r.meta.tag] = true;
			push(meta_nodes, r.meta);
		}
	}

	return {
		ok: true,
		nodes: nodes,
		meta_nodes: meta_nodes,
		pending_detours: pending_detours,
		total_raw: total_raw,
		filtered_out: filtered_out,
		warnings: warnings
	};
}

function get_ordered_sections(uci_cfg, sec_type) {
	let out = [];
	if (type(uci_cfg) != 'object')
		return out;

	for (let k, sec in uci_cfg) {
		if (type(sec) != 'object' || sec['.type'] != sec_type)
			continue;
		let raw_idx = sec['.index'];
		let ord = (type(raw_idx) == 'int') ? raw_idx : 999999;
		if (type(raw_idx) == 'string' && match(trim(raw_idx), /^[0-9]+$/)) {
			let n = int(trim(raw_idx), 10);
			if (!common.isnan(n))
				ord = n;
		}
		push(out, {
			id: sec['.name'] || k,
			section: sec,
			_order: ord
		});
	}

	sort(out, (a, b) => {
		if (a._order != b._order)
			return a._order - b._order;
		if (a.id < b.id)
			return -1;
		if (a.id > b.id)
			return 1;
		return 0;
	});

	let clean = [];
	for (let item in out)
		push(clean, { id: item.id, section: item.section });
	return clean;
}

function get_ordered_profiles(uci_cfg) {
	return get_ordered_sections(uci_cfg, 'profile');
}

function get_ordered_composers(uci_cfg) {
	return get_ordered_sections(uci_cfg, 'composer');
}

function resolve_composer_path(uci_cfg, composer_id, composers_dir) {
	if (type(composer_id) != 'string' || length(trim(composer_id)) == 0)
		return fail(common.ERR_INVALID_ARG, 'composer section_id is required');

	let id = trim(composer_id);
	let sec = uci_cfg?.[id];
	if (type(sec) != 'object' || sec['.type'] != 'composer')
		return fail(common.ERR_NOT_FOUND, sprintf('composer section "%s" not found', id));

	if (!common.is_valid_profile_filename(sec.filename))
		return fail(common.ERR_INVALID_ARG, sprintf('invalid composer filename: %s', '' + sec.filename));

	return {
		ok: true,
		id: id,
		name: sec.name || id,
		section: sec,
		path: (composers_dir || common.COMPOSERS_DIR) + '/' + sec.filename
	};
}

function get_enabled_node_sets_for_profile(comp, profile_id) {
	let out = [];
	if (type(comp?.node_sets) != 'array' || type(profile_id) != 'string' || length(trim(profile_id)) == 0)
		return out;
	for (let ns in comp.node_sets) {
		if (ns.enabled === true && ns.profile_id == profile_id)
			push(out, ns);
	}
	return out;
}

function find_composers_using_profile(uci_cfg, profile_id, opts) {
	let options = opts || {};
	let out = [];
	if (type(profile_id) != 'string' || length(trim(profile_id)) == 0)
		return out;

	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	for (let item in get_ordered_composers(uci_cfg)) {
		let sec = item.section;
		if (!common.is_valid_profile_filename(sec.filename))
			continue;
		let fpath = composers_dir + '/' + sec.filename;
		let comp = read_composer(fpath);
		if (length(get_enabled_node_sets_for_profile(comp, profile_id)) > 0) {
			push(out, {
				id: item.id,
				name: sec.name || item.id,
				filename: sec.filename,
				path: fpath
			});
		}
	}
	return out;
}

function load_source_doc(id, sec, options, profiles_dir) {
	if (type(options.override_profile_docs) == 'object' && exists(options.override_profile_docs, id)) {
		let ov = options.override_profile_docs[id];
		if (type(ov) == 'string') {
			try {
				return json(ov);
			} catch (e) {
				return null;
			}
		}
		return ov;
	}

	if (!common.is_valid_profile_filename(sec.filename))
		return null;

	return common.read_json(profiles_dir + '/' + sec.filename);
}

function resolve_composer_file_from_opts(uci_cfg, options) {
	if (type(options.composer_file) == 'string' && length(trim(options.composer_file)) > 0)
		return { ok: true, path: options.composer_file };

	if (type(options.composer_id) == 'string' && length(trim(options.composer_id)) > 0)
		return resolve_composer_path(uci_cfg, options.composer_id, options.composers_dir);

	let active = common.resolve_active_target(uci_cfg, {
		composers_dir: options.composers_dir,
		profiles_dir: options.profiles_dir
	});
	if (active.ok && active.kind == 'composer')
		return { ok: true, path: active.path };

	return fail(common.ERR_NOT_FOUND, 'composer configuration not specified or active');
}

function load_normalized_composer(uci_cfg, options) {
	if (options.composer != null)
		return normalize_composer(options.composer);

	let p_res = resolve_composer_file_from_opts(uci_cfg, options);
	if (!p_res.ok)
		return p_res;

	let cpath = p_res.path;
	let st = fs.stat(cpath);
	if (!st)
		return fail(common.ERR_NOT_FOUND, sprintf('composer configuration file not found: %s', cpath));

	let raw = common.read_json(cpath);
	if (raw == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('failed to parse composer configuration: %s', cpath));

	return normalize_composer(raw);
}

function get_nested_bucket(root, k1, k2, k3) {
	if (!exists(root, k1))
		root[k1] = {};
	if (!exists(root[k1], k2))
		root[k1][k2] = {};
	if (!exists(root[k1][k2], k3))
		root[k1][k2][k3] = {};
	return root[k1][k2][k3];
}

function collect_matching_orig_tags(doc, ns, dest) {
	let raw_arr = (type(doc) == 'array')
		? doc
		: ((type(doc) == 'object' && type(doc.outbounds) == 'array') ? doc.outbounds : null);
	if (!raw_arr)
		return;
	let exclude_types = (type(ns.exclude_types) == 'array') ? ns.exclude_types : DEFAULT_EXCLUDE_TYPES;
	let re_inc = compile_regex(ns.include_regex ?? '', 'node_set.include_regex');
	let re_exc = compile_regex(ns.exclude_regex ?? '', 'node_set.exclude_regex');
	if (is_regex_err(re_inc) || is_regex_err(re_exc))
		return;
	for (let item in raw_arr) {
		if (type(item) != 'object' ||
			type(item.type) != 'string' || length(trim(item.type)) == 0 ||
			type(item.tag) != 'string' || length(trim(item.tag)) == 0)
			continue;
		if (index(exclude_types, item.type) >= 0)
			continue;
		if (re_inc && !match(item.tag, re_inc))
			continue;
		if (re_exc && match(item.tag, re_exc))
			continue;
		dest[item.tag] = true;
	}
}

function extract_composer_node_sets(uci_cfg, comp, options) {
	let existing_tags_map = {};
	for (let g in comp.outbound_groups) {
		if (g.enabled)
			existing_tags_map[g.tag] = { reserved: true };
	}
	for (let o in comp.outbounds) {
		if (o.enabled)
			existing_tags_map[o.tag] = { reserved: true };
	}

	let ordered_profiles = get_ordered_profiles(uci_cfg);
	let profile_lookup = {};
	for (let p in ordered_profiles)
		profile_lookup[p.id] = p.section;

	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let doc_cache = {};
	let profile_tag_maps = {};
	let peer_orig_maps = {};
	let bucket_counts = {};
	let warnings = [];
	let per_set_warnings = {};
	let enabled_set_ids = [];
	let node_set_lookup = {};
	let per_set_nodes = {};
	let per_set_counts = {};
	let all_extracted_nodes = [];
	let pending_detours = [];

	// Pre-populate peer_orig_tags only for (profile_id, tag_prefix, transform) buckets with >= 2 enabled sets
	for (let ns in comp.node_sets) {
		node_set_lookup[ns.id] = ns;
		if (ns.enabled !== true || !exists(profile_lookup, ns.profile_id))
			continue;
		let pid = ns.profile_id;
		let pfx = ns.tag_prefix || '';
		let tf = canonical_json({ s: ns.strip_fields || DEFAULT_STRIP_FIELDS, o: ns.node_override || {} });
		let bc = get_nested_bucket(bucket_counts, pid, pfx, tf);
		bc.count = (bc.count || 0) + 1;
	}
	for (let ns in comp.node_sets) {
		if (ns.enabled !== true || !exists(profile_lookup, ns.profile_id))
			continue;
		let pid = ns.profile_id;
		let pfx = ns.tag_prefix || '';
		let tf = canonical_json({ s: ns.strip_fields || DEFAULT_STRIP_FIELDS, o: ns.node_override || {} });
		if ((bucket_counts[pid]?.[pfx]?.[tf]?.count || 0) < 2)
			continue;
		if (!exists(doc_cache, pid))
			doc_cache[pid] = load_source_doc(pid, profile_lookup[pid], options, profiles_dir);
		if (doc_cache[pid] != null)
			collect_matching_orig_tags(doc_cache[pid], ns, get_nested_bucket(peer_orig_maps, pid, pfx, tf));
	}

	for (let ns in comp.node_sets) {
		if (ns.enabled !== true)
			continue;

		push(enabled_set_ids, ns.id);
		per_set_warnings[ns.id] = [];

		let pid = ns.profile_id;
		let sec = profile_lookup[pid];
		if (!sec) {
			let msg = sprintf('node set "%s" references missing UCI profile section "%s"', ns.name || ns.id, pid);
			push(warnings, msg);
			push(per_set_warnings[ns.id], msg);
			per_set_nodes[ns.id] = [];
			per_set_counts[ns.id] = 0;
			continue;
		}

		if (!exists(doc_cache, pid))
			doc_cache[pid] = load_source_doc(pid, sec, options, profiles_dir);
		let doc = doc_cache[pid];
		if (doc == null) {
			let msg = sprintf('node set "%s" source file not found or invalid JSON: %s', ns.name || ns.id, sec.filename || pid);
			push(warnings, msg);
			push(per_set_warnings[ns.id], msg);
			per_set_nodes[ns.id] = [];
			per_set_counts[ns.id] = 0;
			continue;
		}

		let pfx = ns.tag_prefix || '';
		let tf = canonical_json({ s: ns.strip_fields || DEFAULT_STRIP_FIELDS, o: ns.node_override || {} });
		let ptm = get_nested_bucket(profile_tag_maps, pid, pfx, tf);
		let peer_orig = peer_orig_maps[pid]?.[pfx]?.[tf] || null;

		let ext = extract_source_nodes(doc, ns, existing_tags_map, {
			profile_tag_map: ptm,
			peer_orig_tags: peer_orig
		});
		if (!ext.ok)
			return fail(ext.code, ext.error, { warnings: warnings });

		for (let w in ext.warnings) {
			push(warnings, w);
			push(per_set_warnings[ns.id], w);
		}

		for (let pd in (ext.pending_detours || []))
			push(pending_detours, { node: pd.node, raw_detour: pd.raw_detour, ptm: ptm });

		per_set_nodes[ns.id] = ext.meta_nodes;
		per_set_counts[ns.id] = length(ext.meta_nodes);
		if (length(ext.meta_nodes) == 0) {
			let msg = sprintf('node set "%s" matched 0 nodes from profile "%s"', ns.name || ns.id, pid);
			push(warnings, msg);
			push(per_set_warnings[ns.id], msg);
		}
		for (let n in ext.nodes)
			push(all_extracted_nodes, n);
	}

	// Finalize cross-set peer detours if the target node was renamed on collision
	for (let pd in pending_detours) {
		if (exists(pd.ptm, pd.raw_detour) && pd.ptm[pd.raw_detour] != pd.node.detour)
			pd.node.detour = pd.ptm[pd.raw_detour];
	}

	return {
		ok: true,
		enabled_set_ids: enabled_set_ids,
		node_set_lookup: node_set_lookup,
		per_set_nodes: per_set_nodes,
		per_set_counts: per_set_counts,
		all_extracted_nodes: all_extracted_nodes,
		warnings: warnings,
		per_set_warnings: per_set_warnings
	};
}

function compose(uci_cfg, opts) {
	let options = opts || {};
	let norm = load_normalized_composer(uci_cfg, options);
	if (!norm.ok)
		return norm;

	let comp = norm.composer;
	let extracted = extract_composer_node_sets(uci_cfg, comp, options);
	if (!extracted.ok)
		return extracted;

	let warnings = [ ...extracted.warnings ];
	let enabled_set_ids = extracted.enabled_set_ids;
	let node_set_lookup = extracted.node_set_lookup;
	let per_set_nodes = extracted.per_set_nodes;
	let per_set_counts = extracted.per_set_counts;
	let all_extracted_nodes = extracted.all_extracted_nodes;

	let compiled_groups = [];
	for (let g in comp.outbound_groups) {
		if (!g.enabled)
			continue;

		let members = [];
		let seen = {};
		let add_member = (tag) => {
			if (type(tag) != 'string' || length(trim(tag)) == 0 || exists(seen, tag))
				return;
			seen[tag] = true;
			push(members, tag);
		};

		for (let m in g.outbounds)
			add_member(m);

		let target_set_ids = [];
		if (index(g.node_sets, '*') >= 0) {
			target_set_ids = enabled_set_ids;
		} else {
			for (let ns_id in g.node_sets) {
				if (!exists(node_set_lookup, ns_id)) {
					push(warnings, sprintf('outbound group "%s" references unknown node set "%s"', g.tag, ns_id));
					continue;
				}
				if (exists(per_set_nodes, ns_id))
					push(target_set_ids, ns_id);
			}
		}

		for (let ns_id in target_set_ids) {
			for (let meta in (per_set_nodes[ns_id] || []))
				add_member(meta.tag);
		}

		if (length(members) == 0) {
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('outbound group "%s" resolved to 0 members; add a matching node set, add a static outbound, or disable this group', g.tag),
				{ warnings: warnings, extracted_nodes: length(all_extracted_nodes) });
		}

		let gobj = {
			...(g.config || {}),
			type: g.type,
			tag: g.tag,
			outbounds: members
		};

		if (g.type == 'selector' && type(gobj.default) == 'string' && length(gobj.default) > 0 &&
			index(members, gobj.default) < 0) {
			push(warnings, sprintf('outbound group "%s" default "%s" is not in resolved members and was removed',
				g.tag, gobj.default));
			delete gobj.default;
		}

		push(compiled_groups, gobj);
	}

	let compiled_manual = [];
	for (let o in comp.outbounds) {
		if (!o.enabled)
			continue;
		push(compiled_manual, {
			...(o.config || {}),
			type: o.type,
			tag: o.tag
		});
	}

	let compiled_inbounds = [];
	for (let inb in comp.inbounds) {
		if (!inb.enabled)
			continue;
		push(compiled_inbounds, {
			...(inb.config || {}),
			type: inb.type,
			tag: inb.tag
		});
	}

	let compiled_dns_servers = [];
	for (let srv in comp.dns.servers) {
		if (!srv.enabled)
			continue;
		push(compiled_dns_servers, {
			...(srv.config || {}),
			type: srv.type,
			tag: srv.tag
		});
	}

	let compiled_dns_rules = [];
	for (let r in comp.dns.rules) {
		if (!r.enabled)
			continue;
		let robj = { ...(r.config || {}) };
		if (length(r.action || '') > 0)
			robj.action = r.action;
		if (length(r.server || '') > 0)
			robj.server = r.server;
		push(compiled_dns_rules, robj);
	}

	let dns_obj = { ...(comp.dns.extra || {}) };
	if (length(comp.dns.final || '') > 0)
		dns_obj.final = comp.dns.final;
	if (length(comp.dns.strategy || '') > 0)
		dns_obj.strategy = comp.dns.strategy;
	dns_obj.servers = compiled_dns_servers;
	dns_obj.rules = compiled_dns_rules;

	let compiled_rule_sets = [];
	for (let rs in comp.rule_sets) {
		let rsobj = {
			...(rs.config || {}),
			type: rs.type,
			tag: rs.tag
		};
		if (rs.type == 'inline')
			delete rsobj.format;
		else if (length(rs.format || '') > 0)
			rsobj.format = rs.format;
		push(compiled_rule_sets, rsobj);
	}

	let compiled_route_rules = [];
	for (let r in comp.route.rules) {
		if (!r.enabled)
			continue;
		let robj = { ...(r.config || {}) };
		if (length(r.action || '') > 0)
			robj.action = r.action;
		if (length(r.outbound || '') > 0)
			robj.outbound = r.outbound;
		push(compiled_route_rules, robj);
	}

	let route_obj = { ...(comp.route.extra || {}) };
	if (length(comp.route.final || '') > 0)
		route_obj.final = comp.route.final;
	if (length(comp.route.default_domain_resolver || '') > 0)
		route_obj.default_domain_resolver = comp.route.default_domain_resolver;
	if (length(compiled_rule_sets) > 0)
		route_obj.rule_set = compiled_rule_sets;
	route_obj.rules = compiled_route_rules;

	let cfg = {
		inbounds: compiled_inbounds,
		outbounds: [ ...compiled_groups, ...compiled_manual, ...all_extracted_nodes ],
		dns: dns_obj,
		route: route_obj
	};

	if (type(comp.override) == 'object' && length(keys(comp.override)) > 0)
		cfg = merge_patch(cfg, comp.override);

	return {
		ok: true,
		config: cfg,
		warnings: warnings,
		per_set_counts: per_set_counts,
		summary: {
			initialized: true,
			node_sets: length(enabled_set_ids),
			extracted_nodes: length(all_extracted_nodes),
			groups: length(compiled_groups),
			manual_outbounds: length(compiled_manual),
			inbounds: length(cfg.inbounds || []),
			dns_servers: length(cfg.dns?.servers || []),
			route_rules: length(cfg.route?.rules || []),
			rule_sets: length(cfg.route?.rule_set || [])
		}
	};
}

function parse_query_node_set_ids(raw) {
	let out = [];
	let seen = {};
	let list = [];
	if (type(raw) == 'array') {
		list = raw;
	} else if (type(raw) == 'string' && length(trim(raw)) > 0) {
		list = split(trim(raw), /[ \t\r\n,]+/);
	}
	for (let item in list) {
		if (type(item) != 'string')
			continue;
		let id = trim(item);
		if (length(id) == 0)
			continue;
		if (id == '*')
			return [ '*' ];
		if (!exists(seen, id)) {
			seen[id] = true;
			push(out, id);
		}
	}
	return out;
}

function query_nodes(uci_cfg, opts) {
	let options = opts || {};
	let norm = load_normalized_composer(uci_cfg, options);
	if (!norm.ok)
		return norm;
	let comp = norm.composer;

	let extracted = extract_composer_node_sets(uci_cfg, comp, options);
	if (!extracted.ok)
		return extracted;

	let requested = parse_query_node_set_ids(options.node_set_ids);
	let target_ids = [];
	let warnings = [];
	let per_set_counts = {};

	if (length(requested) == 0 || index(requested, '*') >= 0) {
		target_ids = extracted.enabled_set_ids;
	} else {
		for (let ns_id in requested) {
			if (!exists(extracted.node_set_lookup, ns_id))
				return fail(common.ERR_NOT_FOUND, sprintf('node set "%s" not found', ns_id));
			let ns = extracted.node_set_lookup[ns_id];
			if (ns.enabled !== true) {
				per_set_counts[ns_id] = 0;
				push(warnings, sprintf('node set "%s" is disabled', ns.name || ns_id));
				continue;
			}
			push(target_ids, ns_id);
		}
	}

	let nodes = [];
	let seen_tags = {};
	for (let ns_id in target_ids) {
		let ns = extracted.node_set_lookup[ns_id];
		per_set_counts[ns_id] = extracted.per_set_counts[ns_id] ?? 0;
		for (let w in (extracted.per_set_warnings[ns_id] || []))
			push(warnings, w);
		for (let m in (extracted.per_set_nodes[ns_id] || [])) {
			if (exists(seen_tags, m.tag))
				continue;
			seen_tags[m.tag] = true;
			push(nodes, {
				node_set_id: ns_id,
				profile_id: ns.profile_id,
				original_tag: m.original_tag,
				tag: m.tag,
				type: m.type,
				server: m.server,
				server_port: m.server_port
			});
		}
	}

	let per_group_counts = {};
	for (let g in comp.outbound_groups) {
		let seen_g = {};
		let static_cnt = 0;
		for (let m in g.outbounds) {
			if (type(m) == 'string' && length(trim(m)) > 0 && !exists(seen_g, m)) {
				seen_g[m] = true;
				static_cnt++;
			}
		}
		let sub_cnt = 0;
		let g_targets = (index(g.node_sets, '*') >= 0) ? extracted.enabled_set_ids : g.node_sets;
		for (let ns_id in g_targets) {
			for (let m in (extracted.per_set_nodes[ns_id] || [])) {
				if (!exists(seen_g, m.tag)) {
					seen_g[m.tag] = true;
					sub_cnt++;
				}
			}
		}
		per_group_counts[g.id] = {
			static: static_cnt,
			nodes: sub_cnt,
			total: static_cnt + sub_cnt
		};
	}

	return {
		ok: true,
		nodes: nodes,
		per_set_counts: per_set_counts,
		per_group_counts: per_group_counts,
		warnings: warnings
	};
}

function sanitize_imported_rule(rule, auto_tags, rule_path, warnings) {
	if (type(rule) != 'object')
		return null;

	let rc = deep_clone(rule);
	if (type(rc.inbound) == 'string') {
		let itag = trim(rc.inbound);
		if (index(auto_tags, itag) >= 0) {
			push(warnings, sprintf('excluded %s targeting auto-injected inbound "%s"', rule_path, itag));
			return null;
		}
	} else if (type(rc.inbound) == 'array') {
		let kept = [];
		let removed = [];
		for (let item in rc.inbound) {
			let itag = (type(item) == 'string') ? trim(item) : '';
			if (length(itag) > 0 && index(auto_tags, itag) >= 0)
				push(removed, itag);
			else
				push(kept, item);
		}
		if (length(removed) > 0) {
			if (length(kept) == 0) {
				push(warnings, sprintf('excluded %s targeting auto-injected inbound(s) only: %s',
					rule_path, join(', ', removed)));
				return null;
			}
			rc.inbound = kept;
			push(warnings, sprintf('stripped auto-injected inbound(s) (%s) from %s',
				join(', ', removed), rule_path));
		}
	}

	if (type(rc.rules) == 'array') {
		let had_sub = (length(rc.rules) > 0);
		let new_subs = [];
		for (let i = 0; i < length(rc.rules); i++) {
			let sub = sanitize_imported_rule(rc.rules[i], auto_tags, sprintf('%s.rules[%d]', rule_path, i), warnings);
			if (sub != null)
				push(new_subs, sub);
		}
		if (had_sub && length(new_subs) == 0) {
			push(warnings, sprintf('excluded empty logical %s after stripping auto-injected inbound sub-rules', rule_path));
			return null;
		}
		rc.rules = new_subs;
	}

	return rc;
}

function import_from_singbox(raw_cfg) {
	let src = raw_cfg;
	if (type(src) == 'string') {
		try {
			src = json(src);
		} catch (e) {
			return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid sing-box JSON: %s', '' + e));
		}
	}

	if (type(src) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, 'source sing-box configuration must be a JSON object');

	let cfg = deep_clone(src);
	let warnings = [];
	let auto_tags = [ common.TAG_REDIRECT_IN, common.TAG_TPROXY_IN, common.TAG_DNS_IN ];

	let comp = {
		schema_version: SCHEMA_VERSION,
		node_sets: [],
		inbounds: [],
		outbound_groups: [],
		outbounds: [],
		dns: {
			final: '',
			strategy: '',
			extra: {},
			servers: [],
			rules: []
		},
		rule_sets: [],
		route: {
			final: '',
			default_domain_resolver: '',
			extra: {},
			rules: []
		},
		override: {}
	};

	if (type(cfg.inbounds) == 'array') {
		for (let i = 0; i < length(cfg.inbounds); i++) {
			let inb = cfg.inbounds[i];
			if (type(inb) != 'object')
				continue;

			let itag = (type(inb.tag) == 'string') ? trim(inb.tag) : '';
			if (index(auto_tags, itag) >= 0) {
				push(warnings, sprintf('excluded auto-injected inbound "%s"', itag));
				continue;
			}

			let cobj = deep_clone(inb);
			let itype = (type(cobj.type) == 'string') ? trim(cobj.type) : '';
			delete cobj.type;
			delete cobj.tag;

			if (length(itype) > 0 && length(itag) == 0) {
				itag = sprintf('%s-%d', itype, length(comp.inbounds) + 1);
				push(warnings, sprintf('inbound[%d] ("%s") had no tag; assigned "%s"', i, itype, itag));
			}

			push(comp.inbounds, {
				id: sprintf('in_%d', length(comp.inbounds) + 1),
				enabled: (length(itype) > 0 && length(itag) > 0),
				type: itype,
				tag: itag,
				remark: '',
				config: cobj
			});
		}
	}

	if (type(cfg.outbounds) == 'array') {
		for (let i = 0; i < length(cfg.outbounds); i++) {
			let outb = cfg.outbounds[i];
			if (type(outb) != 'object')
				continue;

			let cobj = deep_clone(outb);
			let otype = (type(cobj.type) == 'string') ? trim(cobj.type) : '';
			let otag = (type(cobj.tag) == 'string') ? trim(cobj.tag) : '';
			delete cobj.type;
			delete cobj.tag;

			if (length(otype) > 0 && length(otag) == 0) {
				otag = sprintf('%s-%d', otype, i + 1);
				push(warnings, sprintf('outbound[%d] ("%s") had no tag; assigned "%s"', i, otype, otag));
			}

			if (otype == 'selector' || otype == 'urltest') {
				let members = [];
				if (type(cobj.outbounds) == 'array') {
					for (let m in cobj.outbounds) {
						if (type(m) == 'string' && length(m) > 0)
							push(members, m);
					}
				}
				delete cobj.outbounds;

				push(comp.outbound_groups, {
					id: sprintf('grp_%d', length(comp.outbound_groups) + 1),
					enabled: (length(otag) > 0),
					type: otype,
					tag: otag,
					remark: '',
					outbounds: members,
					node_sets: [],
					config: cobj
				});
			} else {
				push(comp.outbounds, {
					id: sprintf('out_%d', length(comp.outbounds) + 1),
					enabled: (length(otype) > 0 && length(otag) > 0),
					type: otype,
					tag: otag,
					remark: '',
					config: cobj
				});
			}
		}
	}

	if (type(cfg.dns) == 'object') {
		let d = deep_clone(cfg.dns);
		if (type(d.final) == 'string')
			comp.dns.final = d.final;
		delete d.final;
		if (type(d.strategy) == 'string')
			comp.dns.strategy = d.strategy;
		delete d.strategy;

		if (type(d.servers) == 'array') {
			for (let i = 0; i < length(d.servers); i++) {
				let srv = d.servers[i];
				if (type(srv) != 'object')
					continue;
				let sc = deep_clone(srv);
				let stype = (type(sc.type) == 'string') ? trim(sc.type) : '';
				let stag = (type(sc.tag) == 'string') ? trim(sc.tag) : '';
				delete sc.type;
				delete sc.tag;

				if (length(stype) == 0)
					push(warnings, sprintf('dns.servers[%d] ("%s") lacks "type" field and was imported disabled', i, stag || '?'));
				else if (length(stag) == 0) {
					stag = sprintf('dns-%d', length(comp.dns.servers) + 1);
					push(warnings, sprintf('dns.servers[%d] had no tag; assigned "%s"', i, stag));
				}

				push(comp.dns.servers, {
					id: sprintf('dns_%d', length(comp.dns.servers) + 1),
					enabled: (length(stype) > 0 && length(stag) > 0),
					type: stype,
					tag: stag,
					remark: '',
					config: sc
				});
			}
		}
		delete d.servers;

		if (type(d.rules) == 'array') {
			for (let i = 0; i < length(d.rules); i++) {
				let rc = sanitize_imported_rule(d.rules[i], auto_tags, sprintf('dns.rules[%d]', i), warnings);
				if (!rc)
					continue;
				let act = (type(rc.action) == 'string') ? trim(rc.action) : '';
				let srv = (type(rc.server) == 'string') ? trim(rc.server) : '';
				delete rc.action;
				delete rc.server;

				push(comp.dns.rules, {
					id: sprintf('dr_%d', length(comp.dns.rules) + 1),
					enabled: true,
					remark: '',
					action: act,
					server: srv,
					config: rc
				});
			}
		}
		delete d.rules;
		comp.dns.extra = d;
	}

	if (type(cfg.route) == 'object') {
		let rt = deep_clone(cfg.route);
		if (type(rt.final) == 'string')
			comp.route.final = rt.final;
		delete rt.final;
		if (type(rt.default_domain_resolver) == 'string')
			comp.route.default_domain_resolver = rt.default_domain_resolver;
		delete rt.default_domain_resolver;

		if (type(rt.rule_set) == 'array') {
			for (let i = 0; i < length(rt.rule_set); i++) {
				let rs = rt.rule_set[i];
				if (type(rs) != 'object')
					continue;
				let rsc = deep_clone(rs);
				let rstype = (type(rsc.type) == 'string') ? trim(rsc.type) : '';
				let rstag = (type(rsc.tag) == 'string') ? trim(rsc.tag) : '';
				let rsfmt = (type(rsc.format) == 'string') ? trim(rsc.format) : '';
				delete rsc.type;
				delete rsc.tag;
				delete rsc.format;

				if (length(rstype) == 0) {
					push(warnings, sprintf('route.rule_set[%d] ("%s") lacks "type" field and was skipped', i, rstag || '?'));
					continue;
				}
				if (length(rstag) == 0) {
					rstag = sprintf('rs-%d', length(comp.rule_sets) + 1);
					push(warnings, sprintf('route.rule_set[%d] had no tag; assigned "%s"', i, rstag));
				}

				push(comp.rule_sets, {
					id: sprintf('rs_%d', length(comp.rule_sets) + 1),
					type: rstype,
					tag: rstag,
					format: rsfmt,
					remark: '',
					config: rsc
				});
			}
		}
		delete rt.rule_set;

		if (type(rt.rules) == 'array') {
			for (let i = 0; i < length(rt.rules); i++) {
				let rc = sanitize_imported_rule(rt.rules[i], auto_tags, sprintf('route.rules[%d]', i), warnings);
				if (!rc)
					continue;
				let act = (type(rc.action) == 'string') ? trim(rc.action) : '';
				let outb = (type(rc.outbound) == 'string') ? trim(rc.outbound) : '';
				delete rc.action;
				delete rc.outbound;

				push(comp.route.rules, {
					id: sprintf('rr_%d', length(comp.route.rules) + 1),
					enabled: true,
					remark: '',
					action: act,
					outbound: outb,
					config: rc
				});
			}
		}
		delete rt.rules;
		comp.route.extra = rt;
	}

	for (let k, v in cfg) {
		if (k == 'log' || k == 'inbounds' || k == 'outbounds' || k == 'dns' || k == 'route')
			continue;
		comp.override[k] = v;
	}

	let norm = normalize_composer(comp);
	if (!norm.ok)
		return norm;

	return {
		ok: true,
		composer: norm.composer,
		warnings: warnings
	};
}

function summarize_composer(uci_cfg, opts) {
	let options = opts || {};
	let empty_summary = {
		initialized: false,
		node_sets: 0,
		extracted_nodes: 0,
		groups: 0,
		manual_outbounds: 0,
		inbounds: 0,
		dns_servers: 0,
		route_rules: 0,
		rule_sets: 0
	};

	let comp = null;
	if (options.composer != null) {
		let norm = normalize_composer(options.composer);
		if (!norm.ok)
			return empty_summary;
		comp = norm.composer;
	} else {
		let p_res = resolve_composer_file_from_opts(uci_cfg, options);
		if (!p_res.ok || !fs.stat(p_res.path))
			return empty_summary;
		comp = read_composer(p_res.path);
		if (!comp)
			return empty_summary;
	}

	let res = compose(uci_cfg, { ...options, composer: comp });
	if (res.ok)
		return res.summary;

	let cnt_enabled = (arr) => {
		let n = 0;
		for (let item in (arr || [])) {
			if (item.enabled)
				n++;
		}
		return n;
	};

	let extracted_cnt = (type(res.extracted_nodes) == 'int')
		? res.extracted_nodes
		: (() => {
			let ex = extract_composer_node_sets(uci_cfg, comp, options);
			return ex.ok ? length(ex.all_extracted_nodes) : 0;
		})();

	return {
		initialized: true,
		node_sets: cnt_enabled(comp.node_sets),
		extracted_nodes: extracted_cnt,
		groups: cnt_enabled(comp.outbound_groups),
		manual_outbounds: cnt_enabled(comp.outbounds),
		inbounds: cnt_enabled(comp.inbounds),
		dns_servers: cnt_enabled(comp.dns?.servers),
		route_rules: cnt_enabled(comp.route?.rules),
		rule_sets: length(comp.rule_sets || [])
	};
}

function list_composers(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let active_id = uci_data?.global?.active_profile || '';
	let out = [];

	for (let item in get_ordered_composers(uci_data)) {
		let id = item.id;
		let sec = item.section;
		let fname = sec.filename || '';
		let valid_name = common.is_valid_profile_filename(fname);
		let fpath = valid_name ? (composers_dir + '/' + fname) : null;
		let st = fpath ? fs.stat(fpath) : null;
		let exists_file = (st != null && st.type == 'file');
		let summary = exists_file
			? summarize_composer(uci_data, { composer_file: fpath, profiles_dir: profiles_dir })
			: {
				initialized: false,
				node_sets: 0,
				extracted_nodes: 0,
				groups: 0,
				manual_outbounds: 0,
				inbounds: 0,
				dns_servers: 0,
				route_rules: 0,
				rule_sets: 0
			};

		push(out, {
			id: id,
			name: sec.name || id,
			filename: fname,
			exists: exists_file,
			size_bytes: exists_file ? st.size : 0,
			mtime: exists_file ? st.mtime : null,
			active: (id == active_id),
			summary: summary
		});
	}

	return {
		ok: true,
		active_profile: active_id,
		composers: out
	};
}

export {
	SCHEMA_VERSION,
	DEFAULT_EXCLUDE_TYPES,
	DEFAULT_STRIP_FIELDS,
	deep_clone,
	merge_patch,
	create_empty_composer,
	create_standard_preset,
	compile_regex,
	normalize_composer,
	read_composer,
	save_composer,
	extract_source_nodes,
	get_ordered_profiles,
	get_ordered_composers,
	get_enabled_node_sets_for_profile,
	resolve_composer_path,
	find_composers_using_profile,
	list_composers,
	compose,
	query_nodes,
	import_from_singbox,
	summarize_composer
};
