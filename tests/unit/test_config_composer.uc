#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cc from 'config_composer';
import * as cb from 'config_builder';
import * as pu from 'profile_updater';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let fixtures_dir = repo_root + '/tests/fixtures';
let singbox_bin = getenv('SINGBOX_BIN') || '/usr/local/bin/sing-box';
let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/cc_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

// Record fixture SHA256 before tests to guarantee read-only preservation
let fixture_names = [
	'sub_nodes_a.json',
	'sub_nodes_b.json',
	'v114_modern.json',
	'dual_api_v115.json'
];
let fixture_hashes = {};
for (let name in fixture_names) {
	fixture_hashes[name] = common.sha256_file(fixtures_dir + '/' + name);
	check(fixture_hashes[name] != null, 'fixture exists: ' + name);
}

let check_dir = work_dir + '/check-dir';
let profiles_dir = work_dir + '/profiles';
let composers_dir = work_dir + '/composers';
let composer_file = composers_dir + '/main_comp.json';
check(common.ensure_dir(profiles_dir, 0755), 'create profiles_dir');
check(common.ensure_dir(composers_dir, 0755), 'create composers_dir');

function make_composer_uci(active_id) {
	return {
		global: {
			enabled: '1',
			proxy_mode: 'tproxy_redirect',
			fail_open: '0',
			proxy_local: '0',
			log_level: 'warn',
			active_profile: active_id ?? 'main_comp'
		},
		proxy: {
			redirect_port: '7891',
			tproxy_port: '7892',
			outbound_mark: '0xff',
			proxy_mark: '0x1',
			route_table: '100'
		},
		dns: {
			mode: 'none',
			singbox_dns_port: '5353'
		},
		core: {
			bin_path: singbox_bin
		},
		main_comp: {
			'.type': 'composer',
			'.name': 'main_comp',
			'.index': 0,
			name: 'Main Composer',
			filename: 'main_comp.json'
		},
		sub_a: {
			'.type': 'profile',
			'.name': 'sub_a',
			'.index': 1,
			name: 'Sub A',
			type: 'subscription',
			as_config: '0',
			filename: 'sub_a.json',
			url: 'https://example.com/a.json'
		},
		sub_b: {
			'.type': 'profile',
			'.name': 'sub_b',
			'.index': 2,
			name: 'Sub B',
			type: 'subscription',
			as_config: '0',
			filename: 'sub_b.json',
			url: 'https://example.com/b.json'
		}
	};
}

// 1. deep_clone and RFC 7396 merge_patch
let mp_target = {
	a: { keep: 1, drop: 2, replace: 'old' },
	arr: [ 1, 2 ],
	scalar: { nested: true }
};
let mp_patch = {
	a: { drop: null, missing_drop: null, replace: 'new', added: 3 },
	arr: [ 9 ],
	scalar: 'primitive'
};
let mp_res = cc.merge_patch(mp_target, mp_patch);
check(mp_res.a.keep == 1 && !exists(mp_res.a, 'drop') && !exists(mp_res.a, 'missing_drop') &&
	mp_res.a.replace == 'new' && mp_res.a.added == 3 &&
	length(mp_res.arr) == 1 && mp_res.arr[0] == 9 && mp_res.scalar == 'primitive',
	'merge_patch applies RFC 7396 recursive merge, null deletion, and array replacement');
check(mp_target.a.drop == 2 && length(mp_target.arr) == 2 && type(mp_target.scalar) == 'object',
	'merge_patch does not mutate target');
mp_res.a.added = 999;
check(mp_patch.a.added == 3, 'merge_patch does not alias patch objects');

// 2. create_empty_composer and create_standard_preset pass normalize_composer & sing-box check
let empty_comp = cc.create_empty_composer();
let empty_norm = cc.normalize_composer(empty_comp);
check(empty_norm.ok === true && empty_norm.composer.schema_version == 1,
	'create_empty_composer passes normalize_composer');

let empty_build = cb.build_config({
	uci: make_composer_uci('main_comp'),
	compose_from_composer: true,
	composer: empty_comp,
	profiles_dir: profiles_dir,
	composers_dir: composers_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(empty_build.ok === true && empty_build.context.active_kind == 'composer' &&
	type(empty_build.composed_config) == 'object' &&
	empty_build.context.composer?.initialized === true &&
	length(empty_comp.route.rules) == 0 &&
	length(empty_build.config.route.rules) == 0,
	'create_empty_composer keeps empty route.rules and passes real sing-box check');

let preset_comp = cc.create_standard_preset();
let preset_norm = cc.normalize_composer(preset_comp);
check(preset_norm.ok === true, 'create_standard_preset passes normalize_composer');

let preset_no_nodes = cb.build_config({
	uci: make_composer_uci('main_comp'),
	compose_from_composer: true,
	composer: preset_comp,
	profiles_dir: profiles_dir,
	composers_dir: composers_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(preset_no_nodes.ok === false &&
	preset_no_nodes.code == common.ERR_VALIDATE_FAILED &&
	index(preset_no_nodes.error || '', '⚡ Auto') >= 0 &&
	index(preset_no_nodes.error || '', '0 members') >= 0,
	'create_standard_preset fails clearly when ⚡ Auto resolves to 0 members (no silent fallback)');

let preset_with_sub = cc.deep_clone(preset_comp);
preset_with_sub.node_sets = [
	{ id: 'ns_a', enabled: true, name: 'Sub A All', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
let preset_build = cb.build_config({
	uci: make_composer_uci('main_comp'),
	compose_from_composer: true,
	composer: preset_with_sub,
	profiles_dir: profiles_dir,
	composers_dir: composers_dir,
	override_profile_docs: {
		sub_a: [
			{ type: 'shadowsocks', tag: 'Sample-Node', server: '198.51.100.1', server_port: 8388, method: 'aes-128-gcm', password: 'pw' }
		]
	},
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(preset_build.ok === true &&
	preset_build.context.apis?.singbox_api?.detected === true &&
	preset_build.context.apis?.singbox_api?.dashboard_enabled === true &&
	length(preset_build.context.fakeip?.ipv4 || []) == 0 &&
	length(preset_build.context.fakeip?.ipv6 || []) == 0 &&
	preset_build.composed_config.outbounds[0].interrupt_exist_connections === true &&
	preset_build.composed_config.outbounds[1].tolerance == 100 &&
	preset_build.composed_config.outbounds[1].interrupt_exist_connections === true &&
	preset_build.composed_config.dns?.reverse_mapping === true &&
	length(preset_build.composed_config.dns?.servers || []) == 2 &&
	length(preset_build.composed_config.dns?.rules || []) == 3 &&
	preset_build.composed_config.dns.rules[2].action == 'predefined' &&
	preset_build.composed_config.dns.rules[2].rcode == 'NOERROR' &&
	preset_build.composed_config.route.rules[0].action == 'sniff' &&
	!exists(preset_build.composed_config.route.rules[0], 'inbound') &&
	preset_build.composed_config.route.rules[1].action == 'hijack-dns' &&
	preset_build.composed_config.route.rules[1].protocol == 'dns' &&
	preset_build.config.route.rules[0].action == 'sniff' &&
	length(preset_build.config.route.rules) == 6,
	'create_standard_preset with enabled node compiles with Proxy/Auto interrupt_exist_connections, without Fake-IP, detects API, sets reverse_mapping, includes private/CN/IPv4-only DoH + QUIC reject rules, and passes real sing-box check');
check(length(preset_build.composed_config.inbounds) == 1 &&
	preset_build.composed_config.inbounds[0].tag == 'mixed-in' &&
	length(preset_build.config.inbounds) == 3,
	'composed_config captures Stage A before Stage B injects transparent inbounds');

let preset_dns_uci = make_composer_uci('main_comp');
preset_dns_uci.dns.mode = 'dnsmasq_singbox';
let preset_dns_build = cb.build_config({
	uci: preset_dns_uci,
	compose_from_composer: true,
	composer: preset_with_sub,
	profiles_dir: profiles_dir,
	composers_dir: composers_dir,
	override_profile_docs: {
		sub_a: [
			{ type: 'shadowsocks', tag: 'Sample-Node', server: '198.51.100.1', server_port: 8388, method: 'aes-128-gcm', password: 'pw' }
		]
	},
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true,
	wan_dns_servers: [ '223.5.5.5' ],
	skip_ubus: true,
	skip_network_uci: true
});
check(preset_dns_build.ok === true &&
	length(preset_dns_build.config.route.rules) == 7 &&
	preset_dns_build.config.route.rules[0].action == 'hijack-dns' &&
	preset_dns_build.config.route.rules[0].inbound[0] == common.TAG_DNS_IN &&
	preset_dns_build.config.route.rules[1].action == 'sniff' &&
	!exists(preset_dns_build.config.route.rules[1], 'inbound') &&
	preset_dns_build.config.route.rules[2].action == 'hijack-dns' &&
	preset_dns_build.config.route.rules[2].protocol == 'dns',
	'create_standard_preset with dnsmasq_singbox prepends hijack-dns ahead of explicit sniff and protocol dns hijack-dns rules and passes sing-box check');
let preset_dns_imp = cc.import_from_singbox(preset_dns_build.config);
check(preset_dns_imp.ok === true &&
	length(preset_dns_imp.composer.route.rules) == 6 &&
	preset_dns_imp.composer.route.rules[0].action == 'sniff' &&
	preset_dns_imp.composer.route.rules[1].action == 'hijack-dns' &&
	preset_dns_imp.composer.dns.extra?.reverse_mapping === true,
	'import_from_singbox strips auto-injected hijack-dns while preserving global sniff, protocol dns hijack-dns, and dns.reverse_mapping');

// 3. compile_regex and normalize_composer validation
check(cc.compile_regex(null, 'test') == null && cc.compile_regex('   ', 'test') == null,
	'compile_regex returns null for null/empty/whitespace pattern');
let re_ok = cc.compile_regex('HK|香港', 'test');
check(type(re_ok) == 'regexp' && match('Relay-香港-01', re_ok) != null && match('relay-hk', re_ok) != null,
	'compile_regex compiles case-insensitive POSIX ERE');
let re_bad = cc.compile_regex('[unclosed', 'node_sets[0].include_regex');
check(type(re_bad) == 'object' && re_bad.ok === false && re_bad.code == common.ERR_VALIDATE_FAILED,
	'compile_regex returns E_VALIDATE_FAILED on invalid POSIX ERE');

let bad_schema = cc.normalize_composer({ schema_version: 2 });
check(bad_schema.ok === false && bad_schema.code == common.ERR_VALIDATE_FAILED, 'rejects unsupported schema_version');

let bad_ov_type = cc.normalize_composer({ override: [] });
check(bad_ov_type.ok === false && bad_ov_type.code == common.ERR_VALIDATE_FAILED, 'rejects non-object override');

let bad_nov = cc.normalize_composer({
	node_sets: [ { id: 'ns_1', enabled: true, name: 'A', profile_id: 'sub_a', node_override: 'str' } ]
});
check(bad_nov.ok === false && bad_nov.code == common.ERR_VALIDATE_FAILED, 'rejects non-object node_override');

let bad_ns_re = cc.normalize_composer({
	node_sets: [ { id: 'ns_1', enabled: true, name: 'A', profile_id: 'sub_a', exclude_regex: '(broken' } ]
});
check(bad_ns_re.ok === false && bad_ns_re.code == common.ERR_VALIDATE_FAILED, 'rejects invalid regex in node_set');

let bad_ns_dup = cc.normalize_composer({
	node_sets: [
		{ id: 'ns_dup', enabled: true, name: 'A', profile_id: 'sub_a' },
		{ id: 'ns_dup', enabled: true, name: 'B', profile_id: 'sub_a' }
	]
});
check(bad_ns_dup.ok === false && bad_ns_dup.code == common.ERR_VALIDATE_FAILED, 'rejects duplicate node_sets id');

let bad_ns_star = cc.normalize_composer({
	node_sets: [ { id: '*', enabled: true, name: 'Star', profile_id: 'sub_a' } ]
});
check(bad_ns_star.ok === false && bad_ns_star.code == common.ERR_VALIDATE_FAILED, 'rejects reserved "*" as node_sets id');

let bad_ns_missing_name = cc.normalize_composer({
	node_sets: [ { id: 'ns_1', enabled: true, name: '', profile_id: 'sub_a' } ]
});
check(bad_ns_missing_name.ok === false && bad_ns_missing_name.code == common.ERR_VALIDATE_FAILED, 'rejects enabled node_set missing name');

let bad_ns_comma = cc.normalize_composer({
	node_sets: [ { id: 'ns,bad', enabled: true, name: 'Bad', profile_id: 'sub_a' } ]
});
check(bad_ns_comma.ok === false && bad_ns_comma.code == common.ERR_VALIDATE_FAILED,
	'rejects comma/whitespace in node_sets id');

let bad_grp_dup = cc.normalize_composer({
	outbound_groups: [
		{ id: 'grp_same', enabled: true, type: 'selector', tag: 'G1' },
		{ id: 'grp_same', enabled: true, type: 'urltest', tag: 'G2' }
	]
});
check(bad_grp_dup.ok === false && bad_grp_dup.code == common.ERR_VALIDATE_FAILED,
	'rejects duplicate outbound_groups id');

let disabled_ns = cc.normalize_composer({
	node_sets: [ { id: 'ns_off', enabled: false, name: '', profile_id: '' } ]
});
check(disabled_ns.ok === true, 'allows disabled node_set without name/profile_id');

let star_norm = cc.normalize_composer({
	outbound_groups: [
		{ enabled: true, type: 'selector', tag: 'Proxy', node_sets: [ 'ns_1', '*', 'ns_2' ] }
	]
});
check(star_norm.ok === true && length(star_norm.composer.outbound_groups[0].node_sets) == 1 &&
	star_norm.composer.outbound_groups[0].node_sets[0] == '*',
	'normalize_composer collapses outbound_group node_sets containing "*" to ["*"]');

let bad_inb_missing = cc.normalize_composer({
	inbounds: [ { enabled: true, type: 'mixed', tag: '' } ]
});
check(bad_inb_missing.ok === false && bad_inb_missing.code == common.ERR_VALIDATE_FAILED, 'rejects enabled inbound missing tag');

let disabled_inb = cc.normalize_composer({
	inbounds: [ { enabled: false, type: '', tag: '' } ]
});
check(disabled_inb.ok === true, 'allows disabled item without type/tag');

let cfg_style_norm = cc.normalize_composer({
	dns: {
		servers: [ { enabled: true, config: { type: 'udp', tag: 'd1', server: '1.1.1.1' } } ],
		rules: [ { enabled: true, config: { domain_suffix: [ 'example.com' ], action: 'route', server: 'd1' } } ]
	},
	route: {
		rules: [ { enabled: true, config: { ip_is_private: true, action: 'route', outbound: 'direct' } } ]
	}
});
check(cfg_style_norm.ok === true &&
	cfg_style_norm.composer.dns.servers[0].type == 'udp' &&
	cfg_style_norm.composer.dns.servers[0].tag == 'd1' &&
	cfg_style_norm.composer.dns.rules[0].action == 'route' &&
	cfg_style_norm.composer.dns.rules[0].server == 'd1' &&
	cfg_style_norm.composer.route.rules[0].action == 'route' &&
	cfg_style_norm.composer.route.rules[0].outbound == 'direct',
	'normalize_composer supports rules without tag and config-nested type/tag/action/server/outbound');

let legacy_fb_norm = cc.normalize_composer({
	outbound_groups: [
		{ enabled: true, type: 'selector', tag: '🚀 Proxy', fallback_outbound: '🎯 Direct' }
	],
	outbounds: [
		{ enabled: true, type: 'direct', tag: '🎯 Direct' }
	]
});
check(legacy_fb_norm.ok === true &&
	!exists(legacy_fb_norm.composer.outbound_groups[0], 'fallback_outbound'),
	'normalize_composer drops legacy fallback_outbound field from outbound_groups');

// 4. read_composer & save_composer (0600, skip write when content unchanged)
check(cc.read_composer(composer_file) == null, 'read_composer returns null when missing');
let sv1 = cc.save_composer(preset_comp, composer_file);
let st_c1 = fs.stat(composer_file);
check(sv1.ok === true && sv1.changed === true && !exists(sv1, 'sha256') && st_c1 != null && (st_c1.mode & 0777) == 0600,
	'save_composer writes composer file atomically with 0600 permissions');
let sv2 = cc.save_composer(preset_comp, composer_file);
let st_c2 = fs.stat(composer_file);
check(sv2.ok === true && sv2.changed === false && !exists(sv2, 'sha256') && st_c2.inode == st_c1.inode,
	'save_composer skips disk write when content is unchanged');
let read_back = cc.read_composer(composer_file);
check(type(read_back) == 'object' && length(read_back.outbound_groups) == 2,
	'read_composer returns normalized composer object');

// 5. extract_source_nodes: array/object, exclude_types, regex, strip_fields, node_override, tag_prefix, detour remap, deduplication
let sub_a_doc = {
	outbounds: [
		{ type: 'selector', tag: 'Auto', outbounds: [ 'HK-01' ] },
		{ type: 'direct', tag: 'direct' },
		{ type: 'shadowsocks', tag: 'HK-01', server: '198.51.100.10', server_port: 8388, method: 'aes-128-gcm', password: 'p1', domain_resolver: 'dns-old', routing_mark: 123 },
		{ type: 'vless', tag: 'Relay-US', server: '198.51.100.11', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111', detour: 'HK-01' },
		{ type: 'trojan', tag: 'Expired-01', server: '198.51.100.12', server_port: 443, password: 'p2' }
	]
};
let sub_b_doc = [
	{ type: 'shadowsocks', tag: 'HK-01', server: '198.51.100.20', server_port: 8388, method: 'aes-128-gcm', password: 'p3' },
	{ type: 'anytls', tag: 'JP-01', server: '198.51.100.21', server_port: 443, password: 'p4', tls: { enabled: true, server_name: 'jp.example.com' } }
];

let shared_tags = { Proxy: true, direct: true };
let ext_a = cc.extract_source_nodes(sub_a_doc, {
	tag_prefix: '[A] ',
	include_regex: 'HK|Relay|Expired',
	exclude_regex: 'Expired',
	node_override: { udp_fragment: true, routing_mark: null }
}, shared_tags);
check(ext_a.ok === true && length(ext_a.nodes) == 2 && ext_a.total_raw == 5 && ext_a.filtered_out == 3,
	'extract_source_nodes filters exclude_types and include/exclude regex against original_tag');
check(ext_a.nodes[0].tag == '[A] HK-01' && !exists(ext_a.nodes[0], 'domain_resolver') &&
	!exists(ext_a.nodes[0], 'routing_mark') && ext_a.nodes[0].udp_fragment === true,
	'extract_source_nodes strips DEFAULT_STRIP_FIELDS and applies node_override');
check(ext_a.nodes[1].tag == '[A] Relay-US' && ext_a.nodes[1].detour == '[A] HK-01',
	'extract_source_nodes remaps intra-source chained detour to final tag');

let ext_b = cc.extract_source_nodes(sub_b_doc, { tag_prefix: '[A] ' }, shared_tags);
check(ext_b.ok === true && length(ext_b.nodes) == 2 &&
	ext_b.nodes[0].tag == '[A] HK-01 #2' && ext_b.nodes[1].type == 'anytls' &&
	length(ext_b.warnings) == 1,
	'extract_source_nodes deduplicates colliding tags across sources with warning and keeps unknown protocol types');

let ext_bad = cc.extract_source_nodes({ not_outbounds: [] }, {}, {});
check(ext_bad.ok === false && ext_bad.code == common.ERR_VALIDATE_FAILED,
	'extract_source_nodes rejects invalid source document structure');

// 6. Full Stage A compose + Stage B build_config + real sing-box 1.14.4 check
check(common.write_json_atomic(profiles_dir + '/sub_a.json', sub_a_doc, 0644), 'write sub_a.json');
check(common.write_json_atomic(profiles_dir + '/sub_b.json', sub_b_doc, 0644), 'write sub_b.json');

let blank_preset = cc.create_empty_composer();
check(blank_preset.outbound_groups[0].tag == '🚀 Proxy' &&
	blank_preset.outbound_groups[0].outbounds[0] == '🎯 Direct' &&
	!exists(blank_preset.outbound_groups[0], 'fallback_outbound') &&
	blank_preset.outbounds[0].tag == '🎯 Direct' &&
	blank_preset.route.final == '🚀 Proxy' &&
	length(blank_preset.dns.servers) == 1 &&
	blank_preset.dns.servers[0].type == 'local' &&
	blank_preset.dns.servers[0].tag == 'dns-direct' &&
	blank_preset.dns.final == 'dns-direct' &&
	blank_preset.route.default_domain_resolver == 'dns-direct',
	'create_empty_composer uses emoji Proxy/Direct tags and type=local dns-direct');

let custom_comp = cc.create_standard_preset();
check(length(custom_comp.outbound_groups) == 2 &&
	custom_comp.outbound_groups[0].tag == '🚀 Proxy' &&
	custom_comp.outbound_groups[0].outbounds[0] == '⚡ Auto' &&
	custom_comp.outbound_groups[0].outbounds[1] == '🎯 Direct' &&
	!exists(custom_comp.outbound_groups[0], 'fallback_outbound') &&
	!exists(custom_comp.outbound_groups[0].config || {}, 'default') &&
	custom_comp.outbound_groups[0].config?.interrupt_exist_connections === true &&
	custom_comp.outbound_groups[1].tag == '⚡ Auto' &&
	!exists(custom_comp.outbound_groups[1], 'fallback_outbound') &&
	custom_comp.outbound_groups[1].config?.tolerance == 100 &&
	custom_comp.outbound_groups[1].config?.interrupt_exist_connections === true &&
	custom_comp.outbounds[0].tag == '🎯 Direct' &&
	custom_comp.dns.extra?.reverse_mapping === true &&
	length(custom_comp.dns.servers) == 2 &&
	custom_comp.dns.servers[0].type == 'local' && custom_comp.dns.servers[0].tag == 'dns-direct' &&
	custom_comp.dns.servers[1].type == 'https' && custom_comp.dns.servers[1].tag == 'dns-proxy' &&
	custom_comp.dns.servers[1].config?.server == '8.8.8.8' &&
	custom_comp.dns.servers[1].config?.detour == '🚀 Proxy' &&
	length(custom_comp.dns.rules) == 3 &&
	custom_comp.dns.rules[0].action == 'route' && custom_comp.dns.rules[0].server == 'dns-direct' &&
	join(',', custom_comp.dns.rules[0].config?.rule_set || []) == 'geosite-private' &&
	custom_comp.dns.rules[1].action == 'route' && custom_comp.dns.rules[1].server == 'dns-direct' &&
	join(',', custom_comp.dns.rules[1].config?.rule_set || []) == 'geosite-cn' &&
	custom_comp.dns.rules[2].action == 'predefined' && custom_comp.dns.rules[2].server == '' &&
	join(',', custom_comp.dns.rules[2].config?.query_type || []) == 'AAAA,HTTPS,SVCB' &&
	custom_comp.dns.rules[2].config?.rcode == 'NOERROR' &&
	length(custom_comp.rule_sets) == 3 &&
	custom_comp.rule_sets[0].tag == 'geosite-private' &&
	custom_comp.rule_sets[0].config?.http_client?.detour == '🚀 Proxy' &&
	custom_comp.rule_sets[1].tag == 'geosite-cn' &&
	custom_comp.rule_sets[1].config?.url == 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs' &&
	custom_comp.rule_sets[1].config?.http_client?.detour == '🚀 Proxy' &&
	custom_comp.rule_sets[2].tag == 'geoip-cn' &&
	custom_comp.rule_sets[2].config?.http_client?.detour == '🚀 Proxy' &&
	custom_comp.route.final == '🚀 Proxy' &&
	custom_comp.route.default_domain_resolver == 'dns-direct' &&
	length(custom_comp.route.rules) == 6 &&
	custom_comp.route.rules[0].action == 'sniff' &&
	custom_comp.route.rules[1].action == 'hijack-dns' &&
	custom_comp.route.rules[1].config?.protocol == 'dns' &&
	custom_comp.route.rules[2].outbound == '🎯 Direct' &&
	custom_comp.route.rules[2].config?.ip_is_private === true &&
	custom_comp.route.rules[3].outbound == '🎯 Direct' &&
	join(',', custom_comp.route.rules[3].config?.rule_set || []) == 'geosite-private' &&
	custom_comp.route.rules[4].outbound == '🎯 Direct' &&
	join(',', custom_comp.route.rules[4].config?.rule_set || []) == 'geosite-cn,geoip-cn' &&
	custom_comp.route.rules[5].action == 'reject' &&
	custom_comp.route.rules[5].config?.protocol == 'quic' &&
	!exists(custom_comp.override?.experimental?.cache_file || {}, 'store_fakeip'),
	'create_standard_preset defines Proxy/Auto with interrupt_exist_connections, 2 DNS servers, geosite-private/geosite-cn/geoip-cn, IPv4-only proxy DNS, and QUIC-only reject');
custom_comp.node_sets = [
	{ id: 'ns_a_all', enabled: true, name: 'Sub A All', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: '', exclude_regex: 'Expired' },
	{ id: 'ns_a_hk', enabled: true, name: 'Sub A HK', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: 'HK', exclude_regex: 'Expired' },
	{ id: 'ns_b_all', enabled: true, name: 'Sub B All', profile_id: 'sub_b', tag_prefix: '[B] ', include_regex: '', exclude_regex: '' },
	{ id: 'ns_missing', enabled: true, name: 'Missing Sub', profile_id: 'missing_sub', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
custom_comp.outbound_groups = [
	{
		id: 'grp_proxy',
		enabled: true,
		type: 'selector',
		tag: '🚀 Proxy',
		remark: '',
		outbounds: [ '⚡ Auto', 'HK-Only', '🎯 Direct' ],
		node_sets: [ '*' ],
		config: { default: 'NonExistentDefault' }
	},
	{
		id: 'grp_hk',
		enabled: true,
		type: 'urltest',
		tag: 'HK-Only',
		remark: '',
		outbounds: [],
		node_sets: [ 'ns_a_hk' ],
		config: {}
	},
	{
		id: 'grp_auto',
		enabled: true,
		type: 'urltest',
		tag: '⚡ Auto',
		remark: '',
		outbounds: [],
		node_sets: [ '*' ],
		config: { url: 'https://www.gstatic.com/generate_204', interval: '5m', tolerance: 50 }
	}
];
custom_comp.rule_sets = [
	{
		id: 'rs_inline',
		type: 'inline',
		tag: 'inline-cn',
		format: 'source',
		remark: '',
		config: { rules: [ { domain_suffix: [ '.cn' ] } ] }
	}
];
custom_comp.dns.rules = [
	{ id: 'dr_cn', enabled: true, remark: '', action: 'route', server: 'dns-direct', config: { rule_set: [ 'inline-cn' ] } }
];
custom_comp.route.rules = [
	{ id: 'rr_priv', enabled: true, remark: '', action: 'route', outbound: '🎯 Direct', config: { ip_is_private: true } },
	{ id: 'rr_cn', enabled: true, remark: '', action: 'route', outbound: '🎯 Direct', config: { rule_set: [ 'inline-cn' ] } }
];
custom_comp.override = {
	services: [
		{ type: 'api', tag: 'api', listen: '::', listen_port: 9091, dashboard: true }
	],
	experimental: {
		cache_file: { enabled: true },
		clash_api: null
	}
};

check(cc.save_composer(custom_comp, composer_file).ok === true, 'save custom_comp');
let uci_comp = make_composer_uci('main_comp');

let full_build = cb.build_config({
	uci: uci_comp,
	composers_dir: composers_dir,
	profiles_dir: profiles_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true,
	wan_dns_servers: [ '223.5.5.5' ],
	skip_ubus: true,
	skip_network_uci: true
});
check(full_build.ok === true && full_build.context.active_kind == 'composer' &&
	full_build.config.dns.servers[0].type == 'udp' &&
	full_build.config.dns.servers[0].server == '223.5.5.5' &&
	length(full_build.config.route.rules) == 2 &&
	full_build.config.route.rules[0].ip_is_private === true,
	'active_profile pointing to composer section compiles, resolves local DNS, preserves user route.rules untouched, and passes real sing-box 1.14 check');
let outb_list = full_build.composed_config.outbounds;
check(outb_list[0].tag == '🚀 Proxy' && !exists(outb_list[0], 'default') &&
	outb_list[1].tag == 'HK-Only' && length(outb_list[1].outbounds) == 1 && outb_list[1].outbounds[0] == '[A] HK-01' &&
	outb_list[2].tag == '⚡ Auto' && length(outb_list[2].outbounds) == 4 &&
	outb_list[3].tag == '🎯 Direct' && outb_list[4].tag == '[A] HK-01' && outb_list[6].tag == '[B] HK-01' &&
	length(outb_list) == 8,
	'outbounds ordered [groups, manual, deduplicated node sets], overlapping same-sub split reuses [A] HK-01 without #2 cloning, and invalid selector.default pruned');
check(!exists(full_build.composed_config.route.rule_set[0], 'format') &&
	!exists(full_build.composed_config.route.rule_set[0], 'enabled'),
	'inline rule_set omits format and enabled fields');
let rs_dup_comp = cc.create_empty_composer();
rs_dup_comp.rule_sets = [
	{ id: 'rs_1', type: 'inline', tag: 'dup-rs', config: { rules: [] } },
	{ id: 'rs_2', type: 'inline', tag: 'dup-rs', config: { rules: [] } }
];
let rs_dup_res = cc.normalize_composer(rs_dup_comp);
check(!rs_dup_res.ok && index(rs_dup_res.error, 'duplicate rule_sets tag') >= 0,
	'normalize_composer rejects duplicate rule_sets tag');
let rs_notype_comp = cc.create_empty_composer();
rs_notype_comp.rule_sets = [
	{ id: 'rs_1', type: '', tag: 'no-type', config: {} }
];
let rs_notype_res = cc.normalize_composer(rs_notype_comp);
check(!rs_notype_res.ok && rs_notype_res.error == 'composer.rule_sets[0].type is required',
	'normalize_composer requires rule_sets type unconditionally');
let rs_preset_norm = cc.normalize_composer(cc.create_standard_preset());
check(rs_preset_norm.ok && !exists(rs_preset_norm.composer.rule_sets[0], 'enabled'),
	'normalized rule_sets entry omits enabled field');
let rs_imp = cc.import_from_singbox({
	route: {
		rule_set: [
			{ tag: 'broken-rs' },
			{ type: 'inline', tag: 'ok-rs', rules: [] }
		]
	}
});
check(rs_imp.ok && length(rs_imp.composer.rule_sets) == 1 &&
	rs_imp.composer.rule_sets[0].tag == 'ok-rs' &&
	!exists(rs_imp.composer.rule_sets[0], 'enabled'),
	'import_from_singbox skips rule_set missing type and omits enabled');
check(length(filter(full_build.context.warnings, (w) => index(w.message, 'NonExistentDefault') >= 0)) == 1 &&
	length(filter(full_build.context.warnings, (w) => index(w.message, 'missing UCI profile section') >= 0)) == 1,
	'compose emits warnings for pruned selector default and missing UCI profile section');

// Multi-composer helpers: list_composers, resolve_composer_path, find_composers_using_profile
let resolved_mc = cc.resolve_composer_path(uci_comp, 'main_comp', composers_dir);
check(resolved_mc.ok === true && resolved_mc.path == composer_file && resolved_mc.name == 'Main Composer',
	'resolve_composer_path resolves composer section cleanly');
let clist = cc.list_composers(uci_comp, { composers_dir: composers_dir, profiles_dir: profiles_dir });
check(clist.ok === true && clist.active_profile == 'main_comp' && length(clist.composers) == 1 &&
	clist.composers[0].id == 'main_comp' && clist.composers[0].active === true &&
	clist.composers[0].summary?.extracted_nodes == 4,
	'list_composers lists composers with active flag and summary');
let refs_a = cc.find_composers_using_profile(uci_comp, 'sub_a', { composers_dir: composers_dir });
check(length(refs_a) == 1 && refs_a[0].id == 'main_comp' && refs_a[0].name == 'Main Composer',
	'find_composers_using_profile finds enabled source references');

// Empty enabled group fails immediately with clear error
let empty_grp_comp = cc.deep_clone(custom_comp);
push(empty_grp_comp.node_sets, {
	id: 'ns_nomatch', enabled: true, name: 'No Match', profile_id: 'sub_a', tag_prefix: '', include_regex: '^NO_SUCH_NODE$', exclude_regex: ''
});
empty_grp_comp.outbound_groups[1].node_sets = [ 'ns_nomatch' ];
let empty_grp_res = cc.compose(uci_comp, { composer: empty_grp_comp, profiles_dir: profiles_dir });
check(empty_grp_res.ok === false && empty_grp_res.code == common.ERR_VALIDATE_FAILED &&
	index(empty_grp_res.error || '', 'HK-Only') >= 0 && index(empty_grp_res.error || '', '0 members') >= 0,
	'compose rejects empty enabled group with clear E_VALIDATE_FAILED error');

// Missing composer file returns ERR_NOT_FOUND
let missing_comp_res = cc.compose(uci_comp, { composer_file: work_dir + '/nonexistent.json' });
check(missing_comp_res.ok === false && missing_comp_res.code == common.ERR_NOT_FOUND,
	'compose returns ERR_NOT_FOUND when composer file is missing');

// 7. query_nodes & summarize_composer & import_from_singbox
let q_all = cc.query_nodes(uci_comp, { composer_file: composer_file, profiles_dir: profiles_dir });
check(q_all.ok === true && length(q_all.nodes) == 4 &&
	q_all.per_set_counts.ns_a_all == 2 && q_all.per_set_counts.ns_a_hk == 1 && q_all.per_set_counts.ns_b_all == 2 &&
	q_all.per_group_counts?.grp_proxy?.explicit == 3 && q_all.per_group_counts?.grp_proxy?.nodes == 4 &&
	q_all.per_group_counts?.grp_proxy?.total == 7 &&
	q_all.per_group_counts?.grp_hk?.explicit == 0 && q_all.per_group_counts?.grp_hk?.nodes == 1 &&
	q_all.per_group_counts?.grp_auto?.explicit == 0 && q_all.per_group_counts?.grp_auto?.nodes == 4,
	'query_nodes returns deduplicated extracted nodes, per_set_counts, and per_group_counts across overlapping node sets');
let q_one = cc.query_nodes(uci_comp, {
	composer_file: composer_file,
	profiles_dir: profiles_dir,
	node_set_ids: 'ns_a_hk'
});
check(q_one.ok === true && length(q_one.nodes) == 1 && q_one.nodes[0].tag == '[A] HK-01' && q_one.nodes[0].node_set_id == 'ns_a_hk',
	'query_nodes filters by single node_set_ids');
let q_multi = cc.query_nodes(uci_comp, {
	composer_file: composer_file,
	profiles_dir: profiles_dir,
	node_set_ids: [ 'ns_a_hk', 'ns_b_all' ]
});
check(q_multi.ok === true && length(q_multi.nodes) == 3 &&
	q_multi.nodes[0].tag == '[A] HK-01' && q_multi.nodes[1].tag == '[B] HK-01' && q_multi.nodes[2].tag == '[B] JP-01',
	'query_nodes combines and deduplicates multiple node_set_ids');
let q_missing = cc.query_nodes(uci_comp, { composer_file: composer_file, node_set_ids: 'nope' });
check(q_missing.ok === false && q_missing.code == common.ERR_NOT_FOUND, 'query_nodes rejects unknown node_set_id');

let sum_uninit = cc.summarize_composer(uci_comp, { composer_file: work_dir + '/nonexistent.json' });
check(sum_uninit.initialized === false && sum_uninit.groups == 0 && sum_uninit.extracted_nodes == 0,
	'summarize_composer returns initialized=false with zero counts when uninitialized');
let sum_init = cc.summarize_composer(uci_comp, { composer_file: composer_file, profiles_dir: profiles_dir });
check(sum_init.initialized === true && sum_init.node_sets == 4 && sum_init.extracted_nodes == 4 &&
	sum_init.groups == 3 && sum_init.manual_outbounds == 1 && sum_init.rule_sets == 1,
	'summarize_composer returns accurate summary counts');

let imp_res = cc.import_from_singbox(full_build.config);
check(imp_res.ok === true &&
	length(imp_res.composer.inbounds) == 1 &&
	length(imp_res.composer.outbound_groups) == 3 &&
	length(imp_res.composer.outbound_groups[0].standalone_proxies) == 0 &&
	!exists(imp_res.composer.outbound_groups[0], 'fallback_outbound') &&
	length(imp_res.composer.outbounds) == 5 &&
	!exists(imp_res.composer.override, 'log') &&
	length(imp_res.composer.override.services || []) == 1 &&
	length(filter(imp_res.warnings, (w) => index(w.message, 'nimbus-redirect-in') >= 0)) >= 1,
	'import_from_singbox excludes auto-injected inbounds and log, splits groups/outbounds, and preserves override');

// 8. profile_updater with active composer (array & object, unused vs enabled source, bad protocol rejection)
let pu_conf_dir = work_dir + '/pu_conf';
let pu_prof_dir = work_dir + '/pu_profs';
let pu_composers_dir = work_dir + '/pu_composers';
let pu_state = work_dir + '/pu_state.json';
let pu_comp_file = pu_composers_dir + '/pu_comp.json';
common.ensure_dir(pu_conf_dir, 0755);
common.ensure_dir(pu_prof_dir, 0755);
common.ensure_dir(pu_composers_dir, 0755);
common.atomic_write(pu_conf_dir + '/nimbus',
	"config main 'global'\n" +
	"\toption enabled '1'\n" +
	"\toption active_profile 'pu_comp'\n\n" +
	"config proxy 'proxy'\n" +
	"\toption redirect_port '7891'\n" +
	"\toption tproxy_port '7892'\n" +
	"\toption outbound_mark '0xff'\n" +
	"\toption proxy_mark '0x1'\n\n" +
	"config composer 'pu_comp'\n" +
	"\toption name 'PU Composer'\n" +
	"\toption filename 'pu_comp.json'\n\n" +
	"config profile 'sub_used'\n" +
	"\toption name 'Used Sub'\n" +
	"\toption type 'subscription'\n" +
	"\toption as_config '0'\n" +
	"\toption filename 'sub_used.json'\n" +
	"\toption url 'https://example.com/used.json'\n\n" +
	"config profile 'sub_unused'\n" +
	"\toption name 'Unused Sub'\n" +
	"\toption type 'subscription'\n" +
	"\toption as_config '0'\n" +
	"\toption filename 'sub_unused.json'\n" +
	"\toption url 'https://example.com/unused.json'\n",
	0644);
state_store.write({ state: 'running', warnings: [], last_error: null }, pu_state);

let pu_comp = cc.create_standard_preset();
pu_comp.node_sets = [
	{ id: 'ns_used', enabled: true, name: 'Used Nodes', profile_id: 'sub_used', tag_prefix: '[U] ', include_regex: '', exclude_regex: '' },
	{ id: 'ns_unused', enabled: false, name: 'Unused Nodes', profile_id: 'sub_unused', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
pu_comp.rule_sets = [];
pu_comp.dns.rules = [ { id: 'dr_f', enabled: true, remark: '', action: 'route', server: 'dns-direct', config: { domain_suffix: [ '.cn' ] } } ];
pu_comp.route.rules = [ { id: 'rr_p', enabled: true, remark: '', action: 'route', outbound: '🎯 Direct', config: { ip_is_private: true } } ];
check(cc.save_composer(pu_comp, pu_comp_file).ok === true, 'save pu_comp.json');

let pu_reloads = 0;
let pu_opts = {
	uci_confdir: pu_conf_dir,
	profiles_dir: pu_prof_dir,
	composers_dir: pu_composers_dir,
	state_file: pu_state,
	bin_path: singbox_bin,
	check_dir: check_dir,
	on_reload: () => {
		pu_reloads++;
		return true;
	}
};

// Valid bare array for enabled source -> passes sing-box check, saves, reloads!
let valid_arr_json = sprintf('%.2J\n', sub_b_doc);
let pu_res_used = pu.update_profiles('sub_used', {
	...pu_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], valid_arr_json, 0600);
		return 0;
	}
});
check(pu_res_used.ok === true && pu_res_used.reloaded === true && pu_reloads == 1 &&
	fs.readfile(pu_prof_dir + '/sub_used.json') == valid_arr_json,
	'composer mode profile_updater accepts bare outbound array, passes sing-box check, and reloads running service');

// Broken protocol for enabled source -> rejected without touching existing file!
let pu_res_bad = pu.update_profiles('sub_used', {
	...pu_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '[{"type":"no_such_proto","tag":"bad"}]', 0600);
		return 0;
	}
});
check(pu_res_bad.ok === false && pu_res_bad.reloaded === false &&
	fs.readfile(pu_prof_dir + '/sub_used.json') == valid_arr_json,
	'composer mode profile_updater rejects invalid outbound protocol via sing-box check without overwriting');

// Unused source saves valid array without triggering reload, and rejects empty array
let pu_res_unused_empty = pu.update_profiles('sub_unused', {
	...pu_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '[]', 0600);
		return 0;
	}
});
check(pu_res_unused_empty.ok === false, 'composer mode profile_updater rejects empty array []');

let pu_res_unused_ok = pu.update_profiles('sub_unused', {
	...pu_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], valid_arr_json, 0600);
		return 0;
	}
});
check(pu_res_unused_ok.ok === true && pu_res_unused_ok.reloaded === false && pu_reloads == 1,
	'composer mode profile_updater saves unused subscription without reloading running service');

// 9. supervisor.uc --prepare-start & --prepare-reload in composer mode
let sup_run = work_dir + '/sup_run';
let sup_state = sup_run + '/state.json';
let sup_cfg = sup_run + '/config.json';
let sup_rules = sup_run + '/rules.nft';
let sup_pid = sup_run + '/sing-box.pid';
let sup_group = sup_run + '/group_empty';
let sup_resolv = sup_run + '/resolv.conf.auto';
common.ensure_dir(sup_run, 0755);
common.atomic_write(sup_group, 'root:x:0:\n', 0644);
common.atomic_write(sup_resolv, '# Interface wan\nnameserver 223.5.5.5\n', 0644);
common.write_json_atomic(pu_prof_dir + '/sub_used.json', sub_b_doc, 0644);
common.atomic_write(sup_pid, (fs.readlink('/proc/self') || '1') + '\n', 0644);

uloop.init();
let sup_script = repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc';
let nimbus_lib = repo_root + '/nimbus/files/usr/share/nimbus';
let run_sup = (arg) => {
	let code_out = null;
	uloop.process(
		'/usr/bin/ucode',
		[ '-S', '-L', nimbus_lib, sup_script, arg ],
		{
			PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
			NIMBUS_UCI_CONFDIR: pu_conf_dir,
			NIMBUS_UCI_SAVEDIR: work_dir + '/pu_save',
			NIMBUS_BIN_PATH: singbox_bin,
			NIMBUS_COMPOSERS_DIR: pu_composers_dir,
			NIMBUS_PROFILES_DIR: pu_prof_dir,
			NIMBUS_WORK_DIR: sup_run,
			NIMBUS_CONFIG_FILE: sup_cfg,
			NIMBUS_STATE_FILE: sup_state,
			NIMBUS_PID_FILE: sup_pid,
			NIMBUS_LOCK_FILE: sup_run + '/nimbus.lock',
			NIMBUS_RULES_FILE: sup_rules,
			NIMBUS_LOG_FILE: sup_run + '/nimbus.log',
			NIMBUS_DNS_BACKUP_FILE: sup_run + '/dns_backup.json',
			NIMBUS_LOCAL_LISTS_DIR: sup_run + '/lists_local',
			NIMBUS_CACHE_LISTS_DIR: sup_run + '/lists_cache',
			NIMBUS_GROUP_FILE: sup_group,
			NIMBUS_RESOLV_AUTO_PATH: sup_resolv,
			NIMBUS_CHECK_DIR: check_dir,
			NIMBUS_NFT_CHECK_ONLY: '1',
			NIMBUS_SKIP_ROUTES: '1'
		},
		(c) => { code_out = c; uloop.end(); }
	);
	uloop.run();
	return code_out;
};

check(run_sup('--prepare-start') == 0, 'supervisor --prepare-start succeeds for active composer');
let st_sup = state_store.read(sup_state);
check(st_sup.state == 'running' && st_sup.active_kind == 'composer' &&
	st_sup.active_name == 'PU Composer' &&
	st_sup.composer?.initialized === true && st_sup.composer?.node_sets == 1 &&
	st_sup.composer?.extracted_nodes == 2,
	'supervisor writes active_kind=composer, active_name, and composer summary into state.json');
check(run_sup('--prepare-reload') == 10,
	'supervisor --prepare-reload returns 10 when composed runtime config is unchanged');

// 10. Direct fixture subscription extraction (sub_nodes_a.json & sub_nodes_b.json), info-node filtering, detour remap, deduplication, and services override (api + hysteria-realm)
let fix_doc_a = common.read_json(fixtures_dir + '/sub_nodes_a.json');
let fix_doc_b = common.read_json(fixtures_dir + '/sub_nodes_b.json');
check(type(fix_doc_a) == 'object' && type(fix_doc_a.outbounds) == 'array', 'load sub_nodes_a.json object fixture');
check(type(fix_doc_b) == 'array' && length(fix_doc_b) == 2, 'load sub_nodes_b.json bare array fixture');

let fix_tags = { Proxy: true, Auto: true, direct: true };
let fix_ext_a = cc.extract_source_nodes(fix_doc_a, {
	tag_prefix: '[A] ',
	exclude_regex: '剩余流量'
}, fix_tags);
check(fix_ext_a.ok === true && fix_ext_a.total_raw == 8 && fix_ext_a.filtered_out == 5 &&
	length(fix_ext_a.nodes) == 3,
	'sub_nodes_a extracts 3 proxy nodes and filters built-in groups/types plus info node');
check(fix_ext_a.nodes[0].tag == '[A] HK-01' && fix_ext_a.nodes[0].type == 'vless' &&
	!exists(fix_ext_a.nodes[0], 'domain_resolver') && !exists(fix_ext_a.nodes[0], 'routing_mark'),
	'sub_nodes_a strips dangling domain_resolver and routing_mark from HK-01');
check(fix_ext_a.nodes[1].tag == '[A] JP-01' && fix_ext_a.nodes[1].type == 'hysteria2' &&
	fix_ext_a.nodes[2].tag == '[A] US-Relay' && fix_ext_a.nodes[2].type == 'trojan' &&
	fix_ext_a.nodes[2].detour == '[A] HK-01',
	'sub_nodes_a preserves hysteria2 JP-01 and remaps US-Relay detour to [A] HK-01');
check(length(filter(fix_ext_a.nodes, (n) => index(n.tag, '剩余流量') >= 0)) == 0,
	'sub_nodes_a excludes info node matching 剩余流量');

let fix_ext_b = cc.extract_source_nodes(fix_doc_b, { tag_prefix: '[A] ' }, fix_tags);
check(fix_ext_b.ok === true && length(fix_ext_b.nodes) == 2 &&
	fix_ext_b.nodes[0].tag == '[A] HK-01 #2' && fix_ext_b.nodes[0].type == 'shadowsocks' &&
	fix_ext_b.nodes[1].tag == '[A] SG-01' && fix_ext_b.nodes[1].type == 'anytls' &&
	length(fix_ext_b.warnings) == 1,
	'sub_nodes_b deduplicates colliding HK-01 to [A] HK-01 #2 with warning and keeps anytls SG-01');

let fix_uci = make_composer_uci('main_comp');
delete fix_uci.sub_a;
delete fix_uci.sub_b;
fix_uci.sub_nodes_a = {
	'.type': 'profile',
	'.name': 'sub_nodes_a',
	'.index': 0,
	name: 'Fixture Sub A',
	type: 'subscription',
	filename: 'sub_nodes_a.json',
	url: 'https://example.com/sub_nodes_a.json'
};
fix_uci.sub_nodes_b = {
	'.type': 'profile',
	'.name': 'sub_nodes_b',
	'.index': 1,
	name: 'Fixture Sub B',
	type: 'subscription',
	filename: 'sub_nodes_b.json',
	url: 'https://example.com/sub_nodes_b.json'
};

let fix_comp = cc.create_standard_preset();
fix_comp.node_sets = [
	{ id: 'ns_fix_a', enabled: true, name: 'Fixture A', profile_id: 'sub_nodes_a', tag_prefix: '[A] ', include_regex: '', exclude_regex: '剩余流量' },
	{ id: 'ns_fix_b', enabled: true, name: 'Fixture B', profile_id: 'sub_nodes_b', tag_prefix: '[A] ', include_regex: '', exclude_regex: '' }
];
fix_comp.rule_sets = [];
fix_comp.dns.rules = [
	{ id: 'dr_fix_cn', enabled: true, remark: '', action: 'route', server: 'dns-direct', config: { domain_suffix: [ '.cn' ] } }
];
fix_comp.route.rules = [
	{ id: 'rr_fix_sniff', enabled: true, remark: '', action: 'sniff', outbound: '', config: {} },
	{ id: 'rr_fix_dns', enabled: true, remark: '', action: 'hijack-dns', outbound: '', config: { protocol: 'dns' } },
	{ id: 'rr_fix_priv', enabled: true, remark: '', action: 'route', outbound: '🎯 Direct', config: { ip_is_private: true } }
];
fix_comp.override = {
	services: [
		{
			type: 'hysteria-realm',
			tag: 'hy-realm',
			listen: '127.0.0.1',
			listen_port: 9443,
			users: [
				{ name: 'node1', token: 'realm-token-01', max_realms: 4 }
			]
		},
		{
			type: 'api',
			tag: 'api',
			listen: '::',
			listen_port: 9091,
			secret: 'fix-api-secret',
			dashboard: { enabled: true }
		}
	],
	experimental: {
		cache_file: { enabled: true }
	}
};

let fix_out_path = work_dir + '/fix_out/config.json';
let fix_build = cb.build_config({
	uci: fix_uci,
	compose_from_composer: true,
	composer: fix_comp,
	profiles_dir: fixtures_dir,
	output_path: fix_out_path,
	bin_path: singbox_bin,
	check_dir: check_dir,
	wan_dns_servers: [ '223.5.5.5' ],
	skip_ubus: true,
	skip_network_uci: true
});
let st_fix_out = fs.stat(fix_out_path);
check(fix_build.ok === true && st_fix_out != null && (st_fix_out.mode & 0777) == 0600,
	'direct fixture composer build passes real sing-box 1.14.4 check and writes 0600 config.json');
check(fix_build.context.composer?.node_sets == 2 &&
	fix_build.context.composer?.extracted_nodes == 5,
	'direct fixture build loads 5 nodes across sub_nodes_a.json and sub_nodes_b.json');

let fix_outb_map = {};
for (let o in fix_build.composed_config.outbounds)
	fix_outb_map[o.tag] = o;
check(exists(fix_outb_map, '[A] HK-01') &&
	exists(fix_outb_map, '[A] JP-01') &&
	exists(fix_outb_map, '[A] US-Relay') &&
	fix_outb_map['[A] US-Relay'].detour == '[A] HK-01' &&
	exists(fix_outb_map, '[A] HK-01 #2') &&
	fix_outb_map['[A] HK-01 #2'].type == 'shadowsocks' &&
	exists(fix_outb_map, '[A] SG-01') &&
	fix_outb_map['[A] SG-01'].type == 'anytls' &&
	length(filter(fix_build.composed_config.outbounds, (o) => index(o.tag, '剩余流量') >= 0)) == 0,
	'direct fixture compose verifies detour remap, cross-source deduplication, and info-node exclusion');
check(length(filter(fix_build.context.warnings, (w) => index(w.message, '[A] HK-01 #2') >= 0)) == 1,
	'direct fixture compose emits deduplication warning for colliding HK-01');
check(length(fix_build.composed_config.services || []) == 2 &&
	fix_build.config.services[0].type == 'hysteria-realm' &&
	fix_build.config.services[1].type == 'api' &&
	fix_build.context.apis?.singbox_api?.detected === true &&
	fix_build.context.apis?.singbox_api?.port == 9091 &&
	fix_build.context.apis?.singbox_api?.has_secret === true &&
	fix_build.context.apis?.singbox_api?.dashboard_enabled === true,
	'override services preserves hysteria-realm + api and Stage B detects singbox_api');

let fix_q = cc.query_nodes(fix_uci, { composer: fix_comp, profiles_dir: fixtures_dir });
check(fix_q.ok === true && length(fix_q.nodes) == 5 &&
	fix_q.per_set_counts.ns_fix_a == 3 && fix_q.per_set_counts.ns_fix_b == 2,
	'query_nodes reads sub_nodes_a.json and sub_nodes_b.json directly from fixtures_dir');

// 11. Empty enabled group fails strictly (no fallback), while disabled empty group is ignored
let zero_grp_comp = cc.deep_clone(fix_comp);
push(zero_grp_comp.node_sets, {
	id: 'ns_zero', enabled: true, name: 'Zero Match Set', profile_id: 'sub_nodes_a', tag_prefix: '', include_regex: '^NO_MATCHING_NODE_XYZ$', exclude_regex: ''
});
push(zero_grp_comp.outbound_groups, {
	id: 'grp_zero',
	enabled: true,
	type: 'urltest',
	tag: 'Zero-Match',
	remark: 'Empty group test',
	outbounds: [],
	node_sets: [ 'ns_zero' ],
	config: {}
});
let zero_grp_build = cb.build_config({
	uci: fix_uci,
	compose_from_composer: true,
	composer: zero_grp_comp,
	profiles_dir: fixtures_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(zero_grp_build.ok === false &&
	zero_grp_build.code == common.ERR_VALIDATE_FAILED &&
	index(zero_grp_build.error || '', 'Zero-Match') >= 0 &&
	index(zero_grp_build.error || '', '0 members') >= 0,
	'empty enabled group fails build_config strictly without silent fallback');

zero_grp_comp.outbound_groups[length(zero_grp_comp.outbound_groups) - 1].enabled = false;
let zero_dis_build = cb.build_config({
	uci: fix_uci,
	compose_from_composer: true,
	composer: zero_grp_comp,
	profiles_dir: fixtures_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(zero_dis_build.ok === true &&
	length(filter(zero_dis_build.composed_config?.outbounds || [], (o) => o.tag == 'Zero-Match')) == 0,
	'disabling empty group allows compose and real sing-box check to pass');

// 12. import_from_singbox round-trip on v114_modern.json and dual_api_v115.json
let v114_raw = fs.readfile(fixtures_dir + '/v114_modern.json');
let dual_raw_obj = common.read_json(fixtures_dir + '/dual_api_v115.json');
check(type(v114_raw) == 'string' && type(dual_raw_obj) == 'object', 'load v114_modern.json and dual_api_v115.json');

let imp_v114 = cc.import_from_singbox(v114_raw);
check(imp_v114.ok === true &&
	length(imp_v114.composer.outbounds) == 1 &&
	length(imp_v114.composer.dns.servers) == 3 &&
	length(imp_v114.composer.dns.rules) == 2 &&
	length(imp_v114.composer.route.rules) == 1 &&
	imp_v114.composer.route.default_domain_resolver == 'dns-direct',
	'import_from_singbox decomposes v114_modern.json accurately');

let comp_v114 = cc.compose(fix_uci, { composer: imp_v114.composer, profiles_dir: fixtures_dir });
check(comp_v114.ok === true, 'compose succeeds on v114_modern imported draft');
let build_v114 = cb.build_config({
	uci: fix_uci,
	compose_from_composer: true,
	composer: imp_v114.composer,
	profiles_dir: fixtures_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(build_v114.ok === true &&
	build_v114.context.active_kind == 'composer' &&
	index(build_v114.context.fakeip?.ipv4 || [], '198.18.0.0/15') >= 0 &&
	index(build_v114.context.fakeip?.ipv6 || [], 'fc00::/18') >= 0,
	'v114_modern imported draft passes Stage A compose, Stage B build_config, and real sing-box 1.14.4 check');

let imp_dual = cc.import_from_singbox(dual_raw_obj);
check(imp_dual.ok === true &&
	length(imp_dual.composer.outbounds) == 1 &&
	length(imp_dual.composer.dns.servers) == 2 &&
	length(imp_dual.composer.override?.services || []) == 1 &&
	imp_dual.composer.override.services[0].type == 'api' &&
	imp_dual.composer.override?.experimental?.clash_api?.external_controller == '0.0.0.0:9090',
	'import_from_singbox decomposes dual_api_v115.json services and clash_api into override');

let comp_dual = cc.compose(fix_uci, { composer: imp_dual.composer, profiles_dir: fixtures_dir });
check(comp_dual.ok === true, 'compose succeeds on dual_api_v115 imported draft');
let build_dual = cb.build_config({
	uci: fix_uci,
	compose_from_composer: true,
	composer: imp_dual.composer,
	profiles_dir: fixtures_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(build_dual.ok === true &&
	build_dual.context.active_kind == 'composer' &&
	build_dual.context.apis?.singbox_api?.detected === true &&
	build_dual.context.apis?.singbox_api?.port == 9091 &&
	build_dual.context.apis?.singbox_api?.has_secret === true &&
	build_dual.context.apis?.singbox_api?.dashboard_enabled === true &&
	build_dual.context.apis?.clash_api?.detected === true &&
	build_dual.context.apis?.clash_api?.port == 9090 &&
	build_dual.context.apis?.clash_api?.has_secret === true &&
	build_dual.context.apis?.clash_api?.external_ui === true &&
	index(build_dual.context.fakeip?.ipv4 || [], '198.18.0.0/15') >= 0,
	'dual_api_v115 imported draft preserves dual APIs, passes Stage A compose + Stage B build_config, and passes real sing-box 1.14.4 check');

// 13. Regression: overlapping same-sub deduplication, distinct node_override rename, and query_nodes collision consistency
let coll_comp = cc.deep_clone(custom_comp);
coll_comp.node_sets = [
	{ id: 'ns_a', enabled: true, name: 'A All', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: '', exclude_regex: 'Expired' },
	{ id: 'ns_b_all', enabled: true, name: 'B All', profile_id: 'sub_b', tag_prefix: '[A] ', include_regex: '', exclude_regex: '' },
	{ id: 'ns_b_hk', enabled: true, name: 'B HK', profile_id: 'sub_b', tag_prefix: '[A] ', include_regex: 'HK', exclude_regex: '' },
	{ id: 'ns_a_ov', enabled: true, name: 'A HK Override', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: 'HK', exclude_regex: '', node_override: { udp_fragment: true } }
];
coll_comp.outbound_groups = [
	{ id: 'grp_proxy', enabled: true, type: 'selector', tag: '🚀 Proxy', outbounds: [ '🎯 Direct' ], node_sets: [ '*' ], config: {} },
	{ id: 'grp_bhk', enabled: true, type: 'urltest', tag: 'B-HK', outbounds: [], node_sets: [ 'ns_b_hk' ], config: {} },
	{ id: 'grp_aov', enabled: true, type: 'urltest', tag: 'A-OV', outbounds: [], node_sets: [ 'ns_a_ov' ], config: {} }
];
let coll_compose = cc.compose(uci_comp, { composer: coll_comp, profiles_dir: profiles_dir });
let coll_q_b = cc.query_nodes(uci_comp, {
	composer: coll_comp,
	profiles_dir: profiles_dir,
	node_set_ids: 'ns_b_hk'
});
check(coll_compose.ok === true &&
	coll_compose.summary.extracted_nodes == 5 &&
	coll_compose.config.outbounds[1].outbounds[0] == '[A] HK-01 #2' &&
	coll_compose.config.outbounds[2].outbounds[0] == '[A] HK-01 #3' &&
	coll_q_b.ok === true && length(coll_q_b.nodes) == 1 &&
	!exists(coll_q_b.per_set_counts, 'ns_a') &&
	coll_q_b.per_set_counts.ns_b_hk == 1 &&
	coll_q_b.nodes[0].tag == '[A] HK-01 #2',
	'overlapping sub_b split reuses [A] HK-01 #2 without #3 clone, while distinct node_override gets [A] HK-01 #3');

let coll_comp_dis = cc.deep_clone(coll_comp);
coll_comp_dis.node_sets[1].enabled = false;
let coll_q_disabled = cc.query_nodes(uci_comp, {
	composer: coll_comp_dis,
	profiles_dir: profiles_dir,
	node_set_ids: 'ns_b_all'
});
check(coll_q_disabled.ok === true &&
	length(coll_q_disabled.nodes) == 0 &&
	coll_q_disabled.per_set_counts.ns_b_all == 0 &&
	length(filter(coll_q_disabled.warnings, (w) => index(w.message, 'disabled') >= 0)) == 1,
	'query_nodes reports disabled warning and 0 nodes when queried node set is disabled');

// 14. Regression: import_from_singbox strips auto_tags inbound rules (including logical) & re-composes with dns.mode='none'
let uci_dns_sb = make_composer_uci('main_comp');
uci_dns_sb.dns.mode = 'dnsmasq_singbox';
let uci_dns_none = make_composer_uci('main_comp');
uci_dns_none.dns.mode = 'none';

let auto_rules_comp = cc.deep_clone(custom_comp);
auto_rules_comp.inbounds = [
	{ id: 'in_mix', enabled: true, type: 'mixed', tag: 'mixed-in', remark: '', config: { listen: '127.0.0.1', listen_port: 17890 } }
];
auto_rules_comp.route.rules = [
	{ id: 'rr_dns', enabled: true, remark: '', action: 'hijack-dns', outbound: '', config: { protocol: 'dns' } },
	{ id: 'rr_priv', enabled: true, remark: '', action: 'route', outbound: '🎯 Direct', config: { ip_is_private: true } }
];
let auto_rules_build = cb.build_config({
	uci: uci_dns_sb,
	compose_from_composer: true,
	composer: auto_rules_comp,
	profiles_dir: profiles_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(auto_rules_build.ok === true, 'build effective config with auto-injected dns & transparent inbounds');

let imp_auto = cc.import_from_singbox(auto_rules_build.config);
let imp_auto_recompose = cb.build_config({
	uci: uci_dns_none,
	compose_from_composer: true,
	composer: imp_auto.composer,
	profiles_dir: profiles_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(imp_auto.ok === true &&
	imp_auto_recompose.ok === true &&
	length(filter(imp_auto.warnings, (w) => index(w.message, 'nimbus-dns-in') >= 0)) >= 2 &&
	length(filter(imp_auto.warnings, (w) => index(w.message, 'nimbus-redirect-in') >= 0)) >= 1,
	'import_from_singbox strips auto-injected nimbus-dns-in/nimbus-redirect-in inbounds and rules so re-compose with dns.mode=none passes sing-box check');

let eff_with_mixed = cc.deep_clone(auto_rules_build.config);
push(eff_with_mixed.dns.rules, { inbound: [ 'nimbus-dns-in' ], action: 'route', server: 'dns-direct' });
push(eff_with_mixed.dns.rules, { inbound: [ 'mixed-in', 'nimbus-dns-in' ], domain_suffix: [ 'test.local' ], action: 'route', server: 'dns-direct' });
push(eff_with_mixed.route.rules, { inbound: [ 'mixed-in', 'nimbus-redirect-in' ], action: 'sniff' });
push(eff_with_mixed.route.rules, {
	type: 'logical',
	mode: 'and',
	rules: [
		{ inbound: [ 'nimbus-tproxy-in' ], network: [ 'udp' ] },
		{ domain_suffix: [ 'example.org' ] }
	],
	action: 'route',
	outbound: '🎯 Direct'
});
push(eff_with_mixed.route.rules, {
	type: 'logical',
	mode: 'or',
	rules: [
		{ inbound: 'nimbus-dns-in' },
		{ inbound: [ 'nimbus-redirect-in' ] }
	],
	action: 'reject'
});

let imp_stripped = cc.import_from_singbox(eff_with_mixed);
let imp_mixed_rr = filter(imp_stripped.composer.route.rules, (r) => r.action == 'sniff');
let imp_logical_rr = filter(imp_stripped.composer.route.rules, (r) => r.config?.type == 'logical');
let imp_mixed_dr = filter(imp_stripped.composer.dns.rules, (r) => length(r.config?.domain_suffix || []) == 1 && r.config.domain_suffix[0] == 'test.local');
check(imp_stripped.ok === true &&
	length(imp_mixed_rr) == 1 &&
	length(imp_mixed_rr[0].config?.inbound || []) == 1 &&
	imp_mixed_rr[0].config.inbound[0] == 'mixed-in' &&
	length(imp_logical_rr) == 1 &&
	length(imp_logical_rr[0].config?.rules || []) == 1 &&
	imp_logical_rr[0].config.rules[0].domain_suffix[0] == 'example.org' &&
	length(imp_mixed_dr) == 1 &&
	length(imp_mixed_dr[0].config?.inbound || []) == 1 &&
	imp_mixed_dr[0].config.inbound[0] == 'mixed-in' &&
	length(filter(imp_stripped.composer.route.rules, (r) => index(r.config?.inbound || [], 'nimbus-dns-in') >= 0 || index(r.config?.inbound || [], 'nimbus-redirect-in') >= 0)) == 0 &&
	length(filter(imp_stripped.composer.dns.rules, (r) => index(r.config?.inbound || [], 'nimbus-dns-in') >= 0)) == 0,
	'import_from_singbox recursively strips auto_tags from route/dns/logical rules while preserving mixed non-auto inbound rules');

let recompose_none = cb.build_config({
	uci: uci_dns_none,
	compose_from_composer: true,
	composer: imp_stripped.composer,
	profiles_dir: profiles_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
check(recompose_none.ok === true,
	're-composing stripped imported draft with dns.mode=none passes real sing-box 1.14.4 check');

// 15. Regression: multi-prefix detour isolation (no NUL key truncation), reverse-order disjoint detour split,
//     forward detour + cross-sub collision, duplicate identical nodes inside one subscription, and query_nodes missing-file error
let multi_pfx_comp = cc.create_empty_composer();
multi_pfx_comp.node_sets = [
	{ id: 'ns_p1', enabled: true, name: 'Prefix A', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: '', exclude_regex: 'Expired' },
	{ id: 'ns_p2', enabled: true, name: 'Prefix B', profile_id: 'sub_a', tag_prefix: '[B] ', include_regex: '', exclude_regex: 'Expired' }
];
let multi_pfx_res = cc.compose(uci_comp, { composer: multi_pfx_comp, profiles_dir: profiles_dir });
let mp_map = {};
for (let o in (multi_pfx_res.config?.outbounds || []))
	mp_map[o.tag] = o;
check(multi_pfx_res.ok === true &&
	mp_map['[A] Relay-US']?.detour == '[A] HK-01' &&
	mp_map['[B] Relay-US']?.detour == '[B] HK-01',
	'same subscription split with distinct tag_prefix isolates chained detour cleanly without key truncation');

let rev_detour_comp = cc.create_empty_composer();
rev_detour_comp.node_sets = [
	{ id: 'ns_us_first', enabled: true, name: 'US First', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: 'Relay', exclude_regex: '' },
	{ id: 'ns_hk_second', enabled: true, name: 'HK Second', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: 'HK', exclude_regex: '' },
	{ id: 'ns_all_third', enabled: true, name: 'All Third', profile_id: 'sub_a', tag_prefix: '[A] ', include_regex: '', exclude_regex: 'Expired' }
];
let rev_detour_res = cc.compose(uci_comp, { composer: rev_detour_comp, profiles_dir: profiles_dir });
let rd_map = {};
for (let o in (rev_detour_res.config?.outbounds || []))
	rd_map[o.tag] = o;
check(rev_detour_res.ok === true &&
	rev_detour_res.summary.extracted_nodes == 2 &&
	rd_map['[A] Relay-US']?.detour == '[A] HK-01' &&
	!exists(rd_map, '[A] Relay-US #2'),
	'reverse-order disjoint detour split resolves [A] Relay-US -> [A] HK-01 and deduplicates later full set without #2');

let fwd_sub1 = [
	{ type: 'shadowsocks', tag: 'HK-01', server: '198.51.100.1', server_port: 8388, method: 'aes-128-gcm', password: 'p1' },
	{ type: 'vless', tag: 'Relay-US', server: '198.51.100.2', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111', detour: 'HK-01' }
];
let fwd_sub2 = [
	{ type: 'vless', tag: 'Relay-US', server: '198.51.100.2', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111', detour: 'HK-01' },
	{ type: 'shadowsocks', tag: 'HK-01', server: '198.51.100.99', server_port: 8388, method: 'aes-128-gcm', password: 'p9' }
];
let fwd_comp = cc.create_empty_composer();
fwd_comp.node_sets = [
	{ id: 'ns_f1', enabled: true, name: 'Fwd 1', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' },
	{ id: 'ns_f2', enabled: true, name: 'Fwd 2', profile_id: 'sub_b', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
let fwd_res = cc.compose(uci_comp, {
	composer: fwd_comp,
	override_profile_docs: { sub_a: fwd_sub1, sub_b: fwd_sub2 }
});
let fwd_map = {};
for (let o in (fwd_res.config?.outbounds || []))
	fwd_map[o.tag] = o;
check(fwd_res.ok === true &&
	fwd_map['Relay-US']?.detour == 'HK-01' &&
	fwd_map['HK-01 #2']?.server == '198.51.100.99' &&
	fwd_map['Relay-US #2']?.detour == 'HK-01 #2',
	'forward detour reference in colliding sub_b resolves to HK-01 #2 instead of falsely reusing sub_a Relay-US');

// Regression: same-bucket forward detour with cross-subscription collisions (scenarios A1, A2, B)
let pd_sub_a = [
	{ type: 'shadowsocks', tag: 'HK', server: '198.51.100.1', server_port: 8388, method: 'aes-128-gcm', password: 'pa' },
	{ type: 'vless', tag: 'US', server: '198.51.100.9', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111', detour: 'HK' }
];
let pd_sub_b = [
	{ type: 'shadowsocks', tag: 'HK', server: '198.51.100.2', server_port: 8388, method: 'aes-128-gcm', password: 'pb' },
	{ type: 'vless', tag: 'US', server: '198.51.100.9', server_port: 443, uuid: '11111111-1111-1111-1111-111111111111', detour: 'HK' }
];
let pd_out_map = (res) => {
	let m = {};
	for (let o in (res.config?.outbounds || []))
		m[o.tag] = o;
	return m;
};

// A1: [ A-All, B-US, B-HK ] — sub_b US must NOT reuse sub_a US
let pd_a1_comp = cc.create_empty_composer();
pd_a1_comp.node_sets = [
	{ id: 'ns_a_all', enabled: true, name: 'A All', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' },
	{ id: 'ns_b_us', enabled: true, name: 'B US', profile_id: 'sub_b', tag_prefix: '', include_regex: '^US$', exclude_regex: '' },
	{ id: 'ns_b_hk', enabled: true, name: 'B HK', profile_id: 'sub_b', tag_prefix: '', include_regex: '^HK$', exclude_regex: '' }
];
let pd_a1 = cc.compose(uci_comp, { composer: pd_a1_comp, override_profile_docs: { sub_a: pd_sub_a, sub_b: pd_sub_b } });
let pd_a1_m = pd_out_map(pd_a1);
check(pd_a1.ok === true &&
	pd_a1.summary.extracted_nodes == 4 &&
	pd_a1_m['HK']?.server == '198.51.100.1' &&
	pd_a1_m['US']?.detour == 'HK' &&
	pd_a1_m['HK #2']?.server == '198.51.100.2' &&
	pd_a1_m['US #2']?.detour == 'HK #2',
	'same-bucket forward detour A1 keeps sub_a and sub_b detour chains isolated');

// A2: [ B-US, A-All, B-HK ] — sub_a US must NOT be hijacked to sub_b HK
let pd_a2_comp = cc.create_empty_composer();
pd_a2_comp.node_sets = [
	{ id: 'ns_b_us', enabled: true, name: 'B US', profile_id: 'sub_b', tag_prefix: '', include_regex: '^US$', exclude_regex: '' },
	{ id: 'ns_a_all', enabled: true, name: 'A All', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' },
	{ id: 'ns_b_hk', enabled: true, name: 'B HK', profile_id: 'sub_b', tag_prefix: '', include_regex: '^HK$', exclude_regex: '' }
];
let pd_a2 = cc.compose(uci_comp, { composer: pd_a2_comp, override_profile_docs: { sub_a: pd_sub_a, sub_b: pd_sub_b } });
let pd_a2_m = pd_out_map(pd_a2);
check(pd_a2.ok === true &&
	pd_a2.summary.extracted_nodes == 4 &&
	pd_a2_m['HK']?.server == '198.51.100.2' &&
	pd_a2_m['US']?.detour == 'HK' &&
	pd_a2_m['HK #2']?.server == '198.51.100.1' &&
	pd_a2_m['US #2']?.detour == 'HK #2',
	'same-bucket forward detour A2 prevents cross-subscription detour hijacking');

// B: [ A-HK, B-US, B-HK, B-All ] — later B-All must NOT emit bogus US #2
let pd_b_comp = cc.create_empty_composer();
pd_b_comp.node_sets = [
	{ id: 'ns_a_hk', enabled: true, name: 'A HK', profile_id: 'sub_a', tag_prefix: '', include_regex: '^HK$', exclude_regex: '' },
	{ id: 'ns_b_us', enabled: true, name: 'B US', profile_id: 'sub_b', tag_prefix: '', include_regex: '^US$', exclude_regex: '' },
	{ id: 'ns_b_hk', enabled: true, name: 'B HK', profile_id: 'sub_b', tag_prefix: '', include_regex: '^HK$', exclude_regex: '' },
	{ id: 'ns_b_all', enabled: true, name: 'B All', profile_id: 'sub_b', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
let pd_b = cc.compose(uci_comp, { composer: pd_b_comp, override_profile_docs: { sub_a: pd_sub_a, sub_b: pd_sub_b } });
let pd_b_m = pd_out_map(pd_b);
check(pd_b.ok === true &&
	pd_b.summary.extracted_nodes == 3 &&
	pd_b_m['HK']?.server == '198.51.100.1' &&
	pd_b_m['HK #2']?.server == '198.51.100.2' &&
	pd_b_m['US']?.detour == 'HK #2' &&
	!exists(pd_b_m, 'US #2'),
	'same-bucket forward detour B avoids bogus US #2 duplicate when later full set matches');

// Regression: override.endpoints[].tag is reserved against colliding subscription node tags
let ep_comp = cc.create_empty_composer();
ep_comp.node_sets = [
	{ id: 'ns_ep', enabled: true, name: 'EP Sub', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
ep_comp.override = {
	endpoints: [
		{ type: 'wireguard', tag: 'wg0', address: [ '10.0.0.2/32' ], private_key: 'test' }
	]
};
let ep_res = cc.compose(uci_comp, {
	composer: ep_comp,
	override_profile_docs: {
		sub_a: [ { type: 'shadowsocks', tag: 'wg0', server: '198.51.100.7', server_port: 8388, method: 'aes-128-gcm', password: 'pw' } ]
	}
});
let ep_tags = [];
for (let o in (ep_res.config?.outbounds || []))
	push(ep_tags, o.tag);
check(ep_res.ok === true && index(ep_tags, 'wg0 #2') >= 0 && index(ep_tags, 'wg0') < 0,
	'override.endpoints tag wg0 is reserved so colliding subscription node is renamed to wg0 #2');

let dup_inside_doc = [
	{ type: 'shadowsocks', tag: 'Same-Node', server: '198.51.100.5', server_port: 8388, method: 'aes-128-gcm', password: 'p5' },
	{ type: 'shadowsocks', tag: 'Same-Node', server: '198.51.100.5', server_port: 8388, method: 'aes-128-gcm', password: 'p5' }
];
let dup_inside_comp = cc.create_empty_composer();
dup_inside_comp.node_sets = [
	{ id: 'ns_dup_in', enabled: true, name: 'Dup Inside', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
let dup_inside_q = cc.query_nodes(uci_comp, {
	composer: dup_inside_comp,
	override_profile_docs: { sub_a: dup_inside_doc }
});
check(dup_inside_q.ok === true &&
	dup_inside_q.per_set_counts.ns_dup_in == 1 &&
	length(dup_inside_q.nodes) == 1 &&
	dup_inside_q.per_group_counts.grp_proxy.nodes == 1,
	'duplicate identical nodes inside one subscription report consistent count 1 across per_set_counts, nodes, and per_group_counts');

let q_missing_file = cc.query_nodes(uci_comp, { composer_file: work_dir + '/no_such_composer.json' });
check(q_missing_file.ok === false && q_missing_file.code == common.ERR_NOT_FOUND,
	'query_nodes returns ERR_NOT_FOUND when composer file is missing instead of fabricating empty composer');

let sum_empty_grp = cc.summarize_composer(uci_comp, { composer: empty_grp_comp, profiles_dir: profiles_dir });
check(sum_empty_grp.initialized === true && sum_empty_grp.node_sets == 5 && sum_empty_grp.extracted_nodes == 4,
	'summarize_composer preserves accurate extracted_nodes count when compose fails on empty group');

// 9. standalone_proxies normalization, ordering, selected IDs, filtering, deduplication, and real sing-box check
check(type(empty_norm.composer.outbound_groups[0].standalone_proxies) == 'array' &&
	length(empty_norm.composer.outbound_groups[0].standalone_proxies) == 0 &&
	type(preset_norm.composer.outbound_groups[0].standalone_proxies) == 'array' &&
	length(preset_norm.composer.outbound_groups[0].standalone_proxies) == 0 &&
	type(preset_norm.composer.outbound_groups[1].standalone_proxies) == 'array' &&
	length(preset_norm.composer.outbound_groups[1].standalone_proxies) == 0,
	'presets default standalone_proxies to empty array');

let bad_sp_type = cc.normalize_composer({
	outbound_groups: [
		{ id: 'grp_bad', enabled: true, type: 'selector', tag: 'Bad', standalone_proxies: true }
	]
});
check(bad_sp_type.ok === false && bad_sp_type.code == common.ERR_VALIDATE_FAILED,
	'normalize_composer rejects non-array standalone_proxies');

let norm_sp_star = cc.normalize_composer({
	outbound_groups: [
		{ id: 'grp_star', enabled: true, type: 'selector', tag: 'Star', standalone_proxies: [ 'out_1', ' * ', 'out_2' ] },
		{ id: 'grp_dedup', enabled: true, type: 'selector', tag: 'Dedup', standalone_proxies: [ ' out_1 ', '', 'out_1', 'out_2' ] }
	]
});
check(norm_sp_star.ok === true &&
	join(',', norm_sp_star.composer.outbound_groups[0].standalone_proxies) == '*' &&
	join(',', norm_sp_star.composer.outbound_groups[1].standalone_proxies) == 'out_1,out_2',
	'normalize_composer collapses "*" and trims/deduplicates standalone_proxies');

let bad_out_dup = cc.normalize_composer({
	outbounds: [
		{ id: 'out_dup', enabled: true, type: 'direct', tag: 'D1' },
		{ id: 'out_dup', enabled: true, type: 'direct', tag: 'D2' }
	]
});
let bad_out_star = cc.normalize_composer({
	outbounds: [ { id: '*', enabled: true, type: 'direct', tag: 'D1' } ]
});
let bad_out_space = cc.normalize_composer({
	outbounds: [ { id: 'out bad', enabled: true, type: 'direct', tag: 'D1' } ]
});
let bad_out_comma = cc.normalize_composer({
	outbounds: [ { id: 'out,bad', enabled: true, type: 'direct', tag: 'D1' } ]
});
check(bad_out_dup.ok === false && bad_out_dup.code == common.ERR_VALIDATE_FAILED &&
	bad_out_star.ok === false && bad_out_star.code == common.ERR_VALIDATE_FAILED &&
	bad_out_space.ok === false && bad_out_space.code == common.ERR_VALIDATE_FAILED &&
	bad_out_comma.ok === false && bad_out_comma.code == common.ERR_VALIDATE_FAILED,
	'normalize_composer rejects duplicate, "*", and whitespace/comma outbounds[].id');

let st_proxy_comp = cc.create_standard_preset();
st_proxy_comp.node_sets = [
	{ id: 'ns_sub', enabled: true, name: 'Sub', profile_id: 'sub_a', tag_prefix: '', include_regex: '', exclude_regex: '' }
];
st_proxy_comp.outbounds = [
	{ id: 'out_direct', enabled: true, type: 'direct', tag: '🎯 Direct', remark: 'Direct', config: {} },
	{ id: 'out_vps_1', enabled: true, type: 'shadowsocks', tag: 'VPS-HK', remark: 'Self HK', config: { server: '198.51.100.11', server_port: 8388, method: 'aes-128-gcm', password: 'p1' } },
	{ id: 'out_vps_off', enabled: false, type: 'shadowsocks', tag: 'VPS-Off', remark: 'Disabled', config: { server: '198.51.100.12', server_port: 8388, method: 'aes-128-gcm', password: 'p2' } },
	{ id: 'out_vps_2', enabled: true, type: 'shadowsocks', tag: 'VPS-JP', remark: 'Self JP', config: { server: '198.51.100.13', server_port: 8388, method: 'aes-128-gcm', password: 'p3' } }
];
st_proxy_comp.outbound_groups = [
	{
		id: 'grp_proxy',
		enabled: true,
		type: 'selector',
		tag: '🚀 Proxy',
		remark: '',
		outbounds: [ '⚡ Auto', 'VPS-JP', '🎯 Direct' ],
		standalone_proxies: [ '*' ],
		node_sets: [ '*' ],
		config: {}
	},
	{
		id: 'grp_auto',
		enabled: true,
		type: 'urltest',
		tag: '⚡ Auto',
		remark: '',
		outbounds: [],
		standalone_proxies: [ '*' ],
		node_sets: [],
		config: { url: 'https://www.gstatic.com/generate_204', interval: '5m' }
	},
	{
		id: 'grp_selected',
		enabled: true,
		type: 'selector',
		tag: '🎯 Selected-VPS',
		remark: '',
		outbounds: [],
		standalone_proxies: [ 'out_vps_2', 'out_vps_1', 'out_vps_off', 'out_direct', 'out_missing' ],
		node_sets: [],
		config: {}
	},
	{
		id: 'grp_sel_dedup',
		enabled: true,
		type: 'selector',
		tag: '🎯 Selected-Dedup',
		remark: '',
		outbounds: [ 'VPS-HK' ],
		standalone_proxies: [ 'out_vps_1', 'out_vps_2' ],
		node_sets: [],
		config: {}
	}
];
let st_proxy_sub = [
	{ type: 'shadowsocks', tag: ' Sub-SG ', server: '198.51.100.20', server_port: 8388, method: 'aes-128-gcm', password: 'ps' }
];
let st_proxy_build = cb.build_config({
	uci: make_composer_uci('main_comp'),
	compose_from_composer: true,
	composer: st_proxy_comp,
	override_profile_docs: { sub_a: st_proxy_sub },
	profiles_dir: profiles_dir,
	composers_dir: composers_dir,
	bin_path: singbox_bin,
	check_dir: check_dir,
	validate_only: true
});
let st_proxy_groups = st_proxy_build.composed_config?.outbounds || [];
let st_proxy_warnings = st_proxy_build.context?.warnings || [];
check(st_proxy_build.ok === true &&
	join(',', st_proxy_groups[0]?.outbounds || []) == '⚡ Auto,VPS-JP,🎯 Direct,VPS-HK, Sub-SG ' &&
	join(',', st_proxy_groups[1]?.outbounds || []) == 'VPS-HK,VPS-JP' &&
	join(',', st_proxy_groups[2]?.outbounds || []) == 'VPS-JP,VPS-HK' &&
	join(',', st_proxy_groups[3]?.outbounds || []) == 'VPS-HK,VPS-JP' &&
	length(filter(st_proxy_warnings, (w) => index(w.message, 'out_missing') >= 0)) == 1 &&
	length(filter(st_proxy_warnings, (w) => index(w.message, 'non-proxy') >= 0 && index(w.message, '🎯 Direct') >= 0)) == 1 &&
	length(filter(st_proxy_warnings, (w) => index(w.message, 'VPS-Off') >= 0)) == 0,
	'standalone_proxies supports "*" and selected IDs (preserving selected order and deduplicating explicit tags), skips disabled silently, warns on unknown/non-proxy refs, preserves whitespace in subscription tags, and passes real sing-box check');

let st_proxy_q = cc.query_nodes(uci_comp, {
	composer: st_proxy_comp,
	override_profile_docs: { sub_a: st_proxy_sub }
});
check(st_proxy_q.ok === true &&
	st_proxy_q.per_group_counts?.grp_proxy?.explicit == 3 &&
	st_proxy_q.per_group_counts?.grp_proxy?.nodes == 2 &&
	st_proxy_q.per_group_counts?.grp_proxy?.total == 5 &&
	st_proxy_q.per_group_counts?.grp_auto?.explicit == 0 &&
	st_proxy_q.per_group_counts?.grp_auto?.nodes == 2 &&
	st_proxy_q.per_group_counts?.grp_auto?.total == 2 &&
	st_proxy_q.per_group_counts?.grp_selected?.explicit == 0 &&
	st_proxy_q.per_group_counts?.grp_selected?.nodes == 2 &&
	st_proxy_q.per_group_counts?.grp_selected?.total == 2 &&
	st_proxy_q.per_group_counts?.grp_sel_dedup?.explicit == 1 &&
	st_proxy_q.per_group_counts?.grp_sel_dedup?.nodes == 1 &&
	st_proxy_q.per_group_counts?.grp_sel_dedup?.total == 2,
	'query_nodes per_group_counts matches compose() for wildcard and selected standalone_proxies');

let st_empty_comp = cc.create_empty_composer();
st_empty_comp.outbounds = [
	{ id: 'out_direct', enabled: true, type: 'direct', tag: '🎯 Direct', remark: 'Direct', config: {} },
	{ id: 'out_off', enabled: false, type: 'shadowsocks', tag: 'VPS-Off', remark: 'Disabled', config: { server: '198.51.100.12', server_port: 8388, method: 'aes-128-gcm', password: 'p2' } }
];
st_empty_comp.outbound_groups = [
	{ id: 'grp_empty_st', enabled: true, type: 'urltest', tag: 'Standalone-Only', remark: '', outbounds: [], standalone_proxies: [ '*' ], node_sets: [], config: {} }
];
let st_empty_res = cc.compose(uci_comp, { composer: st_empty_comp, profiles_dir: profiles_dir });
check(st_empty_res.ok === false && st_empty_res.code == common.ERR_VALIDATE_FAILED &&
	index(st_empty_res.error || '', 'Standalone-Only') >= 0 &&
	index(st_empty_res.error || '', '0 members') >= 0,
	'standalone_proxies ["*"] with only direct and disabled outbounds resolves to 0 members and fails validation');

let st_disabled_sel_comp = cc.create_empty_composer();
st_disabled_sel_comp.outbounds = st_empty_comp.outbounds;
st_disabled_sel_comp.outbound_groups = [
	{ id: 'grp_dis_sel', enabled: true, type: 'selector', tag: 'Disabled-Only', remark: '', outbounds: [], standalone_proxies: [ 'out_off' ], node_sets: [], config: {} }
];
let st_disabled_sel_res = cc.compose(uci_comp, { composer: st_disabled_sel_comp, profiles_dir: profiles_dir });
check(st_disabled_sel_res.ok === false && st_disabled_sel_res.code == common.ERR_VALIDATE_FAILED &&
	index(st_disabled_sel_res.error || '', 'Disabled-Only') >= 0 &&
	index(st_disabled_sel_res.error || '', '0 members') >= 0,
	'standalone_proxies referencing only a disabled outbound resolves to 0 members and fails validation');

// Verify all fixture files remained strictly read-only
for (let name in fixture_names) {
	check(common.sha256_file(fixtures_dir + '/' + name) == fixture_hashes[name],
		'fixture remained read-only: ' + name);
}

printf('test_config_composer.uc: %d assertions passed\n', passed);
