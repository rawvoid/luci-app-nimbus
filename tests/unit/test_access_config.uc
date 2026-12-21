#!/usr/bin/ucode
'use strict';

import * as common from 'common';
import * as ac from 'access_config';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

// 1. Normalization helpers
check(ac.normalize_lan_mode('default_bypass') == 'default_bypass', 'normalize_lan_mode keeps default_bypass');
check(ac.normalize_lan_mode('invalid') == 'default_proxy', 'normalize_lan_mode falls back to default_proxy');
check(ac.normalize_policy('BLOCK') == 'block', 'normalize_policy lowercases block');
check(ac.normalize_policy('unknown', 'bypass') == 'bypass', 'normalize_policy uses caller fallback');
check(ac.normalize_proto('TCP_UDP') == 'tcp_udp', 'normalize_proto keeps tcp_udp');
check(ac.normalize_proto('icmp') == 'all', 'normalize_proto falls back to all');
check(ac.normalize_list_format('DOMAIN') == 'domain', 'normalize_list_format keeps domain');
check(ac.normalize_list_format('other') == 'ip', 'normalize_list_format falls back to ip');
check(ac.normalize_list_family('domain', 'ipv4') == 'auto', 'normalize_list_family forces auto for domain');
check(ac.normalize_list_family('ip', 'IPV6') == 'ipv6', 'normalize_list_family keeps ipv6 for ip');

// 2. parse_access_config reads ordered sections & respects overrides
let uci_cfg = {
	access: {
		'.type': 'access',
		enabled: '1',
		default_policy: 'bypass',
		lan_device_mode: 'default_bypass',
		auto_update: '0',
		update_cron: '15 4 * * *'
	},
	r1: {
		'.type': 'access_rule',
		'.index': 1,
		name: 'Direct CN',
		enabled: '1',
		match_type: 'list',
		proto: 'tcp',
		policy: 'bypass',
		list_id: 'src_cn'
	},
	r2: {
		'.type': 'access_rule',
		'.index': 2,
		name: 'Disabled rule',
		enabled: '0',
		match_type: 'ip',
		policy: 'block',
		ips: [ '1.1.1.1' ]
	},
	d1: {
		'.type': 'lan_device',
		'.index': 1,
		name: 'TV',
		enabled: '1',
		policy: 'proxy',
		mac: 'AA:BB:CC:DD:EE:FF'
	},
	src_cn: {
		'.type': 'list_source',
		'.index': 1,
		name: 'CN IPv4',
		type: 'url',
		enabled: '1',
		format: 'ip',
		family: 'ipv4',
		url: 'https://example.com/cn.txt',
		via_proxy: '1'
	},
	src_off: {
		'.type': 'list_source',
		'.index': 2,
		name: 'Off',
		type: 'local',
		enabled: '0',
		format: 'domain',
		filename: 'off.txt'
	}
};

let pol_only = ac.parse_access_policy(uci_cfg);
check(pol_only.enabled === true && pol_only.default_policy == 'bypass' && pol_only.lan_device_mode == 'default_bypass' &&
	pol_only.auto_update === false && pol_only.update_cron == '15 4 * * *',
	'parse_access_policy returns scalar policy fields without scanning sections');

let parsed = ac.parse_access_config(uci_cfg);
check(parsed.enabled === true && parsed.default_policy == 'bypass' && parsed.lan_device_mode == 'default_bypass',
	'parse_access_config reads access policy fields');
check(parsed.auto_update === false && parsed.update_cron == '15 4 * * *',
	'parse_access_config reads auto_update and update_cron');
check(length(parsed.rules) == 2 && parsed.rules[0].id == 'r1' && parsed.rules[0].enabled === true && parsed.rules[1].enabled === false,
	'parse_access_config preserves rule order and enabled state');
check(length(parsed.devices) == 1 && parsed.devices[0].id == 'd1' && parsed.devices[0].policy == 'proxy',
	'parse_access_config reads lan_device sections');
check(length(parsed.sources) == 2 && parsed.sources_by_id.src_cn.via_proxy === true && parsed.sources_by_id.src_off.family == 'auto',
	'parse_access_config normalizes list_source entries');

let ov = ac.parse_access_config(uci_cfg, {
	access_enabled: false,
	default_policy: 'block',
	lan_device_mode: 'default_proxy',
	access_rules: [ { id: 'custom_r', enabled: '1', match_type: 'port', proto: 'udp', policy: 'proxy', ports: '53' } ],
	lan_devices: []
});
check(ov.enabled === false && ov.default_policy == 'block' && ov.lan_device_mode == 'default_proxy',
	'parse_access_config honors policy overrides');
check(length(ov.rules) == 1 && ov.rules[0].id == 'custom_r' && length(ov.devices) == 0,
	'parse_access_config honors access_rules and lan_devices overrides');

// 3. resolve_list_source_ref
check(ac.resolve_list_source_ref(uci_cfg, 'src_off', null) === null,
	'resolve_list_source_ref returns null for disabled source');
check(ac.resolve_list_source_ref(uci_cfg, 'missing', null) === null,
	'resolve_list_source_ref returns null for missing source');
let sref = ac.resolve_list_source_ref(uci_cfg, 'src_cn', null);
check(sref != null && sref.format == 'ip' && sref.family == 'ipv4' && sref.override === null,
	'resolve_list_source_ref resolves enabled UCI source');
let sref_ov = ac.resolve_list_source_ref(uci_cfg, 'src_cn', { src_cn: { enabled: true, format: 'domain' } });
check(sref_ov != null && sref_ov.format == 'domain' && sref_ov.family == 'auto' && sref_ov.override != null,
	'resolve_list_source_ref prefers runtime source_map override');

// 4. resolve_access_cache_path & find_rules_using_list
check(ac.resolve_access_cache_path({ state_file: '/tmp/run/state.json' }) == '/tmp/run/access_cache.json',
	'resolve_access_cache_path derives sibling path from state_file');
check(ac.resolve_access_cache_path({ access_cache_file: '/tmp/custom-cache.json', state_file: '/tmp/run/state.json' }) == '/tmp/custom-cache.json',
	'resolve_access_cache_path honors explicit access_cache_file');
let refs = ac.find_rules_using_list(uci_cfg, 'src_cn');
check(length(refs) == 1 && refs[0].id == 'r1' && refs[0].proto == 'tcp' && refs[0].enabled === true,
	'find_rules_using_list returns referencing rule metadata');

// 5. resolve_source_path rejects traversal
check(ac.resolve_source_path('s1', { type: 'local', filename: '../evil.txt' }, { local_dir: '/tmp/loc' }) === null,
	'resolve_source_path rejects path traversal in local list filename');
check(ac.resolve_source_path('s1', { type: 'local', filename: 'ok.txt' }, { local_dir: '/tmp/loc' }) == '/tmp/loc/ok.txt',
	'resolve_source_path resolves valid local list filename');
check(ac.resolve_source_path('s1', { type: 'url' }, { cache_dir: '/tmp/cache' }) == '/tmp/cache/s1.txt',
	'resolve_source_path resolves remote cache path');

printf('test_access_config.uc: %d assertions passed\n', passed);
