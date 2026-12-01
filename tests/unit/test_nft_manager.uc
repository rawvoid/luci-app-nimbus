#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as nft from 'nft_manager';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let nft_bin = getenv('NFT_BIN') || '/usr/sbin/nft';
let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/nft_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

function assert_rules_invariants(rules, mode, combo_desc) {
	check(index(rules, 'table inet nimbus\ndelete table inet nimbus\n') == 0,
		'idempotent header: ' + combo_desc);
	check(index(rules, 'elements = { }') < 0 && index(rules, 'elements = {}') < 0,
		'no empty elements = { }: ' + combo_desc);
	check(index(rules, 'fw4') < 0,
		'never touches fw4: ' + combo_desc);

	for (let sname in [
		'lan_ifaces', 'reserved_v4', 'reserved_v6', 'lan_v4', 'lan_v6',
		'wan_v4', 'wan_v6', 'fakeip_v4', 'fakeip_v6'
	]) {
		check(index(rules, 'set ' + sname + ' {') >= 0,
			sprintf('declares core set %s: %s', sname, combo_desc));
	}
	for (let cname in [ 'tcp_proxied', 'udp_proxied', 'acl_blocked', 'lockdown_dropped' ]) {
		check(index(rules, 'counter ' + cname + ' {}') >= 0,
			sprintf('declares named counter %s: %s', cname, combo_desc));
	}
	check(index(rules, '0x40') < 0,
		'does not pollute ct mark 0x40: ' + combo_desc);

	let lines = split(rules, '\n');
	for (let line in lines) {
		if (index(line, 'redirect to :') >= 0 && index(line, 'redirect to :53') < 0) {
			check(index(line, 'meta l4proto tcp') >= 0,
				'redirect rule contains meta l4proto tcp: ' + line);
		}
		if (index(line, 'tproxy ip to :') >= 0 || index(line, 'tproxy ip6 to :') >= 0) {
			check(index(line, 'meta l4proto udp') >= 0,
				'tproxy rule contains meta l4proto udp: ' + line);
		}
	}

	if (mode == 'lockdown') {
		check(index(rules, 'chain forward_lockdown {') >= 0,
			'lockdown has forward_lockdown chain: ' + combo_desc);
		check(index(rules, 'type filter hook forward priority filter - 1; policy accept;') >= 0,
			'lockdown hooks forward only: ' + combo_desc);
		let has_bad_output = (index(rules, 'chain output_tcp {') >= 0 ||
			index(rules, 'chain output_udp {') >= 0 ||
			index(rules, 'chain output_lockdown {') >= 0);
		check(index(rules, 'hook input') < 0 && index(rules, 'hook prerouting') < 0 && !has_bad_output,
			'lockdown never hooks input/prerouting or user output filtering: ' + combo_desc);
		check(index(rules, 'meta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return') >= 0,
			'lockdown preserves essential icmpv6 errors and NDP while blocking arbitrary echo leaks: ' + combo_desc);
	} else {
		check(index(rules, 'chain prerouting_acl {') >= 0 && index(rules, 'chain prerouting_tcp {') >= 0,
			'tproxy_redirect has unified prerouting_acl and prerouting_tcp: ' + combo_desc);
		check(index(rules, 'type filter hook prerouting priority dstnat + 2; policy accept;') >= 0,
			'prerouting_acl runs at priority dstnat + 2: ' + combo_desc);
		check(index(rules, 'type nat hook prerouting priority dstnat + 3; policy accept;') >= 0,
			'prerouting_tcp runs at priority dstnat + 3 after prerouting_acl: ' + combo_desc);
		check(index(rules, 'ct status dnat return') >= 0 &&
			index(rules, 'fib daddr type { local, broadcast, multicast, anycast } return') >= 0,
			'prerouting_acl protects dnat and local/broadcast/multicast/anycast destinations: ' + combo_desc);
		check(index(rules, 'ct mark set ct mark | ') < 0,
			'ct mark updates always clear 0x30 mask (& 0xffffffcf) before bitwise OR: ' + combo_desc);
	}
}

// 1. Exhaustive matrix validation with real `nft -c -f`:
// {main, side} x {tproxy_redirect, lockdown} x {proxy_local=0,1} x
// {default_policy=proxy,bypass,block} x {lan_device_mode=default_proxy,default_bypass}
let topologies = [ 'main', 'side' ];
let modes = [ 'tproxy_redirect', 'lockdown' ];
let proxy_locals = [ '0', '1' ];
let default_policies = [ 'proxy', 'bypass', 'block' ];
let lan_modes = [ 'default_proxy', 'default_bypass' ];

let sample_sources = {
	cn_ipv4: { format: 'ip', enabled: true, v4: [ '1.0.1.0/24', '1.0.2.0/23' ], v6: [], domains: [] },
	cn_ipv6: { format: 'ip', enabled: true, v4: [], v6: [ '2400:3200::/32' ], domains: [] },
	ad_doms: { format: 'domain', enabled: true, v4: [], v6: [], domains: [ 'ads.example.com' ] }
};

let sample_acl_rules = [
	{ id: 'r_ip', enabled: '1', match_type: 'ip', proto: 'all', ips: [ '8.8.4.4', '2001:4860:4860::8844' ], policy: 'proxy' },
	{ id: 'r_port', enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '6881-6999', '51413' ], policy: 'bypass' },
	{ id: 'r_ip_port', enabled: '1', match_type: 'ip_port', proto: 'tcp', ips: [ '198.51.100.20' ], ports: [ '8443' ], policy: 'block' },
	{ id: 'r_dom', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'apple.com' ], policy: 'bypass' },
	{ id: 'r_list_ip', enabled: '1', match_type: 'list', proto: 'all', list_id: 'cn_ipv4', policy: 'bypass' },
	{ id: 'r_list_dom', enabled: '1', match_type: 'list', proto: 'all', list_id: 'ad_doms', policy: 'block' }
];

let matrix_count = 0;
for (let topo in topologies) {
	for (let mode in modes) {
		for (let pl in proxy_locals) {
			for (let dp in default_policies) {
				for (let lm in lan_modes) {
					matrix_count++;
					let lan_devices = [
						{ enabled: '1', mac: 'AA:BB:CC:DD:EE:01', ip: '192.168.1.50', policy: 'bypass' },
						{ enabled: '1', mac: 'AA:BB:CC:DD:EE:02', ip: 'fd00::50', policy: 'proxy' },
						{ enabled: '1', ip: '192.168.1.60', policy: 'proxy' },
						{ enabled: '1', mac: 'AA:BB:CC:DD:EE:03', ip: '192.168.1.99', policy: 'block' }
					];

					let desc = sprintf('topo=%s mode=%s pl=%s dp=%s lm=%s', topo, mode, pl, dp, lm);
					let out_nft = sprintf('%s/matrix_%d.nft', work_dir, matrix_count);

					let res = nft.apply_rules({
						nft_bin: nft_bin,
						check_only: true,
						output_path: out_nft,
						uci: {
							global: { topology: topo, proxy_local: pl, ipv4_enable: '1', ipv6_enable: '1' },
							access: { enabled: '1', default_policy: dp, lan_device_mode: lm }
						},
						mode: mode,
						lan_devices: lan_devices,
						access_rules: sample_acl_rules,
						source_entries: sample_sources,
						lan_ifaces: [ 'br-lan' ],
						lan_v4: [ '192.168.1.0/24' ],
						lan_v6: [ 'fd00::/64' ],
						wan_v4: [ '203.0.113.10' ],
						wan_v6: [ '2001:db8:1::1', '2001:db8:2::/56' ],
						fakeip_v4: [ '198.18.0.0/15' ],
						fakeip_v6: [ 'fc00::/18' ]
					});

					check(res.ok === true, 'nft -c -f passed for ' + desc + (res.error ? (': ' + res.error) : ''));
					assert_rules_invariants(res.rules, mode, desc);

					// Verify domain sets are O(1) hash timeout sets WITHOUT flags interval!
					let dom_pos = index(res.rules, 'set dom_r_dom_v4 {');
					let dom_blk = substr(res.rules, dom_pos, 120);
					check(dom_pos >= 0 && index(dom_blk, 'flags timeout') >= 0 &&
						index(dom_blk, 'timeout 2h') >= 0 && index(dom_blk, 'flags interval') < 0,
						'dom_* set uses hash timeout 2h without interval flag: ' + desc);

					if (topo == 'side') {
						check(index(res.rules, '203.0.113.10') < 0 && index(res.rules, '2001:db8:1::1') < 0 &&
							index(res.rules, 'chain output_side_v6 {') >= 0 &&
							index(res.rules, 'icmpv6 type nd-redirect oifname @lan_ifaces drop') >= 0,
							'side topology omits wan sets and emits output_side_v6 nd-redirect drop: ' + desc);
					} else {
						check(index(res.rules, '203.0.113.10') >= 0 && index(res.rules, '2001:db8:1::1') >= 0 &&
							index(res.rules, 'chain output_side_v6 {') < 0,
							'main topology populates wan sets and omits output_side_v6: ' + desc);
					}

					if (mode == 'tproxy_redirect') {
						// Device rules: bypass -> 0x10, proxy -> goto acl_lan_proxy -> acl_traffic_eval, block -> 0x30 + forward_acl
						let fwd_pos = index(res.rules, 'chain forward_acl {');
						let fwd_blk = (fwd_pos >= 0) ? substr(res.rules, fwd_pos) : '';
						let rel_pos = index(fwd_blk, 'ct mark & 0x30 == 0x20 ct direction original ct state related drop');
						let fk4_pos = index(fwd_blk, 'ct mark & 0x30 == 0x20 ip daddr @fakeip_v4 reject with icmpx type admin-prohibited');
						let fk6_pos = index(fwd_blk, 'ct mark & 0x30 == 0x20 ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited');
						let tcp_rst_pos = index(fwd_blk, 'ct mark & 0x30 == 0x20 meta l4proto tcp reject with tcp reset');
						let non_icmp_pos = index(fwd_blk, 'ct mark & 0x30 == 0x20 meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited');
						check(index(res.rules, 'ether saddr aa:bb:cc:dd:ee:01 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:02 goto acl_lan_proxy') >= 0 &&
							index(res.rules, 'chain acl_lan_proxy {') >= 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:03 ct mark set ct mark & 0xffffffcf | 0x30 return') >= 0 &&
							fwd_pos >= 0 && rel_pos >= 0 && fk4_pos > rel_pos && fk6_pos > fk4_pos &&
							tcp_rst_pos > fk6_pos && non_icmp_pos > tcp_rst_pos &&
							index(fwd_blk, 'meta l4proto tcp counter name "acl_blocked" reject with tcp reset') > non_icmp_pos,
							'device bypass/proxy/block and tightened forward_acl leak guards generated in strict order: ' + desc);

						// Verify LAN & router local destinations return BEFORE device block rules!
						let pre_acl_pos = index(res.rules, 'chain prerouting_acl {');
						let pre_acl_blk = substr(res.rules, pre_acl_pos);
						check(index(pre_acl_blk, 'fib daddr type { local, broadcast, multicast, anycast } return') <
							index(pre_acl_blk, 'ether saddr aa:bb:cc:dd:ee:03') &&
							index(pre_acl_blk, 'ip daddr @lan_v4 return') <
							index(pre_acl_blk, 'ether saddr aa:bb:cc:dd:ee:03'),
							'router local & LAN subnets return before LAN device block rules: ' + desc);

						if (pl == '1') {
							check(index(res.rules, 'chain output_tcp {') >= 0 &&
								index(res.rules, 'chain output_udp {') >= 0 &&
								index(res.rules, 'iifname "lo" meta l4proto udp meta mark 0x1') >= 0,
								'proxy_local=1 generates output_tcp/output_udp and lo UDP TPROXY sink: ' + desc);
						} else {
							check(index(res.rules, 'chain output_tcp {') < 0 &&
								index(res.rules, 'chain output_udp {') < 0 &&
								index(res.rules, 'iifname "lo"') < 0,
								'proxy_local=0 omits output chains and lo TPROXY rules: ' + desc);
						}
					} else {
						// Lockdown mode inherits device & traffic rules cleanly
						check(index(res.rules, 'ether saddr aa:bb:cc:dd:ee:01 return') >= 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:02 goto forward_lockdown_eval') >= 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:03 counter name "acl_blocked" reject with icmpx type admin-prohibited') >= 0 &&
							index(res.rules, 'dom_r_list_dom_v4') < 0 &&
							index(res.rules, 'ip daddr @src_cn_ipv4_v4 return') >= 0 &&
							index(res.rules, 'ip daddr @rule_r_ip_port_v4 tcp dport @rule_r_ip_port_ports counter name "acl_blocked" reject') >= 0 &&
							index(res.rules, 'ip daddr @rule_r_ip_v4 counter name "lockdown_dropped" reject') >= 0,
							'lockdown inherits bypass (->return), block (->acl_blocked), and proxy (->lockdown_dropped) rules without domain-block IP sets: ' + desc);
					}
				}
			}
		}
	}
}
check(matrix_count == 48, 'tested all 48 primary Access Control matrix combinations');

// 2. Priority ordering (First-Match Wins), access.enabled='0' fallback, and default_bypass short-circuit
let order_res = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/rule_order.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: { topology: 'main', lan_interfaces: [ 'lan' ] },
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
		r_second: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'ip', proto: 'all', ips: [ '10.50.0.0/16' ], policy: 'bypass' },
		r_first: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'ip', proto: 'all', ips: [ '10.50.1.99' ], policy: 'block' }
	}
});
check(order_res.ok === true &&
	index(order_res.rules, 'ip daddr @rule_r_first_v4 ct mark set ct mark & 0xffffffcf | 0x30 return') <
	index(order_res.rules, 'ip daddr @rule_r_second_v4 ct mark set ct mark & 0xffffffcf | 0x10 return'),
	'access_rule .index strictly controls first-match order in acl_traffic_eval');

// Disabling access.enabled='0' skips access_rule entries while preserving access.default_policy (per uci-schema.md)
let disabled_acc = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/disabled_acc.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: { topology: 'main', lan_interfaces: [ 'lan' ] },
		access: { enabled: '0', default_policy: 'block', lan_device_mode: 'default_proxy' },
		r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'port', proto: 'tcp', ports: [ '443' ], policy: 'bypass' }
	}
});
check(disabled_acc.ok === true &&
	index(disabled_acc.rules, 'rule_r_blk') < 0 &&
	index(disabled_acc.rules, 'chain forward_acl') >= 0 &&
	index(disabled_acc.rules, 'ct mark set ct mark & 0xffffffcf | 0x30 return') >= 0,
	'access.enabled=0 skips access_rule entries while honoring access.default_policy=block');

// default_bypass without proxy/block device rules short-circuits cleanly
let sc_bypass = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/sc_bypass.nft',
	uci: {},
	mode: 'tproxy_redirect',
	lan_device_mode: 'default_bypass',
	lan_devices: [
		{ enabled: '1', mac: '78:2E:03:53:00:2F', policy: 'bypass' }
	]
});
check(sc_bypass.ok === true &&
	index(sc_bypass.rules, 'chain acl_traffic_eval') < 0 &&
	index(sc_bypass.rules, 'chain forward_acl') < 0 &&
	index(sc_bypass.rules, 'chain prerouting_tcp {\n\t\ttype nat hook prerouting priority dstnat + 3; policy accept;\n\t\treturn\n\t}') >= 0,
	'default_bypass without active proxy/block device rules short-circuits prerouting_acl and prerouting_tcp');

// 3. Live dynamic domain set (`dom_<id>_v4` / `dom_<id>_v6`) snapshot preservation across `apply_rules` rebuilds!
let dom_uci = {
	global: { topology: 'main', ipv4_enable: '1', ipv6_enable: '1' },
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
	r_apple: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'apple.com' ], policy: 'bypass' }
};
let live_dom_1 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: work_dir + '/live_dom_1.nft',
	mode: 'tproxy_redirect',
	uci: dom_uci
});
check(live_dom_1.ok === true, 'load initial live table with dynamic dom_r_apple_v4/v6 sets');

// Simulate dnsmasq nftset populating resolved IPv4 & IPv6 into dom_r_apple_v4 / dom_r_apple_v6
check(system([ nft_bin, 'add', 'element', 'inet', 'nimbus', 'dom_r_apple_v4', '{ 17.253.144.10 timeout 2h }' ]) == 0 &&
	system([ nft_bin, 'add', 'element', 'inet', 'nimbus', 'dom_r_apple_v6', '{ 2620:149:af0::10 timeout 2h }' ]) == 0,
	'populate live dom_r_apple_v4 and dom_r_apple_v6 with dynamic timeout elements');

// Rebuild whole table (e.g. user added a new port rule) -> snapshot_dynamic_dom_sets MUST migrate 17.253.144.10 & 2620:149:af0::10!
let dom_uci_2 = {
	...dom_uci,
	r_bt: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '6881-6999' ], policy: 'bypass' }
};
let live_dom_2 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: work_dir + '/live_dom_2.nft',
	mode: 'tproxy_redirect',
	uci: dom_uci_2
});
check(live_dom_2.ok === true, 'rebuild live table with added port rule while preserving dom_r_apple sets');

let snap_after = nft.snapshot_dynamic_dom_sets({ nft_bin: nft_bin });
check(type(snap_after.dom_r_apple_v4) == 'array' && length(snap_after.dom_r_apple_v4) == 1 &&
	index(snap_after.dom_r_apple_v4[0], '17.253.144.10') == 0 &&
	type(snap_after.dom_r_apple_v6) == 'array' && length(snap_after.dom_r_apple_v6) == 1 &&
	index(snap_after.dom_r_apple_v6[0], '2620:149:af0::10') == 0,
	'dynamic dnsmasq-populated domain IPs survive full table inet nimbus rebuild without DNS cache miss');

// Also verify lockdown transition preserves dom_r_apple_v4 so domain bypass continues working during lockdown!
let live_dom_lockdown = nft.apply_lockdown({
	nft_bin: nft_bin,
	output_path: work_dir + '/live_dom_lockdown.nft',
	uci: dom_uci_2
});
let snap_lockdown = nft.snapshot_dynamic_dom_sets({ nft_bin: nft_bin });
check(live_dom_lockdown.ok === true &&
	length(snap_lockdown.dom_r_apple_v4 || []) == 1 &&
	index(snap_lockdown.dom_r_apple_v4[0], '17.253.144.10') == 0,
	'transition to lockdown also preserves dynamic domain set elements');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up live dom snapshot test table');

// 4. Single-stack (ipv4_enable=0 / ipv6_enable=0), hijack_lan_dns (block & bypass device exclusion), and network context hardening
let v4_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/v4_only.nft',
	uci: {},
	ipv4_enable: '1',
	ipv6_enable: '0',
	proxy_local: '1',
	hijack_lan_dns: '1'
});
check(v4_only.ok === true &&
	index(v4_only.rules, 'chain prerouting_dns {') >= 0 &&
	index(v4_only.rules, 'tproxy ip6') < 0 &&
	index(v4_only.rules, 'meta nfproto != ipv4 return') >= 0 &&
	index(v4_only.rules, 'meta nfproto ipv4 udp sport 68 udp dport 67 return') >= 0 &&
	index(v4_only.rules, 'udp sport 546') < 0,
	'ipv6_enable=0 + hijack_lan_dns=1 + proxy_local=1 passes nft -c -f and omits IPv6 rules');

let v6_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/v6_only.nft',
	uci: {},
	ipv4_enable: '0',
	ipv6_enable: '1',
	proxy_local: '1',
	hijack_lan_dns: '1'
});
check(v6_only.ok === true &&
	index(v6_only.rules, 'tproxy ip to') < 0 &&
	index(v6_only.rules, 'meta nfproto != ipv6 return') >= 0 &&
	index(v6_only.rules, 'meta nfproto ipv6 udp sport 546 udp dport 547 return') >= 0 &&
	index(v6_only.rules, 'udp sport 68') < 0,
	'ipv4_enable=0 passes nft -c -f, injects meta nfproto != ipv6 guard, and omits IPv4 rules');

let dns_dev_mix = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/dns_dev_mix.nft',
	uci: {},
	mode: 'tproxy_redirect',
	hijack_lan_dns: '1',
	lan_device_mode: 'default_proxy',
	lan_devices: [
		{ enabled: '1', ip: '10.11.1.10', policy: 'block' },
		{ enabled: '1', ip: '10.11.1.50', policy: 'proxy' },
		{ enabled: '1', ip: '10.11.1.0/24', policy: 'bypass' }
	]
});
check(dns_dev_mix.ok === true &&
	index(dns_dev_mix.rules, 'ip saddr 10.11.1.10 return') >= 0 &&
	index(dns_dev_mix.rules, 'ip saddr 10.11.1.50 goto prerouting_dns_hijack') >= 0 &&
	index(dns_dev_mix.rules, 'ip saddr 10.11.1.0/24 return') >= 0,
	'prerouting_dns excludes both block and bypass devices while hijacking proxy devices');

let v4_only_lockdown = nft.apply_lockdown({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/v4_only_lockdown.nft',
	uci: {},
	ipv4_enable: '1',
	ipv6_enable: '0',
	lan_device_mode: 'default_proxy'
});
check(v4_only_lockdown.ok === true &&
	index(v4_only_lockdown.rules, 'meta nfproto != ipv4 return') >= 0 &&
	index(v4_only_lockdown.rules, 'ip6 daddr') < 0,
	'single-stack ipv6_enable=0 lockdown guards unmanaged IPv6 from reject');

// Network context @alias, >15-char, injection protection, WAN6 /128 stripping, and list device arrays
let net_alias_dir = work_dir + '/net_alias_uci';
check(common.ensure_dir(net_alias_dir, 0755), 'create net_alias_dir');
check(fs.writefile(net_alias_dir + '/network',
	"config interface 'lan'\n\tlist device 'br-lan'\n\tlist device 'eth0.20'\n\n" +
	"config interface 'lan6'\n\toption device '@lan'\n\n" +
	"config interface 'wan'\n\toption ipaddr '203.0.113.55/24'\n\n" +
	"config interface 'wan6'\n\toption ip6addr '2001:db8:dead::2/64'\n\toption ip6prefix '2001:db8:beef::/56'\n"
) != null, 'write network UCI fixture');

let ctx_net = nft.resolve_network_context({
	global: {
		topology: 'main',
		lan_interfaces: [ 'lan6', 'evil" }\nflush ruleset\n#', '..' ],
		wan_interfaces: [ 'wan', 'wan6' ]
	}
}, {
	uci_confdir: net_alias_dir,
	uci_savedir: net_alias_dir + '/.uci',
	ubus_dump: { interface: [] }
});
check(length(ctx_net.lan_ifaces) == 2 &&
	index(ctx_net.lan_ifaces, 'br-lan') >= 0 &&
	index(ctx_net.lan_ifaces, 'eth0.20') >= 0 &&
	index(ctx_net.wan_v6, '2001:db8:dead::2') >= 0 &&
	index(ctx_net.wan_v6, '2001:db8:dead::2/64') < 0 &&
	index(ctx_net.wan_v6, '2001:db8:beef::/56') >= 0,
	'resolve_network_context handles @alias, list device, injection rejection, and WAN6 /128 host vs ip6prefix');

check(nft.classify_ip_or_cidr('0.0.0.0/0') == null &&
	nft.classify_ip_or_cidr('::/0') == null &&
	nft.classify_ip_or_cidr('192.168.10.254/24')?.value == '192.168.10.0/24' &&
	nft.classify_ip_or_cidr('192.168.10.9/32')?.value == '192.168.10.9/32' &&
	nft.classify_ip_or_cidr('2001:0db8:0000:0000::1/064')?.value == '2001:db8::/64' &&
	nft.classify_ip_or_cidr('2001:0db8::9/128')?.value == '2001:db8::9/128',
	'classify_ip_or_cidr rejects /0 prefixes, masks host bits, preserves /32 & /128, and canonicalizes IPv6 notation');

// 5. Plan C proxy_local=1 (meta skgid, NTP 123, output chains ignore block & port rules)
let mock_group_file = work_dir + '/etc_group';
check(common.atomic_write(mock_group_file, 'root:x:0:\nnimbus:x:450:\n', 0644), 'seed mock /etc/group with nimbus gid 450');

let pl_on = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: work_dir + '/proxy_local_on.nft',
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	group_file: mock_group_file,
	access_rules: sample_acl_rules,
	source_entries: sample_sources,
	fakeip_v4: [ '198.18.0.0/15' ],
	fakeip_v6: [ 'fc00::/18' ]
});
check(pl_on.ok === true, 'live nft -f loads proxy_local=1 + Access Control rules in real kernel');
let out_tcp_pos = index(pl_on.rules, 'chain output_tcp {');
let out_udp_pos = index(pl_on.rules, 'chain output_udp {');
let out_tcp_blk = substr(pl_on.rules, out_tcp_pos, out_udp_pos - out_tcp_pos);
let out_udp_blk = substr(pl_on.rules, out_udp_pos);
check(index(out_tcp_blk, 'meta skgid 450 return') >= 0 &&
	index(out_tcp_blk, 'ip daddr @src_cn_ipv4_v4 return') >= 0 &&
	index(out_tcp_blk, 'ip daddr @dom_r_dom_v4 return') >= 0 &&
	index(out_tcp_blk, 'dom_r_list_dom') < 0 &&
	index(out_tcp_blk, 'rule_r_port') < 0 &&
	index(out_udp_blk, 'udp dport 123 return') >= 0 &&
	index(out_udp_blk, 'dom_r_list_dom') < 0,
	'output_tcp/output_udp enforce meta skgid 450 & NTP 123, honor IP/domain bypass & proxy, and ignore block/port rules');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up live proxy_local table');

// 6. Live Set hot-reload (`reload_sets`), `reload_iface_sets`, `get_counters` (including acl_blocked), and supernet poisoning guard
let live_src = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: work_dir + '/live_src.nft',
	uci: {},
	mode: 'tproxy_redirect',
	access_rules: [
		{ id: 'r_cn', enabled: '1', match_type: 'list', proto: 'all', list_id: 'cn_ipv4', policy: 'bypass' }
	],
	source_entries: {
		cn_ipv4: { format: 'ip', enabled: true, v4: [ '1.0.1.0/24' ], v6: [], domains: [] }
	}
});
check(live_src.ok === true, 'load live table with src_cn_ipv4_v4');

let reload_nonempty = nft.reload_sets({
	src_cn_ipv4_v4: [ '1.0.1.0/24', '1.0.2.0/24', '1.0.3.0/24', '8.8.8.0/24' ],
	src_cn_ipv4_v6: [ '2400:3200::/32' ]
}, {
	nft_bin: nft_bin,
	output_path: work_dir + '/list_sets.nft'
});
let set_json_path = work_dir + '/live_set_v4.json';
let rc_list_set = system([ '/bin/sh', '-c', 'out=$1; shift; exec "$@" >"$out" 2>&1', 'sh', set_json_path, nft_bin, '-j', 'list', 'set', 'inet', 'nimbus', 'src_cn_ipv4_v4' ]);
let merged_v4 = nft.parse_set_elem_count(fs.readfile(set_json_path) || '', 'src_cn_ipv4_v4');
check(reload_nonempty.ok === true && rc_list_set == 0 &&
	reload_nonempty.counts?.src_cn_ipv4_v4 == 4 &&
	reload_nonempty.counts?.src_cn_ipv4_v6 == 1 &&
	merged_v4.ok === true && merged_v4.count == 2,
	'reload_sets atomically reloads src_cn_ipv4_v4/v6 and reads auto-merged count via nft -j');

let live_ctrs = nft.get_counters({ nft_bin: nft_bin });
check(live_ctrs.ok === true &&
	live_ctrs.tcp_packets == 0 && live_ctrs.udp_packets == 0 &&
	live_ctrs.acl_blocked_packets == 0 && live_ctrs.acl_blocked_bytes == 0 &&
	live_ctrs.lockdown_rejected_packets == 0,
	'live get_counters queries tcp_proxied, udp_proxied, acl_blocked, and lockdown_dropped');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'delete live_src table');

let sample_counters_json = sprintf('%J', {
	nftables: [
		{ metainfo: { version: '1.1.1', json_schema_version: 1 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'tcp_proxied', packets: 152410, bytes: 184291020 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'udp_proxied', packets: 48920, bytes: 32910440 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'acl_blocked', packets: 128, bytes: 9720 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'lockdown_dropped', packets: 312, bytes: 24960 } }
	]
});
let parsed_named = nft.get_counters(sample_counters_json);
check(parsed_named.ok === true &&
	parsed_named.tcp_packets == 152410 &&
	parsed_named.udp_packets == 48920 &&
	parsed_named.acl_blocked_packets == 128 && parsed_named.acl_blocked_bytes == 9720 &&
	parsed_named.lockdown_rejected_packets == 312,
	'get_counters parses acl_blocked_packets and acl_blocked_bytes accurately');

// Supernet poisoning defense inside filter_source_ip_list + 2500-CIDR chunking performance + fw4 diagnostics
let poison_filtered = nft.filter_source_ip_list([ '1.0.0.0/1', '128.0.0.0/1', '198.0.0.0/8', '32.0.0.0/3', '1.0.1.0/24' ], 4);
check(length(poison_filtered) == 1 && poison_filtered[0] == '1.0.1.0/24',
	'filter_source_ip_list blocks supernet and reserved-overlapping CIDRs');

let big_v4 = [];
for (let i = 1; i <= 2500; i++)
	push(big_v4, sprintf('11.%d.%d.0/24', int(i / 256), i % 256));
let t0 = clock(true);
let big_script = nft.build_set_reload_script({ src_big_v4: big_v4 });
let t1 = clock(true);
let big_ms = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
check(length(big_script) > 10000 && big_ms < 2000 && index(big_script, ',\n\t') >= 0,
	sprintf('O(N) build_set_reload_script handles 2500 CIDRs quickly (%dms)', big_ms));

let fw_adv = nft.check_fw4_lan_input(
	{
		global: { topology: 'side', lan_interfaces: [ 'lan' ], ipv6_enable: '1' },
		dns: { hijack_lan_dns: '1' }
	},
	{
		lan_ifaces: [ 'br-lan' ],
		lan_v6: [],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'REJECT', syn_flood: '1', drop_invalid: '1' },
			z_disabled: { '.type': 'zone', name: 'lan_old', enabled: '0', network: [ 'lan' ], input: 'ACCEPT' },
			z_dev: { '.type': 'zone', name: 'lan_dev', device: [ 'br-*' ] }
		},
		dhcp_uci: {
			dm0: { '.type': 'dnsmasq', localservice: '1' }
		}
	}
);
check(length(fw_adv) == 4, 'check_fw4_lan_input detects zone REJECT, syn_flood, side drop_invalid, and IPv6 localservice');

// 7. Adversarial hardening regressions: proxy_local direct_dns :53 exemption, prerouting_dns @reserved return, Fake-IP & non-TCP/UDP/ICMP 0x20 leak guard, and dom_* expires=0 / exclude_dom_sets
let pl_direct_dns = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/pl_direct_dns.nft',
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	hijack_lan_dns: '1',
	acl_direct_dns: '8.8.8.8',
	access_rules: [
		{ id: 'r_dom_byp', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'cn.example.com' ], policy: 'bypass' }
	]
});
check(pl_direct_dns.ok === true &&
	index(pl_direct_dns.rules, 'ip daddr 8.8.8.8 tcp dport 53 return') >= 0 &&
	index(pl_direct_dns.rules, 'ip daddr 8.8.8.8 udp dport 53 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
	index(pl_direct_dns.rules, 'ip daddr @reserved_v4 return') >= 0 &&
	index(pl_direct_dns.rules, 'ct mark & 0x30 == 0x20 ip daddr @fakeip_v4 reject') < 0 &&
	index(pl_direct_dns.rules, 'ct mark & 0x30 == 0x20 ct direction original ct state related drop') >= 0 &&
	index(pl_direct_dns.rules, 'ct mark & 0x30 == 0x20 meta l4proto tcp reject with tcp reset') >= 0 &&
	index(pl_direct_dns.rules, 'ct mark & 0x30 == 0x20 meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited') >= 0,
	'proxy_local exempts acl_direct_dns :53, prerouting_dns exempts @reserved_v4/v6, and forward_acl seals related ICMP, pre-existing TCP, and non-ICMP 0x20 leaks');

let pl_fakeip_ula = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/pl_fakeip_ula.nft',
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: 'fd12:3456::1',
	fakeip_v4: [ '198.18.0.0/15' ],
	fakeip_v6: [ 'fc00::/18' ]
});
check(pl_fakeip_ula.ok === true &&
	index(pl_fakeip_ula.rules, 'fd12:3456::1') < 0 &&
	index(pl_fakeip_ula.rules, 'ct mark & 0x30 == 0x20 ip daddr @fakeip_v4 reject with icmpx type admin-prohibited') >= 0 &&
	index(pl_fakeip_ula.rules, 'ct mark & 0x30 == 0x20 ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited') >= 0,
	'forward_acl rejects Fake-IP non-TCP/UDP packets when Fake-IP is active and sanitize_host_ip rejects fd00::/7 ULA');

let exp_snap = nft.parse_dynamic_dom_snapshot({
	nftables: [
		{
			set: {
				table: 'nimbus',
				name: 'dom_r_test_v4',
				elem: [
					{ elem: { val: '1.1.1.1', expires: 0 } },
					{ elem: { val: '1.1.1.2', expires: 120.5 } }
				]
			}
		},
		{
			set: {
				table: 'nimbus',
				name: 'dom_r_excluded_v4',
				elem: [
					{ elem: { val: '9.9.9.9', expires: 600 } }
				]
			}
		}
	]
}, { dom_r_excluded_v4: true });
check(length(exp_snap.dom_r_test_v4 || []) == 1 &&
	exp_snap.dom_r_test_v4[0] == '1.1.1.2 timeout 2h expires 120s' &&
	exp_snap.dom_r_excluded_v4 == null,
	'parse_dynamic_dom_snapshot drops expires<=0 (no TTL resurrection), coerces float expires, and honors exclude_map');

// 8. Commit 3 hardening: sanitize_set_token type guard, missing source_entries guard, trusted IP list fast-path,
//    unchanged rules fast-skip, live counter preservation across rebuilds, and >8 dom_* terse pre-filtered snapshot
let threw_obj_tok = false;
try {
	nft.make_dom_set_names({ id: 'r_bad_obj' });
} catch (e) {
	threw_obj_tok = (index('' + e, 'sanitize_set_token: expected string or int id, got object') >= 0);
}
check(threw_obj_tok === true && nft.sanitize_set_token(42) == '42' && nft.sanitize_set_token('r-1') == 'r_1',
	'sanitize_set_token rejects object input immediately while accepting string and int IDs');

let missing_src_res = nft.apply_rules({
	nft_bin: nft_bin,
	dry_run: true,
	output_path: work_dir + '/missing_src.nft',
	uci: {
		global: { topology: 'main' },
		access: { enabled: '1', default_policy: 'proxy' },
		cn_ipv4: { '.type': 'list_source', enabled: '1', format: 'ip' },
		r_cn: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'cn_ipv4', policy: 'bypass' }
	}
});
let dom_only_no_src = nft.apply_rules({
	nft_bin: nft_bin,
	dry_run: true,
	output_path: work_dir + '/dom_only_no_src.nft',
	uci: {
		global: { topology: 'main' },
		access: { enabled: '1', default_policy: 'proxy' },
		ad_doms: { '.type': 'list_source', enabled: '1', format: 'domain' },
		r_dom_src: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'ad_doms', policy: 'block' }
	}
});
check(missing_src_res.ok === false && missing_src_res.code == common.ERR_INVALID_ARG &&
	index(missing_src_res.error || '', 'source_entries is required') >= 0 &&
	dom_only_no_src.ok === true,
	'apply_rules rejects missing source_entries for IP list rules while allowing domain-only list rules');

let trusted_rules = nft.generate_rules({
	uci: {},
	mode: 'tproxy_redirect',
	access_rules: [
		{ id: 'r_tr', enabled: '1', match_type: 'list', proto: 'all', list_id: 'fast_ip', policy: 'bypass' }
	],
	source_entries: {
		fast_ip: { format: 'ip', enabled: true, trusted: true, v4: [ '1.0.1.0/24', '1.0.2.0/23' ], v6: [ '2400:3200::/32' ] }
	}
});
check(index(trusted_rules, '1.0.1.0/24, 1.0.2.0/23') >= 0 && index(trusted_rules, '2400:3200::/32') >= 0,
	'generate_rules uses pre-validated arrays directly when src_data.trusted === true');

// Live kernel test: unchanged structural fast-skip + named counter preservation + reset_counters
let live_ctr_nft = work_dir + '/live_ctr_preserve.nft';
let ctr_uci_1 = {
	global: { topology: 'main', ipv4_enable: '1', ipv6_enable: '1' },
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
	r_blk1: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'ip', proto: 'all', ips: [ '198.51.100.77' ], policy: 'block' }
};
let ctr_apply_1 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: live_ctr_nft,
	mode: 'tproxy_redirect',
	uci: ctr_uci_1
});
check(ctr_apply_1.ok === true && ctr_apply_1.unchanged === false,
	'initial live apply_rules builds table and reports unchanged=false');

let ctr_apply_noop = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: live_ctr_nft,
	mode: 'tproxy_redirect',
	uci: ctr_uci_1
});
check(ctr_apply_noop.ok === true && ctr_apply_noop.unchanged === true,
	'second live apply_rules with identical structural rules and live table fast-skips nft -f (unchanged=true)');

// Seed non-zero counters directly in kernel via nft -f, while keeping structural rules.nft canonical on disk
let seed_ctr_script = replace(
	replace(fs.readfile(live_ctr_nft) || '', '\tcounter tcp_proxied {}', '\tcounter tcp_proxied { packets 77 bytes 8888 }'),
	'\tcounter acl_blocked {}', '\tcounter acl_blocked { packets 12 bytes 960 }'
);
let seed_ctr_tmp = work_dir + '/seed_ctr_tmp.nft';
check(common.atomic_write(seed_ctr_tmp, seed_ctr_script, 0600) &&
	system([ nft_bin, '-f', seed_ctr_tmp ]) == 0,
	'seed live kernel counters tcp_proxied=77/8888 and acl_blocked=12/960');
fs.unlink(seed_ctr_tmp);

let ctrs_seeded = nft.get_counters({ nft_bin: nft_bin });
check(ctrs_seeded.tcp_packets == 77 && ctrs_seeded.tcp_bytes == 8888 &&
	ctrs_seeded.acl_blocked_packets == 12 && ctrs_seeded.acl_blocked_bytes == 960,
	'get_counters reads seeded kernel named counters');

// Rebuild table with an added port rule -> counters MUST be preserved in kernel while out_path stays canonical
let ctr_uci_2 = {
	...ctr_uci_1,
	r_port2: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'port', proto: 'tcp', ports: [ '9443' ], policy: 'bypass' }
};
let ctr_apply_2 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: live_ctr_nft,
	mode: 'tproxy_redirect',
	uci: ctr_uci_2
});
let ctrs_after_rebuild = nft.get_counters({ nft_bin: nft_bin });
let committed_structural = fs.readfile(live_ctr_nft) || '';
check(ctr_apply_2.ok === true && ctr_apply_2.unchanged === false &&
	ctrs_after_rebuild.tcp_packets == 77 && ctrs_after_rebuild.tcp_bytes == 8888 &&
	ctrs_after_rebuild.acl_blocked_packets == 12 && ctrs_after_rebuild.acl_blocked_bytes == 960 &&
	index(committed_structural, '\tcounter tcp_proxied {}') >= 0 &&
	index(committed_structural, 'packets 77') < 0,
	'apply_rules rebuild preserves live named counters in kernel while committing clean canonical rules.nft');

// Subsequent identical call after counter-preserved rebuild still fast-skips!
let ctr_apply_noop2 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: live_ctr_nft,
	mode: 'tproxy_redirect',
	uci: ctr_uci_2
});
check(ctr_apply_noop2.ok === true && ctr_apply_noop2.unchanged === true,
	'apply_rules fast-skips after counter-preserved rebuild because committed rules.nft is canonical');

// Fresh start with reset_counters: true resets counters to 0
let ctr_apply_reset = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: live_ctr_nft,
	mode: 'tproxy_redirect',
	reset_counters: true,
	uci: ctr_uci_2
});
let ctrs_after_reset = nft.get_counters({ nft_bin: nft_bin });
check(ctr_apply_reset.ok === true && ctr_apply_reset.unchanged === false &&
	ctrs_after_reset.tcp_packets == 0 && ctrs_after_reset.tcp_bytes == 0 &&
	ctrs_after_reset.acl_blocked_packets == 0 && ctrs_after_reset.acl_blocked_bytes == 0,
	'apply_rules with reset_counters=true resets kernel named counters to 0');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up live counter preservation test table');

// Mock + live test: snapshot_dynamic_dom_sets with 10 (> 8) dom_* sets uses terse `nft -j -t list sets` + per-set `list set`
let mock_nft_cmds = [];
let terse_entries = [
	{ metainfo: { version: '1.1.1', json_schema_version: 1 } },
	{ set: { family: 'inet', table: 'nimbus', name: 'src_cn_ipv4_v4', type: 'ipv4_addr' } }
];
let target_10 = [];
for (let i = 1; i <= 10; i++) {
	let sname = sprintf('dom_r%d_v4', i);
	push(target_10, sname);
	push(terse_entries, { set: { family: 'inet', table: 'nimbus', name: sname, type: 'ipv4_addr' } });
}
push(target_10, 'dom_nonexistent_v4');

let snap_10 = nft.snapshot_dynamic_dom_sets({
	nft_bin: '/usr/sbin/nft',
	target_dom_sets: target_10,
	exclude_dom_sets: [ 'dom_r5_v4' ],
	runner: (argv) => {
		push(mock_nft_cmds, join(' ', argv));
		let cmd_str = join(' ', argv);
		if (cmd_str == '/usr/sbin/nft -j -t list sets table inet nimbus')
			return { rc: 0, output: sprintf('%J', { nftables: terse_entries }) };
		let m = match(cmd_str, /^\/usr\/sbin\/nft -j list set inet nimbus (dom_r([0-9]+)_v4)$/);
		if (m) {
			return {
				rc: 0,
				output: sprintf('%J', {
					nftables: [
						{ set: { table: 'nimbus', name: m[1], elem: [ { elem: { val: sprintf('203.0.113.%s', m[2]), expires: 300 } } ] } }
					]
				})
			};
		}
		return { rc: 1, output: 'unexpected command: ' + cmd_str };
	}
});
let saw_non_terse_sets = false;
for (let cstr in mock_nft_cmds) {
	if (index(cstr, 'list sets') >= 0 && index(cstr, '-j -t list sets') < 0)
		saw_non_terse_sets = true;
}
check(!saw_non_terse_sets &&
	length(mock_nft_cmds) == 10 &&
	mock_nft_cmds[0] == '/usr/sbin/nft -j -t list sets table inet nimbus' &&
	length(keys(snap_10)) == 9 &&
	snap_10.dom_r1_v4?.[0] == '203.0.113.1 timeout 2h expires 300s' &&
	snap_10.dom_r10_v4?.[0] == '203.0.113.10 timeout 2h expires 300s' &&
	snap_10.dom_r5_v4 == null,
	'snapshot_dynamic_dom_sets with >8 dom_* sets uses terse list sets + confirmed per-set queries and never dumps non-terse sets');

let empty_target_calls = 0;
let snap_empty = nft.snapshot_dynamic_dom_sets({
	target_dom_sets: [],
	runner: () => { empty_target_calls++; return { rc: 0, output: '' }; }
});
check(length(keys(snap_empty)) == 0 && empty_target_calls == 0,
	'snapshot_dynamic_dom_sets returns {} immediately without invoking nft when target_dom_sets is empty');

// 9. Track 1 regressions: fast_hash_hex token truncation, list_sets.nft & wan_sets.nft sidecar invalidation, and reload_sets trusted + No-Op Skip
let long_id_a = 'very_long_rule_identifier_exceeding_forty_characters_alpha';
let long_id_b = 'very_long_rule_identifier_exceeding_forty_characters_bravo';
let tok_a = nft.sanitize_set_token(long_id_a);
let tok_b = nft.sanitize_set_token(long_id_b);
check(length(tok_a) == 39 && length(tok_b) == 39 && tok_a != tok_b &&
	substr(tok_a, 27) == substr(common.fast_hash_hex(long_id_a), 0, 12),
	'sanitize_set_token truncates >40-char IDs deterministically using 12-char fast_hash_hex suffix');

let sidecar_dir = work_dir + '/sidecar_run';
check(common.ensure_dir(sidecar_dir, 0755), 'create sidecar_dir');
let sc_rules = sidecar_dir + '/rules.nft';
let sc_list_sets = sidecar_dir + '/list_sets.nft';
let sc_wan_sets = sidecar_dir + '/wan_sets.nft';
let sc_uci = {
	global: { topology: 'main', ipv4_enable: '1', ipv6_enable: '1' },
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
};
let sc_src = {
	cn_ipv4: { format: 'ip', enabled: true, trusted: true, v4: [ '1.0.1.0/24' ], v6: [], domains: [] }
};
let sc_acl = [
	{ id: 'r_cn', enabled: '1', match_type: 'list', proto: 'all', list_id: 'cn_ipv4', policy: 'bypass' }
];

let sc_apply_1 = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: sc_rules,
	mode: 'tproxy_redirect',
	uci: sc_uci,
	access_rules: sc_acl,
	source_entries: sc_src
});
check(sc_apply_1.ok === true && sc_apply_1.unchanged === false,
	'initial sidecar test apply_rules builds live table');

let sc_apply_noop = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: sc_rules,
	mode: 'tproxy_redirect',
	uci: sc_uci,
	access_rules: sc_acl,
	source_entries: sc_src
});
check(sc_apply_noop.ok === true && sc_apply_noop.unchanged === true,
	'apply_rules fast-skips when neither list_sets.nft nor wan_sets.nft exists');

// Hot-reload src_cn_ipv4_v4 via reload_sets (trusted: true) -> creates list_sets.nft & mutates live set
let rl_trusted_1 = nft.reload_sets({
	src_cn_ipv4_v4: [ '9.9.9.0/24', '8.8.4.0/24' ]
}, {
	nft_bin: nft_bin,
	trusted: true,
	output_path: sc_list_sets
});
check(rl_trusted_1.ok === true && rl_trusted_1.unchanged === false &&
	rl_trusted_1.counts?.src_cn_ipv4_v4 == 2 && fs.stat(sc_list_sets) != null,
	'reload_sets with trusted=true writes list_sets.nft and computes element counts');

// Second reload_sets with identical script fast-skips nft -f (unchanged=true)
let rl_runner_calls = [];
let rl_trusted_noop = nft.reload_sets({
	src_cn_ipv4_v4: [ '9.9.9.0/24', '8.8.4.0/24' ]
}, {
	nft_bin: nft_bin,
	trusted: true,
	output_path: sc_list_sets,
	runner: (argv) => {
		push(rl_runner_calls, join(' ', argv));
		return common.run_cmd_capture(argv, 5000, null);
	}
});
check(rl_trusted_noop.ok === true && rl_trusted_noop.unchanged === true &&
	rl_trusted_noop.counts?.src_cn_ipv4_v4 == 2 &&
	length(rl_runner_calls) == 1 && index(rl_runner_calls[0], 'list counters table inet nimbus') >= 0,
	'reload_sets fast-skips nft -f when script matches output_path and table inet nimbus exists');

// Presence of list_sets.nft MUST prevent apply_rules from falsely skipping, restore canonical set, and unlink list_sets.nft!
let sc_apply_after_list = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: sc_rules,
	mode: 'tproxy_redirect',
	uci: sc_uci,
	access_rules: sc_acl,
	source_entries: sc_src
});
let sc_set_json = sidecar_dir + '/set_after_list.json';
check(system([ '/bin/sh', '-c', 'out=$1; shift; exec "$@" >"$out" 2>&1', 'sh', sc_set_json, nft_bin, '-j', 'list', 'set', 'inet', 'nimbus', 'src_cn_ipv4_v4' ]) == 0,
	'dump src_cn_ipv4_v4 after sidecar-invalidated apply_rules');
let sc_set_raw = fs.readfile(sc_set_json) || '';
check(sc_apply_after_list.ok === true && sc_apply_after_list.unchanged === false &&
	fs.stat(sc_list_sets) == null &&
	index(sc_set_raw, '1.0.1.0') >= 0 && index(sc_set_raw, '9.9.9.0') < 0,
	'existing list_sets.nft prevents stale unchanged=true skip, restores canonical set in kernel, and gets unlinked');

// Presence of wan_sets.nft MUST also prevent apply_rules from skipping and get unlinked on apply!
let rl_wan_1 = nft.reload_iface_sets(sc_uci, {
	nft_bin: nft_bin,
	output_path: sc_wan_sets,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	wan_v4: [ '198.51.100.88' ]
});
check(rl_wan_1.ok === true && rl_wan_1.unchanged === false && fs.stat(sc_wan_sets) != null,
	'reload_iface_sets writes wan_sets.nft');
let rl_wan_noop = nft.reload_iface_sets(sc_uci, {
	nft_bin: nft_bin,
	output_path: sc_wan_sets,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	wan_v4: [ '198.51.100.88' ]
});
check(rl_wan_noop.ok === true && rl_wan_noop.unchanged === true,
	'reload_iface_sets fast-skips unchanged wan_sets.nft');

let sc_apply_after_wan = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: sc_rules,
	mode: 'tproxy_redirect',
	uci: sc_uci,
	access_rules: sc_acl,
	source_entries: sc_src
});
check(sc_apply_after_wan.ok === true && sc_apply_after_wan.unchanged === false &&
	fs.stat(sc_wan_sets) == null,
	'existing wan_sets.nft prevents stale unchanged=true skip and gets unlinked by apply_rules');

let sc_apply_clean_noop = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: sc_rules,
	mode: 'tproxy_redirect',
	uci: sc_uci,
	access_rules: sc_acl,
	source_entries: sc_src
});
check(sc_apply_clean_noop.ok === true && sc_apply_clean_noop.unchanged === true,
	'apply_rules resumes fast-skipping once sidecar nft files are unlinked');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up sidecar test table');

printf('test_nft_manager.uc: %d assertions passed\n', passed);
