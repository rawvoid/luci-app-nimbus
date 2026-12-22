#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as ac from 'access_config';
import * as nb from 'nft_builder';
import * as fw4_diag from 'fw4_diag';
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

function extract_chain(rules, name) {
	let hdr = sprintf('\tchain %s {\n', name);
	let s = index(rules, hdr);
	check(s >= 0, sprintf('extract_chain finds chain %s', name));
	let rest = substr(rules, s);
	let e = index(rest, '\n\t}');
	check(e >= 0, sprintf('extract_chain finds end of chain %s', name));
	return substr(rest, 0, e + 3);
}

function extract_set(rules, name) {
	let hdr = sprintf('\tset %s {\n', name);
	let s = index(rules, hdr);
	check(s >= 0, sprintf('extract_set finds set %s', name));
	let rest = substr(rules, s);
	let e = index(rest, '\n\t}');
	check(e >= 0, sprintf('extract_set finds end of set %s', name));
	return substr(rest, 0, e + 3);
}

function assert_rules_invariants(rules, mode, combo_desc, topo, has_fakeip) {
	check(index(rules, 'table inet nimbus\ndelete table inet nimbus\n') == 0,
		'idempotent header: ' + combo_desc);
	check(index(rules, 'elements = { }') < 0 && index(rules, 'elements = {}') < 0,
		'no empty elements = { }: ' + combo_desc);
	check(index(rules, 'fw4') < 0,
		'never touches fw4: ' + combo_desc);

	for (let sname in [ 'lan_ifaces', 'reserved_v4', 'reserved_v6', 'lan_v4', 'lan_v6' ]) {
		check(index(rules, 'set ' + sname + ' {') >= 0,
			sprintf('declares core set %s: %s', sname, combo_desc));
	}
	if (topo == 'main') {
		check(index(rules, 'set wan_v4 {') >= 0 && index(rules, 'set wan_v6 {') >= 0,
			'main topology declares wan_v4/wan_v6 sets: ' + combo_desc);
	} else {
		check(index(rules, 'set wan_v4 {') < 0 && index(rules, 'set wan_v6 {') < 0 &&
			index(rules, '@wan_v4') < 0 && index(rules, '@wan_v6') < 0,
			'side topology omits wan_v4/wan_v6 sets and references: ' + combo_desc);
	}
	if (has_fakeip) {
		check(index(rules, 'set fakeip_v4 {') >= 0 && index(rules, 'set fakeip_v6 {') >= 0,
			'non-empty fakeip declares fakeip_v4/fakeip_v6 sets: ' + combo_desc);
	}
	for (let cname in [ 'tcp_proxied', 'udp_proxied', 'acl_blocked' ]) {
		check(index(rules, 'counter ' + cname + ' {}') >= 0,
			sprintf('declares named counter %s: %s', cname, combo_desc));
	}
	check(index(rules, 'counter lockdown_dropped {}') < 0,
		'tproxy_redirect omits unused lockdown_dropped counter: ' + combo_desc);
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

	check(index(rules, 'chain prerouting_acl {') >= 0 && index(rules, 'chain prerouting_tcp {') >= 0 &&
		index(rules, 'chain prerouting_tproxy {') >= 0 &&
		index(rules, 'chain tproxy_udp_v4 {') < 0 &&
		index(rules, 'chain tproxy_udp_v6 {') < 0 &&
		index(rules, 'chain acl_mark_proxy {') < 0 &&
		index(rules, 'chain acl_traffic_eval_v4 {') >= 0 &&
		index(rules, 'chain acl_traffic_eval_v6 {') >= 0 &&
		index(rules, 'chain acl_traffic_eval {') >= 0,
		'tproxy_redirect has unified prerouting_acl, prerouting_tcp, prerouting_tproxy (no tproxy_udp_* or acl_mark_proxy), and family-split eval chains: ' + combo_desc);
	check(index(rules, 'type filter hook prerouting priority dstnat - 10; policy accept;') >= 0,
		'prerouting_acl runs at priority dstnat - 10 (before nf_nat_inet_fn @ -100): ' + combo_desc);
	check(index(rules, 'type nat hook prerouting priority dstnat + 3; policy accept;') >= 0,
		'prerouting_tcp runs at priority dstnat + 3 after prerouting_acl: ' + combo_desc);
	check(index(rules, 'type filter hook prerouting priority dstnat + 4; policy accept;') >= 0,
		'prerouting_tproxy runs at priority dstnat + 4 (after nf_nat_inet_fn @ -100): ' + combo_desc);
	check(index(rules, 'ct status dnat return') >= 0 &&
		index(rules, 'fib daddr type { local, broadcast, multicast, anycast } return') >= 0,
		'prerouting_acl/prerouting_tproxy protect dnat and local/broadcast/multicast/anycast destinations: ' + combo_desc);
	check(index(rules, 'ct mark set ct mark | ') < 0,
		'ct mark updates always clear 0x30 mask (& 0xffffffcf) before bitwise OR: ' + combo_desc);
}

// 1. Exhaustive matrix validation with real `nft -c -f`:
// {main, side} x {tproxy_redirect} x {proxy_local=0,1} x
// {default_policy=proxy,bypass,block} x {lan_device_mode=default_proxy,default_bypass}
let topologies = [ 'main', 'side' ];
let modes = [ 'tproxy_redirect' ];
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
						topology: topo,
						uci: {
							global: { proxy_local: pl },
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
					assert_rules_invariants(res.rules, mode, desc, topo, true);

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
							index(res.rules, '@wan_v4') >= 0 && index(res.rules, '@wan_v6') >= 0 &&
							index(res.rules, 'chain output_side_v6 {') < 0,
							'main topology populates wan sets and omits output_side_v6: ' + desc);
					}

					if (mode == 'tproxy_redirect') {
						// Device rules: bypass -> 0x10, proxy -> goto acl_traffic_eval, block -> 0x30 + 2-bit forward_acl (no acl_lan_proxy)
						let fwd_blk_pos = index(res.rules, 'chain forward_acl_block {');
						let fwd_pos = index(res.rules, 'chain forward_acl {');
						let fwd_blk = (fwd_pos >= 0) ? substr(res.rules, fwd_pos) : '';
						let bit20_pos = index(fwd_blk, 'ct mark & 0x20 == 0 return');
						let untrk_pos = index(fwd_blk, 'ct state invalid,untracked return');
						let bit10_pos = index(fwd_blk, 'ct mark & 0x10 != 0 goto forward_acl_block');
						let dnat_pos = index(fwd_blk, 'ct status dnat return');
						let rel_pos = index(fwd_blk, 'ct direction original ct state related drop');
						let fk4_pos = index(fwd_blk, 'ip daddr @fakeip_v4 reject with icmpx type admin-prohibited');
						let fk6_pos = index(fwd_blk, 'ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited');
						let tcp_rst_pos = index(fwd_blk, 'meta l4proto tcp reject with tcp reset');
						let non_icmp_pos = index(fwd_blk, 'meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited');
						check(index(res.rules, 'ether saddr aa:bb:cc:dd:ee:01 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:02 goto acl_traffic_eval') >= 0 &&
							index(res.rules, 'chain acl_lan_proxy {') < 0 &&
							index(res.rules, 'ether saddr aa:bb:cc:dd:ee:03 ct mark set ct mark & 0xffffffcf | 0x30 return') >= 0 &&
							fwd_blk_pos >= 0 && fwd_pos > fwd_blk_pos &&
							bit20_pos >= 0 && untrk_pos > bit20_pos && bit10_pos > untrk_pos &&
							dnat_pos > bit10_pos && rel_pos > dnat_pos &&
							fk4_pos > rel_pos && fk6_pos > fk4_pos &&
							tcp_rst_pos > fk6_pos && non_icmp_pos > tcp_rst_pos &&
							index(res.rules, 'meta l4proto tcp counter name "acl_blocked" reject with tcp reset') >= 0,
							'device bypass/proxy/block (direct goto acl_traffic_eval, no acl_lan_proxy) and 2-bit early-exit forward_acl generated in strict order: ' + desc);

						// Verify hoisted ct mark fastpath, invalid/untracked guard, and LAN & router local destinations return BEFORE device block rules!
						let pre_acl_blk = extract_chain(res.rules, 'prerouting_acl');
						let pre_rep_pos = index(pre_acl_blk, 'ct direction reply return');
						let pre_ctm_pos = index(pre_acl_blk, 'ct mark & 0x30 != 0 return');
						let pre_outm_pos = index(pre_acl_blk, 'meta mark 0xff return');
						let pre_inv_pos = index(pre_acl_blk, 'ct state invalid,untracked return');
						let pre_fib_pos = index(pre_acl_blk, 'fib daddr type { local, broadcast, multicast, anycast } return');
						check(pre_rep_pos >= 0 && pre_ctm_pos > pre_rep_pos && pre_outm_pos > pre_ctm_pos &&
							pre_inv_pos > pre_outm_pos && pre_fib_pos > pre_inv_pos &&
							pre_fib_pos < index(pre_acl_blk, 'ether saddr aa:bb:cc:dd:ee:03') &&
							index(pre_acl_blk, 'ip daddr @lan_v4 return') <
							index(pre_acl_blk, 'ether saddr aa:bb:cc:dd:ee:03'),
							'prerouting_acl hoists cached ct mark before outbound_mark/invalid and router local & LAN subnets return before LAN device block rules: ' + desc);

						if (pl == '1') {
							let m_tp = extract_chain(res.rules, 'prerouting_tproxy');
							check(index(res.rules, 'chain output_tcp_eval_v4 {') >= 0 &&
								index(res.rules, 'chain output_tcp_eval_v6 {') >= 0 &&
								index(res.rules, 'chain output_tcp {') >= 0 &&
								index(res.rules, 'chain output_udp_eval_v4 {') >= 0 &&
								index(res.rules, 'chain output_udp_eval_v6 {') >= 0 &&
								index(res.rules, 'chain output_udp {') >= 0 &&
								index(res.rules, 'chain acl_proxy_udp {') >= 0 &&
								index(m_tp, 'meta mark 0x1 iifname "lo" goto acl_proxy_udp') >= 0 &&
								index(m_tp, '\t\tgoto acl_proxy_udp\n\t}') >= 0 &&
								index(res.rules, 'iifname "lo" meta l4proto udp') < 0,
								'proxy_local=1 generates family-split output_tcp/output_udp, shared 3-line acl_proxy_udp, and mark-first lo UDP TPROXY sink: ' + desc);
						} else {
							let m_tp = extract_chain(res.rules, 'prerouting_tproxy');
							check(index(res.rules, 'chain output_tcp {') < 0 &&
								index(res.rules, 'chain output_udp {') < 0 &&
								index(res.rules, 'chain acl_proxy_udp {') < 0 &&
								index(res.rules, 'iifname "lo"') < 0 &&
								index(m_tp, 'meta nfproto ipv4 meta l4proto udp tproxy ip to :7892 meta mark set 0x1 counter name "udp_proxied" accept') >= 0 &&
								index(m_tp, 'meta nfproto ipv6 meta l4proto udp tproxy ip6 to :7892 meta mark set 0x1 counter name "udp_proxied" accept') >= 0 &&
								index(m_tp, '\t\tdrop\n\t}') >= 0,
								'proxy_local=0 omits output chains & acl_proxy_udp and inlines 3-line TPROXY+drop at prerouting_tproxy tail: ' + desc);
						}
					}
				}
			}
		}
	}
}
check(matrix_count == 24, 'tested all 24 primary Access Control matrix combinations');

// 1b. Static guard validation with real `nft -c -f` and live load + counter check
let sg_check = nft.apply_static_guard({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/static_guard_check.nft'
});
let sg_in = extract_chain(sg_check.rules, 'input_guard_dns');
let sg_fwd = extract_chain(sg_check.rules, 'forward_guard');
let sg_fwd_icmp6 = index(sg_fwd, 'meta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return');
let sg_fwd_dns_tcp = index(sg_fwd, 'meta l4proto tcp th dport 53 counter name "lockdown_dropped" reject with tcp reset');
let sg_fwd_dns_udp = index(sg_fwd, 'meta l4proto udp th dport 53 counter name "lockdown_dropped" reject with icmpx type admin-prohibited');
let sg_fwd_rfc1918 = index(sg_fwd, 'ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return');
let sg_fwd_v6_priv = index(sg_fwd, 'ip6 daddr { fd00::/8, fe80::/10, ff00::/8 } return');
check(sg_check.ok === true && sg_check.static_guard === true &&
	index(sg_check.rules, 'counter lockdown_dropped {}') >= 0 &&
	index(sg_in, 'type filter hook input priority filter - 1; policy accept;') >= 0 &&
	index(sg_in, 'iifname "lo" return') >= 0 &&
	index(sg_in, 'ct direction reply return') >= 0 &&
	index(sg_in, 'meta l4proto tcp th dport 53 counter name "lockdown_dropped" reject with tcp reset') >= 0 &&
	index(sg_in, 'meta l4proto udp th dport 53 counter name "lockdown_dropped" reject with icmpx type admin-prohibited') >= 0 &&
	index(sg_fwd, 'type filter hook forward priority filter - 1; policy accept;') >= 0 &&
	sg_fwd_icmp6 >= 0 &&
	sg_fwd_dns_tcp > sg_fwd_icmp6 &&
	sg_fwd_dns_udp > sg_fwd_dns_tcp &&
	sg_fwd_rfc1918 > sg_fwd_dns_udp &&
	sg_fwd_v6_priv > sg_fwd_rfc1918 &&
	index(sg_fwd, 'fc00::/7') < 0 &&
	index(sg_fwd, 'meta l4proto tcp counter name "lockdown_dropped" reject with tcp reset') >= 0 &&
	index(sg_fwd, 'counter name "lockdown_dropped" reject with icmpx type admin-prohibited') >= 0,
	'static guard passes nft -c -f, blocks non-lo and forwarded DNS:53 before private returns, blocks public forwarding (excluding fc00::/18 Fake-IP), and preserves router management/lo');

let sg_live = nft.apply_static_guard({
	nft_bin: nft_bin,
	output_path: work_dir + '/static_guard_live.nft'
});
let sg_ctrs = nft.get_counters({ nft_bin: nft_bin });
check(sg_live.ok === true && nft.table_exists({ nft_bin: nft_bin }) === true &&
	sg_ctrs.ok === true && sg_ctrs.lockdown_rejected_packets == 0,
	'static guard loads live into kernel and exposes lockdown_dropped counter');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up live static guard test table');

// 2. Priority ordering (First-Match Wins), access.enabled='0' fallback, and default_bypass short-circuit
let order_res = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/rule_order.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: { lan_interfaces: [ 'lan' ] },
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
		global: { lan_interfaces: [ 'lan' ] },
		access: { enabled: '0', default_policy: 'block', lan_device_mode: 'default_proxy' },
		r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'port', proto: 'tcp', ports: [ '443' ], policy: 'bypass' }
	}
});
check(disabled_acc.ok === true &&
	index(disabled_acc.rules, 'rule_r_blk') < 0 &&
	index(disabled_acc.rules, 'chain forward_acl') >= 0 &&
	index(disabled_acc.rules, 'ct mark set ct mark & 0xffffffcf | 0x30 return') >= 0,
	'access.enabled=0 skips access_rule entries while honoring access.default_policy=block');

// default_bypass without proxy/block device rules omits empty Hook chains while preserving interface sets & named counters
let sc_bypass = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/sc_bypass.nft',
	uci: {},
	mode: 'tproxy_redirect',
	hijack_lan_dns: '1',
	lan_device_mode: 'default_bypass',
	lan_devices: [
		{ enabled: '1', mac: '78:2E:03:53:00:2F', policy: 'bypass' }
	]
});
check(sc_bypass.ok === true &&
	index(sc_bypass.rules, 'chain acl_traffic_eval') < 0 &&
	index(sc_bypass.rules, 'chain prerouting_dns') < 0 &&
	index(sc_bypass.rules, 'chain prerouting_acl') < 0 &&
	index(sc_bypass.rules, 'chain prerouting_tcp') < 0 &&
	index(sc_bypass.rules, 'chain prerouting_tproxy') < 0 &&
	index(sc_bypass.rules, 'chain forward_acl') < 0 &&
	index(sc_bypass.rules, 'set reserved_v4 {') < 0 &&
	index(sc_bypass.rules, 'set lan_ifaces {') >= 0 &&
	index(sc_bypass.rules, 'set lan_v4 {') >= 0 &&
	index(sc_bypass.rules, 'set lan_v6 {') >= 0 &&
	index(sc_bypass.rules, 'set wan_v4 {') >= 0 &&
	index(sc_bypass.rules, 'set wan_v6 {') >= 0 &&
	index(sc_bypass.rules, 'counter tcp_proxied {}') >= 0,
	'default_bypass without active proxy/block device rules omits empty Hook chains while keeping hotplug iface sets & counters');

// 3. Live dynamic domain set (`dom_<id>_v4` / `dom_<id>_v6`) snapshot preservation across `apply_rules` rebuilds!
let dom_uci = {
	global: {},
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

check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up live dom snapshot test table');

// 4. Dual-stack hijack_lan_dns + proxy_local, hijack_lan_dns (block & bypass device exclusion), and network context hardening
let dual_dns_pl = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/dual_dns_pl.nft',
	uci: {},
	proxy_local: '1',
	hijack_lan_dns: '1'
});
check(dual_dns_pl.ok === true &&
	index(dual_dns_pl.rules, 'chain prerouting_dns {') >= 0 &&
	index(dual_dns_pl.rules, 'tproxy ip to') >= 0 &&
	index(dual_dns_pl.rules, 'tproxy ip6 to') >= 0 &&
	index(dual_dns_pl.rules, 'meta nfproto ipv4 udp sport 68 udp dport 67 return') >= 0 &&
	index(dual_dns_pl.rules, 'meta nfproto ipv6 udp sport 546 udp dport 547 return') >= 0,
	'always-dual-stack hijack_lan_dns=1 + proxy_local=1 passes nft -c -f with IPv4 and IPv6 rules');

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
let out_tcp_eval_pos = index(pl_on.rules, 'chain output_tcp_eval_v4 {');
let out_tcp_pos = index(pl_on.rules, 'chain output_tcp {');
let out_udp_eval_pos = index(pl_on.rules, 'chain output_udp_eval_v4 {');
let out_udp_pos = index(pl_on.rules, 'chain output_udp {');
let out_tcp_blk = substr(pl_on.rules, out_tcp_eval_pos, out_udp_eval_pos - out_tcp_eval_pos);
let out_udp_blk = substr(pl_on.rules, out_udp_eval_pos);
check(out_tcp_eval_pos >= 0 && out_tcp_pos > out_tcp_eval_pos &&
	out_udp_eval_pos > out_tcp_pos && out_udp_pos > out_udp_eval_pos &&
	index(out_tcp_blk, 'meta skgid 450 return') >= 0 &&
	index(out_tcp_blk, 'ip daddr @src_cn_ipv4_v4 return') >= 0 &&
	index(out_tcp_blk, 'ip daddr @dom_r_dom_v4 return') >= 0 &&
	index(out_tcp_blk, 'dom_r_list_dom') < 0 &&
	index(out_tcp_blk, 'rule_r_port') < 0 &&
	index(out_udp_blk, 'udp dport 123 return') >= 0 &&
	index(out_udp_blk, 'dom_r_list_dom') < 0,
	'output_tcp/output_udp enforce meta skgid 450 & NTP 123, honor IP/domain bypass & proxy in family-split subchains, and ignore block/port rules');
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
function parse_set_elem_count(raw_input, expected_name) {
	let parsed = null;
	if (type(raw_input) == 'string') {
		if (length(trim(raw_input)) == 0)
			return { ok: false, count: null };
		try {
			parsed = json(raw_input);
		} catch (e) {
			return { ok: false, count: null };
		}
	} else if (type(raw_input) == 'object') {
		parsed = raw_input;
	} else {
		return { ok: false, count: null };
	}

	let entries = parsed?.nftables;
	if (type(entries) != 'array')
		return { ok: false, count: null };

	for (let entry in entries) {
		let s = entry?.set;
		if (type(s) != 'object')
			continue;
		if (s.table != null && s.table != 'nimbus')
			continue;
		if (expected_name != null && s.name != expected_name)
			continue;
		let count = (type(s.elem) == 'array') ? length(s.elem) : 0;
		return { ok: true, count: count };
	}

	return { ok: false, count: null };
}

let merged_v4 = parse_set_elem_count(fs.readfile(set_json_path) || '', 'src_cn_ipv4_v4');
check(reload_nonempty.ok === true && rc_list_set == 0 &&
	reload_nonempty.counts?.src_cn_ipv4_v4 == 4 &&
	reload_nonempty.counts?.src_cn_ipv4_v6 == 1 &&
	merged_v4.ok === true && merged_v4.count == 2,
	'reload_sets atomically reloads src_cn_ipv4_v4/v6 and reads auto-merged count via nft -j');

let live_ctrs = nft.get_counters({ nft_bin: nft_bin });
check(live_ctrs.ok === true &&
	live_ctrs.tcp_connections == 0 && !exists(live_ctrs, 'tcp_packets') && !exists(live_ctrs, 'tcp_bytes') &&
	live_ctrs.udp_packets == 0 &&
	live_ctrs.acl_blocked_packets == 0 && live_ctrs.acl_blocked_bytes == 0 &&
	live_ctrs.lockdown_rejected_packets == 0,
	'live get_counters queries tcp_proxied (as tcp_connections), udp_proxied, acl_blocked, and lockdown_dropped');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'delete live_src table');

// Verify reload_sets remains strictly single-batch atomic on nft -f failure (no two-step flush+add fallback)
let reload_fail_cmds = [];
let reload_fail_res = nft.reload_sets({
	src_cn_ipv4_v4: [ '1.0.1.0/24', '1.0.2.0/24' ]
}, {
	nft_bin: '/usr/sbin/nft',
	force_apply: true,
	output_path: work_dir + '/list_sets_fail.nft',
	runner: (argv) => {
		push(reload_fail_cmds, join(' ', argv));
		return { rc: 1, output: 'Error: Could not process rule: File exists (interval overlap)' };
	}
});
check(reload_fail_res.ok === false && length(reload_fail_cmds) == 1 &&
	index(reload_fail_cmds[0], '/usr/sbin/nft -f ') == 0 &&
	fs.stat(work_dir + '/list_sets_fail.nft') == null,
	'reload_sets stays strictly single-batch atomic on nft -f error without two-step flush+add fallback');

let sample_counters_json = sprintf('%J', {
	nftables: [
		{ metainfo: { version: '1.1.1', json_schema_version: 1 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'tcp_proxied', packets: 15241, bytes: 914460 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'udp_proxied', packets: 48920, bytes: 32910440 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'acl_blocked', packets: 128, bytes: 9720 } },
		{ counter: { family: 'inet', table: 'nimbus', name: 'lockdown_dropped', packets: 312, bytes: 24960 } }
	]
});
let parsed_named = nft.parse_counters(sample_counters_json);
check(parsed_named.ok === true &&
	parsed_named.tcp_connections == 15241 && !exists(parsed_named, 'tcp_packets') && !exists(parsed_named, 'tcp_bytes') &&
	parsed_named.udp_packets == 48920 &&
	parsed_named.acl_blocked_packets == 128 && parsed_named.acl_blocked_bytes == 9720 &&
	parsed_named.lockdown_rejected_packets == 312,
	'parse_counters maps tcp_proxied to tcp_connections and parses udp/acl_blocked/lockdown counters accurately');

// Supernet poisoning defense inside filter_source_ip_list + 2500-CIDR chunking performance + fw4 diagnostics
let poison_filtered = nb.filter_source_ip_list([ '1.0.0.0/1', '128.0.0.0/1', '198.0.0.0/8', '32.0.0.0/3', '1.0.1.0/24' ], 4);
check(length(poison_filtered) == 1 && poison_filtered[0] == '1.0.1.0/24',
	'filter_source_ip_list blocks supernet and reserved-overlapping CIDRs');

let big_v4 = [];
for (let i = 1; i <= 2500; i++)
	push(big_v4, sprintf('11.%d.%d.0/24', int(i / 256), i % 256));
let t0 = clock(true);
let big_script = nb.build_set_reload_script({ src_big_v4: big_v4 });
let t1 = clock(true);
let big_ms = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
check(length(big_script) > 10000 && big_ms < 2000 && index(big_script, ',\n\t') >= 0,
	sprintf('O(N) build_set_reload_script handles 2500 CIDRs quickly (%dms)', big_ms));

let fw_adv = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '1' }
	},
	{
		topology: 'side',
		kernel_ipv6: true,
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
check(length(fw_adv) == 4, 'check_system_policies detects zone REJECT, syn_flood, side drop_invalid, and IPv6 localservice');

let fw_adv_no_v6 = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '1' }
	},
	{
		topology: 'side',
		kernel_ipv6: false,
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
check(length(fw_adv_no_v6) == 3, 'check_system_policies skips IPv6 localservice warning when kernel IPv6 is disabled');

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
let pl_fwd_blk = substr(pl_direct_dns.rules, index(pl_direct_dns.rules, 'chain forward_acl {'));
check(pl_direct_dns.ok === true &&
	index(pl_direct_dns.rules, 'set fakeip_v4 {') < 0 &&
	index(pl_direct_dns.rules, 'set fakeip_v6 {') < 0 &&
	index(pl_direct_dns.rules, 'ip daddr 8.8.8.8 tcp dport 53 return') >= 0 &&
	index(pl_direct_dns.rules, 'ip daddr 8.8.8.8 udp dport 53 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
	index(pl_direct_dns.rules, 'ip daddr @reserved_v4 return') >= 0 &&
	index(pl_fwd_blk, 'ct mark & 0x30 != 0x20 return') >= 0 &&
	index(pl_fwd_blk, 'ct state invalid,untracked return') >= 0 &&
	index(pl_fwd_blk, 'ct status dnat return') >= 0 &&
	index(pl_fwd_blk, 'ip daddr @fakeip_v4 reject') < 0 &&
	index(pl_fwd_blk, 'ct direction original ct state related drop') >= 0 &&
	index(pl_fwd_blk, 'meta l4proto tcp reject with tcp reset') >= 0 &&
	index(pl_fwd_blk, 'meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited') >= 0,
	'proxy_local exempts acl_direct_dns :53, omits empty fakeip sets, prerouting_dns exempts @reserved_v4/v6, and forward_acl includes invalid/untracked + dnat exemptions');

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
let pl_rfc1918_dns = nb.generate_rules({
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: '192.168.1.1'
});
let pl_linklocal_dns = nb.generate_rules({
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: '169.254.1.1'
});
let pl_bench_dns = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/pl_bench_dns.nft',
	uci: {},
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: '198.18.0.5'
});
let ula_fwd_blk = substr(pl_fakeip_ula.rules, index(pl_fakeip_ula.rules, 'chain forward_acl {'));
check(pl_fakeip_ula.ok === true &&
	index(pl_fakeip_ula.rules, 'fd12:3456::1') < 0 &&
	index(pl_rfc1918_dns, '192.168.1.1') < 0 &&
	index(pl_linklocal_dns, '169.254.1.1') < 0 &&
	pl_bench_dns.ok === true &&
	index(pl_bench_dns.rules, 'ip daddr 198.18.0.5 tcp dport 53 return') >= 0 &&
	index(pl_bench_dns.rules, 'ip daddr 198.18.0.5 udp dport 53 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
	index(ula_fwd_blk, 'ct mark & 0x30 != 0x20 return') >= 0 &&
	index(ula_fwd_blk, 'ip daddr @fakeip_v4 reject with icmpx type admin-prohibited') >= 0 &&
	index(ula_fwd_blk, 'ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited') >= 0,
	'forward_acl rejects Fake-IP non-TCP/UDP packets; acl_direct_dns uses validate_upstream_dns_ip (rejecting 169.254.x, allowing 198.18.x) and omits reserved-shadowed ULA/RFC1918 rules');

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
	ac.make_dom_set_names({ id: 'r_bad_obj' });
} catch (e) {
	threw_obj_tok = (index('' + e, 'sanitize_set_token: expected string or int id, got object') >= 0);
}
check(threw_obj_tok === true && ac.sanitize_set_token(42) == '42' && ac.sanitize_set_token('r-1') == 'r_1',
	'sanitize_set_token rejects object input immediately while accepting string and int IDs');

let missing_src_res = nft.apply_rules({
	nft_bin: nft_bin,
	dry_run: true,
	output_path: work_dir + '/missing_src.nft',
	uci: {
		global: {},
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
		global: {},
		access: { enabled: '1', default_policy: 'proxy' },
		ad_doms: { '.type': 'list_source', enabled: '1', format: 'domain' },
		r_dom_src: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'ad_doms', policy: 'block' }
	}
});
check(missing_src_res.ok === false && missing_src_res.code == common.ERR_INVALID_ARG &&
	index(missing_src_res.error || '', 'source_entries is required') >= 0 &&
	dom_only_no_src.ok === true,
	'apply_rules rejects missing source_entries for IP list rules while allowing domain-only list rules');

let trusted_rules = nb.generate_rules({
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
	global: {},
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
check(ctrs_seeded.tcp_connections == 77 && !exists(ctrs_seeded, 'tcp_packets') && !exists(ctrs_seeded, 'tcp_bytes') &&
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
	ctrs_after_rebuild.tcp_connections == 77 &&
	ctrs_after_rebuild.acl_blocked_packets == 12 && ctrs_after_rebuild.acl_blocked_bytes == 960 &&
	index(ctr_apply_2.rules, 'counter tcp_proxied { packets 77 bytes 0 }') >= 0 &&
	index(committed_structural, '\tcounter tcp_proxied {}') >= 0 &&
	index(committed_structural, 'packets 77') < 0,
	'apply_rules rebuild preserves live named counters (tcp_proxied as packets-only connection count) while committing clean canonical rules.nft');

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
	ctrs_after_reset.tcp_connections == 0 &&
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
let tok_a = ac.sanitize_set_token(long_id_a);
let tok_b = ac.sanitize_set_token(long_id_b);
check(length(tok_a) == 39 && length(tok_b) == 39 && tok_a != tok_b &&
	substr(tok_a, 27) == substr(common.fast_hash_hex(long_id_a), 0, 12),
	'sanitize_set_token truncates >40-char IDs deterministically using 12-char fast_hash_hex suffix');

let sidecar_dir = work_dir + '/sidecar_run';
check(common.ensure_dir(sidecar_dir, 0755), 'create sidecar_dir');
let sc_rules = sidecar_dir + '/rules.nft';
let sc_list_sets = sidecar_dir + '/list_sets.nft';
let sc_wan_sets = sidecar_dir + '/wan_sets.nft';
let sc_uci = {
	global: {},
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

// 10. Dataplane optimization regressions: lifecycle Set pruning, single-family ip_list, fast-path promotion,
//     4-state (has_lan_proxy, has_any_block) hot-reload mark closure, empty Hook omission, and output_udp Fake-IP fast-path
let fam_uci = {
	global: { proxy_local: '1' },
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
	cn_v4: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv4' },
	cn_v6: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv6' },
	custom_auto: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'auto' },
	r_v4: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'list', list_id: 'cn_v4', policy: 'bypass' },
	r_v6: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'list', list_id: 'cn_v6', policy: 'bypass' },
	r_auto: { '.type': 'access_rule', '.index': 2, enabled: '1', match_type: 'list', list_id: 'custom_auto', policy: 'bypass' }
};
let fam_sources = {
	cn_v4: { format: 'ip', family: 'ipv4', enabled: true, v4: [ '1.0.1.0/24' ], v6: [] },
	cn_v6: { format: 'ip', family: 'ipv6', enabled: true, v4: [], v6: [ '2400:3200::/32' ] },
	custom_auto: { format: 'ip', family: 'auto', enabled: true, v4: [], v6: [] }
};
let fam_res = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/fam_side.nft',
	mode: 'tproxy_redirect',
	topology: 'side',
	uci: fam_uci,
	source_entries: fam_sources,
	fakeip_v4: [ '198.18.0.0/15' ]
});
check(fam_res.ok === true &&
	index(fam_res.rules, 'set wan_v4 {') < 0 && index(fam_res.rules, 'set wan_v6 {') < 0 &&
	index(fam_res.rules, 'set fakeip_v4 {') >= 0 && index(fam_res.rules, 'set fakeip_v6 {') < 0 &&
	index(fam_res.rules, 'set src_cn_v4_v4 {') >= 0 && index(fam_res.rules, 'set src_cn_v4_v6 {') < 0 &&
	index(fam_res.rules, 'set src_cn_v6_v6 {') >= 0 && index(fam_res.rules, 'set src_cn_v6_v4 {') < 0 &&
	index(fam_res.rules, 'set src_custom_auto_v4 {') >= 0 && index(fam_res.rules, 'set src_custom_auto_v6 {') >= 0 &&
	index(fam_res.rules, 'chain acl_lan_proxy {') < 0,
	'side router + single-family ip_list + v4-only fakeip prunes wan_*, fakeip_v6, unused opposite-family src_*, and acl_lan_proxy');

// Check family-split subchains contain only matching family sets & no opposite-family rules
let ev4_blk = extract_chain(fam_res.rules, 'acl_traffic_eval_v4');
let ev6_blk = extract_chain(fam_res.rules, 'acl_traffic_eval_v6');
let out_tcp_v4_blk = extract_chain(fam_res.rules, 'output_tcp_eval_v4');
let out_tcp_v6_blk = extract_chain(fam_res.rules, 'output_tcp_eval_v6');
let out_udp_v4_blk = extract_chain(fam_res.rules, 'output_udp_eval_v4');
let out_udp_v6_blk = extract_chain(fam_res.rules, 'output_udp_eval_v6');
check(index(ev4_blk, '@fakeip_v4') >= 0 && index(ev4_blk, '@src_cn_v4_v4') >= 0 &&
	index(ev4_blk, '@src_cn_v6') < 0 && index(ev4_blk, 'ip6 ') < 0 &&
	index(ev6_blk, '@fakeip_v6') < 0 && index(ev6_blk, '@src_cn_v6_v6') >= 0 &&
	index(ev6_blk, '@src_cn_v4') < 0 && index(ev6_blk, 'ip daddr') < 0 &&
	index(out_tcp_v4_blk, '@src_cn_v4_v4') >= 0 && index(out_tcp_v4_blk, '@src_cn_v6') < 0 &&
	index(out_tcp_v6_blk, '@src_cn_v6_v6') >= 0 && index(out_tcp_v6_blk, '@src_cn_v4') < 0 &&
	index(out_udp_v4_blk, '@src_cn_v4_v4') >= 0 && index(out_udp_v4_blk, '@src_cn_v6') < 0 &&
	index(out_udp_v6_blk, '@src_cn_v6_v6') >= 0 && index(out_udp_v6_blk, '@src_cn_v4') < 0,
	'acl_traffic_eval_v4/v6 and output_tcp/udp_eval_v4/v6 isolate IPv4/IPv6 single-family sets cleanly');

// Check prerouting_acl (-110) & prerouting_tproxy (-96) ordering when no active lan_device rules & proxy_local=1:
let fam_pre = extract_chain(fam_res.rules, 'prerouting_acl');
let p_iif = index(fam_pre, 'iifname != @lan_ifaces return');
let p_dnat = index(fam_pre, 'ct status dnat return');
let p_rep = index(fam_pre, 'ct direction reply return');
let p_0x10 = index(fam_pre, 'ct mark & 0x30 == 0x10 return');
let p_0x20 = index(fam_pre, 'ct mark & 0x30 == 0x20 return');
let p_outm = index(fam_pre, 'meta mark 0xff return');
let p_inv = index(fam_pre, 'ct state invalid,untracked return');
let p_fib = index(fam_pre, 'fib daddr type { local, broadcast, multicast, anycast } return');
let p_eval = index(fam_pre, '\t\tgoto acl_traffic_eval\n\t}');
let fam_tp = extract_chain(fam_res.rules, 'prerouting_tproxy');
let tp_udp = index(fam_tp, 'meta l4proto != udp return');
let tp_lo = index(fam_tp, 'meta mark 0x1 iifname "lo" goto acl_proxy_udp');
let tp_neq = index(fam_tp, 'ct mark & 0x30 != 0x20 return');
let tp_inv = index(fam_tp, 'ct state invalid,untracked return');
let tp_iif = index(fam_tp, 'iifname != @lan_ifaces return');
let tp_dnat = index(fam_tp, 'ct status dnat return');
let tp_rep = index(fam_tp, 'ct direction reply return');
let tp_outm = index(fam_tp, 'meta mark 0xff return');
let tp_fib = index(fam_tp, 'fib daddr type { local, broadcast, multicast, anycast } return');
let tp_lan4 = index(fam_tp, 'ip daddr @lan_v4 return');
let tp_lan6 = index(fam_tp, 'ip6 daddr @lan_v6 return');
let tp_go = index(fam_tp, '\t\tgoto acl_proxy_udp\n\t}');
check(p_iif >= 0 && p_dnat > p_iif && p_rep > p_dnat && p_0x10 > p_rep &&
	p_0x20 > p_0x10 && p_outm > p_0x20 && p_inv > p_outm && p_fib > p_inv && p_eval > p_fib &&
	index(fam_pre, 'iifname "lo"') < 0 &&
	index(fam_pre, 'ct mark & 0x30 == 0x00') < 0 &&
	tp_udp >= 0 && tp_lo > tp_udp && tp_neq > tp_lo && tp_inv > tp_neq &&
	tp_iif > tp_inv && tp_dnat > tp_iif && tp_rep > tp_dnat && tp_outm > tp_rep &&
	tp_fib > tp_outm && tp_lan4 > tp_fib && tp_lan6 > tp_lan4 && tp_go > tp_lan6 &&
	index(fam_tp, 'ct mark & 0x30 == 0x20 goto acl_proxy_udp') < 0,
	'prerouting_acl (dstnat - 10) hoists cached ct mark returns before outbound_mark/invalid and prerouting_tproxy (dstnat + 4) checks != 0x20 + invalid/untracked before @lan_ifaces while preserving fib/@lan_*');

// fakeip_* must no longer be accepted by reload_sets / build_set_reload_script
check(nb.build_set_reload_script({ fakeip_v4: [ '198.18.0.0/15' ], fakeip_v6: [ 'fc00::/18' ] }) == '',
	'is_reloadable_set_name excludes non-hot-reloadable fakeip_* sets');

// Check all 4 (has_lan_proxy, has_any_block) combinations for hot-reload ct mark closure & forward_acl 4 states
// Case A: (proxy=true, block=false) already verified above in fam_res (forward_acl uses != 0x20 return, no forward_acl_block)
let fam_fwd = extract_chain(fam_res.rules, 'forward_acl');
check(index(fam_res.rules, 'chain forward_acl_block {') < 0 &&
	index(fam_fwd, 'ct mark & 0x30 != 0x20 return') >= 0 &&
	index(fam_fwd, 'ct state invalid,untracked return') >= 0,
	'(proxy=true, block=false) forward_acl uses single ct mark & 0x30 != 0x20 return + ct state invalid,untracked return');

// Case B: (proxy=false, block=true)
let blk_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/state_block_only.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'block', lan_device_mode: 'default_proxy' }
	}
});
let blk_pre = extract_chain(blk_only.rules, 'prerouting_acl');
let blk_fwd = extract_chain(blk_only.rules, 'forward_acl');
check(blk_only.ok === true &&
	index(blk_only.rules, 'chain prerouting_tcp {') < 0 &&
	index(blk_only.rules, 'chain prerouting_tproxy {') < 0 &&
	index(blk_only.rules, 'chain tproxy_udp_v4 {') < 0 &&
	index(blk_only.rules, 'chain acl_proxy_udp {') < 0 &&
	index(blk_only.rules, 'chain forward_acl_block {') < 0 &&
	index(blk_pre, 'ct direction reply return') < index(blk_pre, 'ct mark & 0x10 != 0 return') &&
	index(blk_pre, 'ct mark & 0x10 != 0 return') < index(blk_pre, 'meta mark 0xff return') &&
	index(blk_pre, 'ct mark & 0x30 == 0x20') < 0 &&
	index(blk_pre, '\t\tgoto acl_traffic_eval\n\t}') >= 0 &&
	index(blk_fwd, 'ct mark & 0x30 != 0x30 return') >= 0 &&
	index(blk_fwd, 'ct state invalid,untracked return') >= 0 &&
	index(blk_fwd, 'ct status dnat return') < 0 &&
	index(blk_fwd, 'counter name "acl_blocked" reject with tcp reset') >= 0,
	'(proxy=false, block=true) omits prerouting_tcp/prerouting_tproxy/acl_proxy_udp, hoists ct mark & 0x10 != 0 return (re-evaluating stale 0x20), and uses != 0x30 + invalid/untracked early exit');

// Case C: (proxy=false, block=false) with default_proxy + default_policy=bypass
let byp_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/state_bypass_only.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'bypass', lan_device_mode: 'default_proxy' }
	}
});
let byp_pre = extract_chain(byp_only.rules, 'prerouting_acl');
check(byp_only.ok === true &&
	index(byp_only.rules, 'chain prerouting_tcp {') < 0 &&
	index(byp_only.rules, 'chain prerouting_tproxy {') < 0 &&
	index(byp_only.rules, 'chain forward_acl {') < 0 &&
	index(byp_only.rules, 'chain tproxy_udp_v4 {') < 0 &&
	index(byp_pre, 'ct direction reply return') < index(byp_pre, 'ct mark & 0x30 == 0x10 return') &&
	index(byp_pre, 'ct mark & 0x30 == 0x10 return') < index(byp_pre, 'meta mark 0xff return') &&
	index(byp_pre, '\t\tgoto acl_traffic_eval\n\t}') >= 0,
	'(proxy=false, block=false) omits prerouting_tcp/prerouting_tproxy/forward_acl/tproxy_udp, hoists 0x10 return before outbound_mark, and re-evaluates stale 0x20/0x30 marks');

// Case D: (proxy=true, block=true) without dev_rules (hoisted ct mark & 0x30 != 0 return + inline 3-line TPROXY + 2-bit forward_acl)
let both_nod = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/state_both_nod.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
		r_b: { '.type': 'access_rule', enabled: '1', match_type: 'ip', ips: [ '198.51.100.5' ], policy: 'block' }
	}
});
let both_pre = extract_chain(both_nod.rules, 'prerouting_acl');
let both_tp = extract_chain(both_nod.rules, 'prerouting_tproxy');
check(both_nod.ok === true &&
	index(both_nod.rules, 'chain acl_lan_proxy {') < 0 &&
	index(both_nod.rules, 'chain acl_proxy_udp {') < 0 &&
	index(both_pre, 'ct direction reply return') < index(both_pre, 'ct mark & 0x30 != 0 return') &&
	index(both_pre, 'ct mark & 0x30 != 0 return') < index(both_pre, 'meta mark 0xff return') &&
	index(both_pre, 'ct mark & 0x30 == 0x10') < 0 &&
	index(both_pre, 'ct mark & 0x30 == 0x20') < 0 &&
	index(both_pre, '\t\tgoto acl_traffic_eval\n\t}') >= 0 &&
	index(both_tp, 'tproxy ip to :7892') >= 0 &&
	index(both_tp, '\t\tdrop\n\t}') >= 0 &&
	index(both_nod.rules, 'chain forward_acl_block {') >= 0 &&
	index(both_nod.rules, 'ct mark & 0x20 == 0 return') >= 0 &&
	index(both_nod.rules, 'ct mark & 0x10 != 0 goto forward_acl_block') >= 0,
	'(proxy=true, block=true) without dev_rules hoists single ct mark & 0x30 != 0 return, ends with goto acl_traffic_eval, inlines 3-line TPROXY, and emits 2-bit forward_acl');

// output_udp Fake-IP fast-path fix (R6) + single-family nfproto guard (closes stale 0x20 trap) + lo-only prerouting_tproxy (no prerouting_acl)
let out_fk = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/out_fakeip_only.nft',
	mode: 'tproxy_redirect',
	proxy_local: '1',
	uci: {
		global: { proxy_local: '1' },
		access: { enabled: '1', default_policy: 'bypass', lan_device_mode: 'default_bypass' }
	},
	fakeip_v4: [ '198.18.0.0/15' ]
});
let out_fk_tcp_v4 = extract_chain(out_fk.rules, 'output_tcp_eval_v4');
let out_fk_tcp = extract_chain(out_fk.rules, 'output_tcp');
let out_fk_udp_v4 = extract_chain(out_fk.rules, 'output_udp_eval_v4');
let out_fk_udp = extract_chain(out_fk.rules, 'output_udp');
let out_fk_tproxy = extract_chain(out_fk.rules, 'prerouting_tproxy');
check(out_fk.ok === true &&
	index(out_fk.rules, 'chain prerouting_acl {') < 0 &&
	index(out_fk.rules, 'chain output_tcp_eval_v6 {') < 0 &&
	index(out_fk.rules, 'chain output_udp_eval_v6 {') < 0 &&
	index(out_fk.rules, 'set reserved_v6 {') < 0 &&
	index(out_fk_tcp_v4, '\t\treturn\n\t}') < 0 &&
	index(out_fk_tcp, 'meta nfproto != ipv4 return') >= 0 &&
	index(out_fk_tcp, '\t\tgoto output_tcp_eval_v4\n') >= 0 &&
	index(out_fk_udp, 'meta nfproto != ipv4 return') >= 0 &&
	index(out_fk_udp, 'meta nfproto != ipv4 return') < index(out_fk_udp, 'ct mark & 0x30 == 0x20 meta mark set 0x1 accept') &&
	index(out_fk_udp, 'udp sport 68 udp dport 67 return') >= 0 &&
	index(out_fk_udp, 'udp sport 546 udp dport 547') < 0 &&
	index(out_fk_udp, '\t\tgoto output_udp_eval_v4\n') >= 0 &&
	index(out_fk_udp_v4, 'ip daddr @fakeip_v4 ct mark set ct mark & 0xffffffcf | 0x20 meta mark set 0x1 accept') >= 0 &&
	index(out_fk_tproxy, 'meta l4proto != udp return') < index(out_fk_tproxy, 'meta mark 0x1 iifname "lo" goto acl_proxy_udp') &&
	index(out_fk_tproxy, 'iifname != @lan_ifaces') < 0,
	'proxy_local=1 + default_policy=bypass + fakeip_v4 adds single-family nfproto guard before 0x20 fast-path, omits idle v6/prerouting_acl chains, and uses lo-only prerouting_tproxy');

// UDP-only IPv6-only proxy_local omits output_tcp, prerouting_acl & reserved_v4 while keeping lo-only prerouting_tproxy & v6-only output_udp
let out_udp_v6_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/out_udp_v6_only.nft',
	mode: 'tproxy_redirect',
	proxy_local: '1',
	uci: {
		global: { proxy_local: '1' },
		access: { enabled: '1', default_policy: 'bypass', lan_device_mode: 'default_bypass' },
		r_u6: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'ip', proto: 'udp', ips: [ '2606:4700:4700::1111' ], policy: 'proxy' }
	}
});
let out_u6_chain = extract_chain(out_udp_v6_only.rules, 'output_udp');
let out_u6_tproxy = extract_chain(out_udp_v6_only.rules, 'prerouting_tproxy');
check(out_udp_v6_only.ok === true &&
	index(out_udp_v6_only.rules, 'chain prerouting_acl {') < 0 &&
	index(out_udp_v6_only.rules, 'chain output_tcp {') < 0 &&
	index(out_udp_v6_only.rules, 'chain output_udp_eval_v4 {') < 0 &&
	index(out_udp_v6_only.rules, 'chain output_udp_eval_v6 {') >= 0 &&
	index(out_udp_v6_only.rules, 'set reserved_v4 {') < 0 &&
	index(out_udp_v6_only.rules, 'set reserved_v6 {') >= 0 &&
	index(out_u6_chain, 'meta nfproto != ipv6 return') >= 0 &&
	index(out_u6_chain, 'udp sport 68 udp dport 67') < 0 &&
	index(out_u6_chain, 'udp sport 546 udp dport 547 return') >= 0 &&
	index(out_u6_chain, '\t\tgoto output_udp_eval_v6\n') >= 0 &&
	index(out_u6_tproxy, 'meta mark 0x1 iifname "lo" goto acl_proxy_udp') >= 0 &&
	index(out_u6_tproxy, 'iifname != @lan_ifaces') < 0,
	'udp-only v6-only output proxy omits output_tcp/prerouting_acl/reserved_v4/DHCPv4 and enforces meta nfproto != ipv6 return with lo-only prerouting_tproxy');

// Pure device-block mode (default_bypass + block device only, no proxy device)
let pure_dev_blk_uci = {
	global: {},
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_bypass' }
};
let pure_dev_blk_run = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/pure_dev_blk_run.nft',
	uci: pure_dev_blk_uci,
	lan_devices: [ { enabled: '1', mac: 'aa:bb:cc:dd:ee:09', policy: 'block' } ]
});
let pdb_pre = extract_chain(pure_dev_blk_run.rules, 'prerouting_acl');
let pdb_fwd = extract_chain(pure_dev_blk_run.rules, 'forward_acl');
check(pure_dev_blk_run.ok === true &&
	index(pure_dev_blk_run.rules, 'chain acl_lan_proxy {') < 0 &&
	index(pure_dev_blk_run.rules, 'chain acl_traffic_eval {') < 0 &&
	index(pure_dev_blk_run.rules, 'chain prerouting_tcp {') < 0 &&
	index(pure_dev_blk_run.rules, 'set reserved_v4 {') < 0 &&
	index(pdb_pre, 'ct direction reply return\n\t\tct mark & 0x10 != 0 return\n\t\tmeta mark 0xff return\n\t\tct state invalid,untracked return') >= 0 &&
	index(pdb_pre, 'goto acl_traffic_eval') < 0 &&
	index(pdb_pre, 'ct mark set ct mark & 0xffffffcf | 0x10 return\n\t}') >= 0 &&
	index(pdb_fwd, 'ct mark & 0x30 != 0x30 return') >= 0,
	'pure device-block mode hoists ct mark & 0x10 != 0 return (re-evaluating stale 0x20), omits traffic eval & reserved_*, and enforces device block');

// Device-only block (no traffic-level block) aligns prerouting_acl fast-path with forward_acl via has_any_block
let dev_blk_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/dev_blk_only.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	},
	lan_devices: [
		{ enabled: '1', mac: 'aa:bb:cc:dd:ee:03', policy: 'block' }
	]
});
let dev_blk_pre = extract_chain(dev_blk_only.rules, 'prerouting_acl');
check(dev_blk_only.ok === true &&
	index(dev_blk_only.rules, 'chain acl_lan_proxy {') < 0 &&
	index(dev_blk_pre, 'ct direction reply return\n\t\tct mark & 0x30 != 0 return\n\t\tmeta mark 0xff return\n\t\tct state invalid,untracked return') >= 0 &&
	index(dev_blk_pre, 'ct mark & 0x30 == 0x10') < 0 &&
	index(dev_blk_pre, 'ct mark & 0x30 == 0x20') < 0 &&
	index(dev_blk_pre, '\t\tgoto acl_traffic_eval\n\t}') >= 0 &&
	index(dev_blk_only.rules, 'chain forward_acl_block {') >= 0 &&
	index(dev_blk_only.rules, 'ct mark & 0x20 == 0 return') >= 0 &&
	index(dev_blk_only.rules, 'ct mark & 0x10 != 0 goto forward_acl_block') >= 0,
	'device-only block hoists single ct mark & 0x30 != 0 return in prerouting_acl (no acl_lan_proxy) aligned with 2-bit forward_acl');

// Unreferenced acl_rules set pruning in short_circuit_bypass (dom_* ALWAYS kept for dnsmasq nftset=) and tcp-only v4-only output mode
let sc_pruned_sets = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/sc_pruned_sets.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_bypass' },
		cn_v4: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv4' },
		r_list: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'list', list_id: 'cn_v4', policy: 'bypass' },
		r_ip: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'ip', ips: [ '198.51.100.9' ], policy: 'bypass' },
		r_port: { '.type': 'access_rule', '.index': 2, enabled: '1', match_type: 'port', proto: 'tcp', ports: [ '443' ], policy: 'block' },
		r_dom: { '.type': 'access_rule', '.index': 3, enabled: '1', match_type: 'domain', domains: [ 'example.com' ], policy: 'bypass' }
	},
	source_entries: {
		cn_v4: { format: 'ip', family: 'ipv4', enabled: true, v4: [ '1.0.1.0/24' ], v6: [] }
	}
});
check(sc_pruned_sets.ok === true &&
	index(sc_pruned_sets.rules, 'set src_cn_v4_v4 {') < 0 &&
	index(sc_pruned_sets.rules, 'set rule_r_ip_v4 {') < 0 &&
	index(sc_pruned_sets.rules, 'set rule_r_port_ports {') < 0 &&
	index(sc_pruned_sets.rules, 'set dom_r_dom_v4 {') >= 0 &&
	index(sc_pruned_sets.rules, 'set dom_r_dom_v6 {') >= 0,
	'short_circuit_bypass prunes unreferenced src_*/rule_* sets while retaining active dom_* sets for dnsmasq nftset=');

let out_tcp_only = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/out_tcp_only.nft',
	mode: 'tproxy_redirect',
	proxy_local: '1',
	uci: {
		global: { proxy_local: '1' },
		access: { enabled: '1', default_policy: 'bypass', lan_device_mode: 'default_bypass' },
		r_tcp_p: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'ip', proto: 'tcp', ips: [ '1.1.1.1' ], policy: 'proxy' },
		r_port_b: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'port', proto: 'tcp', ports: [ '8080' ], policy: 'block' },
		r_blk_ip: { '.type': 'access_rule', '.index': 2, enabled: '1', match_type: 'ip', proto: 'all', ips: [ '8.8.4.4' ], policy: 'block' }
	}
});
let out_tcp_only_chain = extract_chain(out_tcp_only.rules, 'output_tcp');
check(out_tcp_only.ok === true &&
	index(out_tcp_only.rules, 'chain output_tcp_eval_v4 {') >= 0 &&
	index(out_tcp_only_chain, 'meta nfproto != ipv4 return') >= 0 &&
	index(out_tcp_only_chain, '\t\tgoto output_tcp_eval_v4\n') >= 0 &&
	index(out_tcp_only.rules, 'chain output_tcp_eval_v6 {') < 0 &&
	index(out_tcp_only.rules, 'chain output_udp {') < 0 &&
	index(out_tcp_only.rules, 'chain tproxy_udp_v4 {') < 0 &&
	index(out_tcp_only.rules, 'chain prerouting_acl {') < 0 &&
	index(out_tcp_only.rules, 'set reserved_v6 {') < 0 &&
	index(out_tcp_only.rules, 'set rule_r_tcp_p_v4 {') >= 0 &&
	index(out_tcp_only.rules, 'set rule_r_port_b_ports {') < 0 &&
	index(out_tcp_only.rules, 'set rule_r_blk_ip_v4 {') < 0,
	'tcp-only v4-only output proxy adds meta nfproto != ipv4 return and omits output_udp, tproxy_udp, prerouting_acl, reserved_v6, and unreferenced port/block sets');

// proxy_local=1 + default_policy=bypass + no fakeip + no proxy rules omits output_tcp/output_udp entirely
let out_none = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/out_none.nft',
	proxy_local: '1',
	uci: {
		global: { proxy_local: '1' },
		access: { enabled: '1', default_policy: 'bypass', lan_device_mode: 'default_bypass' }
	}
});
check(out_none.ok === true &&
	index(out_none.rules, 'chain output_tcp {') < 0 &&
	index(out_none.rules, 'chain output_udp {') < 0 &&
	index(out_none.rules, 'chain prerouting_acl {') < 0,
	'proxy_local=1 with no local proxy targets omits output_tcp, output_udp, and prerouting_acl');

// short_circuit_bypass omits empty Hook chains AND supports live hotplug reload_iface_sets()
let sc_live_uci = {
	global: {},
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_bypass' }
};
let sc_live = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: work_dir + '/sc_live.nft',
	uci: sc_live_uci
});
check(sc_live.ok === true &&
	index(sc_live.rules, 'chain prerouting_acl {') < 0 &&
	index(sc_live.rules, 'set lan_ifaces {') >= 0 &&
	index(sc_live.rules, 'set wan_v4 {') >= 0,
	'short_circuit_bypass omits prerouting_acl while retaining iface sets');
let sc_hotplug = nft.reload_iface_sets(sc_live_uci, {
	nft_bin: nft_bin,
	output_path: work_dir + '/sc_wan_sets.nft',
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	wan_v4: [ '203.0.113.77' ]
});
check(sc_hotplug.ok === true && nft.table_exists({ nft_bin: nft_bin }) === true,
	'reload_iface_sets and table_exists succeed cleanly on hook-omitted short_circuit_bypass table');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up short_circuit_bypass live table');

// 11. Step 4 regressions: dns_redirect='1' diagnostic, simplified parse_counters/get_counters, and >16-elem set formatting
let dns_redir_main = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '0' }
	},
	{
		topology: 'main',
		kernel_ipv6: false,
		lan_ifaces: [ 'br-lan' ],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'ACCEPT' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {
			dm_dis: { '.type': 'dnsmasq', disabled: '1', dns_redirect: '1' },
			dm_ok: { '.type': 'dnsmasq', dns_redirect: '0' },
			dm_hit: { '.type': 'dnsmasq', dns_redirect: '1' }
		}
	}
);
check(length(dns_redir_main) == 1 &&
	index(dns_redir_main[0]?.message || '', 'dhcp dnsmasq dns_redirect="1" creates type nat table inet dnsmasq (priority dstnat + 5, inside the -100 nf_nat_inet_fn hook) after nimbus prerouting_tcp (dstnat + 3) and before type filter prerouting_tproxy (dstnat + 4)') == 0,
	'check_system_policies detects enabled dnsmasq dns_redirect=1 even when hijack_lan_dns=0 on main router');

let dns_redir_disabled = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '0' }
	},
	{
		topology: 'side',
		kernel_ipv6: false,
		lan_ifaces: [ 'br-lan' ],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'ACCEPT' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT', masq: '1' }
		},
		dhcp_uci: {
			dm_dis: { '.type': 'dnsmasq', disabled: '1', dns_redirect: '1' },
			dm_act: { '.type': 'dnsmasq', dns_redirect: '0' }
		}
	}
);
check(length(dns_redir_disabled) == 0,
	'check_system_policies skips disabled dnsmasq sections with dns_redirect=1');

// Multi-instance dnsmasq: LAN instance has localservice=0 while unrelated guest instance has localservice=1 -> no false positive;
// two LAN-serving instances both triggering dns_redirect & localservice -> deduplicated to 1 each
let dns_multi_clean = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '1' }
	},
	{
		topology: 'main',
		kernel_ipv6: true,
		lan_ifaces: [ 'br-lan' ],
		lan_v6: [],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'ACCEPT' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {
			dm_lan: { '.type': 'dnsmasq', interface: [ 'lan' ], localservice: '0' },
			dm_guest: { '.type': 'dnsmasq', interface: [ 'guest' ], localservice: '1' },
			dm_excl: { '.type': 'dnsmasq', notinterface: [ 'lan' ], localservice: '1' },
			dm_both: { '.type': 'dnsmasq', interface: [ 'lan' ], notinterface: [ 'lan' ], localservice: '1' },
			dm_dhcp_only: { '.type': 'dnsmasq', interface: [ 'lan' ], port: '0', localservice: '1' },
			dm_bool_off: { '.type': 'dnsmasq', interface: [ 'lan' ], localservice: false }
		}
	}
);
check(length(dns_multi_clean) == 0,
	'check_system_policies scopes IPv6 localservice check to DNS-enabled LAN-serving dnsmasq instances (notinterface wins over interface, port=0 and localservice=false ignored)');

let dns_partial_excl = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan', 'lan2' ] },
		dns: { hijack_lan_dns: '1' }
	},
	{
		topology: 'main',
		kernel_ipv6: true,
		lan_ifaces: [ 'br-lan', 'br-lan2' ],
		lan_v6: [],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'ACCEPT' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan', 'lan2' ], input: 'ACCEPT' }
		},
		dhcp_uci: {
			dm_partial: { '.type': 'dnsmasq', interface: [ 'lan', 'lan2' ], notinterface: [ 'lan' ], localservice: '1' }
		}
	}
);
check(length(dns_partial_excl) == 1 && index(dns_partial_excl[0]?.message || '', 'localservice') >= 0,
	'check_system_policies still warns when another LAN interface remains served after notinterface exclusion');

let dns_multi_dedup = fw4_diag.check_system_policies(
	{
		global: { lan_interfaces: [ 'lan' ] },
		dns: { hijack_lan_dns: '1' }
	},
	{
		topology: 'main',
		kernel_ipv6: true,
		lan_ifaces: [ 'br-lan' ],
		lan_v6: [],
		firewall_uci: {
			def: { '.type': 'defaults', input: 'ACCEPT' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {
			dm_a: { '.type': 'dnsmasq', dns_redirect: '1', localservice: '1' },
			dm_b: { '.type': 'dnsmasq', dns_redirect: '1', localservice: '1' }
		}
	}
);
check(length(dns_multi_dedup) == 2,
	'check_system_policies deduplicates dns_redirect and localservice warnings across multiple dnsmasq instances');

let legacy_ctrs = nft.parse_counters({
	nftables: [
		{ counter: { table: 'nimbus', name: 'tcp', packets: 99, bytes: 999 } },
		{ counter: { table: 'nimbus', name: 'udp', packets: 88, bytes: 888 } },
		{ counter: { table: 'nimbus', name: 'tun_proxied', packets: 77, bytes: 777 } },
		{ counter: { table: 'nimbus', name: 'lockdown', packets: 66, bytes: 666 } },
		{ counter: { table: 'nimbus', name: 'lockdown_rejected', packets: 55, bytes: 555 } },
		{ rule: { table: 'nimbus', chain: 'prerouting_tcp', expr: [ { counter: { packets: 44, bytes: 444 } } ] } },
		{ counter: { table: 'nimbus', name: 'lockdown_dropped', packets: 5, bytes: 500 } }
	]
});
check(legacy_ctrs.ok === true &&
	legacy_ctrs.tcp_connections == 0 && legacy_ctrs.udp_packets == 0 &&
	legacy_ctrs.lockdown_rejected_packets == 5 && legacy_ctrs.lockdown_rejected_bytes == 500 &&
	!exists(legacy_ctrs, 'tcp_packets') && !exists(legacy_ctrs, 'tcp_bytes') &&
	!exists(legacy_ctrs, 'lockdown_dropped_packets') && !exists(legacy_ctrs, 'tun_packets'),
	'parse_counters parses only the 4 canonical v1.0 named counters and drops legacy/unused fields');

let ctr_cmds = [];
let empty_table_ctrs = nft.get_counters({
	nft_bin: '/usr/sbin/nft',
	runner: (argv) => {
		push(ctr_cmds, join(' ', argv));
		return { rc: 0, output: '{"nftables":[{"metainfo":{"version":"1.1.6"}}]}' };
	}
});
check(empty_table_ctrs.ok === true && length(ctr_cmds) == 1 &&
	ctr_cmds[0] == '/usr/sbin/nft -j list counters table inet nimbus',
	'get_counters runs single list counters query without falling back to list table');

// Multi-line (>16 elements) set formatting must have no trailing space after `{` or leading space before `}`
let elems_20 = [];
for (let i = 1; i <= 20; i++)
	push(elems_20, sprintf('198.51.100.%d', i));
let multi_rules = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/multi_elem.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	},
	access_rules: [
		{ id: 'r_many', enabled: '1', match_type: 'ip', proto: 'all', ips: elems_20, policy: 'bypass' }
	]
});
check(multi_rules.ok === true &&
	index(multi_rules.rules, 'elements = {\n\t\t\t198.51.100.1') >= 0 &&
	index(multi_rules.rules, '{ \n') < 0 &&
	index(multi_rules.rules, '\t }') < 0 &&
	index(big_script, '{ \n') < 0 &&
	index(big_script, '\n }') < 0,
	'multi-line (>16) set blocks in rules.nft and reload scripts emit clean braces without extra spaces and pass nft -c -f');

// 12. P0 kernel priority-inversion & hardening regressions:
// 12a. Live Linux kernel coexistence test with isolated dstnat (-100) stub proving dstnat - 10 ACL runs BEFORE nf_nat_inet_fn() (-100)
let fw4_stub = work_dir + '/fw4_coexist_stub.nft';
check(common.atomic_write(fw4_stub,
	'table inet nimbus_fw4_stub\ndelete table inet nimbus_fw4_stub\n' +
	'table inet nimbus_fw4_stub {\n' +
	'\tchain dstnat {\n' +
	'\t\ttype nat hook prerouting priority dstnat; policy accept;\n' +
	'\t}\n' +
	'\tchain out_dstnat_probe {\n' +
	'\t\ttype nat hook output priority dstnat; policy accept;\n' +
	'\t\ttcp dport 19999 counter redirect to :19998\n' +
	'\t}\n' +
	'}\n',
	0600), 'write isolated dstnat coexistence stub');
let nimbus_fw4_test = work_dir + '/nimbus_fw4_coexist.nft';
let fw4_live_res = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: nimbus_fw4_test,
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	}
});
let nat_probe_nft = work_dir + '/nf_nat_prio_probe.nft';
check(common.atomic_write(nat_probe_nft,
	'table inet nimbus_probe\ndelete table inet nimbus_probe\n' +
	'table inet nimbus_probe {\n' +
	'\tcounter acl_seen {}\n' +
	'\tcounter tcp_proxied {}\n' +
	'\tchain probe_acl {\n' +
	'\t\ttype filter hook output priority dstnat - 10; policy accept;\n' +
	'\t\ttcp dport { 18080, 19999 } counter name "acl_seen" ct mark set ct mark & 0xffffffcf | 0x20 return\n' +
	'\t}\n' +
	'\tchain probe_tcp {\n' +
	'\t\ttype nat hook output priority dstnat + 3; policy accept;\n' +
	'\t\tmeta l4proto != tcp return\n' +
	'\t\tct status dnat return\n' +
	'\t\tct mark & 0x30 != 0x20 return\n' +
	'\t\tmeta nfproto ipv4 meta l4proto tcp counter name "tcp_proxied" redirect to :17891\n' +
	'\t}\n' +
	'}\n',
	0600), 'write live nf_nat_inet_fn priority probe');
check(system([ nft_bin, '-f', fw4_stub ]) == 0 && fw4_live_res.ok === true &&
	system([ nft_bin, '-f', nat_probe_nft ]) == 0,
	'load real table inet nimbus alongside isolated nimbus_fw4_stub::dstnat in Linux kernel');
// Send real non-DNAT TCP packet (port 18080) and stub-DNATed TCP packet (port 19999)
system([ '/bin/sh', '-c', 'wget -q -T 1 -O /dev/null http://127.0.0.1:18080/ >/dev/null 2>&1 || true' ]);
system([ '/bin/sh', '-c', 'wget -q -T 1 -O /dev/null http://127.0.0.1:19999/ >/dev/null 2>&1 || true' ]);
let probe_ctrs_json = work_dir + '/nat_probe_ctrs.json';
check(system([ '/bin/sh', '-c', nft_bin + ' -j list counters table inet nimbus_probe > "' + probe_ctrs_json + '"' ]) == 0,
	'query live kernel nf_nat_inet_fn priority probe counters');
let probe_obj = common.read_json(probe_ctrs_json);
let p_acl_seen = null;
let p_tcp_proxied = null;
for (let ent in (probe_obj?.nftables || [])) {
	if (ent?.counter?.name == 'acl_seen')
		p_acl_seen = ent.counter.packets;
	else if (ent?.counter?.name == 'tcp_proxied')
		p_tcp_proxied = ent.counter.packets;
}
check(p_acl_seen == 2 && p_tcp_proxied == 1,
	'dstnat - 10 ACL marks ct mark before nf_nat_inet_fn (-100) runs dstnat stub and dstnat + 3 TCP redirect (acl_seen=2, tcp_proxied=1, DNAT skipped)');
check(system([ nft_bin, 'delete', 'table', 'inet', 'nimbus_probe' ]) == 0 &&
	system([ nft_bin, 'delete', 'table', 'inet', 'nimbus_fw4_stub' ]) == 0 &&
	nft.delete_table({ nft_bin: nft_bin }).ok === true,
	'clean up isolated dstnat coexistence and probe tables');

// 12b. generate_rules() honors explicit options.acl_direct_dns and NEVER resurrects stale context.acl_direct_dns or options.direct_dns_server
let explicit_dns_rules = nb.generate_rules({
	uci: { global: { proxy_local: '1' }, dns: { mode: 'dnsmasq_singbox' } },
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: '222.246.129.80'
});
let null_dns_rules = nb.generate_rules({
	uci: { global: { proxy_local: '1' }, dns: { mode: 'dnsmasq_singbox' } },
	mode: 'tproxy_redirect',
	proxy_local: '1',
	acl_direct_dns: null,
	context: { acl_direct_dns: '222.246.129.80' },
	direct_dns_server: '223.5.5.5',
	access_rules: [
		{ id: 'r_byp', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'cn.example.com' ], policy: 'bypass' }
	]
});
let omitted_dns_rules = nb.generate_rules({
	uci: { global: { proxy_local: '1' }, dns: { mode: 'dnsmasq_singbox' } },
	mode: 'tproxy_redirect',
	proxy_local: '1',
	context: { acl_direct_dns: '222.246.129.80' },
	direct_dns_server: '223.5.5.5',
	access_rules: [
		{ id: 'r_byp', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'cn.example.com' ], policy: 'bypass' }
	]
});
check(index(explicit_dns_rules, 'ip daddr 222.246.129.80 tcp dport 53 return') >= 0 &&
	index(explicit_dns_rules, 'ip daddr 222.246.129.80 udp dport 53 ct mark set ct mark & 0xffffffcf | 0x10 return') >= 0 &&
	index(null_dns_rules, '222.246.129.80') < 0 &&
	index(null_dns_rules, '223.5.5.5') < 0 &&
	index(omitted_dns_rules, '222.246.129.80') < 0 &&
	index(omitted_dns_rules, '223.5.5.5') < 0,
	'generate_rules honors explicit options.acl_direct_dns and never resurrects stale context.acl_direct_dns or options.direct_dns_server when null or omitted');

// 12c. delete_table() runs inline atomic add+delete without temp files, runs flush-only fallback ONLY on res.rc > 0, and skips flush on negative timeout/spawn rc
let del_calls = [];
let del_fb = nft.delete_table({
	nft_bin: '/usr/sbin/nft',
	runner: (argv) => {
		push(del_calls, argv);
		if (length(del_calls) == 1)
			return { rc: 1, output: 'Device or resource busy' };
		return { rc: 0, output: '' };
	}
});
check(del_fb.ok === false && length(del_calls) == 2 &&
	length(del_calls[0]) == 2 &&
	del_calls[0][1] == 'add table inet nimbus; delete table inet nimbus' &&
	length(del_calls[1]) == 2 &&
	del_calls[1][1] == 'flush table inet nimbus',
	'delete_table runs inline add+delete and flush-only fallback on rc > 0 without temp scripts and still returns ok=false');

let del_to_calls = [];
let del_to = nft.delete_table({
	nft_bin: '/usr/sbin/nft',
	runner: (argv) => {
		push(del_to_calls, argv);
		return { rc: -9, output: 'command timed out' };
	}
});
check(del_to.ok === false && length(del_to_calls) == 1 &&
	del_to_calls[0][1] == 'add table inet nimbus; delete table inet nimbus',
	'delete_table skips fallback flush on negative timeout/spawn rc (-9) and returns ok=false');

// 13. Vetted nftables dataplane optimization regressions (1A, 1B, 4A+4B, 4D, 4E)
// 13a. All 4 (has_lan_proxy, has_any_block) states hoisted in prerouting_acl with active lan_device rules & default_bypass mode (no acl_lan_proxy)
let opt_dev_byp = [ { enabled: '1', mac: 'AA:BB:CC:DD:EE:11', policy: 'bypass' } ];
let opt_dev_prx = [ { enabled: '1', mac: 'AA:BB:CC:DD:EE:12', policy: 'proxy' } ];
let opt_dev_prx_blk = [
	{ enabled: '1', mac: 'AA:BB:CC:DD:EE:12', policy: 'proxy' },
	{ enabled: '1', mac: 'AA:BB:CC:DD:EE:13', policy: 'block' }
];
let fastpath_cases = [
	{
		name: 'default_proxy+dev_bypass (proxy=true,block=true via traffic)',
		mode: 'default_proxy',
		dp: 'proxy',
		devs: opt_dev_byp,
		rules: [ { id: 'rb', enabled: '1', match_type: 'ip', ips: [ '198.51.100.7' ], policy: 'block' } ],
		want_returns: '\t\tct mark & 0x30 != 0 return\n',
		want_tail: '\t\tgoto acl_traffic_eval\n\t}'
	},
	{
		name: 'default_proxy+dev_bypass (proxy=true,block=false)',
		mode: 'default_proxy',
		dp: 'proxy',
		devs: opt_dev_byp,
		rules: [],
		want_returns: '\t\tct mark & 0x30 == 0x10 return\n\t\tct mark & 0x30 == 0x20 return\n',
		want_tail: '\t\tgoto acl_traffic_eval\n\t}'
	},
	{
		name: 'default_proxy+dev_bypass (proxy=false,block=true via traffic)',
		mode: 'default_proxy',
		dp: 'block',
		devs: opt_dev_byp,
		rules: [],
		want_returns: '\t\tct mark & 0x10 != 0 return\n',
		want_tail: '\t\tgoto acl_traffic_eval\n\t}'
	},
	{
		name: 'default_proxy+dev_bypass (proxy=false,block=false)',
		mode: 'default_proxy',
		dp: 'bypass',
		devs: opt_dev_byp,
		rules: [],
		want_returns: '\t\tct mark & 0x30 == 0x10 return\n',
		want_tail: '\t\tgoto acl_traffic_eval\n\t}'
	},
	{
		name: 'default_bypass+dev_proxy (proxy=true,block=false)',
		mode: 'default_bypass',
		dp: 'proxy',
		devs: opt_dev_prx,
		rules: [],
		want_returns: '\t\tct mark & 0x30 == 0x10 return\n\t\tct mark & 0x30 == 0x20 return\n',
		want_tail: '\t\tether saddr aa:bb:cc:dd:ee:12 goto acl_traffic_eval\n\t\tct mark set ct mark & 0xffffffcf | 0x10 return\n\t}'
	},
	{
		name: 'default_bypass+dev_proxy+dev_block (proxy=true,block=true via device)',
		mode: 'default_bypass',
		dp: 'proxy',
		devs: opt_dev_prx_blk,
		rules: [],
		want_returns: '\t\tct mark & 0x30 != 0 return\n',
		want_tail: '\t\tether saddr aa:bb:cc:dd:ee:12 goto acl_traffic_eval\n\t\tether saddr aa:bb:cc:dd:ee:13 ct mark set ct mark & 0xffffffcf | 0x30 return\n\t\tct mark set ct mark & 0xffffffcf | 0x10 return\n\t}'
	},
	{
		name: 'default_bypass+dev_proxy (proxy=false,block=true via traffic)',
		mode: 'default_bypass',
		dp: 'block',
		devs: opt_dev_prx,
		rules: [],
		want_returns: '\t\tct mark & 0x10 != 0 return\n',
		want_tail: '\t\tether saddr aa:bb:cc:dd:ee:12 goto acl_traffic_eval\n\t\tct mark set ct mark & 0xffffffcf | 0x10 return\n\t}'
	},
	{
		name: 'default_bypass+dev_proxy (proxy=false,block=false)',
		mode: 'default_bypass',
		dp: 'bypass',
		devs: opt_dev_prx,
		rules: [],
		want_returns: '\t\tct mark & 0x30 == 0x10 return\n',
		want_tail: '\t\tether saddr aa:bb:cc:dd:ee:12 goto acl_traffic_eval\n\t\tct mark set ct mark & 0xffffffcf | 0x10 return\n\t}'
	}
];
for (let cidx = 0; cidx < length(fastpath_cases); cidx++) {
	let tc = fastpath_cases[cidx];
	let r_fp = nft.apply_rules({
		nft_bin: nft_bin,
		check_only: true,
		output_path: sprintf('%s/acl_fp_%d.nft', work_dir, cidx),
		mode: 'tproxy_redirect',
		uci: {
			global: {},
			access: { enabled: '1', default_policy: tc.dp, lan_device_mode: tc.mode }
		},
		lan_devices: tc.devs,
		access_rules: tc.rules
	});
	let fp_pre = extract_chain(r_fp.rules, 'prerouting_acl');
	let want_head = '\t\tct direction reply return\n' + tc.want_returns +
		'\t\tmeta mark 0xff return\n\t\tct state invalid,untracked return';
	check(r_fp.ok === true &&
		index(r_fp.rules, 'chain acl_lan_proxy {') < 0 &&
		index(fp_pre, want_head) >= 0 &&
		index(fp_pre, tc.want_tail) >= 0,
		'prerouting_acl hoists exact 4-state cached ct mark returns before outbound_mark/invalid without acl_lan_proxy: ' + tc.name);
}

// 13b. 1B lo-only vs LAN-only vs both: 3-line acl_proxy_udp vs inline tail, zero tproxy_udp_v4/v6
let lo_only_udp_chain = extract_chain(out_fk.rules, 'acl_proxy_udp');
check(lo_only_udp_chain ==
	'\tchain acl_proxy_udp {\n' +
	'\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :7892 meta mark set 0x1 counter name "udp_proxied" accept\n' +
	'\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :7892 meta mark set 0x1 counter name "udp_proxied" accept\n' +
	'\t\tdrop\n\t}' &&
	index(out_fk.rules, 'chain tproxy_udp_v4 {') < 0 &&
	index(out_fk.rules, 'chain tproxy_udp_v6 {') < 0,
	'lo-only has_output_udp emits single 3-line acl_proxy_udp and omits tproxy_udp_v4/v6');

let lan_only_tp = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/lan_only_tproxy.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: { proxy_local: '0' },
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	}
});
let lan_tp_blk = extract_chain(lan_only_tp.rules, 'prerouting_tproxy');
let lan_tcp_blk = extract_chain(lan_only_tp.rules, 'prerouting_tcp');
check(lan_only_tp.ok === true &&
	index(lan_only_tp.rules, 'chain acl_proxy_udp {') < 0 &&
	index(lan_only_tp.rules, 'chain tproxy_udp_v4 {') < 0 &&
	index(lan_only_tp.rules, 'chain tproxy_udp_v6 {') < 0 &&
	index(lan_tp_blk, 'ct mark & 0x30 != 0x20 return\n\t\tct state invalid,untracked return\n\t\tiifname != @lan_ifaces return\n\t\tct status dnat return\n\t\tct direction reply return\n\t\tmeta mark 0xff return\n\t\tfib daddr type { local, broadcast, multicast, anycast } return\n\t\tip daddr @lan_v4 return\n\t\tip6 daddr @lan_v6 return\n\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :7892 meta mark set 0x1 counter name "udp_proxied" accept\n\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :7892 meta mark set 0x1 counter name "udp_proxied" accept\n\t\tdrop\n\t}') >= 0,
	'LAN-only (!has_output_udp) omits acl_proxy_udp/tproxy_udp_*, checks ct mark + invalid/untracked before @lan_ifaces, preserves fib/@lan_*/meta mark, and inlines 3-line TPROXY+drop');

// 13c. 4E single-rule prerouting_tcp (ct mark before @lan_ifaces, no dead ct status dnat) & clean output_tcp_eval_v4/v6 default redirect
check(lan_tcp_blk ==
	'\tchain prerouting_tcp {\n' +
	'\t\ttype nat hook prerouting priority dstnat + 3; policy accept;\n' +
	'\t\tmeta l4proto != tcp return\n' +
	'\t\tct mark & 0x30 != 0x20 return\n' +
	'\t\tiifname != @lan_ifaces return\n' +
	'\t\tmeta l4proto tcp counter name "tcp_proxied" redirect to :7891\n\t}' &&
	index(out_tcp_v4_blk, '\t\tmeta l4proto tcp counter name "tcp_proxied" redirect to :7891\n\t}') >= 0 &&
	index(out_tcp_v6_blk, '\t\tmeta l4proto tcp counter name "tcp_proxied" redirect to :7891\n\t}') >= 0 &&
	index(out_tcp_v4_blk, 'meta nfproto ipv4') < 0 &&
	index(out_tcp_v6_blk, 'meta nfproto ipv6') < 0,
	'prerouting_tcp orders ct mark before @lan_ifaces without dead ct status dnat return, and output_tcp_eval_v4/v6 omit redundant meta nfproto prefix');

// 13d. 4A+4B unified tcp_udp single-rule matching, inline single port/range, and flags constant vs flags interval multi-port sets
let lean_ports = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/lean_ports_tcp_udp.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: {},
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
		src_tu: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv4' }
	},
	source_entries: {
		src_tu: { format: 'ip', family: 'ipv4', enabled: true, v4: [ '1.0.1.0/24' ], v6: [] }
	},
	access_rules: [
		{ id: 'r_ip_tu', enabled: '1', match_type: 'ip', proto: 'tcp_udp', ips: [ '8.8.4.4', '2001:4860:4860::8844' ], policy: 'bypass' },
		{ id: 'r_list_tu', enabled: '1', match_type: 'list', proto: 'tcp_udp', list_id: 'src_tu', policy: 'bypass' },
		{ id: 'r_p_single', enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '3478' ], policy: 'bypass' },
		{ id: 'r_p_srange', enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '6881-6999' ], policy: 'bypass' },
		{ id: 'r_p_disc', enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '80', '443', '8443' ], policy: 'bypass' },
		{ id: 'r_p_mrng', enabled: '1', match_type: 'port', proto: 'udp', ports: [ '6881-6999', '51413' ], policy: 'block' },
		{ id: 'r_ipp_s', enabled: '1', match_type: 'ip_port', proto: 'tcp_udp', ips: [ '198.51.100.30' ], ports: [ '3478' ], policy: 'bypass' },
		{ id: 'r_ipp_disc', enabled: '1', match_type: 'ip_port', proto: 'tcp', ips: [ '198.51.100.31' ], ports: [ '8080', '8443' ], policy: 'block' }
	]
});
let lp_v4 = extract_chain(lean_ports.rules, 'acl_traffic_eval_v4');
let lp_v6 = extract_chain(lean_ports.rules, 'acl_traffic_eval_v6');
let set_p_disc_blk = extract_set(lean_ports.rules, 'rule_r_p_disc_ports');
let set_p_mrng_blk = extract_set(lean_ports.rules, 'rule_r_p_mrng_ports');
let set_ipp_disc_blk = extract_set(lean_ports.rules, 'rule_r_ipp_disc_ports');
check(lean_ports.ok === true &&
	index(lp_v4, '\t\tmeta l4proto { tcp, udp } ip daddr @rule_r_ip_tu_v4 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v6, '\t\tmeta l4proto { tcp, udp } ip6 daddr @rule_r_ip_tu_v6 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, 'meta l4proto tcp ip daddr @rule_r_ip_tu_v4') < 0 &&
	index(lp_v4, '\t\tmeta l4proto { tcp, udp } ip daddr @src_src_tu_v4 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, '\t\tmeta l4proto { tcp, udp } th dport 3478 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, '\t\tmeta l4proto { tcp, udp } th dport 6881-6999 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, '\t\tmeta l4proto { tcp, udp } th dport @rule_r_p_disc_ports ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, '\t\tudp dport @rule_r_p_mrng_ports ct mark set ct mark & 0xffffffcf | 0x30 return\n') >= 0 &&
	index(lp_v4, '\t\tip daddr @rule_r_ipp_s_v4 meta l4proto { tcp, udp } th dport 3478 ct mark set ct mark & 0xffffffcf | 0x10 return\n') >= 0 &&
	index(lp_v4, '\t\tip daddr @rule_r_ipp_disc_v4 tcp dport @rule_r_ipp_disc_ports ct mark set ct mark & 0xffffffcf | 0x30 return\n') >= 0 &&
	index(lean_ports.rules, 'set rule_r_p_single_ports {') < 0 &&
	index(lean_ports.rules, 'set rule_r_p_srange_ports {') < 0 &&
	index(lean_ports.rules, 'set rule_r_ipp_s_ports {') < 0 &&
	index(set_p_disc_blk, 'flags constant') >= 0 && index(set_p_disc_blk, 'flags interval') < 0 && index(set_p_disc_blk, 'auto-merge') < 0 &&
	index(set_ipp_disc_blk, 'flags constant') >= 0 && index(set_ipp_disc_blk, 'flags interval') < 0 &&
	index(set_p_mrng_blk, 'flags interval') >= 0 && index(set_p_mrng_blk, 'auto-merge') >= 0 && index(set_p_mrng_blk, 'flags constant') < 0,
	'tcp_udp uses single-rule meta l4proto { tcp, udp }, single port/range inlines without set, discrete multi-port uses flags constant, and range multi-port uses flags interval + auto-merge');

// 14. check_system_policies: unknown global.lan_interfaces warning and multi-LAN per-interface device resolution
let fw_unknown_lan = fw4_diag.check_system_policies(
	{ global: { lan_interfaces: [ 'lan', 'lan_typo' ] }, dns: {} },
	{
		skip_network_uci: true,
		network_uci: {
			lan: { '.type': 'interface', device: 'br-lan' }
		},
		firewall_uci: {
			defs: { '.type': 'defaults', input: 'ACCEPT', syn_flood: '0', drop_invalid: '0' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {},
		ubus_dump: {
			interface: [
				{ interface: 'lan', up: true, l3_device: 'br-lan' }
			]
		}
	}
);
check(length(fw_unknown_lan) == 1 &&
	index(fw_unknown_lan[0]?.message || '', 'lan_typo') >= 0 &&
	index(fw_unknown_lan[0]?.message || '', 'not found') >= 0,
	'check_system_policies warns when explicit global.lan_interfaces contains an unknown interface');

let fw_multi_lan_dev = fw4_diag.check_system_policies(
	{ global: { lan_interfaces: [ 'lan', 'iot' ] }, dns: {} },
	{
		skip_network_uci: true,
		lan_ifaces: [ 'br-lan', 'br-iot' ],
		network_uci: {
			lan: { '.type': 'interface', device: 'br-lan' },
			iot: { '.type': 'interface', device: 'br-iot' }
		},
		firewall_uci: {
			defs: { '.type': 'defaults', input: 'REJECT', syn_flood: '0', drop_invalid: '0' },
			z_lan: { '.type': 'zone', name: 'lan', device: [ 'br-lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {},
		ubus_dump: {
			interface: [
				{ interface: 'lan', up: true, l3_device: 'br-lan' },
				{ interface: 'iot', up: true, l3_device: 'br-iot' }
			]
		}
	}
);
check(length(fw_multi_lan_dev) == 1 &&
	index(fw_multi_lan_dev[0]?.message || '', '"iot"') >= 0 &&
	index(fw_multi_lan_dev[0]?.message || '', '"lan"') < 0,
	'check_system_policies resolves each LAN interface device independently without options.lan_ifaces pollution');

// 15. Equivalence between get_declared_src_sets() and actual src_* set declarations emitted by generate_rules()
function extract_declared_src_sets(rules_text) {
	let out = {};
	for (let line in split(rules_text, '\n')) {
		let m = match(line, /^\tset (src_[A-Za-z0-9_]+_v[46]) \{$/);
		if (m)
			out[m[1]] = true;
	}
	return out;
}

function sorted_set_keys(obj) {
	return join(',', sort(keys(obj || {})));
}

let eq_base_sources = {
	s_v4: { format: 'ip', family: 'ipv4', enabled: true, v4: [ '1.0.1.0/24' ], v6: [] },
	s_v6: { format: 'ip', family: 'ipv6', enabled: true, v4: [], v6: [ '2400:3200::/32' ] },
	s_auto_tcp: { format: 'ip', family: 'auto', enabled: true, v4: [ '1.0.2.0/24' ], v6: [ '2400:3201::/32' ] },
	s_auto_udp: { format: 'ip', family: 'auto', enabled: true, v4: [ '1.0.3.0/24' ], v6: [ '2400:3202::/32' ] },
	s_auto_tu: { format: 'ip', family: 'auto', enabled: true, v4: [ '1.0.4.0/24' ], v6: [ '2400:3203::/32' ] },
	s_blk: { format: 'ip', family: 'auto', enabled: true, v4: [ '1.0.5.0/24' ], v6: [ '2400:3204::/32' ] },
	s_dis: { format: 'ip', family: 'auto', enabled: false, v4: [ '1.0.6.0/24' ], v6: [ '2400:3205::/32' ] },
	s_dom: { format: 'domain', family: 'auto', enabled: true, v4: [], v6: [], domains: [ 'example.com' ] }
};

function make_eq_uci(acc_overrides, extra_rules, global_overrides) {
	let u = {
		global: { proxy_local: '0', ...(global_overrides || {}) },
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy', ...(acc_overrides || {}) },
		s_v4: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv4' },
		s_v6: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv6' },
		s_auto_tcp: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'auto' },
		s_auto_udp: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'auto' },
		s_auto_tu: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'auto' },
		s_blk: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'auto' },
		s_dis: { '.type': 'list_source', enabled: '0', format: 'ip', family: 'auto' },
		s_dom: { '.type': 'list_source', enabled: '1', format: 'domain', family: 'auto' }
	};
	let idx = 0;
	for (let r in extra_rules) {
		u[r.id] = { '.type': 'access_rule', '.index': idx++, ...r };
	}
	return u;
}

let eq_mixed_rules = [
	{ id: 'r_v4', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_v4', policy: 'bypass' },
	{ id: 'r_v6', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_v6', policy: 'bypass' },
	{ id: 'r_tcp', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_auto_tcp', policy: 'bypass' },
	{ id: 'r_udp', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_auto_udp', policy: 'bypass' },
	{ id: 'r_tu', enabled: '1', match_type: 'list', proto: 'tcp_udp', list_id: 's_auto_tu', policy: 'bypass' },
	{ id: 'r_blk', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_blk', policy: 'block' },
	{ id: 'r_dis', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_dis', policy: 'bypass' },
	{ id: 'r_dom', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_dom', policy: 'bypass' }
];

let eq_all_lan_expected =
	'src_s_auto_tcp_v4,src_s_auto_tcp_v6,src_s_auto_tu_v4,src_s_auto_tu_v6,' +
	'src_s_auto_udp_v4,src_s_auto_udp_v6,src_s_blk_v4,src_s_blk_v6,src_s_v4_v4,src_s_v6_v6';

let eq_cases = [
	{
		name: 'default_proxy main proxy_local=0 includes all active ip_list sets respecting family',
		uci: make_eq_uci({ default_policy: 'proxy', lan_device_mode: 'default_proxy' }, eq_mixed_rules),
		opts: { topology: 'main' },
		expected: eq_all_lan_expected
	},
	{
		name: 'default_proxy side proxy_local=1 default_policy=bypass still includes block via LAN eval',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_proxy' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'side' },
		expected: eq_all_lan_expected
	},
	{
		name: 'short_circuit_bypass proxy_local=0 declares zero src_* sets',
		uci: make_eq_uci({ default_policy: 'proxy', lan_device_mode: 'default_bypass' }, eq_mixed_rules),
		opts: { topology: 'main' },
		expected: ''
	},
	{
		name: 'pure device-block (default_bypass + block device only) declares zero src_* sets',
		uci: make_eq_uci({ default_policy: 'proxy', lan_device_mode: 'default_bypass' }, eq_mixed_rules),
		opts: { topology: 'main', lan_devices: [ { enabled: '1', mac: 'AA:BB:CC:DD:EE:09', policy: 'block' } ] },
		expected: ''
	},
	{
		name: 'default_bypass + proxy device activates LAN eval and includes block & both families',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules),
		opts: { topology: 'side', lan_devices: [ { enabled: '1', mac: 'AA:BB:CC:DD:EE:08', policy: 'proxy' } ] },
		expected: eq_all_lan_expected
	},
	{
		name: 'default_bypass + proxy_local=1 + default_policy=bypass + no fakeip/proxy declares zero src_* sets',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: ''
	},
	{
		name: 'default_bypass + proxy_local=1 + context v4-only fakeip declares only v4 bypass sets (no v6, no block)',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'main', context: { fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] } } },
		expected: 'src_s_auto_tcp_v4,src_s_auto_tu_v4,src_s_auto_udp_v4,src_s_v4_v4'
	},
	{
		name: 'default_bypass + proxy_local=1 + v6-only fakeip declares only v6 bypass sets (no v4, no block)',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'side', fakeip_v6: [ 'fc00::/18' ] },
		expected: 'src_s_auto_tcp_v6,src_s_auto_tu_v6,src_s_auto_udp_v6,src_s_v6_v6'
	},
	{
		name: 'default_bypass + proxy_local=1 + default_policy=block enables output eval for bypass/proxy only (no block)',
		uci: make_eq_uci({ default_policy: 'block', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: 'src_s_auto_tcp_v4,src_s_auto_tcp_v6,src_s_auto_tu_v4,src_s_auto_tu_v6,src_s_auto_udp_v4,src_s_auto_udp_v6,src_s_v4_v4,src_s_v6_v6'
	},
	{
		name: 'tcp-only v4-only output proxy prunes udp, v6, and block src_* sets',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, [
			{ id: 'r_p_v4', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_v4', policy: 'proxy' },
			{ id: 'r_b_v6', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_v6', policy: 'bypass' },
			{ id: 'r_b_udp', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_auto_udp', policy: 'bypass' },
			{ id: 'r_b_tu', enabled: '1', match_type: 'list', proto: 'tcp_udp', list_id: 's_auto_tu', policy: 'bypass' },
			{ id: 'r_blk', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_blk', policy: 'block' }
		], { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: 'src_s_auto_tu_v4,src_s_v4_v4'
	},
	{
		name: 'udp-only v6-only output proxy prunes tcp, v4, and block src_* sets',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, [
			{ id: 'r_p_v6', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_v6', policy: 'proxy' },
			{ id: 'r_b_tcp', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_auto_tcp', policy: 'bypass' },
			{ id: 'r_b_tu', enabled: '1', match_type: 'list', proto: 'tcp_udp', list_id: 's_auto_tu', policy: 'bypass' },
			{ id: 'r_blk', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_blk', policy: 'block' }
		], { proxy_local: '1' }),
		opts: { topology: 'side' },
		expected: 'src_s_auto_tu_v6,src_s_v6_v6'
	},
	{
		name: 'cross-proto cross-family (tcp v4 + udp v6) output proxy enforces paired (proto, family) matching',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, [
			{ id: 'r_p_v4', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_v4', policy: 'proxy' },
			{ id: 'r_p_v6', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_v6', policy: 'proxy' },
			{ id: 'r_b_tcp', enabled: '1', match_type: 'list', proto: 'tcp', list_id: 's_auto_tcp', policy: 'bypass' },
			{ id: 'r_b_udp', enabled: '1', match_type: 'list', proto: 'udp', list_id: 's_auto_udp', policy: 'bypass' },
			{ id: 'r_b_tu', enabled: '1', match_type: 'list', proto: 'tcp_udp', list_id: 's_auto_tu', policy: 'bypass' },
			{ id: 'r_blk', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_blk', policy: 'block' }
		], { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: 'src_s_auto_tcp_v4,src_s_auto_tu_v4,src_s_auto_tu_v6,src_s_auto_udp_v6,src_s_v4_v4,src_s_v6_v6'
	},
	{
		name: 'port/ip_port proxy rules and disabled list rules do not activate output_* or declare src_* sets',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, [
			{ id: 'r_p_port', enabled: '1', match_type: 'port', proto: 'tcp_udp', ports: [ '443' ], policy: 'proxy' },
			{ id: 'r_p_ipp', enabled: '1', match_type: 'ip_port', proto: 'tcp', ips: [ '1.1.1.1' ], ports: [ '8443' ], policy: 'proxy' },
			{ id: 'r_dis_rule', enabled: '0', match_type: 'list', proto: 'all', list_id: 's_v4', policy: 'proxy' },
			{ id: 'r_b_v4', enabled: '1', match_type: 'list', proto: 'all', list_id: 's_v4', policy: 'bypass' }
		], { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: ''
	},
	{
		name: 'opts.proxy_local=true overrides uci proxy_local=0 for live-pinned hot-reload',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '0' }),
		opts: { topology: 'main', proxy_local: true, context: { fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] } } },
		expected: 'src_s_auto_tcp_v4,src_s_auto_tu_v4,src_s_auto_udp_v4,src_s_v4_v4'
	},
	{
		name: 'opts.proxy_local=false overrides uci proxy_local=1 for live-pinned hot-reload',
		uci: make_eq_uci({ default_policy: 'bypass', lan_device_mode: 'default_bypass' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'side', proxy_local: false, context: { fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] } } },
		expected: ''
	},
	{
		name: 'access.enabled=0 declares zero src_* sets even with proxy_local=1',
		uci: make_eq_uci({ enabled: '0', default_policy: 'proxy', lan_device_mode: 'default_proxy' }, eq_mixed_rules, { proxy_local: '1' }),
		opts: { topology: 'main' },
		expected: ''
	}
];

for (let tc in eq_cases) {
	let common_opts = {
		source_entries: eq_base_sources,
		lan_ifaces: [ 'br-lan' ],
		lan_v4: [ '192.168.1.0/24' ],
		lan_v6: [ 'fd00::/64' ],
		wan_v4: [ '203.0.113.10' ],
		wan_v6: [ '2001:db8::1' ],
		skip_skgid: true,
		...tc.opts
	};
	let declared = nb.get_declared_src_sets(tc.uci, common_opts);
	let rules_txt = nb.generate_rules({ uci: tc.uci, mode: 'tproxy_redirect', ...common_opts });
	let generated = extract_declared_src_sets(rules_txt);
	let decl_s = sorted_set_keys(declared);
	let gen_s = sorted_set_keys(generated);
	check(decl_s == gen_s && decl_s == tc.expected,
		sprintf('get_declared_src_sets matches generate_rules (%s): got=[%s] gen=[%s] want=[%s]',
			tc.name, decl_s, gen_s, tc.expected));
}

// 16. Dataplane optimization regressions: dead NAT dnat removal, prerouting_dns proto/port-first order,
//     output_udp hoisted ct mark fastpath, and consecutive same-verdict device rule grouping
let dp_opt_res = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: work_dir + '/dp_opt_rules.nft',
	mode: 'tproxy_redirect',
	uci: {
		global: { proxy_local: '1' },
		dns: { hijack_lan_dns: '1' },
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	},
	lan_devices: [
		{ enabled: '1', mac: 'AA:BB:CC:DD:EE:01', ip: [ '192.168.1.10', '192.168.1.0/24', 'fd00::10' ], policy: 'bypass' },
		{ enabled: '1', mac: 'AA:BB:CC:DD:EE:02', ip: [ '192.168.1.10', '192.168.1.11', '192.168.1.0/24', 'fd00::11' ], policy: 'bypass' },
		{ enabled: '1', mac: 'AA:BB:CC:DD:EE:03', ip: '192.168.1.20', policy: 'proxy' },
		{ enabled: '1', mac: 'AA:BB:CC:DD:EE:04', policy: 'bypass' },
		{ enabled: '1', mac: 'AA:BB:CC:DD:EE:05', policy: 'block' }
	]
});
check(dp_opt_res.ok === true, 'dataplane optimization rules pass nft -c -f' + (dp_opt_res.error ? (': ' + dp_opt_res.error) : ''));

let opt_pdns = extract_chain(dp_opt_res.rules, 'prerouting_dns');
let opt_ptcp = extract_chain(dp_opt_res.rules, 'prerouting_tcp');
let opt_otcp = extract_chain(dp_opt_res.rules, 'output_tcp');
let opt_pacl = extract_chain(dp_opt_res.rules, 'prerouting_acl');
let opt_ptpx = extract_chain(dp_opt_res.rules, 'prerouting_tproxy');
let opt_fwd = extract_chain(dp_opt_res.rules, 'forward_acl');
let opt_oudp = extract_chain(dp_opt_res.rules, 'output_udp');

check(index(opt_pdns, 'ct status dnat return') < 0 &&
	index(opt_ptcp, 'ct status dnat return') < 0 &&
	index(opt_otcp, 'ct status dnat return') < 0 &&
	index(opt_pacl, 'ct status dnat return') >= 0 &&
	index(opt_ptpx, 'ct status dnat return') >= 0 &&
	index(opt_fwd, 'ct status dnat return') >= 0 &&
	index(opt_oudp, 'ct status dnat return') >= 0,
	'type nat chains omit dead ct status dnat return while filter/route chains preserve it');

let dns_l4 = index(opt_pdns, 'meta l4proto != { tcp, udp } return');
let dns_port = index(opt_pdns, 'th dport != 53 return');
let dns_iif = index(opt_pdns, 'iifname != @lan_ifaces return');
check(dns_l4 >= 0 && dns_port > dns_l4 && dns_iif > dns_port,
	'prerouting_dns filters non-TCP/UDP and non-53 before @lan_ifaces lookup');

let oudp_rep = index(opt_oudp, 'ct direction reply return');
let oudp_10 = index(opt_oudp, 'ct mark & 0x30 == 0x10 return');
let oudp_20 = index(opt_oudp, 'ct mark & 0x30 == 0x20 meta mark set 0x1 accept');
let oudp_inv = index(opt_oudp, 'ct state invalid,untracked return');
let oudp_fib = index(opt_oudp, 'fib daddr type { local, broadcast, multicast, anycast } return');
check(oudp_rep >= 0 && oudp_10 > oudp_rep && oudp_20 > oudp_10 && oudp_inv > oudp_20 && oudp_fib > oudp_inv,
	'output_udp checks cached ct mark fastpaths after ct direction reply, guards invalid/untracked after ct mark, and runs before fib daddr type');

let pos_byp_macs = index(opt_pacl, 'ether saddr { aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02 } ct mark set ct mark & 0xffffffcf | 0x10 return');
let pos_byp_v4h = index(opt_pacl, 'ip saddr { 192.168.1.10, 192.168.1.11 } ct mark set ct mark & 0xffffffcf | 0x10 return');
let pos_byp_v4c = index(opt_pacl, 'ip saddr 192.168.1.0/24 ct mark set ct mark & 0xffffffcf | 0x10 return');
let pos_byp_v6h = index(opt_pacl, 'ip6 saddr { fd00::10, fd00::11 } ct mark set ct mark & 0xffffffcf | 0x10 return');
let pos_prx_mac = index(opt_pacl, 'ether saddr aa:bb:cc:dd:ee:03 goto acl_traffic_eval');
let pos_byp2_mac = index(opt_pacl, 'ether saddr aa:bb:cc:dd:ee:04 ct mark set ct mark & 0xffffffcf | 0x10 return');
let pos_blk_mac = index(opt_pacl, 'ether saddr aa:bb:cc:dd:ee:05 ct mark set ct mark & 0xffffffcf | 0x30 return');
check(pos_byp_macs >= 0 && pos_byp_v4h > pos_byp_macs && pos_byp_v4c > pos_byp_v4h &&
	pos_byp_v6h > pos_byp_v4c && pos_prx_mac > pos_byp_v6h &&
	pos_byp2_mac > pos_prx_mac && pos_blk_mac > pos_byp2_mac &&
	index(dp_opt_res.rules, 'chain acl_lan_proxy {') < 0 &&
	index(opt_pacl, 'ct direction reply return\n\t\tct mark & 0x30 != 0 return\n\t\tmeta mark 0xff return') >= 0 &&
	index(opt_pdns, 'ether saddr { aa:bb:cc:dd:ee:04, aa:bb:cc:dd:ee:05 } return') >= 0,
	'emit_device_rules merges consecutive same-verdict MACs/host IPs with dedup, keeps CIDRs separate, preserves First-Match Wins, hoists ct mark fastpath without acl_lan_proxy, and merges bypass+block in prerouting_dns');

// 17. Control-plane refactor regressions: missing-table snapshot/counter short-circuit,
//     single-pass build/render bundle with caller IP overrides, and resolve_skgid bounds
let mt_path = work_dir + '/missing_table_rules.nft';
let mt_uci = {
	global: {},
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
	r_dom: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'domain', domains: [ 'example.com' ], policy: 'bypass' }
};
let mt_seed = nft.apply_rules({
	nft_bin: nft_bin,
	dry_run: true,
	output_path: mt_path,
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	lan_v6: [ 'fd00::/64' ],
	wan_v4: [ '203.0.113.10' ],
	wan_v6: [ '2001:db8::1' ]
});
check(mt_seed.ok === true, 'seed structural rules.nft for missing-table short-circuit test');

let mt_cmds = [];
let mt_res = nft.apply_rules({
	nft_bin: '/usr/sbin/nft',
	output_path: mt_path,
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	lan_v6: [ 'fd00::/64' ],
	wan_v4: [ '203.0.113.10' ],
	wan_v6: [ '2001:db8::1' ],
	runner: (argv) => {
		let cmd = join(' ', argv);
		push(mt_cmds, cmd);
		if (index(cmd, 'list counters') >= 0)
			return { rc: 1, output: 'Error: No such file or directory' };
		return { rc: 0, output: '' };
	}
});
check(mt_res.ok === true && mt_res.unchanged === false &&
	length(mt_cmds) == 2 &&
	index(mt_cmds[0], '-j list counters table inet nimbus') >= 0 &&
	index(mt_cmds[1], ' -f ') >= 0,
	'apply_rules skips snapshot_dynamic_dom_sets and redundant get_counters when table_exists returns false');

let ov_path = work_dir + '/bundle_override_rules.nft';
let ov_res = nft.apply_rules({
	nft_bin: nft_bin,
	output_path: ov_path,
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '10.99.0.0/24' ],
	wan_v4: [ '198.51.100.42' ],
	preserved_dom_sets: { dom_r_dom_v4: [ '93.184.216.34 timeout 2h expires 120s' ] },
	preserved_counters: { tcp_proxied: [ 5, 500 ], udp_proxied: [ 0, 0 ], acl_blocked: [ 0, 0 ] }
});
let ov_disk = fs.readfile(ov_path) || '';
check(ov_res.ok === true &&
	index(ov_res.rules, '10.99.0.0/24') >= 0 &&
	index(ov_res.rules, '198.51.100.42') >= 0 &&
	index(ov_res.rules, '93.184.216.34 timeout 2h expires 120s') >= 0 &&
	index(ov_res.rules, 'counter tcp_proxied { packets 5 bytes 500 }') >= 0 &&
	index(ov_disk, '10.99.0.0/24') >= 0 &&
	index(ov_disk, '93.184.216.34') < 0 &&
	index(ov_disk, 'packets 5') < 0,
	'build/render bundle preserves caller IP overrides and writes canonical structural rules.nft while loading live dom/counters');
check(nft.delete_table({ nft_bin: nft_bin }).ok === true, 'clean up bundle override live table');

check(nb.resolve_skgid({ skgid: false }) === null &&
	nb.resolve_skgid({ skgid: 0 }) === null &&
	nb.resolve_skgid({ skgid: '' }) === null &&
	nb.resolve_skgid({ skgid: ' 450 ' }) === 450 &&
	nb.resolve_skgid({ skgid: '4294967295' }) === null &&
	nb.resolve_skgid({ skgid: 4294967294 }) === 4294967294,
	'resolve_skgid delegates bounds validation cleanly to common.parse_int_range');

// 18. Commit 1 hardening: runtime effective_proxy_mark pinning, strict fail-fast mark/port validation,
//     get_counters error signaling, check_only structural disk invariant, staging/rename/timeout failures,
//     and tmpfs-unwritable fallback for delete_table & apply_static_guard
let pin_rules = nb.generate_rules({
	uci: {
		global: { proxy_local: '1' },
		proxy: { proxy_mark: '0x9', outbound_mark: '0xfe', redirect_port: '9991', tproxy_port: '9992' },
		access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' }
	},
	context: {
		effective_outbound_mark: '0xff',
		effective_proxy_mark: '0x3',
		effective_redirect_port: 7891,
		effective_tproxy_port: 7892
	},
	topology: 'main',
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	skip_skgid: true
});
check(index(pin_rules, 'meta mark set 0x3') >= 0 &&
	index(pin_rules, 'meta mark 0x3 iifname "lo"') >= 0 &&
	index(pin_rules, 'meta mark set 0x9') < 0 &&
	index(pin_rules, 'meta mark 0xff return') >= 0,
	'generate_rules pins runtime context.effective_proxy_mark over modified UCI proxy.proxy_mark');

let bad_pm = nft.apply_rules({
	dry_run: true,
	output_path: work_dir + '/bad_pm.nft',
	uci: { proxy: { proxy_mark: 'not_hex' }, access: { enabled: '1' } },
	topology: 'main',
	lan_ifaces: [ 'br-lan' ]
});
let bad_om = nft.apply_rules({
	dry_run: true,
	output_path: work_dir + '/bad_om.nft',
	uci: { proxy: { outbound_mark: '0x0' }, access: { enabled: '1' } },
	topology: 'main',
	lan_ifaces: [ 'br-lan' ]
});
let eq_marks = nft.apply_rules({
	dry_run: true,
	output_path: work_dir + '/eq_marks.nft',
	uci: { proxy: { outbound_mark: '0x5', proxy_mark: '0x5' }, access: { enabled: '1' } },
	topology: 'main',
	lan_ifaces: [ 'br-lan' ]
});
let bad_rp = nft.apply_rules({
	dry_run: true,
	output_path: work_dir + '/bad_rp.nft',
	uci: { proxy: { redirect_port: '70000' }, access: { enabled: '1' } },
	topology: 'main',
	lan_ifaces: [ 'br-lan' ]
});
let bad_tp = nft.apply_rules({
	dry_run: true,
	output_path: work_dir + '/bad_tp.nft',
	uci: { proxy: { tproxy_port: '0' }, access: { enabled: '1' } },
	topology: 'main',
	lan_ifaces: [ 'br-lan' ]
});
let gen_threw = false;
try {
	nb.generate_rules({
		uci: { proxy: { proxy_mark: 'zzz' } },
		topology: 'main',
		lan_ifaces: [ 'br-lan' ]
	});
} catch (e) {
	gen_threw = (index('' + e, 'proxy.proxy_mark') >= 0);
}
check(bad_pm.ok === false && bad_pm.code == common.ERR_VALIDATE_FAILED &&
	bad_om.ok === false && bad_om.code == common.ERR_VALIDATE_FAILED &&
	eq_marks.ok === false && eq_marks.code == common.ERR_VALIDATE_FAILED &&
	bad_rp.ok === false && bad_rp.code == common.ERR_VALIDATE_FAILED &&
	bad_tp.ok === false && bad_tp.code == common.ERR_VALIDATE_FAILED &&
	gen_threw === true,
	'invalid or colliding mark/port parameters fail fast with E_VALIDATE_FAILED instead of silently falling back to defaults');

let gc_err = nft.get_counters({
	nft_bin: '/usr/sbin/nft',
	runner: () => ({ rc: 1, output: 'Error: No such file or directory' })
});
let gc_to = nft.get_counters({
	nft_bin: '/usr/sbin/nft',
	runner: () => ({ rc: -9, output: 'timed out' })
});
let gc_bad_json = nft.parse_counters('{bad json');
check(gc_err.ok === false && index(gc_err.error, 'No such file') >= 0 && !exists(gc_err, 'tcp_connections') &&
	gc_to.ok === false && index(gc_to.error, 'timed out') >= 0 &&
	gc_bad_json.ok === false && gc_bad_json.code == common.ERR_VALIDATE_FAILED && !exists(gc_bad_json, 'tcp_connections'),
	'get_counters and parse_counters return ok=false without fake zero fields on nft error, timeout, or invalid JSON');

// check_only writes canonical structural script to out_path while validating live dynamic script
let ck_dyn_path = work_dir + '/check_only_dyn.nft';
let ck_dyn = nft.apply_rules({
	nft_bin: nft_bin,
	check_only: true,
	output_path: ck_dyn_path,
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	preserved_dom_sets: { dom_r_dom_v4: [ '93.184.216.34 timeout 2h expires 120s' ] },
	preserved_counters: { tcp_proxied: [ 5, 500 ], udp_proxied: [ 0, 0 ], acl_blocked: [ 0, 0 ] }
});
let ck_dyn_disk = fs.readfile(ck_dyn_path) || '';
check(ck_dyn.ok === true &&
	index(ck_dyn.rules, '93.184.216.34') >= 0 &&
	index(ck_dyn.rules, 'packets 5 bytes 500') >= 0 &&
	index(ck_dyn_disk, '93.184.216.34') < 0 &&
	index(ck_dyn_disk, 'packets 5') < 0,
	'check_only validates live script with dynamic elements while committing canonical structural rules.nft');

// Staging failure, rename failure, and nft timeout (rc < 0) clean up all staged temp files
let blocker_file = work_dir + '/stage_blocker';
check(common.write_new_file(blocker_file, 'x', 0600), 'create regular file blocker for staging failure test');
let stage_fail_apply = nft.apply_rules({
	nft_bin: '/usr/sbin/nft',
	output_path: blocker_file + '/rules.nft',
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	runner: () => ({ rc: 0, output: '' })
});
check(stage_fail_apply.ok === false && stage_fail_apply.stage_failed === true,
	'apply_rules returns ok=false when staging temp file cannot be created');

let rename_dir = work_dir + '/rename_target_dir';
let rename_out = rename_dir + '/rules.nft';
check(common.ensure_dir(rename_out, 0755) && common.write_new_file(rename_out + '/keep', '1', 0600),
	'create non-empty directory at out_path to trigger rename EISDIR/ENOTEMPTY failure');
let rename_fail = nft.apply_rules({
	nft_bin: '/usr/sbin/nft',
	output_path: rename_out,
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	preserved_counters: { tcp_proxied: [ 3, 180 ], udp_proxied: [ 0, 0 ], acl_blocked: [ 0, 0 ] },
	runner: () => ({ rc: 0, output: '' })
});
let leftover_tmps = [];
for (let entry in (fs.lsdir(rename_dir) || [])) {
	if (index(entry, '.tmp.') >= 0)
		push(leftover_tmps, entry);
}
check(rename_fail.ok === false && index(rename_fail.error, 'failed to commit') >= 0 && length(leftover_tmps) == 0,
	'apply_rules cleans up staged temp files when fs.rename fails');

let to_dir = work_dir + '/nft_timeout_dir';
check(common.ensure_dir(to_dir, 0755), 'create nft_timeout_dir');
let to_apply = nft.apply_rules({
	nft_bin: '/usr/sbin/nft',
	output_path: to_dir + '/rules.nft',
	uci: mt_uci,
	lan_ifaces: [ 'br-lan' ],
	lan_v4: [ '192.168.1.0/24' ],
	preserved_counters: { tcp_proxied: [ 2, 120 ], udp_proxied: [ 0, 0 ], acl_blocked: [ 0, 0 ] },
	runner: () => ({ rc: -9, output: '' })
});
let to_reload = nft.reload_sets({
	src_cn_ipv4_v4: [ '1.0.1.0/24' ]
}, {
	nft_bin: '/usr/sbin/nft',
	force_apply: true,
	output_path: to_dir + '/list_sets.nft',
	runner: () => ({ rc: -9, output: '' })
});
let to_leftovers = [];
for (let entry in (fs.lsdir(to_dir) || [])) {
	if (index(entry, '.tmp.') >= 0)
		push(to_leftovers, entry);
}
check(to_apply.ok === false && index(to_apply.error, '-9') >= 0 &&
	to_reload.ok === false && index(to_reload.error, '-9') >= 0 &&
	fs.stat(to_dir + '/rules.nft') == null &&
	fs.stat(to_dir + '/list_sets.nft') == null &&
	length(to_leftovers) == 0,
	'apply_rules and reload_sets handle nft timeout (rc < 0) cleanly without leaving staged files or out_path');

// Live kernel test: delete_table and apply_static_guard succeed even when TMPDIR & out_path staging are unwritable
let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let nimbus_lib = repo_root + '/nimbus/files/usr/share/nimbus';
let blocked_tmp = blocker_file + '/unwritable_tmp';
let sg_fallback_rc = system([
	'/usr/bin/env', 'TMPDIR=' + blocked_tmp, 'NFT_BIN=' + nft_bin,
	'/usr/bin/ucode', '-S', '-L', nimbus_lib, '-e',
	sprintf("import * as nft from 'nft_manager'; let r = nft.apply_static_guard({ output_path: '%s/rules.nft' }); exit((r.ok === true && r.rules_file_unwritten === true) ? 0 : 1);", blocked_tmp)
]);
check(sg_fallback_rc == 0 && nft.table_exists({ nft_bin: nft_bin }) === true,
	'apply_static_guard falls back to inline nft execution when tmpfs/staging is unwritable');

let del_fallback_rc = system([
	'/usr/bin/env', 'TMPDIR=' + blocked_tmp, 'NFT_BIN=' + nft_bin,
	'/usr/bin/ucode', '-S', '-L', nimbus_lib, '-e',
	"import * as nft from 'nft_manager'; let r = nft.delete_table(); exit((r.ok === true) ? 0 : 1);"
]);
check(del_fallback_rc == 0 && nft.table_exists({ nft_bin: nft_bin }) === false,
	'delete_table succeeds via zero-tmpfs inline nft fallback even when TMPDIR is completely unwritable');

// Live kernel test: writable out_path + unwritable TMPDIR (staging succeeds, run_cmd_capture tmp_failed -> direct fallback commits both kernel table and rules.nft)
let sg_writable_out = work_dir + '/sg_tmpfail_rules.nft';
let sg_tmpfail_rc = system([
	'/usr/bin/env', 'TMPDIR=' + blocked_tmp, 'NFT_BIN=' + nft_bin,
	'/usr/bin/ucode', '-S', '-L', nimbus_lib, '-e',
	sprintf("import * as nft from 'nft_manager'; let r = nft.apply_static_guard({ output_path: '%s' }); exit((r.ok === true && r.rules_file_unwritten !== true) ? 0 : 1);", sg_writable_out)
]);
check(sg_tmpfail_rc == 0 &&
	nft.table_exists({ nft_bin: nft_bin }) === true &&
	fs.stat(sg_writable_out) != null &&
	nft.delete_table({ nft_bin: nft_bin }).ok === true,
	'apply_static_guard falls back to direct nft execution and still commits rules.nft when out_path is writable but TMPDIR is unwritable');

// 19. Commit 3 cleanup: strict module boundaries (no facade re-exports), mandatory reload_sets output_path,
//     dynamic synflood_rate/burst diagnostics, and resilient SSOT get_declared_src_sets
let removed_facade_syms = [
	'sanitize_set_token', 'make_src_set_names', 'make_dom_set_names',
	'filter_source_ip_list', 'resolve_skgid', 'get_declared_src_sets',
	'generate_rules', 'build_static_guard_rules', 'build_set_reload_script',
	'check_fw4_lan_input', 'check_system_policies'
];
let leaked_facade_syms = filter(removed_facade_syms, (sym) => exists(nft, sym));
check(length(leaked_facade_syms) == 0,
	'nft_manager no longer re-exports nft_builder/fw4_diag facade symbols');

let rl_no_out = nft.reload_sets({ src_cn_ipv4_v4: [ '1.0.1.0/24' ] }, { dry_run: true });
check(rl_no_out.ok === false && rl_no_out.code == common.ERR_INVALID_ARG &&
	index(rl_no_out.error, 'output_path') >= 0,
	'reload_sets requires explicit output_path and fails fast with E_INVALID_ARG');

let fw_custom_syn = fw4_diag.check_system_policies(
	{ global: { lan_interfaces: [ 'lan' ] }, dns: {} },
	{
		topology: 'main',
		skip_network_uci: true,
		lan_ifaces: [ 'br-lan' ],
		firewall_uci: {
			defs: { '.type': 'defaults', input: 'ACCEPT', syn_flood: '1', synflood_rate: '200/s', synflood_burst: '400', drop_invalid: '0' },
			z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], input: 'ACCEPT' }
		},
		dhcp_uci: {}
	}
);
check(length(fw_custom_syn) == 1 &&
	index(fw_custom_syn[0]?.message || '', '(200/s burst 400)') >= 0,
	'check_system_policies reports configured synflood_rate and synflood_burst dynamically');

let dirty_uci_src = nb.get_declared_src_sets({
	global: { proxy_local: '1' },
	proxy: { proxy_mark: 'bad_mark', redirect_port: '99999' },
	access: { enabled: '1', default_policy: 'proxy', lan_device_mode: 'default_proxy' },
	s_v4: { '.type': 'list_source', enabled: '1', format: 'ip', family: 'ipv4' },
	r1: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'list', proto: 'all', list_id: 's_v4', policy: 'bypass' }
}, { source_entries: { s_v4: { format: 'ip', enabled: true, family: 'ipv4', v4: [ '1.0.1.0/24' ], v6: [] } } });
check(dirty_uci_src.src_s_v4_v4 === true && length(keys(dirty_uci_src)) == 1,
	'get_declared_src_sets derives src_* sets via build_rules_plan SSOT without being blocked by unapplied dirty UCI mark/port');

printf('test_nft_manager.uc: %d assertions passed\n', passed);
