#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as net from 'network';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/net_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

// 1. classify_ip_or_cidr
check(net.classify_ip_or_cidr('0.0.0.0/0') == null &&
	net.classify_ip_or_cidr('::/0') == null &&
	net.classify_ip_or_cidr('192.168.10.254/24')?.value == '192.168.10.0/24' &&
	net.classify_ip_or_cidr('192.168.10.9/32')?.value == '192.168.10.9/32' &&
	net.classify_ip_or_cidr('2001:0db8:0000:0000::1/064')?.value == '2001:db8::/64' &&
	net.classify_ip_or_cidr('2001:0db8::9/128')?.value == '2001:db8::9/128',
	'classify_ip_or_cidr rejects /0 prefixes, masks host bits, preserves /32 & /128, and canonicalizes IPv6 notation');

// 2. validate_lan_interfaces (fail-fast)
check(net.validate_lan_interfaces({ global: {} }).ok === true &&
	net.validate_lan_interfaces({ global: { lan_interfaces: '' } }).ok === true &&
	net.validate_lan_interfaces({ global: { lan_interfaces: [ 'lan', 'wg0', 'iot.10', 'br-vlan_2' ] } }).ok === true,
	'validate_lan_interfaces accepts empty and valid logical interface names');
check(net.validate_lan_interfaces({ global: { lan_interfaces: 'bad iface' } }).ok === false &&
	net.validate_lan_interfaces({ global: { lan_interfaces: [ 'lan', '..' ] } }).ok === false &&
	net.validate_lan_interfaces({ global: { lan_interfaces: [ 'evil" }\nflush ruleset\n#' ] } }).ok === false &&
	net.validate_lan_interfaces({ global: { lan_interfaces: [ 'a' + sprintf('%064d', 0) ] } }).ok === false,
	'validate_lan_interfaces rejects spaces, dotdot, quotes/newlines, and >64-char names');

// 3. @alias, list device, injection rejection, and WAN6 /128 host vs ip6prefix
let net_alias_dir = work_dir + '/net_alias_uci';
check(common.ensure_dir(net_alias_dir, 0755), 'create net_alias_dir');
check(fs.writefile(net_alias_dir + '/network',
	"config interface 'lan'\n\tlist device 'br-lan'\n\tlist device 'eth0.20'\n\n" +
	"config interface 'lan6'\n\toption device '@lan'\n\n" +
	"config interface 'wan'\n\toption ipaddr '203.0.113.55/24'\n\n" +
	"config interface 'wan6'\n\toption ip6addr '2001:db8:dead::2/64'\n\toption ip6prefix '2001:db8:beef::/56'\n"
) != null, 'write network UCI fixture');

let ctx_net = net.resolve_context({
	global: {
		lan_interfaces: [ 'lan6', 'evil" }\nflush ruleset\n#', '..' ]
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
	'resolve_context handles @alias, list device, invalid filtering, and WAN6 /128 host vs ip6prefix');

// 4. PPPoE wan_6 auto-discovery, lan_interfaces exclusion, and fe80::/10 link-local filtering
let ctx_pppoe = net.resolve_context({
	global: { lan_interfaces: [ 'lan' ] }
}, {
	uci_confdir: net_alias_dir,
	uci_savedir: net_alias_dir + '/.uci',
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
			{ interface: 'wan', up: true, 'ipv4-address': [ { address: '100.64.10.2', mask: 32 } ], 'ipv6-address': [ { address: 'fe80::1', mask: 64 } ] },
			{
				interface: 'wan_6',
				up: true,
				'ipv6-address': [
					{ address: 'fe80::2', mask: 64 },
					{ address: 'febf::1234', mask: 64 },
					{ address: '2001:db8:cafe::1', mask: 128 }
				],
				'ipv6-prefix': [
					{ address: 'fe80::', mask: 64 },
					{ address: '2001:db8:100::', mask: 56 }
				]
			}
		]
	}
});
check(index(ctx_pppoe.wan_v4, '100.64.10.2') >= 0 &&
	index(ctx_pppoe.wan_v6, '2001:db8:cafe::1') >= 0 &&
	index(ctx_pppoe.wan_v6, '2001:db8:100::/56') >= 0 &&
	index(ctx_pppoe.wan_v6, 'fe80::1') < 0 &&
	index(ctx_pppoe.wan_v6, 'fe80::2') < 0 &&
	index(ctx_pppoe.wan_v6, 'febf::1234') < 0 &&
	index(ctx_pppoe.wan_v6, 'fe80::/64') < 0,
	'auto-discovers PPPoE wan_6, keeps CGNAT wan_v4 and 2001:db8::/56 wan_v6, and filters fe80::/10 link-local');

let ctx_lan_excl = net.resolve_context({
	global: { lan_interfaces: [ 'lan', 'wan_6' ] }
}, {
	uci_confdir: net_alias_dir,
	uci_savedir: net_alias_dir + '/.uci',
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan' },
			{ interface: 'wan', up: true, 'ipv4-address': [ { address: '203.0.113.5', mask: 24 } ] },
			{ interface: 'wan_6', up: true, l3_device: 'eth1.6', 'ipv6-address': [ { address: '2001:db8:999::1', mask: 64 } ] }
		]
	}
});
check(index(ctx_lan_excl.wan_v6, '2001:db8:999::1') < 0 &&
	index(ctx_lan_excl.lan_v6, '2001:db8:999::/64') >= 0,
	'does not auto-discover <wname>_6 into wan_v6 when listed in lan_interfaces');

let ll_uci_dir = work_dir + '/ll_uci';
check(common.ensure_dir(ll_uci_dir, 0755), 'create ll_uci_dir');
check(fs.writefile(ll_uci_dir + '/network',
	"config interface 'lan'\n\toption device 'br-lan'\n\n" +
	"config interface 'wan'\n\toption ipaddr '100.64.20.5/24'\n\n" +
	"config interface 'wan6'\n\tlist ip6addr 'fe80::9/64'\n\tlist ip6addr '2001:db8:dead::2/64'\n\tlist ip6prefix 'fe80::/64'\n\tlist ip6prefix '2001:db8:beef::/56'\n"
) != null, 'write link-local UCI fallback fixture');
let ctx_ll_uci = net.resolve_context({ global: {} }, {
	uci_confdir: ll_uci_dir,
	uci_savedir: ll_uci_dir + '/.uci',
	ubus_dump: { interface: [] }
});
check(index(ctx_ll_uci.wan_v4, '100.64.20.5') >= 0 &&
	index(ctx_ll_uci.wan_v6, '2001:db8:dead::2') >= 0 &&
	index(ctx_ll_uci.wan_v6, '2001:db8:beef::/56') >= 0 &&
	index(ctx_ll_uci.wan_v6, 'fe80::9') < 0 &&
	index(ctx_ll_uci.wan_v6, 'fe80::/64') < 0,
	'UCI fallback filters fe80::/10 link-local from wan_v6 while preserving CGNAT wan_v4 and GUA wan_v6');

// 5. Auto-detection: standard main, custom multi-WAN metric order, cold-boot main/side, side ignoring factory wan + masq lan, lan6 alias, wg0, /proc/net/route
let auto_main = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	firewall_uci: {
		z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		z_wan: { '.type': 'zone', name: 'wan', network: [ 'wan', 'wan6' ], masq: '1' },
		f_lw: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
			{ interface: 'wan', up: true, l3_device: 'pppoe-wan', 'ipv4-address': [ { address: '203.0.113.10', mask: 32 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ] },
			{ interface: 'wan6', up: true, l3_device: 'pppoe-wan', 'ipv6-address': [ { address: '2001:db8:1::1', mask: 128 } ], route: [ { target: '::', mask: 0, metric: 0 } ] }
		]
	}
});
check(auto_main.topology == 'main' &&
	auto_main.lan_interfaces[0] == 'lan' && auto_main.lan_ifaces[0] == 'br-lan' &&
	index(auto_main.wan_interfaces, 'wan') >= 0 && index(auto_main.wan_interfaces, 'wan6') >= 0 &&
	index(auto_main.wan_v4, '203.0.113.10') >= 0 && index(auto_main.wan_v6, '2001:db8:1::1') >= 0,
	'auto-detects standard main router with ubus default routes and fw4 lan->wan');

let auto_mwan = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
			{ interface: 'pppoe_ct', up: true, l3_device: 'pppoe-ct', 'ipv4-address': [ { address: '203.0.113.20', mask: 32 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 20 } ] },
			{ interface: 'wwan', up: true, l3_device: 'wwan0', 'ipv4-address': [ { address: '198.51.100.30', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 10 } ] }
		]
	}
});
check(auto_mwan.topology == 'main' &&
	auto_mwan.wan_interfaces[0] == 'wwan' && auto_mwan.wan_interfaces[1] == 'pppoe_ct' &&
	index(auto_mwan.wan_v4, '198.51.100.30') >= 0 && index(auto_mwan.wan_v4, '203.0.113.20') >= 0,
	'auto-detects custom multi-WAN names ordered by ascending metric');

let auto_cold_main = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static', ipaddr: '192.168.1.1', netmask: '255.255.255.0' },
		wan: { '.type': 'interface', device: 'eth1', proto: 'pppoe' },
		wan6: { '.type': 'interface', device: 'eth1', proto: 'dhcpv6' }
	},
	firewall_uci: {
		z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		z_wan: { '.type': 'zone', name: 'wan', network: [ 'wan', 'wan6' ], masq: '1' },
		f_lw: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
	},
	ubus_dump: { interface: [] }
});
check(auto_cold_main.topology == 'main' &&
	index(auto_cold_main.wan_interfaces, 'wan') >= 0 &&
	index(auto_cold_main.wan_interfaces, 'wan6') >= 0,
	'cold-boot main router detects main topology and discovers fw4 WAN interfaces');

let auto_side = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	firewall_uci: {
		z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ], masq: '1' },
		z_wan: { '.type': 'zone', name: 'wan', network: [ 'wan', 'wan6' ], masq: '1' },
		f_lw: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.1.1', metric: 0 } ] },
			{ interface: 'wan', up: false }
		]
	}
});
check(auto_side.topology == 'side' && length(auto_side.wan_interfaces) == 0 &&
	length(auto_side.wan_v4) == 0 && length(auto_side.wan_v6) == 0,
	'single-arm side router ignores untouched factory wan and masq=1 lan');

let auto_cold_side_gw = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static', ipaddr: '192.168.1.2', gateway: '192.168.1.1' },
		wan: { '.type': 'interface', device: 'eth1', proto: 'dhcp' }
	},
	ubus_dump: { interface: [] }
});
let auto_cold_side_dhcp = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: { lan: { '.type': 'interface', device: 'br-lan', proto: 'dhcp' } },
	ubus_dump: { interface: [] }
});
check(auto_cold_side_gw.topology == 'side' && length(auto_cold_side_gw.wan_interfaces) == 0 &&
	auto_cold_side_dhcp.topology == 'side',
	'cold-boot side router detected from UCI lan gateway or proto=dhcp');

let auto_side_lan6 = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static', ipaddr: '192.168.1.2' },
		lan6: { '.type': 'interface', device: '@lan', proto: 'dhcpv6' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ] },
			{ interface: 'lan6', up: true, l3_device: 'br-lan', 'ipv6-address': [ { address: '2001:db8:55::2', mask: 64 } ], route: [ { target: '::', mask: 0, metric: 0 } ] }
		]
	}
});
check(auto_side_lan6.topology == 'side' &&
	index(auto_side_lan6.lan_aliases, 'lan6') >= 0 &&
	index(auto_side_lan6.lan_v6, '2001:db8:55::/64') >= 0,
	'side router with lan6 @lan alias detects side topology and includes lan6 GUA prefix in lan_v6');

let auto_side_wg = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static', gateway: '192.168.1.1' },
		wg0: { '.type': 'interface', proto: 'wireguard' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'wg0', up: true, l3_device: 'wg0', proto: 'wireguard', route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ] },
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 10 } ] }
		]
	}
});
check(auto_side_wg.topology == 'side' && length(auto_side_wg.wan_interfaces) == 0,
	'side router with lower-metric WireGuard default route stays side');

let proc_rt_side = work_dir + '/proc_route_side';
let proc_rt_main = work_dir + '/proc_route_main';
check(common.atomic_write(proc_rt_side,
	'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' +
	'br-lan\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n',
	0644), 'write side /proc/net/route fixture');
check(common.atomic_write(proc_rt_main,
	'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' +
	'eth1\t00000000\t010071CB\t0003\t0\t0\t0\t00000000\t0\t0\t0\n',
	0644), 'write main /proc/net/route fixture');
let auto_proc_side = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	proc_route_path: proc_rt_side,
	ubus_dump: { interface: [ { interface: 'lan', up: true, l3_device: 'br-lan' } ] }
});
let auto_proc_main = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	proc_route_path: proc_rt_main,
	ubus_dump: { interface: [ { interface: 'lan', up: true, l3_device: 'br-lan' } ] }
});
check(auto_proc_side.topology == 'side' && auto_proc_main.topology == 'main',
	'proc_route_path accurately detects side (br-lan) vs main (eth1)');

// 6. Bug-fix regressions from code review
// 6a. lan -> iot (unmasqueraded) and unforwarded docker (masq=1) must NOT be classified as WAN
let fw_no_false_wan = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	firewall_uci: {
		z_lan: { '.type': 'zone', name: 'lan', network: [ 'lan' ] },
		z_iot: { '.type': 'zone', name: 'iot', network: [ 'iot' ] },
		z_docker: { '.type': 'zone', name: 'docker', network: [ 'docker0' ], masq: '1' },
		z_uplink: { '.type': 'zone', name: 'uplink', network: [ 'fiber' ], masq: '1' },
		f_li: { '.type': 'forwarding', src: 'lan', dest: 'iot' },
		f_lu: { '.type': 'forwarding', src: 'lan', dest: 'uplink' }
	},
	ubus_dump: { interface: [] }
});
check(index(fw_no_false_wan.wan_interfaces, 'iot') < 0 &&
	index(fw_no_false_wan.wan_interfaces, 'docker0') < 0 &&
	index(fw_no_false_wan.wan_interfaces, 'fiber') >= 0,
	'fw4 WAN discovery ignores unmasqueraded iot forwarding and unforwarded masq=1 docker while accepting forwarded masq=1 uplink');

// 6b. disabled='1' sibling interface sharing WAN physical device must NOT be included
let disabled_sib = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static' },
		wan: { '.type': 'interface', device: 'eth1', proto: 'dhcp' },
		wan_old: { '.type': 'interface', device: 'eth1', proto: 'static', ipaddr: '198.51.100.99/24', disabled: '1' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'wan', up: true, device: 'eth1', 'ipv4-address': [ { address: '203.0.113.8', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ] }
		]
	}
});
check(index(disabled_sib.wan_interfaces, 'wan_old') < 0 &&
	index(disabled_sib.wan_v4, '198.51.100.99') < 0 &&
	index(disabled_sib.wan_v4, '203.0.113.8') >= 0,
	'disabled=1 sibling interface sharing WAN device is excluded from wan_interfaces and wan_v4');

// 6c. WireGuard/tunnel default route is excluded from wan_interfaces even in main topology
let main_wg_excl = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static' },
		wan: { '.type': 'interface', device: 'eth1', proto: 'dhcp' },
		wg0: { '.type': 'interface', proto: 'wireguard' }
	},
	ubus_dump: {
		interface: [
			{ interface: 'wg0', up: true, l3_device: 'wg0', proto: 'wireguard', 'ipv4-address': [ { address: '10.66.0.2', mask: 32 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ] },
			{ interface: 'wan', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '203.0.113.11', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 10 } ] }
		]
	}
});
check(main_wg_excl.topology == 'main' &&
	index(main_wg_excl.wan_interfaces, 'wg0') < 0 &&
	index(main_wg_excl.wan_interfaces, 'wan') >= 0,
	'WireGuard default route is excluded from wan_interfaces in main topology');

// 6d. resolve_lan_interfaces with no lan zone never hijacks unrelated guest/iot forwarding zones; explicit overrides auto
let no_lan_zone = net.resolve_lan_interfaces({ global: {} }, {
	skip_network_uci: true,
	firewall_uci: {
		z_guest: { '.type': 'zone', name: 'guest', network: [ 'guest', 'iot' ] },
		z_wan: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1' },
		f_gw: { '.type': 'forwarding', src: 'guest', dest: 'wan' }
	}
});
check(length(no_lan_zone.names) == 1 && no_lan_zone.names[0] == 'lan' && no_lan_zone.explicit === false,
	'resolve_lan_interfaces falls back to ["lan"] without hijacking guest/iot forwarding zones');

let custom_fw_ctx = {
	z_lan: { '.type': 'zone', name: 'lan', network: [ 'home' ] },
	z_guest: { '.type': 'zone', name: 'guest', network: [ 'guest', 'iot' ] },
	z_wan: { '.type': 'zone', name: 'wan', network: [ 'wan' ], masq: '1' },
	f_lw: { '.type': 'forwarding', src: 'lan', dest: 'wan' }
};
let auto_lan_fw = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	firewall_uci: custom_fw_ctx,
	ubus_dump: { interface: [] }
});
let override_lan = net.resolve_context({ global: { lan_interfaces: [ 'lan', 'wg0' ] } }, {
	skip_network_uci: true,
	firewall_uci: custom_fw_ctx,
	ubus_dump: { interface: [] }
});
check(length(auto_lan_fw.lan_interfaces) == 1 && auto_lan_fw.lan_interfaces[0] == 'home' &&
	length(override_lan.lan_interfaces) == 2 &&
	index(override_lan.lan_interfaces, 'lan') >= 0 && index(override_lan.lan_interfaces, 'wg0') >= 0,
	'empty lan_interfaces auto-detects fw4 lan zone "home"; explicit list overrides auto');

// 6e. unknown_lan_interfaces catches typos without flagging offline UCI-configured interfaces
let unk_ctx = net.resolve_context({ global: { lan_interfaces: [ 'lan', 'wg0', 'lan_typo' ] } }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan' },
		wg0: { '.type': 'interface', proto: 'wireguard' }
	},
	ubus_dump: {
		interface: [ { interface: 'lan', up: true, l3_device: 'br-lan' } ]
	}
});
check(length(unk_ctx.unknown_lan_interfaces) == 1 && unk_ctx.unknown_lan_interfaces[0] == 'lan_typo',
	'unknown_lan_interfaces reports missing typo "lan_typo" while accepting offline UCI interface "wg0"');

// 6f. collect_own_ips captures IPv4, IPv6, and ipv6-prefix-assignment local-address
let own = net.collect_own_ips({
	lan: {
		'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ],
		'ipv6-prefix-assignment': [ { address: '2001:db8:1::', mask: 64, 'local-address': { address: '2001:db8:1::1', mask: 64 } } ]
	}
}, {
	wan: { ipaddr: '203.0.113.5/24', ip6addr: '2001:db8:2::2/64' }
});
check(own['192.168.1.1'] === true && own['2001:db8:1::1'] === true &&
	own['203.0.113.5'] === true && own['2001:db8:2::2'] === true,
	'collect_own_ips captures ubus IPv4, PD local-address, and network UCI IPv4/IPv6');

// 6g. resolve_context reuses passed options.net_ctx snapshot directly, unless IP overrides are supplied
let reused = net.resolve_context({ global: {} }, { net_ctx: auto_main });
let overridden_ip = net.resolve_context({ global: {} }, { net_ctx: auto_main, wan_v4: [ '198.51.100.99' ] });
check(reused == auto_main &&
	length(overridden_ip.wan_v4) == 1 && overridden_ip.wan_v4[0] == '198.51.100.99',
	'resolve_context reuses options.net_ctx unless explicit IP overrides are passed');

// 6h. Cold-boot fallback skips disabled wan/wan6 UCI sections
let cold_disabled_wan = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	network_uci: {
		lan: { '.type': 'interface', device: 'br-lan', proto: 'static', ipaddr: '192.168.1.1' },
		wan: { '.type': 'interface', device: 'eth1', proto: 'static', disabled: '1' },
		wan6: { '.type': 'interface', device: 'eth1', proto: 'static', disabled: '1' }
	},
	ubus_dump: { interface: [] }
});
check(cold_disabled_wan.topology == 'main' && length(cold_disabled_wan.wan_interfaces) == 0,
	'cold-boot fallback ignores disabled wan/wan6 sections');

// 6i. ubus-only PPPoE sibling discovery matches l3_device ('pppoe-wan')
let pppoe_l3_ctx = net.resolve_context({ global: {} }, {
	skip_network_uci: true,
	ubus_dump: {
		interface: [
			{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
			{ interface: 'wan', up: true, device: 'eth1', l3_device: 'pppoe-wan', 'ipv4-address': [ { address: '203.0.113.10', mask: 32 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ] },
			{ interface: 'wan6', up: true, device: 'pppoe-wan', l3_device: 'pppoe-wan', 'ipv6-address': [ { address: '2001:db8:2::1', mask: 64 } ] }
		]
	}
});
check(pppoe_l3_ctx.topology == 'main' &&
	index(pppoe_l3_ctx.wan_interfaces, 'wan') >= 0 &&
	index(pppoe_l3_ctx.wan_interfaces, 'wan6') >= 0,
	'ubus-only PPPoE sibling discovery matches wan l3_device against wan6 device');

// 6j. resolve_lan_interfaces matches validate_lan_interfaces scalar semantics (no whitespace splitting)
let bad_scalar_lan = net.resolve_lan_interfaces({ global: { lan_interfaces: 'bad iface' } }, {
	skip_network_uci: true
});
check(length(bad_scalar_lan.names) == 1 && bad_scalar_lan.names[0] == 'lan' && bad_scalar_lan.explicit === false,
	'resolve_lan_interfaces rejects scalar "bad iface" instead of splitting on whitespace');

// 6k. get_zone_networks ignores anonymous section key when zone has no name/network/device/subnet
check(length(net.get_zone_networks({ '.type': 'zone' })) == 0 &&
	net.get_zone_networks({ '.type': 'zone', name: 'lan' })[0] == 'lan',
	'get_zone_networks never synthesizes an anonymous UCI section key');

// 6l. unknown_lan_interfaces ignores non-interface network sections like "globals"
let non_iface_ctx = net.resolve_context({ global: { lan_interfaces: [ 'lan', 'globals' ] } }, {
	skip_network_uci: true,
	network_uci: {
		globals: { '.type': 'globals' },
		lan: { '.type': 'interface', device: 'br-lan' }
	},
	ubus_dump: { interface: [] }
});
check(length(non_iface_ctx.unknown_lan_interfaces) == 1 && non_iface_ctx.unknown_lan_interfaces[0] == 'globals',
	'unknown_lan_interfaces flags non-interface network sections such as "globals"');

// 6m. side_lan_risk detects IPv6 LAN subnet overlap
let side_v6_risk = net.resolve_wan_upstream_dns({ global: {} }, {
	skip_network_uci: true,
	kernel_ipv6: true,
	ubus_dump: {
		interface: [
			{
				interface: 'lan',
				up: true,
				l3_device: 'br-lan',
				'ipv6-address': [ { address: 'fd00:1234::2', mask: 64 } ],
				route: [ { target: '::', mask: 0, nexthop: 'fd00:1234::1', metric: 0 } ],
				'dns-server': [ 'fd00:1234::1' ]
			}
		]
	}
});
check(side_v6_risk.server == 'fd00:1234::1' && side_v6_risk.side_lan_risk === true,
	'resolve_wan_upstream_dns sets side_lan_risk=true when side-router IPv6 upstream DNS overlaps LAN subnet');

printf('test_network.uc: %d assertions passed\n', passed);
