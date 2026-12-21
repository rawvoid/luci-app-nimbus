#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as route from 'route_manager';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/route_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

let proc_sys = work_dir + '/proc_sys';
check(common.ensure_dir(proc_sys + '/net/core', 0755), 'create mock proc_sys/net/core');
check(common.ensure_dir(proc_sys + '/net/ipv4/conf/all', 0755), 'create mock proc_sys/net/ipv4/conf/all');
check(common.ensure_dir(proc_sys + '/net/ipv4/conf/br-lan', 0755), 'create mock proc_sys/net/ipv4/conf/br-lan');

function write_mock_proc(rel, val) {
	return common.atomic_write(proc_sys + '/' + rel, '' + val + '\n', 0644);
}

function read_mock_proc(rel) {
	let s = fs.readfile(proc_sys + '/' + rel);
	return (type(s) == 'string') ? trim(s) : null;
}

write_mock_proc('net/core/rmem_max', '212992');
write_mock_proc('net/core/wmem_max', '8388608');
write_mock_proc('net/ipv4/conf/all/rp_filter', '1');
write_mock_proc('net/ipv4/conf/all/send_redirects', '1');
write_mock_proc('net/ipv4/conf/br-lan/rp_filter', '2');
write_mock_proc('net/ipv4/conf/br-lan/send_redirects', '1');

let backup_path = work_dir + '/sysctl_backup.json';
let mock_state_path = work_dir + '/mock_route_state.json';

function mock_ip_runner(log_arr, rule_show_output) {
	return (argv) => {
		push(log_arr, join(' ', argv));
		if (index(argv, 'show') >= 0)
			return { rc: 0, output: rule_show_output || '' };
		if (index(argv, 'del') >= 0)
			return 2;
		return 0;
	};
}

// 1. Dual-stack command sequence & UDP buffer tuning
let recorded = [];
let res_dual = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'main',
	kernel_ipv6: true,
	proxy_mark: '0x1',
	route_table: '100',
	lan_ifaces: [ 'br-lan' ],
	runner: mock_ip_runner(recorded, '')
});

check(res_dual.ok === true, 'dual-stack setup_routes succeeds');
check(length(recorded) == 8, 'dual-stack setup_routes executes 8 ip commands');
check(recorded[0] == '/sbin/ip -4 route replace local 0.0.0.0/0 dev lo table 100', 'cmd 0 replaces ipv4 local default route BEFORE policy rule');
check(recorded[1] == '/sbin/ip -4 rule show', 'cmd 1 checks existing ipv4 rules');
check(recorded[2] == '/sbin/ip -4 rule del lookup 100', 'cmd 2 deletes stale ipv4 rule');
check(recorded[3] == '/sbin/ip -4 rule add fwmark 0x1 lookup 100 pref 1000', 'cmd 3 adds ipv4 fwmark rule');
check(recorded[4] == '/sbin/ip -6 route replace local ::/0 dev lo table 100', 'cmd 4 replaces ipv6 local default route BEFORE policy rule');
check(recorded[5] == '/sbin/ip -6 rule show', 'cmd 5 checks existing ipv6 rules');
check(recorded[6] == '/sbin/ip -6 rule del lookup 100', 'cmd 6 deletes stale ipv6 rule');
check(recorded[7] == '/sbin/ip -6 rule add fwmark 0x1 lookup 100 pref 1000', 'cmd 7 adds ipv6 fwmark rule');
check(read_mock_proc('net/core/rmem_max') == '4194304', 'rmem_max raised from 212992 to 4194304');
check(read_mock_proc('net/core/wmem_max') == '8388608', 'wmem_max >= 4194304 left untouched');
check(read_mock_proc('net/ipv4/conf/all/send_redirects') == '1' &&
	read_mock_proc('net/ipv4/conf/br-lan/rp_filter') == '2',
	'main topology does not alter side-router sysctls');

// 1b. already_healthy reload path skips rule del/add when matching rule already exists uniquely
let rec_healthy = [];
let res_healthy = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'main',
	kernel_ipv6: true,
	proxy_mark: '0x1',
	route_table: '100',
	lan_ifaces: [ 'br-lan' ],
	runner: mock_ip_runner(rec_healthy, '1000:\tfrom all fwmark 0x1 lookup 100\n')
});
check(res_healthy.ok === true &&
	length(rec_healthy) == 4 &&
	rec_healthy[0] == '/sbin/ip -4 route replace local 0.0.0.0/0 dev lo table 100' &&
	rec_healthy[1] == '/sbin/ip -4 rule show' &&
	rec_healthy[2] == '/sbin/ip -6 route replace local ::/0 dev lo table 100' &&
	rec_healthy[3] == '/sbin/ip -6 rule show',
	'already_healthy reload skips rule del and rule add');

// 1c. Duplicate rules or rule show failure fall back to rule del and rule add
let rec_dup = [];
let res_dup = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'main',
	kernel_ipv6: false,
	proxy_mark: '0x1',
	route_table: '100',
	lan_ifaces: [ 'br-lan' ],
	runner: mock_ip_runner(rec_dup, '1000:\tfrom all fwmark 0x1 lookup 100\n1001:\tfrom all fwmark 0x1 lookup 100\n')
});
check(res_dup.ok === true &&
	length(rec_dup) == 4 &&
	rec_dup[2] == '/sbin/ip -4 rule del lookup 100' &&
	rec_dup[3] == '/sbin/ip -4 rule add fwmark 0x1 lookup 100 pref 1000',
	'duplicate rules in rule show trigger del and add');

let rec_show_fail = [];
let res_show_fail = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'main',
	kernel_ipv6: false,
	proxy_mark: '0x1',
	route_table: '100',
	lan_ifaces: [ 'br-lan' ],
	runner: (argv) => {
		push(rec_show_fail, join(' ', argv));
		if (index(argv, 'show') >= 0)
			return { rc: 1, output: 'netlink error' };
		if (index(argv, 'del') >= 0)
			return 2;
		return 0;
	}
});
check(res_show_fail.ok === true &&
	length(rec_show_fail) == 4 &&
	rec_show_fail[2] == '/sbin/ip -4 rule del lookup 100' &&
	rec_show_fail[3] == '/sbin/ip -4 rule add fwmark 0x1 lookup 100 pref 1000',
	'non-zero rule show exit code falls back to del and add');

// 2. IPv6-disabled kernel skips -6 commands cleanly
let rec_v4 = [];
let res_v4 = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: work_dir + '/mock_route_state_v4.json',
	kernel_ipv6: false,
	proxy_mark: '0x20',
	route_table: '150',
	runner: mock_ip_runner(rec_v4, '')
});
check(res_v4.ok === true &&
	length(rec_v4) == 4 &&
	index(rec_v4, '/sbin/ip -4 rule add fwmark 0x20 lookup 150 pref 1000') >= 0 &&
	length(filter(rec_v4, (c) => index(c, ' -6 ') >= 0)) == 0,
	'IPv6-disabled kernel configures IPv4 rule/route and skips all ip -6 commands');

// 3. Side-router sysctl tuning (preserves all.rp_filter, relaxes LAN rp_filter=2 under strict RPF, incremental backup for added LAN devs)
check(common.ensure_dir(proc_sys + '/net/ipv4/conf/br-iot', 0755), 'create mock proc_sys/net/ipv4/conf/br-iot');
write_mock_proc('net/ipv4/conf/br-iot/rp_filter', '1');
write_mock_proc('net/ipv4/conf/br-iot/send_redirects', '1');

let res_side1 = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'side',
	lan_ifaces: [ 'br-lan' ],
	runner: mock_ip_runner([], '')
});
check(res_side1.ok === true, 'side-router setup_routes succeeds');
check(read_mock_proc('net/ipv4/conf/all/rp_filter') == '1' &&
	read_mock_proc('net/ipv4/conf/all/send_redirects') == '0' &&
	read_mock_proc('net/ipv4/conf/br-lan/rp_filter') == '2' &&
	read_mock_proc('net/ipv4/conf/br-lan/send_redirects') == '0',
	'side-router sets send_redirects=0, keeps all.rp_filter=1 intact, and uses loose rp_filter=2 on br-lan');
check(fs.stat(backup_path) != null, 'side-router creates sysctl_backup.json');

// Second reload adds br-iot -> MUST preserve original br-lan snapshot AND append br-iot backup
let res_side2 = route.setup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	topology: 'side',
	lan_ifaces: [ 'br-lan', 'br-iot' ],
	runner: mock_ip_runner([], '')
});
check(res_side2.ok === true, 'second side-router setup_routes reload with added br-iot succeeds');
let saved_bkp = common.read_json(backup_path);
check(saved_bkp['net.ipv4.conf.all.rp_filter'] == null &&
	saved_bkp['net.ipv4.conf.all.send_redirects'] == '1' &&
	saved_bkp['net.ipv4.conf.br-lan.rp_filter'] == '2' &&
	saved_bkp['net.ipv4.conf.br-lan.send_redirects'] == '1' &&
	saved_bkp['net.ipv4.conf.br-iot.rp_filter'] == '1' &&
	saved_bkp['net.ipv4.conf.br-iot.send_redirects'] == '1' &&
	read_mock_proc('net/ipv4/conf/br-iot/rp_filter') == '2' &&
	read_mock_proc('net/ipv4/conf/br-iot/send_redirects') == '0',
	'repeated side-router reload preserves original snapshot and incrementally backs up newly added br-iot');

let clean_cmds = [];
let res_clean = route.cleanup_routes({
	ip_bin: '/sbin/ip',
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: mock_state_path,
	route_table: '100',
	kernel_ipv6: true,
	runner: mock_ip_runner(clean_cmds, '')
});
check(res_clean.ok === true &&
	clean_cmds[0] == '/sbin/ip -4 rule del lookup 100' &&
	clean_cmds[1] == '/sbin/ip -4 route flush table 100' &&
	clean_cmds[2] == '/sbin/ip -6 rule del lookup 100' &&
	clean_cmds[3] == '/sbin/ip -6 route flush table 100',
	'cleanup_routes executes dual-stack rule del and route flush commands');
check(read_mock_proc('net/ipv4/conf/all/rp_filter') == '1' &&
	read_mock_proc('net/ipv4/conf/all/send_redirects') == '1' &&
	read_mock_proc('net/ipv4/conf/br-lan/rp_filter') == '2' &&
	read_mock_proc('net/ipv4/conf/br-lan/send_redirects') == '1' &&
	read_mock_proc('net/ipv4/conf/br-iot/rp_filter') == '1' &&
	read_mock_proc('net/ipv4/conf/br-iot/send_redirects') == '1' &&
	fs.stat(backup_path) == null,
	'cleanup_routes restores original sysctls for both br-lan and br-iot and removes sysctl_backup.json');

// OpenWrt default all.rp_filter=0 && br-lan.rp_filter=0 must stay untouched (0, not tightened to 2)
write_mock_proc('net/ipv4/conf/all/rp_filter', '0');
write_mock_proc('net/ipv4/conf/br-lan/rp_filter', '0');
let res_side_def0 = route.apply_side_sysctls([ 'br-lan' ], { proc_sys_root: proc_sys, sysctl_backup_path: backup_path });
check(res_side_def0.ok === true &&
	read_mock_proc('net/ipv4/conf/all/rp_filter') == '0' &&
	read_mock_proc('net/ipv4/conf/br-lan/rp_filter') == '0',
	'side-router leaves OpenWrt default rp_filter=0 untouched');
route.restore_side_sysctls({ proc_sys_root: proc_sys, sysctl_backup_path: backup_path });

// 4. Live kernel policy routing, self-healing (`ensure_routes`), route_table switch cleanup, and cleanup idempotency in container
let route_state_path = work_dir + '/route_state.json';
let live_opts = {
	proc_sys_root: proc_sys,
	sysctl_backup_path: backup_path,
	route_state_path: route_state_path,
	proxy_mark: '0x1',
	route_table: '110'
};

check(route.cleanup_routes(live_opts).ok === true, 'initial live cleanup_routes succeeds');
let live_set = route.setup_routes(live_opts);
check(live_set.ok === true, 'live setup_routes adds IPv4 and IPv6 policy rules and routes');

let ens_ok = route.ensure_routes(live_opts);
check(ens_ok.ok === true && ens_ok.repaired === false,
	'ensure_routes detects healthy IPv4/IPv6 rules and routes without unnecessary repair');

// Simulate netifd flushing IPv4 rule and verify self-healing
system([ '/sbin/ip', '-4', 'rule', 'del', 'lookup', '110' ]);
let ens_repaired = route.ensure_routes(live_opts);
check(ens_repaired.ok === true && ens_repaired.repaired === true,
	'ensure_routes detects missing IPv4 rule and self-heals policy routing');

// Simulate netifd removing IPv6 local route in table 110 (rule still intact!) and verify self-healing
system([ '/sbin/ip', '-6', 'route', 'del', 'local', '::/0', 'dev', 'lo', 'table', '110' ]);
let ens_repaired_v6 = route.ensure_routes(live_opts);
check(ens_repaired_v6.ok === true && ens_repaired_v6.repaired === true,
	'ensure_routes detects removed IPv6 local route in table 110 and self-heals policy routing');

let ens_after = route.ensure_routes(live_opts);
check(ens_after.ok === true && ens_after.repaired === false,
	'policy routes are healthy after ensure_routes self-healing');

// Switch route_table 110 -> 111 and verify old table 110 is cleaned without orphans
let live_opts_111 = { ...live_opts, route_table: '111' };
let sw_res = route.setup_routes(live_opts_111);
check(sw_res.ok === true, 'switching route_table 110 -> 111 succeeds');
check(route.ensure_routes(live_opts_111).repaired === false, 'new route_table 111 is healthy');
check(route.cleanup_routes(live_opts_111).ok === true && fs.stat(route_state_path) == null,
	'cleanup_routes cleans table 111 and removes route_state.json');

// Re-setup table 110, add an extra duplicate rule manually, and verify cleanup_routes deletes all duplicates
check(route.setup_routes(live_opts).ok === true, 're-setup table 110 for duplicate cleanup test');
system([ '/sbin/ip', '-4', 'rule', 'add', 'fwmark', '0x1', 'lookup', '110', 'pref', '1001' ]);
check(route.cleanup_routes(live_opts).ok === true, 'live cleanup_routes deletes all duplicate rules');
check(route.cleanup_routes(live_opts).ok === true, 'live cleanup_routes is idempotent when called again');

let ens_after_clean = route.ensure_routes({
	...live_opts,
	runner: (argv) => {
		if (index(argv, 'show') >= 0)
			return { rc: 0, output: '' };
		return 0;
	}
});
check(ens_after_clean.ok === true && ens_after_clean.repaired === true,
	'ensure_routes repairs when rule show output lacks lookup table');

// 4. Auto-detect side topology from ubus_dump without explicit topology option
let auto_side_dir = work_dir + '/auto_side_uci';
let auto_side_proc = work_dir + '/auto_side_proc';
let auto_side_bkp = work_dir + '/auto_side_bkp.json';
check(common.ensure_dir(auto_side_dir, 0755) && common.ensure_dir(auto_side_proc + '/net/ipv4/conf/all', 0755) &&
	common.ensure_dir(auto_side_proc + '/net/ipv4/conf/br-lan', 0755), 'create auto_side dirs');
check(common.atomic_write(auto_side_proc + '/net/ipv4/conf/all/rp_filter', '1\n', 0644) &&
	common.atomic_write(auto_side_proc + '/net/ipv4/conf/all/send_redirects', '1\n', 0644) &&
	common.atomic_write(auto_side_proc + '/net/ipv4/conf/br-lan/rp_filter', '1\n', 0644) &&
	common.atomic_write(auto_side_proc + '/net/ipv4/conf/br-lan/send_redirects', '1\n', 0644),
	'seed auto_side mock sysctl files');
let res_auto_side = route.setup_routes({
	ip_bin: '/sbin/ip',
	uci_confdir: auto_side_dir,
	uci_savedir: auto_side_dir + '/.uci',
	proc_sys_root: auto_side_proc,
	sysctl_backup_path: auto_side_bkp,
	route_state_path: work_dir + '/auto_side_route_state.json',
	ubus_dump: {
		interface: [
			{
				interface: 'lan',
				up: true,
				l3_device: 'br-lan',
				'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ],
				route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.1.1', metric: 0 } ]
			}
		]
	},
	runner: mock_ip_runner([], '')
});
check(res_auto_side.ok === true &&
	res_auto_side.params.topology == 'side' &&
	trim(fs.readfile(auto_side_proc + '/net/ipv4/conf/all/send_redirects') || '') == '0' &&
	trim(fs.readfile(auto_side_proc + '/net/ipv4/conf/all/rp_filter') || '') == '1' &&
	trim(fs.readfile(auto_side_proc + '/net/ipv4/conf/br-lan/send_redirects') || '') == '0' &&
	trim(fs.readfile(auto_side_proc + '/net/ipv4/conf/br-lan/rp_filter') || '') == '2',
	'setup_routes auto-detects side topology from ubus default route and tunes send_redirects/rp_filter');

printf('test_route_manager.uc: %d assertions passed\n', passed);
