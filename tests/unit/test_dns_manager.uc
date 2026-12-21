#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';
import * as common from 'common';
import * as dns from 'dns_manager';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/dns_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

let conf_dir = work_dir + '/etc_config';
let save_dir = work_dir + '/tmp_uci';
let backup_path = work_dir + '/dns_backup.json';
check(common.ensure_dir(conf_dir, 0755), 'create conf_dir');
check(common.ensure_dir(save_dir, 0755), 'create save_dir');

let initial_dhcp =
	"config dnsmasq\n" +
	"\toption domainneeded '1'\n" +
	"\toption localise_queries '1'\n" +
	"\toption resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'\n" +
	"\toption cachesize '1000'\n" +
	"\tlist server '223.5.5.5'\n";

check(common.atomic_write(conf_dir + '/dhcp', initial_dhcp, 0644), 'seed dhcp config');

function get_dnsmasq_uci() {
	let cur = uci.cursor(conf_dir, save_dir);
	let sec = null;
	cur.foreach('dhcp', 'dnsmasq', (s) => {
		if (!sec)
			sec = s;
	});
	cur.unload('dhcp');
	return sec;
}

// 1. First takeover in mode='dnsmasq_singbox' creates backup and modifies dhcp.@dnsmasq[0]
let reload_calls = [];
let res_sb = dns.apply_dns({
	dns: {
		mode: 'dnsmasq_singbox',
		singbox_dns_port: '5353'
	}
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	effective_dns_port: 5353,
	runner: (argv) => {
		push(reload_calls, join(' ', argv));
		return 0;
	}
});

check(res_sb.ok === true && res_sb.mode == 'dnsmasq_singbox' && res_sb.reloaded === true,
	'apply_dns in dnsmasq_singbox mode succeeds and reloads dnsmasq');
check(length(reload_calls) == 1 && reload_calls[0] == '/etc/init.d/dnsmasq reload',
	'dnsmasq reload invoked with array argv');

let bkp_stat = fs.stat(backup_path);
check(bkp_stat != null && (bkp_stat.mode & 0777) == 0600,
	'dns_backup.json created with 0600 permissions');

let bkp1 = common.read_json(backup_path);
check(type(bkp1) == 'object' &&
	bkp1.noresolv === null &&
	bkp1.resolvfile == '/tmp/resolv.conf.d/resolv.conf.auto' &&
	bkp1.cachesize == '1000' &&
	bkp1.dnssec === null &&
	type(bkp1.server) == 'array' && length(bkp1.server) == 1 && bkp1.server[0] == '223.5.5.5',
	'dns_backup.json accurately captures original pre-takeover dhcp.@dnsmasq[0] fields');

let dm_sb = get_dnsmasq_uci();
check(dm_sb.noresolv == '1' &&
	dm_sb.cachesize == '0' &&
	dm_sb.dnssec == '0' &&
	type(dm_sb.server) == 'array' && length(dm_sb.server) == 1 && dm_sb.server[0] == '127.0.0.1#5353',
	'dnsmasq_singbox mode sets noresolv=1, cachesize=0, dnssec=0, server=[127.0.0.1#5353]');

// 2. Second takeover / reload MUST NOT overwrite existing dns_backup.json
let res_sb2 = dns.apply_dns({
	dns: {
		mode: 'dnsmasq_singbox',
		singbox_dns_port: '6053'
	}
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	effective_dns_port: 6053,
	runner: () => 0
});
check(res_sb2.ok === true, 'second apply_dns reload succeeds');

let bkp2 = common.read_json(backup_path);
check(bkp2.noresolv === null &&
	bkp2.cachesize == '1000' &&
	bkp2.server[0] == '223.5.5.5',
	'repeated apply_dns preserves original dns_backup.json without overwriting');

let dm_sb2 = get_dnsmasq_uci();
check(dm_sb2.server[0] == '127.0.0.1#6053', 'second reload updates server port to 127.0.0.1#6053');

// 3. Switch to mode='dnsmasq_custom' preserves backup and restores original cachesize/dnssec
let res_custom = dns.apply_dns({
	dns: {
		mode: 'dnsmasq_custom',
		custom_servers: [ '127.0.0.1#5335', '192.168.1.2#5353' ]
	}
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
check(res_custom.ok === true && res_custom.mode == 'dnsmasq_custom', 'apply_dns in dnsmasq_custom mode succeeds');

let dm_custom = get_dnsmasq_uci();
check(dm_custom.noresolv == '1' &&
	dm_custom.cachesize == '1000' &&
	dm_custom.dnssec == null &&
	type(dm_custom.server) == 'array' &&
	length(dm_custom.server) == 2 &&
	dm_custom.server[0] == '127.0.0.1#5335' &&
	dm_custom.server[1] == '192.168.1.2#5353',
	'dnsmasq_custom mode sets custom_servers and restores original cachesize/dnssec from backup');

let res_upstream = dns.apply_dns(null, {
	mode: 'dnsmasq_singbox',
	effective_dns_port: 5354,
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
check(res_upstream.ok === true && get_dnsmasq_uci().server[0] == '127.0.0.1#5354',
	'apply_dns in dnsmasq_singbox mode forwards to 127.0.0.1#<port>');

// 4. Lossless restore_dns restores original state and deletes dns_backup.json
let restore_calls = [];
let res_restore = dns.restore_dns({
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: (argv) => {
		push(restore_calls, join(' ', argv));
		return 0;
	}
});
check(res_restore.ok === true && res_restore.restored === true,
	'restore_dns succeeds');
check(fs.stat(backup_path) == null, 'restore_dns deletes dns_backup.json');
check(length(restore_calls) == 1 && restore_calls[0] == '/etc/init.d/dnsmasq reload',
	'restore_dns reloads dnsmasq');

let dm_restored = get_dnsmasq_uci();
check(dm_restored.noresolv == null &&
	dm_restored.dnssec == null &&
	dm_restored.resolvfile == '/tmp/resolv.conf.d/resolv.conf.auto' &&
	dm_restored.cachesize == '1000' &&
	type(dm_restored.server) == 'array' && length(dm_restored.server) == 1 && dm_restored.server[0] == '223.5.5.5' &&
	dm_restored.domainneeded == '1',
	'restore_dns losslessly restores all dhcp.@dnsmasq[0] options and deletes temporary ones');

// 5. Idempotent restore_dns when backup does not exist
let res_noop = dns.restore_dns({
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
check(res_noop.ok === true && res_noop.restored === false,
	'restore_dns is a safe no-op when dns_backup.json does not exist');

// 6. Validation error when mode='dnsmasq_custom' has empty custom_servers or unsupported mode
let res_bad_custom = dns.apply_dns({
	dns: {
		mode: 'dnsmasq_custom',
		custom_servers: []
	}
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
check(res_bad_custom.ok === false && res_bad_custom.code == common.ERR_VALIDATE_FAILED,
	'dnsmasq_custom mode rejects empty custom_servers');
let res_bad_mode_sb = dns.apply_dns({
	dns: { mode: 'singbox' }
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
let res_bad_mode_custom = dns.apply_dns({
	dns: { mode: 'custom', custom_servers: [ '223.5.5.5' ] }
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	runner: () => 0
});
check(res_bad_mode_sb.ok === false && res_bad_mode_sb.code == common.ERR_INVALID_ARG &&
	res_bad_mode_custom.ok === false && res_bad_mode_custom.code == common.ERR_INVALID_ARG,
	'legacy dns.mode="singbox" and "custom" are rejected as unsupported');

// 7. End-to-end integration with supervisor.uc (--prepare-start, --prepare-reload, --stop, and fail_open=1 Fail Handler)
let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let nimbus_lib = repo_root + '/nimbus/files/usr/share/nimbus';
let sup_script = nimbus_lib + '/supervisor.uc';
let singbox_bin = getenv('SINGBOX_BIN') || '/usr/local/bin/sing-box';
let fixture_profile = repo_root + '/tests/fixtures/v114_modern.json';
let run_dir = work_dir + '/run';
check(common.ensure_dir(run_dir, 0755), 'create run_dir for supervisor dns test');

let nimbus_uci_text =
	"config main 'global'\n" +
	"\toption enabled '1'\n" +
	"\toption proxy_mode 'tproxy_redirect'\n" +
	"\toption fail_open '1'\n\n" +
	"config proxy 'proxy'\n" +
	"\toption redirect_port '7891'\n" +
	"\toption tproxy_port '7892'\n" +
	"\toption outbound_mark '0xff'\n" +
	"\toption proxy_mark '0x1'\n" +
	"\toption route_table '100'\n\n" +
	"config dns 'dns'\n" +
	"\toption mode 'dnsmasq_singbox'\n" +
	"\toption singbox_dns_port '5353'\n";
check(common.atomic_write(conf_dir + '/nimbus', nimbus_uci_text, 0644), 'write nimbus uci with dns.mode=dnsmasq_singbox');

function run_sup(arg) {
	return system([
		'/bin/sh', '-c',
		'NIMBUS_UCI_CONFDIR="$1" NIMBUS_UCI_SAVEDIR="$2" NIMBUS_DNS_BACKUP_FILE="$3" ' +
		'NIMBUS_BIN_PATH="$4" NIMBUS_PROFILE_PATH="$5" NIMBUS_WORK_DIR="$6" ' +
		'NIMBUS_CONFIG_FILE="$6/config.json" NIMBUS_PID_FILE="$6/sing-box.pid" ' +
		'NIMBUS_STATE_FILE="$6/state.json" NIMBUS_LOCK_FILE="$6/nimbus.lock" ' +
		'NIMBUS_RULES_FILE="$6/rules.nft" NIMBUS_LOG_FILE="$6/nimbus.log" ' +
		'NIMBUS_CHECK_DIR="$6/check-dir" NIMBUS_NFT_CHECK_ONLY=1 NIMBUS_SKIP_ROUTES=1 ' +
		'exec /usr/bin/ucode -S -L "$7" "$8" "$9"',
		'sh', conf_dir, save_dir, backup_path, singbox_bin, fixture_profile, run_dir, nimbus_lib, sup_script, arg
	]);
}

check(run_sup('--prepare-start') == 0, 'supervisor --prepare-start with dns.mode=dnsmasq_singbox succeeds');
check(fs.stat(backup_path) != null && get_dnsmasq_uci().server[0] == '127.0.0.1#5353',
	'supervisor --prepare-start takes over dnsmasq and writes dns_backup.json');

check(run_sup('--prepare-reload') == 0 || run_sup('--prepare-reload') == 10,
	'supervisor --prepare-reload succeeds');
check(common.read_json(backup_path).server[0] == '223.5.5.5',
	'supervisor --prepare-reload does not overwrite original dns_backup.json');

check(run_sup('--fail-handler') == 0, 'supervisor --fail-handler with fail_open=1 succeeds');
check(fs.stat(backup_path) == null && get_dnsmasq_uci().server[0] == '223.5.5.5',
	'supervisor --fail-handler (fail_open=1) restores dnsmasq from dns_backup.json');

check(run_sup('--prepare-start') == 0 && fs.stat(backup_path) != null,
	're-takeover on --prepare-start creates backup again');
check(run_sup('--stop') == 0, 'supervisor --stop succeeds');
check(fs.stat(backup_path) == null && get_dnsmasq_uci().server[0] == '223.5.5.5' &&
	get_dnsmasq_uci().cachesize == '1000',
	'supervisor --stop restores dnsmasq and deletes dns_backup.json');

// 8. Conditional rebind_protection handling (IPv6 fc00::/18 vs 198.18-only), legacy backup backfill, and reload failure propagation
let dhcp_rebind =
	"config dnsmasq\n" +
	"\toption domainneeded '1'\n" +
	"\toption rebind_protection '1'\n" +
	"\toption resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'\n" +
	"\toption cachesize '1000'\n" +
	"\tlist server '223.5.5.5'\n";
check(common.atomic_write(conf_dir + '/dhcp', dhcp_rebind, 0644), 'seed dhcp with rebind_protection=1');

// 198.18.0.0/15-only Fake-IP must keep rebind_protection='1' intact
let res_198 = dns.apply_dns({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path,
	effective_dns_port: 5353, fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] },
	runner: () => 0
});
check(res_198.ok === true && res_198.rebind_disabled === false && get_dnsmasq_uci().rebind_protection == '1',
	'dnsmasq_singbox mode with 198.18.0.0/15-only Fake-IP preserves rebind_protection=1');

// IPv6 fc00::/18 Fake-IP disables rebind_protection='0' and records original '1' in backup
let res_fc00 = dns.apply_dns({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path,
	effective_dns_port: 5353, fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [ 'fc00::/18' ] },
	runner: () => 0
});
check(res_fc00.ok === true && res_fc00.rebind_disabled === true &&
	get_dnsmasq_uci().rebind_protection == '0' &&
	common.read_json(backup_path)?.rebind_protection == '1',
	'dnsmasq_singbox mode with IPv6 fc00::/18 Fake-IP sets rebind_protection=0 while preserving original 1 in backup');

// Switching back to non-private Fake-IP restores rebind_protection='1' immediately
let res_back = dns.apply_dns({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path,
	effective_dns_port: 5353, fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] },
	runner: () => 0
});
check(res_back.ok === true && get_dnsmasq_uci().rebind_protection == '1',
	'switching away from private/IPv6 Fake-IP restores rebind_protection=1 from snapshot');

// Legacy backup snapshot missing rebind_protection key gets backfilled before modification
check(common.write_json_atomic(backup_path, {
	noresolv: null, resolvfile: '/tmp/resolv.conf.d/resolv.conf.auto',
	server: [ '223.5.5.5' ], cachesize: '1000', dnssec: null
}, 0600), 'write legacy dns_backup.json without rebind_protection key');
let res_bf = dns.apply_dns({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path,
	effective_dns_port: 5353, fakeip: { ipv4: [], ipv6: [ 'fc00::/18' ] },
	runner: () => 0
});
check(res_bf.ok === true && get_dnsmasq_uci().rebind_protection == '0' &&
	common.read_json(backup_path)?.rebind_protection == '1',
	'apply_dns backfills missing rebind_protection into pre-upgrade dns_backup.json');
check(dns.restore_dns({ uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path, runner: () => 0 }).ok === true &&
	get_dnsmasq_uci().rebind_protection == '1',
	'restore_dns restores backfilled rebind_protection=1');

// dnsmasq reload failure must propagate as ok=false instead of silent success
let res_reload_fail = dns.apply_dns({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path,
	effective_dns_port: 5353, runner: () => 1
});
check(res_reload_fail.ok === false && res_reload_fail.code == common.ERR_INTERNAL && res_reload_fail.reloaded === false,
	'apply_dns propagates non-zero dnsmasq reload exit code as error');
dns.restore_dns({ uci_confdir: conf_dir, uci_savedir: save_dir, backup_path: backup_path, runner: () => 0 });

// 9. Domain Access Control compiler (Top-Down Suffix Shadowing, nftset capability, 99-nimbus-acl.conf diff & cleanup)
check(dns.parse_dnsmasq_nftset_support('Dnsmasq version 2.90\nCompile time options: IPv6 GNU-getopt no-DBus UBus no-i18n no-IDN DHCP DHCPv6 no-Lua TFTP conntrack ipset nftset auth cryptohash DNSSEC loop-detect inotify dumpfile\n') === true,
	'parse_dnsmasq_nftset_support detects dnsmasq-full nftset support');
check(dns.parse_dnsmasq_nftset_support('Dnsmasq version 2.90\nCompile time options: IPv6 GNU-getopt no-DBus UBus no-i18n no-IDN DHCP no-DHCPv6 no-Lua TFTP no-conntrack no-ipset no-nftset no-auth\n') === false,
	'parse_dnsmasq_nftset_support detects no-nftset build');

// 9a. Top-Down Suffix Shadowing under dns.mode='dnsmasq_singbox':
// Rule 1: api.cn.example.com -> proxy
// Rule 2: cn.example.com -> bypass
// Rule 3: sub.ads.org -> bypass
// Rule 4: ads.org -> block
// Rule 5: cn.example.com -> block (duplicate domain in lower priority rule must be ignored!)
let shadow_uci = {
	global: {},
	dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' },
	access: { enabled: '1', default_policy: 'proxy' },
	r1: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'api.cn.example.com' ], policy: 'proxy' },
	r2: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'cn.example.com' ], policy: 'bypass' },
	r3: { '.type': 'access_rule', '.index': 2, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'sub.ads.org' ], policy: 'bypass' },
	r4: { '.type': 'access_rule', '.index': 3, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'ads.org' ], policy: 'block' },
	r5: { '.type': 'access_rule', '.index': 4, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'cn.example.com' ], policy: 'block' }
};
let shadow_sb = dns.compile_acl_dns(shadow_uci, {
	mode: 'dnsmasq_singbox',
	effective_dns_port: 5353,
	wan_dns_servers: [ '223.5.5.5', '119.29.29.29' ],
	dnsmasq_has_nftset: true
});
check(shadow_sb.domain_count == 4, 'compile_acl_dns deduplicates shadowed duplicate domain across rules');
check(index(shadow_sb.content, 'nftset=/api.cn.example.com/4#inet#nimbus#dom_r1_v4,6#inet#nimbus#dom_r1_v6\n') >= 0 &&
	index(shadow_sb.content, 'server=/api.cn.example.com/#\n') >= 0,
	'higher-priority proxy subdomain overrides parent bypass domain via server=/sub/# back to default sing-box upstream');
check(index(shadow_sb.content, 'nftset=/cn.example.com/4#inet#nimbus#dom_r2_v4,6#inet#nimbus#dom_r2_v6\n') >= 0 &&
	index(shadow_sb.content, 'server=/cn.example.com/223.5.5.5\n') >= 0 &&
	index(shadow_sb.content, 'local=/cn.example.com/') < 0,
	'bypass domain in dnsmasq_singbox mode uses direct WAN DNS + nftset and ignores lower-priority block duplicate');
check(index(shadow_sb.content, 'nftset=/sub.ads.org/4#inet#nimbus#dom_r3_v4,6#inet#nimbus#dom_r3_v6\n') >= 0 &&
	index(shadow_sb.content, 'server=/sub.ads.org/223.5.5.5\n') >= 0 &&
	index(shadow_sb.content, 'local=/ads.org/\n') >= 0,
	'higher-priority bypass subdomain overrides parent local=/ads.org/ NXDOMAIN rule');

// 9b. Top-Down Suffix Shadowing under dns.mode='none': server=/sub/# overrides local=/parent/
let shadow_none = dns.compile_acl_dns({
	...shadow_uci,
	dns: { mode: 'none' }
}, {
	mode: 'none',
	dnsmasq_has_nftset: true
});
check(index(shadow_none.content, 'server=/sub.ads.org/#\n') >= 0 &&
	index(shadow_none.content, 'local=/ads.org/\n') >= 0 &&
	index(shadow_none.content, 'server=/cn.example.com/') < 0,
	'dns.mode=none uses server=/sub/# to override parent block without rewriting unshadowed upstream servers');

// 9c. Graceful degradation when dnsmasq lacks nftset: block rules still compile, bypass/proxy warn & skip nftset
let no_nftset_comp = dns.compile_acl_dns(shadow_uci, {
	mode: 'none',
	dnsmasq_has_nftset: false
});
check(no_nftset_comp.domain_count == 2 &&
	index(no_nftset_comp.content, 'server=/sub.ads.org/#\n') >= 0 &&
	index(no_nftset_comp.content, 'local=/ads.org/\n') >= 0 &&
	index(no_nftset_comp.content, 'nftset=') < 0 &&
	length(filter(no_nftset_comp.warnings, (w) => w.code == 'W_ACL_DNSMASQ_NO_NFTSET')) == 1,
	'without nftset support, domain_count counts only emitted block + exempt domains (2) and skips unapplied bypass/proxy domains');

// 9d. Line length batching <= 480 bytes for large domain list_source
let many_domains = [];
for (let i = 1; i <= 80; i++)
	push(many_domains, sprintf('host-%03d.long-subdomain-batch-check.example.com', i));
let batch_comp = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	src_dom: { '.type': 'list_source', format: 'domain', enabled: '1' },
	r_batch: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'src_dom', proto: 'all', policy: 'bypass' }
}, {
	mode: 'none',
	dnsmasq_has_nftset: true,
	source_entries: {
		src_dom: { format: 'domain', enabled: true, domains: many_domains, v4: [], v6: [] }
	}
});
let over_512 = false;
for (let ln in split(batch_comp.content, '\n')) {
	if (length(ln) > 512)
		over_512 = true;
}
check(batch_comp.domain_count == 80 && !over_512 &&
	index(batch_comp.content, '4#inet#nimbus#dom_r_batch_v4,6#inet#nimbus#dom_r_batch_v6\n') >= 0,
	'domain list_source batches lines safely <= 512 bytes with dual-stack nftset targets');

// 9e. sync_acl_dns SHA256 diffing (restart on change, no-op on identical) and restore_dns cleanup in dns.mode='none'
let acl_conf_dir = work_dir + '/dnsmasq.d';
let acl_conf_file = acl_conf_dir + '/' + common.DNSMASQ_ACL_FILENAME;
let sync_calls = [];
let sync1 = dns.sync_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'ads.example.com' ], policy: 'block' }
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	acl_conf_dir: acl_conf_dir,
	dnsmasq_has_nftset: true,
	skip_test: true,
	runner: (argv) => {
		push(sync_calls, join(' ', argv));
		return 0;
	}
});
check(sync1.ok === true && sync1.changed === true && sync1.reloaded === true &&
	fs.stat(acl_conf_file) != null &&
	length(sync_calls) == 1 && sync_calls[0] == '/etc/init.d/dnsmasq restart',
	'sync_acl_dns writes 99-nimbus-acl.conf and restarts dnsmasq on content change');

let sync2 = dns.sync_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'ads.example.com' ], policy: 'block' }
}, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	acl_conf_dir: acl_conf_dir,
	dnsmasq_has_nftset: true,
	skip_test: true,
	runner: (argv) => {
		push(sync_calls, join(' ', argv));
		return 0;
	}
});
check(sync2.ok === true && sync2.changed === false && sync2.reloaded === false && length(sync_calls) == 1,
	'sync_acl_dns skips file write and dnsmasq restart when SHA256 is unchanged');

let restore_none_calls = [];
let restore_acl_only = dns.restore_dns({
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	backup_path: backup_path,
	acl_conf_dir: acl_conf_dir,
	runner: (argv) => {
		push(restore_none_calls, join(' ', argv));
		return 0;
	}
});
check(restore_acl_only.ok === true && restore_acl_only.restored === true &&
	fs.stat(acl_conf_file) == null &&
	length(restore_none_calls) == 1 && restore_none_calls[0] == '/etc/init.d/dnsmasq restart',
	'restore_dns removes 99-nimbus-acl.conf and restarts dnsmasq even when dns.mode=none (no dns_backup.json)');

// 9. Adversarial hardening regressions: no-nftset subdomain exemption over parent block, custom dhcp confdir cleanup, disabled dnsmasq skip, and idempotent apply_dns no-op
let no_nftset_exempt = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	r_allow: { '.type': 'access_rule', '.index': 0, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'allow.ads.example.com' ], policy: 'bypass' },
	r_block: { '.type': 'access_rule', '.index': 1, enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'ads.example.com' ], policy: 'block' }
}, {
	dnsmasq_has_nftset: false
});
check(no_nftset_exempt.ok === true &&
	index(no_nftset_exempt.content, 'nftset=') < 0 &&
	index(no_nftset_exempt.content, 'server=/allow.ads.example.com/#') >= 0 &&
	index(no_nftset_exempt.content, 'local=/ads.example.com/') >= 0,
	'no-nftset compile_acl_dns still emits server=/subdomain/# to exempt higher-priority bypass/proxy rule from parent block');

let custom_cdir = work_dir + '/custom_dnsmasq_d';
let multi_dhcp_dir = work_dir + '/multi_dhcp_uci';
let multi_save_dir = work_dir + '/multi_dhcp_save';
check(common.ensure_dir(custom_cdir, 0755) && common.ensure_dir(multi_dhcp_dir, 0755) && common.ensure_dir(multi_save_dir, 0755),
	'create multi-instance custom confdir fixtures');
check(common.atomic_write(multi_dhcp_dir + '/dhcp',
	"config dnsmasq 'dm_disabled'\n\toption disabled '1'\n\toption cachesize '500'\n\n" +
	"config dnsmasq 'dm_active'\n\toption confdir '" + custom_cdir + "'\n\toption cachesize '1000'\n",
	0644), 'seed disabled + custom-confdir active dnsmasq sections');
let multi_bkp = work_dir + '/multi_dns_backup.json';
let multi_runs = [];
let res_multi_1 = dns.apply_dns({
	global: { lan_interfaces: [ 'lan' ] },
	dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' },
	access: { enabled: '1' },
	r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'bad.example' ], policy: 'block' }
}, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: multi_bkp,
	dnsmasq_has_nftset: true,
	skip_test: true,
	runner: (argv) => { push(multi_runs, join(' ', argv)); return 0; }
});
check(res_multi_1.ok === true && res_multi_1.uci_changed === true &&
	fs.stat(custom_cdir + '/' + common.DNSMASQ_ACL_FILENAME) != null,
	'apply_dns skips disabled dnsmasq section and writes 99-nimbus-acl.conf into custom confdir');

let res_multi_2 = dns.apply_dns({
	global: { lan_interfaces: [ 'lan' ] },
	dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' },
	access: { enabled: '1' },
	r_blk: { '.type': 'access_rule', enabled: '1', match_type: 'domain', proto: 'all', domains: [ 'bad.example' ], policy: 'block' }
}, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: multi_bkp,
	dnsmasq_has_nftset: true,
	skip_test: true,
	runner: (argv) => { push(multi_runs, join(' ', argv)); return 0; }
});
check(res_multi_2.ok === true && res_multi_2.uci_changed === false &&
	res_multi_2.reloaded === false && length(multi_runs) == 1,
	'repeated apply_dns with identical UCI & ACL config skips redundant dhcp commit and dnsmasq reload');

let res_multi_restore = dns.restore_dns({
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: multi_bkp,
	runner: (argv) => { push(multi_runs, join(' ', argv)); return 0; }
});
check(res_multi_restore.ok === true &&
	fs.stat(custom_cdir + '/' + common.DNSMASQ_ACL_FILENAME) == null,
	'restore_dns cleans up 99-nimbus-acl.conf from custom dhcp.<sec>.confdir');

// 10b. find_dnsmasq_section auto-detects LAN interface from fw4 lan zone when global.lan_interfaces is omitted
let fw_lan_dir = work_dir + '/fw_lan_auto';
check(common.ensure_dir(fw_lan_dir, 0755) && common.ensure_dir(fw_lan_dir + '/save', 0755), 'create fw_lan_auto dir');
check(common.atomic_write(fw_lan_dir + '/firewall',
	"config zone 'z_lan'\n\toption name 'lan'\n\tlist network 'home'\n\toption input 'ACCEPT'\n",
	0644), 'write fw4 custom lan zone');
check(common.atomic_write(fw_lan_dir + '/dhcp',
	"config dnsmasq 'dm_guest'\n\tlist interface 'guest'\n\toption cachesize '500'\n\n" +
	"config dnsmasq 'dm_home'\n\tlist interface 'home'\n\toption cachesize '1000'\n",
	0644), 'write multi-instance dhcp for home vs guest');
let fw_lan_bkp = work_dir + '/fw_lan_bkp.json';
let fw_lan_res = dns.apply_dns({
	global: {},
	dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' },
	access: { enabled: '0' }
}, {
	uci_confdir: fw_lan_dir,
	uci_savedir: fw_lan_dir + '/save',
	backup_path: fw_lan_bkp,
	dnsmasq_has_nftset: true,
	skip_test: true,
	skip_reload: true
});
let fw_lan_bkp_obj = common.read_json(fw_lan_bkp);
let fw_lan_dhcp_after = common.uci_get_all('dhcp', fw_lan_dir, fw_lan_dir + '/save');
check(fw_lan_res.ok === true &&
	fw_lan_bkp_obj?.cachesize == '1000' &&
	fw_lan_dhcp_after?.dm_home?.noresolv == '1' &&
	fw_lan_dhcp_after?.dm_guest?.noresolv == null,
	'apply_dns auto-selects dnsmasq section serving fw4 lan zone interface "home" when global.lan_interfaces is omitted');

// 10. Commit 3 hardening: reject missing source_entries when active domain list rule exists across compile_acl_dns, sync_acl_dns, and apply_dns
let dom_list_uci = {
	global: { lan_interfaces: [ 'lan' ] },
	dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' },
	access: { enabled: '1' },
	ad_src: { '.type': 'list_source', format: 'domain', enabled: '1' },
	r_ad_list: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'ad_src', proto: 'all', policy: 'block' }
};
let miss_comp = dns.compile_acl_dns(dom_list_uci, { mode: 'none', dnsmasq_has_nftset: true });
check(miss_comp.ok === false && miss_comp.code == common.ERR_INVALID_ARG &&
	index(miss_comp.error || '', 'source_entries is required') >= 0,
	'compile_acl_dns rejects missing source_entries when domain list rule is active');

let miss_sync = dns.sync_acl_dns(dom_list_uci, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	acl_conf_dir: custom_cdir,
	skip_reload: true
});
check(miss_sync.ok === false && miss_sync.code == common.ERR_INVALID_ARG,
	'sync_acl_dns propagates missing source_entries error');

let miss_apply_bkp = work_dir + '/miss_apply_bkp.json';
let miss_apply_sb = dns.apply_dns(dom_list_uci, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: miss_apply_bkp,
	skip_reload: true
});
let miss_apply_none = dns.apply_dns({ ...dom_list_uci, dns: { mode: 'none' } }, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: miss_apply_bkp,
	skip_reload: true
});
check(miss_apply_sb.ok === false && miss_apply_sb.code == common.ERR_INVALID_ARG &&
	miss_apply_none.ok === false && miss_apply_none.code == common.ERR_INVALID_ARG &&
	fs.stat(miss_apply_bkp) == null,
	'apply_dns (dnsmasq_singbox & none) rejects missing source_entries atomically before writing dns_backup.json');

// 11. Track 1 regressions: dom_rule_sigs skips policy=='block', changes on dns_mode flip, diff_dom_rule_sigs, precompiled in apply_dns, and fast large block list
check(exists(shadow_sb.dom_rule_sigs, 'r1') &&
	exists(shadow_sb.dom_rule_sigs, 'r2') &&
	exists(shadow_sb.dom_rule_sigs, 'r3') &&
	!exists(shadow_sb.dom_rule_sigs, 'r4') &&
	!exists(shadow_sb.dom_rule_sigs, 'r5'),
	'compile_acl_dns computes dom_rule_sigs ONLY for active bypass/proxy rules and skips block rules');

check(shadow_sb.dom_rule_sigs.r1 != shadow_none.dom_rule_sigs.r1 &&
	shadow_sb.dom_rule_sigs.r2 != shadow_none.dom_rule_sigs.r2 &&
	shadow_sb.dom_rule_sigs.r3 != shadow_none.dom_rule_sigs.r3,
	'dom_rule_sigs incorporate dns_mode so flipping dnsmasq_singbox <-> none invalidates stale cached domain IPs');

let diff_same = dns.diff_dom_rule_sigs(shadow_sb.dom_rule_sigs, { ...shadow_sb.dom_rule_sigs });
check(length(diff_same) == 0, 'diff_dom_rule_sigs returns empty list when signatures are identical');

let diff_mode = dns.diff_dom_rule_sigs(shadow_sb.dom_rule_sigs, shadow_none.dom_rule_sigs);
check(length(diff_mode) == 6 &&
	index(diff_mode, 'dom_r1_v4') >= 0 && index(diff_mode, 'dom_r1_v6') >= 0 &&
	index(diff_mode, 'dom_r2_v4') >= 0 && index(diff_mode, 'dom_r3_v6') >= 0,
	'diff_dom_rule_sigs returns v4/v6 dom_* sets for all rules affected by dns_mode flip');

// Flipping r2 from bypass -> block omits r2 from next_sigs and flushes dom_r2_v4/v6!
let shadow_r2_block = dns.compile_acl_dns({
	...shadow_uci,
	r2: { ...shadow_uci.r2, policy: 'block' }
}, {
	mode: 'dnsmasq_singbox',
	wan_dns_servers: [ '223.5.5.5' ],
	dnsmasq_has_nftset: true
});
let diff_to_block = dns.diff_dom_rule_sigs(shadow_sb.dom_rule_sigs, shadow_r2_block.dom_rule_sigs);
check(!exists(shadow_r2_block.dom_rule_sigs, 'r2') &&
	index(diff_to_block, 'dom_r2_v4') >= 0 &&
	index(diff_to_block, 'dom_r2_v6') >= 0 &&
	index(diff_to_block, 'dom_r3_v4') < 0,
	'flipping domain rule from bypass to block omits sig and flushes dom_r2_v4/v6 without flushing unrelated r3');

// Verify >4KB domain bypass list hashes via fast_hash_hex(..., true) and 5000-domain block list skips sig hashing completely
let big_dom_list = [];
for (let i = 1; i <= 5000; i++)
	push(big_dom_list, sprintf('ad-%05d.tracker.example.com', i));
let t_blk_0 = clock(true);
let big_blk_comp = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'dnsmasq_singbox' },
	access: { enabled: '1' },
	ad_src: { '.type': 'list_source', format: 'domain', enabled: '1' },
	r_big_blk: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'ad_src', proto: 'all', policy: 'block' }
}, {
	mode: 'dnsmasq_singbox',
	dnsmasq_has_nftset: true,
	source_entries: { ad_src: { format: 'domain', enabled: true, domains: big_dom_list, v4: [], v6: [] } }
});
let t_blk_1 = clock(true);
let blk_ms = ((t_blk_1[0] - t_blk_0[0]) * 1000) + int((t_blk_1[1] - t_blk_0[1]) / 1000000);
check(big_blk_comp.ok === true && big_blk_comp.domain_count == 5000 &&
	length(keys(big_blk_comp.dom_rule_sigs)) == 0 && blk_ms < 1000,
	sprintf('5000-domain block list skips dom_rule_sigs & parent passes cleanly (%dms)', blk_ms));

let big_byp_comp = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	byp_src: { '.type': 'list_source', format: 'domain', enabled: '1' },
	r_big_byp: { '.type': 'access_rule', enabled: '1', match_type: 'list', list_id: 'byp_src', proto: 'all', policy: 'bypass' }
}, {
	mode: 'none',
	dnsmasq_has_nftset: true,
	source_entries: { byp_src: { format: 'domain', enabled: true, domains: slice(big_dom_list, 0, 400), v4: [], v6: [] } }
});
check(big_byp_comp.ok === true && type(big_byp_comp.dom_rule_sigs.r_big_byp) == 'string' &&
	index(big_byp_comp.dom_rule_sigs.r_big_byp, 'none:bypass:400:0:') == 0,
	'>4KB bypass domain list computes file-backed fast_hash_hex signature cleanly');

// Verify apply_dns reuses options.precompiled without re-running compile_acl_dns (even if source_entries is omitted on apply_dns)
let precomp_cdir = work_dir + '/precomp_cdir';
let precomp_bkp = work_dir + '/precomp_bkp.json';
check(common.ensure_dir(precomp_cdir, 0755), 'create precomp_cdir');
let apply_precomp_sb = dns.apply_dns(dom_list_uci, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	acl_conf_dir: precomp_cdir,
	backup_path: precomp_bkp,
	precompiled: big_byp_comp,
	skip_test: true,
	skip_reload: true
});
let apply_precomp_none = dns.apply_dns({ ...dom_list_uci, dns: { mode: 'none' } }, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	acl_conf_dir: precomp_cdir,
	backup_path: precomp_bkp,
	precompiled: big_blk_comp,
	skip_test: true,
	skip_reload: true
});
check(apply_precomp_sb.ok === true && apply_precomp_sb.domain_count == 400 &&
	apply_precomp_sb.dom_rule_sigs?.r_big_byp == big_byp_comp.dom_rule_sigs.r_big_byp &&
	apply_precomp_none.ok === true && apply_precomp_none.domain_count == 5000 &&
	fs.stat(precomp_bkp) == null,
	'apply_dns (both dnsmasq_singbox and none modes) reuses options.precompiled without recompiling ACL DNS');

// Block-only domain rules must NOT report dnsmasq_nftset: true (avoids poisoning state.json)
let blk_only_comp = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	r_blk_only: { '.type': 'access_rule', enabled: '1', match_type: 'domain', domains: [ 'ads.example.com' ], proto: 'all', policy: 'block' }
}, {
	mode: 'none',
	dnsmasq_has_nftset: false
});
check(blk_only_comp.ok === true &&
	blk_only_comp.dnsmasq_nftset === null &&
	blk_only_comp.has_nftset_rules === false,
	'compile_acl_dns returns dnsmasq_nftset=null for block-only domain rules');

// No-nftset dnsmasq with proxy-only domain rule yields empty output and has_nftset_rules=false
let no_nftset_empty_comp = dns.compile_acl_dns({
	global: {},
	dns: { mode: 'none' },
	access: { enabled: '1' },
	r_px_only: { '.type': 'access_rule', enabled: '1', match_type: 'domain', domains: [ 'px.example.com' ], proto: 'all', policy: 'proxy' }
}, {
	mode: 'none',
	dnsmasq_has_nftset: false
});
check(no_nftset_empty_comp.ok === true &&
	no_nftset_empty_comp.content == '' &&
	no_nftset_empty_comp.has_nftset_rules === false &&
	no_nftset_empty_comp.dnsmasq_nftset === false,
	'compile_acl_dns returns has_nftset_rules=false when no-nftset produces empty ACL');

// validate_dns_params rejects unsupported mode and empty custom_servers
let vp_bad_mode = dns.validate_dns_params({ dns: { mode: 'bogus' } });
let vp_empty_srv = dns.validate_dns_params({ dns: { mode: 'dnsmasq_custom', custom_servers: [] } });
let vp_ok = dns.validate_dns_params({ dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } });
check(vp_bad_mode.ok === false && vp_empty_srv.ok === false && vp_ok.ok === true && vp_ok.dns_port == 5353,
	'validate_dns_params validates mode, custom_servers, and singbox_dns_port');

// Corrupted dns_backup.json fails fast in apply_dns without modifying dhcp UCI
let corrupt_bkp = work_dir + '/corrupt_dns_backup.json';
common.atomic_write(corrupt_bkp, '{not-valid-json', 0600);
let corrupt_res = dns.apply_dns({ global: {}, dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: multi_dhcp_dir,
	uci_savedir: multi_save_dir,
	backup_path: corrupt_bkp,
	acl_conf_dir: precomp_cdir,
	skip_test: true,
	skip_reload: true
});
check(corrupt_res.ok === false && corrupt_res.code == common.ERR_VALIDATE_FAILED,
	'apply_dns fails fast when existing dns_backup.json is corrupted');

// Multi-instance dnsmasq _section affinity restores original section even if lan_interfaces changes
let aff_conf = work_dir + '/aff_conf';
let aff_save = work_dir + '/aff_save';
let aff_bkp = work_dir + '/aff_backup.json';
let aff_acl = work_dir + '/aff_acl';
common.ensure_dir(aff_conf, 0755);
common.ensure_dir(aff_save, 0755);
common.ensure_dir(aff_acl, 0755);
common.atomic_write(aff_conf + '/dhcp',
	"config dnsmasq 'dm_a'\n\toption noresolv '0'\n\toption cachesize '1000'\n\tlist interface 'lan'\n\n" +
	"config dnsmasq 'dm_b'\n\toption noresolv '0'\n\toption cachesize '2000'\n\tlist interface 'guest'\n",
	0644);
let aff_takeover = dns.apply_dns({ global: { lan_interfaces: [ 'lan' ] }, dns: { mode: 'dnsmasq_singbox', singbox_dns_port: '5353' } }, {
	uci_confdir: aff_conf,
	uci_savedir: aff_save,
	backup_path: aff_bkp,
	acl_conf_dir: aff_acl,
	skip_test: true,
	skip_reload: true
});
let aff_snap = common.read_json(aff_bkp);
check(aff_takeover.ok === true && aff_snap?._section == 'dm_a',
	'apply_dns records matched _section in dns_backup.json');
let aff_restore = dns.restore_dns({
	uci: { global: { lan_interfaces: [ 'guest' ] } },
	uci_confdir: aff_conf,
	uci_savedir: aff_save,
	backup_path: aff_bkp,
	acl_conf_dir: aff_acl,
	skip_reload: true
});
let aff_cur = uci.cursor(aff_conf, aff_save);
let aff_dm_a_cache = aff_cur.get('dhcp', 'dm_a', 'cachesize');
let aff_dm_a_noresolv = aff_cur.get('dhcp', 'dm_a', 'noresolv');
aff_cur.unload('dhcp');
check(aff_restore.ok === true && aff_dm_a_cache == '1000' && aff_dm_a_noresolv == '0',
	'restore_dns restores original _section even when lan_interfaces changed');

printf('test_dns_manager.uc: %d assertions passed\n', passed);
