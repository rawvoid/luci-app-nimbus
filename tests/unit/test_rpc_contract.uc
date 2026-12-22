#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';
import * as uloop from 'uloop';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cb from 'config_builder';
import * as cc from 'config_composer';
import * as rtrans from 'rpc_transport';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let singbox_bin = getenv('SINGBOX_BIN') || '/usr/local/bin/sing-box';
let rpcd_script = repo_root + '/nimbus/files/usr/share/rpcd/ucode/luci.nimbus.uc';
let acl_path = repo_root + '/luci-app-nimbus/root/usr/share/rpcd/acl.d/luci-app-nimbus.json';
let menu_path = repo_root + '/luci-app-nimbus/root/usr/share/luci/menu.d/luci-app-nimbus.json';

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/rpc_test_%d', tmp_root, time());
let conf_dir = work_dir + '/etc_config';
let save_dir = work_dir + '/tmp_uci';
let run_dir = work_dir + '/run';
let composers_dir = work_dir + '/composers';
let profiles_dir = work_dir + '/profiles';
let local_lists_dir = work_dir + '/lists_local';
let cache_lists_dir = work_dir + '/lists_cache';
let check_dir = work_dir + '/check_dir';
let core_work_dir = work_dir + '/core_dl';
let crontab_file = work_dir + '/crontab_root';
let upload_dir = work_dir + '/uploads';

for (let d in [ work_dir, conf_dir, save_dir, run_dir, composers_dir, profiles_dir, local_lists_dir, cache_lists_dir, core_work_dir, upload_dir ])
	check(common.ensure_dir(d, 0755), sprintf('create dir %s', d));

let state_file = run_dir + '/state.json';
let config_file = run_dir + '/config.json';
let pid_file = run_dir + '/sing-box.pid';
let lock_file = run_dir + '/nimbus.lock';
let log_file = run_dir + '/nimbus.log';
let core_task_file = run_dir + '/core_task.json';
let upload_profile_path = upload_dir + '/upload.json';
let upload_list_path = upload_dir + '/upload.txt';
let upload_bin_path = upload_dir + '/upload.bin';
let init_script = work_dir + '/mock-init.sh';
let mock_curl = work_dir + '/mock-curl.sh';

let uci_seed =
	"config main 'global'\n" +
	"\toption enabled '1'\n" +
	"\toption active_profile ''\n" +
	"\toption proxy_mode 'tproxy_redirect'\n" +
	"\toption fail_open '0'\n\n" +
	"config proxy 'proxy'\n" +
	"\toption redirect_port '7891'\n" +
	"\toption tproxy_port '7892'\n" +
	"\toption outbound_mark '0xff'\n" +
	"\toption proxy_mark '0x1'\n" +
	"\toption route_table '100'\n\n" +
	"config dns 'dns'\n" +
	"\toption mode 'none'\n" +
	"\toption singbox_dns_port '5353'\n\n" +
	"config core 'core'\n" +
	"\toption bin_dir '/etc/nimbus/bin'\n" +
	"\toption active_bin ''\n" +
	"\toption repo 'SagerNet/sing-box'\n\n" +
	"config access 'access'\n" +
	"\toption enabled '1'\n" +
	"\toption default_policy 'proxy'\n" +
	"\toption lan_device_mode 'default_proxy'\n" +
	"\toption auto_update '1'\n" +
	"\toption update_cron '30 3 * * *'\n";

check(common.atomic_write(conf_dir + '/nimbus', uci_seed, 0644), 'seed nimbus UCI');
check(common.atomic_write(conf_dir + '/dhcp', "config dnsmasq\n\toption cachesize '1000'\n", 0644), 'seed dhcp UCI');

function set_active_profile(id) {
	let cur = uci.cursor(conf_dir, save_dir);
	check(cur != null, 'open uci cursor for active_profile');
	cur.set('nimbus', 'global', 'active_profile', id || '');
	let ok = cur.commit('nimbus');
	cur.unload('nimbus');
	check(ok, sprintf('commit global.active_profile=%s', '' + id));
}

let acl_conf_dir = work_dir + '/dnsmasq_d';
check(common.ensure_dir(acl_conf_dir, 0755), 'create acl_conf_dir');

let rpc_cfg = {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	state_file: state_file,
	config_file: config_file,
	rules_file: run_dir + '/rules.nft',
	list_sets_file: run_dir + '/list_sets.nft',
	acl_conf_dir: acl_conf_dir,
	dnsmasq_has_nftset: true,
	skip_dns_reload: true,
	skip_dns_test: true,
	composers_dir: composers_dir,
	pid_file: pid_file,
	lock_file: lock_file,
	log_file: log_file,
	profiles_dir: profiles_dir,
	local_lists_dir: local_lists_dir,
	cache_lists_dir: cache_lists_dir,
	core_task_file: core_task_file,
	upload_profile_path: upload_profile_path,
	upload_list_path: upload_list_path,
	upload_bin_path: upload_bin_path,
	crontab_file: crontab_file,
	check_dir: check_dir,
	core_work_dir: core_work_dir,
	init_script: init_script,
	curl_bin: mock_curl,
	openwrt_arch: 'aarch64_cortex-a53',
	tmp_free_bytes: 200 * 1024 * 1024,
	target_free_bytes: 200 * 1024 * 1024,
	same_fs: false,
	nft_dry_run: true,
	skip_nft: true,
	skip_cron_reload: true,
	skip_reload: true,
	skip_ubus: true,
	bin_path: singbox_bin
};

global.__nimbus_rpc_cfg = rpc_cfg;

uloop.init();

let loaded_fn = loadfile(rpcd_script);
check(type(loaded_fn) == 'function', 'loadfile compiles luci.nimbus.uc cleanly');
let plugin = loaded_fn();
check(type(plugin) == 'object' && type(plugin['luci.nimbus']) == 'object',
	'luci.nimbus.uc exports { "luci.nimbus": methods }');
let rpc = plugin['luci.nimbus'];

function call_rpc(name, args) {
	check(exists(rpc, name) && type(rpc[name]?.call) == 'function',
		sprintf('RPC method "%s" exists with callable call()', name));

	let replied = false;
	let out = null;
	let req = {
		args: args || {},
		reply: (res) => {
			replied = true;
			out = res;
			uloop.end();
		}
	};
	let sync_res = rpc[name].call(req);
	if (replied)
		return out;
	if (type(sync_res) == 'object' && exists(sync_res, 'ok'))
		return sync_res;

	let timed_out = false;
	let guard = uloop.timer(10000, () => {
		timed_out = true;
		uloop.end();
	});
	uloop.run();
	guard.cancel();
	check(!timed_out && replied, sprintf('async RPC "%s" completed within timeout', name));
	return out;
}

// 1. Verify exact 41 public methods (16 read + 25 write) + internal _defer_noop and parity with acl.d & menu.d
let expected_read = [
	'status', 'log_read', 'profile_list', 'profile_read', 'profile_preview',
	'access_status', 'list_read', 'core_info', 'core_check_update', 'core_task_status',
	'composer_list', 'composer_get', 'composer_preset', 'composer_nodes', 'composer_preview', 'composer_import'
];
let expected_write = [
	'api_secret', 'service_action', 'log_clear', 'clear_cache', 'profile_save',
	'profile_meta_save', 'profile_delete', 'profile_update',
	'access_policy_save', 'access_rule_save', 'access_rule_delete',
	'access_device_save', 'access_device_delete', 'access_reorder',
	'list_source_save', 'list_save', 'list_delete',
	'list_update', 'core_install', 'core_switch', 'core_remove', 'core_settings_save',
	'composer_create', 'composer_save', 'composer_delete'
];

let acl_doc = common.read_json(acl_path);
let menu_doc = common.read_json(menu_path);
check(type(acl_doc?.['luci-app-nimbus']) == 'object', 'acl.d JSON is valid');
check(type(menu_doc?.['admin/services/nimbus']) == 'object', 'menu.d JSON is valid');

let acl_read = acl_doc['luci-app-nimbus']?.read?.ubus?.['luci.nimbus'] || [];
let acl_write = acl_doc['luci-app-nimbus']?.write?.ubus?.['luci.nimbus'] || [];
check(length(acl_read) == 16 && length(acl_write) == 25, 'acl.d splits 16 read + 25 write methods');
check(exists(rpc, '_defer_noop') && index(acl_read, '_defer_noop') < 0 && index(acl_write, '_defer_noop') < 0,
	'internal _defer_noop exists and is excluded from LuCI ACL');
let noop_res = rpc._defer_noop.call({ args: {} });
check(type(noop_res) == 'object' && length(keys(noop_res)) == 0, '_defer_noop returns empty object');
check(length(keys(rpc)) == 42, 'luci.nimbus exposes exact 41 public methods plus internal _defer_noop');

for (let m in expected_read) {
	check(index(acl_read, m) >= 0 && index(acl_write, m) < 0, sprintf('acl.d places "%s" strictly in read', m));
	check(exists(rpc, m), sprintf('rpc exposes read method "%s"', m));
}
for (let m in expected_write) {
	check(index(acl_write, m) >= 0 && index(acl_read, m) < 0, sprintf('acl.d places "%s" strictly in write', m));
	check(exists(rpc, m), sprintf('rpc exposes write method "%s"', m));
}

let write_files = acl_doc['luci-app-nimbus']?.write?.file || {};
check(index(acl_doc['luci-app-nimbus']?.write?.['cgi-io'] || [], 'upload') >= 0, 'acl.d allows cgi-io upload');
check(index(acl_doc['luci-app-nimbus']?.write?.uci || [], 'nimbus') >= 0, 'acl.d write uci restricted to nimbus');
check(exists(write_files, '/tmp/nimbus-upload.json') &&
	exists(write_files, '/tmp/nimbus-upload.txt') &&
	exists(write_files, '/tmp/nimbus-upload.bin'),
	'acl.d authorizes exact 3 fixed /tmp/nimbus-upload.* paths');

let expected_views = [ 'overview', 'settings', 'access', 'subscriptions', 'config', 'core', 'logs' ];
for (let i = 0; i < length(expected_views); i++) {
	let v = expected_views[i];
	let item = menu_doc['admin/services/nimbus/' + v];
	check(item?.action?.type == 'view' && item?.action?.path == ('nimbus/' + v) && item?.order == ((i + 1) * 10),
		sprintf('menu.d defines view nimbus/%s with order %d', v, (i + 1) * 10));
}

// 2. Test status vs api_secret secret isolation & /proc/<pid> aggregation
let dual_api_raw = fs.readfile(repo_root + '/tests/fixtures/dual_api_v115.json');
check(type(dual_api_raw) == 'string' && length(dual_api_raw) > 0, 'load dual_api_v115.json');
let dual_api_json = json(dual_api_raw);
check(common.write_json_atomic(config_file, dual_api_json, 0600), 'write runtime config.json with API secrets');

let sb_secret_val = dual_api_json.services[0].secret;
let clash_secret_val = dual_api_json.experimental.clash_api.secret;
check(length(sb_secret_val) > 0 && length(clash_secret_val) > 0, 'dual_api fixture has non-empty secrets');

let probed_apis = cb.probe_apis(dual_api_json);
check(state_store.write({
	state: 'running',
	enabled: true,
	topology: 'main',
	proxy_mode: 'tproxy_redirect',
	fail_open: false,
	active_profile: 'main_sub',
	core: { bin_path: singbox_bin, version: '1.14.4' },
	effective: {
		outbound_mark: '0xff',
		proxy_local: true,
		skgid: 450,
		redirect_port: 7891,
		tproxy_port: 7892,
		dns_mode: 'dnsmasq_singbox',
		dns_port: 5353,
		lan_interfaces: [ 'lan' ],
		lan_ifaces: [ 'br-lan' ],
		wan_interfaces: [ 'wan', 'wan6' ],
		inbound_sources: { redirect: 'auto', tproxy: 'user' },
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [ 'fc00::/18' ] }
	},
	access: {
		enabled: true,
		default_policy: 'proxy',
		lan_device_mode: 'default_proxy',
		rule_count: 2,
		device_count: 1,
		source_count: 2,
		v4_count: 100,
		v6_count: 25,
		domain_count: 5,
		dnsmasq_nftset: true
	},
	apis: probed_apis,
	warnings: [],
	last_error: null
}, state_file), 'seed state.json');

let self_pid = fs.readlink('/proc/self');
check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed sing-box.pid with live pid');
rpc_cfg.mock_counters = {
	tcp_connections: 1234,
	udp_packets: 42, udp_bytes: 8400,
	acl_blocked_packets: 19, acl_blocked_bytes: 1520,
	lockdown_rejected_packets: 0
};

let st_res = call_rpc('status', {});
let st_raw_str = sprintf('%J', st_res);
check(st_res.ok === true && st_res.state == 'running' &&
	!exists(st_res, 'config_mode') && !exists(st_res, 'whitelist') &&
	!exists(st_res.effective, 'tun_iface') &&
	!exists(st_res.effective.inbound_sources, 'tun') &&
	st_res.effective.inbound_sources.redirect == 'auto' && st_res.effective.inbound_sources.tproxy == 'user' &&
	!exists(st_res.counters, 'tun_packets') && !exists(st_res.counters, 'tun_bytes') &&
	st_res.active_kind === null && st_res.composer === null &&
	st_res.process.running === true && st_res.process.pid == int(self_pid, 10) && st_res.process.rss_kb > 0 &&
	st_res.core.installed === true && st_res.core.version == '1.14.4' &&
	st_res.effective.outbound_mark == '0xff' &&
	st_res.effective.proxy_local === true &&
	st_res.effective.skgid == 450 &&
	st_res.topology == 'main' &&
	st_res.effective.lan_interfaces?.[0] == 'lan' &&
	st_res.effective.lan_ifaces?.[0] == 'br-lan' &&
	st_res.effective.wan_interfaces?.[0] == 'wan' &&
	st_res.access.v4_count == 100 && st_res.access.domain_count == 5 && st_res.access.dnsmasq_nftset === true &&
	st_res.counters.tcp_connections == 1234 && !exists(st_res.counters, 'tcp_packets') && !exists(st_res.counters, 'tcp_bytes') &&
	st_res.counters.udp_packets == 42 &&
	st_res.counters.acl_blocked_packets == 19 && st_res.counters.acl_blocked_bytes == 1520 &&
	st_res.apis.singbox_api.has_secret === true && st_res.apis.clash_api.has_secret === true,
	'status aggregates state.json, live /proc/<pid>, core, access summary, counters, and API flags');
check(index(st_raw_str, sb_secret_val) < 0 && index(st_raw_str, clash_secret_val) < 0 &&
	!exists(st_res.apis.singbox_api, 'secret') && !exists(st_res.apis.clash_api, 'secret'),
	'status strictly isolates and never leaks plaintext API secrets');

let prev_state_snapshot = state_store.read(state_file);
let legacy_state = {
	...prev_state_snapshot,
	effective: {
		...prev_state_snapshot.effective,
		tun_iface: 'tun0',
		inbound_sources: { redirect: 'auto', tproxy: 'user', tun: 'auto' }
	}
};
check(state_store.write(legacy_state, state_file), 'seed legacy state.json with deprecated tun keys');
let st_legacy_res = call_rpc('status', {});
check(st_legacy_res.ok === true &&
	!exists(st_legacy_res.effective, 'tun_iface') &&
	!exists(st_legacy_res.effective.inbound_sources, 'tun') &&
	st_legacy_res.effective.inbound_sources.redirect == 'auto' &&
	st_legacy_res.effective.inbound_sources.tproxy == 'user' &&
	!exists(st_legacy_res.counters, 'tun_packets') && !exists(st_legacy_res.counters, 'tun_bytes'),
	'status strips deprecated tun keys from legacy state.json');
check(state_store.write(prev_state_snapshot, state_file), 'restore clean state.json');

let sec_res = call_rpc('api_secret', {});
check(sec_res.ok === true &&
	sec_res.singbox_api_secret == sb_secret_val &&
	sec_res.clash_api_secret == clash_secret_val,
	'api_secret reads plaintext secrets from 0600 runtime config.json');

// 3. Test non-blocking E_LOCKED contention across all 24 locking write methods (api_secret is write-ACL gated but lock-free)
let held_lock = common.acquire_lock(0, lock_file);
check(held_lock != null, 'acquire nimbus.lock externally');

check(common.atomic_write(upload_bin_path, 'mockbin', 0644), 'stage upload bin for lock check');
let locked_calls = [
	[ 'service_action', { action: 'reload' } ],
	[ 'log_clear', {} ],
	[ 'clear_cache', {} ],
	[ 'profile_save', { filename: 'x.json', content: '{}', validate: false } ],
	[ 'profile_meta_save', { name: 'X', type: 'local', filename: 'x.json', as_config: true } ],
	[ 'profile_delete', { section_id: 'x' } ],
	[ 'profile_update', {} ],
	[ 'access_policy_save', { enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', auto_update: true, update_cron: '30 3 * * *' } ],
	[ 'access_rule_save', { name: 'R', enabled: true, match_type: 'port', proto: 'tcp', ports: '443', policy: 'bypass' } ],
	[ 'access_rule_delete', { section_id: 'r1' } ],
	[ 'access_device_save', { name: 'D', enabled: true, ip: '192.168.1.50', policy: 'bypass' } ],
	[ 'access_device_delete', { section_id: 'd1' } ],
	[ 'access_reorder', { target: 'rule', section_ids: 'r1' } ],
	[ 'list_source_save', { name: 'X', type: 'local', format: 'ip', filename: 'x.txt' } ],
	[ 'list_save', { filename: 'x.txt', content: '1.0.1.0/24\n' } ],
	[ 'list_delete', { section_id: 'x' } ],
	[ 'list_update', {} ],
	[ 'core_install', { source: 'upload' } ],
	[ 'core_switch', { bin_path: '/etc/nimbus/bin/sing-box-prerelease' } ],
	[ 'core_remove', { channel: 'prerelease' } ],
	[ 'core_settings_save', { bin_dir: '/etc/nimbus/bin', repo: 'SagerNet/sing-box', mirror_prefix: '', download_via_proxy: false } ],
	[ 'composer_create', { name: 'X', init_mode: 'blank' } ],
	[ 'composer_save', { section_id: 'x', composer_json: '{}', validate: false, reload: false } ],
	[ 'composer_delete', { section_id: 'x' } ]
];

let t_lock0 = clock(true);
for (let c in locked_calls) {
	let r = call_rpc(c[0], c[1]);
	check(r.ok === false && r.code == common.ERR_LOCKED,
		sprintf('write method "%s" immediately returns E_LOCKED under contention', c[0]));
}
let t_lock1 = clock(true);
let lock_elapsed_ms = ((t_lock1[0] - t_lock0[0]) * 1000) + int((t_lock1[1] - t_lock0[1]) / 1000000);
check(lock_elapsed_ms < 500, sprintf('all 24 E_LOCKED rejections were non-blocking (%dms)', lock_elapsed_ms));
let sec_under_lock = call_rpc('api_secret', {});
check(sec_under_lock.ok === true && sec_under_lock.singbox_api_secret == sb_secret_val,
	'api_secret succeeds without acquiring nimbus.lock even under lock contention');
common.release_lock(held_lock);
fs.unlink(upload_bin_path);

// 4. Test path traversal, invalid args, 256KB payload cap, and symlink upload rejection
for (let bad_prof in [ '../etc/shadow', '../bad.json', 'a/b.json', 'a..b.json', 'test.sh', '.json' ]) {
	let r1 = call_rpc('profile_read', { filename: bad_prof });
	let r2 = call_rpc('profile_save', { filename: bad_prof, content: '{}', validate: false });
	let r3 = call_rpc('profile_meta_save', { name: 'Bad', type: 'local', filename: bad_prof });
	check(r1.code == common.ERR_INVALID_ARG && r2.code == common.ERR_INVALID_ARG && r3.code == common.ERR_INVALID_ARG,
		sprintf('malicious profile filename "%s" rejected with E_INVALID_ARG', bad_prof));
}

for (let bad_list in [ '../etc/passwd', '../bad.txt', 'a/b.txt', 'test.sh', '.txt' ]) {
	let r1 = call_rpc('list_read', { filename: bad_list });
	let r2 = call_rpc('list_save', { filename: bad_list, content: '1.0.1.0/24\n' });
	let r3 = call_rpc('list_source_save', { name: 'Bad', type: 'local', filename: bad_list });
	check(r1.code == common.ERR_INVALID_ARG && r2.code == common.ERR_INVALID_ARG && r3.code == common.ERR_INVALID_ARG,
		sprintf('malicious list filename "%s" rejected with E_INVALID_ARG', bad_list));
}

for (let bad_id in [ '../bad', 'bad-id', 'a/b', 'x;rm' ]) {
	let r1 = call_rpc('profile_preview', { section_id: bad_id });
	let r2 = call_rpc('profile_delete', { section_id: bad_id });
	let r3 = call_rpc('list_delete', { section_id: bad_id });
	let r4 = call_rpc('composer_get', { section_id: bad_id });
	let r5 = call_rpc('composer_delete', { section_id: bad_id });
	check(r1.code == common.ERR_INVALID_ARG && r2.code == common.ERR_INVALID_ARG &&
		r3.code == common.ERR_INVALID_ARG && r4.code == common.ERR_INVALID_ARG &&
		r5.code == common.ERR_INVALID_ARG,
		sprintf('malicious section_id "%s" rejected with E_INVALID_ARG', bad_id));
}

let huge_buf = '';
let chunk_256 = '1.0.1.0/24                                                                                                                      ';
while (length(huge_buf) <= common.MAX_DIRECT_TEXT_BYTES)
	huge_buf += chunk_256;

let big_prof = call_rpc('profile_save', { filename: 'big.json', content: huge_buf, validate: false });
let big_list = call_rpc('list_save', { filename: 'big.txt', content: huge_buf });
check(big_prof.ok === false && big_prof.code == common.ERR_INVALID_ARG &&
	big_list.ok === false && big_list.code == common.ERR_INVALID_ARG,
	'256KB direct text payload limit enforced with E_INVALID_ARG');

let sym_secret = work_dir + '/secret_target.txt';
check(common.atomic_write(sym_secret, '{"should_not_read":true}\n', 0600), 'write symlink target');
check(fs.symlink(sym_secret, upload_profile_path), 'create symlink at upload_profile_path');
check(fs.symlink(sym_secret, upload_list_path), 'create symlink at upload_list_path');
check(fs.symlink(sym_secret, upload_bin_path), 'create symlink at upload_bin_path');

let sym_p = call_rpc('profile_save', { filename: 'sym.json', from_upload: true, validate: false });
let sym_l = call_rpc('list_save', { filename: 'sym.txt', from_upload: true });
let sym_c = call_rpc('core_install', { source: 'upload' });
check(sym_p.code == common.ERR_INVALID_ARG && sym_l.code == common.ERR_INVALID_ARG && sym_c.code == common.ERR_INVALID_ARG,
	'symlink uploads strictly rejected across profile_save, list_save, and core_install');
fs.unlink(upload_profile_path);
fs.unlink(upload_list_path);
fs.unlink(upload_bin_path);

// 5. Test log_read & inode-preserving log_clear
let log_lines = '';
for (let i = 1; i <= 15; i++)
	log_lines += sprintf('log line %d\n', i);
check(common.atomic_write(log_file, log_lines, 0644), 'seed nimbus.log');
let st_log_before = fs.stat(log_file);

let lr_bad = call_rpc('log_read', { lines: 2500 });
check(lr_bad.ok === false && lr_bad.code == common.ERR_INVALID_ARG, 'log_read rejects lines > 2000');

let lr_ok = call_rpc('log_read', { lines: 5 });
check(lr_ok.ok === true && lr_ok.truncated === true &&
	index(lr_ok.content, 'log line 11\n') == 0 && index(lr_ok.content, 'log line 15\n') >= 0,
	'log_read returns trailing N lines and truncated=true');

let lc_ok = call_rpc('log_clear', {});
let st_log_after = fs.stat(log_file);
check(lc_ok.ok === true && st_log_after != null && st_log_after.size == 0 && st_log_after.inode == st_log_before.inode,
	'log_clear truncates log to 0 bytes while preserving inode');

// 6. Test profile CRUD, as_config, real sing-box check validation, profile_preview, conflict & atomic delete
let modern_raw = fs.readfile(repo_root + '/tests/fixtures/v114_modern.json');
let alt_raw = fs.readfile(repo_root + '/tests/fixtures/user_custom_inbounds.json');

let pm1 = call_rpc('profile_meta_save', {
	section_id: '',
	name: 'Local One',
	type: 'local',
	filename: 'local_one.json',
	as_config: true
});
check(pm1.ok === true && pm1.section_id == 'local_one', 'profile_meta_save creates new local standalone profile section');

let pm_dup = call_rpc('profile_meta_save', {
	section_id: '',
	name: 'Duplicate File',
	type: 'local',
	filename: 'local_one.json',
	as_config: true
});
check(pm_dup.ok === false && pm_dup.code == common.ERR_CONFLICT, 'profile_meta_save rejects duplicate filename with E_CONFLICT');

let ps_bad_json = call_rpc('profile_save', { filename: 'local_one.json', content: '{bad json' });
check(ps_bad_json.ok === false && ps_bad_json.code == common.ERR_VALIDATE_FAILED && fs.stat(profiles_dir + '/local_one.json') == null,
	'profile_save rejects invalid JSON without writing file');

let ps_bad_sb = call_rpc('profile_save', {
	filename: 'local_one.json',
	content: '{"outbounds":[{"type":"nonexistent_proto_xyz","tag":"bad"}]}',
	validate: true
});
check(ps_bad_sb.ok === false && ps_bad_sb.code == common.ERR_VALIDATE_FAILED && fs.stat(profiles_dir + '/local_one.json') == null,
	'profile_save rejects config failing real sing-box check without writing file');

set_active_profile('local_one');

let pm_disable_active = call_rpc('profile_meta_save', {
	section_id: 'local_one',
	name: 'Local One',
	type: 'local',
	filename: 'local_one.json',
	as_config: false
});
check(pm_disable_active.ok === false && pm_disable_active.code == common.ERR_CONFLICT,
	'profile_meta_save rejects disabling as_config while profile is active');

let ps_ok = call_rpc('profile_save', { filename: 'local_one.json', content: modern_raw, validate: true });
check(ps_ok.ok === true && ps_ok.checked === true && ps_ok.reload_required === true &&
	fs.readfile(profiles_dir + '/local_one.json') == modern_raw,
	'profile_save passes real sing-box check, writes file, and flags reload_required=true for active running profile');

let pr_ok = call_rpc('profile_read', { filename: 'local_one.json' });
check(pr_ok.ok === true && pr_ok.content == modern_raw, 'profile_read returns raw profile content');

let pp_ok = call_rpc('profile_preview', { section_id: 'local_one', validate: true });
check(pp_ok.ok === true && pp_ok.checked === true && pp_ok.check_ok === true &&
	pp_ok.check_error === null && type(pp_ok.effective_json) == 'string' &&
	type(pp_ok.effective) == 'object',
	'profile_preview synthesizes standalone profile and passes real sing-box check');

let del_conflict = call_rpc('profile_delete', { section_id: 'local_one' });
check(del_conflict.ok === false && del_conflict.code == common.ERR_CONFLICT,
	'profile_delete rejects deleting active profile with E_CONFLICT');

let pm_sub = call_rpc('profile_meta_save', {
	section_id: '',
	name: 'Main Sub',
	type: 'subscription',
	filename: 'main_sub.json',
	as_config: true,
	url: 'https://example.com/sub.json',
	user_agent: 'sing-box/nimbus-rpc',
	via_proxy: false,
	auto_update: true,
	update_interval_hours: 12
});
check(pm_sub.ok === true && pm_sub.section_id == 'main_sub', 'profile_meta_save creates standalone subscription profile');
check(index(fs.readfile(crontab_file) || '', '# nimbus-profile') >= 0,
	'profile_meta_save syncs # nimbus-profile cron job');

let plist = call_rpc('profile_list', {});
check(plist.ok === true && plist.active_profile == 'local_one' && length(plist.profiles) == 2 &&
	plist.profiles[0].as_config === true && type(plist.profiles[0].used_by_composers) == 'array',
	'profile_list enumerates profiles with as_config and used_by_composers');

set_active_profile('main_sub');

let del_ok = call_rpc('profile_delete', { section_id: 'local_one' });
check(del_ok.ok === true && fs.stat(profiles_dir + '/local_one.json') == null,
	'profile_delete atomically deletes UCI section and profile file');
let plist2 = call_rpc('profile_list', {});
check(length(plist2.profiles) == 1 && plist2.profiles[0].id == 'main_sub',
	'profile_list confirms deleted profile removed from UCI');

// 7. Test profile_update & list_update async workers via mock curl
let mock_sub_src = work_dir + '/sub_src.json';
let mock_list_src = work_dir + '/list_src.txt';
check(common.atomic_write(mock_sub_src, alt_raw, 0644), 'write mock sub source');
check(common.atomic_write(mock_list_src, '# mock list\n1.0.1.0/24\n2400:3200::/32\n', 0644), 'write mock list source');

check(common.atomic_write(mock_curl, sprintf(
	'#!/bin/sh\n' +
	'out=""\n' +
	'url=""\n' +
	'while [ "$#" -gt 0 ]; do\n' +
	'\tcase "$1" in\n' +
	'\t\t-o) out="$2"; shift 2 ;;\n' +
	'\t\t-A|-z|--connect-timeout|--max-time|--proxy) shift 2 ;;\n' +
	'\t\t-*) shift ;;\n' +
	'\t\t*) url="$1"; shift ;;\n' +
	'\tesac\n' +
	'done\n' +
	'case "$url" in\n' +
	'\t*sub.json) cp -f "%s" "$out" ;;\n' +
	'\t*list.txt) cp -f "%s" "$out" ;;\n' +
	'\t*) exit 22 ;;\n' +
	'esac\n',
	mock_sub_src, mock_list_src
), 0755), 'write mock_curl script');

let pu_res = call_rpc('profile_update', { section_id: 'main_sub' });
check(pu_res.ok === true && length(pu_res.results) == 1 &&
	pu_res.results[0].status == 'updated' && fs.readfile(profiles_dir + '/main_sub.json') == alt_raw,
	'profile_update asynchronously fetches, passes real sing-box check, and writes subscription file');

// 8. Test all 12 Access Control & List Source RPCs
let ap_bad_cron = call_rpc('access_policy_save', {
	enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', auto_update: true, update_cron: 'bad'
});
check(ap_bad_cron.ok === false && ap_bad_cron.code == common.ERR_INVALID_ARG,
	'access_policy_save rejects invalid cron');

let ap_bad_pol = call_rpc('access_policy_save', {
	enabled: true, default_policy: 'explode', lan_device_mode: 'default_proxy', auto_update: true, update_cron: '15 3 * * *'
});
check(ap_bad_pol.ok === false && ap_bad_pol.code == common.ERR_INVALID_ARG,
	'access_policy_save rejects invalid default_policy');

let cron_clear_cur = uci.cursor(conf_dir, save_dir);
check(cron_clear_cur != null, 'open uci cursor to unset access.update_cron');
cron_clear_cur.delete('nimbus', 'access', 'update_cron');
check(cron_clear_cur.commit('nimbus'), 'commit unset access.update_cron');
cron_clear_cur.unload('nimbus');

let ap_default_cron = call_rpc('access_policy_save', {
	enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', auto_update: true, update_cron: ''
});
let ap_default_uci = common.uci_get_all('nimbus', conf_dir, save_dir);
check(ap_default_cron.ok === true &&
	ap_default_uci?.access?.update_cron == '30 3 * * *' &&
	index(fs.readfile(crontab_file) || '', '30 3 * * *') >= 0,
	'access_policy_save falls back to 03:30 nightly default when update_cron is unset');

let ap_ok = call_rpc('access_policy_save', {
	enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', auto_update: true, update_cron: '15 3 * * *'
});
check(ap_ok.ok === true && ap_ok.hot_reloaded === true &&
	index(fs.readfile(crontab_file) || '', '15 3 * * *') >= 0 &&
	index(fs.readfile(crontab_file) || '', '# nimbus-list-sync') >= 0,
	'access_policy_save updates cron (# nimbus-list-sync) and hot reloads access control');

let ls_local = call_rpc('list_source_save', {
	section_id: '',
	name: 'Custom Direct',
	type: 'local',
	format: 'ip',
	enabled: true,
	family: 'auto',
	filename: 'custom_direct.txt'
});
check(ls_local.ok === true && ls_local.section_id == 'custom_direct' &&
	fs.stat(local_lists_dir + '/custom_direct.txt') != null,
	'list_source_save creates local IP UCI section and empty .txt file');

let ls_dom_local = call_rpc('list_source_save', {
	section_id: '',
	name: 'Ad Domains',
	type: 'local',
	format: 'domain',
	enabled: true,
	filename: 'ad_domains.txt'
});
check(ls_dom_local.ok === true && ls_dom_local.section_id == 'ad_domains',
	'list_source_save creates local domain UCI section');

let ls_dup = call_rpc('list_source_save', {
	section_id: '',
	name: 'Dup Local',
	type: 'local',
	format: 'ip',
	filename: 'custom_direct.txt'
});
check(ls_dup.ok === false && ls_dup.code == common.ERR_CONFLICT,
	'list_source_save rejects duplicate local filename with E_CONFLICT');

let ls_url = call_rpc('list_source_save', {
	section_id: '',
	name: 'Remote List',
	type: 'url',
	format: 'ip',
	enabled: true,
	family: 'auto',
	url: 'https://example.com/list.txt',
	via_proxy: false
});
check(ls_url.ok === true && length(ls_url.section_id) > 0, 'list_source_save creates remote url list_source');

let lsave_bad = call_rpc('list_save', {
	filename: 'custom_direct.txt',
	content: '1.1.8.0/24\n1.2.3.999/24\n'
});
check(lsave_bad.ok === false && lsave_bad.code == common.ERR_VALIDATE_FAILED &&
	lsave_bad.invalid_lines[0].line == 2 &&
	fs.readfile(local_lists_dir + '/custom_direct.txt') == '',
	'list_save rejects invalid CIDR with line number and leaves original file untouched');

let lsave_unreg = call_rpc('list_save', {
	filename: 'unregistered_orphan.txt',
	content: '1.1.8.0/24\n'
});
check(lsave_unreg.ok === false && lsave_unreg.code == common.ERR_NOT_FOUND &&
	fs.stat(local_lists_dir + '/unregistered_orphan.txt') == null,
	'list_save rejects unregistered *.txt filename without writing orphan file to Flash');

let lsave_ok = call_rpc('list_save', {
	filename: 'custom_direct.txt',
	content: '# local\n1.1.8.0/24\n2400:3200::1\n'
});
check(lsave_ok.ok === true && lsave_ok.format == 'ip' &&
	lsave_ok.v4_count == 1 && lsave_ok.v6_count == 1 && lsave_ok.hot_reloaded === false,
	'list_save(format=ip) saves valid entries and reports hot_reloaded=false when not yet referenced by an enabled rule');

let lsave_same = call_rpc('list_save', {
	filename: 'custom_direct.txt',
	content: '# local\n1.1.8.0/24\n2400:3200::1\n'
});
check(lsave_same.ok === true && lsave_same.hot_reloaded === false,
	'list_save skips redundant Flash write and hot-reload when content is unchanged');

let lsave_dom_ok = call_rpc('list_save', {
	filename: 'ad_domains.txt',
	content: '0.0.0.0 ads.bad.example\n||tracker.bad.example^\n'
});
check(lsave_dom_ok.ok === true && lsave_dom_ok.format == 'domain' &&
	lsave_dom_ok.domain_count == 2 && lsave_dom_ok.hot_reloaded === false,
	'list_save(format=domain) parses hosts & Adblock domains and skips reload when not yet referenced');

let lread_ok = call_rpc('list_read', { filename: 'custom_direct.txt' });
check(lread_ok.ok === true && index(lread_ok.content, '1.1.8.0/24') >= 0, 'list_read returns saved list content');

// Test access_rule_save (validation constraints + all match types)
check(call_rpc('access_rule_save', {
	name: 'Bad Port Proto', match_type: 'port', proto: 'all', ports: '443', policy: 'bypass'
}).code == common.ERR_VALIDATE_FAILED, 'access_rule_save rejects port rule with proto=all');

check(call_rpc('access_rule_save', {
	name: 'Bad Domain Proto', match_type: 'domain', proto: 'tcp', domains: 'apple.com', policy: 'bypass'
}).code == common.ERR_VALIDATE_FAILED, 'access_rule_save rejects domain rule with proto!=all');

check(call_rpc('access_rule_save', {
	name: 'Bad Dom List Proto', match_type: 'list', proto: 'udp', list_id: 'ad_domains', policy: 'block'
}).code == common.ERR_VALIDATE_FAILED, 'access_rule_save rejects domain list_source with proto!=all');

let ar_port = call_rpc('access_rule_save', {
	name: 'BT Direct', enabled: true, match_type: 'port', proto: 'tcp_udp', ports: '6881-6999, 51413', policy: 'bypass'
});
let ar_list_ip = call_rpc('access_rule_save', {
	name: 'Custom IP Rule', enabled: true, match_type: 'list', proto: 'tcp', list_id: 'custom_direct', policy: 'bypass'
});
let ar_list_url = call_rpc('access_rule_save', {
	name: 'Remote IP Rule', enabled: true, match_type: 'list', proto: 'all', list_id: ls_url.section_id, policy: 'bypass'
});
let ar_dom = call_rpc('access_rule_save', {
	name: 'Block Ads', enabled: true, match_type: 'list', proto: 'all', list_id: 'ad_domains', policy: 'block'
});
check(ar_port.ok === true && ar_port.section_id == 'rule_bt_direct' &&
	ar_list_ip.ok === true && ar_list_url.ok === true && ar_dom.ok === true,
	'access_rule_save creates port, IP list, and domain list rules and hot reloads');

let lsave_dom_ref = call_rpc('list_save', {
	filename: 'ad_domains.txt',
	content: '0.0.0.0 ads.bad.example\n||tracker.bad.example^\n||extra.bad.example^\n'
});
check(lsave_dom_ref.ok === true && lsave_dom_ref.domain_count == 3 && lsave_dom_ref.hot_reloaded === true,
	'list_save(format=domain) triggers hot reload via rpc_worker when referenced by an active rule');

// Switching custom_direct to format='domain' while referenced by proto='tcp' rule must fail with E_CONFLICT
let ls_fmt_conflict = call_rpc('list_source_save', {
	section_id: 'custom_direct',
	name: 'Custom Direct',
	type: 'local',
	format: 'domain',
	enabled: true,
	filename: 'custom_direct.txt'
});
check(ls_fmt_conflict.ok === false && ls_fmt_conflict.code == common.ERR_CONFLICT,
	'list_source_save rejects changing format to domain when referenced by protocol-restricted rule');

// Deleting referenced list_source must fail with E_CONFLICT
let ldel_conflict = call_rpc('list_delete', { section_id: ls_url.section_id });
check(ldel_conflict.ok === false && ldel_conflict.code == common.ERR_CONFLICT,
	'list_delete rejects deleting list_source referenced by an access_rule');

let lu_res = call_rpc('list_update', { section_id: ls_url.section_id });
check(lu_res.ok === true && lu_res.hot_reloaded === true &&
	lu_res.results[0].status == 'updated' && lu_res.results[0].v4_count == 1,
	'list_update asynchronously fetches remote list and triggers nft hot reload');

// Test access_device_save (bypass / proxy / block) & access_reorder
let ad_nas = call_rpc('access_device_save', {
	name: 'Home NAS', enabled: true, mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.1.10', policy: 'bypass'
});
let ad_kid = call_rpc('access_device_save', {
	name: 'Kids Pad', enabled: true, mac: 'aa:bb:cc:dd:ee:02', ip: '', policy: 'block'
});
check(ad_nas.ok === true && ad_nas.section_id == 'dev_home_nas' && ad_kid.ok === true,
	'access_device_save creates bypass and block LAN device rules');

check(call_rpc('access_reorder', {
	target: 'device', section_ids: ad_kid.section_id
}).code == common.ERR_INVALID_ARG, 'access_reorder rejects incomplete section_ids list');

let reord_dev = call_rpc('access_reorder', {
	target: 'device',
	section_ids: ad_kid.section_id + ',' + ad_nas.section_id
});
let reord_rule = call_rpc('access_reorder', {
	target: 'rule',
	section_ids: join(',', [ ar_dom.section_id, ar_port.section_id, ar_list_ip.section_id, ar_list_url.section_id ])
});
check(reord_dev.ok === true && reord_rule.ok === true, 'access_reorder reorders device and traffic rules');

let astat = call_rpc('access_status', {});
check(astat.ok === true &&
	astat.capabilities.dnsmasq_nftset === true &&
	length(astat.devices) == 2 && astat.devices[0].id == ad_kid.section_id && astat.devices[0].mac == 'AA:BB:CC:DD:EE:02' &&
	length(astat.rules) == 4 && astat.rules[0].id == ar_dom.section_id && astat.rules[1].id == ar_port.section_id &&
	length(astat.sources) == 3,
	'access_status returns exact reordered rules, devices, sources, and capabilities');

// Delete referencing rule, then delete list_source & device rule cleanly
check(call_rpc('access_rule_delete', { section_id: ar_list_url.section_id }).ok === true,
	'access_rule_delete removes rule');
check(call_rpc('access_device_delete', { section_id: ad_kid.section_id }).ok === true,
	'access_device_delete removes device rule');
let ldel_ok = call_rpc('list_delete', { section_id: ls_url.section_id });
check(ldel_ok.ok === true && fs.stat(cache_lists_dir + '/' + ls_url.section_id + '.txt') == null,
	'list_delete removes unreferenced UCI section and cached remote list file');

// 9. Test service_action async dispatch (success & lockdown failure)
let sa_bad = call_rpc('service_action', { action: 'explode' });
check(sa_bad.ok === false && sa_bad.code == common.ERR_INVALID_ARG, 'service_action rejects invalid action');

check(common.atomic_write(init_script, sprintf(
	'#!/bin/sh\n' +
	'case "$1" in\n' +
	'\tstart) printf \'{"state":"running","last_error":null,"warnings":[]}\\n\' > "%s"; exit 0 ;;\n' +
	'\tstop) printf \'{"state":"stopped","last_error":null,"warnings":[]}\\n\' > "%s"; exit 0 ;;\n' +
	'\treload) printf \'{"state":"lockdown","last_error":"bad check","warnings":[]}\\n\' > "%s"; exit 1 ;;\n' +
	'esac\n',
	state_file, state_file, state_file
), 0755), 'write mock init script');

let sa_start = call_rpc('service_action', { action: 'start' });
check(sa_start.ok === true && sa_start.state == 'running', 'service_action start returns state=running');

let sa_fail = call_rpc('service_action', { action: 'reload' });
check(sa_fail.ok === false && sa_fail.code == common.ERR_VALIDATE_FAILED && sa_fail.state == 'lockdown',
	'service_action reload failure returns E_VALIDATE_FAILED and state=lockdown');

let sa_stop = call_rpc('service_action', { action: 'stop' });
check(sa_stop.ok === true && sa_stop.state == 'stopped', 'service_action stop returns state=stopped');

// 10. Test core_info, core_check_update, core_install (detached background + E_LOCKED + polling), core_task_status
let pkg_dir = work_dir + '/core_pkg/sing-box-1.14.4-linux-arm64-musl';
check(common.ensure_dir(pkg_dir, 0755), 'create core_pkg dir');
check(common.atomic_write(pkg_dir + '/sing-box', '#!/bin/sh\necho "sing-box version 1.14.4"\n', 0755),
	'create mock sing-box binary in pkg');
check(system([ '/bin/tar', '-czf', upload_bin_path, '-C', work_dir + '/core_pkg', 'sing-box-1.14.4-linux-arm64-musl' ]) == 0,
	'build uploadable sing-box tar.gz');

let installed_dir = work_dir + '/bin_installed';
let installed_target = installed_dir + '/sing-box-stable';
rpc_cfg.bin_dir = installed_dir;
rpc_cfg.bin_path = null;

let cinfo = call_rpc('core_info', {});
check(cinfo.ok === true && cinfo.arch.target == 'arm64' && cinfo.slots?.stable?.exists === false &&
	type(cinfo.system_cores) == 'array',
	'core_info runs asynchronously via worker and reports arch, system_cores, and slot state');

rpc_cfg.release_json = fs.readfile(repo_root + '/tests/fixtures/github_release.json');
let cchk = call_rpc('core_check_update', { channel: 'stable' });
check(cchk.ok === true && cchk.latest_version == '1.14.4' && cchk.update_available === true &&
	cchk.asset.name == 'sing-box-1.14.4-linux-arm64-musl.tar.gz',
	'core_check_update asynchronously parses GitHub release for target architecture');

let cinst_bad = call_rpc('core_install', { source: 'custom_url' });
check(cinst_bad.ok === false && cinst_bad.code == common.ERR_INVALID_ARG, 'core_install rejects unsupported source');

let cinst = call_rpc('core_install', { source: 'upload' });
check(cinst.ok === true && cinst.started === true && cinst.channel == null,
	'core_install(source=upload) returns { ok: true, started: true, channel: null } immediately');

let cinst_dup = call_rpc('core_install', { source: 'upload' });
check(cinst_dup.ok === false && cinst_dup.code == common.ERR_LOCKED,
	'concurrent core_install immediately returns E_LOCKED while background task is active');

// Poll core_task_status under uloop until background uloop.process finishes and is reaped
let final_task = null;
let poll_cnt = 0;
function poll_core_task() {
	poll_cnt++;
	let ts = call_rpc('core_task_status', {});
	if (ts.state == 'done' || ts.state == 'failed' || poll_cnt >= 100) {
		final_task = ts;
		uloop.end();
		return;
	}
	uloop.timer(50, poll_core_task);
}
uloop.timer(50, poll_core_task);
uloop.run();

check(final_task != null && final_task.state == 'done' && final_task.progress == 100 &&
	final_task.channel == 'stable' &&
	final_task.installed_version == '1.14.4' && fs.stat(installed_target) != null &&
	fs.stat(upload_bin_path) == null,
	'detached core_install auto-routes uploaded stable binary to sing-box-stable and cleans upload file');

let cinfo2 = call_rpc('core_info', {});
check(cinfo2.ok === true && cinfo2.slots?.stable?.exists === true && cinfo2.slots?.stable?.version == '1.14.4',
	'core_info reflects newly installed sing-box binary');

rpc_cfg.bin_path = installed_target;

// 11. Test valid from_upload on profile_save & list_save, stale PID, and async status_probe
check(common.atomic_write(upload_profile_path, modern_raw, 0600), 'stage valid upload profile');
let ps_up = call_rpc('profile_save', { filename: 'uploaded_ok.json', from_upload: true, validate: true });
check(ps_up.ok === true && ps_up.checked === true && fs.stat(upload_profile_path) == null &&
	fs.readfile(profiles_dir + '/uploaded_ok.json') == modern_raw,
	'profile_save(from_upload=true) validates, writes file, and removes upload temp file');

check(common.atomic_write(upload_list_path, '223.5.5.5\n', 0600), 'stage valid upload list');
let ls_up = call_rpc('list_save', { filename: 'custom_direct.txt', from_upload: true });
check(ls_up.ok === true && ls_up.v4_count == 1 && fs.stat(upload_list_path) == null &&
	fs.readfile(local_lists_dir + '/custom_direct.txt') == '223.5.5.5\n',
	'list_save(from_upload=true) validates, writes file, and removes upload temp file');

// Test stale PID + async status_probe (nft -j counters & core version)
check(common.atomic_write(pid_file, '999999\n', 0644), 'seed dead pid');
let mock_nft_bin = work_dir + '/mock-nft.sh';
check(common.atomic_write(mock_nft_bin,
	'#!/bin/sh\n' +
	'printf \'{"nftables":[{"counter":{"table":"nimbus","name":"tcp_proxied","packets":77,"bytes":8888}},{"counter":{"table":"nimbus","name":"udp_proxied","packets":11,"bytes":222}}]}\n\'\n',
	0755), 'write mock_nft_bin');
check(state_store.write({
	state: 'running',
	core: { bin_path: installed_target, version: null },
	effective: { outbound_mark: '0x00fe', proxy_mark: '0x0002', route_table: 102 },
	warnings: [],
	last_error: null
}, state_file),
	'seed state without core version for async status_probe');
rpc_cfg.mock_counters = null;
rpc_cfg.skip_nft = false;
rpc_cfg.nft_bin = mock_nft_bin;
let st_probe = call_rpc('status', {});
check(st_probe.ok === true && st_probe.process.running === false && st_probe.process.pid == null &&
	st_probe.effective.outbound_mark == '0xfe' &&
	st_probe.effective.proxy_mark == '0x2' &&
	st_probe.effective.route_table == 102 &&
	st_probe.counters.tcp_connections == 77 && !exists(st_probe.counters, 'tcp_packets') && !exists(st_probe.counters, 'tcp_bytes') &&
	st_probe.counters.udp_packets == 11 &&
	st_probe.core.version == '1.14.4' && st_probe.active_kind == 'profile' && st_probe.active_name == 'Main Sub',
	'status detects stale dead PID, exposes normalized effective proxy_mark/route_table, and probes nft counters + core version');

// Verify nft failure inside status_probe (get_counters ok=false) degrades cleanly to zeroed counters without leaking error keys
let mock_nft_fail = work_dir + '/mock-nft-fail.sh';
check(common.atomic_write(mock_nft_fail, '#!/bin/sh\necho "Error: No such file or directory" >&2\nexit 1\n', 0755),
	'write mock_nft_fail');
rpc_cfg.nft_bin = mock_nft_fail;
let st_probe_fail = call_rpc('status', {});
check(st_probe_fail.ok === true &&
	st_probe_fail.counters.tcp_connections == 0 &&
	st_probe_fail.counters.udp_packets == 0 &&
	!exists(st_probe_fail.counters, 'ok') &&
	!exists(st_probe_fail.counters, 'error'),
	'status degrades cleanly to zeroed counters without leaking error fields when nft get_counters fails');

// Steady-state status with warm caches MUST bypass rpc_worker.uc (direct nft fast-path)
let saved_ucode_fast = rpc_cfg.ucode_bin;
rpc_cfg.nft_bin = mock_nft_bin;
rpc_cfg.ucode_bin = '/nonexistent/ucode-must-not-run';
let st_fast = call_rpc('status', {});
rpc_cfg.ucode_bin = saved_ucode_fast;
check(st_fast.ok === true &&
	st_fast.counters.tcp_connections == 77 &&
	st_fast.counters.udp_packets == 11 &&
	st_fast.core.version == '1.14.4',
	'steady-state status bypasses rpc_worker.uc via direct nft fast-path when only counters are needed');
rpc_cfg.nft_bin = mock_nft_bin;

// Test profile_meta_save edit existing + disable auto_update removes cron
let pm_edit = call_rpc('profile_meta_save', {
	section_id: 'main_sub',
	name: 'Main Sub Edited',
	type: 'subscription',
	filename: 'main_sub.json',
	as_config: true,
	url: 'https://example.com/sub2.json',
	auto_update: false,
	update_interval_hours: 48
});
check(pm_edit.ok === true && pm_edit.section_id == 'main_sub' &&
	index(fs.readfile(crontab_file) || '', '# nimbus-profile') < 0,
	'profile_meta_save edits existing section and removes # nimbus-profile cron when auto_update=false');

// Test profile_save with validate=false skips sing-box check
let ps_nocheck = call_rpc('profile_save', {
	filename: 'nocheck.json',
	content: '{"outbounds":[{"type":"nonexistent_proto_xyz","tag":"bad"}]}',
	validate: false
});
check(ps_nocheck.ok === true && ps_nocheck.checked === false &&
	fs.stat(profiles_dir + '/nocheck.json') != null,
	'profile_save with validate=false saves valid JSON without running sing-box check');

// Test status exposes static_guard boolean and normalizes unknown state -> "stopped"
check(state_store.write({ state: 'lockdown', static_guard: true, last_error: 'boot guard error', warnings: [] }, state_file),
	'seed static_guard lockdown state');
rpc_cfg.skip_nft = true;
let st_sg = call_rpc('status', {});
check(st_sg.ok === true && st_sg.state == 'lockdown' && st_sg.static_guard === true && st_sg.last_error == 'boot guard error',
	'status exposes static_guard=true in lockdown state');

check(state_store.write({ state: 'error', last_error: 'crash exhausted', warnings: [] }, state_file),
	'seed unknown state=error');
let st_err = call_rpc('status', {});
check(st_err.ok === true && st_err.state == 'stopped' && st_err.static_guard === false && st_err.last_error == 'crash exhausted',
	'status normalizes unknown state="error" to "stopped" with static_guard=false while preserving last_error');

// 12. Test Multi-Instance Composer RPCs, profile_preview, as_config=false sources, and reference protection
rpc_cfg.bin_dir = null;
rpc_cfg.bin_path = singbox_bin;

// 12.1 composer_list initially empty & composer_get returns E_NOT_FOUND for unknown section
let cl0 = call_rpc('composer_list', {});
check(cl0.ok === true && type(cl0.composers) == 'array' && length(cl0.composers) == 0,
	'composer_list initially returns empty list');
let cg_miss = call_rpc('composer_get', { section_id: 'no_such_comp' });
check(cg_miss.ok === false && cg_miss.code == common.ERR_NOT_FOUND,
	'composer_get returns E_NOT_FOUND for missing composer section');

// 12.2 composer_import (from profile and json, plus validation errors)
let ci_bad_src = call_rpc('composer_import', { source: 'ftp' });
check(ci_bad_src.ok === false && ci_bad_src.code == common.ERR_INVALID_ARG,
	'composer_import rejects unsupported source');
let ci_bad_id = call_rpc('composer_import', { source: 'profile', profile_id: '../bad' });
check(ci_bad_id.ok === false && ci_bad_id.code == common.ERR_INVALID_ARG,
	'composer_import rejects invalid profile_id');
let ci_miss = call_rpc('composer_import', { source: 'profile', profile_id: 'no_such_prof' });
check(ci_miss.ok === false && ci_miss.code == common.ERR_NOT_FOUND,
	'composer_import returns E_NOT_FOUND for missing profile');
let pm_imp = call_rpc('profile_meta_save', {
	section_id: '',
	name: 'Uploaded OK',
	type: 'local',
	filename: 'uploaded_ok.json',
	as_config: true
});
check(pm_imp.ok === true, 'create profile metadata for uploaded_ok.json');
let ci_prof = call_rpc('composer_import', { source: 'profile', profile_id: pm_imp.section_id });
check(ci_prof.ok === true && type(ci_prof.composer) == 'object' && type(ci_prof.composer_json) == 'string' &&
	type(ci_prof.warnings) == 'array',
	'composer_import imports existing profile without touching disk');
let ci_json = call_rpc('composer_import', { source: 'json', content: modern_raw });
check(ci_json.ok === true && length(ci_json.composer.outbounds) >= 1,
	'composer_import imports raw JSON without touching disk');
let ci_big = call_rpc('composer_import', { source: 'json', content: huge_buf });
check(ci_big.ok === false && ci_big.code == common.ERR_INVALID_ARG,
	'composer_import enforces 256KB direct transfer limit');

// 12.3 composer_create (standard, blank, clone, import_profile, import_json, conflict & validation errors)
let cc_bad_mode = call_rpc('composer_create', { name: 'Bad Mode', init_mode: 'invalid' });
check(cc_bad_mode.ok === false && cc_bad_mode.code == common.ERR_INVALID_ARG,
	'composer_create rejects invalid init_mode');
let cc_empty_name = call_rpc('composer_create', { name: '   ', init_mode: 'standard' });
check(cc_empty_name.ok === false && cc_empty_name.code == common.ERR_INVALID_ARG,
	'composer_create rejects empty name');

let cc_main = call_rpc('composer_create', {
	name: 'Main Router',
	filename: 'main_router.json',
	init_mode: 'standard'
});
check(cc_main.ok === true && cc_main.section_id == 'main_router' && cc_main.filename == 'main_router.json' &&
	fs.lstat(composers_dir + '/main_router.json') != null &&
	(fs.lstat(composers_dir + '/main_router.json').mode & 0777) == 0600,
	'composer_create(standard) creates UCI section and 0600 JSON file');

let cc_dup = call_rpc('composer_create', {
	name: 'Duplicate File',
	filename: 'main_router.json',
	init_mode: 'blank'
});
check(cc_dup.ok === false && cc_dup.code == common.ERR_CONFLICT,
	'composer_create rejects duplicate composer filename with E_CONFLICT');

let cc_blank = call_rpc('composer_create', { name: 'Side Test', init_mode: 'blank' });
let cc_clone = call_rpc('composer_create', { name: 'Cloned Router', init_mode: 'clone', clone_from: cc_main.section_id });
let cc_imp_p = call_rpc('composer_create', { name: 'Imported Prof', init_mode: 'import_profile', import_profile_id: pm_imp.section_id });
let cc_imp_j = call_rpc('composer_create', { name: 'Imported JSON', init_mode: 'import_json', content: modern_raw });
check(cc_blank.ok === true && cc_clone.ok === true && cc_imp_p.ok === true && cc_imp_j.ok === true,
	'composer_create supports blank, clone, import_profile, and import_json init modes');

// Clean up extra test composers except main_router and side_test
check(call_rpc('composer_delete', { section_id: cc_clone.section_id }).ok === true &&
	call_rpc('composer_delete', { section_id: cc_imp_p.section_id }).ok === true &&
	call_rpc('composer_delete', { section_id: cc_imp_j.section_id }).ok === true,
	'composer_delete cleans up inactive test composers');

// 12.4 Seed node-only sources (as_config=false) & test profile_preview rejection + composer_save
let sub_a_raw = fs.readfile(repo_root + '/tests/fixtures/sub_nodes_a.json');
let sub_b_raw = fs.readfile(repo_root + '/tests/fixtures/sub_nodes_b.json');
let pm_src_a = call_rpc('profile_meta_save', {
	section_id: '', name: 'Source A', type: 'local', filename: 'source_a.json', as_config: false
});
let pm_src_b = call_rpc('profile_meta_save', {
	section_id: '', name: 'Source B', type: 'local', filename: 'source_b.json', as_config: false
});
check(pm_src_a.ok === true && pm_src_b.ok === true, 'create node-only profile sections (as_config=false)');

let pp_denied = call_rpc('profile_preview', { section_id: pm_src_a.section_id });
check(pp_denied.ok === false && pp_denied.code == common.ERR_VALIDATE_FAILED,
	'profile_preview rejects profile with as_config=false');

// profile_save on as_config=false: reject empty object & empty outbounds, accept object & bare array
let ps_comp_empty = call_rpc('profile_save', { filename: 'source_a.json', content: '{}', validate: true });
check(ps_comp_empty.ok === false && ps_comp_empty.code == common.ERR_VALIDATE_FAILED,
	'profile_save on as_config=false rejects empty object with zero outbounds');
let ps_comp_zero = call_rpc('profile_save', { filename: 'source_a.json', content: '{"outbounds":[]}', validate: true });
check(ps_comp_zero.ok === false && ps_comp_zero.code == common.ERR_VALIDATE_FAILED,
	'profile_save on as_config=false rejects empty outbounds array');

let ps_comp_a = call_rpc('profile_save', { filename: 'source_a.json', content: sub_a_raw, validate: true });
check(ps_comp_a.ok === true && ps_comp_a.checked === false && ps_comp_a.reload_required === false &&
	fs.readfile(profiles_dir + '/source_a.json') == sub_a_raw,
	'profile_save on as_config=false saves unenabled source without sing-box check');
let ps_comp_b = call_rpc('profile_save', { filename: 'source_b.json', content: sub_b_raw, validate: true });
check(ps_comp_b.ok === true && ps_comp_b.checked === false &&
	fs.readfile(profiles_dir + '/source_b.json') == sub_b_raw,
	'profile_save on as_config=false accepts bare JSON array of outbounds');

// Activate main_router via UCI (Settings flow)
set_active_profile(cc_main.section_id);
check(state_store.write({ state: 'running', warnings: [], last_error: null }, state_file),
	'seed running state for active composer tests');

let lock_probe_flag = work_dir + '/reload_lock_probe.txt';
check(common.atomic_write(init_script, sprintf(
	'#!/bin/sh\n' +
	'if [ "$1" = "reload" ]; then\n' +
	'\tucode -S -L "%s/nimbus/files/usr/share/nimbus" -e "import * as c from \'common\'; let fh = c.acquire_lock(0, \'%s\'); if (!fh) exit(42); c.release_lock(fh);"\n' +
	'\trc=$?\n' +
	'\tprintf \'%%s\\n\' "$rc" > "%s"\n' +
	'\t[ "$rc" -eq 0 ] || exit "$rc"\n' +
	'\tprintf \'{"state":"running","last_error":null,"warnings":[]}\\n\' > "%s"\n' +
	'\texit 0\n' +
	'fi\n' +
	'exit 0\n',
	repo_root, lock_file, lock_probe_flag, state_file
), 0755), 'write mock init script verifying nimbus.lock is released before reload');

let comp_draft = {
	schema_version: 1,
	node_sets: [
		{
			id: 'ns_a_all',
			enabled: true,
			name: 'Source A All',
			profile_id: pm_src_a.section_id,
			tag_prefix: '[A] ',
			include_regex: '',
			exclude_regex: '剩余流量',
			exclude_types: [ 'selector', 'urltest', 'direct', 'block', 'dns' ],
			strip_fields: [ 'domain_resolver', 'routing_mark' ],
			node_override: { tcp_fast_open: false }
		},
		{
			id: 'ns_a_hk',
			enabled: true,
			name: 'Source A HK',
			profile_id: pm_src_a.section_id,
			tag_prefix: '[A] ',
			include_regex: 'HK',
			exclude_regex: '剩余流量',
			exclude_types: [ 'selector', 'urltest', 'direct', 'block', 'dns' ],
			strip_fields: [ 'domain_resolver', 'routing_mark' ],
			node_override: { tcp_fast_open: false }
		},
		{
			id: 'ns_b_off',
			enabled: false,
			name: 'Source B Off',
			profile_id: pm_src_b.section_id,
			tag_prefix: '[B] ',
			include_regex: '',
			exclude_regex: '',
			exclude_types: [ 'selector', 'urltest', 'direct', 'block', 'dns' ],
			strip_fields: [ 'domain_resolver', 'routing_mark' ],
			node_override: {}
		}
	],
	inbounds: [],
	outbound_groups: [
		{
			id: 'grp_proxy', enabled: true, type: 'selector', tag: 'Proxy',
			outbounds: [ 'direct' ],
			node_sets: [ '*' ],
			config: {}
		}
	],
	outbounds: [
		{ id: 'out_direct', enabled: true, type: 'direct', tag: 'direct', config: {} }
	],
	dns: {
		final: 'dns-direct',
		strategy: '',
		extra: { disable_cache: true },
		servers: [
			{ id: 'dns_direct', enabled: true, type: 'udp', tag: 'dns-direct', config: { server: '223.5.5.5' } }
		],
		rules: []
	},
	rule_sets: [],
	route: {
		final: 'Proxy',
		default_domain_resolver: 'dns-direct',
		extra: {},
		rules: []
	},
	override: {
		dns: { disable_cache: null },
		experimental: { cache_file: { enabled: true } }
	}
};

let main_comp_path = composers_dir + '/main_router.json';
let before_bad_save = fs.readfile(main_comp_path);

let cs_bad_json = call_rpc('composer_save', { section_id: cc_main.section_id, composer_json: '{bad', validate: false, reload: false });
check(cs_bad_json.ok === false && cs_bad_json.code == common.ERR_VALIDATE_FAILED,
	'composer_save rejects malformed composer_json');
let cs_big = call_rpc('composer_save', { section_id: cc_main.section_id, composer_json: huge_buf, validate: false, reload: false });
check(cs_big.ok === false && cs_big.code == common.ERR_INVALID_ARG,
	'composer_save rejects >256KB composer_json');
let cs_missing = call_rpc('composer_save', { section_id: cc_main.section_id, composer_json: '', validate: false, reload: false });
check(cs_missing.ok === false && cs_missing.code == common.ERR_INVALID_ARG,
	'composer_save requires composer or composer_json');

let bad_comp_draft = { ...comp_draft, outbounds: [ { id: 'bad1', enabled: true, type: 'nonexistent_proto_xyz', tag: 'bad', config: {} } ] };
let cs_bad_sb = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	composer_json: sprintf('%.2J', bad_comp_draft),
	validate: true,
	reload: false
});
check(cs_bad_sb.ok === false && cs_bad_sb.code == common.ERR_VALIDATE_FAILED && fs.readfile(main_comp_path) == before_bad_save,
	'composer_save fails real sing-box check and preserves existing composer file');

let cs_ok = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	name: 'Main Router Renamed',
	composer_json: sprintf('%.2J', comp_draft),
	validate: true,
	reload: false
});
let st_comp_file = fs.lstat(main_comp_path);
check(cs_ok.ok === true && cs_ok.section_id == cc_main.section_id && cs_ok.name == 'Main Router Renamed' &&
	cs_ok.checked === true && cs_ok.changed === true &&
	cs_ok.reload_required === true && cs_ok.reloaded === false &&
	st_comp_file != null && (st_comp_file.mode & 0777) == 0600,
	'composer_save validates via real sing-box check, renames section, writes 0600 file, and sets reload_required=true');

let cs_unchanged = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	composer_json: sprintf('%.2J', comp_draft),
	validate: false,
	reload: false
});
check(cs_unchanged.ok === true && cs_unchanged.checked === false &&
	cs_unchanged.changed === false && cs_unchanged.reload_required === false,
	'composer_save detects unchanged SHA256 and sets changed=false, reload_required=false');

// Saving inactive composer with reload=true MUST NOT trigger reload
fs.unlink(lock_probe_flag);
let cs_inactive = call_rpc('composer_save', {
	section_id: cc_blank.section_id,
	composer_json: sprintf('%.2J', comp_draft),
	validate: true,
	reload: true
});
check(cs_inactive.ok === true && cs_inactive.reloaded === false && cs_inactive.reload_required === false &&
	fs.stat(lock_probe_flag) == null,
	'composer_save(reload=true) on inactive composer saves cleanly without reloading running service');

// Saving active composer with reload=true releases nimbus.lock before reload
let cs_reload = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	composer_json: sprintf('%.2J', comp_draft),
	validate: true,
	reload: true
});
check(cs_reload.ok === true && cs_reload.reloaded === true && cs_reload.reload_required === true &&
	trim(fs.readfile(lock_probe_flag) || '') == '0',
	'composer_save(reload=true) on active composer releases nimbus.lock before reload and replies reloaded=true');

// 12.5 composer_list, composer_get & status with active composer
let cl1 = call_rpc('composer_list', {});
check(cl1.ok === true && cl1.active_profile == cc_main.section_id && length(cl1.composers) == 2 &&
	cl1.composers[0].id == cc_main.section_id && cl1.composers[0].name == 'Main Router Renamed' &&
	cl1.composers[0].active === true && cl1.composers[0].summary?.extracted_nodes == 3,
	'composer_list returns multi-instance metadata, active flag, and live summary');

let cg1 = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg1.ok === true && cg1.id == cc_main.section_id && cg1.name == 'Main Router Renamed' &&
	cg1.active === true && cg1.exists === true && cg1.mtime != null &&
	cg1.composer.override?.dns?.disable_cache === null &&
	cg1.auto_inbounds?.redirect_port == 7891 && cg1.auto_inbounds?.tproxy_port == 7892 &&
	type(cg1.defaults?.exclude_types) == 'array' &&
	sprintf('%J', cg1.defaults.exclude_types) == sprintf('%J', cc.DEFAULT_EXCLUDE_TYPES) &&
	sprintf('%J', cg1.defaults.strip_fields) == sprintf('%J', cc.DEFAULT_STRIP_FIELDS),
	'composer_get returns saved composer preserving RFC 7396 null patch keys, auto_inbounds, and backend defaults');

let cp_std = call_rpc('composer_preset', { preset: 'standard' });
let cp_std_2 = call_rpc('composer_preset', {});
let cp_std_sec = cp_std?.composer?.override?.services?.[0]?.secret;
let cp_std_sec_2 = cp_std_2?.composer?.override?.services?.[0]?.secret;
check(cp_std.ok === true && cp_std.preset == 'standard' &&
	cp_std_2.ok === true && cp_std_2.preset == 'standard' &&
	type(cp_std.composer_json) == 'string' &&
	type(cp_std_sec) == 'string' && length(cp_std_sec) == 32 && match(cp_std_sec, /^[0-9a-f]+$/) != null &&
	cp_std_sec != cp_std_sec_2 &&
	sprintf('%J', cp_std.defaults?.exclude_types) == sprintf('%J', cc.DEFAULT_EXCLUDE_TYPES) &&
	sprintf('%J', cp_std.defaults?.strip_fields) == sprintf('%J', cc.DEFAULT_STRIP_FIELDS),
	'composer_preset(standard/default) returns preset with fresh unique 32-char hex secrets, composer_json, and defaults');
let cp_blank = call_rpc('composer_preset', { preset: 'BLANK' });
check(cp_blank.ok === true && cp_blank.preset == 'blank' &&
	sprintf('%J', cp_blank.composer) == sprintf('%J', cc.create_empty_composer()),
	'composer_preset(BLANK) is case-insensitive and matches cc.create_empty_composer()');
let cp_bad = call_rpc('composer_preset', { preset: 'invalid' });
let cp_bad_type = cc.build_preset(123);
check(cp_bad.ok === false && cp_bad.code == common.ERR_INVALID_ARG &&
	cp_bad_type.ok === false && cp_bad_type.code == common.ERR_INVALID_ARG,
	'composer_preset and cc.build_preset reject invalid preset name or non-string input with E_INVALID_ARG');

let st_comp = call_rpc('status', {});
check(st_comp.ok === true && st_comp.active_kind == 'composer' && st_comp.active_name == 'Main Router Renamed' &&
	st_comp.composer != null && st_comp.composer.initialized === true &&
	st_comp.composer.node_sets == 2 && st_comp.composer.extracted_nodes == 3,
	'status resolves active composer and includes live composer summary');

// 12.6 composer_nodes
let cn_all = call_rpc('composer_nodes', { section_id: cc_main.section_id });
check(cn_all.ok === true && length(cn_all.nodes) == 3 &&
	cn_all.per_set_counts.ns_a_all == 3 && cn_all.per_set_counts.ns_a_hk == 1 &&
	cn_all.per_group_counts?.grp_proxy?.explicit == 1 && cn_all.per_group_counts?.grp_proxy?.nodes == 3 &&
	cn_all.per_group_counts?.grp_proxy?.total == 4,
	'composer_nodes extracts deduplicated nodes, per_set_counts, and per_group_counts from enabled node sets of specified composer');
let cn_one = call_rpc('composer_nodes', { section_id: cc_main.section_id, node_set_ids: 'ns_a_hk' });
check(cn_one.ok === true && length(cn_one.nodes) == 1 && cn_one.nodes[0].tag == '[A] HK-01',
	'composer_nodes filters nodes by node_set_ids');
let cn_multi_csv = call_rpc('composer_nodes', { section_id: cc_main.section_id, node_set_ids: 'ns_a_hk,ns_a_all' });
check(cn_multi_csv.ok === true && length(cn_multi_csv.nodes) == 3,
	'composer_nodes supports comma-separated multi node_set_ids with deduplication');
let cn_bad_type = call_rpc('composer_nodes', { section_id: cc_main.section_id, node_set_ids: [ 'ns_a_hk' ] });
check(cn_bad_type.ok === false && cn_bad_type.code == common.ERR_INVALID_ARG,
	'composer_nodes enforces ubus string wire type for node_set_ids');
let cn_draft_comp = {
	...comp_draft,
	node_sets: [
		comp_draft.node_sets[0],
		comp_draft.node_sets[1],
		{ ...comp_draft.node_sets[2], enabled: true }
	]
};
let cn_draft = call_rpc('composer_nodes', {
	node_set_ids: 'ns_b_off',
	composer: cn_draft_comp
});
check(cn_draft.ok === true && length(cn_draft.nodes) == 2 && cn_draft.nodes[0].tag == '[B] HK-01',
	'composer_nodes supports req.args.composer draft object for specific node_set_ids');

// 12.7 composer_preview (saved, draft with RFC 7396 null, and failing sing-box check still returning preview)
let cp_ok = call_rpc('composer_preview', { section_id: cc_main.section_id, validate: true });
check(cp_ok.ok === true && cp_ok.checked === true && cp_ok.check_ok === true && cp_ok.check_error === null &&
	!exists(cp_ok.composed?.dns || {}, 'disable_cache') &&
	type(cp_ok.composed_json) == 'string' && type(cp_ok.effective_json) == 'string' &&
	cp_ok.summary?.extracted_nodes == 3,
	'composer_preview transforms, applies RFC 7396 null patch, runs sing-box check, and returns summary');

let cp_bad_sb = call_rpc('composer_preview', {
	composer_json: sprintf('%.2J', bad_comp_draft),
	validate: true
});
check(cp_bad_sb.ok === true && cp_bad_sb.checked === true && cp_bad_sb.check_ok === false &&
	type(cp_bad_sb.check_error) == 'string' && length(cp_bad_sb.check_error) > 0 &&
	type(cp_bad_sb.composed) == 'object' && type(cp_bad_sb.effective) == 'object',
	'composer_preview returns ok=true with check_ok=false and check_error when sing-box check fails');

let cp_nocheck = call_rpc('composer_preview', { section_id: cc_main.section_id, validate: false });
check(cp_nocheck.ok === true && cp_nocheck.checked === false && cp_nocheck.check_ok === null &&
	cp_nocheck.check_error === null,
	'composer_preview with validate=false skips sing-box check');

// 12.8 profile_save, profile_delete (multi-composer ref check), and composer_delete (active protection)
let ps_enabled_bad = call_rpc('profile_save', {
	filename: 'source_a.json',
	content: '[{"type":"nonexistent_proto_xyz","tag":"bad-node"}]',
	validate: true
});
check(ps_enabled_bad.ok === false && ps_enabled_bad.code == common.ERR_VALIDATE_FAILED &&
	fs.readfile(profiles_dir + '/source_a.json') == sub_a_raw,
	'profile_save rejects enabled source of active composer failing sing-box check without overwriting');

let ps_enabled_src = call_rpc('profile_save', { filename: 'source_a.json', content: sub_a_raw, validate: true });
check(ps_enabled_src.ok === true && ps_enabled_src.checked === true && ps_enabled_src.reload_required === true,
	'profile_save runs sing-box check and flags reload_required=true for source enabled in active composer');

let pdel_conflict = call_rpc('profile_delete', { section_id: pm_src_a.section_id });
check(pdel_conflict.ok === false && pdel_conflict.code == common.ERR_CONFLICT &&
	index(pdel_conflict.error || '', 'Main Router Renamed') >= 0,
	'profile_delete rejects deleting source enabled in any composer and lists composer name');

let plist_refs = call_rpc('profile_list', {});
let src_a_item = filter(plist_refs.profiles || [], (p) => p.id == pm_src_a.section_id)[0];
check(src_a_item != null && length(src_a_item.used_by_composers || []) == 2,
	'profile_list reports all composers referencing source_a in used_by_composers');

let pdel_b = call_rpc('profile_delete', { section_id: pm_src_b.section_id });
check(pdel_b.ok === true && fs.stat(profiles_dir + '/source_b.json') == null,
	'profile_delete deletes unreferenced source cleanly');

let cdel_active = call_rpc('composer_delete', { section_id: cc_main.section_id });
check(cdel_active.ok === false && cdel_active.code == common.ERR_CONFLICT,
	'composer_delete rejects deleting active composer with E_CONFLICT');

let blank_comp_file = composers_dir + '/' + cc_blank.filename;
let cdel_ok = call_rpc('composer_delete', { section_id: cc_blank.section_id });
check(cdel_ok.ok === true && fs.stat(blank_comp_file) == null,
	'composer_delete atomically removes inactive composer UCI section and file');

// 13. Regression assertions: args schema parity, composer_save(validate=false) warnings, lockdown reload_required, lock cleanup
for (let m in [ 'composer_nodes', 'composer_preview', 'composer_save' ]) {
	check(exists(rpc[m].args, 'section_id') && type(rpc[m].args.section_id) == 'string' &&
		exists(rpc[m].args, 'composer') && type(rpc[m].args.composer) == 'object' &&
		exists(rpc[m].args, 'composer_json') && type(rpc[m].args.composer_json) == 'string',
		sprintf('%s args schema declares section_id, composer, and composer_json', m));
}

let warn_draft = {
	...comp_draft,
	node_sets: [
		comp_draft.node_sets[0],
		{ id: 'ns_missing', enabled: true, name: 'Missing Source', profile_id: 'missing_src', tag_prefix: '', include_regex: '', exclude_regex: '' }
	]
};
let cs_warn_nocheck = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	composer_json: sprintf('%.2J', warn_draft),
	validate: false,
	reload: false
});
check(cs_warn_nocheck.ok === true && cs_warn_nocheck.checked === false &&
	type(cs_warn_nocheck.warnings) == 'array' &&
	length(filter(cs_warn_nocheck.warnings, (w) => index(w.message, 'missing_src') >= 0)) == 1,
	'composer_save({ validate: false }) still returns Stage A warnings');

// Test profile_save reload_required in lockdown (active composer source & active standalone profile)
check(common.write_json_atomic(state_file, { state: 'lockdown' }, 0600), 'set state=lockdown for profile_save check');
let ps_lockdown_comp = call_rpc('profile_save', { filename: 'source_a.json', content: sub_a_raw, validate: true });
check(ps_lockdown_comp.ok === true && ps_lockdown_comp.reload_required === true,
	'profile_save flags reload_required=true for active composer source in lockdown');

set_active_profile('main_sub');
let ps_lockdown_prof = call_rpc('profile_save', { filename: 'main_sub.json', content: alt_raw, validate: true });
check(ps_lockdown_prof.ok === true && ps_lockdown_prof.reload_required === true,
	'profile_save flags reload_required=true for active standalone profile in lockdown');

// Verify worker failure releases in_flight_write and nimbus.lock cleanly
let saved_ucode_bin = rpc_cfg.ucode_bin;
rpc_cfg.ucode_bin = '/nonexistent/ucode_bin_xyz';
let cs_worker_fail = call_rpc('composer_save', {
	section_id: cc_main.section_id,
	composer_json: sprintf('%.2J', comp_draft),
	validate: false,
	reload: false
});
rpc_cfg.ucode_bin = saved_ucode_bin;
let probe_lock = common.acquire_lock(0, lock_file);
check(cs_worker_fail.ok === false && probe_lock != null,
	'failed composer_save worker releases in_flight_write and nimbus.lock cleanly');
if (probe_lock)
	common.release_lock(probe_lock);

let lc_after_fail = call_rpc('log_clear', {});
check(lc_after_fail.ok === true, 'subsequent write RPC succeeds without E_LOCKED after worker failure');

// Adversarial RPC hardening regressions: 0600 profile_save permissions, strict cron bounds, format-flip content validation
check((fs.stat(profiles_dir + '/main_sub.json').mode & 0777) == 0600,
	'profile_save writes profile JSON with 0600 permissions to protect secrets');
check(call_rpc('access_policy_save', {
	enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', auto_update: true, update_cron: '* * * * */0'
}).code == common.ERR_INVALID_ARG, 'access_policy_save rejects malformed */0 cron step');

let ls_unreferenced_ip = call_rpc('list_source_save', {
	name: 'Flip Test', type: 'local', format: 'ip', enabled: true, family: 'auto', filename: 'flip_test.txt'
});
check(ls_unreferenced_ip.ok === true, 'create flip_test.txt local IP source');
check(call_rpc('list_save', { filename: 'flip_test.txt', content: '1.0.1.0/24\n' }).ok === true, 'populate flip_test.txt with IP CIDR');
let ls_bad_flip = call_rpc('list_source_save', {
	section_id: ls_unreferenced_ip.section_id,
	name: 'Flip Test', type: 'local', format: 'domain', enabled: true, family: 'auto', filename: 'flip_test.txt'
});
check(ls_bad_flip.ok === false && ls_bad_flip.code == common.ERR_VALIDATE_FAILED,
	'list_source_save refuses to flip format=ip->domain when existing local file contains IP CIDRs');

// 14. Regression suite: rpc_worker.uc off-thread list parsing, access_cache.json hits, URL cache eviction & live counter preservation

// 14.1 Stopped state with uncached large list dispatches status_probe worker (populating access_cache.json),
//      and subsequent status / access_status calls hit access_cache.json synchronously without spawning a worker
let big_custom_lines = [];
for (let i = 1; i <= 250; i++)
	push(big_custom_lines, sprintf('45.%d.%d.0/24', int((i - 1) / 250, 10) + 1, ((i - 1) % 250) + 1));
let big_custom_txt = join('\n', big_custom_lines) + '\n';

let ls_big = call_rpc('list_source_save', {
	name: 'Big Custom List',
	type: 'local',
	format: 'ip',
	enabled: true,
	family: 'ipv4',
	filename: 'big_custom.txt'
});
check(ls_big.ok === true, 'create big_custom.txt list_source');
check(common.atomic_write(local_lists_dir + '/big_custom.txt', big_custom_txt, 0644), 'write 250-CIDR big_custom.txt');

let ar_big = call_rpc('access_rule_save', {
	name: 'Big Custom Rule',
	enabled: true,
	match_type: 'list',
	proto: 'all',
	list_id: ls_big.section_id,
	policy: 'bypass'
});
check(ar_big.ok === true, 'create access_rule referencing big_custom.txt');

let access_cache_file = run_dir + '/access_cache.json';
fs.unlink(access_cache_file);
check(fs.stat(access_cache_file) == null, 'evict access_cache.json before stopped status probe');
check(state_store.write({
	state: 'stopped',
	core: { bin_path: singbox_bin, version: '1.14.4' },
	warnings: [],
	last_error: null
}, state_file), 'seed stopped state without access summary');

let cold_replied_sync = false;
let cold_out = null;
let cold_ret = rpc.status.call({
	args: {},
	reply: (r) => {
		cold_out = r;
		uloop.end();
	}
});
if (type(cold_ret) == 'object' && exists(cold_ret, 'ok')) {
	cold_replied_sync = true;
	cold_out = cold_ret;
} else {
	let g_timer = uloop.timer(10000, () => uloop.end());
	uloop.run();
	g_timer.cancel();
}
let st_cache_file = fs.lstat(access_cache_file);
check(!cold_replied_sync && cold_out?.ok === true &&
	cold_out.state == 'stopped' && cold_out.access.v4_count >= 250 &&
	st_cache_file != null && (st_cache_file.mode & 0777) == 0600,
	'stopped status with uncached list dispatches async status_probe worker and persists 0600 access_cache.json');

// Prove subsequent status & access_status hit access_cache.json synchronously with zero worker spawns
let real_ucode_bin = rpc_cfg.ucode_bin;
rpc_cfg.ucode_bin = '/nonexistent/ucode_worker_must_not_spawn';
let t_hit0 = clock(true);
let warm_st = rpc.status.call({ args: {}, reply: () => {} });
let warm_astat = rpc.access_status.call({ args: {}, reply: () => {} });
let t_hit1 = clock(true);
rpc_cfg.ucode_bin = real_ucode_bin;

let hit_elapsed_ms = ((t_hit1[0] - t_hit0[0]) * 1000) + int((t_hit1[1] - t_hit0[1]) / 1000000);
let warm_big_src = filter(warm_astat?.sources || [], (s) => s.id == ls_big.section_id)[0];
check(type(warm_st) == 'object' && warm_st.ok === true && warm_st.access.v4_count == cold_out.access.v4_count &&
	type(warm_astat) == 'object' && warm_astat.ok === true && warm_big_src?.v4_count == 250 &&
	hit_elapsed_ms < 50,
	sprintf('subsequent status & access_status hit access_cache.json synchronously in %dms without spawning worker', hit_elapsed_ms));

// 14.2 list_source_save changing a remote source URL or format evicts stale cache/<id>.txt
let ls_evict = call_rpc('list_source_save', {
	name: 'Evict Feed',
	type: 'url',
	format: 'ip',
	enabled: true,
	family: 'auto',
	url: 'https://example.com/feed_v1.txt',
	via_proxy: false
});
check(ls_evict.ok === true, 'create remote list_source for cache eviction test');
let evict_cache_path = cache_lists_dir + '/' + ls_evict.section_id + '.txt';
check(common.atomic_write(evict_cache_path, '9.9.9.0/24\n', 0644) && fs.stat(evict_cache_path) != null,
	'seed cached remote list file');

let ls_evict_same = call_rpc('list_source_save', {
	section_id: ls_evict.section_id,
	name: 'Evict Feed Renamed',
	type: 'url',
	format: 'ip',
	enabled: true,
	family: 'auto',
	url: 'https://example.com/feed_v1.txt',
	via_proxy: true
});
check(ls_evict_same.ok === true && fs.stat(evict_cache_path) != null,
	'list_source_save preserves cache/<id>.txt when remote URL and format are unchanged');

let ls_evict_url = call_rpc('list_source_save', {
	section_id: ls_evict.section_id,
	name: 'Evict Feed Renamed',
	type: 'url',
	format: 'ip',
	enabled: true,
	family: 'auto',
	url: 'https://example.com/feed_v2.txt',
	via_proxy: true
});
check(ls_evict_url.ok === true && fs.stat(evict_cache_path) == null,
	'list_source_save changing remote source URL evicts stale cache/<id>.txt');

check(common.atomic_write(evict_cache_path, '9.9.9.0/24\n', 0644), 're-seed cached remote list file for format change');
let ls_evict_fmt = call_rpc('list_source_save', {
	section_id: ls_evict.section_id,
	name: 'Evict Feed Domains',
	type: 'url',
	format: 'domain',
	enabled: true,
	family: 'auto',
	url: 'https://example.com/feed_v2.txt',
	via_proxy: true
});
check(ls_evict_fmt.ok === true && fs.stat(evict_cache_path) == null,
	'list_source_save changing remote source format evicts stale cache/<id>.txt');
check(call_rpc('list_delete', { section_id: ls_evict.section_id }).ok === true, 'cleanup evict test list_source');

// 14.3 Unreferenced list_source_save & list_delete return hot_reloaded === false (table untouched),
//      while active rule edits & access_reorder(target="rule") return hot_reloaded === true and preserve live counters
let live_nft_bin = work_dir + '/mock-live-nft.sh';
let live_table_flag = work_dir + '/live_table_exists.flag';
let live_apply_log = work_dir + '/live_nft_apply.log';
let live_last_nft = work_dir + '/live_last_applied.nft';
fs.unlink(live_table_flag);
fs.unlink(live_apply_log);
fs.unlink(live_last_nft);

check(common.atomic_write(live_nft_bin, sprintf(
	'#!/bin/sh\n' +
	'if [ "$1" = "list" ] && [ "$2" = "table" ]; then\n' +
	'\tif [ -f "%s" ]; then exit 0; fi\n' +
	'\techo "Error: No such file or directory" >&2\n' +
	'\texit 1\n' +
	'fi\n' +
	'if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "counters" ]; then\n' +
	'\tif [ ! -f "%s" ]; then echo "Error: No such file or directory" >&2; exit 1; fi\n' +
	'\tprintf \'{"nftables":[{"counter":{"table":"nimbus","name":"tcp_proxied","packets":987,"bytes":654321}},{"counter":{"table":"nimbus","name":"udp_proxied","packets":54,"bytes":10800}},{"counter":{"table":"nimbus","name":"acl_blocked","packets":33,"bytes":3300}}]}\n\'\n' +
	'\texit 0\n' +
	'fi\n' +
	'if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "set" ]; then\n' +
	'\techo "Error: No such file or directory" >&2\n' +
	'\texit 1\n' +
	'fi\n' +
	'if [ "$1" = "-f" ] && [ -n "$2" ]; then\n' +
	'\tcp -f "$2" "%s"\n' +
	'\tprintf \'apply\\n\' >> "%s"\n' +
	'\t: > "%s"\n' +
	'\texit 0\n' +
	'fi\n' +
	'exit 0\n',
	live_table_flag, live_table_flag, live_last_nft, live_apply_log, live_table_flag
), 0755), 'write mock live nft binary');

check(state_store.write({
	state: 'running',
	effective: {
		outbound_mark: '0xff',
		redirect_port: 7891,
		tproxy_port: 7892,
		dns_mode: 'none'
	},
	access: {
		enabled: true,
		dnsmasq_nftset: true
	},
	warnings: [],
	last_error: null
}, state_file), 'seed running state for live nft hot_reloaded and counter preservation test');

rpc_cfg.nft_bin = live_nft_bin;
rpc_cfg.nft_dry_run = false;
rpc_cfg.skip_nft = false;

let ar_live_init = call_rpc('access_rule_save', {
	name: 'Live Port Rule',
	enabled: true,
	match_type: 'port',
	proto: 'tcp',
	ports: '8443',
	policy: 'bypass'
});
let apply_cnt_1 = length(filter(split(fs.readfile(live_apply_log) || '', '\n'), (l) => length(l) > 0));
check(ar_live_init.ok === true && ar_live_init.hot_reloaded === true && apply_cnt_1 == 1,
	'initial active access_rule_save applies table inet nimbus via rpc_worker.uc (hot_reloaded=true)');

let ls_unused_create = call_rpc('list_source_save', {
	name: 'Unused Source',
	type: 'local',
	format: 'ip',
	enabled: true,
	family: 'auto',
	filename: 'unused_live.txt'
});
let ls_unused_edit = call_rpc('list_source_save', {
	section_id: ls_unused_create.section_id,
	name: 'Unused Source Edited',
	type: 'local',
	format: 'ip',
	enabled: true,
	family: 'ipv4',
	filename: 'unused_live.txt'
});
let ldel_unused = call_rpc('list_delete', { section_id: ls_unused_create.section_id });
let apply_cnt_after_unused = length(filter(split(fs.readfile(live_apply_log) || '', '\n'), (l) => length(l) > 0));
check(ls_unused_create.ok === true && ls_unused_create.hot_reloaded === false &&
	ls_unused_edit.ok === true && ls_unused_edit.hot_reloaded === false &&
	ldel_unused.ok === true && ldel_unused.hot_reloaded === false &&
	apply_cnt_after_unused == 1,
	'unreferenced list_source_save and list_delete return hot_reloaded=false and leave table inet nimbus untouched');

let ar_live_edit = call_rpc('access_rule_save', {
	section_id: ar_live_init.section_id,
	name: 'Live Port Rule',
	enabled: true,
	match_type: 'port',
	proto: 'tcp',
	ports: '8443, 9443',
	policy: 'bypass'
});
let apply_cnt_after_edit = length(filter(split(fs.readfile(live_apply_log) || '', '\n'), (l) => length(l) > 0));
let applied_script_edit = fs.readfile(live_last_nft) || '';
check(ar_live_edit.ok === true && ar_live_edit.hot_reloaded === true &&
	apply_cnt_after_edit == 2 &&
	index(applied_script_edit, 'counter tcp_proxied { packets 987 bytes 0 }') >= 0 &&
	index(applied_script_edit, 'counter udp_proxied { packets 54 bytes 10800 }') >= 0 &&
	index(applied_script_edit, 'counter acl_blocked { packets 33 bytes 3300 }') >= 0,
	'active rule edit returns hot_reloaded=true and preserves live table inet nimbus counters');

// 14.4 access_reorder (target: 'rule') end-to-end via rpc_worker.uc
let cur_astat = call_rpc('access_status', {});
let cur_rule_ids = map(cur_astat.rules || [], (r) => r.id);
check(length(cur_rule_ids) >= 2, 'at least 2 access rules exist before end-to-end access_reorder');
let reversed_rule_ids = [];
for (let i = length(cur_rule_ids) - 1; i >= 0; i--)
	push(reversed_rule_ids, cur_rule_ids[i]);

let reord_e2e = call_rpc('access_reorder', {
	target: 'rule',
	section_ids: join(',', reversed_rule_ids)
});
let after_reord_astat = call_rpc('access_status', {});
let after_rule_ids = map(after_reord_astat.rules || [], (r) => r.id);
let applied_script_reord = fs.readfile(live_last_nft) || '';
check(reord_e2e.ok === true && reord_e2e.target == 'rule' && reord_e2e.hot_reloaded === true &&
	join(',', after_rule_ids) == join(',', reversed_rule_ids) &&
	index(applied_script_reord, 'counter tcp_proxied { packets 987 bytes 0 }') >= 0,
	'access_reorder(target=rule) executes end-to-end via rpc_worker.uc, updates order, and preserves counters');

// 15. Track 2 RPC hardening regressions: dnsmasq binary stat invalidation, >256KB upload list_save, status fallback, & core_install crash recovery

// 15.1 dnsmasq binary stat invalidates cached dnsmasq_nftset & reload_access_async never poisons dnsmasq_nftset from stale state.json
let mock_dnsmasq_bin = work_dir + '/mock-dnsmasq.sh';
check(common.atomic_write(mock_dnsmasq_bin,
	'#!/bin/sh\n' +
	'if [ "$1" = "--version" ]; then\n' +
	'\techo "Dnsmasq version 2.90"\n' +
	'\techo "Compile time options: IPv6 GNU-getopt no-DBus"\n' +
	'fi\n' +
	'exit 0\n',
	0755), 'create mock minimal dnsmasq without nftset');

rpc_cfg.dnsmasq_has_nftset = null;
rpc_cfg.dnsmasq_bin = mock_dnsmasq_bin;

let ar_dom_byp = call_rpc('access_rule_save', {
	name: 'Domain Bypass Capability Test',
	enabled: true,
	match_type: 'domain',
	proto: 'all',
	domains: 'nftset-probe.example.com',
	policy: 'bypass'
});
let st_no_nftset = call_rpc('status', {});
let astat_no_nftset = call_rpc('access_status', {});
check(ar_dom_byp.ok === true &&
	length(filter(ar_dom_byp.warnings || [], (w) => w.code == state_store.W_ACL_DNSMASQ_NO_NFTSET)) == 1 &&
	st_no_nftset.access.dnsmasq_nftset === false &&
	astat_no_nftset.capabilities.dnsmasq_nftset === false,
	'minimal dnsmasq binary is probed as nftset=false across reload_access_async, status, and access_status');

// Replace mock_dnsmasq_bin in-place (new inode via atomic_write) with dnsmasq-full supporting nftset while state.json still has dnsmasq_nftset: false
check(common.atomic_write(mock_dnsmasq_bin,
	'#!/bin/sh\n' +
	'if [ "$1" = "--version" ]; then\n' +
	'\techo "Dnsmasq version 2.90 (dnsmasq-full)"\n' +
	'\techo "Compile time options: IPv6 GNU-getopt no-DBus nftset"\n' +
	'fi\n' +
	'exit 0\n',
	0755), 'upgrade mock dnsmasq to dnsmasq-full with nftset');

let ap_after_upgrade = call_rpc('access_policy_save', {
	enabled: true,
	default_policy: 'proxy',
	lan_device_mode: 'default_proxy',
	auto_update: true,
	update_cron: '15 3 * * *'
});
let acl_conf_txt = fs.readfile(acl_conf_dir + '/' + common.DNSMASQ_ACL_FILENAME) || '';
let st_with_nftset = call_rpc('status', {});
let astat_with_nftset = call_rpc('access_status', {});
check(ap_after_upgrade.ok === true &&
	length(filter(ap_after_upgrade.warnings || [], (w) => w.code == state_store.W_ACL_DNSMASQ_NO_NFTSET)) == 0 &&
	index(acl_conf_txt, 'nftset=/nftset-probe.example.com/') >= 0 &&
	st_with_nftset.access.dnsmasq_nftset === true &&
	astat_with_nftset.capabilities.dnsmasq_nftset === true,
	'installing dnsmasq-full invalidates dnsmasq_sig immediately via fs.stat without stale state.json poisoning');

// Remove dnsmasq-full binary -> status & access_status immediately reflect dnsmasq_nftset=false
fs.unlink(mock_dnsmasq_bin);
let st_removed_dnsmasq = call_rpc('status', {});
let astat_removed_dnsmasq = call_rpc('access_status', {});
check(st_removed_dnsmasq.access.dnsmasq_nftset === false &&
	astat_removed_dnsmasq.capabilities.dnsmasq_nftset === false,
	'removing dnsmasq-full immediately invalidates cached dnsmasq_nftset to false');

check(call_rpc('access_rule_delete', { section_id: ar_dom_byp.section_id }).ok === true, 'cleanup ar_dom_byp');
rpc_cfg.dnsmasq_bin = null;
rpc_cfg.dnsmasq_has_nftset = true;

// 15.2 Async list_save(from_upload: true) handles >256KB uploaded list off-thread via rpc_worker.uc
let large_upload_lines = [];
for (let i = 0; i < 16000; i++) {
	let b2 = int(i / 256, 10) + 1;
	let b3 = i % 256;
	push(large_upload_lines, sprintf('49.%d.%d.1 # padding comment to exceed 256KB direct ubus limit', b2, b3));
}
let large_upload_txt = join('\n', large_upload_lines) + '\n';
check(length(large_upload_txt) > common.MAX_DIRECT_TEXT_BYTES, 'large upload list exceeds 256KB direct ubus limit');
check(common.atomic_write(upload_list_path, large_upload_txt, 0600), 'stage >256KB upload_list_path');

let ls_large_up = call_rpc('list_save', {
	filename: 'big_custom.txt',
	from_upload: true
});
check(ls_large_up.ok === true &&
	ls_large_up.v4_count == 16000 &&
	ls_large_up.hot_reloaded === true &&
	fs.stat(upload_list_path) == null,
	'async list_save(from_upload=true) parses >256KB list in rpc_worker, hot-reloads referenced IP set, and unlinks upload file');

// 15.3 status fallback when probe_res is null preserves UCI access.enabled=false & default_policy='bypass'
check(call_rpc('access_policy_save', {
	enabled: false,
	default_policy: 'bypass',
	lan_device_mode: 'default_bypass',
	auto_update: false,
	update_cron: '15 3 * * *'
}).ok === true, 'set access.enabled=false and default_policy=bypass');
fs.unlink(access_cache_file);
check(state_store.write({ state: 'stopped', warnings: [], last_error: null }, state_file),
	'seed stopped state without access summary');

let saved_ucode_for_fb = rpc_cfg.ucode_bin;
rpc_cfg.ucode_bin = '/nonexistent/ucode_status_fallback';
let st_fb = call_rpc('status', {});
rpc_cfg.ucode_bin = saved_ucode_for_fb;
check(st_fb.ok === true &&
	st_fb.access.enabled === false &&
	st_fb.access.default_policy == 'bypass' &&
	st_fb.access.lan_device_mode == 'default_bypass',
	'status fallback reads uci_cfg.access instead of fabricating enabled=true/default_policy=proxy when probe fails');

// Verify status reuses st.composer synchronously when running, and computes composer_summary in status_probe when stopped
set_active_profile(cc_main.section_id);
rpc_cfg.skip_nft = true;
check(state_store.write({
	state: 'running',
	active_profile: cc_main.section_id,
	core: { bin_path: singbox_bin, version: '1.14.4' },
	composer: {
		initialized: true,
		node_sets: 1,
		extracted_nodes: 99,
		groups: 1,
		manual_outbounds: 1,
		inbounds: 0,
		dns_servers: 1,
		route_rules: 0,
		rule_sets: 0
	},
	access: {
		enabled: false,
		default_policy: 'bypass',
		lan_device_mode: 'default_bypass',
		rule_count: 0,
		device_count: 0,
		source_count: 0,
		v4_count: 0,
		v6_count: 0,
		domain_count: 0,
		dnsmasq_nftset: true
	},
	warnings: [],
	last_error: null
}, state_file), 'seed running state with cached st.composer');

rpc_cfg.ucode_bin = '/nonexistent/ucode_must_not_run_for_cached_composer';
let st_cached_comp = rpc.status.call({ args: {}, reply: () => {} });
rpc_cfg.ucode_bin = saved_ucode_for_fb;
check(type(st_cached_comp) == 'object' && st_cached_comp.ok === true &&
	st_cached_comp.active_kind == 'composer' &&
	st_cached_comp.composer?.extracted_nodes == 99,
	'status reuses st.composer synchronously on rpcd without re-running compose() or spawning worker');

check(state_store.write({
	state: 'stopped',
	core: { bin_path: singbox_bin, version: '1.14.4' },
	warnings: [],
	last_error: null
}, state_file), 'seed stopped state without st.composer');
let st_stopped_comp = call_rpc('status', {});
check(st_stopped_comp.ok === true &&
	st_stopped_comp.state == 'stopped' &&
	st_stopped_comp.active_kind == 'composer' &&
	st_stopped_comp.composer?.initialized === true,
	'stopped status computes composer_summary off-thread via status_probe in rpc_worker.uc');

// 15.4 core_install worker crash recovery marks core_task.json failed & unlocks write RPCs immediately
let crash_worker_bin = work_dir + '/mock-crash-ucode.sh';
check(common.atomic_write(crash_worker_bin, '#!/bin/sh\nexit 137\n', 0755), 'create mock crashing worker binary');
check(common.atomic_write(upload_bin_path, 'mockpayload', 0600), 'stage upload_bin_path for crash test');

rpc_cfg.ucode_bin = crash_worker_bin;
let cinst_crash = call_rpc('core_install', { source: 'upload' });
check(cinst_crash.ok === true && cinst_crash.started === true, 'core_install starts crashing worker');

let crashed_task = null;
let crash_polls = 0;
function poll_crashed_task() {
	crash_polls++;
	let ts = call_rpc('core_task_status', {});
	if (ts.state == 'failed' || ts.state == 'done' || crash_polls >= 50) {
		crashed_task = ts;
		uloop.end();
		return;
	}
	uloop.timer(30, poll_crashed_task);
}
uloop.timer(30, poll_crashed_task);
uloop.run();
rpc_cfg.ucode_bin = saved_ucode_for_fb;
fs.unlink(upload_bin_path);

let raw_crashed_task = common.read_json(core_task_file);
check(crashed_task != null &&
	crashed_task.state == 'failed' &&
	index(crashed_task.error || '', 'core install worker exited with code 137') >= 0 &&
	raw_crashed_task?.code == common.ERR_INTERNAL,
	'crashed core_install worker transitions core_task.json to failed with E_INTERNAL and exit code');

let write_after_crash = call_rpc('log_clear', {});
check(write_after_crash.ok === true,
	'write RPCs are immediately unlocked after core_install worker crash without 120s lockout');

// 16. Core RPC contract: core_settings_save, core_switch({ bin_path }) pre-flight check, and core_remove
rpc_cfg.bin_path = null;
let rpc_dual_dir = work_dir + '/rpc_dual_bin';

let bad_dir_save = call_rpc('core_settings_save', {
	bin_dir: '../bad',
	repo: 'SagerNet/sing-box',
	mirror_prefix: '',
	download_via_proxy: false
});
check(bad_dir_save.ok === false && bad_dir_save.code == common.ERR_INVALID_ARG,
	'core_settings_save rejects non-absolute or traversal bin_dir');

let ok_dir_save = call_rpc('core_settings_save', {
	bin_dir: rpc_dual_dir,
	repo: 'SagerNet/sing-box',
	mirror_prefix: 'https://mirror.example.com',
	download_via_proxy: true
});
check(ok_dir_save.ok === true && fs.stat(rpc_dual_dir)?.type == 'directory',
	'core_settings_save creates bin_dir and commits settings');

let sw_missing = call_rpc('core_switch', { bin_path: rpc_dual_dir + '/sing-box-prerelease' });
check(sw_missing.ok === false && sw_missing.code == common.ERR_NOT_FOUND,
	'core_switch rejects switching to an uninstalled slot');

check(common.atomic_write(rpc_dual_dir + '/sing-box-stable',
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.14.4\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'write mock stable slot binary');
check(common.atomic_write(rpc_dual_dir + '/sing-box-prerelease',
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.15.0-alpha.12\\n"\n\texit 0\nfi\nif [ "$1" = "check" ]; then\n\tprintf "FATAL: unsupported field in 1.15\\n" >&2\n\texit 1\nfi\nexit 0\n',
	0755), 'write mock prerelease slot binary that fails check');

// Select stable slot first while stopped so core.active_bin points to sing-box-stable
let sw_init_st = call_rpc('core_switch', { bin_path: rpc_dual_dir + '/sing-box-stable' });
check(sw_init_st.ok === true && sw_init_st.managed === true && sw_init_st.channel == 'stable' &&
	common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin == (rpc_dual_dir + '/sing-box-stable'),
	'core_switch commits core.active_bin when switching to stable slot');

// When service is running, core_switch precheck catches check failure without switching UCI or triggering lockdown
check(state_store.write({
	state: 'running',
	core: { managed: true, channel: 'stable', bin_path: rpc_dual_dir + '/sing-box-stable', version: '1.14.4' }
}, state_file), 'seed running state for core_switch precheck test');

let sw_incompat = call_rpc('core_switch', { bin_path: rpc_dual_dir + '/sing-box-prerelease' });
check(sw_incompat.ok === false && sw_incompat.code == common.ERR_VALIDATE_FAILED &&
	common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin == (rpc_dual_dir + '/sing-box-stable'),
	'core_switch aborts with E_VALIDATE_FAILED when active config fails target sing-box check');

// Fix prerelease binary to pass check, then switch succeeds via real init reload
check(common.atomic_write(rpc_dual_dir + '/sing-box-prerelease',
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.15.0-alpha.12\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'write mock compatible prerelease slot binary');
rpc_cfg.skip_reload = false;
fs.unlink(lock_probe_flag);
let sw_ok = call_rpc('core_switch', { bin_path: rpc_dual_dir + '/sing-box-prerelease' });
check(sw_ok.ok === true && sw_ok.managed === true && sw_ok.channel == 'prerelease' &&
	sw_ok.release_type == 'prerelease' && sw_ok.version == '1.15.0-alpha.12' &&
	sw_ok.reloaded === true && trim(fs.readfile(lock_probe_flag) || '') == '0' &&
	common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin == (rpc_dual_dir + '/sing-box-prerelease'),
	'core_switch switches core.active_bin to prerelease, releases nimbus.lock, and reloads active service');

let cinst_bad_size = call_rpc('core_install', { channel: 'stable', source: 'github', asset_size: -5 });
check(cinst_bad_size.ok === false && cinst_bad_size.code == common.ERR_INVALID_ARG,
	'core_install rejects non-positive asset_size with E_INVALID_ARG');

let rm_active = call_rpc('core_remove', { channel: 'prerelease' });
check(rm_active.ok === false && rm_active.code == common.ERR_CONFLICT,
	'core_remove refuses to delete the currently active slot while service is running');

let rm_inactive = call_rpc('core_remove', { channel: 'stable' });
check(rm_inactive.ok === true && rm_inactive.cleared_active === false && fs.stat(rpc_dual_dir + '/sing-box-stable') == null,
	'core_remove deletes inactive slot binary with cleared_active=false');

// Stopped state.json but live sing-box.pid still blocks active core_remove with E_CONFLICT
check(state_store.write({
	state: 'stopped',
	core: {
		managed: true,
		channel: 'prerelease',
		release_type: 'prerelease',
		bin_path: rpc_dual_dir + '/sing-box-prerelease',
		version: '1.15.0-alpha.12'
	}
}, state_file), 'set state.json to stopped for active core_remove test');
check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed live pid for stopped-state core_remove guard');
let rm_active_live_pid = call_rpc('core_remove', { channel: 'prerelease' });
check(rm_active_live_pid.ok === false && rm_active_live_pid.code == common.ERR_CONFLICT,
	'core_remove refuses to delete active slot when state.json is stopped but sing-box.pid is alive');
fs.unlink(pid_file);

let rm_active_stopped = call_rpc('core_remove', { channel: 'prerelease' });
let st_after_rm = state_store.read(state_file);
check(rm_active_stopped.ok === true &&
	rm_active_stopped.cleared_active === true &&
	fs.stat(rpc_dual_dir + '/sing-box-prerelease') == null &&
	trim('' + (common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin || '')) == '' &&
	st_after_rm?.core?.bin_path == null,
	'core_remove deletes active managed slot when service is stopped and clears active_bin and state.json.core');

// Restore prerelease active_bin for subsequent bin_dir remap test
check(common.atomic_write(rpc_dual_dir + '/sing-box-prerelease',
	'#!/bin/sh\nif [ "$1" = "version" ]; then\n\tprintf "sing-box version 1.15.0-alpha.12\\n"\n\texit 0\nfi\nexit 0\n',
	0755), 'restore prerelease slot binary for remap test');
let cur_restore = uci.cursor(conf_dir, save_dir);
cur_restore.set('nimbus', 'core', 'active_bin', rpc_dual_dir + '/sing-box-prerelease');
cur_restore.commit('nimbus');
cur_restore.unload('nimbus');

// core_settings_save remaps managed active_bin when bin_dir changes, but leaves system active_bin untouched
let rpc_dual_dir2 = work_dir + '/rpc_dual_bin_2';
let remap_save = call_rpc('core_settings_save', {
	bin_dir: rpc_dual_dir2,
	repo: 'SagerNet/sing-box',
	mirror_prefix: '',
	download_via_proxy: false
});
check(remap_save.ok === true &&
	common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin == (rpc_dual_dir2 + '/sing-box-prerelease'),
	'core_settings_save remaps managed active_bin into new bin_dir');

let cur_sys = uci.cursor(conf_dir, save_dir);
cur_sys.set('nimbus', 'core', 'active_bin', '/usr/bin/sing-box');
cur_sys.commit('nimbus');
cur_sys.unload('nimbus');
let sys_keep_save = call_rpc('core_settings_save', {
	bin_dir: rpc_dual_dir,
	repo: 'SagerNet/sing-box',
	mirror_prefix: '',
	download_via_proxy: false
});
check(sys_keep_save.ok === true &&
	sys_keep_save.core_missing === false &&
	common.uci_get_all('nimbus', conf_dir, save_dir)?.core?.active_bin == '/usr/bin/sing-box',
	'core_settings_save preserves external/system active_bin untouched when bin_dir changes');

// 15. Verify composer_get upstream_dns summary and waiting state status/service_action contract
rpc_cfg.wan_dns_servers = [ '202.96.128.86' ];
let cg_up = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_up.ok === true && type(cg_up.upstream_dns) == 'object' &&
	cg_up.upstream_dns.server == '202.96.128.86' &&
	cg_up.upstream_dns.interface == 'wan' &&
	cg_up.upstream_dns.side_lan_risk === false,
	'composer_get returns upstream_dns summary with server, interface, and side_lan_risk');

check(state_store.write({
	state: 'waiting',
	fail_open: false,
	effective: {
		dns_mode: 'dnsmasq_singbox',
		local_dns_source: 'pending',
		local_dns_server: null,
		local_dns_interface: null
	},
	warnings: [ state_store.make_warning(state_store.W_UPSTREAM_DNS_PENDING, state_store.SCOPE_CONFIG, 'No upstream DNS detected from OpenWrt network interfaces yet') ],
	last_error: null
}, state_file), 'seed waiting state for status/service_action check');

let st_wait_rpc = call_rpc('status', {});
check(st_wait_rpc.ok === true && st_wait_rpc.state == 'waiting' &&
	st_wait_rpc.effective?.local_dns_source == 'pending' &&
	st_wait_rpc.effective?.local_dns_server == null &&
	st_wait_rpc.effective?.local_dns_interface == null,
	'status exposes waiting state and effective.local_dns_* fields');

check(common.atomic_write(init_script,
	'#!/bin/sh\nprintf \'{"state":"waiting","last_error":null,"warnings":[]}\\n\' > "' + state_file + '"\nexit 0\n',
	0755), 'write mock init script returning waiting state');
let sa_wait = call_rpc('service_action', { action: 'start' });
check(sa_wait.ok === true && sa_wait.state == 'waiting',
	'service_action(start) returns ok=true with state=waiting when upstream DNS is not ready');

check(state_store.write({
	state: 'waiting',
	fail_open: true,
	effective: { dns_mode: 'none', local_dns_source: 'pending', local_dns_server: null, local_dns_interface: null },
	access: { enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', rule_count: 0, device_count: 0, source_count: 0, v4_count: 0, v6_count: 0, domain_count: 0, dnsmasq_nftset: true },
	warnings: [],
	last_error: null
}, state_file), 'seed fail_open=true waiting state');
let saved_skip_nft = rpc_cfg.skip_nft;
let saved_mock_cnt = rpc_cfg.mock_counters;
rpc_cfg.skip_nft = false;
rpc_cfg.mock_counters = null;
let st_wait_fo_rpc = call_rpc('status', {});
rpc_cfg.skip_nft = saved_skip_nft;
rpc_cfg.mock_counters = saved_mock_cnt;
check(st_wait_fo_rpc.ok === true && st_wait_fo_rpc.state == 'waiting' &&
	st_wait_fo_rpc.counters?.lockdown_rejected_packets == 0,
	'status returns waiting with fail_open=true cleanly without requiring nft table');

check(common.atomic_write(init_script,
	'#!/bin/sh\nprintf \'{"state":"stopped","last_error":null,"warnings":[]}\\n\' > "' + state_file + '"\nexit 0\n',
	0755), 'write mock init script returning stopped state');
let sa_stop_wait = call_rpc('service_action', { action: 'stop' });
check(sa_stop_wait.ok === true && sa_stop_wait.state == 'stopped',
	'service_action(stop) cleanly transitions waiting -> stopped');

// 17. Test status.cache reporting and clear_cache RPC (stopped direct unlink & active restart dispatch)
let rpc_run_cache = run_dir + '/cache.db';
let rpc_persist_cache = work_dir + '/persist_cache.db';
rpc_cfg.runtime_cache_file = rpc_run_cache;
rpc_cfg.persist_cache_file = rpc_persist_cache;
check(common.atomic_write(rpc_run_cache, '1234567890', 0600), 'seed runtime cache.db for status/clear_cache');
check(common.atomic_write(rpc_persist_cache, '123456', 0600), 'seed persisted cache.db for status/clear_cache');
check(state_store.write({ state: 'stopped', last_error: null, warnings: [] }, state_file), 'seed stopped state for cache tests');
fs.unlink(pid_file);

let st_cache1 = call_rpc('status', {});
check(st_cache1.ok === true &&
	st_cache1.cache?.source == 'runtime' && st_cache1.cache?.size == 10,
	'status prefers runtime cache.db when present');

fs.unlink(rpc_run_cache);
let st_cache_persisted = call_rpc('status', {});
check(st_cache_persisted.ok === true &&
	st_cache_persisted.cache?.source == 'persisted' && st_cache_persisted.cache?.size == 6,
	'status falls back to persisted cache.db when runtime cache.db is absent');

check(common.atomic_write(rpc_run_cache, '1234567890', 0600), 're-seed runtime cache.db before stopped clear_cache');
let cc_stopped = call_rpc('clear_cache', {});
check(cc_stopped.ok === true && cc_stopped.restarted === false && cc_stopped.state == 'stopped' &&
	fs.stat(rpc_run_cache) == null && fs.stat(rpc_persist_cache) == null,
	'clear_cache directly unlinks both cache files without restarting when service is stopped');

let st_cache2 = call_rpc('status', {});
check(st_cache2.ok === true &&
	st_cache2.cache?.source == 'none' && st_cache2.cache?.size == 0,
	'status reports source=none and size=0 after clear_cache');

// Active state: clear_cache unlinks both files first, then releases nimbus.lock and invokes init_script restart asynchronously
check(common.atomic_write(rpc_run_cache, 'ACTIVE_CACHE_DATA', 0600), 're-seed runtime cache.db');
check(common.atomic_write(rpc_persist_cache, 'PERSIST_CACHE_DATA', 0600), 're-seed persisted cache.db');
check(state_store.write({ state: 'running', last_error: null, warnings: [] }, state_file), 'seed running state for active clear_cache');
let clear_cache_init_log = work_dir + '/clear_cache_init.log';
check(common.atomic_write(init_script, sprintf(
	'#!/bin/sh\n' +
	'printf "%%s\\n" "$1" > "%s"\n' +
	'printf \'{"state":"running","last_error":null,"warnings":[]}\\n\' > "%s"\n' +
	'exit 0\n',
	clear_cache_init_log, state_file
), 0755), 'write mock init script for clear_cache');

let cc_active = call_rpc('clear_cache', {});
check(cc_active.ok === true && cc_active.restarted === true && cc_active.state == 'running' &&
	trim(fs.readfile(clear_cache_init_log) || '') == 'restart' &&
	fs.stat(rpc_run_cache) == null && fs.stat(rpc_persist_cache) == null,
	'clear_cache unlinks both cache files and asynchronously invokes init.d/nimbus restart when service is active');

// Auto-detected topology & LAN/WAN interfaces in stopped state (both main and side)
check(state_store.write({ state: 'stopped', last_error: null, warnings: [] }, state_file), 'seed stopped state for auto-detect RPC check');
rpc_cfg.ubus_dump = {
	interface: [
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{
			interface: 'pppoe_ct',
			up: true,
			l3_device: 'pppoe-ct',
			'ipv4-address': [ { address: '203.0.113.20', mask: 32 } ],
			route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ]
		}
	]
};
let st_stopped_main = call_rpc('status', {});
check(st_stopped_main.ok === true &&
	st_stopped_main.state == 'stopped' &&
	st_stopped_main.topology == 'main' &&
	st_stopped_main.effective.lan_interfaces?.[0] == 'lan' &&
	st_stopped_main.effective.lan_ifaces?.[0] == 'br-lan' &&
	index(st_stopped_main.effective.wan_interfaces || [], 'pppoe_ct') >= 0,
	'status auto-detects main topology and custom WAN interface in stopped state');

rpc_cfg.ubus_dump = {
	interface: [
		{
			interface: 'lan',
			up: true,
			l3_device: 'br-lan',
			'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ],
			route: [ { target: '0.0.0.0', mask: 0, nexthop: '192.168.1.1', metric: 0 } ]
		},
		{ interface: 'wan', up: false }
	]
};
let st_stopped_side = call_rpc('status', {});
check(st_stopped_side.ok === true &&
	st_stopped_side.state == 'stopped' &&
	st_stopped_side.topology == 'side' &&
	st_stopped_side.effective.lan_interfaces?.[0] == 'lan' &&
	st_stopped_side.effective.lan_ifaces?.[0] == 'br-lan' &&
	length(st_stopped_side.effective.wan_interfaces || []) == 0,
	'status auto-detects side topology and empty wan_interfaces in stopped state');

// P1 #4 regression: composer_get respects proc_route_path for kernel-only side-router default route
let cg_proc_route = work_dir + '/proc_route_side_cg';
check(common.atomic_write(cg_proc_route,
	'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n' +
	'br-lan\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n',
	0644), 'write side /proc/net/route fixture for composer_get');
rpc_cfg.wan_dns_servers = null;
rpc_cfg.proc_route_path = cg_proc_route;
rpc_cfg.ubus_dump = {
	interface: [
		{
			interface: 'lan',
			up: true,
			l3_device: 'br-lan',
			'ipv4-address': [ { address: '192.168.1.2', mask: 24 } ],
			'dns-server': [ '192.168.1.1' ]
		}
	]
};
let cg_side_proc = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_side_proc.ok === true &&
	cg_side_proc.upstream_dns?.server == '192.168.1.1' &&
	cg_side_proc.upstream_dns?.interface == 'lan' &&
	cg_side_proc.upstream_dns?.side_lan_risk === true,
	'composer_get uses proc_route_path to detect side topology and flag side_lan_risk');
rpc_cfg.proc_route_path = null;
rpc_cfg.ubus_dump = null;

// composer_nodes with standalone_proxies (wildcard and selected) and composer_get fail-fast on corrupt file
let cn_standalone_draft = {
	...comp_draft,
	outbound_groups: [
		{
			id: 'grp_proxy',
			enabled: true,
			type: 'selector',
			tag: 'Proxy',
			outbounds: [ 'direct' ],
			standalone_proxies: [ '*' ],
			node_sets: [ '*' ],
			config: {}
		},
		{
			id: 'grp_sel',
			enabled: true,
			type: 'selector',
			tag: 'Selected',
			outbounds: [],
			standalone_proxies: [ 'out_vps', 'out_off' ],
			node_sets: [],
			config: {}
		}
	],
	outbounds: [
		{ id: 'out_direct', enabled: true, type: 'direct', tag: 'direct', config: {} },
		{ id: 'out_vps', enabled: true, type: 'shadowsocks', tag: 'VPS-1', config: { server: '198.51.100.30', server_port: 8388, method: 'aes-128-gcm', password: 'pw' } },
		{ id: 'out_vps2', enabled: true, type: 'shadowsocks', tag: 'VPS-2', config: { server: '198.51.100.32', server_port: 8388, method: 'aes-128-gcm', password: 'pw' } },
		{ id: 'out_off', enabled: false, type: 'shadowsocks', tag: 'VPS-Off', config: { server: '198.51.100.31', server_port: 8388, method: 'aes-128-gcm', password: 'pw' } }
	]
};
let cn_standalone = call_rpc('composer_nodes', { composer_json: sprintf('%.2J', cn_standalone_draft) });
check(cn_standalone.ok === true &&
	cn_standalone.per_group_counts?.grp_proxy?.explicit == 1 &&
	cn_standalone.per_group_counts?.grp_proxy?.nodes == 5 &&
	cn_standalone.per_group_counts?.grp_proxy?.total == 6 &&
	cn_standalone.per_group_counts?.grp_sel?.explicit == 0 &&
	cn_standalone.per_group_counts?.grp_sel?.nodes == 1 &&
	cn_standalone.per_group_counts?.grp_sel?.total == 1,
	'composer_nodes includes wildcard and selected standalone_proxies in per_group_counts');

let saved_main_backup = fs.readfile(main_comp_path);
check(common.atomic_write(main_comp_path, '{corrupt json', 0600), 'write corrupt composer JSON');
let cg_corrupt = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_corrupt.ok === false && cg_corrupt.code == common.ERR_VALIDATE_FAILED,
	'composer_get fails fast with E_VALIDATE_FAILED on corrupt existing file instead of returning empty composer');
check(common.atomic_write(main_comp_path, '{"schema_version":999}', 0600), 'write invalid schema composer JSON');
let cg_bad_schema = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_bad_schema.ok === false && cg_bad_schema.code == common.ERR_VALIDATE_FAILED,
	'composer_get fails fast with E_VALIDATE_FAILED on invalid schema file');
fs.unlink(main_comp_path);
let cg_missing_file = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_missing_file.ok === true && cg_missing_file.exists === false && cg_missing_file.mtime === null &&
	length(cg_missing_file.composer?.outbound_groups || []) == 1,
	'composer_get returns exists=false empty canvas when section exists but file is missing');
fs.symlink('/etc/hosts', main_comp_path);
let cg_symlink = call_rpc('composer_get', { section_id: cc_main.section_id });
check(cg_symlink.ok === false && cg_symlink.code == common.ERR_INVALID_ARG,
	'composer_get rejects non-regular symlink composer path');
fs.unlink(main_comp_path);
check(common.atomic_write(main_comp_path, saved_main_backup, 0600), 'restore valid composer JSON');

// Review regressions:
// (a) composer_list marks corrupt file invalid:true without failing whole RPC; composer_create(clone) returns E_VALIDATE_FAILED / E_INVALID_ARG
check(common.atomic_write(main_comp_path, '{corrupt json', 0600), 'write corrupt composer for list/clone/upload tests');
let cl_corrupt = call_rpc('composer_list', {});
let cl_main_item = null;
for (let item in (cl_corrupt.composers || [])) {
	if (item.id == cc_main.section_id)
		cl_main_item = item;
}
check(cl_corrupt.ok === true && cl_main_item?.invalid === true && length(cl_main_item?.error || '') > 0,
	'composer_list returns ok=true and marks corrupt composer invalid=true with error');
let clone_corrupt = call_rpc('composer_create', { name: 'Clone Bad', init_mode: 'clone', clone_from: cc_main.section_id });
check(clone_corrupt.ok === false && clone_corrupt.code == common.ERR_VALIDATE_FAILED,
	'composer_create(clone) returns E_VALIDATE_FAILED on corrupt source composer');
fs.unlink(main_comp_path);
fs.symlink('/etc/hosts', main_comp_path);
let clone_sym = call_rpc('composer_create', { name: 'Clone Sym', init_mode: 'clone', clone_from: cc_main.section_id });
check(clone_sym.ok === false && clone_sym.code == common.ERR_INVALID_ARG,
	'composer_create(clone) returns E_INVALID_ARG on symlink source composer');

// (b) profile_save(from_upload=true) cleans up upload file when active composer is invalid/symlink
let prev_active_for_rev = call_rpc('composer_list', {}).active_profile;
set_active_profile(cc_main.section_id);
check(common.atomic_write(upload_profile_path, '{"outbounds":[{"type":"direct","tag":"direct"}]}\n', 0600), 'seed upload file');
let ps_sym_fail = call_rpc('profile_save', { filename: 'rev_sym.json', from_upload: true, validate: false });
check(ps_sym_fail.ok === false && ps_sym_fail.code == common.ERR_INVALID_ARG &&
	fs.stat(upload_profile_path) == null,
	'profile_save(from_upload) fails fast and removes upload file when active composer is symlink');
fs.unlink(main_comp_path);
check(common.atomic_write(main_comp_path, saved_main_backup, 0600), 'restore valid main composer');
set_active_profile(prev_active_for_rev);

// (c) composer_create rejects orphan file on explicit filename, skips orphan on auto filename, and generates unique 32-hex API secret
let orphan_path = composers_dir + '/orphan_guard.json';
check(common.atomic_write(orphan_path, '{"keep":true}\n', 0600), 'seed orphan composer file');
let cc_orphan = call_rpc('composer_create', { name: 'Orphan', filename: 'orphan_guard.json', init_mode: 'blank' });
check(cc_orphan.ok === false && cc_orphan.code == common.ERR_CONFLICT &&
	fs.readfile(orphan_path) == '{"keep":true}\n',
	'composer_create refuses to overwrite orphan disk file');
let cc_auto_skip = call_rpc('composer_create', { name: 'orphan_guard', init_mode: 'blank' });
check(cc_auto_skip.ok === true && cc_auto_skip.filename != 'orphan_guard.json' &&
	fs.readfile(orphan_path) == '{"keep":true}\n',
	'composer_create auto-filename skips existing orphan file');
let cc_sec1 = call_rpc('composer_create', { name: 'Sec One', init_mode: 'standard' });
let cc_sec2 = call_rpc('composer_create', { name: 'Sec Two', init_mode: 'standard' });
let sec1 = call_rpc('composer_get', { section_id: cc_sec1.section_id })?.composer?.override?.services?.[0]?.secret;
let sec2 = call_rpc('composer_get', { section_id: cc_sec2.section_id })?.composer?.override?.services?.[0]?.secret;
check(cc_sec1.ok === true && cc_sec2.ok === true &&
	type(sec1) == 'string' && match(sec1, /^[0-9a-f]{32}$/) != null &&
	type(sec2) == 'string' && match(sec2, /^[0-9a-f]{32}$/) != null &&
	sec1 != sec2,
	'composer_create(standard) generates distinct 32-char hex API secrets');
call_rpc('composer_delete', { section_id: cc_auto_skip.section_id });
call_rpc('composer_delete', { section_id: cc_sec1.section_id });
call_rpc('composer_delete', { section_id: cc_sec2.section_id });
fs.unlink(orphan_path);

// (d) composer_save validates Stage A/B when bin_path is missing and validate=true
let saved_bin_path = rpc_cfg.bin_path;
let saved_bin_dir = rpc_cfg.bin_dir;
rpc_cfg.bin_path = work_dir + '/no-sing-box';
rpc_cfg.bin_dir = work_dir + '/no-bin-dir';
let cc_nocore = call_rpc('composer_create', { name: 'No Core', init_mode: 'blank' });
let nocore_bad = call_rpc('composer_get', { section_id: cc_nocore.section_id }).composer;
nocore_bad.outbound_groups[0].outbounds = [];
nocore_bad.outbound_groups[0].node_sets = [];
let cs_nocore_fail = call_rpc('composer_save', {
	section_id: cc_nocore.section_id,
	composer_json: sprintf('%.2J\n', nocore_bad),
	validate: true
});
check(cs_nocore_fail.ok === false && cs_nocore_fail.code == common.ERR_VALIDATE_FAILED,
	'composer_save(validate=true) still rejects Stage A/B errors when sing-box binary is absent');
let nocore_ok = call_rpc('composer_get', { section_id: cc_nocore.section_id }).composer;
nocore_ok.outbound_groups[0].remark = 'Saved without core';
let cs_nocore_ok = call_rpc('composer_save', {
	section_id: cc_nocore.section_id,
	composer_json: sprintf('%.2J\n', nocore_ok),
	validate: true
});
check(cs_nocore_ok.ok === true && cs_nocore_ok.checked === false,
	'composer_save(validate=true) saves valid composer with checked=false when sing-box binary is absent');
call_rpc('composer_delete', { section_id: cc_nocore.section_id });
rpc_cfg.bin_path = saved_bin_path;
rpc_cfg.bin_dir = saved_bin_dir;

// (e) profile_meta_save migrates disk file on rename, blocks dst collision, rejects symlink source
let ren_p = call_rpc('profile_meta_save', { name: 'Rename Me', type: 'local', filename: 'ren_old.json', as_config: true });
let ren_old_path = profiles_dir + '/ren_old.json';
let ren_new_path = profiles_dir + '/ren_new.json';
let ren_col_path = profiles_dir + '/ren_col.json';
check(ren_p.ok === true && common.atomic_write(ren_old_path, '{"outbounds":[]}\n', 0600), 'seed profile file for rename');
check(common.atomic_write(ren_col_path, '{"collision":true}\n', 0600), 'seed collision target file');
let ren_col = call_rpc('profile_meta_save', { section_id: ren_p.section_id, name: 'Rename Me', type: 'local', filename: 'ren_col.json', as_config: true });
check(ren_col.ok === false && ren_col.code == common.ERR_CONFLICT &&
	fs.stat(ren_old_path) != null && fs.readfile(ren_col_path) == '{"collision":true}\n',
	'profile_meta_save rejects rename onto existing disk file');
let ren_ok = call_rpc('profile_meta_save', { section_id: ren_p.section_id, name: 'Renamed', type: 'local', filename: 'ren_new.json', as_config: true });
check(ren_ok.ok === true && fs.stat(ren_old_path) == null && fs.readfile(ren_new_path) == '{"outbounds":[]}\n',
	'profile_meta_save atomically migrates file on filename rename');
fs.unlink(ren_new_path);
fs.symlink('/etc/hosts', ren_new_path);
let ren_sym = call_rpc('profile_meta_save', { section_id: ren_p.section_id, name: 'Renamed', type: 'local', filename: 'ren_sym.json', as_config: true });
check(ren_sym.ok === false && ren_sym.code == common.ERR_INVALID_ARG,
	'profile_meta_save rejects renaming symlink profile source');
fs.unlink(ren_new_path);
fs.unlink(ren_col_path);
call_rpc('profile_delete', { section_id: ren_p.section_id });

// (f) service_action('reload') maps EXIT_LOCKED (11) to E_LOCKED
let saved_init_script = rpc_cfg.init_script;
let locked_init = work_dir + '/mock_init_locked.sh';
common.atomic_write(locked_init, '#!/bin/sh\nexit 11\n', 0755);
rpc_cfg.init_script = locked_init;
let sa_locked = call_rpc('service_action', { action: 'reload' });
rpc_cfg.init_script = saved_init_script;
fs.unlink(locked_init);
check(sa_locked.ok === false && sa_locked.code == common.ERR_LOCKED,
	'service_action(reload) maps EXIT_LOCKED (11) to E_LOCKED');

// (g) profile_save rejects oversized (>10 MiB) uploaded file via sparse truncate (no 10 MiB RAM allocation)
let big_up_path = work_dir + '/big_upload.json';
let saved_up_prof = rpc_cfg.upload_profile_path;
let bfh = fs.open(big_up_path, 'w', 0600);
bfh.truncate(10 * 1024 * 1024 + 1);
bfh.close();
rpc_cfg.upload_profile_path = big_up_path;
let ps_big = call_rpc('profile_save', { filename: 'too_big.json', from_upload: true, validate: false });
rpc_cfg.upload_profile_path = saved_up_prof;
check(ps_big.ok === false && ps_big.code == common.ERR_INVALID_ARG && fs.stat(big_up_path) == null,
	'profile_save rejects oversized uploaded file (>10 MiB) and removes temp upload');

// (h) rpc_worker.uc ALLOWED_MODS entries must all load cleanly via loadstring
let worker_src = fs.readfile(repo_root + '/nimbus/files/usr/share/nimbus/rpc_worker.uc') || '';
let am_start = index(worker_src, 'const ALLOWED_MODS = {');
let am_tail = (am_start >= 0) ? substr(worker_src, am_start) : '';
let am_len = (am_start >= 0) ? index(am_tail, '};') : -1;
check(am_start >= 0 && am_len > 0, 'rpc_worker.uc declares ALLOWED_MODS');
let allowed_mods = [];
for (let line in split(substr(am_tail, 0, am_len), '\n')) {
	let mm = match(trim(line), /^([a-z0-9_]+)[ \t]*:[ \t]*true/);
	if (mm)
		push(allowed_mods, mm[1]);
}
check(length(allowed_mods) == 8, 'rpc_worker.uc ALLOWED_MODS lists all 8 lazy-loaded modules');
for (let mname in allowed_mods) {
	let mod_obj = loadstring(sprintf("import * as m from '%s'; return m;", mname))();
	check(type(mod_obj) == 'object', sprintf('rpc_worker ALLOWED_MODS module "%s" loads cleanly', mname));
}

// (i) Kernel core_install.lock governs concurrency even when core_task.json is >120s old;
// downloading allows non-core writes while installing blocks them, and releasing lock unlocks immediately.
let core_lock_rpc = run_dir + '/core_install.lock';
let rpc_cl_fh = common.acquire_lock(0, core_lock_rpc);
check(rpc_cl_fh != null, 'acquire core_install.lock for RPC lock semantics test');
common.write_json_atomic(core_task_file, {
	state: 'downloading',
	progress: 40,
	message: 'slow download',
	updated_at: time() - 300
}, 0600);
check(common.atomic_write(upload_bin_path, 'mockpayload', 0600), 'stage upload for stale-ts lock test');
let ci_held = call_rpc('core_install', { source: 'upload' });
let cs_held = call_rpc('core_switch', { bin_path: installed_target });
let lc_during_dl = call_rpc('log_clear', {});
check(ci_held.ok === false && ci_held.code == common.ERR_LOCKED &&
	cs_held.ok === false && cs_held.code == common.ERR_LOCKED &&
	lc_during_dl.ok === true,
	'held core_install.lock blocks core_install/core_switch past 120s while allowing non-core writes during downloading');
common.write_json_atomic(core_task_file, {
	state: 'installing',
	progress: 85,
	message: 'replacing binary',
	updated_at: time() - 300
}, 0600);
let lc_during_inst = call_rpc('log_clear', {});
check(lc_during_inst.ok === false && lc_during_inst.code == common.ERR_LOCKED,
	'held core_install.lock blocks non-core writes during installing state even past 120s');
common.release_lock(rpc_cl_fh);
let lc_after_rel = call_rpc('log_clear', {});
check(lc_after_rel.ok === true,
	'releasing core_install.lock immediately unlocks non-core writes');
fs.unlink(upload_bin_path);
common.write_json_atomic(core_task_file, { state: 'idle', progress: 0 }, 0600);

// (j) dnsmasq_cap.json is stored separately from access_cache.json
let cap_path = run_dir + '/dnsmasq_cap.json';
let acc_cache_path = run_dir + '/access_cache.json';
let mock_dm_bin = work_dir + '/mock-dnsmasq-cap.sh';
common.atomic_write(mock_dm_bin, '#!/bin/sh\nif [ "$1" = "--version" ]; then\n\techo "Dnsmasq version 2.91"\n\techo "Compile time options: IPv6 GNU-getopt nftset"\nfi\nexit 0\n', 0755);
call_rpc('access_status', {});
let acc_before_raw = fs.readfile(acc_cache_path);
let acc_before_obj = common.read_json(acc_cache_path);
fs.unlink(cap_path);
let saved_dm_override = rpc_cfg.dnsmasq_has_nftset;
let saved_dm_bin = rpc_cfg.dnsmasq_bin;
rpc_cfg.dnsmasq_has_nftset = null;
rpc_cfg.dnsmasq_bin = mock_dm_bin;
let st_cap = call_rpc('status', {});
rpc_cfg.dnsmasq_has_nftset = saved_dm_override;
rpc_cfg.dnsmasq_bin = saved_dm_bin;
let cap_data = common.read_json(cap_path);
let acc_after_raw = fs.readfile(acc_cache_path);
check(st_cap.ok === true &&
	cap_data?.dnsmasq_nftset === true &&
	type(cap_data?.dnsmasq_sig) == 'string' &&
	type(acc_before_obj) == 'object' &&
	!exists(acc_before_obj, 'dnsmasq_sig') &&
	!exists(acc_before_obj, 'dnsmasq_nftset') &&
	acc_after_raw == acc_before_raw,
	'dnsmasq capability cache is persisted to dnsmasq_cap.json without touching access_cache.json');

// (k) rpc_transport.run_async_manual timeout_ms kills hung process, cleans up, and replies once
let to_cleaned = false;
let to_done_called = false;
let to_reply = null;
let to_req = {
	reply: (obj) => {
		to_reply = obj;
		uloop.end();
	}
};
let to_ar = rtrans.run_async_manual(
	to_req,
	{ skip_ubus: true, log_file: log_file },
	'/bin/sleep',
	[ '5' ],
	() => { to_done_called = true; },
	() => { to_cleaned = true; },
	{ timeout_ms: 80, on_timeout: () => ({ ok: true, timed_out: true }) }
);
check(to_ar.started === true, 'run_async_manual starts sleeping child for timeout test');
uloop.run();
check(to_reply?.ok === true && to_reply?.timed_out === true && to_cleaned === true && to_done_called === false,
	'run_async_manual timeout_ms fires on_timeout reply, runs cleanup, and skips late on_done');

printf('test_rpc_contract.uc: %d assertions passed\n', passed);
