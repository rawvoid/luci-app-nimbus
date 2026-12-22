#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as common from 'common';
import * as state_store from 'state_store';
import * as nft from 'nft_manager';
import * as route from 'route_manager';
import * as am from 'access_manager';
import * as cb from 'config_builder';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let nimbus_lib = repo_root + '/nimbus/files/usr/share/nimbus';
let sup_script = nimbus_lib + '/supervisor.uc';
let nft_bin = getenv('NFT_BIN') || '/usr/sbin/nft';
let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/sup_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

let conf_dir = work_dir + '/etc_config';
let save_dir = work_dir + '/tmp_uci';
let run_dir = work_dir + '/run';
check(common.ensure_dir(conf_dir, 0755), 'create conf_dir');
check(common.ensure_dir(save_dir, 0755), 'create save_dir');
check(common.ensure_dir(run_dir, 0755), 'create run_dir');

function write_uci_nimbus(fail_open, dns_mode, proxy_local) {
	let text = sprintf(
		"config main 'global'\n" +
		"\toption enabled '1'\n" +
		"\toption proxy_mode 'tproxy_redirect'\n" +
		"\toption fail_open '%s'\n" +
		"\toption proxy_local '%s'\n" +
		"\toption gomemlimit 'auto'\n\n" +
		"config proxy 'proxy'\n" +
		"\toption redirect_port '7891'\n" +
		"\toption tproxy_port '7892'\n" +
		"\toption outbound_mark '0xff'\n" +
		"\toption proxy_mark '0x1'\n" +
		"\toption route_table '100'\n\n" +
		"config dns 'dns'\n" +
		"\toption mode '%s'\n" +
		"\toption singbox_dns_port '5353'\n\n" +
		"config access 'access'\n" +
		"\toption enabled '1'\n" +
		"\toption default_policy 'proxy'\n" +
		"\toption lan_device_mode 'default_proxy'\n" +
		"\toption auto_update '1'\n" +
		"\toption update_cron '30 3 * * *'\n\n" +
		"config list_source 'cn_ipv4'\n" +
		"\toption name 'China IPv4'\n" +
		"\toption type 'url'\n" +
		"\toption format 'ip'\n" +
		"\toption enabled '1'\n" +
		"\toption family 'ipv4'\n" +
		"\toption url 'https://example.com/cn_v4.txt'\n\n" +
		"config list_source 'custom_direct'\n" +
		"\toption name 'Custom Direct'\n" +
		"\toption type 'local'\n" +
		"\toption format 'ip'\n" +
		"\toption enabled '1'\n" +
		"\toption family 'auto'\n" +
		"\toption filename 'custom_direct.txt'\n\n" +
		"config access_rule 'rule_custom_direct'\n" +
		"\toption name 'Custom Direct'\n" +
		"\toption enabled '1'\n" +
		"\toption match_type 'list'\n" +
		"\toption proto 'all'\n" +
		"\toption list_id 'custom_direct'\n" +
		"\toption policy 'bypass'\n\n" +
		"config access_rule 'rule_cn_ipv4'\n" +
		"\toption name 'China IPv4'\n" +
		"\toption enabled '1'\n" +
		"\toption match_type 'list'\n" +
		"\toption proto 'all'\n" +
		"\toption list_id 'cn_ipv4'\n" +
		"\toption policy 'bypass'\n\n" +
		"config profile 'main_sub'\n" +
		"\toption name 'Main Sub'\n" +
		"\toption type 'subscription'\n" +
		"\toption filename 'main_sub.json'\n" +
		"\toption url 'https://example.com/sub.json'\n" +
		"\toption auto_update '1'\n" +
		"\toption update_interval_hours '24'\n",
		fail_open,
		proxy_local || '0',
		dns_mode
	);
	return common.atomic_write(conf_dir + '/nimbus', text, 0644);
}

let pid_file = run_dir + '/sing-box.pid';
let state_file = run_dir + '/state.json';
let lock_file = run_dir + '/nimbus.lock';
let rules_file = run_dir + '/rules.nft';
let cfg_file = run_dir + '/config.json';
let log_file = run_dir + '/nimbus.log';
let local_lists_dir = work_dir + '/lists/local';
let cache_lists_dir = work_dir + '/lists/cache';
let crontab_file = work_dir + '/crontab_root';
let default_group_file = work_dir + '/group_default';
check(common.ensure_dir(local_lists_dir, 0755), 'create local_lists_dir');
check(common.ensure_dir(cache_lists_dir, 0755), 'create cache_lists_dir');
check(common.atomic_write(default_group_file, 'root:x:0:\n', 0644), 'seed isolated default group file');
check(common.atomic_write(local_lists_dir + '/custom_direct.txt', '1.1.8.0/24\n2400:3200::/32\n', 0644), 'seed custom_direct.txt');
check(common.atomic_write(cache_lists_dir + '/cn_ipv4.txt', '1.0.1.0/24\n1.0.2.0/23\n', 0644), 'seed cn_ipv4.txt');

check(common.atomic_write(cfg_file, '{"outbounds":[{"type":"direct","tag":"direct"}]}\n', 0600), 'write dummy config.json');

// 1. Test SIGTERM graceful shutdown (no Fail Handler triggered) + 512KB->256KB log truncation timer
let mock_ok_bin = work_dir + '/mock-sing-box-ok.sh';
let env_dump_file = work_dir + '/child_env.txt';
check(common.atomic_write(mock_ok_bin, sprintf(
	'#!/bin/sh\n' +
	'printf "GOMEMLIMIT=%%s\\nGOGC=%%s\\nARGS=%%s\\n" "$GOMEMLIMIT" "$GOGC" "$*" > "%s"\n' +
	'trap "exit 0" TERM INT\n' +
	'while :; do sleep 1; done\n',
	env_dump_file
), 0755), 'write mock_ok_bin');

check(write_uci_nimbus('0', 'dnsmasq_singbox'), 'write uci fail_open=0');
check(state_store.write({ state: 'running', last_error: null, warnings: [] }, state_file), 'seed running state');

// Seed log file > 512KB (560KB) to test supervisor log hysteresis timer
let chunk_line = '2026-11-22 00:00:00 [info] supervisor log rotation test line 0123456789abcdef\n';
let big_buf = '';
while (length(big_buf) < 560000)
	big_buf = big_buf + chunk_line;
check(common.atomic_write(log_file, big_buf, 0644), 'seed >512KB log file');

uloop.init();
let sup_exit_code = null;
let sup_env = {
	PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
	NIMBUS_UCI_CONFDIR: conf_dir,
	NIMBUS_UCI_SAVEDIR: save_dir,
	NIMBUS_BIN_PATH: mock_ok_bin,
	NIMBUS_CONFIG_FILE: cfg_file,
	NIMBUS_WORK_DIR: run_dir,
	NIMBUS_PID_FILE: pid_file,
	NIMBUS_STATE_FILE: state_file,
	NIMBUS_LOCK_FILE: lock_file,
	NIMBUS_RULES_FILE: rules_file,
	NIMBUS_LOG_FILE: log_file,
	NIMBUS_LOCAL_LISTS_DIR: local_lists_dir,
	NIMBUS_CACHE_LISTS_DIR: cache_lists_dir,
	NIMBUS_CRONTAB_FILE: crontab_file,
	NIMBUS_GROUP_FILE: default_group_file,
	NIMBUS_DNS_BACKUP_FILE: work_dir + '/dns_backup.json',
	NIMBUS_LOG_TIMER_MS: '40',
	NIMBUS_KILL_GRACE_MS: '1000',
	NIMBUS_SKIP_ROUTES: '1'
};

let sup_proc = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	sup_env,
	(code) => {
		sup_exit_code = code;
		uloop.end();
	}
);

let observed_child_pid = null;
let poll_timer = null;
let polls = 0;

function check_pid_and_stop() {
	polls++;
	let raw_pid = fs.readfile(pid_file);
	let st_log = fs.stat(log_file);
	if (type(raw_pid) == 'string' && match(trim(raw_pid), /^[0-9]+$/) &&
		st_log && st_log.size <= common.LOG_KEEP_BYTES) {
		observed_child_pid = trim(raw_pid);
		system([ '/bin/kill', '-TERM', '' + sup_proc.pid() ]);
		return;
	}
	if (polls > 50) {
		system([ '/bin/kill', '-KILL', '' + sup_proc.pid() ]);
		uloop.end();
		return;
	}
	poll_timer = uloop.timer(40, check_pid_and_stop);
}
poll_timer = uloop.timer(40, check_pid_and_stop);
uloop.run();

check(observed_child_pid != null, 'supervisor wrote real child PID to sing-box.pid');
check(sup_exit_code == 0, 'supervisor exited cleanly with code 0 on SIGTERM');
check(fs.stat(pid_file) == null, 'supervisor cleaned up sing-box.pid on SIGTERM');
let st_after_sigterm = state_store.read(state_file);
check(st_after_sigterm.state == 'running' && st_after_sigterm.last_error == null,
	'SIGTERM shutdown did NOT trigger Fail Handler');
let st_log_after = fs.stat(log_file);
check(st_log_after != null && st_log_after.size <= common.LOG_KEEP_BYTES && st_log_after.size > 200000,
	'supervisor timer truncated >512KB log file in-place to <=256KB');
let env_dump = fs.readfile(env_dump_file) || '';
check(index(env_dump, 'GOGC=50') >= 0 && match(env_dump, /GOMEMLIMIT=[0-9]+MiB/) != null &&
	index(env_dump, 'ARGS=run -c ' + cfg_file + ' -D ' + run_dir) >= 0,
	'supervisor passed GOMEMLIMIT, GOGC=50, and run -c ... -D ... arguments');

// 2. Test crash retry exhaustion (3 retries within 60s -> 4 total runs) with fail_open='0' -> in-place lockdown
let crash_count_file = work_dir + '/crash_count.txt';
let mock_crash_bin = work_dir + '/mock-sing-box-crash.sh';
check(common.atomic_write(crash_count_file, '0\n', 0644), 'init crash_count_file');
check(common.atomic_write(mock_crash_bin, sprintf(
	'#!/bin/sh\n' +
	'c=$(cat "%s" 2>/dev/null || echo 0)\n' +
	'c=$((c + 1))\n' +
	'printf "%%s\\n" "$c" > "%s"\n' +
	'exit 42\n',
	crash_count_file, crash_count_file
), 0755), 'write mock_crash_bin');

// Seed running state + existing running rules.nft to verify crash exhaustion preserves them in-place
check(common.atomic_write(rules_file, '# live tproxy_redirect table sentinel\n', 0600), 'seed live running rules.nft sentinel');
check(state_store.write({
	state: 'running',
	static_guard: false,
	topology: 'main',
	access: { enabled: true, default_policy: 'proxy', lan_device_mode: 'default_proxy', v4_count: 3, v6_count: 1 },
	last_error: null,
	warnings: []
}, state_file), 'seed running state with access summary');

let crash_env_0 = {
	...sup_env,
	NIMBUS_BIN_PATH: mock_crash_bin,
	NIMBUS_MAX_RETRIES: '3',
	NIMBUS_RETRY_WINDOW_SEC: '60',
	NIMBUS_RETRY_BACKOFF_MS: '20',
	NIMBUS_NFT_CHECK_ONLY: '1'
};

let rc_crash_0 = null;
let p_crash_0 = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	crash_env_0,
	(code) => {
		rc_crash_0 = code;
		uloop.end();
	}
);
check(p_crash_0 != null, 'spawn supervisor for fail_open=0 crash test');
uloop.run();

check(rc_crash_0 == 0, 'supervisor exited after exhausting retries without respawning forever');
check(trim(fs.readfile(crash_count_file) || '') == '4',
	'supervisor ran initial spawn + 3 retries = 4 total attempts within 60s window');
check(fs.stat(pid_file) == null, 'sing-box.pid cleaned up after crash exhaustion');
let st_lockdown = state_store.read(state_file);
check(st_lockdown.state == 'lockdown' &&
	st_lockdown.static_guard === false &&
	type(st_lockdown.last_error) == 'string' && index(st_lockdown.last_error, '3 retries exhausted') >= 0,
	'fail_open=0 runtime crash exhaustion switches state.json to in-place lockdown (static_guard=false) with last_error');
check(type(st_lockdown.warnings) == 'array' && length(st_lockdown.warnings) >= 1 &&
	index(st_lockdown.warnings[0]?.message || '', 'dns.mode="dnsmasq_singbox"') >= 0 &&
	st_lockdown.warnings[0]?.code == state_store.W_LOCKDOWN_DNS &&
	length(filter(st_lockdown.warnings, (w) => w.code == state_store.W_LOCKDOWN_PROXY_LOCAL)) == 0 &&
	st_lockdown.effective?.dns_mode == 'dnsmasq_singbox' &&
	st_lockdown.effective?.proxy_local === false,
	'fail_open=0 in-place lockdown freezes effective dns_mode/proxy_local and records DNS warning without proxy_local warning');
check(fs.readfile(rules_file) == '# live tproxy_redirect table sentinel\n',
	'fail_open=0 runtime crash exhaustion preserves existing tproxy_redirect rules.nft in-place without rewriting');
check(st_lockdown.access?.v4_count == 3 && st_lockdown.access?.v6_count == 1,
	'fail_open=0 in-place lockdown preserves active access counts in state.json');

// 3. Test crash retry exhaustion with fail_open='1' -> state: "stopped" & delete table
check(write_uci_nimbus('1', 'none'), 'write uci fail_open=1');
check(common.atomic_write(crash_count_file, '0\n', 0644), 'reset crash_count_file');
check(state_store.write({ state: 'running', last_error: null, warnings: [] }, state_file), 're-seed running state');

let rc_crash_1 = null;
let p_crash_1 = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	crash_env_0,
	(code) => {
		rc_crash_1 = code;
		uloop.end();
	}
);
check(p_crash_1 != null, 'spawn supervisor for fail_open=1 crash test');
uloop.run();

let st_err = state_store.read(state_file);
check(st_err.state == 'stopped' && st_err.static_guard === false &&
	type(st_err.last_error) == 'string' && index(st_err.last_error, '3 retries exhausted') >= 0,
	'fail_open=1 switches state.json to stopped (static_guard=false) with last_error');

// 4. Test --prepare-start, smart --prepare-reload (SHA256 comparison), --hotplug, and --stop
let singbox_bin = getenv('SINGBOX_BIN') || '/usr/local/bin/sing-box';
let fixture_profile = repo_root + '/tests/fixtures/v114_modern.json';
check(write_uci_nimbus('0', 'none'), 'reset uci for prepare-start/reload tests');

let prep_env = {
	...sup_env,
	NIMBUS_BIN_PATH: singbox_bin,
	NIMBUS_PROFILE_PATH: fixture_profile,
	NIMBUS_CHECK_DIR: work_dir + '/check-dir',
	NIMBUS_NFT_CHECK_ONLY: '1'
};

function run_sup_cmd(arg, extra_env) {
	let code_out = null;
	uloop.process(
		'/usr/bin/ucode',
		[ '-S', '-L', nimbus_lib, sup_script, arg ],
		{ ...prep_env, ...(extra_env || {}) },
		(c) => {
			code_out = c;
			uloop.end();
		}
	);
	uloop.run();
	return code_out;
}

// Seed list_meta and sub_meta before --prepare-start to verify preservation across start/reload/stop
check(state_store.write({
	state: 'stopped',
	list_meta: { cn_ipv4: { status: 'updated', v4_count: 2 } },
	sub_meta: { main_sub: { status: 'updated', size_bytes: 512 } },
	warnings: [],
	last_error: null
}, state_file), 'seed state.json with list_meta and sub_meta');

check(run_sup_cmd('--prepare-start') == 0, '--prepare-start succeeds with real sing-box check and nft -c -f');
let st_running = state_store.read(state_file);
check(st_running.state == 'running' && type(st_running.config_hash) == 'string' &&
	length(st_running.config_hash) == 64,
	'--prepare-start writes state=running and 64-char SHA256 config_hash');
check(st_running.access?.enabled === true &&
	st_running.access?.v4_count == 3 &&
	st_running.access?.v6_count == 1,
	'--prepare-start populates active access counts in state.json');
check(st_running.list_meta?.cn_ipv4?.v4_count == 2 &&
	st_running.sub_meta?.main_sub?.size_bytes == 512,
	'--prepare-start preserves existing list_meta and sub_meta in state.json');
let running_nft = fs.readfile(rules_file) || '';
check(index(running_nft, '1.0.1.0/24') >= 0 &&
	index(running_nft, '1.1.8.0/24') >= 0 &&
	index(running_nft, '2400:3200::/32') >= 0,
	'--prepare-start passes active source_entries into nft.apply_rules');
let cron_after_prep = fs.readfile(crontab_file) || '';
check(index(cron_after_prep, '# nimbus-list-sync') >= 0 &&
	index(cron_after_prep, '# nimbus-profile') >= 0,
	'--prepare-start syncs list-sync and profile cron jobs');

// Seed live PID (current test process PID is alive in /proc)
let self_pid = fs.readlink('/proc/self') || '1';
check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed alive PID for smart reload check');
check(run_sup_cmd('--prepare-reload') == 10,
	'--prepare-reload returns exit code 10 (skip sing-box restart) when config.json SHA256 is unchanged');

// Change profile to user_custom_inbounds.json so config.json SHA256 changes -> must return 0 (full reload)
check(run_sup_cmd('--prepare-reload', {
	NIMBUS_PROFILE_PATH: repo_root + '/tests/fixtures/user_custom_inbounds.json'
}) == 0, '--prepare-reload returns exit code 0 (restart required) when config.json SHA256 changes');

// Hotplug refresh in running state
check(run_sup_cmd('--hotplug') == 0, '--hotplug refreshes dynamic interface sets when running');

// Clean stop
check(run_sup_cmd('--stop') == 0, '--stop tears down dataplane cleanly');
let st_stopped = state_store.read(state_file);
check(st_stopped.state == 'stopped' && st_stopped.last_error == null && fs.stat(pid_file) == null &&
	st_stopped.list_meta?.cn_ipv4?.v4_count == 2 &&
	st_stopped.sub_meta?.main_sub?.size_bytes == 512 &&
	st_stopped.access?.v4_count == 3,
	'--stop transitions state.json to stopped, cleans sing-box.pid, and preserves list_meta/sub_meta/access');

// 5. Regression test: core binary upgrade triggers restart (exit 0) even with identical config.json SHA256
let core_stamp_file = run_dir + '/core.stamp';
let test_core_bin = work_dir + '/sing-box-wrapper';
let make_wrapper = (tag) => sprintf('#!/bin/sh\n# %s\nexec "%s" "$@"\n', tag, singbox_bin);
check(common.atomic_write(test_core_bin, make_wrapper('v1'), 0755), 'write wrapper binary v1');

check(run_sup_cmd('--prepare-start', {
	NIMBUS_BIN_PATH: test_core_bin,
	NIMBUS_CORE_STAMP_FILE: core_stamp_file
}) == 0, '--prepare-start succeeds with wrapper binary v1');

let st_core_v1 = state_store.read(state_file);
let sha_v1 = common.sha256_file(test_core_bin);
let stamp_st = fs.stat(core_stamp_file);
let stamp_v1 = trim(fs.readfile(core_stamp_file) || '');
check(st_core_v1.core?.bin_path == test_core_bin &&
	st_core_v1.core?.bin_sha256 == sha_v1 &&
	stamp_st != null && (stamp_st.mode & 0777) == 0600 &&
	length(stamp_v1) > 0,
	'--prepare-start stores core.bin_sha256 in state.json and writes core.stamp with mode 0600');

check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed alive PID for core unchanged check');
check(run_sup_cmd('--prepare-reload', {
	NIMBUS_BIN_PATH: test_core_bin,
	NIMBUS_CORE_STAMP_FILE: core_stamp_file
}) == 10, '--prepare-reload returns 10 when both config.json and core binary are unchanged');

// Replace binary in-place (different SHA256, identical config.json) -> MUST exit 0 (NOT 10)
check(common.atomic_write(test_core_bin, make_wrapper('v2-upgraded'), 0755), 'replace wrapper binary with v2');
let sha_v2 = common.sha256_file(test_core_bin);
check(sha_v2 != sha_v1, 'wrapper v2 has different SHA256');
check(run_sup_cmd('--prepare-reload', {
	NIMBUS_BIN_PATH: test_core_bin,
	NIMBUS_CORE_STAMP_FILE: core_stamp_file
}) == 0, '--prepare-reload returns exit 0 (restart required) when sing-box binary changes even with identical config.json');

let st_core_v2 = state_store.read(state_file);
let stamp_v2 = trim(fs.readfile(core_stamp_file) || '');
check(st_core_v2.core?.bin_sha256 == sha_v2 && stamp_v2 != stamp_v1,
	'--prepare-reload updates state.core.bin_sha256 and core.stamp after binary replacement');

// Legacy state.json missing bin_sha256 must be handled cleanly without crashing
let legacy_st = {
	...st_core_v2,
	core: {
		bin_path: test_core_bin,
		version: st_core_v2.core?.version
	}
};
check(state_store.write(legacy_st, state_file), 'seed legacy state missing core.bin_sha256');
check(run_sup_cmd('--prepare-reload', {
	NIMBUS_BIN_PATH: test_core_bin,
	NIMBUS_CORE_STAMP_FILE: core_stamp_file
}) == 10, '--prepare-reload handles missing core.bin_sha256 cleanly and skips restart when path/version match');
check(state_store.read(state_file)?.core?.bin_sha256 == sha_v2,
	'--prepare-reload backfills core.bin_sha256 on legacy state');

// 6. Verify init.d/nimbus procd config.json tracking, NIMBUS_CORE_STAMP env, + NIMBUS_PREPARED guard and Makefile 0755 hotplug install
let init_script = fs.readfile(repo_root + '/nimbus/files/etc/init.d/nimbus') || '';
check(index(init_script, 'procd_set_param file /var/run/nimbus/config.json') >= 0,
	'init.d/nimbus registers /var/run/nimbus/config.json with procd_set_param file');
check(index(init_script, 'core_stamp=$(cat /var/run/nimbus/core.stamp 2>/dev/null || true)') >= 0 &&
	index(init_script, 'NIMBUS_CORE_STAMP="$core_stamp"') >= 0 &&
	index(init_script, 'compute_gomemlimit') < 0,
	'init.d/nimbus delegates gomemlimit to supervisor.uc and exports NIMBUS_CORE_STAMP in procd_set_param env');
check(index(init_script, 'if [ "${NIMBUS_PREPARED:-0}" != "1" ]; then') >= 0 &&
	index(init_script, 'NIMBUS_PREPARED=1') >= 0,
	'init.d/nimbus guards --prepare-start with NIMBUS_PREPARED when triggered from reload_service');
let makefile_text = fs.readfile(repo_root + '/nimbus/Makefile') || '';
check(index(makefile_text, '$(INSTALL_BIN) ./files/etc/hotplug.d/iface/90-nimbus $(1)/etc/hotplug.d/iface/90-nimbus') >= 0,
	'nimbus/Makefile installs 90-nimbus with $(INSTALL_BIN) (0755)');
check(index(makefile_text, 'USERID:=nimbus:nimbus') >= 0 &&
	index(makefile_text, 'group_exists nimbus || group_add_next nimbus') >= 0,
	'nimbus/Makefile declares USERID:=nimbus:nimbus and apk-safe postinst group fallback');
check(index(init_script, 'procd_set_param group "nimbus"') >= 0,
	'init.d/nimbus sets procd group "nimbus" while keeping UID=0');
let uci_defaults_text = fs.readfile(repo_root + '/nimbus/files/etc/uci-defaults/99-nimbus') || '';
check(index(uci_defaults_text, 'group_exists nimbus || group_add_next nimbus') >= 0,
	'uci-defaults/99-nimbus ensures nimbus group exists');

// 7. P0 regression test: Fail Handler engages static guard when no running table exists, and marks stopped + CRITICAL if nft is completely broken
check(write_uci_nimbus('0', 'none'), 'reset uci fail_open=0 for static guard fallback test');
check(state_store.write({ state: 'stopped', static_guard: false, last_error: null, warnings: [] }, state_file),
	'seed stopped state before static guard fallback test');
check(run_sup_cmd('--fail-handler', { NIMBUS_NFT_CHECK_ONLY: '1' }) == 0, '--fail-handler engages static guard from stopped state');
let st_sg = state_store.read(state_file);
let sg_rules = fs.readfile(rules_file) || '';
check(st_sg.state == 'lockdown' &&
	st_sg.static_guard === true &&
	index(sg_rules, 'chain input_guard_dns {') >= 0 &&
	index(sg_rules, 'chain forward_guard {') >= 0,
	'Fail Handler loads static guard (input_guard_dns + forward_guard) with static_guard=true when no running table exists');

let mock_nft_dead = work_dir + '/mock-nft-dead.sh';
check(common.atomic_write(mock_nft_dead, '#!/bin/sh\necho "nft totally broken" >&2\nexit 1\n', 0755), 'write mock_nft_dead');
check(state_store.write({ state: 'stopped', static_guard: false, last_error: null, warnings: [] }, state_file),
	're-seed stopped state for dead nft test');
check(run_sup_cmd('--fail-handler', { NFT_BIN: mock_nft_dead, NIMBUS_NFT_CHECK_ONLY: '0' }) == 0, '--fail-handler runs with dead nft');
let st_dead = state_store.read(state_file);
check(st_dead.state == 'stopped' && st_dead.static_guard === false &&
	index(st_dead.last_error || '', 'CRITICAL') >= 0,
	'Fail Handler refuses to claim state=lockdown when static guard nft load fails');

// 8. P1/P2 regression tests: live --hotplug self-heal, same-second list_sets.nft unlink, and static_guard hotplug stability
check(write_uci_nimbus('0', 'none'), 'reset uci for live hotplug self-heal test');
let list_sets_file = run_dir + '/list_sets.nft';
let wan_sets_file = run_dir + '/wan_sets.nft';
let live_hotplug_env = {
	NIMBUS_NFT_CHECK_ONLY: '0',
	NIMBUS_LIST_SETS_FILE: list_sets_file,
	NIMBUS_WAN_SETS_FILE: wan_sets_file
};
check(run_sup_cmd('--prepare-start', live_hotplug_env) == 0, 'live --prepare-start loads table inet nimbus');
check(state_store.read(state_file)?.static_guard === false,
	'--prepare-start clears static_guard flag in state.json');
check(common.atomic_write(list_sets_file,
	'flush set inet nimbus src_cn_ipv4_v4\nadd element inet nimbus src_cn_ipv4_v4 { 9.9.9.0/24 }\n', 0600),
	'seed newer list_sets.nft');
check(system([ '/usr/sbin/nft', '-f', list_sets_file ]) == 0, 'apply list_sets.nft to live table');
check(system([ '/usr/sbin/nft', 'delete', 'table', 'inet', 'nimbus' ]) == 0,
	'externally delete table inet nimbus to simulate external flush');
check(system([ '/bin/sh', '-c', '/usr/sbin/nft list table inet nimbus >/dev/null 2>&1' ]) != 0,
	'confirm table inet nimbus is absent before hotplug');
check(run_sup_cmd('--hotplug', live_hotplug_env) == 0, 'live --hotplug self-heals missing table inet nimbus');
let healed_v4_out = work_dir + '/healed_src_cn_v4.json';
check(system([ '/bin/sh', '-c', '/usr/sbin/nft -j list set inet nimbus src_cn_ipv4_v4 > "' + healed_v4_out + '"' ]) == 0,
	'query healed src_cn_ipv4_v4 set after hotplug');
check(index(fs.readfile(healed_v4_out) || '', '9.9.9.0') >= 0,
	'hotplug self-heal replayed both rules.nft and newer list_sets.nft');

// Verify --prepare-reload unlinks old list_sets.nft to prevent same-second mtime race
check(run_sup_cmd('--prepare-reload', live_hotplug_env) == 0, 'live --prepare-reload rebuilds rules.nft');
check(fs.stat(list_sets_file) == null, '--prepare-reload unlinks stale list_sets.nft after applying fresh rules.nft');
check(system([ '/usr/sbin/nft', 'delete', 'table', 'inet', 'nimbus' ]) == 0, 'delete table after --prepare-reload');
check(run_sup_cmd('--hotplug', live_hotplug_env) == 0, 'live --hotplug self-heals fresh rules.nft');
check(system([ '/bin/sh', '-c', '/usr/sbin/nft -j list set inet nimbus src_cn_ipv4_v4 > "' + healed_v4_out + '"' ]) == 0,
	'query src_cn_ipv4_v4 after post-reload hotplug heal');
check(index(fs.readfile(healed_v4_out) || '', '9.9.9.0') < 0,
	'post-reload hotplug self-heal does not replay stale list_sets.nft from previous ruleset');

// Verify live static_guard hotplug preserves table handle without failing or resetting counters, and heals only when missing
check(system([ '/usr/sbin/nft', 'delete', 'table', 'inet', 'nimbus' ]) == 0, 'delete running table before static guard hotplug test');
check(run_sup_cmd('--fail-handler', live_hotplug_env) == 0,
	'live --fail-handler with missing running table falls back to static guard table');
let sg_table_json_1 = work_dir + '/sg_table_1.json';
let sg_table_json_2 = work_dir + '/sg_table_2.json';
check(system([ '/bin/sh', '-c', '/usr/sbin/nft -j -t list table inet nimbus > "' + sg_table_json_1 + '"' ]) == 0,
	'inspect live static guard table before hotplug');
let log_len_before = length(fs.readfile(log_file) || '');
check(run_sup_cmd('--hotplug', live_hotplug_env) == 0, 'live --hotplug runs cleanly during static_guard');
check(system([ '/bin/sh', '-c', '/usr/sbin/nft -j -t list table inet nimbus > "' + sg_table_json_2 + '"' ]) == 0,
	'inspect live static guard table after hotplug');
let sg_obj_1 = common.read_json(sg_table_json_1);
let sg_obj_2 = common.read_json(sg_table_json_2);
let log_delta = substr(fs.readfile(log_file) || '', log_len_before);
check(sg_obj_1?.nftables?.[1]?.table?.handle != null &&
	sg_obj_1.nftables[1].table.handle == sg_obj_2?.nftables?.[1]?.table?.handle &&
	index(log_delta, 'failed') < 0 && index(log_delta, 'replaying') < 0,
	'hotplug during static_guard preserves existing table handle and counters without spurious replay');

check(system([ '/usr/sbin/nft', 'delete', 'table', 'inet', 'nimbus' ]) == 0,
	'delete live static guard table');
check(run_sup_cmd('--hotplug', live_hotplug_env) == 0, 'live --hotplug restores deleted static guard table');
check(system([ '/bin/sh', '-c', '/usr/sbin/nft list table inet nimbus >/dev/null 2>&1' ]) == 0,
	'static guard table restored after external deletion');

check(run_sup_cmd('--stop', live_hotplug_env) == 0, 'clean up live table via --stop');
check(state_store.read(state_file)?.static_guard === false,
	'--stop resets static_guard to false');

// 9. Plan C: skgid state recording, missing-group fallback warning, and GID-mismatch restart detection
let grp_with_nimbus = work_dir + '/group_nimbus';
let grp_without_nimbus = work_dir + '/group_empty';
check(common.atomic_write(grp_with_nimbus, 'root:x:0:\nnimbus:x:450:\n', 0644), 'seed group file with nimbus=450');
check(common.atomic_write(grp_without_nimbus, 'root:x:0:\n', 0644), 'seed group file without nimbus');

check(write_uci_nimbus('0', 'none', '1'), 'configure proxy_local=1 for Plan C supervisor test');
check(run_sup_cmd('--prepare-start', { NIMBUS_GROUP_FILE: grp_with_nimbus }) == 0,
	'--prepare-start succeeds with proxy_local=1 and nimbus group 450');
let st_pl_gid = state_store.read(state_file);
let pl_rules = fs.readfile(rules_file) || '';
check(st_pl_gid.effective?.proxy_local === true &&
	st_pl_gid.effective?.skgid == 450 &&
	!exists(st_pl_gid.effective, 'tun_iface') &&
	!exists(st_pl_gid.effective?.inbound_sources, 'tun') &&
	index(pl_rules, 'meta skgid 450 return') >= 0 &&
	index(pl_rules, 'udp dport 123 return') >= 0 &&
	length(filter(st_pl_gid.warnings || [], (w) => w.code == state_store.W_NO_NIMBUS_GROUP)) == 0,
	'--prepare-start records effective.skgid=450, generates skgid/NTP rules, and emits no missing-group warning');

// Live process is running with self_pid (gid=0 != 450): --prepare-reload MUST return 0 (restart required) even when config.json is unchanged
check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed alive PID (gid!=450) for gid mismatch test');
check(run_sup_cmd('--prepare-reload', { NIMBUS_GROUP_FILE: grp_with_nimbus }) == 0,
	'--prepare-reload forces restart (exit 0) when live process GID differs from expected nimbus skgid');

// Missing nimbus group degrades gracefully with warning and skips restart when config/core unchanged
check(run_sup_cmd('--prepare-start', { NIMBUS_GROUP_FILE: grp_without_nimbus }) == 0,
	'--prepare-start degrades gracefully when nimbus group is missing');
let st_pl_nogid = state_store.read(state_file);
let pl_nogid_rules = fs.readfile(rules_file) || '';
check(st_pl_nogid.effective?.proxy_local === true &&
	st_pl_nogid.effective?.skgid == null &&
	index(pl_nogid_rules, 'meta skgid') < 0 &&
	length(filter(st_pl_nogid.warnings || [], (w) => w.code == state_store.W_NO_NIMBUS_GROUP)) == 1,
	'missing nimbus group records skgid=null, omits meta skgid, and records clear warning');
check(common.atomic_write(pid_file, self_pid + '\n', 0644), 'seed alive PID for no-gid unchanged reload');
check(run_sup_cmd('--prepare-reload', { NIMBUS_GROUP_FILE: grp_without_nimbus }) == 10,
	'--prepare-reload returns 10 when no nimbus group is configured and config/core unchanged');

// 10. Round-2 lifecycle regressions: lock contention rc=11, gomemlimit reload trigger, Fake-IP + proxy_local lockdown, --wait-exit, init.d/90-nimbus/Makefile guards, hotplug missing-rules fail-closed
let held_lock = common.acquire_lock(0, lock_file);
check(held_lock != null, 'acquire lock for reload contention test');
check(run_sup_cmd('--prepare-reload', { NIMBUS_LOCK_TIMEOUT_MS: '40', NIMBUS_GROUP_FILE: grp_without_nimbus }) == 11,
	'--prepare-reload returns exit code 11 (E_LOCKED) on lock contention without triggering fail handler');
check(run_sup_cmd('--prepare-start', { NIMBUS_LOCK_TIMEOUT_MS: '40', NIMBUS_GROUP_FILE: grp_without_nimbus }) == 11,
	'--prepare-start returns exit code 11 (E_LOCKED) on lock contention');
check(state_store.read(state_file)?.state == 'running',
	'lock contention preserves healthy running state');
common.release_lock(held_lock);

// Changing global.gomemlimit forces restart (rc=0) instead of skip_restart (rc=10)
let stamp_before_mem = trim(fs.readfile(core_stamp_file) || '');
let uci_mem_changed = replace(fs.readfile(conf_dir + '/nimbus') || '', "option gomemlimit 'auto'", "option gomemlimit '96MiB'");
check(common.atomic_write(conf_dir + '/nimbus', uci_mem_changed, 0644), 'change gomemlimit to 96MiB');
check(run_sup_cmd('--prepare-reload', { NIMBUS_GROUP_FILE: grp_without_nimbus, NIMBUS_CORE_STAMP_FILE: core_stamp_file }) == 0,
	'--prepare-reload detects gomemlimit change and forces restart (rc=0)');
let stamp_after_mem = trim(fs.readfile(core_stamp_file) || '');
check(state_store.read(state_file)?.effective?.gomemlimit == '96MiB',
	'state.json records updated effective.gomemlimit=96MiB');
check(stamp_after_mem != stamp_before_mem && index(stamp_after_mem, ':96MiB') >= 0,
	'--prepare-reload embeds updated gomemlimit in core.stamp');

// Fail Handler preserves running proxy_local=1 + Fake-IP tproxy_redirect table in-place (zero leak for both LAN and router-local!)
// and warns that router-local proxied outbound traffic stays blocked until stopped
check(run_sup_cmd('--fail-handler', { NIMBUS_GROUP_FILE: grp_without_nimbus }) == 0,
	'--fail-handler transitions proxy_local=1 + Fake-IP service into in-place lockdown');
let st_pl_lock = state_store.read(state_file);
let lock_rules_txt = fs.readfile(rules_file) || '';
check(st_pl_lock.state == 'lockdown' &&
	st_pl_lock.static_guard === false &&
	index(lock_rules_txt, 'chain output_tcp {') >= 0 &&
	index(lock_rules_txt, 'fc00::/18') >= 0 &&
	length(filter(st_pl_lock.warnings || [], (w) => w.code == state_store.W_LOCKDOWN_PROXY_LOCAL)) == 1,
	'In-place lockdown keeps running output_tcp/Fake-IP rules intact and records router-local outbound recovery warning');

// Direct downgrade from in-place lockdown (which holds stale LOCKDOWN/runtime warnings) -> static_guard=true
// MUST drop stale in-place warnings so static guard never emits contradictory router-local block warnings
check(run_sup_cmd('--fail-handler', { NIMBUS_GROUP_FILE: grp_without_nimbus }) == 0,
	'--fail-handler downgrading from in-place lockdown enters static guard');
let st_pl_sg = state_store.read(state_file);
check(st_pl_sg.state == 'lockdown' &&
	st_pl_sg.static_guard === true &&
	length(st_pl_sg.warnings || []) == 0,
	'Downgrading from in-place lockdown to static guard clears stale in-place warnings');

// Direct fail_open=1 recovery from in-place lockdown also clears stale LOCKDOWN warnings
check(state_store.write(st_pl_lock, state_file), 'restore in-place lockdown state with stale warnings');
check(write_uci_nimbus('1', 'dnsmasq_singbox', '1'), 'enable fail_open=1 for stale warning cleanup check');
check(run_sup_cmd('--fail-handler', { NIMBUS_GROUP_FILE: grp_without_nimbus }) == 0,
	'--fail-handler with fail_open=1 recovers from in-place lockdown');
let st_fo_clear = state_store.read(state_file);
check(st_fo_clear.state == 'stopped' &&
	st_fo_clear.static_guard === false &&
	length(st_fo_clear.warnings || []) == 0,
	'fail_open=1 recovery from in-place lockdown clears stale in-place warnings');

// --wait-exit exits immediately when PID file missing or dead
fs.unlink(pid_file);
check(run_sup_cmd('--wait-exit', { NIMBUS_WAIT_EXIT_MS: '500' }) == 0,
	'--wait-exit returns 0 immediately when PID file does not exist');

// Hotplug fail-closed when table is missing AND rules.nft is absent
check(write_uci_nimbus('0', 'none', '0'), 'reset uci fail_open=0 for hotplug fail-closed test');
check(run_sup_cmd('--prepare-start', live_hotplug_env) == 0, 'start live table for missing-rules hotplug test');
check(system([ '/usr/sbin/nft', 'delete', 'table', 'inet', 'nimbus' ]) == 0, 'delete live table');
fs.unlink(rules_file);
check(run_sup_cmd('--hotplug', live_hotplug_env) == 0, 'hotplug runs when table and rules.nft are both missing');
check(state_store.read(state_file)?.state == 'lockdown' &&
	system([ '/bin/sh', '-c', '/usr/sbin/nft list table inet nimbus >/dev/null 2>&1' ]) == 0,
	'hotplug enters fail-closed lockdown instead of silent fail-open when table and rules.nft are missing');
check(run_sup_cmd('--stop', live_hotplug_env) == 0, 'clean up live table after hotplug fail-closed test');

// Verify init.d/nimbus, 90-nimbus, and Makefile lifecycle hardening contracts
let init_v2 = fs.readfile(repo_root + '/nimbus/files/etc/init.d/nimbus') || '';
check(index(init_v2, 'procd_set_param term_timeout 10') >= 0 &&
	index(init_v2, 'EXIT_LOCKED=11') >= 0 &&
	index(init_v2, 'elif [ "$lt_rc" -eq "$EXIT_LOCKED" ]; then') >= 0 &&
	index(init_v2, 'service_stopped()') >= 0 &&
	index(init_v2, '--wait-exit') >= 0,
	'init.d/nimbus enforces term_timeout 10, EXIT_LOCKED=11 lock guard, and service_stopped --wait-exit');
let hp_v2 = fs.readfile(repo_root + '/nimbus/files/etc/hotplug.d/iface/90-nimbus') || '';
check(index(hp_v2, '[ "${INTERFACE:-}" = "loopback" ] && exit 0') >= 0,
	'90-nimbus ignores loopback hotplug events');
let mk_v2 = fs.readfile(repo_root + '/nimbus/Makefile') || '';
check(index(mk_v2, '/etc/init.d/nimbus stop') >= 0 &&
	index(mk_v2, 'rt.cleanup_routes()') >= 0 &&
	index(mk_v2, 'rm -rf /var/run/nimbus') >= 0,
	'nimbus/Makefile prerm stops daemon first, restores side sysctls, and cleans /var/run/nimbus');

// 11. Adversarial regressions: P0-1 hotplug no-loop when dns.mode=dnsmasq_singbox + local_dns_server==null + domain rules, and P2-2 initial boot lockdown DNS leak protection
let hp_noloop_init = work_dir + '/mock-init-counter.sh';
let hp_noloop_cnt = work_dir + '/hp_reload_cnt.txt';
let hp_resolv = work_dir + '/resolv.conf.auto';
let hp_dhcp_backup = work_dir + '/hp_dns_backup.json';
let hp_acl_dir = work_dir + '/hp_acl_d';
check(common.ensure_dir(hp_acl_dir, 0755), 'create hp_acl_dir');
check(common.atomic_write(hp_noloop_cnt, '0\n', 0644), 'seed hp_noloop_cnt');
check(common.atomic_write(hp_resolv, 'nameserver 202.96.128.86\n', 0644), 'seed resolv.conf.auto');
check(common.atomic_write(hp_noloop_init, sprintf(
	'#!/bin/sh\nn=$(cat "%s" 2>/dev/null || echo 0)\nn=$((n + 1))\nprintf "%%s\\n" "$n" > "%s"\nexit 0\n',
	hp_noloop_cnt, hp_noloop_cnt
), 0755), 'write mock init script reload counter');
check(common.atomic_write(conf_dir + '/dhcp',
	"config dnsmasq\n\toption resolvfile '" + hp_resolv + "'\n\toption cachesize '1000'\n\tlist server '202.96.128.86'\n",
	0644), 'seed dhcp config for P0-1 & P2-2 tests');

// Seed UCI with dns.mode='dnsmasq_singbox' and a domain BLOCK rule (no type="local" DNS server in v114_modern.json -> local_dns_server=null)
let uci_sb_dom =
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'p_mod'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_singbox'\n\toption singbox_dns_port '5353'\n\n" +
	"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin '/etc/nimbus/bin/sing-box-stable'\n\n" +
	"config profile 'p_mod'\n\toption name 'Modern'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'v114_modern.json'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r_ad'\n\toption name 'Ads'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'ads.example.com'\n\toption policy 'block'\n";
check(common.atomic_write(conf_dir + '/nimbus', uci_sb_dom, 0644), 'write uci_sb_dom');

let hp_dns_env = {
	NIMBUS_BIN_PATH: singbox_bin,
	NIMBUS_DNS_BACKUP_FILE: hp_dhcp_backup,
	NIMBUS_ACL_CONF_DIR: hp_acl_dir,
	NIMBUS_RESOLV_AUTO_PATH: hp_resolv,
	NIMBUS_INIT_SCRIPT: hp_noloop_init,
	NIMBUS_SKIP_HOTPLUG_RELOAD: '0',
	NIMBUS_SKIP_DNS_RELOAD: '1',
	NIMBUS_DNSMASQ_HAS_NFTSET: '1'
};
check(run_sup_cmd('--prepare-start', hp_dns_env) == 0, '--prepare-start succeeds for dnsmasq_singbox + domain block rule');
let st_hp_sb = state_store.read(state_file);
check(st_hp_sb.effective?.local_dns_server == null && st_hp_sb.effective?.acl_uses_direct_dns === false,
	'state.json records local_dns_server=null and acl_uses_direct_dns=false when no local DNS or bypass domain rule exists');
check(run_sup_cmd('--hotplug', hp_dns_env) == 0 && trim(fs.readfile(hp_noloop_cnt) || '') == '0',
	'cmd_hotplug does NOT trigger infinite init.d reload loop when local_dns_server is null');

// P2-2: Initial boot/startup failure (--prepare-start fails before running state) with dns.mode=dnsmasq_singbox & fail_open=0
// engages static guard (blocking LAN :53 via input_guard_dns + LAN forwarding via forward_guard) WITHOUT hijacking dhcp/dnsmasq so router can self-recover!
check(run_sup_cmd('--stop', hp_dns_env) == 0, 'stop service and restore dhcp before boot-failure static guard test');
check(fs.stat(hp_dhcp_backup) == null, 'dns_backup.json cleaned on stop');
check(run_sup_cmd('--prepare-start', { ...hp_dns_env, NIMBUS_BIN_PATH: '/nonexistent/sing-box' }) == 1, '--prepare-start fails with missing sing-box binary');
let st_boot_fail = state_store.read(state_file);
let boot_fail_rules = fs.readfile(rules_file) || '';
check(st_boot_fail?.state == 'lockdown' &&
	st_boot_fail?.static_guard === true &&
	fs.stat(hp_dhcp_backup) == null &&
	index(boot_fail_rules, 'chain input_guard_dns {') >= 0 &&
	index(boot_fail_rules, 'chain forward_guard {') >= 0,
	'startup failure engages static guard (blocking LAN :53 and forwarding) while leaving dnsmasq untouched for router self-recovery');

// 12. Track 1 regression: --prepare-start recovering from in-place lockdown flushes modified/removed domain IPs while preserving unchanged domain sets
function write_dom_flush_uci(r_keep_dom, r_mut_doms, dns_mode_val) {
	let dom_lines = '';
	for (let d in r_mut_doms)
		dom_lines += "\tlist domains '" + d + "'\n";
	let text =
		"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'p_mod'\n\n" +
		"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
		"config dns 'dns'\n\toption mode '" + dns_mode_val + "'\n\toption singbox_dns_port '5353'\n\n" +
		"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin '/etc/nimbus/bin/sing-box-stable'\n\n" +
		"config profile 'p_mod'\n\toption name 'Modern'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'v114_modern.json'\n\n" +
		"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
		"config access_rule 'r_keep'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains '" + r_keep_dom + "'\n\toption policy 'bypass'\n\n" +
		"config access_rule 'r_mut'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n" + dom_lines + "\toption policy 'bypass'\n";
	return common.atomic_write(conf_dir + '/nimbus', text, 0644);
}

let live_dom_env = {
	...hp_dns_env,
	NIMBUS_NFT_CHECK_ONLY: '0',
	NIMBUS_DNSMASQ_BIN: '/nonexistent/dnsmasq',
	NIMBUS_LIST_SETS_FILE: list_sets_file,
	NIMBUS_WAN_SETS_FILE: wan_sets_file
};
check(run_sup_cmd('--stop', live_dom_env) == 0, 'clean stop before live domain flush regression test');
check(write_dom_flush_uci('keep.example.com', [ 'stay.example.com', 'dropme.example.com' ], 'none'),
	'seed UCI with r_keep and r_mut domain bypass rules');
check(run_sup_cmd('--prepare-start', live_dom_env) == 0, 'live --prepare-start loads dom_r_keep_v4 and dom_r_mut_v4');

check(system([ '/usr/sbin/nft', 'add', 'element', 'inet', 'nimbus', 'dom_r_keep_v4', '{ 198.51.100.11 timeout 2h }' ]) == 0 &&
	system([ '/usr/sbin/nft', 'add', 'element', 'inet', 'nimbus', 'dom_r_mut_v4', '{ 198.51.100.22 timeout 2h }' ]) == 0,
	'populate live dom_r_keep_v4 (198.51.100.11) and dom_r_mut_v4 (198.51.100.22)');

// Runtime crash enters in-place lockdown preserving live table and dom_rule_sigs
check(run_sup_cmd('--fail-handler', live_dom_env) == 0, 'live --fail-handler enters in-place lockdown');
check(state_store.read(state_file)?.state == 'lockdown' &&
	state_store.read(state_file)?.static_guard === false,
	'live --fail-handler enters in-place lockdown preserving live table and dom_rule_sigs');

// Modify r_mut while in lockdown and recover via --prepare-start:
// --prepare-start MUST diff old_state.dom_rule_sigs from in-place lockdown and flush dom_r_mut_v4 while keeping dom_r_keep_v4!
check(write_dom_flush_uci('keep.example.com', [ 'fresh.example.com' ], 'none'),
	'modify r_mut while in lockdown before --prepare-start recovery');
check(run_sup_cmd('--prepare-start', live_dom_env) == 0, 'recover from lockdown to running via --prepare-start');
let dom_keep_json = work_dir + '/dom_keep_lock.json';
let dom_mut_json = work_dir + '/dom_mut_lock.json';
check(system([ '/bin/sh', '-c', '/usr/sbin/nft -j list set inet nimbus dom_r_keep_v4 > "' + dom_keep_json + '"' ]) == 0 &&
	system([ '/bin/sh', '-c', '/usr/sbin/nft -j list set inet nimbus dom_r_mut_v4 > "' + dom_mut_json + '"' ]) == 0,
	'query dom_r_keep_v4 and dom_r_mut_v4 after --prepare-start recovery from lockdown');
check(index(fs.readfile(dom_keep_json) || '', '198.51.100.11') >= 0 &&
	index(fs.readfile(dom_mut_json) || '', '198.51.100.22') < 0,
	'--prepare-start recovering from in-place lockdown flushes modified r_mut IPs and preserves unchanged r_keep IPs');
check(run_sup_cmd('--stop', live_dom_env) == 0, 'clean up live table after domain flush regression test');

// 13. Event-driven waiting state (type="local" without upstream DNS) & hotplug wakeup + upstream DNS rotation reload
let wait_dir = work_dir + '/wait_test';
check(common.ensure_dir(wait_dir, 0755), 'create wait_test dir');
let wait_profile = wait_dir + '/local_dns_profile.json';
check(common.write_json_atomic(wait_profile, {
	dns: {
		servers: [
			{ type: 'local', tag: 'dns-direct' },
			{ type: 'https', tag: 'dns-proxy', server: '8.8.8.8', detour: 'direct' }
		],
		final: 'dns-proxy'
	},
	outbounds: [ { type: 'direct', tag: 'direct' } ],
	route: { final: 'direct', default_domain_resolver: 'dns-direct' }
}, 0600), 'write local_dns_profile.json');

let wait_resolv = wait_dir + '/resolv.conf.auto';
let wait_init_log = wait_dir + '/init_calls.log';
let wait_init = wait_dir + '/mock_init.sh';
check(common.atomic_write(wait_init,
	'#!/bin/sh\nprintf "%s:%s\\n" "$1" "${NIMBUS_HOTPLUG_WAKEUP:-0}" >> "' + wait_init_log + '"\nexit 0\n',
	0755), 'write mock init script for waiting/hotplug test');

let wait_uci_fc =
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'p_loc'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\toption singbox_dns_port '5353'\n\n" +
	"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin '/etc/nimbus/bin/sing-box-stable'\n\n" +
	"config profile 'p_loc'\n\toption name 'LocalDNS'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'local_dns_profile.json'\n";
check(common.atomic_write(conf_dir + '/nimbus', wait_uci_fc, 0644), 'write waiting test UCI (fail_open=0)');
common.atomic_write(wait_resolv, '# empty\n', 0644);

let wait_env = {
	NIMBUS_UCI_CONFDIR: conf_dir,
	NIMBUS_UCI_SAVEDIR: save_dir,
	NIMBUS_WORK_DIR: wait_dir,
	NIMBUS_RUNTIME_DIR: wait_dir,
	NIMBUS_STATE_FILE: wait_dir + '/state.json',
	NIMBUS_PID_FILE: wait_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: wait_dir + '/nimbus.lock',
	NIMBUS_CONFIG_FILE: wait_dir + '/config.json',
	NIMBUS_RULES_FILE: wait_dir + '/rules.nft',
	NIMBUS_LIST_SETS_FILE: wait_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: wait_dir + '/wan_sets.nft',
	NIMBUS_LOG_FILE: wait_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: wait_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: wait_dir + '/dns_backup.json',
	NIMBUS_BIN_PATH: singbox_bin,
	NIMBUS_PROFILE_PATH: wait_profile,
	NIMBUS_RESOLV_AUTO_PATH: wait_resolv,
	NIMBUS_INIT_SCRIPT: wait_init,
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_SKIP_ROUTES: '1',
	NIMBUS_SKIP_HOTPLUG_RELOAD: '0',
	NIMBUS_SKIP_DNS_RELOAD: '1',
	NIMBUS_SKIP_CRON_SYNC: '1'
};

check(run_sup_cmd('--prepare-start', wait_env) == 12,
	'--prepare-start returns exit code 12 when type=local has no upstream DNS');
let st_wait = state_store.read(wait_env.NIMBUS_STATE_FILE);
let wait_rules = fs.readfile(wait_env.NIMBUS_RULES_FILE) || '';
check(st_wait?.state == 'waiting' && st_wait?.static_guard === true && st_wait?.last_error == null &&
	st_wait?.fail_open === false &&
	st_wait?.effective?.local_dns_source == 'pending' &&
	st_wait?.effective?.redirect_port == 7891 &&
	st_wait?.effective?.tproxy_port == 7892 &&
	!exists(st_wait?.effective, 'tun_iface') &&
	!exists(st_wait?.effective?.inbound_sources, 'tun') &&
	st_wait?.core?.bin_size != null &&
	type(st_wait?.core?.bin_inode) == 'int' && st_wait.core.bin_inode == fs.stat(singbox_bin)?.inode &&
	fs.stat(wait_env.NIMBUS_CONFIG_FILE) == null &&
	index(wait_rules, 'chain input_guard_dns {') >= 0 &&
	index(wait_rules, 'chain forward_guard {') >= 0,
	'waiting state with fail_open=0 applies static guard (input_guard_dns + forward_guard), sets static_guard=true, and sets local_dns_source=pending');

// Hotplug while still no DNS does NOT wake service
fs.unlink(wait_init_log);
check(run_sup_cmd('--hotplug', wait_env) == 0 && fs.stat(wait_init_log) == null,
	'hotplug does not wake service while upstream DNS is still absent');

// WAN obtains DNS -> hotplug ifdown ignored, hotplug ifup triggers guarded init reload (NIMBUS_HOTPLUG_WAKEUP=1)
common.atomic_write(wait_resolv, '# Interface wan\nnameserver 202.96.128.86\n', 0644);
let rc_wait_down = system([ '/usr/bin/env', ...map(keys(wait_env), (k) => k + '=' + wait_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifdown' ]);
check(rc_wait_down == 0 && fs.stat(wait_init_log) == null,
	'hotplug ifdown in waiting state does not trigger wakeup');

let rc_wait_up = system([ '/usr/bin/env', ...map(keys(wait_env), (k) => k + '=' + wait_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifup' ]);
check(rc_wait_up == 0 && trim(fs.readfile(wait_init_log) || '') == 'reload:1',
	'hotplug ifup triggers guarded NIMBUS_HOTPLUG_WAKEUP=1 init.d/nimbus reload once upstream DNS becomes available');

// Guarded wakeup from waiting -> running succeeds (exit 0) and publishes config.json with detected ISP DNS
check(run_sup_cmd('--prepare-reload', { ...wait_env, NIMBUS_HOTPLUG_WAKEUP: '1' }) == 0,
	'guarded NIMBUS_HOTPLUG_WAKEUP=1 --prepare-reload exits 0 when transitioning waiting -> running');
let st_run_dns = state_store.read(wait_env.NIMBUS_STATE_FILE);
let cfg_run_dns = common.read_json(wait_env.NIMBUS_CONFIG_FILE);
check(st_run_dns?.state == 'running' &&
	st_run_dns?.effective?.local_dns_source == 'wan' &&
	st_run_dns?.effective?.local_dns_server == '202.96.128.86' &&
	st_run_dns?.effective?.local_dns_interface == 'wan' &&
	cfg_run_dns?.dns?.servers?.[0]?.type == 'udp' &&
	cfg_run_dns?.dns?.servers?.[0]?.server == '202.96.128.86',
	'wakeup --prepare-reload rewrites type=local to detected upstream DNS and records state.effective.local_dns_*');

// Duplicate concurrent NIMBUS_HOTPLUG_WAKEUP=1 while already running MUST return 10 (no-op) without rewriting state
check(run_sup_cmd('--prepare-reload', { ...wait_env, NIMBUS_HOTPLUG_WAKEUP: '1' }) == 10,
	'duplicate NIMBUS_HOTPLUG_WAKEUP=1 --prepare-reload returns 10 when service is already running');

// In running state, hotplug ifdown MUST NOT trigger reload even if resolv.conf.auto changed (anti-flap)
fs.unlink(wait_init_log);
common.atomic_write(wait_resolv, '# Interface wan\nnameserver 202.96.134.133\n', 0644);
let rc_run_down = system([ '/usr/bin/env', ...map(keys(wait_env), (k) => k + '=' + wait_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifdown' ]);
check(rc_run_down == 0 && fs.stat(wait_init_log) == null,
	'hotplug ifdown in running state does not trigger reload flap');

// ISP rotates DNS -> hotplug ifupdate triggers init.d/nimbus reload
let rc_rot = system([ '/usr/bin/env', ...map(keys(wait_env), (k) => k + '=' + wait_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifupdate' ]);
check(rc_rot == 0 && trim(fs.readfile(wait_init_log) || '') == 'reload:0',
	'hotplug ifupdate triggers init.d/nimbus reload when ISP changes upstream DNS');

// running -> waiting via --prepare-reload preserves live sing-box.pid for init.d procd_kill + --wait-exit
check(common.atomic_write(wait_env.NIMBUS_PID_FILE, self_pid + '\n', 0644), 'seed alive pid before running -> waiting reload');
common.atomic_write(wait_resolv, '# empty\n', 0644);
check(run_sup_cmd('--prepare-reload', wait_env) == 12 && fs.stat(wait_env.NIMBUS_PID_FILE) != null,
	'running -> waiting via --prepare-reload returns 12 and preserves live sing-box.pid until procd_kill completes');
fs.unlink(wait_env.NIMBUS_PID_FILE);

// waiting with fail_open=1 writes state=waiting with fail_open=true and no static guard
let wait_uci_fo = replace(wait_uci_fc, "option fail_open '0'", "option fail_open '1'");
check(common.atomic_write(conf_dir + '/nimbus', wait_uci_fo, 0644), 'write waiting test UCI (fail_open=1)');
fs.unlink(wait_env.NIMBUS_RULES_FILE);
check(run_sup_cmd('--prepare-start', wait_env) == 12, '--prepare-start returns 12 in fail_open=1 waiting state');
let st_wait_fo = state_store.read(wait_env.NIMBUS_STATE_FILE);
check(st_wait_fo?.state == 'waiting' && st_wait_fo?.static_guard === false && st_wait_fo?.fail_open === true && fs.stat(wait_env.NIMBUS_RULES_FILE) == null,
	'waiting state with fail_open=1 does not install static guard');

// Verify --stop cleanly exits waiting state, clears local_dns_source, and blocks stale NIMBUS_HOTPLUG_WAKEUP=1
check(run_sup_cmd('--stop', wait_env) == 0, '--stop cleanly transitions waiting -> stopped');
let st_wait_stop = state_store.read(wait_env.NIMBUS_STATE_FILE);
check(st_wait_stop?.state == 'stopped' && st_wait_stop?.effective?.local_dns_source == 'none',
	'--stop from waiting clears effective.local_dns_source from pending to none');
common.atomic_write(wait_resolv, '# Interface wan\nnameserver 202.96.128.86\n', 0644);
check(run_sup_cmd('--prepare-reload', { ...wait_env, NIMBUS_HOTPLUG_WAKEUP: '1' }) == 10 &&
	state_store.read(wait_env.NIMBUS_STATE_FILE)?.state == 'stopped',
	'stale NIMBUS_HOTPLUG_WAKEUP=1 returns 10 and never resurrects a manually stopped service');

// 14. Regression test: cmd_hotplug keeps reload_iface_sets pinned to live state.json topology (side)
//     AND triggers init.d/nimbus reload on non-ifdown when detected topology flips (side -> main)
let hp_topo_dir = work_dir + '/hp_topo';
check(common.ensure_dir(hp_topo_dir, 0755), 'create hp_topo dir');
let hp_wan_sets = hp_topo_dir + '/wan_sets.nft';
let hp_state = hp_topo_dir + '/state.json';
let hp_init_log = hp_topo_dir + '/init.log';
let hp_init_script = hp_topo_dir + '/mock-init.sh';
let hp_ubus_main_file = hp_topo_dir + '/ubus_main.json';
check(common.atomic_write(hp_init_script, sprintf(
	'#!/bin/sh\nprintf "%%s\\n" "$1" >> "%s"\nexit 0\n',
	hp_init_log
), 0755), 'write hp_topo mock init script');
check(common.write_json_atomic(hp_ubus_main_file, {
	interface: [
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{
			interface: 'wan',
			up: true,
			l3_device: 'pppoe-wan',
			'ipv4-address': [ { address: '203.0.113.10', mask: 32 } ],
			route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ]
		}
	]
}, 0644), 'write ubus main dump fixture');
let hp_uci_clean =
	"config main 'global'\n\toption enabled '1'\n";
check(common.atomic_write(conf_dir + '/nimbus', hp_uci_clean, 0644), 'write clean UCI without topology/wan_interfaces');
check(state_store.write({
	state: 'running',
	topology: 'side',
	static_guard: false,
	fail_open: false
}, hp_state), 'seed live running state with topology=side');
let hp_topo_env = {
	...wait_env,
	NIMBUS_WORK_DIR: hp_topo_dir,
	NIMBUS_RUNTIME_DIR: hp_topo_dir,
	NIMBUS_STATE_FILE: hp_state,
	NIMBUS_WAN_SETS_FILE: hp_wan_sets,
	NIMBUS_LOCK_FILE: hp_topo_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: hp_topo_dir + '/nimbus.log',
	NIMBUS_UBUS_DUMP_FILE: hp_ubus_main_file,
	NIMBUS_INIT_SCRIPT: hp_init_script,
	NIMBUS_SKIP_HOTPLUG_RELOAD: '0',
	NIMBUS_NFT_DRY_RUN: '1'
};
// ifdown must NOT trigger reload on topology flip, while still pinning reload_iface_sets to live state.topology=side
let rc_hp_down = system([ '/usr/bin/env', ...map(keys(hp_topo_env), (k) => k + '=' + hp_topo_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifdown' ]);
let hp_wan_txt = fs.readfile(hp_wan_sets) || '';
check(rc_hp_down == 0 &&
	index(hp_wan_txt, 'flush set inet nimbus lan_ifaces') >= 0 &&
	index(hp_wan_txt, 'wan_v4') < 0 && index(hp_wan_txt, 'wan_v6') < 0 &&
	fs.stat(hp_init_log) == null,
	'cmd_hotplug ifdown pins reload_iface_sets to live state.topology=side and skips topology-flip reload');
// ifup triggers reload when detected topology (main) differs from live state.topology (side)
let rc_hp_up = system([ '/usr/bin/env', ...map(keys(hp_topo_env), (k) => k + '=' + hp_topo_env[k]),
	'/usr/bin/ucode', '-S', '-L', repo_root + '/nimbus/files/usr/share/nimbus',
	repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc', '--hotplug', 'ifup' ]);
check(rc_hp_up == 0 && trim(fs.readfile(hp_init_log) || '') == 'reload',
	'cmd_hotplug ifup triggers init.d/nimbus reload when auto-detected topology flips (side -> main)');

// 15. Regressions: no port-53 bypass in output_tcp when dnsmasq_singbox + proxy_local=1 has no domain bypass rules;
//     cmd_stop() runs full teardown and returns non-zero when nft delete_table fails; init.d/nimbus preserves --stop stderr/exit code
let no_byp_dir = work_dir + '/no_byp_dns';
check(common.ensure_dir(no_byp_dir, 0755), 'create no_byp_dns dir');
let no_byp_uci =
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption proxy_local '1'\n\toption active_profile 'p_mod'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_singbox'\n\toption singbox_dns_port '5353'\n\n" +
	"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin '/etc/nimbus/bin/sing-box-stable'\n\n" +
	"config profile 'p_mod'\n\toption name 'Modern'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'v114_modern.json'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r_ad'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'ads.example.com'\n\toption policy 'block'\n";
check(common.atomic_write(conf_dir + '/nimbus', no_byp_uci, 0644), 'write no_byp_uci');
let no_byp_env = {
	...hp_dns_env,
	NIMBUS_WORK_DIR: no_byp_dir,
	NIMBUS_RUNTIME_DIR: no_byp_dir,
	NIMBUS_STATE_FILE: no_byp_dir + '/state.json',
	NIMBUS_PID_FILE: no_byp_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: no_byp_dir + '/nimbus.lock',
	NIMBUS_CONFIG_FILE: no_byp_dir + '/config.json',
	NIMBUS_RULES_FILE: no_byp_dir + '/rules.nft',
	NIMBUS_LIST_SETS_FILE: no_byp_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: no_byp_dir + '/wan_sets.nft',
	NIMBUS_LOG_FILE: no_byp_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: no_byp_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: no_byp_dir + '/dns_backup.json',
	NIMBUS_ACL_CONF_DIR: no_byp_dir + '/dnsmasq.d',
	NIMBUS_NFT_DRY_RUN: '1'
};
check(common.ensure_dir(no_byp_env.NIMBUS_ACL_CONF_DIR, 0755), 'create no_byp acl dir');
check(run_sup_cmd('--prepare-start', no_byp_env) == 0, '--prepare-start succeeds for proxy_local=1 + dnsmasq_singbox without domain bypass');
let no_byp_rules = fs.readfile(no_byp_env.NIMBUS_RULES_FILE) || '';
check(index(no_byp_rules, 'chain output_tcp {') >= 0 &&
	index(no_byp_rules, '202.96.128.86 tcp dport 53') < 0,
	'--prepare-start does NOT punch port-53 bypass hole for WAN DNS when no domain bypass rule exists');

// 15a. Normal locked --stop writes final 'stopped' state ONCE after teardown (not prematurely before teardown)
let stop_probe_ok = no_byp_dir + '/mock-nft-probe-ok.sh';
let stop_probe_fail = no_byp_dir + '/mock-nft-probe-fail.sh';
let mid_teardown_state = no_byp_dir + '/mid_teardown_state.json';
check(common.atomic_write(stop_probe_ok, sprintf(
	'#!/bin/sh\nif [ ! -f "%s" ]; then cp "%s" "%s" 2>/dev/null || true; fi\nexit 0\n',
	mid_teardown_state, no_byp_env.NIMBUS_STATE_FILE, mid_teardown_state
), 0755), 'write mock nft teardown probe (rc=0)');
check(common.atomic_write(stop_probe_fail, sprintf(
	'#!/bin/sh\nif [ ! -f "%s" ]; then cp "%s" "%s" 2>/dev/null || true; fi\necho "Device or resource busy" >&2\nexit 1\n',
	mid_teardown_state, no_byp_env.NIMBUS_STATE_FILE, mid_teardown_state
), 0755), 'write mock nft teardown probe (rc=1)');

fs.unlink(mid_teardown_state);
check(run_sup_cmd('--stop', { ...no_byp_env, NIMBUS_NFT_DRY_RUN: '0', NFT_BIN: stop_probe_ok }) == 0,
	'normal locked --stop succeeds with exit code 0');
let st_mid_ok = common.read_json(mid_teardown_state);
let st_after_ok = state_store.read(no_byp_env.NIMBUS_STATE_FILE);
check(st_mid_ok?.state == 'running' &&
	st_after_ok?.state == 'stopped' &&
	st_after_ok?.last_error == null &&
	length(st_after_ok?.warnings || []) == 0 &&
	fs.stat(no_byp_env.NIMBUS_DNS_BACKUP_FILE) == null,
	'normal locked --stop does NOT write stopped state prematurely before teardown and writes clean stopped state after teardown');

// 15b. Normal locked --stop with nft delete_table failure still keeps state=running mid-teardown, restores dnsmasq, writes error after teardown, and exits 1
check(run_sup_cmd('--prepare-start', no_byp_env) == 0, 're-prepare running state before failed-delete locked stop test');
fs.unlink(mid_teardown_state);
check(run_sup_cmd('--stop', { ...no_byp_env, NIMBUS_NFT_DRY_RUN: '0', NFT_BIN: stop_probe_fail }) == 1,
	'locked --stop returns exit code 1 when nft delete_table fails while still restoring dnsmasq');
let st_mid_fail = common.read_json(mid_teardown_state);
let st_stop_err = state_store.read(no_byp_env.NIMBUS_STATE_FILE);
check(st_mid_fail?.state == 'running' &&
	st_stop_err?.state == 'stopped' &&
	fs.stat(no_byp_env.NIMBUS_DNS_BACKUP_FILE) == null &&
	index(st_stop_err?.last_error || '', 'failed to delete table inet nimbus on stop') >= 0,
	'locked --stop with delete failure writes stopped state with error after teardown (not before) and restores dnsmasq');

// 15c. Lockless forced --stop (!lock_fh) writes stopped state BEFORE teardown AND final error/warnings AFTER teardown
check(run_sup_cmd('--prepare-start', no_byp_env) == 0, 're-prepare running state before lockless forced stop test');
fs.unlink(mid_teardown_state);
let held_stop_lock = common.acquire_lock(0, no_byp_env.NIMBUS_LOCK_FILE);
check(held_stop_lock != null, 'hold nimbus.lock externally to force !lock_fh stop path');
let rc_forced_stop = run_sup_cmd('--stop', {
	...no_byp_env,
	NIMBUS_LOCK_TIMEOUT_MS: '100',
	NIMBUS_NFT_DRY_RUN: '0',
	NFT_BIN: stop_probe_fail
});
common.release_lock(held_stop_lock);
let st_mid_forced = common.read_json(mid_teardown_state);
let st_after_forced = state_store.read(no_byp_env.NIMBUS_STATE_FILE);
check(rc_forced_stop == 1 &&
	st_mid_forced?.state == 'stopped' &&
	index(st_mid_forced?.last_error || '', 'timed out acquiring nimbus lock') >= 0 &&
	st_after_forced?.state == 'stopped' &&
	fs.stat(no_byp_env.NIMBUS_DNS_BACKUP_FILE) == null &&
	length(filter(st_after_forced?.warnings || [], (w) => w.code == state_store.W_STOP_LOCK_TIMEOUT)) == 1 &&
	length(filter(st_after_forced?.warnings || [], (w) => w.code == state_store.W_STOP_NFT_DELETE)) == 1 &&
	index(st_after_forced?.last_error || '', 'failed to delete table inet nimbus on stop') >= 0,
	'lockless forced --stop (!lock_fh) writes stopped state before teardown and updates final warnings/last_error after teardown');

check(index(init_v2, ' --stop >/dev/null\n') >= 0 && index(init_v2, '--stop >/dev/null 2>&1 || true') < 0,
	'init.d/nimbus service_stopped preserves --stop stderr and non-zero exit code');

// 16. Leak-free atomic restart (--prepare-restart + init.d/nimbus restart() override)
let restart_dir = work_dir + '/restart_atomic';
check(common.ensure_dir(restart_dir, 0755), 'create restart_atomic dir');
let restart_env = {
	...wait_env,
	NIMBUS_WORK_DIR: restart_dir,
	NIMBUS_RUNTIME_DIR: restart_dir,
	NIMBUS_STATE_FILE: restart_dir + '/state.json',
	NIMBUS_PID_FILE: restart_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: restart_dir + '/nimbus.lock',
	NIMBUS_CONFIG_FILE: restart_dir + '/config.json',
	NIMBUS_RULES_FILE: restart_dir + '/rules.nft',
	NIMBUS_LIST_SETS_FILE: restart_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: restart_dir + '/wan_sets.nft',
	NIMBUS_LOG_FILE: restart_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: restart_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: restart_dir + '/dns_backup.json',
	NIMBUS_PROFILE_PATH: fixture_profile,
	NIMBUS_NFT_DRY_RUN: '0',
	NIMBUS_NFT_CHECK_ONLY: '0'
};
check(write_uci_nimbus('0', 'none', '0'), 'reset uci for --prepare-restart tests');
check(run_sup_cmd('--prepare-start', restart_env) == 0, 'live --prepare-start loads table inet nimbus before --prepare-restart');
check(common.atomic_write(restart_env.NIMBUS_PID_FILE, self_pid + '\n', 0644), 'seed alive PID before --prepare-restart');

// Seed non-zero nft counter to verify --prepare-reload preserves it while --prepare-restart resets it
let seeded_rules = replace(fs.readfile(restart_env.NIMBUS_RULES_FILE) || '',
	'counter tcp_proxied {}',
	'counter tcp_proxied { packets 7 bytes 700 }');
let seeded_rules_file = restart_dir + '/seeded_counters.nft';
check(common.atomic_write(seeded_rules_file, seeded_rules, 0600) &&
	system([ nft_bin, '-f', seeded_rules_file ]) == 0,
	'seed non-zero tcp_proxied counter before --prepare-reload/--prepare-restart');

// Unchanged config + core + gid: --prepare-reload returns 10 (and preserves counters), whereas --prepare-restart MUST return 0 and reset counters
check(run_sup_cmd('--prepare-reload', restart_env) == 10, '--prepare-reload skips restart (rc=10) when unchanged');
let ctrs_after_reload = nft.get_counters({ nft_bin: nft_bin });
check(ctrs_after_reload.ok === true &&
	ctrs_after_reload.tcp_connections == 7,
	'--prepare-reload preserves existing nftables counters');
check(run_sup_cmd('--prepare-restart', restart_env) == 0, '--prepare-restart always returns 0 even when config/core/gid are unchanged');
let ctrs_after_restart = nft.get_counters({ nft_bin: nft_bin });
check(nft.table_exists({ nft_bin: nft_bin }) &&
	ctrs_after_restart.ok === true &&
	ctrs_after_restart.tcp_connections == 0 &&
	state_store.read(restart_env.NIMBUS_STATE_FILE)?.state == 'running',
	'--prepare-restart keeps table inet nimbus intact, resets counters, and maintains state=running');

// Lock contention on --prepare-restart returns 11 (E_LOCKED) and preserves healthy running state
let restart_lock = common.acquire_lock(0, restart_env.NIMBUS_LOCK_FILE);
check(restart_lock != null, 'acquire lock for --prepare-restart contention test');
check(run_sup_cmd('--prepare-restart', { ...restart_env, NIMBUS_LOCK_TIMEOUT_MS: '40' }) == 11,
	'--prepare-restart returns 11 (E_LOCKED) on lock contention');
check(state_store.read(restart_env.NIMBUS_STATE_FILE)?.state == 'running',
	'--prepare-restart lock contention preserves running state');
common.release_lock(restart_lock);

// Precheck failure on --prepare-restart / --prepare-reload while healthy running preserves running service (rc=13) instead of killing it
check(run_sup_cmd('--prepare-restart', { ...restart_env, NIMBUS_BIN_PATH: '/nonexistent/sing-box' }) == 13,
	'--prepare-restart returns 13 (preserve live) on precheck failure while running daemon is alive');
let st_pres = state_store.read(restart_env.NIMBUS_STATE_FILE);
check(st_pres?.state == 'running' && st_pres?.static_guard === false &&
	type(st_pres?.last_error) == 'string' && length(st_pres.last_error) > 0 &&
	fs.stat(restart_env.NIMBUS_PID_FILE) != null &&
	nft.table_exists({ nft_bin: nft_bin }),
	'--prepare-restart precheck failure preserves healthy running state, live PID, and live table while recording last_error');

check(run_sup_cmd('--prepare-reload', { ...restart_env, NIMBUS_PROFILE_PATH: '/nonexistent/bad.json' }) == 13,
	'--prepare-reload returns 13 (preserve live) on invalid profile while running daemon is alive');
check(state_store.read(restart_env.NIMBUS_STATE_FILE)?.state == 'running' &&
	nft.table_exists({ nft_bin: nft_bin }),
	'--prepare-reload precheck failure preserves healthy running state and live table');

// Waiting upstream on --prepare-restart returns 12 and preserves live PID
check(run_sup_cmd('--prepare-start', restart_env) == 0, 'restore running state before waiting --prepare-restart test');
check(common.atomic_write(restart_env.NIMBUS_PID_FILE, self_pid + '\n', 0644), 're-seed alive PID before waiting --prepare-restart');
common.atomic_write(wait_resolv, '# empty\n', 0644);
check(run_sup_cmd('--prepare-restart', {
	...restart_env,
	NIMBUS_PROFILE_PATH: wait_profile,
	NIMBUS_RESOLV_AUTO_PATH: wait_resolv
}) == 12 &&
	state_store.read(restart_env.NIMBUS_STATE_FILE)?.state == 'waiting' &&
	fs.stat(restart_env.NIMBUS_PID_FILE) != null,
	'--prepare-restart returns 12 on missing upstream DNS and preserves live sing-box.pid');

check(run_sup_cmd('--stop', restart_env) == 0, 'clean up live table after --prepare-restart tests');

// Behavioral tests for real init.d/nimbus run_live_transition (restart & reload_service) across all branches
let init_harness = work_dir + '/test_init_behavior.sh';
let init_mock_ucode = work_dir + '/mock_ucode.sh';
let init_trace = work_dir + '/init_trace.log';
check(common.atomic_write(init_mock_ucode,
	'#!/bin/sh\n' +
	'for arg in "$@"; do last="$arg"; done\n' +
	'printf "ucode:%s\\n" "$last" >> "$MOCK_TRACE"\n' +
	'case "$last" in\n' +
	'\t--prepare-*) exit "${MOCK_PREP_RC:-0}" ;;\n' +
	'\t--wait-exit) exit 0 ;;\n' +
	'esac\n' +
	'exit 0\n',
	0755), 'write mock_ucode for init.d behavioral test');
check(common.atomic_write(init_harness,
	'#!/bin/sh\n' +
	'set -u\n' +
	'config_load() { :; }\n' +
	'config_get_bool() { eval "$1=${MOCK_ENABLED:-1}"; }\n' +
	'procd_kill() { printf "procd_kill:%s:%s\\n" "$1" "$2" >> "$MOCK_TRACE"; }\n' +
	'start() {\n' +
	'\tprintf "start:prepared=%s\\n" "${NIMBUS_PREPARED:-0}" >> "$MOCK_TRACE"\n' +
	'\treturn "${MOCK_START_RC:-0}"\n' +
	'}\n' +
	'stop() {\n' +
	'\tprintf "stop\\n" >> "$MOCK_TRACE"\n' +
	'\treturn "${MOCK_STOP_RC:-0}"\n' +
	'}\n' +
	'. "$1"\n' +
	'UCODE_BIN="$2"\n' +
	'action="$3"\n' +
	': > "$MOCK_TRACE"\n' +
	'rc=0\n' +
	'"$action" || rc=$?\n' +
	'printf "post_prepared=%s\\n" "${NIMBUS_PREPARED:-0}" >> "$MOCK_TRACE"\n' +
	'exit "$rc"\n',
	0755), 'write init.d behavioral harness');

function run_init_case(action, env_ov) {
	let argv = [
		'/usr/bin/env',
		'MOCK_TRACE=' + init_trace,
		'MOCK_ENABLED=' + (env_ov.enabled ?? '1'),
		'MOCK_PREP_RC=' + (env_ov.prep_rc ?? '0'),
		'MOCK_START_RC=' + (env_ov.start_rc ?? '0'),
		'MOCK_STOP_RC=' + (env_ov.stop_rc ?? '0'),
		'/bin/sh', init_harness,
		repo_root + '/nimbus/files/etc/init.d/nimbus',
		init_mock_ucode,
		action
	];
	let rc = system(argv);
	return { rc: rc, trace: trim(fs.readfile(init_trace) || '') };
}

let c_restart_ok = run_init_case('restart', { prep_rc: '0', start_rc: '0' });
check(c_restart_ok.rc == 0 &&
	c_restart_ok.trace == 'ucode:--prepare-restart\nprocd_kill:nimbus:\nucode:--wait-exit\nucode:--persist-cache\nstart:prepared=1\npost_prepared=0',
	'init.d restart rc=0 runs --prepare-restart -> stop_daemon_only -> start (no stop/table delete) and resets NIMBUS_PREPARED');

let c_restart_start_fail = run_init_case('restart', { prep_rc: '0', start_rc: '4' });
check(c_restart_start_fail.rc == 4 &&
	c_restart_start_fail.trace == 'ucode:--prepare-restart\nprocd_kill:nimbus:\nucode:--wait-exit\nucode:--persist-cache\nstart:prepared=1\npost_prepared=0',
	'init.d restart propagates non-zero start exit code and resets NIMBUS_PREPARED');

let c_reload_skip = run_init_case('reload_service', { prep_rc: '10' });
check(c_reload_skip.rc == 0 &&
	c_reload_skip.trace == 'ucode:--prepare-reload\npost_prepared=0',
	'init.d reload_service rc=10 skips stop_daemon_only and start');

let c_reload_apply = run_init_case('reload_service', { prep_rc: '0', start_rc: '0' });
check(c_reload_apply.rc == 0 &&
	c_reload_apply.trace == 'ucode:--prepare-reload\nstart:prepared=1\npost_prepared=0',
	'init.d reload_service rc=0 calls start directly without stop_daemon_only');

let c_restart_locked = run_init_case('restart', { prep_rc: '11' });
check(c_restart_locked.rc == 11 &&
	c_restart_locked.trace == 'ucode:--prepare-restart\npost_prepared=0',
	'init.d restart rc=11 preserves running daemon and returns 11 (E_LOCKED)');

let c_restart_wait = run_init_case('restart', { prep_rc: '12' });
check(c_restart_wait.rc == 0 &&
	c_restart_wait.trace == 'ucode:--prepare-restart\nprocd_kill:nimbus:\nucode:--wait-exit\nucode:--persist-cache\npost_prepared=0',
	'init.d restart rc=12 stops old daemon only and exits 0 in waiting state');

let c_restart_preserve = run_init_case('restart', { prep_rc: '13' });
check(c_restart_preserve.rc == 1 &&
	c_restart_preserve.trace == 'ucode:--prepare-restart\npost_prepared=0',
	'init.d restart rc=13 preserves healthy running daemon (no stop_daemon_only) and returns 1');

let c_reload_preserve = run_init_case('reload_service', { prep_rc: '13' });
let c_start_locked = run_init_case('start_service', { prep_rc: '11' });
check(c_start_locked.rc == 11 &&
	c_start_locked.trace == 'ucode:--prepare-start',
	'init.d start_service exits directly with rc=11 on --prepare-start lock contention (no procd_close_service empty set)');
check(c_reload_preserve.rc == 1 &&
	c_reload_preserve.trace == 'ucode:--prepare-reload\npost_prepared=0',
	'init.d reload_service rc=13 preserves healthy running daemon (no stop_daemon_only) and returns 1');

let c_restart_fail = run_init_case('restart', { prep_rc: '1' });
check(c_restart_fail.rc == 1 &&
	c_restart_fail.trace == 'ucode:--prepare-restart\nprocd_kill:nimbus:\nucode:--wait-exit\nucode:--persist-cache\npost_prepared=0',
	'init.d restart validation failure stops old daemon only and propagates exit 1');

let c_restart_disabled = run_init_case('restart', { enabled: '0', stop_rc: '3' });
check(c_restart_disabled.rc == 3 &&
	c_restart_disabled.trace == 'stop\npost_prepared=0',
	'init.d restart when enabled=0 delegates to stop and propagates non-zero stop exit code');

// 17. Regression test: SIGTERM during crash-retry backoff (child_pid == null) MUST NOT unlink a newer instance's sing-box.pid
let backoff_dir = work_dir + '/backoff_pid';
check(common.ensure_dir(backoff_dir, 0755), 'create backoff_dir');
let backoff_pid_file = backoff_dir + '/sing-box.pid';
let backoff_count_file = backoff_dir + '/crash_count.txt';
let backoff_crash_bin = backoff_dir + '/mock-crash-once.sh';
check(common.atomic_write(backoff_count_file, '0\n', 0644), 'init backoff_count_file');
check(common.atomic_write(backoff_crash_bin, sprintf(
	'#!/bin/sh\n' +
	'c=$(cat "%s" 2>/dev/null || echo 0)\n' +
	'printf "%%d\\n" "$((c + 1))" > "%s"\n' +
	'exit 1\n',
	backoff_count_file, backoff_count_file
), 0755), 'write backoff_crash_bin');

uloop.init();
let backoff_exit_code = null;
let backoff_proc = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	{
		...sup_env,
		NIMBUS_BIN_PATH: backoff_crash_bin,
		NIMBUS_WORK_DIR: backoff_dir,
		NIMBUS_PID_FILE: backoff_pid_file,
		NIMBUS_STATE_FILE: backoff_dir + '/state.json',
		NIMBUS_LOCK_FILE: backoff_dir + '/nimbus.lock',
		NIMBUS_LOG_FILE: backoff_dir + '/nimbus.log',
		NIMBUS_MAX_RETRIES: '3',
		NIMBUS_RETRY_BACKOFF_MS: '2000',
		NIMBUS_LOG_TIMER_MS: '60000'
	},
	(code) => {
		backoff_exit_code = code;
		uloop.end();
	}
);
let backoff_log_file = backoff_dir + '/nimbus.log';
let backoff_signaled = false;
let backoff_polls = 0;
let backoff_timer = null;
function check_backoff_and_stop() {
	backoff_polls++;
	let cnt = trim(fs.readfile(backoff_count_file) || '0');
	let log_txt = fs.readfile(backoff_log_file) || '';
	if (!backoff_signaled && cnt == '1' && fs.stat(backoff_pid_file) == null && index(log_txt, 'retry 1/3') >= 0) {
		backoff_signaled = true;
		backoff_timer = null;
		common.atomic_write(backoff_pid_file, self_pid + '\n', 0644);
		system([ '/bin/kill', '-TERM', '' + backoff_proc.pid() ]);
		return;
	}
	if (backoff_polls > 80) {
		backoff_timer = null;
		system([ '/bin/kill', '-KILL', '' + backoff_proc.pid() ]);
		uloop.end();
		return;
	}
	backoff_timer = uloop.timer(25, check_backoff_and_stop);
}
backoff_timer = uloop.timer(25, check_backoff_and_stop);
uloop.run();

check(backoff_signaled === true && backoff_exit_code == 0 &&
	trim(fs.readfile(backoff_pid_file) || '') == self_pid,
	'SIGTERM during retry backoff (child_pid == null) exits cleanly and preserves newer instance sing-box.pid');

// 18. Strict fail-fast when core.active_bin is empty (no implicit fallback to system or managed binaries)
let empty_core_dir = work_dir + '/empty_active_bin';
check(common.ensure_dir(empty_core_dir, 0755), 'create empty_core_dir');
let uci_empty_active =
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'p_mod'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\toption singbox_dns_port '5353'\n\n" +
	"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin ''\n\n" +
	"config profile 'p_mod'\n\toption name 'Modern'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'v114_modern.json'\n";
check(common.atomic_write(conf_dir + '/nimbus', uci_empty_active, 0644), 'write uci with empty core.active_bin');
let empty_core_env = {
	...wait_env,
	NIMBUS_BIN_PATH: '',
	NIMBUS_WORK_DIR: empty_core_dir,
	NIMBUS_RUNTIME_DIR: empty_core_dir,
	NIMBUS_STATE_FILE: empty_core_dir + '/state.json',
	NIMBUS_PID_FILE: empty_core_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: empty_core_dir + '/nimbus.lock',
	NIMBUS_CONFIG_FILE: empty_core_dir + '/config.json',
	NIMBUS_RULES_FILE: empty_core_dir + '/rules.nft',
	NIMBUS_LIST_SETS_FILE: empty_core_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: empty_core_dir + '/wan_sets.nft',
	NIMBUS_LOG_FILE: empty_core_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: empty_core_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: empty_core_dir + '/dns_backup.json',
	NIMBUS_PROFILE_PATH: fixture_profile
};
check(run_sup_cmd('--prepare-start', empty_core_env) == 1,
	'--prepare-start fails fast (exit 1) when core.active_bin is empty');
let st_empty_core = state_store.read(empty_core_env.NIMBUS_STATE_FILE);
check(st_empty_core?.state == 'lockdown' &&
	index(st_empty_core?.last_error || '', 'Core Management') >= 0,
	'--prepare-start with empty core.active_bin records Core Management guidance error without fallback');

// 19. sing-box cache.db persistence: restore on start, atomic write-back on --persist-cache/--stop, space & live-PID guards, and no write-back on crash
let cache_dir = work_dir + '/cache_persist';
let cache_etc_dir = work_dir + '/cache_etc';
check(common.ensure_dir(cache_dir, 0755), 'create cache_dir');
check(common.ensure_dir(cache_etc_dir, 0755), 'create cache_etc_dir');
let run_cache = cache_dir + '/cache.db';
let persist_cache = cache_etc_dir + '/cache.db';
let cache_pid_file = cache_dir + '/sing-box.pid';
let cache_log_file = cache_dir + '/nimbus.log';
let cache_cfg_file = cache_dir + '/config.json';
let cache_env = {
	...sup_env,
	NIMBUS_WORK_DIR: cache_dir,
	NIMBUS_RUNTIME_DIR: cache_dir,
	NIMBUS_CONFIG_FILE: cache_cfg_file,
	NIMBUS_PID_FILE: cache_pid_file,
	NIMBUS_STATE_FILE: cache_dir + '/state.json',
	NIMBUS_LOCK_FILE: cache_dir + '/nimbus.lock',
	NIMBUS_RULES_FILE: cache_dir + '/rules.nft',
	NIMBUS_LOG_FILE: cache_log_file,
	NIMBUS_CACHE_FILE: run_cache,
	NIMBUS_PERSIST_CACHE_FILE: persist_cache,
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_SKIP_ROUTES: '1',
	NIMBUS_SKIP_DNS_RELOAD: '1',
	NIMBUS_SKIP_CRON_SYNC: '1'
};

// 19a. Daemon startup restores persisted cache.db -> runtime cache.db when runtime file is absent
check(common.atomic_write(persist_cache, 'PERSISTED_SNAPSHOT_V1', 0600), 'seed persisted cache.db');
fs.unlink(run_cache);
let cache_mock_bin = cache_dir + '/mock-sb-cache.sh';
let cache_seen_file = cache_dir + '/seen_cache.txt';
check(common.atomic_write(cache_mock_bin, sprintf(
	'#!/bin/sh\n' +
	'cat "%s" > "%s" 2>/dev/null || true\n' +
	'printf "RUNTIME_UPDATED_V2" > "%s"\n' +
	'trap "exit 0" TERM INT\n' +
	'while :; do sleep 1; done\n',
	run_cache, cache_seen_file, run_cache
), 0755), 'write mock-sb-cache.sh');

uloop.init();
let cache_sup_rc = null;
let cache_sup_proc = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	{ ...cache_env, NIMBUS_BIN_PATH: cache_mock_bin, NIMBUS_LOG_TIMER_MS: '60000' },
	(code) => {
		cache_sup_rc = code;
		uloop.end();
	}
);
let cache_polls = 0;
let cache_timer = null;
function poll_cache_sup() {
	cache_polls++;
	if (fs.stat(cache_seen_file) != null && fs.stat(cache_pid_file) != null) {
		cache_timer = null;
		system([ '/bin/kill', '-TERM', '' + cache_sup_proc.pid() ]);
		return;
	}
	if (cache_polls > 60) {
		cache_timer = null;
		system([ '/bin/kill', '-KILL', '' + cache_sup_proc.pid() ]);
		uloop.end();
		return;
	}
	cache_timer = uloop.timer(30, poll_cache_sup);
}
cache_timer = uloop.timer(30, poll_cache_sup);
uloop.run();
check(cache_sup_rc == 0 && fs.readfile(cache_seen_file) == 'PERSISTED_SNAPSHOT_V1',
	'supervisor restores persisted cache.db into tmpfs before spawning sing-box');

// 19b. Existing runtime cache.db is NOT overwritten by older persisted snapshot on next start
check(fs.readfile(run_cache) == 'RUNTIME_UPDATED_V2', 'runtime cache.db holds updated content');
fs.unlink(cache_seen_file);
uloop.init();
let cache_sup_rc2 = null;
let cache_sup_proc2 = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	{ ...cache_env, NIMBUS_BIN_PATH: cache_mock_bin, NIMBUS_LOG_TIMER_MS: '60000' },
	(code) => {
		cache_sup_rc2 = code;
		uloop.end();
	}
);
let cache_polls2 = 0;
let cache_timer2 = null;
function poll_cache_sup2() {
	cache_polls2++;
	if (fs.stat(cache_seen_file) != null && fs.stat(cache_pid_file) != null) {
		cache_timer2 = null;
		system([ '/bin/kill', '-TERM', '' + cache_sup_proc2.pid() ]);
		return;
	}
	if (cache_polls2 > 60) {
		cache_timer2 = null;
		system([ '/bin/kill', '-KILL', '' + cache_sup_proc2.pid() ]);
		uloop.end();
		return;
	}
	cache_timer2 = uloop.timer(30, poll_cache_sup2);
}
cache_timer2 = uloop.timer(30, poll_cache_sup2);
uloop.run();
check(cache_sup_rc2 == 0 && fs.readfile(cache_seen_file) == 'RUNTIME_UPDATED_V2',
	'supervisor preserves existing runtime cache.db instead of overwriting with older flash snapshot');

// 19c. --persist-cache skips when PID is alive or when flash free space is insufficient
check(common.atomic_write(cache_pid_file, self_pid + '\n', 0644), 'seed live PID for --persist-cache guard');
check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0 &&
	fs.readfile(persist_cache) == 'PERSISTED_SNAPSHOT_V1',
	'--persist-cache skips write-back while sing-box PID is still alive');
fs.unlink(cache_pid_file);

check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '1024' }) == 0 &&
	fs.readfile(persist_cache) == 'PERSISTED_SNAPSHOT_V1' &&
	index(fs.readfile(cache_log_file) || '', 'insufficient free space') >= 0,
	'--persist-cache warns and skips write-back when free flash space is below file_size + 512KiB');

// 19d. --persist-cache atomically writes back with mode 0600 and skips unchanged SHA256 rewrite
check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0,
	'--persist-cache succeeds with sufficient flash space');
let st_persist = fs.lstat(persist_cache);
check(fs.readfile(persist_cache) == 'RUNTIME_UPDATED_V2' &&
	st_persist != null && (st_persist.mode & 0777) == 0600,
	'--persist-cache atomically writes runtime cache.db to flash with mode 0600');

check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0,
	'--persist-cache succeeds on unchanged content');
let st_persist_same = fs.lstat(persist_cache);
check(st_persist != null && st_persist.inode != null &&
	st_persist_same != null && st_persist_same.inode == st_persist.inode,
	'--persist-cache skips flash write when SHA256 matches existing persisted snapshot');

// 19e. --fail-handler and lockdown --stop do NOT write back dirty cache.db; running --stop writes back & unlinks tmpfs copy
check(common.atomic_write(run_cache, 'CRASH_DIRTY_V3', 0600), 'write dirty runtime cache.db before fail-handler');
check(run_sup_cmd('--fail-handler', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0 &&
	fs.readfile(persist_cache) == 'RUNTIME_UPDATED_V2',
	'--fail-handler does NOT write back runtime cache.db to flash');

check(run_sup_cmd('--stop', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0 &&
	fs.readfile(persist_cache) == 'RUNTIME_UPDATED_V2',
	'--stop from lockdown state does NOT write back dirty crash cache.db to flash');

check(state_store.write({ state: 'running', last_error: null, warnings: [] }, cache_env.NIMBUS_STATE_FILE),
	'seed running state before clean --stop');
check(common.atomic_write(run_cache, 'CLEAN_STOP_V4', 0600), 'write clean runtime cache.db before --stop');
check(run_sup_cmd('--stop', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '1024' }) == 0 &&
	fs.readfile(persist_cache) == 'RUNTIME_UPDATED_V2' &&
	fs.stat(run_cache) != null,
	'--stop with insufficient flash space preserves runtime cache.db in tmpfs');

check(state_store.write({ state: 'running', last_error: null, warnings: [] }, cache_env.NIMBUS_STATE_FILE),
	're-seed running state before clean --stop with space');
check(run_sup_cmd('--stop', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0 &&
	fs.readfile(persist_cache) == 'CLEAN_STOP_V4' &&
	fs.stat(run_cache) == null,
	'--stop from running state atomically writes back cache.db and unlinks tmpfs copy');

// 19f. Explicit absolute experimental.cache_file.path skips restore and write-back; --persist-cache honors nimbus.lock
check(common.write_json_atomic(cache_cfg_file, {
	experimental: { cache_file: { enabled: true, path: '/etc/nimbus/cache.db' } }
}, 0600), 'write config with explicit absolute cache_file.path');
check(common.atomic_write(run_cache, 'STALE_TMPFS_SHOULD_NOT_OVERWRITE', 0600), 'seed stale runtime cache.db');
check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760' }) == 0 &&
	fs.readfile(persist_cache) == 'CLEAN_STOP_V4',
	'--persist-cache skips write-back when config sets explicit absolute cache_file.path');
fs.unlink(run_cache);
fs.unlink(cache_seen_file);
uloop.init();
let cache_sup_rc3 = null;
let cache_sup_proc3 = uloop.process(
	'/usr/bin/ucode',
	[ '-S', '-L', nimbus_lib, sup_script ],
	{ ...cache_env, NIMBUS_BIN_PATH: cache_mock_bin, NIMBUS_LOG_TIMER_MS: '60000' },
	(code) => {
		cache_sup_rc3 = code;
		uloop.end();
	}
);
let cache_polls3 = 0;
let cache_timer3 = null;
function poll_cache_sup3() {
	cache_polls3++;
	if (fs.stat(cache_seen_file) != null && fs.stat(cache_pid_file) != null) {
		cache_timer3 = null;
		system([ '/bin/kill', '-TERM', '' + cache_sup_proc3.pid() ]);
		return;
	}
	if (cache_polls3 > 60) {
		cache_timer3 = null;
		system([ '/bin/kill', '-KILL', '' + cache_sup_proc3.pid() ]);
		uloop.end();
		return;
	}
	cache_timer3 = uloop.timer(30, poll_cache_sup3);
}
cache_timer3 = uloop.timer(30, poll_cache_sup3);
uloop.run();
check(cache_sup_rc3 == 0 && fs.readfile(cache_seen_file) == '',
	'supervisor skips restoring cache.db when config sets explicit absolute cache_file.path');
fs.unlink(cache_cfg_file);

check(common.atomic_write(run_cache, 'LOCKED_WRITE_V5', 0600), 'seed runtime cache.db for lock test');
let cache_held_lock = common.acquire_lock(0, cache_env.NIMBUS_LOCK_FILE);
check(cache_held_lock != null, 'acquire cache nimbus.lock');
check(run_sup_cmd('--persist-cache', { ...cache_env, NIMBUS_CACHE_FREE_BYTES: '10485760', NIMBUS_LOCK_TIMEOUT_MS: '50' }) == 0 &&
	fs.readfile(persist_cache) == 'CLEAN_STOP_V4',
	'--persist-cache honors nimbus.lock and skips write-back when lock is busy');
common.release_lock(cache_held_lock);

// 19g. Verify keep.d/nimbus sysupgrade registration
let keep_text = fs.readfile(repo_root + '/nimbus/files/lib/upgrade/keep.d/nimbus') || '';
check(index(keep_text, '/etc/nimbus/cache.db') >= 0,
	'lib/upgrade/keep.d/nimbus registers /etc/nimbus/cache.db for sysupgrade');

// 20. Fail-fast validation on illegal global.lan_interfaces entry
let bad_lan_dir = work_dir + '/bad_lan_uci';
check(common.ensure_dir(bad_lan_dir, 0755), 'create bad_lan_dir');
let bad_lan_state = bad_lan_dir + '/state.json';
check(common.atomic_write(conf_dir + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption lan_interfaces 'bad iface'\n",
	0644), 'write UCI with illegal global.lan_interfaces');
let bad_lan_rc = run_sup_cmd('--prepare-start', {
	...wait_env,
	NIMBUS_WORK_DIR: bad_lan_dir,
	NIMBUS_RUNTIME_DIR: bad_lan_dir,
	NIMBUS_STATE_FILE: bad_lan_state,
	NIMBUS_RULES_FILE: bad_lan_dir + '/rules.nft',
	NIMBUS_LOCK_FILE: bad_lan_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: bad_lan_dir + '/nimbus.log',
	NIMBUS_NFT_DRY_RUN: '1'
});
let bad_lan_st = state_store.read(bad_lan_state);
check(bad_lan_rc == 1 && bad_lan_st?.state == 'lockdown' &&
	index(bad_lan_st?.last_error || '', 'invalid global.lan_interfaces') >= 0,
	'supervisor --prepare-start fails fast on illegal global.lan_interfaces entry');

// 21. P1 #1 regression: waiting_upstream recheck_pre refreshes net_ctx + ubus_dump after sing-box check
let recheck_dir = work_dir + '/recheck_ubus';
check(common.ensure_dir(recheck_dir, 0755), 'create recheck_dir');
let recheck_ubus = recheck_dir + '/ubus_dump.json';
let recheck_resolv = recheck_dir + '/resolv.conf.auto';
let recheck_sb = recheck_dir + '/mock_singbox.sh';
check(common.write_json_atomic(recheck_ubus, {
	interface: [
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{ interface: 'wan', up: false }
	]
}, 0644), 'seed initial down wan ubus dump');
check(common.atomic_write(recheck_resolv, '# empty\n', 0644), 'seed empty resolv.conf.auto for recheck test');
check(common.atomic_write(recheck_sb,
	'#!/bin/sh\n' +
	'if [ "$1" = "version" ]; then\n' +
	'  echo "sing-box version 1.13.0"\n' +
	'  exit 0\n' +
	'fi\n' +
	'if [ "$1" = "check" ] && [ -n "${NIMBUS_UBUS_DUMP_FILE:-}" ]; then\n' +
	'  cat > "$NIMBUS_UBUS_DUMP_FILE" <<\'EOF\'\n' +
	'{"interface":[{"interface":"lan","up":true,"l3_device":"br-lan","ipv4-address":[{"address":"192.168.1.1","mask":24}]},{"interface":"wan","up":true,"l3_device":"eth1","ipv4-address":[{"address":"203.0.113.10","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"metric":0}],"dns-server":["202.96.128.86"]}]}\n' +
	'EOF\n' +
	'  exit 0\n' +
	'fi\n' +
	'exit 0\n',
	0755), 'write mock sing-box updating ubus dump during check');
check(common.atomic_write(conf_dir + '/nimbus', wait_uci_fc, 0644), 'restore valid waiting UCI for recheck test');
let recheck_env = {
	...wait_env,
	NIMBUS_WORK_DIR: recheck_dir,
	NIMBUS_RUNTIME_DIR: recheck_dir,
	NIMBUS_STATE_FILE: recheck_dir + '/state.json',
	NIMBUS_PID_FILE: recheck_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: recheck_dir + '/nimbus.lock',
	NIMBUS_CONFIG_FILE: recheck_dir + '/config.json',
	NIMBUS_RULES_FILE: recheck_dir + '/rules.nft',
	NIMBUS_LIST_SETS_FILE: recheck_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: recheck_dir + '/wan_sets.nft',
	NIMBUS_LOG_FILE: recheck_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: recheck_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: recheck_dir + '/dns_backup.json',
	NIMBUS_BIN_PATH: recheck_sb,
	NIMBUS_RESOLV_AUTO_PATH: recheck_resolv,
	NIMBUS_UBUS_DUMP_FILE: recheck_ubus
};
let recheck_rc = run_sup_cmd('--prepare-start', recheck_env);
let recheck_cfg = common.read_json(recheck_env.NIMBUS_CONFIG_FILE);
let recheck_st = state_store.read(recheck_env.NIMBUS_STATE_FILE);
check(recheck_rc == 0 && recheck_st?.state == 'running' &&
	recheck_st?.effective?.local_dns_server == '202.96.128.86' &&
	recheck_cfg?.dns?.servers?.[0]?.server == '202.96.128.86',
	'supervisor --prepare-start refreshes net_ctx and ubus_dump on waiting_upstream recheck_pre');

// 22. P1 #2 regression: --hotplug ifup syncs newly discovered WAN interfaces into state.json
check(common.write_json_atomic(recheck_ubus, {
	interface: [
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{ interface: 'wan', up: true, l3_device: 'eth1', 'ipv4-address': [ { address: '203.0.113.10', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 0 } ], 'dns-server': [ '202.96.128.86' ] },
		{ interface: 'wwan', up: true, l3_device: 'wwan0', 'ipv4-address': [ { address: '198.51.100.20', mask: 24 } ], route: [ { target: '0.0.0.0', mask: 0, metric: 20 } ] }
	]
}, 0644), 'update ubus dump with new wwan interface');
let hp_sync_rc = system([ '/usr/bin/env', ...map(keys(recheck_env), (k) => k + '=' + recheck_env[k]),
	'/usr/bin/ucode', '-S', '-L', nimbus_lib, sup_script, '--hotplug', 'ifup' ]);
let hp_sync_st = state_store.read(recheck_env.NIMBUS_STATE_FILE);
check(hp_sync_rc == 0 && hp_sync_st?.state == 'running' &&
	index(hp_sync_st?.effective?.wan_interfaces || [], 'wan') >= 0 &&
	index(hp_sync_st?.effective?.wan_interfaces || [], 'wwan') >= 0,
	'supervisor --hotplug ifup updates state.json effective.wan_interfaces when a new WAN appears');

// 23. NIMBUS_RUNTIME_DIR alone isolates all runtime files, work_dir, and cache.db
function run_sup_isolated(arg, env) {
	let code_out = null;
	uloop.process(
		'/usr/bin/ucode',
		[ '-S', '-L', nimbus_lib, sup_script, arg ],
		env,
		(c) => {
			code_out = c;
			uloop.end();
		}
	);
	uloop.run();
	return code_out;
}

let iso_dir = work_dir + '/runtime_dir_iso';
let iso_persist_cache = work_dir + '/runtime_dir_iso_persist.db';
check(common.ensure_dir(iso_dir, 0755), 'create iso_dir');
let had_default_state = (fs.stat(common.STATE_FILE) != null);
let had_default_pid = (fs.stat(common.PID_FILE) != null);
let iso_env = {
	PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
	NIMBUS_RUNTIME_DIR: iso_dir + '/',
	NIMBUS_UCI_CONFDIR: conf_dir,
	NIMBUS_UCI_SAVEDIR: save_dir,
	NIMBUS_BIN_PATH: recheck_sb,
	NIMBUS_PROFILE_PATH: wait_profile,
	NIMBUS_LOCAL_LISTS_DIR: local_lists_dir,
	NIMBUS_CACHE_LISTS_DIR: cache_lists_dir,
	NIMBUS_CRONTAB_FILE: crontab_file,
	NIMBUS_GROUP_FILE: default_group_file,
	NIMBUS_LOG_FILE: iso_dir + '/nimbus.log',
	NIMBUS_CHECK_DIR: iso_dir + '/check',
	NIMBUS_DNS_BACKUP_FILE: iso_dir + '/dns_backup.json',
	NIMBUS_PERSIST_CACHE_FILE: iso_persist_cache,
	NIMBUS_RESOLV_AUTO_PATH: recheck_resolv,
	NIMBUS_UBUS_DUMP_FILE: recheck_ubus,
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_SKIP_ROUTES: '1',
	NIMBUS_SKIP_DNS_RELOAD: '1',
	NIMBUS_SKIP_CRON_SYNC: '1'
};
check(run_sup_isolated('--prepare-start', iso_env) == 0 &&
	state_store.read(iso_dir + '/state.json')?.state == 'running' &&
	fs.stat(iso_dir + '/config.json') != null &&
	fs.stat(iso_dir + '/rules.nft') != null &&
	fs.stat(iso_dir + '/nimbus.lock') != null &&
	fs.stat(iso_dir + '/core.stamp') != null,
	'NIMBUS_RUNTIME_DIR alone isolates state/config/rules/lock/core.stamp even with trailing slash');
check(common.atomic_write(iso_dir + '/cache.db', 'ISO_CACHE_V1', 0600), 'seed isolated cache.db');
check(run_sup_isolated('--persist-cache', iso_env) == 0 &&
	fs.readfile(iso_persist_cache) == 'ISO_CACHE_V1',
	'NIMBUS_RUNTIME_DIR alone isolates work_dir and runtime cache.db');
check(common.atomic_write(iso_dir + '/sing-box.pid', '999999\n', 0644), 'seed isolated pid file');
check(run_sup_isolated('--stop', iso_env) == 0 &&
	fs.stat(iso_dir + '/sing-box.pid') == null &&
	state_store.read(iso_dir + '/state.json')?.state == 'stopped',
	'NIMBUS_RUNTIME_DIR alone isolates pid cleanup and stop state');
if (!had_default_state)
	check(fs.stat(common.STATE_FILE) == null, 'NIMBUS_RUNTIME_DIR isolation leaves default STATE_FILE untouched');
if (!had_default_pid)
	check(fs.stat(common.PID_FILE) == null, 'NIMBUS_RUNTIME_DIR isolation leaves default PID_FILE untouched');

// 24. Early-boot guard (--boot-guard + /etc/init.d/nimbus-guard)
let bg_dir = work_dir + '/boot_guard';
check(common.ensure_dir(bg_dir, 0755), 'create bg_dir');
let bg_env = {
	...iso_env,
	NIMBUS_RUNTIME_DIR: bg_dir,
	NIMBUS_LOG_FILE: bg_dir + '/nimbus.log',
	NIMBUS_DNS_BACKUP_FILE: bg_dir + '/dns_backup.json',
	NIMBUS_NFT_DRY_RUN: '0',
	NIMBUS_NFT_CHECK_ONLY: '0'
};
check(common.atomic_write(conf_dir + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n", 0644),
	'write enabled=1 fail_open=0 UCI for boot-guard');
check(run_sup_isolated('--boot-guard', bg_env) == 0, '--boot-guard loads live static guard table');
let bg_st = state_store.read(bg_dir + '/state.json');
let bg_rules = fs.readfile(bg_dir + '/rules.nft') || '';
check(bg_st?.state == 'preparing' && bg_st?.static_guard === true &&
	index(bg_rules, 'chain input_guard_dns {') >= 0 &&
	index(bg_rules, 'chain forward_guard {') >= 0 &&
	nft.table_exists({ nft_bin: nft_bin }) === true,
	'--boot-guard installs live static guard table (input_guard_dns + forward_guard) and writes state=preparing static_guard=true');
check(run_sup_isolated('--stop', bg_env) == 0 && nft.table_exists({ nft_bin: nft_bin }) === false,
	'--stop cleanly removes boot-guard static table');

// --boot-guard is a no-op when disabled or fail_open=1
check(common.atomic_write(conf_dir + '/nimbus',
	"config main 'global'\n\toption enabled '0'\n\toption fail_open '0'\n", 0644),
	'write enabled=0 UCI for boot-guard no-op check');
check(run_sup_isolated('--boot-guard', bg_env) == 0 && nft.table_exists({ nft_bin: nft_bin }) === false,
	'--boot-guard is a no-op when global.enabled=0');

check(common.atomic_write(conf_dir + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '1'\n", 0644),
	'write fail_open=1 UCI for boot-guard no-op check');
check(run_sup_isolated('--boot-guard', bg_env) == 0 && nft.table_exists({ nft_bin: nft_bin }) === false,
	'--boot-guard is a no-op when global.fail_open=1');

let guard_init_txt = fs.readfile(repo_root + '/nimbus/files/etc/init.d/nimbus-guard') || '';
let postinst_pos = index(makefile_text, 'define Package/nimbus/postinst');
let postinst_tail = (postinst_pos >= 0) ? substr(makefile_text, postinst_pos) : '';
let postinst_end = index(postinst_tail, '\nendef');
let postinst_blk = (postinst_end >= 0) ? substr(postinst_tail, 0, postinst_end) : '';
check(index(guard_init_txt, 'START=18') >= 0 &&
	index(guard_init_txt, '/etc/init.d/nimbus enabled') >= 0 &&
	index(guard_init_txt, '--boot-guard') >= 0 &&
	index(makefile_text, '$(INSTALL_BIN) ./files/etc/init.d/nimbus-guard $(1)/etc/init.d/nimbus-guard') >= 0 &&
	index(postinst_blk, '[ -x /etc/init.d/nimbus-guard ] && /etc/init.d/nimbus-guard enable >/dev/null 2>&1 || true') >= 0 &&
	index(postinst_blk, '/etc/init.d/nimbus enabled') < 0,
	'init.d/nimbus-guard runs at START=18, checks nimbus enabled, calls --boot-guard, and is installed & unconditionally enabled in Makefile postinst');

// 25. Regression: live reload hitting enter_waiting_upstream() then failing on recheck_post build MUST NOT falsely preserve state=running (rc=13)
let race_dir = work_dir + '/recheck_post_fail';
check(common.ensure_dir(race_dir, 0755), 'create race_dir');
let race_resolv = race_dir + '/resolv.conf.auto';
let race_ubus = race_dir + '/ubus_down.json';
let race_sb = race_dir + '/mock_sb_race.sh';
let race_cnt_file = race_dir + '/check_cnt.txt';
let race_nft_mock = race_dir + '/mock_nft_race.sh';
check(common.atomic_write(race_resolv, '# empty\n', 0644), 'seed empty race resolv');
check(common.write_json_atomic(race_ubus, {
	interface: [
		{ interface: 'lan', up: true, l3_device: 'br-lan', 'ipv4-address': [ { address: '192.168.1.1', mask: 24 } ] },
		{ interface: 'wan', up: false }
	]
}, 0644), 'seed down wan ubus dump for race test');
check(common.atomic_write(race_cnt_file, '0\n', 0644), 'init race check counter');
// First sing-box check succeeds (so waiting_upstream triggers enter_waiting_upstream); mock nft writes WAN DNS to resolv.conf.auto
// during static guard apply so recheck_post fires; second sing-box check fails -> MUST exit 1 + state=lockdown static_guard=true!
check(common.atomic_write(race_sb, sprintf(
	'#!/bin/sh\n' +
	'if [ "$1" = "version" ]; then echo "sing-box version 1.13.0"; exit 0; fi\n' +
	'if [ "$1" = "check" ]; then\n' +
	'  n=$(cat "%s" 2>/dev/null || echo 0)\n' +
	'  n=$((n + 1))\n' +
	'  printf "%%s\\n" "$n" > "%s"\n' +
	'  if [ "$n" -ge 2 ]; then echo "simulated second check error" >&2; exit 1; fi\n' +
	'  exit 0\n' +
	'fi\n' +
	'exit 0\n',
	race_cnt_file, race_cnt_file
), 0755), 'write mock_sb_race.sh');
check(common.atomic_write(race_nft_mock, sprintf(
	'#!/bin/sh\n' +
	'printf "nameserver 202.96.128.86\\n" > "%s"\n' +
	'exit 0\n',
	race_resolv
), 0755), 'write mock_nft_race.sh');
check(common.atomic_write(conf_dir + '/nimbus', wait_uci_fc, 0644), 'seed fail_open=0 UCI for recheck_post race test');
check(state_store.write({ state: 'running', static_guard: false, last_error: null, warnings: [] }, race_dir + '/state.json'),
	'seed live running state before recheck_post race test');
check(common.atomic_write(race_dir + '/sing-box.pid', self_pid + '\n', 0644), 'seed live pid for recheck_post race test');
let race_rc = run_sup_isolated('--prepare-reload', {
	...iso_env,
	NIMBUS_RUNTIME_DIR: race_dir,
	NIMBUS_LOG_FILE: race_dir + '/nimbus.log',
	NIMBUS_DNS_BACKUP_FILE: race_dir + '/dns_backup.json',
	NIMBUS_BIN_PATH: race_sb,
	NIMBUS_PROFILE_PATH: wait_profile,
	NIMBUS_RESOLV_AUTO_PATH: race_resolv,
	NIMBUS_UBUS_DUMP_FILE: race_ubus,
	NIMBUS_NFT_DRY_RUN: '0',
	NIMBUS_NFT_CHECK_ONLY: '0',
	NFT_BIN: race_nft_mock
});
let race_st = state_store.read(race_dir + '/state.json');
check(race_rc == 1 && race_st?.state == 'lockdown' && race_st?.static_guard === true &&
	index(race_st?.last_error || '', 'simulated second check error') >= 0,
	'live reload failing after enter_waiting_upstream() clears has_healthy_live and exits 1 in static_guard lockdown (not false rc=13 running)');

// 16. Switching active_profile from comp_a -> comp_b clears stale state.json.composer on lockdown and stop
let sc_dir = work_dir + '/stale_comp_dir';
let sc_conf = work_dir + '/stale_comp_conf';
let sc_comps = work_dir + '/stale_comps';
for (let d in [ sc_dir, sc_conf, sc_comps ])
	check(common.ensure_dir(d, 0755), 'create stale composer test dir');
let sc_uci =
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'comp_b'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config core 'core'\n\toption bin_dir '/etc/nimbus/bin'\n\toption active_bin ''\n\n" +
	"config composer 'comp_a'\n\toption name 'Comp A'\n\toption filename 'comp_a.json'\n\n" +
	"config composer 'comp_b'\n\toption name 'Comp B'\n\toption filename 'comp_b.json'\n";
check(common.atomic_write(sc_conf + '/nimbus', sc_uci, 0644), 'seed stale composer switch UCI');
let stale_summary = { initialized: true, node_sets: 2, extracted_nodes: 42, groups: 3, manual_outbounds: 1, inbounds: 1, dns_servers: 2, route_rules: 5, rule_sets: 3 };
let sc_env = {
	...iso_env,
	NIMBUS_UCI_CONFDIR: sc_conf,
	NIMBUS_UCI_SAVEDIR: work_dir + '/stale_comp_save',
	NIMBUS_COMPOSERS_DIR: sc_comps,
	NIMBUS_RUNTIME_DIR: sc_dir,
	NIMBUS_STATE_FILE: sc_dir + '/state.json',
	NIMBUS_PID_FILE: sc_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: sc_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: sc_dir + '/nimbus.log',
	NIMBUS_DNS_BACKUP_FILE: sc_dir + '/dns_backup.json',
	NIMBUS_BIN_PATH: work_dir + '/missing-sing-box',
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_NFT_CHECK_ONLY: '0'
};
check(state_store.write({
	state: 'running',
	active_profile: 'comp_a',
	active_kind: 'composer',
	active_name: 'Comp A',
	composer: stale_summary,
	warnings: [],
	last_error: null
}, sc_dir + '/state.json'), 'seed comp_a running state');
let sc_fail_rc = run_sup_isolated('--prepare-start', sc_env);
let sc_lock_st = state_store.read(sc_dir + '/state.json');
check(sc_fail_rc == 1 && sc_lock_st?.active_profile == 'comp_b' && sc_lock_st?.composer == null,
	'apply_standby_state clears stale comp_a composer summary after switching active_profile to comp_b');
check(state_store.write({
	state: 'running',
	active_profile: 'comp_a',
	active_kind: 'composer',
	active_name: 'Comp A',
	composer: stale_summary,
	warnings: [],
	last_error: null
}, sc_dir + '/state.json'), 're-seed comp_a running state before --stop');
run_sup_isolated('--stop', sc_env);
let sc_stop_st = state_store.read(sc_dir + '/state.json');
check(sc_stop_st?.state == 'stopped' && sc_stop_st?.active_profile == 'comp_b' && sc_stop_st?.composer == null,
	'cmd_stop clears stale comp_a composer summary after switching active_profile to comp_b');

// --persist-cache skips write-back when state.json is in lockdown
let ld_persist = work_dir + '/ld_persist_cache.db';
let ld_run = work_dir + '/ld_run_cache.db';
let ld_state = sc_dir + '/ld_state.json';
let ld_cfg = sc_dir + '/ld_config.json';
common.atomic_write(ld_run, 'CRASHED_CACHE_DATA', 0600);
common.atomic_write(ld_persist, 'GOOD_CACHE_DATA', 0600);
common.write_json_atomic(ld_cfg, { experimental: { cache_file: { enabled: true, path: 'cache.db' } } }, 0600);
state_store.write({ state: 'lockdown', warnings: [], last_error: 'crash' }, ld_state);
let ld_rc = run_sup_isolated('--persist-cache', {
	...sc_env,
	NIMBUS_STATE_FILE: ld_state,
	NIMBUS_CONFIG_FILE: ld_cfg,
	NIMBUS_RUNTIME_CACHE_FILE: ld_run,
	NIMBUS_PERSIST_CACHE_FILE: ld_persist,
	NIMBUS_CACHE_FREE_BYTES: '10485760'
});
check(ld_rc == 0 && fs.readfile(ld_persist) == 'GOOD_CACHE_DATA',
	'--persist-cache skips persisting cache.db when state is lockdown');

// Live reload with invalid dns.mode preserves healthy running service (EXIT_PRESERVE_LIVE_FAIL=13)
let dp_dir = work_dir + '/dns_precheck';
let dp_conf = dp_dir + '/conf';
let dp_save = dp_dir + '/save';
let dp_profs = dp_dir + '/profs';
let dp_bin = dp_dir + '/sing-box';
let dp_state = dp_dir + '/state.json';
let dp_pid = dp_dir + '/sing-box.pid';
let dp_rules = dp_dir + '/rules.nft';
for (let d in [ dp_dir, dp_conf, dp_save, dp_profs ])
	common.ensure_dir(d, 0755);
common.atomic_write(dp_bin, '#!/bin/sh\nif [ "$1" = "version" ]; then echo "sing-box version 1.14.4"; exit 0; fi\nexit 0\n', 0755);
common.write_json_atomic(dp_profs + '/main.json', {
	log: { level: 'warn' },
	inbounds: [],
	outbounds: [ { type: 'direct', tag: 'direct' } ],
	route: { rules: [] }
}, 0600);
common.atomic_write(dp_conf + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption active_profile 'p_main'\n\n" +
	"config proxy 'proxy'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_custom'\n\n" +
	"config profile 'p_main'\n\toption name 'Main'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'main.json'\n",
	0644);
common.atomic_write(dp_pid, self_pid + '\n', 0644);
state_store.write({ state: 'running', topology: 'main', warnings: [], last_error: null }, dp_state);
let dp_rc = run_sup_isolated('--prepare-reload', {
	...iso_env,
	NIMBUS_UCI_CONFDIR: dp_conf,
	NIMBUS_UCI_SAVEDIR: dp_save,
	NIMBUS_PROFILES_DIR: dp_profs,
	NIMBUS_RUNTIME_DIR: dp_dir,
	NIMBUS_STATE_FILE: dp_state,
	NIMBUS_PID_FILE: dp_pid,
	NIMBUS_LOCK_FILE: dp_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: dp_dir + '/nimbus.log',
	NIMBUS_RULES_FILE: dp_rules,
	NIMBUS_CONFIG_FILE: dp_dir + '/config.json',
	NIMBUS_BIN_PATH: dp_bin,
	NIMBUS_SKIP_ROUTES: '1',
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_NFT_CHECK_ONLY: '0'
});
let dp_after = state_store.read(dp_state);
check(dp_rc == common.EXIT_PRESERVE_LIVE_FAIL &&
	dp_after?.state == 'running' &&
	fs.stat(dp_rules) == null &&
	index(dp_after?.last_error || '', 'custom_servers') >= 0,
	'live reload with empty dnsmasq_custom custom_servers returns EXIT_PRESERVE_LIVE_FAIL without touching rules.nft');

// Hotplug unhealable missing table triggers stop_daemon on mock init_script
let hp_dir = work_dir + '/hp_stop_daemon';
let hp_init = hp_dir + '/init.sh';
let hp_trace = hp_dir + '/init.trace';
let hp_nft = hp_dir + '/nft.sh';
common.ensure_dir(hp_dir, 0755);
common.atomic_write(hp_init, '#!/bin/sh\necho "$1" >> "' + hp_trace + '"\nexit 0\n', 0755);
common.atomic_write(hp_nft, '#!/bin/sh\nexit 1\n', 0755);
state_store.write({ state: 'running', topology: 'main', static_guard: false, warnings: [], last_error: null }, hp_dir + '/state.json');
let hp_rc = run_sup_isolated('--hotplug', {
	...sc_env,
	NIMBUS_RUNTIME_DIR: hp_dir,
	NIMBUS_STATE_FILE: hp_dir + '/state.json',
	NIMBUS_PID_FILE: hp_dir + '/sing-box.pid',
	NIMBUS_LOCK_FILE: hp_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: hp_dir + '/nimbus.log',
	NIMBUS_RULES_FILE: hp_dir + '/rules.nft',
	NIMBUS_INIT_SCRIPT: hp_init,
	NIMBUS_NFT_BIN: hp_nft,
	NIMBUS_NFT_DRY_RUN: '0',
	NIMBUS_NFT_CHECK_ONLY: '0',
	NIMBUS_SKIP_HOTPLUG_RELOAD: '0',
	NIMBUS_SKIP_ROUTES: '1'
});
check(hp_rc == 0 && index(fs.readfile(hp_trace) || '', 'stop_daemon') >= 0,
	'hotplug unhealable missing table invokes init.d stop_daemon');

// 19. Runtime proxy_mark & route_table pinning across preserved-live reload failure, ACL hot-reload, and hotplug ensure_routes
let pm_dir = work_dir + '/proxy_mark_pin';
let pm_conf = pm_dir + '/etc_config';
let pm_save = pm_dir + '/tmp_uci';
let pm_profs = pm_dir + '/profiles';
let pm_state = pm_dir + '/state.json';
let pm_pid = pm_dir + '/sing-box.pid';
let pm_rules = pm_dir + '/rules.nft';
let pm_bin = pm_dir + '/mock-sing-box.sh';
common.ensure_dir(pm_conf, 0755);
common.ensure_dir(pm_save, 0755);
common.ensure_dir(pm_profs, 0755);
common.atomic_write(pm_bin, '#!/bin/sh\nif [ "$1" = "version" ]; then echo "sing-box version 1.14.4"; exit 0; fi\nexit 0\n', 0755);
common.write_json_atomic(pm_profs + '/main.json', {
	inbounds: [],
	outbounds: [ { type: 'direct', tag: 'direct' } ],
	route: { rules: [] }
}, 0600);
common.atomic_write(pm_conf + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption proxy_local '1'\n\toption active_profile 'p_main'\n\n" +
	"config proxy 'proxy'\n\toption outbound_mark '0xff'\n\toption proxy_mark '0x2'\n\toption route_table '102'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config profile 'p_main'\n\toption name 'Main'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'main.json'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n",
	0644);
let pm_env = {
	...iso_env,
	NIMBUS_UCI_CONFDIR: pm_conf,
	NIMBUS_UCI_SAVEDIR: pm_save,
	NIMBUS_PROFILES_DIR: pm_profs,
	NIMBUS_RUNTIME_DIR: pm_dir,
	NIMBUS_STATE_FILE: pm_state,
	NIMBUS_PID_FILE: pm_pid,
	NIMBUS_LOCK_FILE: pm_dir + '/nimbus.lock',
	NIMBUS_LOG_FILE: pm_dir + '/nimbus.log',
	NIMBUS_RULES_FILE: pm_rules,
	NIMBUS_LIST_SETS_FILE: pm_dir + '/list_sets.nft',
	NIMBUS_WAN_SETS_FILE: pm_dir + '/wan_sets.nft',
	NIMBUS_CONFIG_FILE: pm_dir + '/config.json',
	NIMBUS_ROUTE_STATE_FILE: pm_dir + '/route_state.json',
	NIMBUS_SYSCTL_BACKUP_FILE: pm_dir + '/sysctl_backup.json',
	NIMBUS_BIN_PATH: pm_bin,
	NIMBUS_SKIP_ROUTES: '1',
	NIMBUS_NFT_DRY_RUN: '1',
	NIMBUS_NFT_CHECK_ONLY: '0'
};
check(run_sup_isolated('--prepare-start', pm_env) == 0, 'prepare-start succeeds with proxy_mark=0x2 route_table=102');
let pm_st1 = state_store.read(pm_state);
check(pm_st1?.effective?.proxy_mark == '0x2' && pm_st1?.effective?.route_table == 102,
	'state.json.effective persists runtime proxy_mark=0x2 and route_table=102');

// Now mutate UCI proxy_mark -> 0x9 and route_table -> 109 while breaking DNS config so live reload preserves old service
common.atomic_write(pm_pid, self_pid + '\n', 0644);
common.atomic_write(pm_conf + '/nimbus',
	"config main 'global'\n\toption enabled '1'\n\toption fail_open '0'\n\toption proxy_local '1'\n\toption active_profile 'p_main'\n\n" +
	"config proxy 'proxy'\n\toption outbound_mark '0xff'\n\toption proxy_mark '0x9'\n\toption route_table '109'\n\toption redirect_port '7891'\n\toption tproxy_port '7892'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_custom'\n\n" +
	"config profile 'p_main'\n\toption name 'Main'\n\toption type 'local'\n\toption as_config '1'\n\toption filename 'main.json'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config access_rule 'r_byp'\n\toption enabled '1'\n\toption match_type 'ip'\n\toption proto 'all'\n\tlist ips '8.8.8.8'\n\toption policy 'bypass'\n",
	0644);
check(run_sup_isolated('--prepare-reload', pm_env) == common.EXIT_PRESERVE_LIVE_FAIL,
	'failed live reload preserves running service with effective proxy_mark=0x2 route_table=102');

// ACL hot-reload must keep live proxy_mark=0x2 (NOT unapplied UCI 0x9)
let pm_acl_res = am.reload_access_control(null, {
	uci_confdir: pm_conf,
	uci_savedir: pm_save,
	state_file: pm_state,
	rules_file: pm_rules,
	list_sets_file: pm_dir + '/list_sets.nft',
	skip_dns: true,
	skip_ubus: true,
	skip_network_uci: true,
	nft_dry_run: true,
	net_ctx: { topology: 'main', lan_interfaces: [ 'lan' ], lan_ifaces: [ 'br-lan' ], lan_v4: [ '192.168.1.0/24' ], lan_v6: [], wan_interfaces: [ 'wan' ], wan_v4: [], wan_v6: [] }
});
let pm_rules_after = fs.readfile(pm_rules) || '';
check(pm_acl_res.ok === true &&
	index(pm_rules_after, 'meta mark set 0x2') >= 0 &&
	index(pm_rules_after, 'meta mark set 0x9') < 0,
	'ACL hot-reload keeps runtime state.effective.proxy_mark=0x2 instead of unapplied UCI 0x9');

// Verify config_builder rejects invalid proxy.route_table fail-fast
let bad_rt_res = cb.build_config({
	uci: {
		global: { active_profile: 'p_main', proxy_mode: 'tproxy_redirect' },
		proxy: { outbound_mark: '0xff', proxy_mark: '0x1', route_table: '300', redirect_port: '7891', tproxy_port: '7892' },
		dns: { mode: 'none' },
		profile: { '.type': 'profile', name: 'Main', type: 'local', as_config: '1', filename: 'main.json' }
	},
	profile_path: pm_profs + '/main.json',
	output_path: pm_dir + '/bad_rt.json',
	skip_check: true,
	core_version: '1.14.4',
	core_release_type: 'stable'
});
check(bad_rt_res.ok === false && bad_rt_res.code == common.ERR_VALIDATE_FAILED &&
	index(bad_rt_res.error, 'route_table') >= 0,
	'config_builder rejects out-of-range proxy.route_table with E_VALIDATE_FAILED');

// Hotplug ensure_routes must pin runtime state.effective (0x2 / table 102) instead of unapplied UCI 0x9 / 109
let pm_hp_rc = run_sup_isolated('--hotplug', {
	...pm_env,
	NIMBUS_SKIP_ROUTES: '0',
	NIMBUS_SKIP_HOTPLUG_RELOAD: '1'
});
let pm_rt_state = common.read_json(pm_dir + '/route_state.json');
route.cleanup_routes({
	uci_confdir: pm_conf,
	uci_savedir: pm_save,
	route_state_path: pm_dir + '/route_state.json',
	sysctl_backup_path: pm_dir + '/sysctl_backup.json',
	proxy_mark: '0x2',
	route_table: '102'
});
check(pm_hp_rc == 0 && pm_rt_state?.proxy_mark == '0x2' && pm_rt_state?.route_table == '102',
	'hotplug ensure_routes repairs policy routes using runtime state.effective (0x2 / table 102) instead of unapplied UCI (0x9 / 109)');

// supervisor.uc ALLOWED_MODS smoke test: every allowlisted module loads and every load_mod('...') call is allowlisted
let sup_src = fs.readfile(repo_root + '/nimbus/files/usr/share/nimbus/supervisor.uc') || '';
let sam_start = index(sup_src, 'const ALLOWED_MODS = {');
let sam_tail = (sam_start >= 0) ? substr(sup_src, sam_start) : '';
let sam_len = (sam_start >= 0) ? index(sam_tail, '};') : -1;
check(sam_start >= 0 && sam_len > 0, 'supervisor.uc declares ALLOWED_MODS');
let sup_allowed = {};
for (let line in split(substr(sam_tail, 0, sam_len), '\n')) {
	let mm = match(trim(line), /^([a-z0-9_]+)[ \t]*:[ \t]*true/);
	if (mm)
		sup_allowed[mm[1]] = true;
}
check(length(keys(sup_allowed)) == 11, 'supervisor.uc ALLOWED_MODS lists all 11 lazy-loaded modules');
for (let mname in keys(sup_allowed)) {
	let mod_obj = loadstring(sprintf("import * as m from '%s'; return m;", mname))();
	check(type(mod_obj) == 'object', sprintf('supervisor ALLOWED_MODS module "%s" loads cleanly', mname));
}
let rem = sup_src;
let calls_checked = 0;
while (true) {
	let idx = index(rem, "load_mod('");
	if (idx < 0)
		break;
	rem = substr(rem, idx + 10);
	let qend = index(rem, "')");
	if (qend > 0) {
		let ref_mod = substr(rem, 0, qend);
		check(exists(sup_allowed, ref_mod), sprintf('supervisor.uc load_mod(%s) is in ALLOWED_MODS', ref_mod));
		calls_checked++;
		rem = substr(rem, qend + 2);
	}
}
check(calls_checked >= 15, 'supervisor.uc load_mod() scan verified active lazy call sites');

printf('test_supervisor.uc: %d assertions passed\n', passed);
