#!/usr/bin/ucode
'use strict';

import * as rctx from 'runtime_ctx';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

// 1. env_int parsing
check(rctx.env_int('__NIMBUS_MISSING_ENV__', 42) == 42, 'env_int returns fallback when unset');

// 2. from_env derives runtime paths, savedir, and acl_conf_dir consistently
let custom_ctx = rctx.from_env({
	uci_confdir: '/tmp/nb-uci',
	state_file: '/tmp/nb-run/state.json',
	local_lists_dir: '/tmp/nb-lists/local',
	cache_lists_dir: '/tmp/nb-lists/cache',
	core_task_file: '/tmp/nb-run/task.json',
	core_work_dir: '/tmp/nb-core-work',
	upload_bin_path: '/tmp/nb-up.bin',
	skip_dns_reload: true,
	skip_ubus: true,
	list_sets_file: '/tmp/nb-run/list_sets.nft',
	crontab_file: '/tmp/nb-cron'
});
check(custom_ctx.uci_savedir == '/tmp/nb-uci/.uci', 'from_env derives uci_savedir from uci_confdir');
check(custom_ctx.runtime_dir == '/tmp/nb-run', 'from_env derives runtime_dir from explicit state_file');
check(custom_ctx.runtime_cache_file == '/tmp/nb-run/cache.db', 'from_env derives runtime_cache_file from work_dir');
check(custom_ctx.acl_conf_dir == null, 'from_env leaves acl_conf_dir null when only state_file is overridden');
check(custom_ctx.nft_bin == '/usr/sbin/nft', 'from_env defaults nft_bin to /usr/sbin/nft');

let rt_override_ctx = rctx.from_env({ runtime_dir: '/tmp/nb-rt', skip_routes: true });
check(rt_override_ctx.acl_conf_dir == '/tmp/nb-rt/dnsmasq.d', 'from_env derives acl_conf_dir when runtime_dir is explicitly set');
check(rt_override_ctx.skip_dns_reload === true && rt_override_ctx.skip_hotplug_reload === true,
	'from_env cascades skip_routes to skip_dns_reload and skip_hotplug_reload');

// 3. to_worker_opts maps canonical keys and renames without legacy aliases
let wopts = rctx.to_worker_opts(custom_ctx);
check(wopts.list_sets_file == '/tmp/nb-run/list_sets.nft' && !exists(wopts, 'list_sets_path'),
	'to_worker_opts passes canonical list_sets_file without list_sets_path alias');
check(wopts.local_dir == '/tmp/nb-lists/local' && wopts.cache_dir == '/tmp/nb-lists/cache' &&
	wopts.task_file == '/tmp/nb-run/task.json' && wopts.work_dir == '/tmp/nb-core-work' &&
	wopts.upload_bin_path == '/tmp/nb-up.bin' && wopts.skip_ubus === true && wopts.skip_dns_reload === true,
	'to_worker_opts applies all renamed keys and true-only flags');
check(rctx.from_env({}).core_work_dir === null,
	'from_env defaults core_work_dir to null so install_core allocates a unique work directory');

// 4. to_child_env exports canonical env vars
let cenv = rctx.to_child_env(custom_ctx);
check(cenv.NIMBUS_UCI_CONFDIR == '/tmp/nb-uci' &&
	cenv.NIMBUS_UCI_SAVEDIR == '/tmp/nb-uci/.uci' &&
	cenv.NIMBUS_STATE_FILE == '/tmp/nb-run/state.json' &&
	cenv.NIMBUS_LIST_SETS_FILE == '/tmp/nb-run/list_sets.nft' &&
	cenv.NIMBUS_CRONTAB_FILE == '/tmp/nb-cron' &&
	cenv.NIMBUS_SKIP_DNS_RELOAD == '1',
	'to_child_env exports canonical NIMBUS_* environment variables');

// 5. Falsy non-null values, empty/relative state_file, and explicit false override precedence
let edge_ctx = rctx.from_env({
	state_file: 'relative.json',
	dnsmasq_has_nftset: false,
	same_fs: false,
	tmp_free_bytes: 0,
	bin_dir: '',
	skip_routes: true,
	skip_dns_reload: false,
	crontab_file: '/tmp/custom-cron'
});
check(edge_ctx.runtime_dir == '/var/run/nimbus', 'from_env ignores relative state_file when deriving runtime_dir');
check(edge_ctx.skip_dns_reload === false, 'from_env honors explicit skip_dns_reload=false over skip_routes=true');
check(edge_ctx.skip_cron_sync === false, 'from_env honors ov.crontab_file when computing skip_cron_sync');

let empty_state_ctx = rctx.from_env({ state_file: '   ' });
check(empty_state_ctx.state_file == '/var/run/nimbus/state.json', 'from_env falls back on blank state_file');

let edge_wopts = rctx.to_worker_opts(edge_ctx);
check(edge_wopts.dnsmasq_has_nftset === false &&
	edge_wopts.same_fs === false &&
	edge_wopts.tmp_free_bytes === 0 &&
	!exists(edge_wopts, 'bin_dir'),
	'to_worker_opts preserves false/0 values and omits empty string keys');

let edge_env = rctx.to_child_env(edge_ctx);
check(!exists(edge_env, 'NIMBUS_BIN_DIR') && !exists(edge_env, 'NIMBUS_SKIP_DNS_RELOAD'),
	'to_child_env omits empty/false keys');

let split_ctx = rctx.from_env({ runtime_dir: '/tmp/rt-a', work_dir: '/tmp/wk-b' });
check(split_ctx.config_file == '/tmp/rt-a/config.json' && split_ctx.runtime_cache_file == '/tmp/wk-b/cache.db',
	'from_env separates runtime_dir (config/pid/state) from work_dir (cache.db)');

printf('test_runtime_ctx.uc: %d assertions passed\n', passed);
