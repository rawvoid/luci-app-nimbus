'use strict';

import * as fs from 'fs';
import * as common from 'common';

const WORKER_COPY_KEYS = [
	'state_file',
	'pid_file',
	'lock_file',
	'config_file',
	'rules_file',
	'list_sets_file',
	'composers_dir',
	'profiles_dir',
	'check_dir',
	'init_script',
	'nft_bin',
	'nft_dry_run',
	'nft_check_only',
	'uci_confdir',
	'uci_savedir',
	'acl_conf_dir',
	'dnsmasq_bin',
	'dnsmasq_init',
	'dnsmasq_has_nftset',
	'bin_dir',
	'bin_path',
	'curl_bin',
	'openwrt_arch',
	'openwrt_release_path',
	'release_json',
	'stable_release_json',
	'prerelease_release_json',
	'tmp_free_bytes',
	'target_free_bytes',
	'tmp_free_kb',
	'target_free_kb',
	'same_fs',
	'resolv_auto_path',
	'ubus_dump',
	'proc_route_path',
	'wan_dns_servers'
];

const WORKER_RENAME_KEYS = [
	[ 'local_lists_dir', 'local_dir' ],
	[ 'cache_lists_dir', 'cache_dir' ],
	[ 'core_task_file', 'task_file' ],
	[ 'core_work_dir', 'work_dir' ],
	[ 'upload_bin_path', 'upload_path' ]
];

const WORKER_TRUE_FLAG_KEYS = [
	[ 'skip_dns_reload', 'skip_dns_reload' ],
	[ 'skip_dns_test', 'skip_dns_test' ],
	[ 'skip_reload', 'skip_reload' ],
	[ 'disable_ubus', 'skip_ubus' ]
];

const CHILD_ENV_MAP = [
	[ 'uci_confdir', 'NIMBUS_UCI_CONFDIR' ],
	[ 'uci_savedir', 'NIMBUS_UCI_SAVEDIR' ],
	[ 'state_file', 'NIMBUS_STATE_FILE' ],
	[ 'lock_file', 'NIMBUS_LOCK_FILE' ],
	[ 'config_file', 'NIMBUS_CONFIG_FILE' ],
	[ 'rules_file', 'NIMBUS_RULES_FILE' ],
	[ 'list_sets_file', 'NIMBUS_LIST_SETS_FILE' ],
	[ 'pid_file', 'NIMBUS_PID_FILE' ],
	[ 'runtime_cache_file', 'NIMBUS_CACHE_FILE' ],
	[ 'persist_cache_file', 'NIMBUS_PERSIST_CACHE_FILE' ],
	[ 'log_file', 'NIMBUS_LOG_FILE' ],
	[ 'composers_dir', 'NIMBUS_COMPOSERS_DIR' ],
	[ 'profiles_dir', 'NIMBUS_PROFILES_DIR' ],
	[ 'bin_dir', 'NIMBUS_BIN_DIR' ],
	[ 'bin_path', 'NIMBUS_BIN_PATH' ],
	[ 'check_dir', 'NIMBUS_CHECK_DIR' ],
	[ 'local_lists_dir', 'NIMBUS_LOCAL_LISTS_DIR' ],
	[ 'cache_lists_dir', 'NIMBUS_CACHE_LISTS_DIR' ],
	[ 'acl_conf_dir', 'NIMBUS_ACL_CONF_DIR' ],
	[ 'dnsmasq_bin', 'NIMBUS_DNSMASQ_BIN' ],
	[ 'dnsmasq_init', 'NIMBUS_DNSMASQ_INIT' ],
	[ 'crontab_file', 'NIMBUS_CRONTAB_FILE' ],
	[ 'resolv_auto_path', 'NIMBUS_RESOLV_AUTO_PATH' ]
];

function env_int(name, fallback) {
	let raw = getenv(name);
	if (type(raw) != 'string' || !match(trim(raw), /^[0-9]+$/))
		return fallback;
	let n = int(trim(raw), 10);
	return (!common.isnan(n) && n >= 0) ? n : fallback;
}

function from_env(overrides) {
	let ov = (type(overrides) == 'object') ? overrides : {};
	let env_work = common.normalize_dir(ov.work_dir ?? getenv('NIMBUS_WORK_DIR'));
	let env_runtime = common.normalize_dir(ov.runtime_dir ?? getenv('NIMBUS_RUNTIME_DIR'));
	let raw_state = ov.state_file ?? getenv('NIMBUS_STATE_FILE');
	let explicit_state = (type(raw_state) == 'string' && length(trim(raw_state)) > 0) ? trim(raw_state) : null;
	let runtime_dir = env_runtime || env_work ||
		((explicit_state && substr(explicit_state, 0, 1) == '/') ? fs.dirname(explicit_state) : common.RUN_DIR);
	let work_dir = env_work || runtime_dir;
	let uci_confdir = ov.uci_confdir ?? getenv('NIMBUS_UCI_CONFDIR') ?? null;
	let uci_savedir = ov.uci_savedir ?? getenv('NIMBUS_UCI_SAVEDIR') ??
		(uci_confdir ? (uci_confdir + '/.uci') : null);
	let repo_root = getenv('NIMBUS_REPO_ROOT');
	let default_lib = repo_root ? (repo_root + '/nimbus/files/usr/share/nimbus') : '/usr/share/nimbus';
	let state_file = explicit_state ?? common.run_path(runtime_dir, common.STATE_FILE);
	let raw_nftset_env = getenv('NIMBUS_DNSMASQ_HAS_NFTSET');
	let nftset_override = (type(ov.dnsmasq_has_nftset) == 'bool')
		? ov.dnsmasq_has_nftset
		: ((raw_nftset_env == '1') ? true : ((raw_nftset_env == '0') ? false : null));
	let skip_routes = (ov.skip_routes != null)
		? (ov.skip_routes === true)
		: (getenv('NIMBUS_SKIP_ROUTES') == '1');

	return {
		uci_confdir: uci_confdir,
		uci_savedir: uci_savedir,
		runtime_dir: runtime_dir,
		work_dir: work_dir,
		state_file: state_file,
		runtime_cache_file: ov.runtime_cache_file ?? getenv('NIMBUS_CACHE_FILE') ?? common.run_path(work_dir, common.RUNTIME_CACHE_FILE),
		persist_cache_file: ov.persist_cache_file ?? getenv('NIMBUS_PERSIST_CACHE_FILE') ?? common.PERSIST_CACHE_FILE,
		core_stamp_file: ov.core_stamp_file ?? getenv('NIMBUS_CORE_STAMP_FILE') ?? common.run_path(runtime_dir, common.CORE_STAMP_FILE),
		config_file: ov.config_file ?? getenv('NIMBUS_CONFIG_FILE') ?? common.run_path(runtime_dir, common.CONFIG_FILE),
		rules_file: ov.rules_file ?? getenv('NIMBUS_RULES_FILE') ?? common.run_path(runtime_dir, common.RULES_NFT_FILE),
		list_sets_file: ov.list_sets_file ?? getenv('NIMBUS_LIST_SETS_FILE') ?? common.run_path(runtime_dir, common.LIST_SETS_NFT_FILE),
		wan_sets_file: ov.wan_sets_file ?? getenv('NIMBUS_WAN_SETS_FILE') ?? common.run_path(runtime_dir, common.WAN_SETS_NFT_FILE),
		route_state_path: ov.route_state_path ?? common.run_path(runtime_dir, common.ROUTE_STATE_FILE),
		sysctl_backup_path: ov.sysctl_backup_path ?? common.run_path(runtime_dir, common.SYSCTL_BACKUP_FILE),
		pid_file: ov.pid_file ?? getenv('NIMBUS_PID_FILE') ?? common.run_path(runtime_dir, common.PID_FILE),
		lock_file: ov.lock_file ?? getenv('NIMBUS_LOCK_FILE') ?? common.run_path(runtime_dir, common.LOCK_FILE),
		log_file: ov.log_file ?? getenv('NIMBUS_LOG_FILE') ?? common.LOG_FILE,
		profile_path: ov.profile_path ?? getenv('NIMBUS_PROFILE_PATH') ?? null,
		composers_dir: ov.composers_dir ?? getenv('NIMBUS_COMPOSERS_DIR') ?? common.COMPOSERS_DIR,
		profiles_dir: ov.profiles_dir ?? getenv('NIMBUS_PROFILES_DIR') ?? common.PROFILES_DIR,
		local_lists_dir: ov.local_lists_dir ?? getenv('NIMBUS_LOCAL_LISTS_DIR') ?? common.LOCAL_LISTS_DIR,
		cache_lists_dir: ov.cache_lists_dir ?? getenv('NIMBUS_CACHE_LISTS_DIR') ?? common.CACHE_LISTS_DIR,
		dns_backup_file: ov.dns_backup_file ?? getenv('NIMBUS_DNS_BACKUP_FILE') ?? common.DNS_BACKUP_FILE,
		acl_conf_dir: ov.acl_conf_dir ?? getenv('NIMBUS_ACL_CONF_DIR') ??
			(((env_runtime || env_work) && runtime_dir != common.RUN_DIR) ? ((runtime_dir == '/' ? '' : runtime_dir) + '/dnsmasq.d') : null),
		dnsmasq_bin: ov.dnsmasq_bin ?? getenv('NIMBUS_DNSMASQ_BIN') ?? null,
		dnsmasq_init: ov.dnsmasq_init ?? getenv('NIMBUS_DNSMASQ_INIT') ?? null,
		dnsmasq_has_nftset: nftset_override,
		skip_dns_reload: (ov.skip_dns_reload != null)
			? (ov.skip_dns_reload === true)
			: (getenv('NIMBUS_SKIP_DNS_RELOAD') == '1' || skip_routes),
		skip_dns_test: (ov.skip_dns_test === true),
		core_task_file: ov.core_task_file ?? getenv('NIMBUS_CORE_TASK_FILE') ?? common.CORE_TASK_FILE,
		upload_profile_path: ov.upload_profile_path ?? getenv('NIMBUS_UPLOAD_PROFILE_PATH') ?? common.UPLOAD_PROFILE_PATH,
		upload_list_path: ov.upload_list_path ?? getenv('NIMBUS_UPLOAD_LIST_PATH') ?? common.UPLOAD_LIST_PATH,
		upload_bin_path: ov.upload_bin_path ?? getenv('NIMBUS_UPLOAD_BIN_PATH') ?? common.UPLOAD_BIN_PATH,
		crontab_file: ov.crontab_file ?? getenv('NIMBUS_CRONTAB_FILE') ?? common.CRONTABS_ROOT,
		check_dir: ov.check_dir ?? getenv('NIMBUS_CHECK_DIR') ?? common.CHECK_DIR,
		core_work_dir: ov.core_work_dir ?? getenv('NIMBUS_CORE_WORK_DIR') ?? '/tmp/nimbus-core-dl',
		init_script: ov.init_script ?? getenv('NIMBUS_INIT_SCRIPT') ?? '/etc/init.d/nimbus',
		cron_init: ov.cron_init ?? getenv('NIMBUS_CRON_INIT') ?? '/etc/init.d/cron',
		nft_bin: ov.nft_bin ?? getenv('NFT_BIN') ?? '/usr/sbin/nft',
		ucode_bin: ov.ucode_bin ?? getenv('NIMBUS_UCODE_BIN') ?? '/usr/bin/ucode',
		lib_dir: ov.lib_dir ?? getenv('NIMBUS_LIB_DIR') ?? default_lib,
		ubus_socket: ov.ubus_socket ?? getenv('UBUS_SOCKET') ?? null,
		bin_dir: ov.bin_dir ?? getenv('NIMBUS_BIN_DIR') ?? null,
		bin_path: ov.bin_path ?? getenv('NIMBUS_BIN_PATH') ?? null,
		curl_bin: ov.curl_bin ?? getenv('NIMBUS_CURL_BIN') ?? null,
		openwrt_arch: ov.openwrt_arch ?? getenv('NIMBUS_OPENWRT_ARCH') ?? null,
		openwrt_release_path: ov.openwrt_release_path ?? getenv('NIMBUS_OPENWRT_RELEASE') ?? null,
		release_json: ov.release_json ?? null,
		stable_release_json: ov.stable_release_json ?? null,
		prerelease_release_json: ov.prerelease_release_json ?? null,
		tmp_free_bytes: ov.tmp_free_bytes ?? null,
		target_free_bytes: ov.target_free_bytes ?? null,
		tmp_free_kb: ov.tmp_free_kb ?? null,
		target_free_kb: ov.target_free_kb ?? null,
		same_fs: ov.same_fs ?? null,
		nft_dry_run: (ov.nft_dry_run != null) ? (ov.nft_dry_run === true) : (getenv('NIMBUS_NFT_DRY_RUN') == '1'),
		nft_check_only: (ov.nft_check_only != null) ? (ov.nft_check_only === true) : (getenv('NIMBUS_NFT_CHECK_ONLY') == '1'),
		skip_nft: (ov.skip_nft != null) ? (ov.skip_nft === true) : (getenv('NIMBUS_SKIP_NFT') == '1'),
		skip_core_probe: (ov.skip_core_probe === true),
		skip_cron_reload: (ov.skip_cron_reload != null) ? (ov.skip_cron_reload === true) : (getenv('NIMBUS_SKIP_CRON_RELOAD') == '1'),
		skip_reload: (ov.skip_reload != null) ? (ov.skip_reload === true) : (getenv('NIMBUS_SKIP_RELOAD') == '1'),
		skip_routes: skip_routes,
		skip_hotplug_reload: (ov.skip_hotplug_reload != null)
			? (ov.skip_hotplug_reload === true)
			: (getenv('NIMBUS_SKIP_HOTPLUG_RELOAD') == '1' ||
				(getenv('NIMBUS_SKIP_HOTPLUG_RELOAD') != '0' && skip_routes)),
		skip_cron_sync: (ov.skip_cron_sync != null)
			? (ov.skip_cron_sync === true)
			: (getenv('NIMBUS_SKIP_CRON_SYNC') == '1' ||
				(getenv('NIMBUS_SKIP_CRON_SYNC') != '0' && !ov.crontab_file && !getenv('NIMBUS_CRONTAB_FILE') && skip_routes)),
		disable_ubus: (ov.disable_ubus === true),
		mock_counters: ov.mock_counters ?? null,
		mock_core_info: ov.mock_core_info ?? null,
		mock_core_check: ov.mock_core_check ?? null,
		resolv_auto_path: ov.resolv_auto_path ?? getenv('NIMBUS_RESOLV_AUTO_PATH') ?? null,
		ubus_dump_file: ov.ubus_dump_file ?? getenv('NIMBUS_UBUS_DUMP_FILE') ?? null,
		ubus_dump: ov.ubus_dump ?? null,
		proc_route_path: ov.proc_route_path ?? getenv('NIMBUS_PROC_ROUTE_PATH') ?? null,
		group_file: ov.group_file ?? getenv('NIMBUS_GROUP_FILE') ?? null,
		wan_dns_servers: ov.wan_dns_servers ?? null
	};
}

function to_worker_opts(ctx) {
	let opts = {};
	for (let k in WORKER_COPY_KEYS) {
		if (ctx[k] != null && ctx[k] !== '')
			opts[k] = ctx[k];
	}
	for (let pair in WORKER_RENAME_KEYS) {
		if (ctx[pair[0]] != null && ctx[pair[0]] !== '')
			opts[pair[1]] = ctx[pair[0]];
	}
	for (let pair in WORKER_TRUE_FLAG_KEYS) {
		if (ctx[pair[0]] === true)
			opts[pair[1]] = true;
	}
	return opts;
}

function to_child_env(ctx) {
	let env = {
		PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
		TMPDIR: getenv('TMPDIR') || '/tmp'
	};
	for (let pair in CHILD_ENV_MAP) {
		if (ctx[pair[0]])
			env[pair[1]] = ctx[pair[0]];
	}
	if (ctx.skip_dns_reload)
		env.NIMBUS_SKIP_DNS_RELOAD = '1';
	return env;
}

export {
	env_int,
	from_env,
	to_worker_opts,
	to_child_env
};
