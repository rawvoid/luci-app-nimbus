'use strict';

import * as fs from 'fs';
import * as uci from 'uci';
import * as ubus from 'ubus';
import * as uloop from 'uloop';
import * as common from 'nimbus.common';
import * as net from 'nimbus.network';
import * as cb from 'nimbus.config_builder';
import * as cc from 'nimbus.config_composer';
import * as lu from 'nimbus.list_updater';
import * as pu from 'nimbus.profile_updater';
import * as cm from 'nimbus.core_manager';

const LOG_READ_DEFAULT_LINES = 200;
const LOG_READ_MAX_LINES = 2000;
const CORE_STALE_SEC = 120;

let shared_ubus = null;
let in_flight_write = false;
let core_task_running = false;
let active_jobs = {};
let job_seq = 0;

function get_cfg() {
	let ov = (type(global?.__nimbus_rpc_cfg) == 'object') ? global.__nimbus_rpc_cfg : {};
	let uci_confdir = ov.uci_confdir ?? getenv('NIMBUS_UCI_CONFDIR') ?? null;
	let uci_savedir = ov.uci_savedir ?? getenv('NIMBUS_UCI_SAVEDIR') ??
		(uci_confdir ? (uci_confdir + '/.uci') : null);
	let repo_root = getenv('NIMBUS_REPO_ROOT');
	let default_lib = repo_root ? (repo_root + '/nimbus/files/usr/share/nimbus') : '/usr/share/nimbus';
	let state_file = ov.state_file ?? getenv('NIMBUS_STATE_FILE') ?? common.STATE_FILE;

	return {
		uci_confdir: uci_confdir,
		uci_savedir: uci_savedir,
		state_file: state_file,
		runtime_cache_file: ov.runtime_cache_file ?? getenv('NIMBUS_CACHE_FILE') ?? common.run_path(fs.dirname(state_file), common.RUNTIME_CACHE_FILE),
		persist_cache_file: ov.persist_cache_file ?? getenv('NIMBUS_PERSIST_CACHE_FILE') ?? common.PERSIST_CACHE_FILE,
		config_file: ov.config_file ?? getenv('NIMBUS_CONFIG_FILE') ?? common.CONFIG_FILE,
		rules_file: ov.rules_file ?? getenv('NIMBUS_RULES_FILE') ?? common.RULES_NFT_FILE,
		list_sets_file: ov.list_sets_file ?? getenv('NIMBUS_LIST_SETS_FILE') ?? common.LIST_SETS_NFT_FILE,
		pid_file: ov.pid_file ?? getenv('NIMBUS_PID_FILE') ?? common.PID_FILE,
		lock_file: ov.lock_file ?? getenv('NIMBUS_LOCK_FILE') ?? common.LOCK_FILE,
		log_file: ov.log_file ?? getenv('NIMBUS_LOG_FILE') ?? common.LOG_FILE,
		composers_dir: ov.composers_dir ?? getenv('NIMBUS_COMPOSERS_DIR') ?? common.COMPOSERS_DIR,
		profiles_dir: ov.profiles_dir ?? getenv('NIMBUS_PROFILES_DIR') ?? common.PROFILES_DIR,
		local_lists_dir: ov.local_lists_dir ?? getenv('NIMBUS_LOCAL_LISTS_DIR') ?? common.LOCAL_LISTS_DIR,
		cache_lists_dir: ov.cache_lists_dir ?? getenv('NIMBUS_CACHE_LISTS_DIR') ?? common.CACHE_LISTS_DIR,
		acl_conf_dir: ov.acl_conf_dir ?? getenv('NIMBUS_ACL_CONF_DIR') ?? null,
		dnsmasq_bin: ov.dnsmasq_bin ?? getenv('NIMBUS_DNSMASQ_BIN') ?? null,
		dnsmasq_init: ov.dnsmasq_init ?? getenv('NIMBUS_DNSMASQ_INIT') ?? null,
		dnsmasq_has_nftset: ov.dnsmasq_has_nftset ?? null,
		skip_dns_reload: (ov.skip_dns_reload === true || getenv('NIMBUS_SKIP_DNS_RELOAD') == '1'),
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
		skip_nft: (ov.skip_nft === true || getenv('NIMBUS_SKIP_NFT') == '1'),
		skip_core_probe: (ov.skip_core_probe === true),
		skip_cron_reload: (ov.skip_cron_reload === true || getenv('NIMBUS_SKIP_CRON_RELOAD') == '1'),
		skip_reload: (ov.skip_reload === true || getenv('NIMBUS_SKIP_RELOAD') == '1'),
		disable_ubus: (ov.disable_ubus === true),
		mock_counters: ov.mock_counters ?? null,
		mock_service_list: ov.mock_service_list ?? null,
		mock_core_info: ov.mock_core_info ?? null,
		mock_core_check: ov.mock_core_check ?? null,
		resolv_auto_path: ov.resolv_auto_path ?? getenv('NIMBUS_RESOLV_AUTO_PATH') ?? null,
		ubus_dump: ov.ubus_dump ?? null,
		proc_route_path: ov.proc_route_path ?? null,
		wan_dns_servers: ov.wan_dns_servers ?? null
	};
}

function fail(code, error, extra) {
	return {
		ok: false,
		code: code || common.ERR_INTERNAL,
		error: error || 'unexpected error',
		...(extra || {})
	};
}

function to_bool(val, fallback) {
	if (val === true || val === '1' || val === 1)
		return true;
	if (val === false || val === '0' || val === 0)
		return false;
	return fallback;
}

function to_uci_bool(val, fallback) {
	return to_bool(val, fallback) ? '1' : '0';
}

function is_valid_section_id(id) {
	return (type(id) == 'string' && match(id, /^[A-Za-z0-9_]+$/) != null);
}

function is_http_url(url) {
	return (type(url) == 'string' && match(trim(url), /^https?:\/\/[^ \t\r\n]+$/) != null);
}

function parse_int_range(val, min_v, max_v) {
	let n = null;
	if (type(val) == 'int') {
		n = val;
	} else if (type(val) == 'string' && match(trim(val), /^[0-9]+$/)) {
		n = int(trim(val), 10);
		if (common.isnan(n))
			n = null;
	}
	if (n == null || n < min_v || n > max_v)
		return null;
	return n;
}

function make_unique_section_id(uci_cfg, preferred, prefix) {
	let base = lc(replace(trim('' + (preferred || '')), /\.[^.]+$/, ''));
	base = replace(base, /[^a-z0-9_]+/g, '_');
	base = replace(base, /^_+|_+$/g, '');
	if (length(base) == 0)
		base = prefix;
	if (!match(base, /^[a-z_]/))
		base = prefix + '_' + base;

	let cand = base;
	let seq = 2;
	while (exists(uci_cfg, cand)) {
		cand = sprintf('%s_%d', base, seq);
		seq++;
	}
	return cand;
}

function open_uci(cfg) {
	if (cfg.uci_confdir) {
		common.ensure_dir(cfg.uci_confdir, 0755);
		let nimbus_file = cfg.uci_confdir + '/nimbus';
		if (!fs.stat(nimbus_file))
			common.atomic_write(nimbus_file, '', 0644);
	}
	if (cfg.uci_savedir)
		common.ensure_dir(cfg.uci_savedir, 0755);
	return (cfg.uci_confdir || cfg.uci_savedir)
		? uci.cursor(cfg.uci_confdir, cfg.uci_savedir)
		: uci.cursor();
}

function read_uci(cfg) {
	return common.uci_get_all('nimbus', cfg.uci_confdir, cfg.uci_savedir);
}

function build_worker_opts(cfg) {
	let opts = {
		state_file: cfg.state_file,
		pid_file: cfg.pid_file,
		lock_file: cfg.lock_file,
		config_file: cfg.config_file,
		rules_file: cfg.rules_file,
		list_sets_path: cfg.list_sets_file,
		composers_dir: cfg.composers_dir,
		profiles_dir: cfg.profiles_dir,
		local_dir: cfg.local_lists_dir,
		cache_dir: cfg.cache_lists_dir,
		task_file: cfg.core_task_file,
		check_dir: cfg.check_dir,
		work_dir: cfg.core_work_dir,
		init_script: cfg.init_script,
		nft_bin: cfg.nft_bin,
		nft_dry_run: cfg.nft_dry_run,
		nft_check_only: cfg.nft_check_only
	};
	if (cfg.uci_confdir)
		opts.uci_confdir = cfg.uci_confdir;
	if (cfg.uci_savedir)
		opts.uci_savedir = cfg.uci_savedir;
	if (cfg.acl_conf_dir)
		opts.acl_conf_dir = cfg.acl_conf_dir;
	if (cfg.dnsmasq_bin)
		opts.dnsmasq_bin = cfg.dnsmasq_bin;
	if (cfg.dnsmasq_init)
		opts.dnsmasq_init = cfg.dnsmasq_init;
	if (type(cfg.dnsmasq_has_nftset) == 'bool')
		opts.dnsmasq_has_nftset = cfg.dnsmasq_has_nftset;
	if (cfg.skip_dns_reload)
		opts.skip_dns_reload = true;
	if (cfg.skip_dns_test)
		opts.skip_dns_test = true;
	if (cfg.bin_dir)
		opts.bin_dir = cfg.bin_dir;
	if (cfg.bin_path)
		opts.bin_path = cfg.bin_path;
	if (cfg.upload_bin_path)
		opts.upload_path = cfg.upload_bin_path;
	if (cfg.curl_bin)
		opts.curl_bin = cfg.curl_bin;
	if (cfg.openwrt_arch)
		opts.openwrt_arch = cfg.openwrt_arch;
	if (cfg.openwrt_release_path)
		opts.openwrt_release_path = cfg.openwrt_release_path;
	if (cfg.release_json != null)
		opts.release_json = cfg.release_json;
	if (cfg.stable_release_json != null)
		opts.stable_release_json = cfg.stable_release_json;
	if (cfg.prerelease_release_json != null)
		opts.prerelease_release_json = cfg.prerelease_release_json;
	if (cfg.tmp_free_bytes != null)
		opts.tmp_free_bytes = cfg.tmp_free_bytes;
	if (cfg.target_free_bytes != null)
		opts.target_free_bytes = cfg.target_free_bytes;
	if (cfg.tmp_free_kb != null)
		opts.tmp_free_kb = cfg.tmp_free_kb;
	if (cfg.target_free_kb != null)
		opts.target_free_kb = cfg.target_free_kb;
	if (cfg.same_fs != null)
		opts.same_fs = cfg.same_fs;
	if (cfg.skip_reload)
		opts.skip_reload = true;
	if (cfg.resolv_auto_path)
		opts.resolv_auto_path = cfg.resolv_auto_path;
	if (cfg.ubus_dump != null)
		opts.ubus_dump = cfg.ubus_dump;
	if (cfg.proc_route_path != null)
		opts.proc_route_path = cfg.proc_route_path;
	if (cfg.wan_dns_servers != null)
		opts.wan_dns_servers = cfg.wan_dns_servers;
	if (cfg.disable_ubus)
		opts.skip_ubus = true;
	return opts;
}

function build_child_env(cfg) {
	let env = {
		PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
		TMPDIR: getenv('TMPDIR') || '/tmp'
	};
	if (cfg.uci_confdir)
		env.NIMBUS_UCI_CONFDIR = cfg.uci_confdir;
	if (cfg.uci_savedir)
		env.NIMBUS_UCI_SAVEDIR = cfg.uci_savedir;
	if (cfg.state_file)
		env.NIMBUS_STATE_FILE = cfg.state_file;
	if (cfg.lock_file)
		env.NIMBUS_LOCK_FILE = cfg.lock_file;
	if (cfg.config_file)
		env.NIMBUS_CONFIG_FILE = cfg.config_file;
	if (cfg.rules_file)
		env.NIMBUS_RULES_FILE = cfg.rules_file;
	if (cfg.list_sets_file)
		env.NIMBUS_LIST_SETS_FILE = cfg.list_sets_file;
	if (cfg.pid_file)
		env.NIMBUS_PID_FILE = cfg.pid_file;
	if (cfg.runtime_cache_file)
		env.NIMBUS_CACHE_FILE = cfg.runtime_cache_file;
	if (cfg.persist_cache_file)
		env.NIMBUS_PERSIST_CACHE_FILE = cfg.persist_cache_file;
	if (cfg.log_file)
		env.NIMBUS_LOG_FILE = cfg.log_file;
	if (cfg.composers_dir)
		env.NIMBUS_COMPOSERS_DIR = cfg.composers_dir;
	if (cfg.profiles_dir)
		env.NIMBUS_PROFILES_DIR = cfg.profiles_dir;
	if (cfg.bin_dir)
		env.NIMBUS_BIN_DIR = cfg.bin_dir;
	if (cfg.bin_path)
		env.NIMBUS_BIN_PATH = cfg.bin_path;
	if (cfg.check_dir)
		env.NIMBUS_CHECK_DIR = cfg.check_dir;
	if (cfg.local_lists_dir)
		env.NIMBUS_LOCAL_LISTS_DIR = cfg.local_lists_dir;
	if (cfg.cache_lists_dir)
		env.NIMBUS_CACHE_LISTS_DIR = cfg.cache_lists_dir;
	if (cfg.acl_conf_dir)
		env.NIMBUS_ACL_CONF_DIR = cfg.acl_conf_dir;
	if (cfg.dnsmasq_bin)
		env.NIMBUS_DNSMASQ_BIN = cfg.dnsmasq_bin;
	if (cfg.dnsmasq_init)
		env.NIMBUS_DNSMASQ_INIT = cfg.dnsmasq_init;
	if (cfg.skip_dns_reload)
		env.NIMBUS_SKIP_DNS_RELOAD = '1';
	if (cfg.crontab_file)
		env.NIMBUS_CRONTAB_FILE = cfg.crontab_file;
	if (cfg.resolv_auto_path)
		env.NIMBUS_RESOLV_AUTO_PATH = cfg.resolv_auto_path;
	return env;
}

function get_ubus_conn(cfg) {
	if (cfg.disable_ubus)
		return null;
	if (!shared_ubus) {
		try {
			shared_ubus = cfg.ubus_socket ? ubus.connect(cfg.ubus_socket) : ubus.connect();
		} catch (e) {
			shared_ubus = null;
		}
	}
	return shared_ubus;
}

function run_detached(cmd, argv, env, on_exit) {
	let jid = ++job_seq;
	let job = { proc: null };
	active_jobs[jid] = job;
	job.proc = uloop.process(cmd, argv, env, (rc) => {
		delete active_jobs[jid];
		if (type(on_exit) == 'function') {
			try {
				on_exit(rc);
			} catch (e) {
			}
		}
	});
	if (!job.proc) {
		delete active_jobs[jid];
		return false;
	}
	return true;
}

function run_async_manual(req, cfg, cmd, argv, on_done, on_cleanup) {
	let jid = ++job_seq;
	let job = { proc: null, defer: null };
	active_jobs[jid] = job;
	let replied = false;
	function reply_once(obj) {
		if (!replied) {
			replied = true;
			req.reply(obj);
		}
	}
	function cleanup_once() {
		if (type(on_cleanup) == 'function') {
			try {
				on_cleanup();
			} catch (e) {
			}
		}
	}

	if (!cfg.disable_ubus) {
		let conn = get_ubus_conn(cfg);
		if (conn) {
			job.defer = conn.defer('luci.nimbus', 'core_task_status', {}, () => {
				job.defer = null;
			});
			if (!job.defer) {
				try {
					shared_ubus.disconnect();
				} catch (e) {
				}
				shared_ubus = null;
				conn = get_ubus_conn(cfg);
				if (conn) {
					job.defer = conn.defer('luci.nimbus', 'core_task_status', {}, () => {
						job.defer = null;
					});
				}
			}
		}
		if (!job.defer) {
			delete active_jobs[jid];
			cleanup_once();
			return { started: false, deferred: null, reply: fail(common.ERR_INTERNAL, 'failed to defer ubus request') };
		}
	}

	job.proc = uloop.process(cmd, argv, build_child_env(cfg), (rc) => {
		delete active_jobs[jid];
		try {
			on_done(rc, reply_once);
		} catch (e) {
			cleanup_once();
			reply_once(fail(common.ERR_INTERNAL, '' + (e?.message || e)));
		}
	});

	if (!job.proc) {
		delete active_jobs[jid];
		if (job.defer && type(job.defer.abort) == 'function') {
			try {
				job.defer.abort();
			} catch (e) {
			}
		}
		job.defer = null;
		let sync_reply = null;
		try {
			on_done(-1, (obj) => {
				sync_reply = obj;
			});
		} catch (e) {
			cleanup_once();
			sync_reply = fail(common.ERR_INTERNAL, '' + (e?.message || e));
		}
		if (sync_reply == null) {
			cleanup_once();
			sync_reply = fail(common.ERR_INTERNAL, 'failed to spawn async process');
		}
		return { started: false, deferred: null, reply: sync_reply };
	}

	return { started: true, deferred: job.defer, reply: null };
}

function run_async(req, cfg, cmd, argv, on_done, on_cleanup) {
	return run_async_manual(req, cfg, cmd, argv, (rc, reply_once) => {
		reply_once(on_done(rc));
	}, on_cleanup);
}

function create_tmp_json_path(prefix) {
	let tmp_dir = getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);
	job_seq++;
	let pid = fs.readlink('/proc/self') || '0';
	return sprintf('%s/%s.%s.%d.json', tmp_dir, prefix, pid, job_seq);
}

function run_ucode_worker_manual(req, cfg, op, worker_args, on_result, on_cleanup) {
	let args_path = create_tmp_json_path('nimbus-rpc-args');
	let out_path = create_tmp_json_path('nimbus-rpc-out');

	if (!common.write_json_atomic(args_path, worker_args || {}, 0600)) {
		fs.unlink(args_path);
		let sync_reply = null;
		try {
			on_result(fail(common.ERR_INTERNAL, 'failed to stage worker arguments'), -1, (obj) => {
				sync_reply = obj;
			});
		} catch (e) {
			if (type(on_cleanup) == 'function') {
				try {
					on_cleanup();
				} catch (e2) {
				}
			}
			sync_reply = fail(common.ERR_INTERNAL, '' + (e?.message || e));
		}
		if (sync_reply == null) {
			if (type(on_cleanup) == 'function') {
				try {
					on_cleanup();
				} catch (e2) {
				}
			}
			sync_reply = fail(common.ERR_INTERNAL, 'failed to stage worker arguments');
		}
		return { started: false, deferred: null, reply: sync_reply };
	}

	let worker_cleanup = () => {
		fs.unlink(args_path);
		fs.unlink(out_path);
		if (type(on_cleanup) == 'function')
			on_cleanup();
	};

	let ar = run_async_manual(req, cfg, cfg.ucode_bin,
		[ '-S', '-L', cfg.lib_dir, cfg.lib_dir + '/rpc_worker.uc', op, args_path, out_path ],
		(rc, reply_once) => {
			let res = common.read_json(out_path);
			fs.unlink(args_path);
			fs.unlink(out_path);
			on_result(res, rc, reply_once);
		},
		worker_cleanup
	);
	if (!ar.started) {
		fs.unlink(args_path);
		fs.unlink(out_path);
	}
	return ar;
}

function spawn_subworker(cfg, op, worker_args, on_done) {
	let args_path = create_tmp_json_path('nimbus-rpc-args');
	let out_path = create_tmp_json_path('nimbus-rpc-out');
	if (!common.write_json_atomic(args_path, worker_args || {}, 0600)) {
		fs.unlink(args_path);
		on_done(fail(common.ERR_INTERNAL, 'failed to stage worker arguments'), -1);
		return false;
	}

	let jid = ++job_seq;
	let job = { proc: null };
	active_jobs[jid] = job;
	job.proc = uloop.process(
		cfg.ucode_bin,
		[ '-S', '-L', cfg.lib_dir, cfg.lib_dir + '/rpc_worker.uc', op, args_path, out_path ],
		build_child_env(cfg),
		(rc) => {
			delete active_jobs[jid];
			let res = common.read_json(out_path);
			fs.unlink(args_path);
			fs.unlink(out_path);
			on_done(res, rc);
		}
	);
	if (!job.proc) {
		delete active_jobs[jid];
		fs.unlink(args_path);
		fs.unlink(out_path);
		on_done(fail(common.ERR_INTERNAL, 'failed to spawn worker process'), -1);
		return false;
	}
	return true;
}

function run_ucode_worker(req, cfg, op, worker_args, on_result, on_cleanup) {
	return run_ucode_worker_manual(req, cfg, op, worker_args, (res, rc, reply_once) => {
		reply_once(on_result(res, rc));
	}, on_cleanup);
}

function normalize_state_name(raw) {
	if (raw == 'preparing' || raw == 'waiting' || raw == 'running' || raw == 'lockdown' || raw == 'stopped')
		return raw;
	return 'stopped';
}

function format_init_action_error(st_after, action, rc, extra) {
	let next_state = normalize_state_name(st_after?.state);
	if (rc == 11)
		return fail(common.ERR_LOCKED, 'another nimbus operation is currently in progress', extra);
	if (rc != 0 || (action != 'stop' && next_state == 'lockdown')) {
		return fail(
			common.ERR_VALIDATE_FAILED,
			st_after?.last_error || sprintf('service %s failed (exit %d)', action, rc),
			extra
		);
	}
	return null;
}

function spawn_init_reload_reply(cfg, reply_once, ok_payload, make_err_extra) {
	let jid = ++job_seq;
	let job = { proc: null };
	active_jobs[jid] = job;
	job.proc = uloop.process(cfg.init_script, [ 'reload' ], build_child_env(cfg), (rc) => {
		delete active_jobs[jid];
		in_flight_write = false;
		try {
			let st_after = common.read_state(cfg.state_file) || {};
			let next_state = normalize_state_name(st_after.state);
			let extra = (type(make_err_extra) == 'function') ? make_err_extra(next_state) : null;
			let err = format_init_action_error(st_after, 'reload', rc, extra);
			if (err) {
				reply_once(err);
				return;
			}
			reply_once({ ...ok_payload, state: next_state });
		} catch (e) {
			reply_once(fail(common.ERR_INTERNAL, '' + (e?.message || e)));
		}
	});
	if (!job.proc) {
		delete active_jobs[jid];
		in_flight_write = false;
		reply_once(fail(common.ERR_INTERNAL, 'failed to spawn service reload'));
	}
}

function is_core_task_installing(cfg) {
	let t = common.read_json(cfg.core_task_file);
	if (type(t) != 'object')
		return false;
	if (t.state != 'installing' && t.state != 'reloading')
		return false;
	let age = (type(t.updated_at) == 'int') ? (time() - t.updated_at) : 0;
	return (age >= 0 && age < CORE_STALE_SEC);
}

function with_write_lock(cfg, fn) {
	if (in_flight_write)
		return fail(common.ERR_LOCKED, 'another write operation is already in progress');
	if (is_core_task_installing(cfg))
		return fail(common.ERR_LOCKED, 'core installation is currently replacing binary or reloading service');

	let lock_fh = common.acquire_lock(0, cfg.lock_file);
	if (!lock_fh)
		return fail(common.ERR_LOCKED, 'nimbus lock is busy');

	let released = false;
	function release_once() {
		if (!released) {
			released = true;
			common.release_lock(lock_fh);
		}
	}

	try {
		let res = fn(release_once);
		if (type(res) == 'object' && exists(res, '__async_result')) {
			let ar = res.__async_result;
			if (!ar.started) {
				in_flight_write = false;
				release_once();
				return ar.reply;
			}
			return ar.deferred;
		}

		release_once();
		return res;
	} catch (e) {
		in_flight_write = false;
		release_once();
		return fail(common.ERR_INTERNAL, '' + (e?.message || e));
	}
}

function sync_cron_nonblocking(kind, uci_cfg, cfg) {
	let cpath = cfg.crontab_file || common.CRONTABS_ROOT;
	let is_root = (cpath == common.CRONTABS_ROOT);
	let res = (kind == 'profile')
		? pu.sync_cron(uci_cfg, { crontab_path: cpath, skip_reload: true })
		: lu.sync_cron(uci_cfg, { crontab_path: cpath, skip_reload: true });

	if (res?.changed && is_root && !cfg.skip_cron_reload && fs.access(cfg.cron_init, 'x'))
		run_detached(cfg.cron_init, [ 'reload' ], build_child_env(cfg), null);

	return res;
}

function read_text_or_upload(args, upload_path) {
	let from_upload = (args?.from_upload === true);
	if (from_upload) {
		let lst = fs.lstat(upload_path);
		if (!lst)
			return { ok: false, code: common.ERR_NOT_FOUND, error: sprintf('uploaded file not found: %s', upload_path) };
		if (lst.type != 'file')
			return { ok: false, code: common.ERR_INVALID_ARG, error: 'uploaded path must be a regular file (symlinks rejected)' };
		let raw = fs.readfile(upload_path);
		if (type(raw) != 'string')
			return { ok: false, code: common.ERR_INTERNAL, error: 'failed to read uploaded file' };
		return { ok: true, content: raw, from_upload: true };
	}

	if (type(args?.content) != 'string')
		return { ok: false, code: common.ERR_INVALID_ARG, error: 'content must be a string' };

	if (length(args.content) > common.MAX_DIRECT_TEXT_BYTES) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('content exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES)
		};
	}

	return { ok: true, content: args.content, from_upload: false };
}

function cleanup_upload(is_upload, upload_path) {
	if (!is_upload)
		return;
	let lst = fs.lstat(upload_path);
	if (lst && lst.type == 'file')
		fs.unlink(upload_path);
}

function read_process_status(pid_file) {
	let raw = fs.readfile(pid_file);
	if (type(raw) != 'string' || !match(trim(raw), /^[0-9]+$/))
		return { running: false, pid: null, uptime: 0, rss_kb: 0 };

	let pid_str = trim(raw);
	let pid_num = int(pid_str, 10);
	let proc_st = fs.stat('/proc/' + pid_str);
	if (!proc_st || common.isnan(pid_num) || pid_num <= 0)
		return { running: false, pid: null, uptime: 0, rss_kb: 0 };

	let uptime = (type(proc_st.mtime) == 'int' && time() >= proc_st.mtime) ? (time() - proc_st.mtime) : 0;
	let rss_kb = 0;
	let pstat = fs.readfile('/proc/' + pid_str + '/status');
	if (type(pstat) == 'string') {
		let m = match(pstat, /VmRSS:[ \t]*([0-9]+)[ \t]*kB/);
		if (m) {
			let v = int(m[1], 10);
			if (!common.isnan(v) && v >= 0)
				rss_kb = v;
		}
	}

	return {
		running: true,
		pid: pid_num,
		uptime: uptime,
		rss_kb: rss_kb
	};
}

function read_cache_status(cfg) {
	let run_st = fs.lstat(cfg.runtime_cache_file);
	if (run_st != null && run_st.type == 'file')
		return { size: run_st.size || 0, source: 'runtime' };

	let per_st = fs.lstat(cfg.persist_cache_file);
	if (per_st != null && per_st.type == 'file')
		return { size: per_st.size || 0, source: 'persisted' };

	return { size: 0, source: 'none' };
}

function sanitize_apis(raw_apis) {
	let sb_in = (type(raw_apis?.singbox_api) == 'object') ? raw_apis.singbox_api : {};
	let ca_in = (type(raw_apis?.clash_api) == 'object') ? raw_apis.clash_api : {};
	let sb_det = (sb_in.detected === true);
	let ca_det = (ca_in.detected === true);

	return {
		singbox_api: {
			detected: sb_det,
			scheme: sb_det ? (sb_in.scheme || 'http') : null,
			listen: sb_det ? (sb_in.listen ?? null) : null,
			port: sb_det ? (sb_in.port ?? null) : null,
			has_secret: sb_det ? (sb_in.has_secret === true) : false,
			dashboard_enabled: sb_det ? (sb_in.dashboard_enabled === true) : false,
			dashboard_path: sb_det ? (sb_in.dashboard_path ?? null) : null,
			loopback_only: sb_det ? (sb_in.loopback_only === true) : false,
			no_secret: sb_det ? (sb_in.no_secret === true) : false
		},
		clash_api: {
			detected: ca_det,
			listen: ca_det ? (ca_in.listen ?? null) : null,
			port: ca_det ? (ca_in.port ?? null) : null,
			has_secret: ca_det ? (ca_in.has_secret === true) : false,
			external_ui: ca_det ? (ca_in.external_ui === true) : false,
			loopback_only: ca_det ? (ca_in.loopback_only === true) : false,
			no_secret: ca_det ? (ca_in.no_secret === true) : false
		}
	};
}

function parse_composer_arg(args, required) {
	let a = (type(args) == 'object') ? args : {};
	let has_json_key = (exists(a, 'composer_json') && a.composer_json != null);
	if (has_json_key) {
		if (type(a.composer_json) != 'string')
			return fail(common.ERR_INVALID_ARG, 'composer_json must be a string');
		if (length(a.composer_json) > common.MAX_DIRECT_TEXT_BYTES)
			return fail(common.ERR_INVALID_ARG,
				sprintf('composer_json exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
		if (length(trim(a.composer_json)) > 0) {
			let parsed = null;
			try {
				parsed = json(a.composer_json);
			} catch (e) {
				parsed = null;
			}
			if (type(parsed) != 'object')
				return fail(common.ERR_VALIDATE_FAILED, 'composer_json must be a valid JSON object');
			return { ok: true, provided: true, composer: parsed };
		}
	}

	if (exists(a, 'composer') && a.composer != null) {
		if (type(a.composer) != 'object')
			return fail(common.ERR_INVALID_ARG, 'composer must be a JSON object');
		let ser = sprintf('%.2J\n', a.composer);
		if (length(ser) > common.MAX_DIRECT_TEXT_BYTES)
			return fail(common.ERR_INVALID_ARG,
				sprintf('composer exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
		return { ok: true, provided: true, composer: a.composer };
	}

	if (has_json_key && length(a.composer_json) > 0)
		return fail(common.ERR_VALIDATE_FAILED, 'composer_json must be a valid JSON object');

	if (required)
		return fail(common.ERR_INVALID_ARG, 'composer or composer_json is required');

	return { ok: true, provided: false, composer: null };
}

function resolve_cached_nftset(cfg) {
	if (type(cfg.dnsmasq_has_nftset) == 'bool')
		return cfg.dnsmasq_has_nftset;
	let cached = lu.try_get_cached_dnsmasq_nftset(build_worker_opts(cfg));
	return cached.hit ? cached.nftset : null;
}

function format_access_summary(sa, nftset_bool, uci_cfg) {
	let src = (type(sa) == 'object') ? sa : null;
	let acc = uci_cfg?.access || {};
	let uci_enabled = (acc.enabled != '0' && acc.enabled !== false);
	let uci_pol = lc(trim('' + (acc.default_policy || 'proxy')));
	if (uci_pol != 'proxy' && uci_pol != 'bypass' && uci_pol != 'block')
		uci_pol = 'proxy';
	let uci_dev_mode = (lc(trim('' + (acc.lan_device_mode || 'default_proxy'))) == 'default_bypass')
		? 'default_bypass'
		: 'default_proxy';

	return {
		enabled: (src != null && type(src.enabled) == 'bool') ? src.enabled : uci_enabled,
		default_policy: src?.default_policy || uci_pol,
		lan_device_mode: src?.lan_device_mode || uci_dev_mode,
		rule_count: src?.rule_count ?? 0,
		device_count: src?.device_count ?? 0,
		source_count: src?.source_count ?? 0,
		v4_count: src?.v4_count ?? 0,
		v6_count: src?.v6_count ?? 0,
		domain_count: src?.domain_count ?? 0,
		dnsmasq_nftset: (nftset_bool != null) ? (nftset_bool === true) : (src?.dnsmasq_nftset === true)
	};
}

function fetch_ubus_interface_dump(cfg) {
	if (cfg.ubus_dump != null)
		return cfg.ubus_dump;
	if (cfg.disable_ubus)
		return null;
	let conn = get_ubus_conn(cfg);
	if (!conn)
		return null;
	let dump = null;
	try {
		dump = conn.call('network.interface', 'dump');
	} catch (e) {
		dump = null;
	}
	if (dump == null) {
		try {
			shared_ubus.disconnect();
		} catch (e) {
		}
		shared_ubus = null;
		conn = get_ubus_conn(cfg);
		if (conn) {
			try {
				dump = conn.call('network.interface', 'dump');
			} catch (e) {
				dump = null;
			}
		}
	}
	return dump;
}

function build_net_opts(cfg) {
	return {
		uci_confdir: cfg.uci_confdir,
		uci_savedir: cfg.uci_savedir,
		ubus_dump: fetch_ubus_interface_dump(cfg),
		skip_ubus: true,
		proc_route_path: cfg.proc_route_path ?? (cfg.ubus_dump == null && !cfg.disable_ubus)
	};
}

function build_status_payload(uci_cfg, st, proc_info, bin_path, core_installed, core_ver, core_release_type, slot_ch, cnt, active_target, composer_summary, access_summary, cache_info, net_info) {
	let g = uci_cfg?.global || {};
	let p = uci_cfg?.proxy || {};
	let d = uci_cfg?.dns || {};
	let eff = (type(st?.effective) == 'object') ? st.effective : {};
	let ninfo = (type(net_info) == 'object') ? net_info : {};
	let active_kind = active_target?.ok ? active_target.kind : null;
	let active_name = active_target?.ok ? active_target.name : '';

	let out_mark = eff.outbound_mark;
	if (type(out_mark) == 'int')
		out_mark = common.format_hex_u32(out_mark);
	if (type(out_mark) != 'string' || length(out_mark) == 0)
		out_mark = p.outbound_mark || '0xff';

	return {
		ok: true,
		state: normalize_state_name(st?.state),
		static_guard: (st?.static_guard === true),
		enabled: (g.enabled == '1'),
		topology: (ninfo.topology == 'side') ? 'side' : 'main',
		proxy_mode: g.proxy_mode || 'tproxy_redirect',
		fail_open: (g.fail_open == '1'),
		active_profile: g.active_profile || '',
		active_kind: active_kind,
		active_name: active_name,
		composer: (active_kind == 'composer') ? (composer_summary ?? null) : null,
		process: proc_info,
		cache: cache_info || { size: 0, source: 'none' },
		core: {
			bin_path: bin_path,
			managed: (slot_ch != null),
			channel: slot_ch,
			release_type: core_installed ? (core_release_type ?? null) : null,
			installed: core_installed,
			version: core_installed ? (core_ver ?? null) : null
		},
		effective: {
			outbound_mark: out_mark,
			proxy_local: to_bool(eff.proxy_local ?? g.proxy_local, false),
			skgid: (type(eff.skgid) == 'int' && eff.skgid > 0) ? eff.skgid : null,
			redirect_port: eff.redirect_port ?? null,
			tproxy_port: eff.tproxy_port ?? null,
			dns_mode: eff.dns_mode || d.mode || 'none',
			dns_port: eff.dns_port ?? null,
			local_dns_source: eff.local_dns_source || 'none',
			local_dns_server: eff.local_dns_server ?? null,
			local_dns_interface: eff.local_dns_interface ?? null,
			lan_interfaces: (type(ninfo.lan_interfaces) == 'array') ? ninfo.lan_interfaces : [],
			lan_ifaces: (type(ninfo.lan_ifaces) == 'array') ? ninfo.lan_ifaces : [],
			wan_interfaces: (type(ninfo.wan_interfaces) == 'array') ? ninfo.wan_interfaces : [],
			inbound_sources: (type(eff.inbound_sources) == 'object')
				? {
					redirect: eff.inbound_sources.redirect ?? null,
					tproxy: eff.inbound_sources.tproxy ?? null
				}
				: { redirect: null, tproxy: null },
			fakeip: (type(eff.fakeip) == 'object')
				? { ipv4: eff.fakeip.ipv4 || [], ipv6: eff.fakeip.ipv6 || [] }
				: { ipv4: [], ipv6: [] }
		},
		access: access_summary,
		counters: {
			tcp_packets: cnt?.tcp_packets ?? 0,
			tcp_bytes: cnt?.tcp_bytes ?? 0,
			udp_packets: cnt?.udp_packets ?? 0,
			udp_bytes: cnt?.udp_bytes ?? 0,
			acl_blocked_packets: cnt?.acl_blocked_packets ?? 0,
			acl_blocked_bytes: cnt?.acl_blocked_bytes ?? 0,
			lockdown_rejected_packets: cnt?.lockdown_rejected_packets ?? 0
		},
		apis: sanitize_apis(st?.apis),
		last_error: st?.last_error ?? null,
		warnings: (type(st?.warnings) == 'array') ? st.warnings : []
	};
}

function dispatch_async_read(req, cfg, op, worker_args, on_result) {
	let ar = run_ucode_worker(req, cfg, op, worker_args, on_result);
	return ar.started ? ar.deferred : ar.reply;
}

function read_validated_file(filename, validator, base_dir, kind_label) {
	if (!validator(filename))
		return fail(common.ERR_INVALID_ARG, sprintf('invalid %s filename: %s', kind_label, '' + filename));

	let fpath = base_dir + '/' + filename;
	let st = fs.lstat(fpath);
	if (!st)
		return fail(common.ERR_NOT_FOUND, sprintf('%s file not found: %s', kind_label, filename));
	if (st.type != 'file')
		return fail(common.ERR_INVALID_ARG, sprintf('%s path must be a regular file', kind_label));

	let content = fs.readfile(fpath);
	if (type(content) != 'string')
		return fail(common.ERR_INTERNAL, sprintf('failed to read %s file', kind_label));

	return {
		ok: true,
		filename: filename,
		content: content,
		size_bytes: st.size,
		mtime: st.mtime
	};
}

function reload_access_async(req, cfg, release_once, extra_opts, build_reply) {
	let merged_opts = {
		...build_worker_opts(cfg),
		...(extra_opts || {}),
		skip_lock: true
	};

	in_flight_write = true;
	let ar = run_ucode_worker(req, cfg, 'reload_access',
		{ opts: merged_opts },
		(res) => {
			in_flight_write = false;
			release_once();
			if (!res || res.ok === false)
				return fail(res?.code || common.ERR_INTERNAL, res?.error || 'failed to reload access control');
			return build_reply(res);
		},
		() => {
			in_flight_write = false;
			release_once();
		}
	);
	return { __async_result: ar };
}

function first_result_error(results, fallback_code, fallback_msg) {
	if (type(results) == 'array') {
		for (let r in results) {
			if (type(r) == 'object' && r.status == 'failed' && type(r.error) == 'string')
				return { code: fallback_code, error: r.error };
		}
	}
	return { code: fallback_code, error: fallback_msg };
}

function dispatch_updater_rpc(req, cfg, kind) {
	let is_prof = (kind == 'profile');
	let sec_type = is_prof ? 'profile' : 'list_source';
	let section_id = (type(req.args?.section_id) == 'string') ? trim(req.args.section_id) : '';

	if (length(section_id) > 0) {
		if (!is_valid_section_id(section_id))
			return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', section_id));
		let uci_cfg = read_uci(cfg);
		let sec = uci_cfg?.[section_id];
		if (type(sec) != 'object' || sec['.type'] != sec_type)
			return fail(common.ERR_NOT_FOUND, sprintf('%s "%s" not found', sec_type, section_id));
		if (is_prof && (sec.type || 'local') != 'subscription')
			return fail(common.ERR_INVALID_ARG, sprintf('profile "%s" is not a subscription profile', section_id));
		if (!is_prof && (sec.type || 'url') != 'url')
			return fail(common.ERR_INVALID_ARG, sprintf('list_source "%s" is not a remote url source', section_id));
	}

	let op = is_prof ? 'profile_update' : 'list_update';
	let fb_code = is_prof ? common.ERR_VALIDATE_FAILED : common.ERR_NETWORK;
	let fb_msg = is_prof ? 'subscription update failed' : 'list source update failed';

	return with_write_lock(cfg, (release_once) => {
		in_flight_write = true;
		release_once();

		let ar = run_ucode_worker(req, cfg, op, {
			section_id: (length(section_id) > 0) ? section_id : null,
			opts: build_worker_opts(cfg)
		}, (res) => {
			in_flight_write = false;
			if (!res)
				return fail(common.ERR_INTERNAL, sprintf('%s worker failed', op));
			if (res.ok === false && !res.code) {
				let err_info = first_result_error(res.results, fb_code, fb_msg);
				return { ...res, ...err_info };
			}
			return res;
		}, () => {
			in_flight_write = false;
			release_once();
		});
		return { __async_result: ar };
	});
}

function find_profile_by_filename(uci_cfg, filename, skip_id) {
	for (let k, sec in (uci_cfg || {})) {
		if (type(sec) != 'object' || sec['.type'] != 'profile')
			continue;
		let id = sec['.name'] || k;
		if (skip_id && id == skip_id)
			continue;
		if (sec.filename == filename)
			return { id: id, section: sec };
	}
	return null;
}

function find_composer_by_filename(uci_cfg, filename, skip_id) {
	for (let k, sec in (uci_cfg || {})) {
		if (type(sec) != 'object' || sec['.type'] != 'composer')
			continue;
		let id = sec['.name'] || k;
		if (skip_id && id == skip_id)
			continue;
		if (sec.filename == filename)
			return { id: id, section: sec };
	}
	return null;
}

function generate_api_secret() {
	let raw = fs.readfile('/proc/sys/kernel/random/uuid');
	if (type(raw) != 'string')
		return null;
	let hex = replace(trim(raw), /-/g, '');
	return (length(hex) == 32 && match(hex, /^[0-9a-f]+$/) != null) ? hex : null;
}

function make_unique_composer_filename(uci_cfg, preferred, composers_dir) {
	let base = lc(replace(trim('' + (preferred || '')), /\.[^.]+$/, ''));
	base = replace(base, /[^a-z0-9_.-]+/g, '_');
	base = replace(base, /^[._-]+|[._-]+$/g, '');
	if (length(base) == 0)
		base = 'composer';

	let cand = base + '.json';
	let seq = 2;
	while (!common.is_valid_profile_filename(cand) ||
		find_composer_by_filename(uci_cfg, cand, null) ||
		(composers_dir && fs.lstat(composers_dir + '/' + cand) != null)) {
		cand = sprintf('%s_%d.json', base, seq);
		seq++;
	}
	return cand;
}

function find_list_by_filename(uci_cfg, filename, skip_id) {
	for (let k, sec in (uci_cfg || {})) {
		if (type(sec) != 'object' || sec['.type'] != 'list_source')
			continue;
		if ((sec.type || 'url') != 'local')
			continue;
		let id = sec['.name'] || k;
		if (skip_id && id == skip_id)
			continue;
		if (sec.filename == filename)
			return { id: id, section: sec };
	}
	return null;
}

function is_core_task_active(cfg) {
	if (core_task_running)
		return true;
	let t = common.read_json(cfg.core_task_file);
	if (type(t) != 'object')
		return false;
	let active_states = [ 'checking_space', 'downloading', 'verifying', 'installing', 'reloading' ];
	if (index(active_states, t.state) < 0)
		return false;
	let age = (type(t.updated_at) == 'int') ? (time() - t.updated_at) : 0;
	return (age >= 0 && age < CORE_STALE_SEC);
}

const methods = {
	status: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			let uci_cfg = read_uci(cfg);
			let st = common.read_state(cfg.state_file) || {};
			let proc_info = read_process_status(cfg.pid_file);

			let bin_path = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
			let st_bin = bin_path ? fs.stat(bin_path) : null;
			let core_installed = (bin_path != null && st_bin != null && st_bin.type == 'file' && fs.access(bin_path, 'x'));
			let slot_ch = bin_path ? common.resolve_managed_slot_channel(bin_path, uci_cfg, { bin_dir: cfg.bin_dir }) : null;
			let core_cache_valid = core_installed &&
				(st?.core?.bin_path == null || common.same_bin_path(st.core.bin_path, bin_path)) &&
				(st?.core?.bin_mtime == null || st.core.bin_mtime == st_bin?.mtime) &&
				(st?.core?.bin_size == null || st.core.bin_size == st_bin?.size);
			let core_ver = (core_installed && core_cache_valid) ? (st?.core?.version ?? null) : null;
			let core_rel_type = (core_installed && core_cache_valid)
				? (st?.core?.release_type ?? (core_ver ? cb.classify_core_release_type(core_ver) : null))
				: null;

			let st_name = normalize_state_name(st?.state);
			let cached_nftset = resolve_cached_nftset(cfg);
			let has_nft_table = (
				st_name == 'running' ||
				st_name == 'lockdown' ||
				(st_name == 'waiting' && st?.fail_open !== true) ||
				(st_name == 'preparing' && st?.static_guard === true)
			);
			let need_nft = has_nft_table && !cfg.skip_nft && !cfg.mock_counters;
			let need_ver = core_installed && (core_ver == null) && !cfg.skip_core_probe;
			let need_nftset = (cached_nftset == null);
			let active_target = common.resolve_active_target(uci_cfg, {
				composers_dir: cfg.composers_dir,
				profiles_dir: cfg.profiles_dir
			});
			let pre_composer = null;
			let need_composer = false;
			if (active_target.ok && active_target.kind == 'composer') {
				if ((st_name == 'running' || st_name == 'lockdown' || st_name == 'waiting') &&
					type(st?.composer) == 'object' &&
					(!st.active_profile || st.active_profile == active_target.id)) {
					pre_composer = st.composer;
				} else {
					need_composer = true;
				}
			}

			let access_opts = {
				uci_confdir: cfg.uci_confdir,
				uci_savedir: cfg.uci_savedir,
				local_dir: cfg.local_lists_dir,
				cache_dir: cfg.cache_lists_dir,
				state_file: cfg.state_file,
				write_cache: true
			};
			let pre_access = null;
			let need_access = false;
			if ((st_name == 'running' || (st_name == 'lockdown' && st?.static_guard !== true)) &&
				type(st?.access) == 'object' && exists(st.access, 'rule_count')) {
				pre_access = st.access;
			} else {
				let cached_acc = lu.try_get_cached_access_summary(uci_cfg, access_opts);
				if (cached_acc.hit)
					pre_access = cached_acc.summary;
				else
					need_access = true;
			}

			let cache_info = read_cache_status(cfg);
			let is_active_state = (st_name == 'running' || st_name == 'lockdown' || st_name == 'waiting');
			let net_info = null;
			if (is_active_state &&
				(st?.topology == 'side' || st?.topology == 'main') &&
				type(st?.effective?.lan_interfaces) == 'array' &&
				type(st?.effective?.lan_ifaces) == 'array') {
				net_info = {
					topology: st.topology,
					lan_interfaces: st.effective.lan_interfaces,
					lan_ifaces: st.effective.lan_ifaces,
					wan_interfaces: (type(st?.effective?.wan_interfaces) == 'array') ? st.effective.wan_interfaces : []
				};
			} else {
				let nctx = net.resolve_context(uci_cfg, build_net_opts(cfg));
				net_info = {
					topology: (is_active_state && (st?.topology == 'side' || st?.topology == 'main')) ? st.topology : nctx.topology,
					lan_interfaces: nctx.lan_interfaces,
					lan_ifaces: nctx.lan_ifaces,
					wan_interfaces: nctx.wan_interfaces
				};
			}

			if (!need_nft && !need_ver && !need_nftset && !need_access && !need_composer) {
				let cnt = cfg.mock_counters || {};
				let acc_sum = format_access_summary(pre_access, cached_nftset, uci_cfg);
				return build_status_payload(uci_cfg, st, proc_info, bin_path, core_installed, core_ver, core_rel_type, slot_ch, cnt, active_target, pre_composer, acc_sum, cache_info, net_info);
			}

			return dispatch_async_read(req, cfg, 'status_probe', {
				need_nft: need_nft,
				need_ver: need_ver,
				need_nftset: need_nftset,
				need_access_summary: need_access,
				need_composer: need_composer,
				bin_path: bin_path,
				nft_opts: { nft_bin: cfg.nft_bin },
				dns_opts: {
					dnsmasq_bin: cfg.dnsmasq_bin,
					dnsmasq_has_nftset: cfg.dnsmasq_has_nftset,
					state_file: cfg.state_file,
					write_cache: true
				},
				access_opts: need_access ? access_opts : null,
				composer_opts: need_composer ? {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					composer_file: active_target.path,
					composers_dir: cfg.composers_dir,
					profiles_dir: cfg.profiles_dir
				} : null
			}, (probe_res) => {
				let cnt = cfg.mock_counters || probe_res?.counters || {};
				let ver = core_ver ?? probe_res?.core_version ?? null;
				let rel_type = core_rel_type ?? probe_res?.core_release_type ?? (ver ? cb.classify_core_release_type(ver) : null);
				let nftset_bool = cached_nftset ?? probe_res?.dnsmasq_nftset ?? false;
				let acc_sum = format_access_summary(pre_access ?? probe_res?.access_summary, nftset_bool, uci_cfg);
				let comp_sum = pre_composer ?? probe_res?.composer_summary ?? null;
				return build_status_payload(uci_cfg, st, proc_info, bin_path, core_installed, ver, rel_type, slot_ch, cnt, active_target, comp_sum, acc_sum, cache_info, net_info);
			});
		}
	},

	api_secret: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, () => {
				let runtime_cfg = common.read_json(cfg.config_file);
				if (type(runtime_cfg) != 'object') {
					return {
						ok: true,
						singbox_api_secret: null,
						clash_api_secret: null
					};
				}
				let secrets = cb.extract_api_secrets(runtime_cfg);
				return {
					ok: true,
					singbox_api_secret: secrets.singbox_api_secret ?? null,
					clash_api_secret: secrets.clash_api_secret ?? null
				};
			});
		}
	},

	service_action: {
		args: { action: '' },
		call: function(req) {
			let cfg = get_cfg();
			let action = req.args?.action;
			if (type(action) != 'string' || index([ 'start', 'stop', 'restart', 'reload' ], action) < 0)
				return fail(common.ERR_INVALID_ARG, 'action must be one of start, stop, restart, reload');

			return with_write_lock(cfg, (release_once) => {
				in_flight_write = true;
				release_once();

				let ar = run_async(req, cfg, cfg.init_script, [ action ], (rc) => {
					in_flight_write = false;
					let st = common.read_state(cfg.state_file) || {};
					let next_state = normalize_state_name(st.state);
					let err = format_init_action_error(st, action, rc, { state: next_state });
					if (err)
						return err;
					return { ok: true, state: next_state };
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	log_read: {
		args: { lines: 0 },
		call: function(req) {
			let cfg = get_cfg();
			let want_lines = LOG_READ_DEFAULT_LINES;
			if (exists(req.args, 'lines') && req.args.lines != null) {
				want_lines = parse_int_range(req.args.lines, 1, LOG_READ_MAX_LINES);
				if (want_lines == null)
					return fail(common.ERR_INVALID_ARG, sprintf('lines must be between 1 and %d', LOG_READ_MAX_LINES));
			}

			let st = fs.lstat(cfg.log_file);
			if (!st) {
				return {
					ok: true,
					content: '',
					size_bytes: 0,
					truncated: false
				};
			}
			if (st.type != 'file')
				return fail(common.ERR_INVALID_ARG, 'log path is not a regular file');

			let raw = fs.readfile(cfg.log_file);
			if (type(raw) != 'string')
				return fail(common.ERR_INTERNAL, 'failed to read log file');

			if (length(raw) == 0) {
				return {
					ok: true,
					content: '',
					size_bytes: st.size,
					truncated: false
				};
			}

			let parts = split(raw, '\n');
			let has_trailing_nl = (length(parts) > 0 && parts[length(parts) - 1] == '');
			if (has_trailing_nl)
				pop(parts);

			let truncated = (length(parts) > want_lines);
			let start_idx = truncated ? (length(parts) - want_lines) : 0;
			let kept = slice(parts, start_idx);
			let content = join('\n', kept) + (has_trailing_nl && length(kept) > 0 ? '\n' : '');

			return {
				ok: true,
				content: content,
				size_bytes: st.size,
				truncated: truncated
			};
		}
	},

	log_clear: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, () => {
				let st = fs.lstat(cfg.log_file);
				if (!st)
					return { ok: true };
				if (st.type != 'file')
					return fail(common.ERR_INVALID_ARG, 'log path is not a regular file');

				let fh = fs.open(cfg.log_file, 'r+');
				if (!fh)
					return fail(common.ERR_INTERNAL, 'failed to open log file for truncation');
				let ok_trunc = fh.truncate(0);
				fh.close();
				if (!ok_trunc)
					return fail(common.ERR_INTERNAL, 'failed to truncate log file');
				return { ok: true };
			});
		}
	},

	clear_cache: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, (release_once) => {
				// Remove persisted snapshot first (flash I/O is more failure-prone), then runtime cache so restart won't persist stale cache.db.
				let per_st = fs.lstat(cfg.persist_cache_file);
				if (per_st != null && per_st.type == 'file' && !fs.unlink(cfg.persist_cache_file))
					return fail(common.ERR_INTERNAL, 'failed to remove persisted cache.db');

				let run_st = fs.lstat(cfg.runtime_cache_file);
				if (run_st != null && run_st.type == 'file' && !fs.unlink(cfg.runtime_cache_file))
					return fail(common.ERR_INTERNAL, 'failed to remove runtime cache.db');

				let st = common.read_state(cfg.state_file) || {};
				let st_name = normalize_state_name(st.state);
				let active = (st_name == 'running' || st_name == 'preparing' || common.is_pid_alive(cfg.pid_file));

				if (!active)
					return { ok: true, restarted: false, state: st_name };

				in_flight_write = true;
				release_once();

				let ar = run_async(req, cfg, cfg.init_script, [ 'restart' ], (rc) => {
					in_flight_write = false;
					let st_after = common.read_state(cfg.state_file) || {};
					let next_state = normalize_state_name(st_after.state);
					let err = format_init_action_error(st_after, 'restart', rc, { state: next_state });
					if (err)
						return err;
					return { ok: true, restarted: (next_state == 'running'), state: next_state };
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	profile_list: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return pu.list_profiles(null, {
				uci_confdir: cfg.uci_confdir,
				uci_savedir: cfg.uci_savedir,
				profiles_dir: cfg.profiles_dir,
				composers_dir: cfg.composers_dir
			});
		}
	},

	profile_read: {
		args: { filename: '' },
		call: function(req) {
			let cfg = get_cfg();
			return read_validated_file(req.args?.filename, common.is_valid_profile_filename, cfg.profiles_dir, 'profile');
		}
	},

	profile_preview: {
		args: { section_id: '', validate: true },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let section_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + a.section_id));

			let uci_cfg = read_uci(cfg);
			let sec = uci_cfg?.[section_id];
			if (type(sec) != 'object' || sec['.type'] != 'profile')
				return fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', section_id));

			if (sec.as_config != '1' && sec.as_config !== true)
				return fail(common.ERR_VALIDATE_FAILED, sprintf('profile "%s" is not enabled as a standalone configuration', section_id));

			if (!common.is_valid_profile_filename(sec.filename))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + sec.filename));

			let fpath = cfg.profiles_dir + '/' + sec.filename;
			let st = fs.lstat(fpath);
			if (!st || st.type != 'file')
				return fail(common.ERR_NOT_FOUND, sprintf('profile file not found: %s', sec.filename));

			let want_validate = (a.validate !== false);
			let bin_path = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
			let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));

			return dispatch_async_read(req, cfg, 'profile_preview', {
				profile_path: fpath,
				validate: want_validate,
				bin_path: bin_path,
				bin_ok: bin_ok,
				check_dir: cfg.check_dir,
				opts: {
					...build_worker_opts(cfg),
					bin_path: bin_path
				}
			}, (res) => {
				return res || fail(common.ERR_INTERNAL, 'profile_preview worker failed');
			});
		}
	},

	profile_save: {
		args: { filename: '', content: '', from_upload: false, validate: true },
		call: function(req) {
			let cfg = get_cfg();
			let filename = req.args?.filename;
			if (!common.is_valid_profile_filename(filename))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + filename));

			let want_validate = (req.args?.validate !== false);

			return with_write_lock(cfg, (release_once) => {
				let input = read_text_or_upload(req.args, cfg.upload_profile_path);
				if (!input.ok)
					return input;

				let parsed = null;
				try {
					parsed = json(input.content);
				} catch (e) {
					parsed = null;
				}

				let uci_cfg = read_uci(cfg);
				let matching_ids = [];
				let as_config = false;
				for (let k, sec in uci_cfg) {
					if (type(sec) != 'object' || sec['.type'] != 'profile')
						continue;
					if (sec.filename != filename)
						continue;
					let id = sec['.name'] || k;
					push(matching_ids, id);
					if (sec.as_config == '1' || sec.as_config === true)
						as_config = true;
				}
				// Unregistered standalone filename defaults to requiring top-level object
				if (length(matching_ids) == 0)
					as_config = true;

				if (as_config) {
					if (type(parsed) != 'object') {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(common.ERR_VALIDATE_FAILED, 'profile content must be a valid JSON object');
					}
				} else {
					if (type(parsed) != 'object' && type(parsed) != 'array') {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(common.ERR_VALIDATE_FAILED, 'profile content must be a valid JSON object or array');
					}
					let ext = cc.extract_source_nodes(parsed, { exclude_types: [] }, {});
					if (!ext.ok) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(ext.code || common.ERR_VALIDATE_FAILED, ext.error);
					}
					if (length(ext.nodes) == 0) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(common.ERR_VALIDATE_FAILED, 'profile contains no valid outbound entries');
					}
				}

				let active_target = common.resolve_active_target(uci_cfg, {
					composers_dir: cfg.composers_dir,
					profiles_dir: cfg.profiles_dir
				});
				let used_as_active_profile = (active_target.ok && active_target.kind == 'profile' &&
					index(matching_ids, active_target.id) >= 0);
				let active_comp = null;
				let enabled_in_active_comp = [];
				if (active_target.ok && active_target.kind == 'composer') {
					let lf = cc.load_composer_file(active_target.path);
					if (lf.exists && !lf.ok)
						return fail(lf.code, lf.error);
					if (lf.ok) {
						active_comp = lf.composer;
						for (let pid in matching_ids) {
							if (length(cc.get_enabled_node_sets_for_profile(active_comp, pid)) > 0)
								push(enabled_in_active_comp, pid);
						}
					}
				}
				let used_by_active_composer = (length(enabled_in_active_comp) > 0);

				let bin_path = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
				let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));

				function finish_save(checked_flag) {
					let target = cfg.profiles_dir + '/' + filename;
					if (!common.atomic_write(target, input.content, 0600)) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(common.ERR_INTERNAL, sprintf('failed to write profile: %s', filename));
					}
					cleanup_upload(input.from_upload, cfg.upload_profile_path);

					let st_file = fs.stat(target);
					let st_run = common.read_state(cfg.state_file);
					let active_svc = (st_run?.state == 'running' || st_run?.state == 'lockdown' || st_run?.state == 'waiting');
					let reload_required = (active_svc && (used_as_active_profile || used_by_active_composer));

					return {
						ok: true,
						filename: filename,
						size_bytes: st_file ? st_file.size : length(input.content),
						mtime: st_file ? st_file.mtime : time(),
						checked: checked_flag,
						reload_required: reload_required
					};
				}

				let need_core_check = (want_validate && bin_ok && (as_config || used_by_active_composer));
				if (!need_core_check)
					return finish_save(false);

				let raw_stage = create_tmp_json_path('nimbus-prof-raw');
				if (!common.atomic_write(raw_stage, input.content, 0600)) {
					cleanup_upload(input.from_upload, cfg.upload_profile_path);
					return fail(common.ERR_INTERNAL, 'failed to stage profile for validation');
				}

				let check_args = {
					raw_path: raw_stage,
					as_config: as_config,
					check_composer: used_by_active_composer,
					profile_ids: enabled_in_active_comp,
					composer: used_by_active_composer ? active_comp : null,
					opts: {
						...build_worker_opts(cfg),
						bin_path: bin_path
					}
				};

				in_flight_write = true;
				let ar = run_ucode_worker(req, cfg, 'profile_check', check_args, (chk_res) => {
					fs.unlink(raw_stage);
					let reply;
					if (!chk_res || chk_res.ok !== true) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						reply = fail(chk_res?.code || common.ERR_VALIDATE_FAILED, chk_res?.error || 'sing-box check failed');
					} else {
						reply = finish_save(chk_res.checked !== false);
					}
					in_flight_write = false;
					release_once();
					return reply;
				}, () => {
					in_flight_write = false;
					fs.unlink(raw_stage);
					cleanup_upload(input.from_upload, cfg.upload_profile_path);
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	profile_meta_save: {
		args: {
			section_id: '',
			name: '',
			type: '',
			filename: '',
			as_config: false,
			url: '',
			user_agent: '',
			via_proxy: false,
			auto_update: false,
			update_interval_hours: 0
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let name = trim('' + (a.name || ''));
			if (length(name) == 0)
				return fail(common.ERR_INVALID_ARG, 'profile name is required');

			let ptype = trim('' + (a.type || 'subscription'));
			if (ptype != 'local' && ptype != 'subscription')
				return fail(common.ERR_INVALID_ARG, 'profile type must be local or subscription');

			let filename = a.filename;
			if (!common.is_valid_profile_filename(filename))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + filename));

			let url = trim('' + (a.url || ''));
			if (ptype == 'subscription' && !is_http_url(url))
				return fail(common.ERR_INVALID_ARG, 'subscription profile requires a valid http(s) URL');

			let interval_hours = 24;
			if (exists(a, 'update_interval_hours') && a.update_interval_hours != null) {
				interval_hours = parse_int_range(a.update_interval_hours, 1, 720);
				if (interval_hours == null)
					return fail(common.ERR_INVALID_ARG, 'update_interval_hours must be between 1 and 720');
			}

			let req_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (length(req_id) > 0 && !is_valid_section_id(req_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', req_id));

			let as_cfg = to_bool(a.as_config, false);

			return with_write_lock(cfg, () => {
				let uci_cfg = read_uci(cfg);
				let target_id = req_id;
				let existing = null;
				let old_fname = '';
				if (length(target_id) > 0) {
					existing = uci_cfg?.[target_id];
					if (type(existing) != 'object' || existing['.type'] != 'profile')
						return fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', target_id));
					if (uci_cfg?.global?.active_profile == target_id && !as_cfg)
						return fail(common.ERR_CONFLICT, sprintf('cannot disable standalone config while profile "%s" is active', target_id));
					old_fname = existing.filename || '';
				} else {
					target_id = make_unique_section_id(uci_cfg, filename || name, 'profile');
				}

				let dup = find_profile_by_filename(uci_cfg, filename, target_id);
				if (dup)
					return fail(common.ERR_CONFLICT, sprintf('filename "%s" is already used by profile "%s"', filename, dup.id));

				let moved_from = null;
				let moved_to = null;
				if (existing && old_fname != filename && common.is_valid_profile_filename(old_fname)) {
					let src_path = cfg.profiles_dir + '/' + old_fname;
					let dst_path = cfg.profiles_dir + '/' + filename;
					if (fs.lstat(dst_path) != null)
						return fail(common.ERR_CONFLICT, sprintf('profile file "%s" already exists on disk', filename));
					let st_src = fs.lstat(src_path);
					if (st_src) {
						if (st_src.type != 'file')
							return fail(common.ERR_INVALID_ARG, 'profile path must be a regular file');
						if (!fs.rename(src_path, dst_path))
							return fail(common.ERR_INTERNAL, sprintf('failed to rename profile file "%s" to "%s"', old_fname, filename));
						moved_from = src_path;
						moved_to = dst_path;
					}
				}

				let ua = trim('' + (a.user_agent || ''));
				if (length(ua) == 0)
					ua = 'sing-box/nimbus';

				let cur = open_uci(cfg);
				if (!cur) {
					if (moved_from && moved_to)
						fs.rename(moved_to, moved_from);
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');
				}

				cur.set('nimbus', target_id, 'profile');
				cur.set('nimbus', target_id, 'name', name);
				cur.set('nimbus', target_id, 'type', ptype);
				cur.set('nimbus', target_id, 'filename', filename);
				cur.set('nimbus', target_id, 'as_config', as_cfg ? '1' : '0');
				cur.set('nimbus', target_id, 'url', (ptype == 'subscription') ? url : '');
				cur.set('nimbus', target_id, 'user_agent', ua);
				cur.set('nimbus', target_id, 'via_proxy', to_uci_bool(a.via_proxy, false));
				cur.set('nimbus', target_id, 'auto_update', to_uci_bool(a.auto_update, false));
				cur.set('nimbus', target_id, 'update_interval_hours', '' + interval_hours);

				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed) {
					if (moved_from && moved_to)
						fs.rename(moved_to, moved_from);
					return fail(common.ERR_INTERNAL, 'failed to commit profile metadata');
				}

				sync_cron_nonblocking('profile', read_uci(cfg), cfg);
				return { ok: true, section_id: target_id };
			});
		}
	},

	profile_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let section_id = req.args?.section_id;
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + section_id));

			return with_write_lock(cfg, () => {
				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[section_id];
				if (type(sec) != 'object' || sec['.type'] != 'profile')
					return fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', section_id));

				if (uci_cfg?.global?.active_profile == section_id)
					return fail(common.ERR_CONFLICT, sprintf('cannot delete active profile "%s"', section_id));

				let refs = cc.find_composers_using_profile(uci_cfg, section_id, { composers_dir: cfg.composers_dir });
				if (length(refs) > 0) {
					let names = [];
					for (let r in refs)
						push(names, r.name || r.id);
					return fail(common.ERR_CONFLICT,
						sprintf('cannot delete profile "%s" while enabled in composer(s): %s', section_id, join(', ', names)));
				}

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.delete('nimbus', section_id);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to delete profile section');

				let fname = sec.filename;
				if (common.is_valid_profile_filename(fname) && !find_profile_by_filename(read_uci(cfg), fname, null))
					fs.unlink(cfg.profiles_dir + '/' + fname);

				sync_cron_nonblocking('profile', read_uci(cfg), cfg);
				return { ok: true, section_id: section_id };
			});
		}
	},

	profile_update: {
		args: { section_id: '' },
		call: function(req) {
			return dispatch_updater_rpc(req, get_cfg(), 'profile');
		}
	},

	access_status: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			let uci_cfg = read_uci(cfg);
			let cached_nftset = resolve_cached_nftset(cfg);
			let opts = {
				...build_worker_opts(cfg),
				write_cache: true
			};

			if (cached_nftset != null) {
				let cached = lu.try_get_cached_access_status(uci_cfg, cached_nftset, opts);
				if (cached.hit)
					return cached.status;
			}

			return dispatch_async_read(req, cfg, 'access_status', {
				opts: opts
			}, (res) => {
				return res || fail(common.ERR_INTERNAL, 'failed to collect access control status');
			});
		}
	},

	access_policy_save: {
		args: {
			enabled: true,
			default_policy: '',
			lan_device_mode: '',
			auto_update: true,
			update_cron: ''
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let cur_acc = uci_cfg?.access || {};

				let enabled_str = to_uci_bool(exists(a, 'enabled') && a.enabled != null ? a.enabled : cur_acc.enabled, true);
				let auto_str = to_uci_bool(exists(a, 'auto_update') && a.auto_update != null ? a.auto_update : cur_acc.auto_update, true);

				let def_pol = lc(trim('' + ((exists(a, 'default_policy') && a.default_policy != null && length(trim('' + a.default_policy)) > 0)
					? a.default_policy
					: (cur_acc.default_policy || 'proxy'))));
				if (def_pol != 'proxy' && def_pol != 'bypass' && def_pol != 'block')
					return fail(common.ERR_INVALID_ARG, 'default_policy must be proxy, bypass, or block');

				let dev_mode = lc(trim('' + ((exists(a, 'lan_device_mode') && a.lan_device_mode != null && length(trim('' + a.lan_device_mode)) > 0)
					? a.lan_device_mode
					: (cur_acc.lan_device_mode || 'default_proxy'))));
				if (dev_mode != 'default_proxy' && dev_mode != 'default_bypass')
					return fail(common.ERR_INVALID_ARG, 'lan_device_mode must be default_proxy or default_bypass');

				let cron_expr = trim('' + ((exists(a, 'update_cron') && a.update_cron != null && length(trim('' + a.update_cron)) > 0)
					? a.update_cron
					: (cur_acc.update_cron || lu.DEFAULT_CRON_EXPR)));
				if (!lu.is_valid_cron_expr(cron_expr))
					return fail(common.ERR_INVALID_ARG, sprintf('invalid 5-field cron expression: %s', cron_expr));

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.set('nimbus', 'access', 'access');
				cur.set('nimbus', 'access', 'enabled', enabled_str);
				cur.set('nimbus', 'access', 'default_policy', def_pol);
				cur.set('nimbus', 'access', 'lan_device_mode', dev_mode);
				cur.set('nimbus', 'access', 'auto_update', auto_str);
				cur.set('nimbus', 'access', 'update_cron', cron_expr);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to commit access policy config');

				sync_cron_nonblocking('access', read_uci(cfg), cfg);

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	access_rule_save: {
		args: {
			section_id: '',
			name: '',
			enabled: true,
			match_type: '',
			proto: '',
			ips: '',
			ports: '',
			domains: '',
			list_id: '',
			policy: ''
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};

			let name = trim('' + (a.name || ''));
			if (length(name) == 0)
				return fail(common.ERR_INVALID_ARG, 'rule name is required');

			let req_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (length(req_id) > 0 && !is_valid_section_id(req_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', req_id));

			let mtype = lc(trim('' + (a.match_type || '')));
			if (index([ 'ip', 'port', 'ip_port', 'domain', 'list' ], mtype) < 0)
				return fail(common.ERR_INVALID_ARG, 'match_type must be ip, port, ip_port, domain, or list');

			let policy = lc(trim('' + (a.policy || '')));
			if (policy != 'bypass' && policy != 'proxy' && policy != 'block')
				return fail(common.ERR_INVALID_ARG, 'policy must be bypass, proxy, or block');

			let default_proto = (mtype == 'port' || mtype == 'ip_port') ? 'tcp_udp' : 'all';
			let proto = lc(trim('' + ((exists(a, 'proto') && a.proto != null && length(trim('' + a.proto)) > 0) ? a.proto : default_proto)));
			if (index([ 'all', 'tcp', 'udp', 'tcp_udp' ], proto) < 0)
				return fail(common.ERR_INVALID_ARG, 'proto must be all, tcp, udp, or tcp_udp');

			if ((mtype == 'port' || mtype == 'ip_port') && proto == 'all')
				return fail(common.ERR_VALIDATE_FAILED, 'port rules require proto to be tcp, udp, or tcp_udp');

			if (mtype == 'domain' && proto != 'all')
				return fail(common.ERR_VALIDATE_FAILED, 'domain rules only support proto "all"');

			let norm_ips = [];
			let norm_ports = [];
			let norm_domains = [];
			let list_id = '';

			if (mtype == 'ip' || mtype == 'ip_port') {
				let ips_res = common.parse_ip_cidr_list(a.ips);
				if (!ips_res.ok)
					return fail(ips_res.code || common.ERR_VALIDATE_FAILED, ips_res.error);
				if (length(ips_res.ips) == 0)
					return fail(common.ERR_INVALID_ARG, 'at least one IP or CIDR is required');
				norm_ips = ips_res.ips;
			}

			if (mtype == 'port' || mtype == 'ip_port') {
				let ports_res = common.parse_port_list(a.ports);
				if (!ports_res.ok)
					return fail(ports_res.code || common.ERR_VALIDATE_FAILED, ports_res.error);
				if (length(ports_res.ports) == 0)
					return fail(common.ERR_INVALID_ARG, 'at least one port or port range is required');
				norm_ports = ports_res.ports;
			}

			if (mtype == 'domain') {
				let dom_res = common.parse_domain_list(a.domains);
				if (!dom_res.ok)
					return fail(dom_res.code || common.ERR_VALIDATE_FAILED, dom_res.error);
				if (length(dom_res.domains) == 0)
					return fail(common.ERR_INVALID_ARG, 'at least one domain is required');
				norm_domains = dom_res.domains;
			}

			if (mtype == 'list') {
				list_id = trim('' + (a.list_id || ''));
				if (!is_valid_section_id(list_id))
					return fail(common.ERR_INVALID_ARG, 'list_id is required when match_type is list');
			}

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);

				if (mtype == 'list') {
					let lsec = uci_cfg?.[list_id];
					if (type(lsec) != 'object' || lsec['.type'] != 'list_source')
						return fail(common.ERR_NOT_FOUND, sprintf('list_source "%s" not found', list_id));
					if (lc(trim('' + (lsec.format || 'ip'))) == 'domain' && proto != 'all')
						return fail(common.ERR_VALIDATE_FAILED, 'rules referencing a domain list_source must use proto "all"');
				}

				let target_id = req_id;
				if (length(target_id) > 0) {
					let existing = uci_cfg?.[target_id];
					if (type(existing) != 'object' || existing['.type'] != 'access_rule')
						return fail(common.ERR_NOT_FOUND, sprintf('access_rule section "%s" not found', target_id));
				} else {
					let pref = match(lc(name), /^rule_/) ? name : ('rule_' + name);
					target_id = make_unique_section_id(uci_cfg, pref, 'rule');
				}

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.set('nimbus', target_id, 'access_rule');
				cur.set('nimbus', target_id, 'name', name);
				cur.set('nimbus', target_id, 'enabled', to_uci_bool(a.enabled, true));
				cur.set('nimbus', target_id, 'match_type', mtype);
				cur.set('nimbus', target_id, 'proto', proto);
				cur.set('nimbus', target_id, 'policy', policy);

				cur.delete('nimbus', target_id, 'ips');
				cur.delete('nimbus', target_id, 'ports');
				cur.delete('nimbus', target_id, 'domains');
				cur.delete('nimbus', target_id, 'list_id');

				if (length(norm_ips) > 0)
					cur.set('nimbus', target_id, 'ips', norm_ips);
				if (length(norm_ports) > 0)
					cur.set('nimbus', target_id, 'ports', norm_ports);
				if (length(norm_domains) > 0)
					cur.set('nimbus', target_id, 'domains', norm_domains);
				if (length(list_id) > 0)
					cur.set('nimbus', target_id, 'list_id', list_id);

				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to commit access_rule');

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						section_id: target_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	access_rule_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let section_id = (type(req.args?.section_id) == 'string') ? trim(req.args.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + req.args?.section_id));

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[section_id];
				if (type(sec) != 'object' || sec['.type'] != 'access_rule')
					return fail(common.ERR_NOT_FOUND, sprintf('access_rule section "%s" not found', section_id));

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.delete('nimbus', section_id);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to delete access_rule section');

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						section_id: section_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	access_device_save: {
		args: {
			section_id: '',
			name: '',
			enabled: true,
			mac: '',
			ip: '',
			policy: ''
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};

			let name = trim('' + (a.name || ''));
			let req_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (length(req_id) > 0 && !is_valid_section_id(req_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', req_id));

			let policy = lc(trim('' + (a.policy || '')));
			if (policy != 'bypass' && policy != 'proxy' && policy != 'block')
				return fail(common.ERR_INVALID_ARG, 'device policy must be bypass, proxy, or block');

			let mac_res = common.parse_mac_list(a.mac);
			if (!mac_res.ok)
				return fail(mac_res.code || common.ERR_VALIDATE_FAILED, mac_res.error);

			let ip_res = common.parse_ip_cidr_list(a.ip);
			if (!ip_res.ok)
				return fail(ip_res.code || common.ERR_VALIDATE_FAILED, ip_res.error);

			if (length(mac_res.macs) == 0 && length(ip_res.ips) == 0)
				return fail(common.ERR_INVALID_ARG, 'at least one valid MAC or IP/CIDR is required');

			let mac_upper = [];
			for (let m in mac_res.macs)
				push(mac_upper, uc(m));

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let target_id = req_id;
				if (length(target_id) > 0) {
					let existing = uci_cfg?.[target_id];
					if (type(existing) != 'object' || existing['.type'] != 'lan_device')
						return fail(common.ERR_NOT_FOUND, sprintf('lan_device section "%s" not found', target_id));
				} else {
					let seed = length(name) > 0 ? name : (ip_res.ips[0] || mac_upper[0] || 'device');
					let pref = match(lc(seed), /^dev_/) ? seed : ('dev_' + seed);
					target_id = make_unique_section_id(uci_cfg, pref, 'dev');
				}

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.set('nimbus', target_id, 'lan_device');
				cur.set('nimbus', target_id, 'name', name);
				cur.set('nimbus', target_id, 'enabled', to_uci_bool(a.enabled, true));
				cur.set('nimbus', target_id, 'mac', join(', ', mac_upper));
				cur.set('nimbus', target_id, 'ip', join(', ', ip_res.ips));
				cur.set('nimbus', target_id, 'policy', policy);

				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to commit lan_device');

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						section_id: target_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	access_device_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let section_id = (type(req.args?.section_id) == 'string') ? trim(req.args.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + req.args?.section_id));

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[section_id];
				if (type(sec) != 'object' || sec['.type'] != 'lan_device')
					return fail(common.ERR_NOT_FOUND, sprintf('lan_device section "%s" not found', section_id));

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.delete('nimbus', section_id);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to delete lan_device section');

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						section_id: section_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	access_reorder: {
		args: { target: '', section_ids: '' },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let target = lc(trim('' + (a.target || '')));
			if (target != 'rule' && target != 'device')
				return fail(common.ERR_INVALID_ARG, 'target must be rule or device');

			let raw_ids = common.split_tokens(a.section_ids);
			let ordered_ids = [];
			let seen_req = {};
			for (let id in raw_ids) {
				if (!is_valid_section_id(id))
					return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id in reorder list: %s', id));
				if (exists(seen_req, id))
					return fail(common.ERR_INVALID_ARG, sprintf('duplicate section_id in reorder list: %s', id));
				seen_req[id] = true;
				push(ordered_ids, id);
			}

			let sec_type = (target == 'rule') ? 'access_rule' : 'lan_device';

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let existing_secs = common.collect_ordered_sections(uci_cfg, sec_type);
				let existing_map = {};
				for (let item in existing_secs)
					existing_map[item.id] = true;

				for (let id in ordered_ids) {
					if (!exists(existing_map, id))
						return fail(common.ERR_NOT_FOUND, sprintf('%s section "%s" not found', sec_type, id));
				}
				if (length(ordered_ids) != length(existing_secs))
					return fail(common.ERR_INVALID_ARG, sprintf('section_ids must include all %d existing %s sections', length(existing_secs), sec_type));

				if (length(ordered_ids) > 1) {
					let cur = open_uci(cfg);
					if (!cur)
						return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

					let all_map = cur.get_all('nimbus') || {};
					let total = length(keys(all_map));
					if (total > 1) {
						for (let id in ordered_ids)
							cur.reorder('nimbus', id, total - 1);
					}
					let committed = cur.commit('nimbus');
					cur.unload('nimbus');
					if (!committed)
						return fail(common.ERR_INTERNAL, 'failed to commit reordered sections');
				}

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						target: target,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	list_source_save: {
		args: {
			section_id: '',
			name: '',
			type: '',
			format: '',
			enabled: false,
			family: '',
			filename: '',
			url: '',
			via_proxy: false
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let name = trim('' + (a.name || ''));
			if (length(name) == 0)
				return fail(common.ERR_INVALID_ARG, 'list_source name is required');

			let ltype = trim('' + (a.type || 'local'));
			if (ltype != 'local' && ltype != 'url')
				return fail(common.ERR_INVALID_ARG, 'list_source type must be local or url');

			let has_fmt_arg = (exists(a, 'format') && a.format != null && length(trim('' + a.format)) > 0);
			let fmt_arg = has_fmt_arg ? lc(trim('' + a.format)) : null;
			if (fmt_arg != null && fmt_arg != 'ip' && fmt_arg != 'domain')
				return fail(common.ERR_INVALID_ARG, 'list_source format must be ip or domain');

			let family_arg = lc(trim('' + (a.family || 'auto')));
			if (family_arg != 'auto' && family_arg != 'ipv4' && family_arg != 'ipv6')
				return fail(common.ERR_INVALID_ARG, 'list_source family must be auto, ipv4, or ipv6');

			let filename = a.filename || '';
			let url = trim('' + (a.url || ''));
			if (ltype == 'local') {
				if (!common.is_valid_list_filename(filename))
					return fail(common.ERR_INVALID_ARG, sprintf('invalid list filename: %s', '' + filename));
			} else {
				if (!is_http_url(url))
					return fail(common.ERR_INVALID_ARG, 'url list_source requires a valid http(s) URL');
			}

			let req_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (length(req_id) > 0 && !is_valid_section_id(req_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', req_id));

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let target_id = req_id;
				let existing = null;
				if (length(target_id) > 0) {
					existing = uci_cfg?.[target_id];
					if (type(existing) != 'object' || existing['.type'] != 'list_source')
						return fail(common.ERR_NOT_FOUND, sprintf('list_source section "%s" not found', target_id));
				} else {
					target_id = make_unique_section_id(uci_cfg, filename || name, 'list');
				}

				let fmt = fmt_arg ?? lc(trim('' + (existing?.format || 'ip')));
				if (fmt != 'ip' && fmt != 'domain')
					fmt = 'ip';
				let family = (fmt == 'domain') ? 'auto' : family_arg;

				if (existing && fmt == 'domain') {
					for (let r in lu.find_rules_using_list(uci_cfg, target_id)) {
						if (r.proto != 'all') {
							return fail(common.ERR_CONFLICT,
								sprintf('cannot set list_source "%s" format to domain while referenced by protocol-restricted rule "%s"', target_id, r.name || r.id));
						}
					}
				}

				let is_new = (existing == null);
				let old_type = existing ? (existing.type || 'url') : null;
				let old_fname = existing ? (existing.filename || '') : '';
				let old_url = existing ? trim('' + (existing.url || '')) : '';
				let old_fmt = existing ? lc(trim('' + (existing.format || 'ip'))) : 'ip';
				if (old_fmt != 'ip' && old_fmt != 'domain')
					old_fmt = 'ip';
				let old_family_raw = existing ? lc(trim('' + (existing.family || 'auto'))) : 'auto';
				let old_family = (old_fmt == 'domain')
					? 'auto'
					: ((old_family_raw == 'ipv4' || old_family_raw == 'ipv6') ? old_family_raw : 'auto');

				let local_path = (ltype == 'local') ? (cfg.local_lists_dir + '/' + filename) : null;
				let need_local_validate = false;
				if (ltype == 'local') {
					let dup = find_list_by_filename(uci_cfg, filename, target_id);
					if (dup)
						return fail(common.ERR_CONFLICT, sprintf('filename "%s" is already used by list_source "%s"', filename, dup.id));

					let st_existing = fs.lstat(local_path);
					if (st_existing && st_existing.type != 'file')
						return fail(common.ERR_INVALID_ARG, 'local list path must be a regular file');

					need_local_validate = (is_new || old_type != 'local' || old_fname != filename || old_fmt != fmt || old_family != family) &&
						(fs.stat(local_path) != null);
				}

				function commit_list_source() {
					let cur = open_uci(cfg);
					if (!cur)
						return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

					cur.set('nimbus', target_id, 'list_source');
					cur.set('nimbus', target_id, 'name', name);
					cur.set('nimbus', target_id, 'type', ltype);
					cur.set('nimbus', target_id, 'format', fmt);
					cur.set('nimbus', target_id, 'enabled', to_uci_bool(a.enabled, true));
					cur.set('nimbus', target_id, 'family', family);
					if (ltype == 'local') {
						cur.set('nimbus', target_id, 'filename', filename);
						cur.set('nimbus', target_id, 'url', '');
						cur.set('nimbus', target_id, 'via_proxy', '0');
					} else {
						cur.set('nimbus', target_id, 'filename', '');
						cur.set('nimbus', target_id, 'url', url);
						cur.set('nimbus', target_id, 'via_proxy', to_uci_bool(a.via_proxy, false));
					}

					let committed = cur.commit('nimbus');
					cur.unload('nimbus');
					if (!committed)
						return fail(common.ERR_INTERNAL, 'failed to commit list_source metadata');

					if (existing) {
						if (old_type == 'local' && (ltype != 'local' || old_fname != filename)) {
							if (common.is_valid_list_filename(old_fname) && !find_list_by_filename(read_uci(cfg), old_fname, null))
								fs.unlink(cfg.local_lists_dir + '/' + old_fname);
						} else if (old_type == 'url' && (ltype != 'url' || old_url != url || old_fmt != fmt)) {
							fs.unlink(cfg.cache_lists_dir + '/' + target_id + '.txt');
						}
					}

					if (ltype == 'local' && !fs.stat(local_path))
						common.atomic_write(local_path, '', 0644);

					return { ok: true };
				}

				function format_save_reply(rl) {
					return {
						ok: true,
						section_id: target_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				}

				if (!need_local_validate) {
					let c_res = commit_list_source();
					if (!c_res.ok)
						return c_res;
					return reload_access_async(req, cfg, release_once, {}, format_save_reply);
				}

				in_flight_write = true;
				let ar = run_ucode_worker_manual(req, cfg, 'validate_local_list', {
					path: local_path,
					filename: filename,
					format: fmt,
					family: family
				}, (vres, rc, reply_once) => {
					if (!vres || vres.ok !== true) {
						in_flight_write = false;
						release_once();
						reply_once(fail(
							vres?.code || common.ERR_VALIDATE_FAILED,
							vres?.error || sprintf('existing file "%s" contains entries incompatible with format "%s"', filename, fmt),
							vres?.invalid_lines ? { invalid_lines: vres.invalid_lines } : null
						));
						return;
					}

					let c_res = commit_list_source();
					if (!c_res.ok) {
						in_flight_write = false;
						release_once();
						reply_once(c_res);
						return;
					}

					spawn_subworker(cfg, 'reload_access', {
						opts: {
							...build_worker_opts(cfg),
							skip_lock: true
						}
					}, (rl) => {
						in_flight_write = false;
						release_once();
						if (!rl || rl.ok === false) {
							reply_once(fail(rl?.code || common.ERR_INTERNAL, rl?.error || 'failed to reload access control'));
							return;
						}
						reply_once(format_save_reply(rl));
					});
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	list_read: {
		args: { filename: '' },
		call: function(req) {
			let cfg = get_cfg();
			return read_validated_file(req.args?.filename, common.is_valid_list_filename, cfg.local_lists_dir, 'list');
		}
	},

	list_save: {
		args: { filename: '', content: '', from_upload: false },
		call: function(req) {
			let cfg = get_cfg();
			let filename = req.args?.filename;
			if (!common.is_valid_list_filename(filename))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid list filename: %s', '' + filename));

			let from_upload = (req.args?.from_upload === true);
			if (!from_upload) {
				if (type(req.args?.content) != 'string')
					return fail(common.ERR_INVALID_ARG, 'content must be a string');
				if (length(req.args.content) > common.MAX_DIRECT_TEXT_BYTES) {
					return fail(common.ERR_INVALID_ARG,
						sprintf('content exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
				}
			}

			return with_write_lock(cfg, (release_once) => {
				if (from_upload) {
					let lst = fs.lstat(cfg.upload_list_path);
					if (!lst)
						return fail(common.ERR_NOT_FOUND, sprintf('uploaded file not found: %s', cfg.upload_list_path));
					if (lst.type != 'file')
						return fail(common.ERR_INVALID_ARG, 'uploaded path must be a regular file (symlinks rejected)');
				}

				let uci_cfg = read_uci(cfg);
				let match_src = find_list_by_filename(uci_cfg, filename, null);
				if (!match_src) {
					cleanup_upload(from_upload, cfg.upload_list_path);
					return fail(common.ERR_NOT_FOUND, sprintf('no local list_source registered for filename "%s"', filename));
				}

				let fmt = (lc(trim('' + (match_src.section.format || 'ip'))) == 'domain') ? 'domain' : 'ip';
				let family = (fmt == 'domain') ? 'auto' : (match_src.section.family || 'auto');
				let active_refs = filter(lu.find_rules_using_list(uci_cfg, match_src.id), (r) => r.enabled);
				let is_referenced = (match_src.section.enabled != '0' && match_src.section.enabled !== false &&
					uci_cfg?.access?.enabled != '0' && uci_cfg?.access?.enabled !== false &&
					length(active_refs) > 0);

				in_flight_write = true;
				let ar = run_ucode_worker(req, cfg, 'list_save_and_reload', {
					filename: filename,
					source_id: match_src.id,
					format: fmt,
					family: family,
					content: from_upload ? null : req.args.content,
					from_upload: from_upload,
					upload_path: cfg.upload_list_path,
					is_referenced: is_referenced,
					opts: build_worker_opts(cfg)
				}, (res) => {
					in_flight_write = false;
					cleanup_upload(from_upload, cfg.upload_list_path);
					release_once();
					return res || fail(common.ERR_INTERNAL, 'list_save worker failed');
				}, () => {
					in_flight_write = false;
					cleanup_upload(from_upload, cfg.upload_list_path);
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	list_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let section_id = req.args?.section_id;
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + section_id));

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[section_id];
				if (type(sec) != 'object' || sec['.type'] != 'list_source')
					return fail(common.ERR_NOT_FOUND, sprintf('list_source section "%s" not found', section_id));

				let refs = lu.find_rules_using_list(uci_cfg, section_id);
				if (length(refs) > 0) {
					let names = [];
					for (let r in refs)
						push(names, r.name || r.id);
					return fail(common.ERR_CONFLICT,
						sprintf('cannot delete list_source "%s" while referenced by access rule(s): %s', section_id, join(', ', names)));
				}

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.delete('nimbus', section_id);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to delete list_source section');

				if ((sec.type || 'url') == 'local') {
					if (common.is_valid_list_filename(sec.filename) && !find_list_by_filename(read_uci(cfg), sec.filename, null))
						fs.unlink(cfg.local_lists_dir + '/' + sec.filename);
				} else {
					fs.unlink(cfg.cache_lists_dir + '/' + section_id + '.txt');
				}

				return reload_access_async(req, cfg, release_once, {}, (rl) => {
					return {
						ok: true,
						section_id: section_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				});
			});
		}
	},

	list_update: {
		args: { section_id: '' },
		call: function(req) {
			return dispatch_updater_rpc(req, get_cfg(), 'list');
		}
	},

	core_info: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			if (type(cfg.mock_core_info) == 'function')
				return cfg.mock_core_info(cfg);

			return dispatch_async_read(req, cfg, 'core_info', {
				opts: build_worker_opts(cfg)
			}, (res) => {
				return res || fail(common.ERR_INTERNAL, 'failed to collect core info');
			});
		}
	},

	core_check_update: {
		args: { channel: '' },
		call: function(req) {
			let cfg = get_cfg();
			let raw_ch = (type(req.args?.channel) == 'string') ? lc(trim(req.args.channel)) : '';
			if (length(raw_ch) > 0 && raw_ch != 'stable' && raw_ch != 'prerelease' && raw_ch != 'all')
				return fail(common.ERR_INVALID_ARG, 'channel must be "stable", "prerelease", or "all"');

			if (type(cfg.mock_core_check) == 'function')
				return cfg.mock_core_check(cfg, raw_ch);

			let wopts = build_worker_opts(cfg);
			if (length(raw_ch) > 0)
				wopts.channel = raw_ch;

			return dispatch_async_read(req, cfg, 'core_check_update', {
				opts: wopts
			}, (res) => {
				return res || fail(common.ERR_NETWORK, 'failed to check core updates');
			});
		}
	},

	core_install: {
		args: { channel: '', source: '', download_url: '', digest: '', asset_size: 0 },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let source = trim('' + (a.source || 'github'));
			if (source != 'github' && source != 'upload')
				return fail(common.ERR_INVALID_ARG, sprintf('unsupported core installation source "%s"', source));

			let raw_ch = (type(a.channel) == 'string') ? lc(trim(a.channel)) : '';
			if (source == 'github') {
				if (raw_ch != 'stable' && raw_ch != 'prerelease')
					return fail(common.ERR_INVALID_ARG, 'channel must be "stable" or "prerelease" for GitHub installation');
			} else if (length(raw_ch) > 0 && raw_ch != 'auto' && raw_ch != 'stable' && raw_ch != 'prerelease') {
				return fail(common.ERR_INVALID_ARG, 'channel must be empty, "auto", "stable", or "prerelease"');
			}

			let dl_url = trim('' + (a.download_url || ''));
			if (length(dl_url) > 0 && !is_http_url(dl_url))
				return fail(common.ERR_INVALID_ARG, 'invalid download_url');

			let digest = trim('' + (a.digest || ''));
			if (length(digest) > 0 && !match(digest, /^(sha256:)?[0-9a-fA-F]{64}$/i))
				return fail(common.ERR_INVALID_ARG, 'invalid sha256 digest format');

			let asset_size = 0;
			if (a.asset_size != null && a.asset_size !== '' && a.asset_size !== 0 && a.asset_size !== '0') {
				asset_size = parse_int_range(a.asset_size, 1, 2147483647);
				if (asset_size == null)
					return fail(common.ERR_INVALID_ARG, 'asset_size must be a positive integer');
			}

			if (source == 'upload') {
				let lst = fs.lstat(cfg.upload_bin_path);
				if (!lst)
					return fail(common.ERR_NOT_FOUND, 'uploaded core file not found');
				if (lst.type != 'file')
					return fail(common.ERR_INVALID_ARG, 'uploaded core path must be a regular file (symlinks rejected)');
			}

			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is already in progress');

			return with_write_lock(cfg, () => {
				let target_channel = (raw_ch == 'stable' || raw_ch == 'prerelease') ? raw_ch : null;

				let opts = {
					...build_worker_opts(cfg),
					source: source
				};
				if (target_channel)
					opts.channel = target_channel;
				if (length(dl_url) > 0)
					opts.download_url = dl_url;
				if (length(digest) > 0)
					opts.digest = digest;
				if (asset_size > 0)
					opts.asset_size = asset_size;

				let args_path = create_tmp_json_path('nimbus-core-args');
				if (!common.write_json_atomic(args_path, { opts: opts }, 0600)) {
					fs.unlink(args_path);
					return fail(common.ERR_INTERNAL, 'failed to stage core install arguments');
				}

				common.write_json_atomic(cfg.core_task_file, {
					ok: true,
					channel: target_channel,
					state: 'checking_space',
					progress: 5,
					message: 'Starting core installation',
					installed_version: null,
					error: null,
					updated_at: time()
				}, 0600);

				core_task_running = true;
				let spawned = run_detached(
					cfg.ucode_bin,
					[ '-S', '-L', cfg.lib_dir, cfg.lib_dir + '/rpc_worker.uc', 'core_install', args_path, '' ],
					build_child_env(cfg),
					(rc) => {
						core_task_running = false;
						fs.unlink(args_path);
						let cur_task = common.read_json(cfg.core_task_file);
						let st_task = cur_task?.state;
						if (st_task != 'done' && st_task != 'succeeded' && st_task != 'failed' && st_task != 'idle') {
							let err_msg = sprintf('core install worker exited with code %d', rc);
							common.write_json_atomic(cfg.core_task_file, {
								ok: false,
								channel: cur_task?.channel ?? target_channel,
								state: 'failed',
								code: common.ERR_INTERNAL,
								progress: 0,
								message: err_msg,
								installed_version: null,
								error: err_msg,
								updated_at: time()
							}, 0600);
						}
					}
				);

				if (!spawned) {
					core_task_running = false;
					fs.unlink(args_path);
					common.write_json_atomic(cfg.core_task_file, {
						ok: false,
						channel: target_channel,
						state: 'failed',
						progress: 0,
						message: 'failed to spawn core installer',
						installed_version: null,
						error: 'failed to spawn core installer',
						updated_at: time()
					}, 0600);
					return fail(common.ERR_INTERNAL, 'failed to start core installation worker');
				}

				return { ok: true, started: true, channel: target_channel };
			});
		}
	},

	core_task_status: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return cm.get_task_status({ task_file: cfg.core_task_file });
		}
	},

	core_switch: {
		args: { bin_path: '' },
		call: function(req) {
			let cfg = get_cfg();
			let norm_bin = common.normalize_abs_file(req.args?.bin_path);
			if (!norm_bin)
				return fail(common.ERR_INVALID_ARG, 'bin_path must be a valid absolute file path');

			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is currently in progress');

			return with_write_lock(cfg, (release_once) => {
				in_flight_write = true;
				let ar = run_ucode_worker_manual(req, cfg, 'core_switch_precheck', {
					bin_path: norm_bin,
					opts: {
						...build_worker_opts(cfg),
						skip_lock: true
					}
				}, (res, rc, reply_once) => {
					if (!res || res.ok !== true) {
						in_flight_write = false;
						release_once();
						reply_once(res || fail(common.ERR_VALIDATE_FAILED, 'core switch pre-validation failed'));
						return;
					}

					let cur = open_uci(cfg);
					if (!cur) {
						in_flight_write = false;
						release_once();
						reply_once(fail(common.ERR_INTERNAL, 'failed to open UCI cursor'));
						return;
					}

					let cur_uci = read_uci(cfg);
					if (!cur_uci?.core)
						cur.set('nimbus', 'core', 'core');
					if (!cur_uci?.core?.bin_dir)
						cur.set('nimbus', 'core', 'bin_dir', common.resolve_core_dir(cur_uci, { bin_dir: cfg.bin_dir }));
					cur.set('nimbus', 'core', 'active_bin', res.bin_path);
					let committed = cur.commit('nimbus');
					cur.unload('nimbus');
					if (!committed) {
						in_flight_write = false;
						release_once();
						reply_once(fail(common.ERR_INTERNAL, 'failed to commit active_bin to UCI'));
						return;
					}

					let st_before = common.read_state(cfg.state_file) || {};
					let svc_active = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
					let svc_enabled = (cur_uci?.global?.enabled == '1');
					let need_reload = (!cfg.skip_reload && svc_active && svc_enabled);

					if (!need_reload) {
						if (type(st_before) == 'object' && exists(st_before, 'state')) {
							let prev_core = (type(st_before.core) == 'object') ? st_before.core : {};
							st_before.core = {
								...prev_core,
								bin_path: res.bin_path,
								managed: (res.managed === true),
								channel: res.channel ?? null,
								release_type: res.release_type || 'unknown',
								version: res.version,
								bin_sha256: null,
								bin_size: res.bin_size,
								bin_mtime: res.bin_mtime
							};
							common.write_state(st_before, cfg.state_file);
						}
						in_flight_write = false;
						release_once();
						reply_once({
							ok: true,
							bin_path: res.bin_path,
							managed: (res.managed === true),
							channel: res.channel ?? null,
							release_type: res.release_type || 'unknown',
							version: res.version,
							reloaded: false
						});
						return;
					}

					release_once();
					spawn_init_reload_reply(cfg, reply_once, {
						ok: true,
						bin_path: res.bin_path,
						managed: (res.managed === true),
						channel: res.channel ?? null,
						release_type: res.release_type || 'unknown',
						version: res.version,
						reloaded: true
					}, (next_state) => ({ state: next_state }));
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	core_remove: {
		args: { channel: '' },
		call: function(req) {
			let cfg = get_cfg();
			let raw_ch = (type(req.args?.channel) == 'string') ? lc(trim(req.args.channel)) : '';
			if (raw_ch != 'stable' && raw_ch != 'prerelease')
				return fail(common.ERR_INVALID_ARG, 'channel must be "stable" or "prerelease"');

			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is currently in progress');

			return with_write_lock(cfg, () => {
				let uci_cfg = read_uci(cfg);
				let target_bin = common.resolve_slot_bin_path(raw_ch, uci_cfg, { bin_dir: cfg.bin_dir });
				let active_bin = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
				let is_active = common.same_bin_path(target_bin, active_bin);
				if (is_active && cm.is_service_active({ state_file: cfg.state_file, pid_file: cfg.pid_file }))
					return fail(common.ERR_CONFLICT, 'cannot remove the active core binary while service is running; stop the service or switch to another core first');

				let lst = fs.lstat(target_bin);
				if (lst) {
					if (lst.type == 'directory')
						return fail(common.ERR_INVALID_ARG, 'target binary path is a directory');
					if (!fs.unlink(target_bin))
						return fail(common.ERR_INTERNAL, sprintf('failed to remove %s', target_bin));
				}

				if (is_active) {
					let cur = open_uci(cfg);
					if (!cur)
						return fail(common.ERR_INTERNAL, 'failed to initialize UCI cursor');
					if (!uci_cfg?.core)
						cur.set('nimbus', 'core', 'core');
					cur.set('nimbus', 'core', 'active_bin', '');
					let committed = cur.commit('nimbus');
					cur.unload('nimbus');
					if (!committed)
						return fail(common.ERR_INTERNAL, 'failed to clear active_bin in UCI');

					let st = common.read_state(cfg.state_file);
					if (type(st) == 'object' && type(st.core) == 'object') {
						st.core = {
							...st.core,
							managed: false,
							channel: null,
							release_type: null,
							bin_path: null,
							version: null,
							bin_sha256: null,
							bin_size: null,
							bin_mtime: null
						};
						common.write_state(st, cfg.state_file);
					}
				}

				return {
					ok: true,
					channel: raw_ch,
					cleared_active: is_active
				};
			});
		}
	},

	core_settings_save: {
		args: { bin_dir: '', repo: '', mirror_prefix: '', download_via_proxy: false },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};

			let bin_dir = common.normalize_abs_dir((type(a.bin_dir) == 'string') ? a.bin_dir : '');
			if (!bin_dir)
				return fail(common.ERR_INVALID_ARG, 'bin_dir must be a valid absolute directory path');

			let dst_st = fs.stat(bin_dir);
			if (dst_st && dst_st.type != 'directory')
				return fail(common.ERR_INVALID_ARG, 'bin_dir points to a file instead of a directory');

			let repo = (type(a.repo) == 'string') ? trim(a.repo) : '';
			if (!match(repo, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/))
				return fail(common.ERR_INVALID_ARG, 'repo must match owner/repo format (e.g. SagerNet/sing-box)');

			let mirror_prefix = (type(a.mirror_prefix) == 'string') ? trim(a.mirror_prefix) : '';
			if (length(mirror_prefix) > 0 && !is_http_url(mirror_prefix))
				return fail(common.ERR_INVALID_ARG, 'mirror_prefix must be empty or start with http:// or https://');

			let via_proxy = to_uci_bool(a.download_via_proxy, false);

			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is currently in progress');

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let old_dir = common.resolve_core_dir(uci_cfg, {});
				let old_active_bin = common.resolve_active_core_bin(uci_cfg, { bin_dir: old_dir });
				let old_slot_ch = old_active_bin
					? common.resolve_managed_slot_channel(old_active_bin, uci_cfg, { bin_dir: old_dir })
					: null;
				let dir_changed = (old_dir != bin_dir);
				let remapped_bin = (dir_changed && old_slot_ch)
					? common.resolve_slot_bin_path(old_slot_ch, null, { bin_dir: bin_dir })
					: null;

				if (!common.ensure_dir(bin_dir, 0755))
					return fail(common.ERR_INTERNAL, sprintf('failed to create core directory: %s', bin_dir));

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				if (!uci_cfg?.core)
					cur.set('nimbus', 'core', 'core');
				cur.set('nimbus', 'core', 'bin_dir', bin_dir);
				if (remapped_bin)
					cur.set('nimbus', 'core', 'active_bin', remapped_bin);
				cur.set('nimbus', 'core', 'repo', repo);
				if (length(mirror_prefix) > 0)
					cur.set('nimbus', 'core', 'mirror_prefix', mirror_prefix);
				else
					cur.delete('nimbus', 'core', 'mirror_prefix');
				cur.set('nimbus', 'core', 'download_via_proxy', via_proxy);

				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to commit core settings');

				if (!remapped_bin) {
					return {
						ok: true,
						reloaded: false,
						core_missing: false
					};
				}

				let new_bin_ok = (fs.stat(remapped_bin)?.type == 'file' && fs.access(remapped_bin, 'x'));
				let st_before = common.read_state(cfg.state_file) || {};
				let svc_active = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
				let svc_enabled = (uci_cfg?.global?.enabled == '1');

				if (!svc_active || !svc_enabled || !new_bin_ok || cfg.skip_reload) {
					return {
						ok: true,
						reloaded: false,
						core_missing: !new_bin_ok
					};
				}

				in_flight_write = true;
				release_once();
				let ar = run_async(req, cfg, cfg.init_script, [ 'reload' ], (rc) => {
					in_flight_write = false;
					let st_after = common.read_state(cfg.state_file) || {};
					let err = format_init_action_error(st_after, 'reload', rc, null);
					if (err)
						return err;
					return {
						ok: true,
						reloaded: true,
						state: normalize_state_name(st_after.state),
						core_missing: false
					};
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	composer_list: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			return dispatch_async_read(req, cfg, 'composer_list', {
				uci: read_uci(cfg),
				composers_dir: cfg.composers_dir,
				profiles_dir: cfg.profiles_dir
			}, (res) => res || fail(common.ERR_INTERNAL, 'composer_list worker failed'));
		}
	},

	composer_get: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let uci_cfg = read_uci(cfg);
			let section_id = (type(req.args?.section_id) == 'string') ? trim(req.args.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + req.args?.section_id));

			let resolved = cc.resolve_composer_path(uci_cfg, section_id, cfg.composers_dir);
			if (!resolved.ok)
				return resolved;

			let cpath = resolved.path;
			let lf = cc.load_composer_file(cpath);
			if (lf.exists && !lf.ok)
				return fail(lf.code, lf.error);
			let exists_flag = lf.exists;
			let comp = lf.ok ? lf.composer : cc.create_empty_composer();
			let st = lf.ok ? { mtime: lf.mtime } : null;
			let plist = pu.list_profiles(uci_cfg, {
				uci_confdir: cfg.uci_confdir,
				uci_savedir: cfg.uci_savedir,
				profiles_dir: cfg.profiles_dir,
				composers_dir: cfg.composers_dir
			});
			let g = uci_cfg?.global || {};
			let p = uci_cfg?.proxy || {};
			let d = uci_cfg?.dns || {};

			let up_dns = cb.resolve_wan_upstream_dns(uci_cfg, {
				...build_net_opts(cfg),
				resolv_auto_path: cfg.resolv_auto_path,
				wan_dns_servers: cfg.wan_dns_servers
			});

			return {
				ok: true,
				id: resolved.id,
				name: resolved.name,
				filename: resolved.section.filename,
				active: (g.active_profile == resolved.id),
				exists: exists_flag,
				mtime: exists_flag ? st.mtime : null,
				composer: comp,
				composer_json: sprintf('%.2J\n', comp),
				profiles: plist?.profiles || [],
				auto_inbounds: {
					proxy_mode: g.proxy_mode || 'tproxy_redirect',
					redirect_port: parse_int_range(p.redirect_port, 1, 65535) ?? common.DEFAULT_REDIRECT_PORT,
					tproxy_port: parse_int_range(p.tproxy_port, 1, 65535) ?? common.DEFAULT_TPROXY_PORT,
					dns_mode: d.mode || 'none',
					singbox_dns_port: parse_int_range(d.singbox_dns_port, 1, 65535) ?? common.DEFAULT_DNS_PORT
				},
				upstream_dns: {
					server: up_dns?.server ?? null,
					interface: up_dns?.interface ?? null,
					side_lan_risk: (up_dns?.side_lan_risk === true)
				}
			};
		}
	},

	composer_create: {
		args: {
			name: '',
			filename: '',
			init_mode: '',
			clone_from: '',
			import_profile_id: '',
			content: ''
		},
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let name = trim('' + (a.name || ''));
			if (length(name) == 0)
				return fail(common.ERR_INVALID_ARG, 'composer name is required');

			let init_mode = trim('' + (a.init_mode || 'standard'));
			if (index([ 'standard', 'blank', 'clone', 'import_profile', 'import_json' ], init_mode) < 0)
				return fail(common.ERR_INVALID_ARG, 'init_mode must be standard, blank, clone, import_profile, or import_json');

			let raw_fname = (type(a.filename) == 'string') ? trim(a.filename) : '';
			if (length(raw_fname) > 0 && !common.is_valid_profile_filename(raw_fname))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid composer filename: %s', raw_fname));

			return with_write_lock(cfg, () => {
				let uci_cfg = read_uci(cfg);
				let filename = (length(raw_fname) > 0) ? raw_fname : make_unique_composer_filename(uci_cfg, name, cfg.composers_dir);

				let dup = find_composer_by_filename(uci_cfg, filename, null);
				if (dup)
					return fail(common.ERR_CONFLICT, sprintf('filename "%s" is already used by composer "%s"', filename, dup.id));
				if (fs.lstat(cfg.composers_dir + '/' + filename) != null)
					return fail(common.ERR_CONFLICT, sprintf('composer file "%s" already exists on disk', filename));

				let initial_comp = null;
				let warnings = [];

				if (init_mode == 'blank') {
					initial_comp = cc.create_empty_composer();
				} else if (init_mode == 'standard') {
					initial_comp = cc.create_standard_preset();
					let api_svc = initial_comp?.override?.services?.[0];
					if (type(api_svc) == 'object' && api_svc.type == 'api' && !api_svc.secret) {
						let sec = generate_api_secret();
						if (sec)
							api_svc.secret = sec;
					}
				} else if (init_mode == 'clone') {
					let src_id = (type(a.clone_from) == 'string') ? trim(a.clone_from) : '';
					if (!is_valid_section_id(src_id))
						return fail(common.ERR_INVALID_ARG, sprintf('invalid clone_from section_id: %s', '' + a.clone_from));
					let src_res = cc.resolve_composer_path(uci_cfg, src_id, cfg.composers_dir);
					if (!src_res.ok)
						return src_res;
					let loaded = cc.read_composer(src_res.path);
					if (!loaded)
						return fail(common.ERR_NOT_FOUND, sprintf('source composer file not found or invalid: %s', src_res.section.filename));
					initial_comp = cc.deep_clone(loaded);
				} else if (init_mode == 'import_profile') {
					let pid = (type(a.import_profile_id) == 'string') ? trim(a.import_profile_id) : '';
					if (!is_valid_section_id(pid))
						return fail(common.ERR_INVALID_ARG, sprintf('invalid import_profile_id: %s', '' + a.import_profile_id));
					let psec = uci_cfg?.[pid];
					if (type(psec) != 'object' || psec['.type'] != 'profile')
						return fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', pid));
					let rf = read_validated_file(psec.filename, common.is_valid_profile_filename, cfg.profiles_dir, 'profile');
					if (!rf.ok)
						return rf;
					let imp = cc.import_from_singbox(rf.content);
					if (!imp || !imp.ok)
						return imp || fail(common.ERR_VALIDATE_FAILED, 'failed to import sing-box profile');
					initial_comp = imp.composer;
					warnings = imp.warnings || [];
				} else if (init_mode == 'import_json') {
					if (type(a.content) != 'string' || length(trim(a.content)) == 0)
						return fail(common.ERR_INVALID_ARG, 'content is required when init_mode is import_json');
					if (length(a.content) > common.MAX_DIRECT_TEXT_BYTES) {
						return fail(common.ERR_INVALID_ARG,
							sprintf('content exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
					}
					let imp = cc.import_from_singbox(a.content);
					if (!imp || !imp.ok)
						return imp || fail(common.ERR_VALIDATE_FAILED, 'failed to import sing-box JSON');
					initial_comp = imp.composer;
					warnings = imp.warnings || [];
				}

				let target_id = make_unique_section_id(uci_cfg, filename || name, 'composer');
				let target_path = cfg.composers_dir + '/' + filename;

				let sv = cc.save_composer(initial_comp, target_path);
				if (!sv || !sv.ok)
					return sv || fail(common.ERR_INTERNAL, 'failed to write composer file');

				let cur = open_uci(cfg);
				if (!cur) {
					fs.unlink(target_path);
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');
				}

				cur.set('nimbus', target_id, 'composer');
				cur.set('nimbus', target_id, 'name', name);
				cur.set('nimbus', target_id, 'filename', filename);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed) {
					fs.unlink(target_path);
					return fail(common.ERR_INTERNAL, 'failed to commit composer metadata');
				}

				return {
					ok: true,
					section_id: target_id,
					name: name,
					filename: filename,
					warnings: warnings
				};
			});
		}
	},

	composer_nodes: {
		args: { section_id: '', node_set_ids: '', composer: {}, composer_json: '' },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let cp = parse_composer_arg(a, false);
			if (!cp.ok)
				return cp;

			let node_set_ids = (exists(a, 'node_set_ids') && a.node_set_ids != null) ? a.node_set_ids : '';
			if (type(node_set_ids) != 'string')
				return fail(common.ERR_INVALID_ARG, 'node_set_ids must be a string');

			let uci_cfg = read_uci(cfg);
			let qopts = {
				composers_dir: cfg.composers_dir,
				profiles_dir: cfg.profiles_dir,
				node_set_ids: node_set_ids
			};
			if (cp.provided) {
				qopts.composer = cp.composer;
			} else {
				let section_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
				if (!is_valid_section_id(section_id))
					return fail(common.ERR_INVALID_ARG, 'section_id or composer/composer_json is required');
				let resolved = cc.resolve_composer_path(uci_cfg, section_id, cfg.composers_dir);
				if (!resolved.ok)
					return resolved;
				qopts.composer_file = resolved.path;
			}

			return dispatch_async_read(req, cfg, 'composer_nodes', {
				uci: uci_cfg,
				qopts: qopts
			}, (res) => res || fail(common.ERR_INTERNAL, 'composer_nodes worker failed'));
		}
	},

	composer_preview: {
		args: { section_id: '', composer: {}, composer_json: '', validate: true },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let cp = parse_composer_arg(a, false);
			if (!cp.ok)
				return cp;

			let uci_cfg = read_uci(cfg);
			let comp_to_use = null;
			let composer_file = null;
			if (cp.provided) {
				let norm = cc.normalize_composer(cp.composer);
				if (!norm.ok)
					return norm;
				comp_to_use = norm.composer;
			} else {
				let section_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
				if (!is_valid_section_id(section_id))
					return fail(common.ERR_INVALID_ARG, 'section_id or composer/composer_json is required');
				let resolved = cc.resolve_composer_path(uci_cfg, section_id, cfg.composers_dir);
				if (!resolved.ok)
					return resolved;
				composer_file = resolved.path;
			}

			let want_validate = (a.validate !== false);
			let bin_path = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
			let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));

			return dispatch_async_read(req, cfg, 'composer_preview', {
				composer: comp_to_use,
				composer_file: composer_file,
				validate: want_validate,
				bin_path: bin_path,
				bin_ok: bin_ok,
				check_dir: cfg.check_dir,
				opts: {
					...build_worker_opts(cfg),
					bin_path: bin_path
				}
			}, (res) => {
				return res || fail(common.ERR_INTERNAL, 'composer_preview worker failed');
			});
		}
	},

	composer_save: {
		args: { section_id: '', name: '', composer: {}, composer_json: '', validate: true, reload: false },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let section_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + a.section_id));

			let want_name = (exists(a, 'name') && a.name != null) ? trim('' + a.name) : null;
			if (want_name != null && length(want_name) == 0)
				return fail(common.ERR_INVALID_ARG, 'composer name cannot be empty');

			let cp = parse_composer_arg(a, true);
			if (!cp.ok)
				return cp;

			let norm = cc.normalize_composer(cp.composer);
			if (!norm.ok)
				return norm;

			let norm_json = sprintf('%.2J\n', norm.composer);
			if (length(norm_json) > common.MAX_DIRECT_TEXT_BYTES) {
				return fail(common.ERR_INVALID_ARG,
					sprintf('composer exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
			}

			let want_validate = (a.validate !== false);
			let want_reload = (a.reload === true);

			return with_write_lock(cfg, (release_once) => {
				let uci_cfg = read_uci(cfg);
				let resolved = cc.resolve_composer_path(uci_cfg, section_id, cfg.composers_dir);
				if (!resolved.ok)
					return resolved;

				let is_active = (uci_cfg?.global?.active_profile == section_id);
				let bin_path = common.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
				let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));
				let final_name = (want_name != null) ? want_name : resolved.name;

				in_flight_write = true;
				let ar = run_ucode_worker_manual(req, cfg, 'composer_save', {
					composer: norm.composer,
					composer_file: resolved.path,
					validate: want_validate,
					bin_path: bin_path,
					bin_ok: bin_ok,
					opts: {
						...build_worker_opts(cfg),
						bin_path: bin_path
					}
				}, (res, rc, reply_once) => {
					if (!res || res.ok !== true) {
						in_flight_write = false;
						release_once();
						reply_once(res || fail(common.ERR_INTERNAL, 'composer_save worker failed'));
						return;
					}

					if (want_name != null && want_name != resolved.name) {
						let cur = open_uci(cfg);
						if (!cur) {
							in_flight_write = false;
							release_once();
							reply_once(fail(common.ERR_INTERNAL, 'failed to open UCI cursor'));
							return;
						}
						cur.set('nimbus', section_id, 'name', want_name);
						let committed = cur.commit('nimbus');
						cur.unload('nimbus');
						if (!committed) {
							in_flight_write = false;
							release_once();
							reply_once(fail(common.ERR_INTERNAL, 'failed to commit composer name'));
							return;
						}
					}

					let st_before = common.read_state(cfg.state_file) || {};
					let active_svc = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
					let need_reload = (want_reload && active_svc && is_active);

					if (!need_reload) {
						in_flight_write = false;
						release_once();
						reply_once({
							ok: true,
							section_id: section_id,
							name: final_name,
							checked: res.checked === true,
							changed: res.changed === true,
							mtime: res.mtime ?? null,
							reload_required: (active_svc && is_active && res.changed === true),
							reloaded: false,
							composer: res.composer,
							composer_json: res.composer_json,
							warnings: res.warnings || []
						});
						return;
					}

					release_once();
					spawn_init_reload_reply(cfg, reply_once, {
						ok: true,
						section_id: section_id,
						name: final_name,
						checked: res.checked === true,
						changed: res.changed === true,
						mtime: res.mtime ?? null,
						reload_required: true,
						reloaded: true,
						composer: res.composer,
						composer_json: res.composer_json,
						warnings: res.warnings || []
					}, (next_state) => ({
						section_id: section_id,
						name: final_name,
						checked: res.checked === true,
						changed: res.changed === true,
						mtime: res.mtime ?? null,
						reload_required: true,
						reloaded: false,
						state: next_state,
						composer: res.composer,
						composer_json: res.composer_json,
						warnings: res.warnings || []
					}));
				}, () => {
					in_flight_write = false;
					release_once();
				});
				return { __async_result: ar };
			});
		}
	},

	composer_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			let section_id = (type(req.args?.section_id) == 'string') ? trim(req.args.section_id) : '';
			if (!is_valid_section_id(section_id))
				return fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + req.args?.section_id));

			return with_write_lock(cfg, () => {
				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[section_id];
				if (type(sec) != 'object' || sec['.type'] != 'composer')
					return fail(common.ERR_NOT_FOUND, sprintf('composer section "%s" not found', section_id));

				if (uci_cfg?.global?.active_profile == section_id)
					return fail(common.ERR_CONFLICT, sprintf('cannot delete active composer "%s"', section_id));

				let cur = open_uci(cfg);
				if (!cur)
					return fail(common.ERR_INTERNAL, 'failed to open UCI cursor');

				cur.delete('nimbus', section_id);
				let committed = cur.commit('nimbus');
				cur.unload('nimbus');
				if (!committed)
					return fail(common.ERR_INTERNAL, 'failed to delete composer section');

				let fname = sec.filename;
				if (common.is_valid_profile_filename(fname) && !find_composer_by_filename(read_uci(cfg), fname, null))
					fs.unlink(cfg.composers_dir + '/' + fname);

				return { ok: true, section_id: section_id };
			});
		}
	},

	composer_import: {
		args: { source: '', profile_id: '', content: '' },
		call: function(req) {
			let cfg = get_cfg();
			let a = req.args || {};
			let source = (type(a.source) == 'string') ? trim(a.source) : '';

			if (source == 'profile') {
				let pid = (type(a.profile_id) == 'string') ? trim(a.profile_id) : '';
				if (length(pid) == 0)
					return fail(common.ERR_INVALID_ARG, 'profile_id is required when source is profile');
				if (!is_valid_section_id(pid))
					return fail(common.ERR_INVALID_ARG, sprintf('invalid profile_id: %s', pid));

				let uci_cfg = read_uci(cfg);
				let sec = uci_cfg?.[pid];
				if (type(sec) != 'object' || sec['.type'] != 'profile')
					return fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', pid));
				if (!common.is_valid_profile_filename(sec.filename))
					return fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + sec.filename));

				let fpath = cfg.profiles_dir + '/' + sec.filename;
				let st = fs.lstat(fpath);
				if (!st)
					return fail(common.ERR_NOT_FOUND, sprintf('profile file not found: %s', sec.filename));
				if (st.type != 'file')
					return fail(common.ERR_INVALID_ARG, 'profile path must be a regular file');

				return dispatch_async_read(req, cfg, 'composer_import_profile', {
					profile_path: fpath,
					filename: sec.filename
				}, (res) => res || fail(common.ERR_INTERNAL, 'composer_import worker failed'));
			} else if (source == 'json') {
				if (type(a.content) != 'string')
					return fail(common.ERR_INVALID_ARG, 'content must be a string');
				if (length(a.content) > common.MAX_DIRECT_TEXT_BYTES) {
					return fail(common.ERR_INVALID_ARG,
						sprintf('content exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
				}
				if (length(trim(a.content)) == 0)
					return fail(common.ERR_INVALID_ARG, 'content is required when source is json');

				let res = cc.import_from_singbox(a.content);
				if (!res || !res.ok)
					return res || fail(common.ERR_VALIDATE_FAILED, 'failed to import sing-box configuration');

				return {
					ok: true,
					composer: res.composer,
					composer_json: sprintf('%.2J\n', res.composer),
					warnings: res.warnings || []
				};
			} else {
				return fail(common.ERR_INVALID_ARG, 'source must be profile or json');
			}
		}
	}
};

return { 'luci.nimbus': methods };
