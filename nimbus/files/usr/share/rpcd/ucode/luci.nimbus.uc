'use strict';

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as uloop from 'uloop';
import * as common from 'nimbus.common';
import * as state_store from 'nimbus.state_store';
import * as rctx from 'nimbus.runtime_ctx';
import * as net from 'nimbus.network';
import * as cb from 'nimbus.config_builder';
import * as cc from 'nimbus.config_composer';
import * as dns from 'nimbus.dns_manager';
import * as ac from 'nimbus.access_config';
import * as am from 'nimbus.access_manager';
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
	return rctx.from_env(ov);
}

const fail = common.fail;
const to_bool = common.to_bool;
const is_valid_section_id = common.is_valid_section_id;
const is_http_url = common.is_http_url;
const parse_int_range = common.parse_int_range;

function read_uci(cfg) {
	return common.uci_get_all('nimbus', cfg.uci_confdir, cfg.uci_savedir);
}

function commit_uci(cfg, mutate_fn, commit_err_msg) {
	return common.uci_commit(mutate_fn, {
		uci_confdir: cfg.uci_confdir,
		uci_savedir: cfg.uci_savedir,
		error: commit_err_msg
	});
}

const build_worker_opts = rctx.to_worker_opts;
const build_child_env = rctx.to_child_env;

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

function disconnect_ubus() {
	if (!shared_ubus)
		return;
	try {
		shared_ubus.disconnect();
	} catch (e) {
		// Best-effort teardown of stale ubus connection before reconnecting
	}
	shared_ubus = null;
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
				common.log_msg('warn', sprintf('detached callback error for %s: %s', cmd, '' + (e?.message || e)), env?.NIMBUS_LOG_FILE || null);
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
				common.log_msg('warn', sprintf('async cleanup error for %s: %s', cmd, '' + (e?.message || e)), cfg.log_file);
			}
		}
	}

	if (!cfg.disable_ubus) {
		// rpcd-mod-ucode (rpcd/ucode.c) only treats ubus.deferred returned from conn.defer()
		// as an async response token; target the zero-side-effect _defer_noop method so async RPCs
		// do not perform extraneous disk reads.
		let conn = get_ubus_conn(cfg);
		if (conn) {
			job.defer = conn.defer('luci.nimbus', '_defer_noop', {}, () => {
				job.defer = null;
			});
			if (!job.defer) {
				disconnect_ubus();
				conn = get_ubus_conn(cfg);
				if (conn) {
					job.defer = conn.defer('luci.nimbus', '_defer_noop', {}, () => {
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
				// Best-effort abort when process spawn fails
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
	return common.next_tmp_path(sprintf('%s/%s', tmp_dir, prefix)) + '.json';
}

function run_ucode_worker_manual(req, cfg, op, worker_args, on_result, on_cleanup) {
	let args_path = create_tmp_json_path('nimbus-rpc-args');
	let out_path = create_tmp_json_path('nimbus-rpc-out');

	if (!common.write_json_atomic(args_path, worker_args || {}, 0600)) {
		fs.unlink(args_path);
		let cleanup_err = () => {
			if (type(on_cleanup) == 'function') {
				try {
					on_cleanup();
				} catch (e2) {
					common.log_msg('warn', sprintf('worker cleanup error for %s: %s', op, '' + (e2?.message || e2)), cfg.log_file);
				}
			}
		};
		let sync_reply = null;
		try {
			on_result(fail(common.ERR_INTERNAL, 'failed to stage worker arguments'), -1, (obj) => {
				sync_reply = obj;
			});
		} catch (e) {
			cleanup_err();
			sync_reply = fail(common.ERR_INTERNAL, '' + (e?.message || e));
		}
		if (sync_reply == null) {
			cleanup_err();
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
			try {
				on_done(res, rc);
			} catch (e) {
				common.log_msg('warn', sprintf('subworker callback error for %s: %s', op, '' + (e?.message || e)), cfg.log_file);
			}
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
	if (rc == common.EXIT_LOCKED)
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

	let lock_released = false;
	let write_active = false;

	function release_file_lock() {
		if (!lock_released) {
			lock_released = true;
			common.release_lock(lock_fh);
		}
	}

	function finish() {
		if (write_active) {
			write_active = false;
			in_flight_write = false;
		}
		release_file_lock();
	}

	function activate() {
		write_active = true;
		in_flight_write = true;
	}

	function handoff_init_reload(reply_once, ok_payload, make_err_extra) {
		release_file_lock();
		let jid = ++job_seq;
		let job = { proc: null };
		active_jobs[jid] = job;
		job.proc = uloop.process(cfg.init_script, [ 'reload' ], build_child_env(cfg), (rc) => {
			delete active_jobs[jid];
			finish();
			try {
				let st_after = state_store.read(cfg.state_file) || {};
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
			finish();
			reply_once(fail(common.ERR_INTERNAL, 'failed to spawn service reload'));
		}
	}

	let wlock = {
		run_init: (req, argv, on_done) => {
			activate();
			release_file_lock();
			return run_async(req, cfg, cfg.init_script, argv, (rc) => {
				finish();
				return on_done(rc);
			}, finish);
		},
		run_worker: (req, op, worker_args, on_result, opts) => {
			let on_finally = (type(opts?.on_finally) == 'function') ? opts.on_finally : null;
			let done_once_flag = false;
			let cleanup = () => {
				if (!done_once_flag) {
					done_once_flag = true;
					if (on_finally) {
						try {
							on_finally();
						} catch (e) {
							common.log_msg('warn', sprintf('worker on_finally error for %s: %s', op, '' + (e?.message || e)), cfg.log_file);
						}
					}
					finish();
				}
			};
			activate();
			if (opts?.release_before_spawn === true)
				release_file_lock();
			return run_ucode_worker(req, cfg, op, worker_args, (res, rc) => {
				// Run on_result while nimbus.lock and in_flight_write are still held (e.g. profile_save finish_save).
				let reply = on_result(res, rc);
				cleanup();
				return reply;
			}, cleanup);
		},
		run_worker_manual: (req, op, worker_args, on_result, on_finally) => {
			let cleanup_flag = false;
			let cleanup = () => {
				if (!cleanup_flag) {
					cleanup_flag = true;
					if (type(on_finally) == 'function') {
						try {
							on_finally();
						} catch (e) {
							common.log_msg('warn', sprintf('worker on_finally error for %s: %s', op, '' + (e?.message || e)), cfg.log_file);
						}
					}
					finish();
				}
			};
			activate();
			return run_ucode_worker_manual(req, cfg, op, worker_args, (res, rc, reply_once) => {
				let finish_reply = (obj) => {
					cleanup();
					reply_once(obj);
				};
				on_result(res, rc, finish_reply, (ok_payload, make_err_extra) => {
					handoff_init_reload(reply_once, ok_payload, make_err_extra);
				});
			}, cleanup);
		}
	};

	try {
		let res = fn(wlock);
		if (type(res) == 'object' && exists(res, '__async_result')) {
			let ar = res.__async_result;
			if (!ar.started) {
				finish();
				return ar.reply;
			}
			return ar.deferred;
		}

		finish();
		return res;
	} catch (e) {
		finish();
		return fail(common.ERR_INTERNAL, '' + (e?.message || e));
	}
}

function sync_cron_nonblocking(kind, uci_cfg, cfg) {
	let cpath = cfg.crontab_file || common.CRONTABS_ROOT;
	let is_root = (cpath == common.CRONTABS_ROOT);
	let res = (kind == 'profile')
		? pu.sync_cron(uci_cfg, { crontab_file: cpath, skip_reload: true })
		: lu.sync_cron(uci_cfg, { crontab_file: cpath, skip_reload: true });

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
	let cached = dns.try_get_cached_dnsmasq_nftset(build_worker_opts(cfg));
	return cached.hit ? cached.nftset : null;
}

function format_access_summary(sa, nftset_bool, uci_cfg) {
	let src = (type(sa) == 'object') ? sa : null;
	let acc_pol = ac.parse_access_policy(uci_cfg);

	return {
		enabled: (src != null && type(src.enabled) == 'bool') ? src.enabled : acc_pol.enabled,
		default_policy: src?.default_policy || acc_pol.default_policy,
		lan_device_mode: src?.lan_device_mode || acc_pol.lan_device_mode,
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
		disconnect_ubus();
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

function reload_access_async(req, cfg, wlock, extra_opts, build_reply) {
	let merged_opts = {
		...build_worker_opts(cfg),
		...(extra_opts || {}),
		skip_lock: true
	};

	let ar = wlock.run_worker(req, 'reload_access', { opts: merged_opts }, (res) => {
		if (!res || res.ok === false)
			return fail(res?.code || common.ERR_INTERNAL, res?.error || 'failed to reload access control');
		return build_reply(res);
	});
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

	return with_write_lock(cfg, (wlock) => {
		let ar = wlock.run_worker(req, op, {
			section_id: (length(section_id) > 0) ? section_id : null,
			opts: build_worker_opts(cfg)
		}, (res) => {
			if (!res)
				return fail(common.ERR_INTERNAL, sprintf('%s worker failed', op));
			if (res.ok === false && !res.code) {
				let err_info = first_result_error(res.results, fb_code, fb_msg);
				return { ...res, ...err_info };
			}
			return res;
		}, { release_before_spawn: true });
		return { __async_result: ar };
	});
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
	// Internal zero-side-effect defer target for rpcd-mod-ucode; intentionally excluded from LuCI ACL.
	_defer_noop: {
		args: {},
		call: function() {
			return {};
		}
	},

	status: {
		args: {},
		call: function(req) {
			let cfg = get_cfg();
			let uci_cfg = read_uci(cfg);
			let st = state_store.read(cfg.state_file) || {};
			let proc_info = read_process_status(cfg.pid_file);

			let bin_path = cm.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
			let st_bin = bin_path ? fs.stat(bin_path) : null;
			let core_installed = (bin_path != null && st_bin != null && st_bin.type == 'file' && fs.access(bin_path, 'x'));
			let slot_ch = bin_path ? cm.resolve_managed_slot_channel(bin_path, uci_cfg, { bin_dir: cfg.bin_dir }) : null;
			let core_cache_valid = core_installed &&
				(st?.core?.bin_path == null || cm.same_bin_path(st.core.bin_path, bin_path)) &&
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
				let cached_acc = am.try_get_cached_access_summary(uci_cfg, access_opts);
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
			// Write-ACL gated for privilege separation, but pure read of atomically replaced config.json needs no lock.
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
		}
	},

	service_action: {
		args: { action: '' },
		call: function(req) {
			let cfg = get_cfg();
			let action = req.args?.action;
			if (type(action) != 'string' || index([ 'start', 'stop', 'restart', 'reload' ], action) < 0)
				return fail(common.ERR_INVALID_ARG, 'action must be one of start, stop, restart, reload');

			return with_write_lock(cfg, (wlock) => {
				let ar = wlock.run_init(req, [ action ], (rc) => {
					let st = state_store.read(cfg.state_file) || {};
					let next_state = normalize_state_name(st.state);
					let err = format_init_action_error(st, action, rc, { state: next_state });
					if (err)
						return err;
					return { ok: true, state: next_state };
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
			return with_write_lock(cfg, (wlock) => {
				// Remove persisted snapshot first (flash I/O is more failure-prone), then runtime cache so restart won't persist stale cache.db.
				let per_st = fs.lstat(cfg.persist_cache_file);
				if (per_st != null && per_st.type == 'file' && !fs.unlink(cfg.persist_cache_file))
					return fail(common.ERR_INTERNAL, 'failed to remove persisted cache.db');

				let run_st = fs.lstat(cfg.runtime_cache_file);
				if (run_st != null && run_st.type == 'file' && !fs.unlink(cfg.runtime_cache_file))
					return fail(common.ERR_INTERNAL, 'failed to remove runtime cache.db');

				let st = state_store.read(cfg.state_file) || {};
				let st_name = normalize_state_name(st.state);
				let active = (st_name == 'running' || st_name == 'preparing' || common.is_pid_alive(cfg.pid_file));

				if (!active)
					return { ok: true, restarted: false, state: st_name };

				let ar = wlock.run_init(req, [ 'restart' ], (rc) => {
					let st_after = state_store.read(cfg.state_file) || {};
					let next_state = normalize_state_name(st_after.state);
					let err = format_init_action_error(st_after, 'restart', rc, { state: next_state });
					if (err)
						return err;
					return { ok: true, restarted: (next_state == 'running'), state: next_state };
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
			let bin_path = cm.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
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

			return with_write_lock(cfg, (wlock) => {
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
					if (lf.exists && !lf.ok) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(lf.code, lf.error);
					}
					if (lf.ok) {
						active_comp = lf.composer;
						for (let pid in matching_ids) {
							if (length(cc.get_enabled_node_sets_for_profile(active_comp, pid)) > 0)
								push(enabled_in_active_comp, pid);
						}
					}
				}
				let used_by_active_composer = (length(enabled_in_active_comp) > 0);

				let bin_path = cm.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
				let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));

				function finish_save(checked_flag) {
					let target = cfg.profiles_dir + '/' + filename;
					if (!common.atomic_write(target, input.content, 0600)) {
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
						return fail(common.ERR_INTERNAL, sprintf('failed to write profile: %s', filename));
					}
					cleanup_upload(input.from_upload, cfg.upload_profile_path);

					let st_file = fs.stat(target);
					let st_run = state_store.read(cfg.state_file);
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

				let ar = wlock.run_worker(req, 'profile_check', check_args, (chk_res) => {
					if (!chk_res || chk_res.ok !== true)
						return fail(chk_res?.code || common.ERR_VALIDATE_FAILED, chk_res?.error || 'sing-box check failed');
					return finish_save(chk_res.checked !== false);
				}, {
					on_finally: () => {
						fs.unlink(raw_stage);
						cleanup_upload(input.from_upload, cfg.upload_profile_path);
					}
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
			return with_write_lock(cfg, () => {
				let res = pu.save_profile_meta(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					profiles_dir: cfg.profiles_dir
				});
				if (res.ok)
					sync_cron_nonblocking('profile', read_uci(cfg), cfg);
				return res;
			});
		}
	},

	profile_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, () => {
				let res = pu.delete_profile(req.args?.section_id, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					profiles_dir: cfg.profiles_dir,
					composers_dir: cfg.composers_dir
				});
				if (res.ok)
					sync_cron_nonblocking('profile', read_uci(cfg), cfg);
				return res;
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
				let cached = am.try_get_cached_access_status(uci_cfg, cached_nftset, opts);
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.save_access_policy(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				sync_cron_nonblocking('access', read_uci(cfg), cfg);

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.save_access_rule(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						section_id: res.section_id,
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.delete_access_rule(req.args?.section_id, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						section_id: res.section_id,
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.save_lan_device(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						section_id: res.section_id,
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.delete_lan_device(req.args?.section_id, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						section_id: res.section_id,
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
			return with_write_lock(cfg, (wlock) => {
				let res = am.reorder_access_sections(a.target, a.section_ids, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						target: res.target,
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
			let dom_opts = {
				uci_confdir: cfg.uci_confdir,
				uci_savedir: cfg.uci_savedir,
				local_dir: cfg.local_lists_dir,
				cache_dir: cfg.cache_lists_dir
			};

			return with_write_lock(cfg, (wlock) => {
				let prep = am.prepare_list_source_save(req.args || {}, dom_opts);
				if (!prep.ok)
					return prep;

				let plan = prep.plan;
				function format_save_reply(rl) {
					return {
						ok: true,
						section_id: plan.target_id,
						hot_reloaded: (rl?.hot_reloaded === true),
						dns_reloaded: (rl?.dns_reloaded === true),
						warnings: rl?.warnings || []
					};
				}

				if (!prep.need_local_validate) {
					let c_res = am.commit_list_source_save(plan, dom_opts);
					if (!c_res.ok)
						return c_res;
					return reload_access_async(req, cfg, wlock, {}, format_save_reply);
				}

				let ar = wlock.run_worker_manual(req, 'validate_local_list', prep.validate_args, (vres, rc, finish_reply) => {
					if (!vres || vres.ok !== true) {
						finish_reply(fail(
							vres?.code || common.ERR_VALIDATE_FAILED,
							vres?.error || sprintf('existing file "%s" contains entries incompatible with format "%s"', plan.filename, plan.format),
							vres?.invalid_lines ? { invalid_lines: vres.invalid_lines } : null
						));
						return;
					}

					let c_res = am.commit_list_source_save(plan, dom_opts);
					if (!c_res.ok) {
						finish_reply(c_res);
						return;
					}

					spawn_subworker(cfg, 'reload_access', {
						opts: {
							...build_worker_opts(cfg),
							skip_lock: true
						}
					}, (rl) => {
						try {
							if (!rl || rl.ok === false) {
								finish_reply(fail(rl?.code || common.ERR_INTERNAL, rl?.error || 'failed to reload access control'));
								return;
							}
							finish_reply(format_save_reply(rl));
						} catch (e) {
							finish_reply(fail(common.ERR_INTERNAL, '' + (e?.message || e)));
						}
					});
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

			return with_write_lock(cfg, (wlock) => {
				if (from_upload) {
					let lst = fs.lstat(cfg.upload_list_path);
					if (!lst)
						return fail(common.ERR_NOT_FOUND, sprintf('uploaded file not found: %s', cfg.upload_list_path));
					if (lst.type != 'file')
						return fail(common.ERR_INVALID_ARG, 'uploaded path must be a regular file (symlinks rejected)');
				}

				let uci_cfg = read_uci(cfg);
				let match_src = am.find_list_by_filename(uci_cfg, filename, null);
				if (!match_src) {
					cleanup_upload(from_upload, cfg.upload_list_path);
					return fail(common.ERR_NOT_FOUND, sprintf('no local list_source registered for filename "%s"', filename));
				}

				let fmt = (lc(trim('' + (match_src.section.format || 'ip'))) == 'domain') ? 'domain' : 'ip';
				let family = (fmt == 'domain') ? 'auto' : (match_src.section.family || 'auto');
				let active_refs = filter(ac.find_rules_using_list(uci_cfg, match_src.id), (r) => r.enabled);
				let is_referenced = (match_src.section.enabled != '0' && match_src.section.enabled !== false &&
					uci_cfg?.access?.enabled != '0' && uci_cfg?.access?.enabled !== false &&
					length(active_refs) > 0);

				let ar = wlock.run_worker(req, 'list_save_and_reload', {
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
					return res || fail(common.ERR_INTERNAL, 'list_save worker failed');
				}, {
					on_finally: () => {
						cleanup_upload(from_upload, cfg.upload_list_path);
					}
				});
				return { __async_result: ar };
			});
		}
	},

	list_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, (wlock) => {
				let res = am.delete_list_source(req.args?.section_id, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					local_dir: cfg.local_lists_dir,
					cache_dir: cfg.cache_lists_dir
				});
				if (!res.ok)
					return res;

				return reload_access_async(req, cfg, wlock, {}, (rl) => {
					return {
						ok: true,
						section_id: res.section_id,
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

			return with_write_lock(cfg, (wlock) => {
				let ar = wlock.run_worker_manual(req, 'core_switch_precheck', {
					bin_path: norm_bin,
					opts: {
						...build_worker_opts(cfg),
						skip_lock: true
					}
				}, (res, rc, finish_reply, handoff_reload) => {
					if (!res || res.ok !== true) {
						finish_reply(res || fail(common.ERR_VALIDATE_FAILED, 'core switch pre-validation failed'));
						return;
					}

					let cur_uci = read_uci(cfg);
					let uci_res = commit_uci(cfg, (cur) => {
						if (!cur_uci?.core)
							cur.set('nimbus', 'core', 'core');
						if (!cur_uci?.core?.bin_dir)
							cur.set('nimbus', 'core', 'bin_dir', cm.resolve_core_dir(cur_uci, { bin_dir: cfg.bin_dir }));
						cur.set('nimbus', 'core', 'active_bin', res.bin_path);
					}, 'failed to commit active_bin to UCI');
					if (!uci_res.ok) {
						finish_reply(uci_res);
						return;
					}

					let st_before = state_store.read(cfg.state_file) || {};
					let svc_active = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
					let svc_enabled = (cur_uci?.global?.enabled == '1');
					let need_reload = (!cfg.skip_reload && svc_active && svc_enabled);

					if (!need_reload) {
						state_store.patch_core(cfg.state_file, {
							bin_path: res.bin_path,
							managed: (res.managed === true),
							channel: res.channel ?? null,
							release_type: res.release_type || 'unknown',
							version: res.version,
							bin_sha256: null,
							bin_size: res.bin_size,
							bin_mtime: res.bin_mtime
						}, { require_state: true });
						finish_reply({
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

					handoff_reload({
						ok: true,
						bin_path: res.bin_path,
						managed: (res.managed === true),
						channel: res.channel ?? null,
						release_type: res.release_type || 'unknown',
						version: res.version,
						reloaded: true
					}, (next_state) => ({ state: next_state }));
				});
				return { __async_result: ar };
			});
		}
	},

	core_remove: {
		args: { channel: '' },
		call: function(req) {
			let cfg = get_cfg();
			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is currently in progress');

			return with_write_lock(cfg, () => {
				return cm.remove_core_slot(req.args?.channel, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					bin_path: cfg.bin_path,
					bin_dir: cfg.bin_dir,
					state_file: cfg.state_file,
					pid_file: cfg.pid_file
				});
			});
		}
	},

	core_settings_save: {
		args: { bin_dir: '', repo: '', mirror_prefix: '', download_via_proxy: false },
		call: function(req) {
			let cfg = get_cfg();
			if (is_core_task_active(cfg))
				return fail(common.ERR_LOCKED, 'a core installation task is currently in progress');

			return with_write_lock(cfg, (wlock) => {
				let res = cm.save_core_settings(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					state_file: cfg.state_file,
					skip_reload: cfg.skip_reload
				});
				if (!res.ok)
					return res;

				if (!res.need_reload) {
					return {
						ok: true,
						reloaded: false,
						core_missing: res.core_missing
					};
				}

				let ar = wlock.run_init(req, [ 'reload' ], (rc) => {
					let st_after = state_store.read(cfg.state_file) || {};
					let err = format_init_action_error(st_after, 'reload', rc, null);
					if (err)
						return err;
					return {
						ok: true,
						reloaded: true,
						state: normalize_state_name(st_after.state),
						core_missing: false
					};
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

			let up_dns = net.resolve_wan_upstream_dns(uci_cfg, {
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
				},
				defaults: {
					exclude_types: cc.DEFAULT_EXCLUDE_TYPES,
					strip_fields: cc.DEFAULT_STRIP_FIELDS
				}
			};
		}
	},

	composer_preset: {
		args: { preset: '' },
		call: function(req) {
			let res = cc.build_preset(req.args?.preset);
			if (!res.ok)
				return res;
			return {
				ok: true,
				preset: res.preset,
				composer: res.composer,
				composer_json: sprintf('%.2J\n', res.composer),
				defaults: {
					exclude_types: cc.DEFAULT_EXCLUDE_TYPES,
					strip_fields: cc.DEFAULT_STRIP_FIELDS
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
			return with_write_lock(cfg, () => {
				return cc.create_composer(req.args || {}, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					composers_dir: cfg.composers_dir,
					profiles_dir: cfg.profiles_dir
				});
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
			let bin_path = cm.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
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

			return with_write_lock(cfg, (wlock) => {
				let uci_cfg = read_uci(cfg);
				let resolved = cc.resolve_composer_path(uci_cfg, section_id, cfg.composers_dir);
				if (!resolved.ok)
					return resolved;

				let is_active = (uci_cfg?.global?.active_profile == section_id);
				let bin_path = cm.resolve_active_core_bin(uci_cfg, { bin_path: cfg.bin_path, bin_dir: cfg.bin_dir });
				let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));
				let final_name = (want_name != null) ? want_name : resolved.name;

				let ar = wlock.run_worker_manual(req, 'composer_save', {
					composer: norm.composer,
					composer_file: resolved.path,
					validate: want_validate,
					bin_path: bin_path,
					bin_ok: bin_ok,
					opts: {
						...build_worker_opts(cfg),
						bin_path: bin_path
					}
				}, (res, rc, finish_reply, handoff_reload) => {
					if (!res || res.ok !== true) {
						finish_reply(res || fail(common.ERR_INTERNAL, 'composer_save worker failed'));
						return;
					}

					if (want_name != null && want_name != resolved.name) {
						let uci_res = commit_uci(cfg, (cur) => {
							cur.set('nimbus', section_id, 'name', want_name);
						}, 'failed to commit composer name');
						if (!uci_res.ok) {
							finish_reply(uci_res);
							return;
						}
					}

					let st_before = state_store.read(cfg.state_file) || {};
					let active_svc = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
					let need_reload = (want_reload && active_svc && is_active);

					if (!need_reload) {
						finish_reply({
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

					handoff_reload({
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
				});
				return { __async_result: ar };
			});
		}
	},

	composer_delete: {
		args: { section_id: '' },
		call: function(req) {
			let cfg = get_cfg();
			return with_write_lock(cfg, () => {
				return cc.delete_composer(req.args?.section_id, {
					uci_confdir: cfg.uci_confdir,
					uci_savedir: cfg.uci_savedir,
					composers_dir: cfg.composers_dir
				});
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
