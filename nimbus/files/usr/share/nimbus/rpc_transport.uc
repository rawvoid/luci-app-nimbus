'use strict';

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as uloop from 'uloop';
import * as common from 'common';
import * as state_store from 'state_store';
import * as rctx from 'runtime_ctx';

const fail = common.fail;
const build_child_env = rctx.to_child_env;

let shared_ubus = null;
let in_flight_write = false;
let active_jobs = {};
let job_seq = 0;

function get_ubus_conn(cfg) {
	if (cfg.skip_ubus)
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

function run_async_manual(req, cfg, cmd, argv, on_done, on_cleanup, opts) {
	let jid = ++job_seq;
	let job = { proc: null, defer: null };
	active_jobs[jid] = job;
	let replied = false;
	let timed_out = false;
	let timer = null;
	function cancel_timer() {
		if (timer) {
			timer.cancel();
			timer = null;
		}
	}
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

	if (!cfg.skip_ubus) {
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
		cancel_timer();
		if (timed_out)
			return;
		delete active_jobs[jid];
		try {
			on_done(rc, reply_once);
		} catch (e) {
			cleanup_once();
			reply_once(fail(common.ERR_INTERNAL, '' + (e?.message || e)));
		}
	});

	if (!job.proc) {
		cancel_timer();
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

	let timeout_ms = (type(opts?.timeout_ms) == 'int' && opts.timeout_ms > 0) ? opts.timeout_ms : 0;
	if (timeout_ms > 0) {
		timer = uloop.timer(timeout_ms, () => {
			timer = null;
			if (replied || timed_out)
				return;
			timed_out = true;
			let pid = job.proc ? job.proc.pid() : null;
			if (job.proc) {
				try {
					job.proc.delete();
				} catch (e) {
					// Best-effort detach on timeout
				}
				job.proc = null;
			}
			delete active_jobs[jid];
			if (job.defer && type(job.defer.abort) == 'function') {
				try {
					job.defer.abort();
				} catch (e) {
					// Best-effort abort when timing out
				}
			}
			job.defer = null;
			if (type(pid) == 'int' && pid > 1)
				run_detached('/bin/kill', [ '-KILL', '' + pid ], build_child_env(cfg));
			cleanup_once();
			let timeout_reply = null;
			try {
				timeout_reply = (type(opts?.on_timeout) == 'function')
					? opts.on_timeout()
					: fail(common.ERR_INTERNAL, 'async operation timed out');
			} catch (e) {
				timeout_reply = fail(common.ERR_INTERNAL, '' + (e?.message || e));
			}
			reply_once(timeout_reply);
		});
	}

	return { started: true, deferred: job.defer, reply: null };
}

function run_async(req, cfg, cmd, argv, on_done, on_cleanup, opts) {
	return run_async_manual(req, cfg, cmd, argv, (rc, reply_once) => {
		reply_once(on_done(rc));
	}, on_cleanup, opts);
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

function run_ucode_worker(req, cfg, op, worker_args, on_result, on_cleanup) {
	return run_ucode_worker_manual(req, cfg, op, worker_args, (res, rc, reply_once) => {
		reply_once(on_result(res, rc));
	}, on_cleanup);
}

function dispatch_async_read(req, cfg, op, worker_args, on_result) {
	let ar = run_ucode_worker(req, cfg, op, worker_args, on_result);
	return ar.started ? ar.deferred : ar.reply;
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

function with_write_lock(cfg, fn, opts) {
	if (in_flight_write)
		return fail(common.ERR_LOCKED, 'another write operation is already in progress');
	if (type(opts?.is_blocked) == 'function' && opts.is_blocked())
		return fail(common.ERR_LOCKED, opts.blocked_error || 'write operations are temporarily blocked');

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
			let st_cur = state_store.read(cfg.state_file) || {};
			let next_state = normalize_state_name(st_cur.state);
			let extra = (type(make_err_extra) == 'function') ? make_err_extra(next_state) : null;
			reply_once(fail(common.ERR_INTERNAL, 'failed to spawn service reload', extra));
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
		run_worker: (req, op, worker_args, on_result, wopts) => {
			let on_finally = (type(wopts?.on_finally) == 'function') ? wopts.on_finally : null;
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
			if (wopts?.release_before_spawn === true)
				release_file_lock();
			return run_ucode_worker(req, cfg, op, worker_args, (res, rc) => {
				// Run on_result while nimbus.lock and in_flight_write are still held (e.g. profile_save finish_save).
				let reply = on_result(res, rc);
				cleanup();
				return reply;
			}, cleanup);
		},
		run_worker_manual: (req, op, worker_args, on_result) => {
			activate();
			return run_ucode_worker_manual(req, cfg, op, worker_args, (res, rc, reply_once) => {
				let finish_reply = (obj) => {
					finish();
					reply_once(obj);
				};
				on_result(res, rc, finish_reply, (ok_payload, make_err_extra) => {
					handoff_init_reload(reply_once, ok_payload, make_err_extra);
				});
			}, finish);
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

export {
	get_ubus_conn,
	disconnect_ubus,
	run_detached,
	run_async_manual,
	run_async,
	create_tmp_json_path,
	run_ucode_worker_manual,
	run_ucode_worker,
	dispatch_async_read,
	normalize_state_name,
	format_init_action_error,
	with_write_lock
};
