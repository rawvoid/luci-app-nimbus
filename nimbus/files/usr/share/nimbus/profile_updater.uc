'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as cc from 'config_composer';
import * as cb from 'config_builder';

const CRON_TAG = 'nimbus-profile';
const CRON_EXPR = '0 * * * *';
const CRON_CMD = '/usr/bin/ucode -S -L /usr/share/nimbus -e \'import * as p from "profile_updater"; p.run_scheduled_updates();\'';
const DEFAULT_USER_AGENT = 'sing-box/nimbus';
const DEFAULT_INTERVAL_HOURS = 24;
const CURL_CONNECT_TIMEOUT = '15';
const CURL_MAX_TIME = '60';

function parse_interval_hours(val) {
	if (type(val) == 'int')
		return (val >= 1 && val <= 720) ? val : DEFAULT_INTERVAL_HOURS;
	if (type(val) == 'string' && match(trim(val), /^[0-9]+$/)) {
		let n = int(trim(val), 10);
		if (!common.isnan(n) && n >= 1 && n <= 720)
			return n;
	}
	return DEFAULT_INTERVAL_HOURS;
}

function get_profile_sections(uci_cfg) {
	return cc.get_ordered_profiles(uci_cfg);
}

function list_profiles(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	let active_id = uci_data?.global?.active_profile || '';
	let refs_by_profile = {};
	for (let c_item in cc.get_ordered_composers(uci_data)) {
		let c_sec = c_item.section;
		if (!common.is_valid_profile_filename(c_sec.filename))
			continue;
		let comp = cc.read_composer(composers_dir + '/' + c_sec.filename);
		if (!comp || type(comp.node_sets) != 'array')
			continue;
		let seen_pids = {};
		for (let ns in comp.node_sets) {
			if (ns.enabled !== true || type(ns.profile_id) != 'string' || length(trim(ns.profile_id)) == 0)
				continue;
			if (exists(seen_pids, ns.profile_id))
				continue;
			seen_pids[ns.profile_id] = true;
			if (!exists(refs_by_profile, ns.profile_id))
				refs_by_profile[ns.profile_id] = [];
			push(refs_by_profile[ns.profile_id], { id: c_item.id, name: c_sec.name || c_item.id });
		}
	}

	let out = [];

	for (let item in get_profile_sections(uci_data)) {
		let id = item.id;
		let sec = item.section;
		let fname = sec.filename || '';
		let valid_name = common.is_valid_profile_filename(fname);
		let fpath = valid_name ? (profiles_dir + '/' + fname) : null;
		let st = fpath ? fs.stat(fpath) : null;
		let exists_file = (st != null && st.type == 'file');
		let used_by = refs_by_profile[id] || [];

		push(out, {
			id: id,
			name: sec.name || id,
			type: sec.type || 'local',
			filename: fname,
			as_config: (sec.as_config == '1' || sec.as_config === true),
			url: sec.url || '',
			user_agent: sec.user_agent || DEFAULT_USER_AGENT,
			via_proxy: (sec.via_proxy == '1' || sec.via_proxy === true),
			auto_update: (sec.auto_update == '1' || sec.auto_update === true),
			update_interval_hours: parse_interval_hours(sec.update_interval_hours),
			exists: exists_file,
			size_bytes: exists_file ? st.size : 0,
			mtime: exists_file ? st.mtime : null,
			active: (id == active_id),
			used_by_composers: used_by
		});
	}

	return {
		ok: true,
		active_profile: active_id,
		profiles: out
	};
}

function download_subscription_to_tmp(url, tmp_path, sec, opts) {
	let options = opts || {};
	if (type(options.fetcher) == 'function')
		return options.fetcher(url, tmp_path, sec);

	let ua = trim('' + (sec?.user_agent || DEFAULT_USER_AGENT));
	if (length(ua) == 0)
		ua = DEFAULT_USER_AGENT;

	let argv = [
		options.curl_bin || 'curl',
		'-fsSL',
		'--proto', '=http,https',
		'--proto-redir', '=http,https',
		'--max-filesize', '' + (options.max_filesize || 10485760),
		'--connect-timeout', '' + (options.connect_timeout || CURL_CONNECT_TIMEOUT),
		'--max-time', '' + (options.max_time || CURL_MAX_TIME),
		'-A', ua,
		'-o', tmp_path
	];

	if (sec?.via_proxy == '1' || sec?.via_proxy === true) {
		let proxy_url = common.detect_local_proxy_url(options);
		if (proxy_url) {
			push(argv, '--proxy');
			push(argv, proxy_url);
		}
	}

	push(argv, url);

	if (type(options.runner) == 'function') {
		let r = options.runner(argv);
		let code = (type(r) == 'object') ? (r.rc ?? 0) : (r ?? 0);
		return { ok: (code == 0), rc: code, argv: argv };
	}

	let rc = system(argv, 65000);
	return { ok: (rc == 0), rc: rc, argv: argv };
}

function trigger_service_reload(opts) {
	let options = opts || {};
	if (options.skip_reload === true)
		return true;

	if (type(options.on_reload) == 'function') {
		let r = options.on_reload();
		return (r !== false);
	}

	let argv = [ options.init_script || '/etc/init.d/nimbus', 'reload' ];
	if (type(options.reload_runner) == 'function') {
		let rc = options.reload_runner(argv);
		let code = (type(rc) == 'object') ? (rc.rc ?? 0) : (rc ?? 0);
		return (code == 0);
	}

	if (!fs.access(argv[0], 'x'))
		return true;

	return (system(argv, 15000) == 0);
}

function update_profiles(section_id, opts) {
	let options = opts || {};
	if (type(section_id) == 'object' && opts == null) {
		options = section_id;
		section_id = options.section_id || null;
	}

	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let bin_path = common.resolve_active_core_bin(uci_data, options);
	let check_dir = options.check_dir || common.CHECK_DIR;
	let sections = get_profile_sections(uci_data);
	let targets = [];

	if (type(section_id) == 'string' && length(trim(section_id)) > 0) {
		let want_id = trim(section_id);
		for (let item in sections) {
			if (item.id == want_id) {
				if ((item.section.type || 'local') != 'subscription') {
					return {
						ok: false,
						code: common.ERR_INVALID_ARG,
						error: sprintf('profile "%s" is not a subscription profile', want_id)
					};
				}
				push(targets, item);
				break;
			}
		}
		if (length(targets) == 0) {
			return {
				ok: false,
				code: common.ERR_NOT_FOUND,
				error: sprintf('profile "%s" not found', want_id)
			};
		}
	} else {
		let now = options.now ?? time();
		for (let item in sections) {
			let sec = item.section;
			if ((sec.type || 'local') != 'subscription')
				continue;

			if (options.due_only === true) {
				if (sec.auto_update != '1' && sec.auto_update !== true)
					continue;
				let fname = sec.filename || '';
				let fpath = common.is_valid_profile_filename(fname) ? (profiles_dir + '/' + fname) : null;
				let st = fpath ? fs.stat(fpath) : null;
				let interval_sec = parse_interval_hours(sec.update_interval_hours) * 3600;
				if (st != null && st.type == 'file' && (now - st.mtime) < interval_sec)
					continue;
			}

			push(targets, item);
		}
	}

	let tmp_dir = options.tmp_dir || getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);
	common.ensure_dir(profiles_dir, 0755);

	let state_path = options.state_file || common.STATE_FILE;
	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	let sub_meta_updates = {};
	let active_target = common.resolve_active_target(uci_data, {
		composers_dir: composers_dir,
		profiles_dir: profiles_dir
	});
	let active_composer = null;
	let active_composer_path = null;
	let active_composer_hash = null;
	if (active_target.ok && active_target.kind == 'composer') {
		active_composer_path = options.composer_file || active_target.path;
		if (options.composer != null) {
			let norm = cc.normalize_composer(options.composer);
			if (!norm.ok)
				return { ok: false, code: norm.code, error: norm.error, reloaded: false, results: [] };
			active_composer = norm.composer;
		} else {
			active_composer_hash = common.sha256_file(active_composer_path);
			let lf = cc.load_composer_file(active_composer_path);
			if (lf.exists && !lf.ok)
				return { ok: false, code: lf.code, error: lf.error, reloaded: false, results: [] };
			active_composer = lf.ok ? lf.composer : null;
		}
	}

	let staged_commits = [];
	let results = [];
	let active_changed = false;
	let all_ok = true;

	function push_fail(id, err) {
		all_ok = false;
		sub_meta_updates[id] = {
			_merge: true,
			status: 'failed',
			error: err,
			updated_at: time()
		};
		push(results, {
			id: id,
			status: 'failed',
			changed: false,
			size_bytes: 0,
			mtime: null,
			error: err
		});
	}

	for (let item in targets) {
		let id = item.id;
		let sec = item.section;
		let fname = sec.filename || '';
		let url = trim('' + (sec.url || ''));
		let as_cfg = (sec.as_config == '1' || sec.as_config === true);

		if (!common.is_valid_profile_filename(fname)) {
			push_fail(id, sprintf('invalid profile filename: %s', '' + fname));
			continue;
		}

		if (!match(url, /^https?:\/\/.+/)) {
			push_fail(id, 'invalid or empty subscription URL');
			continue;
		}

		let tmp_path = common.next_tmp_path(sprintf('%s/nimbus-sub-%s', tmp_dir, id));
		fs.unlink(tmp_path);

		let dl = download_subscription_to_tmp(url, tmp_path, sec, options);
		let raw = fs.readfile(tmp_path);

		if (!dl.ok || type(raw) != 'string' || length(trim(raw)) == 0) {
			fs.unlink(tmp_path);
			push_fail(id, !dl.ok ? sprintf('subscription download failed (rc=%d)', dl.rc ?? -1) : 'downloaded subscription is empty');
			continue;
		}

		let parsed_json = null;
		try {
			parsed_json = json(raw);
		} catch (e) {
			parsed_json = null;
		}

		let active_comp_sets = (active_target.ok && active_target.kind == 'composer')
			? cc.get_enabled_node_sets_for_profile(active_composer, id)
			: [];
		let used_by_active_composer = (length(active_comp_sets) > 0);
		let val_err = null;

		if (as_cfg) {
			if (type(parsed_json) != 'object') {
				val_err = 'downloaded subscription is not a valid JSON object';
			} else {
				let bres = cb.build_config({
					uci: uci_data,
					uci_confdir: options.uci_confdir,
					uci_savedir: options.uci_savedir,
					raw_config: parsed_json,
					bin_path: bin_path,
					check_dir: check_dir,
					validate_only: true,
					skip_check: (options.skip_check === true)
				});
				if (!bres.ok)
					val_err = bres.error || 'sing-box check validation failed';
			}
		} else {
			if (type(parsed_json) != 'object' && type(parsed_json) != 'array') {
				val_err = 'downloaded subscription is not a valid JSON object or array';
			} else {
				let ext_struct = cc.extract_source_nodes(parsed_json, { exclude_types: [] }, {});
				if (!ext_struct.ok)
					val_err = ext_struct.error;
				else if (length(ext_struct.nodes) == 0)
					val_err = 'downloaded subscription contains no valid outbound entries';
			}
		}

		if (!val_err && used_by_active_composer) {
			let bres = cb.build_config({
				uci: uci_data,
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				compose_from_composer: true,
				composer: active_composer,
				composers_dir: composers_dir,
				profiles_dir: profiles_dir,
				override_profile_docs: { [id]: parsed_json },
				bin_path: bin_path,
				check_dir: check_dir,
				validate_only: true,
				skip_check: (options.skip_check === true)
			});
			if (!bres.ok)
				val_err = bres.error || 'sing-box check validation failed';
		}

		if (val_err) {
			fs.unlink(tmp_path);
			push_fail(id, val_err);
			continue;
		}

		let new_hash = common.sha256_file(tmp_path);
		fs.unlink(tmp_path);

		push(staged_commits, {
			id: id,
			fname: fname,
			raw: raw,
			new_hash: new_hash,
			as_cfg: as_cfg,
			used_by_active_composer: used_by_active_composer
		});
	}

	let lock_fh = null;
	if (options.skip_lock !== true) {
		lock_fh = common.acquire_lock(options.lock_timeout_ms ?? 5000, common.resolve_lock_path(options));
		if (!lock_fh) {
			return {
				ok: false,
				code: common.ERR_LOCKED,
				error: 'failed to acquire nimbus lock',
				reloaded: false,
				results: results
			};
		}
	}

	// Re-read UCI and active composer state under lock to prevent TOCTOU commits after download
	let fresh_uci = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let fresh_active = common.resolve_active_target(fresh_uci, {
		composers_dir: composers_dir,
		profiles_dir: profiles_dir
	});
	let fresh_composer_path = (fresh_active.ok && fresh_active.kind == 'composer')
		? (options.composer_file || fresh_active.path)
		: null;
	let fresh_composer_hash = (fresh_composer_path != null && options.composer == null)
		? common.sha256_file(fresh_composer_path)
		: null;
	let fresh_comp_changed = (fresh_composer_path != active_composer_path || fresh_composer_hash != active_composer_hash);
	let fresh_active_comp = null;
	let fresh_comp_err = null;
	if (fresh_active.ok && fresh_active.kind == 'composer') {
		if (options.composer != null || !fresh_comp_changed) {
			fresh_active_comp = active_composer;
		} else {
			let flf = cc.load_composer_file(fresh_composer_path);
			if (flf.exists && !flf.ok)
				fresh_comp_err = flf.error;
			else if (flf.ok)
				fresh_active_comp = flf.composer;
		}
	}

	for (let sc in staged_commits) {
		let cur_sec = fresh_uci?.[sc.id];
		if (type(cur_sec) != 'object' || cur_sec['.type'] != 'profile' ||
			(cur_sec.type || 'local') != 'subscription' || cur_sec.filename != sc.fname) {
			continue;
		}

		let cur_as_cfg = (cur_sec.as_config == '1' || cur_sec.as_config === true);
		if (cur_as_cfg && !sc.as_cfg) {
			push_fail(sc.id, 'profile as_config changed during download; please retry update');
			continue;
		}

		if (fresh_comp_err != null) {
			push_fail(sc.id, fresh_comp_err);
			continue;
		}

		let cur_used_profile = (fresh_active.ok && fresh_active.kind == 'profile' && fresh_active.id == sc.id);
		let cur_used_composer = (fresh_active.ok && fresh_active.kind == 'composer' &&
			length(cc.get_enabled_node_sets_for_profile(fresh_active_comp, sc.id)) > 0);
		if (cur_used_composer && (!sc.used_by_active_composer || fresh_comp_changed)) {
			push_fail(sc.id, 'active composer changed during download; please retry update');
			continue;
		}

		let target_path = profiles_dir + '/' + sc.fname;
		let old_hash = common.sha256_file(target_path);
		let changed = (old_hash == null || sc.new_hash != old_hash);

		if (changed) {
			if (!common.atomic_write(target_path, sc.raw, 0600)) {
				push_fail(sc.id, sprintf('failed to write profile file: %s', target_path));
				continue;
			}
			if (cur_used_profile || cur_used_composer)
				active_changed = true;
		}

		let st_file = fs.stat(target_path);
		let status_str = changed ? 'updated' : 'unchanged';
		let size_b = st_file ? st_file.size : length(sc.raw);
		let mtime_v = st_file ? st_file.mtime : time();

		sub_meta_updates[sc.id] = {
			sha256: sc.new_hash,
			status: status_str,
			changed: changed,
			size_bytes: size_b,
			mtime: mtime_v,
			updated_at: time(),
			error: null
		};

		push(results, {
			id: sc.id,
			status: status_str,
			changed: changed,
			sha256: sc.new_hash,
			size_bytes: size_b,
			mtime: mtime_v,
			error: null
		});
	}

	let st = common.read_state(state_path) || {};
	if (!st.state)
		st.state = 'stopped';
	if (type(st.sub_meta) == 'object') {
		for (let mk in keys(st.sub_meta)) {
			if (type(fresh_uci?.[mk]) != 'object' || fresh_uci[mk]['.type'] != 'profile')
				delete st.sub_meta[mk];
		}
	}
	st.sub_meta = common.merge_meta_updates(st.sub_meta, sub_meta_updates);
	common.write_state(st, state_path);

	let is_running = (options.service_running === true) || (st.state == 'running' || st.state == 'waiting');

	if (lock_fh) {
		common.release_lock(lock_fh);
		lock_fh = null;
	}

	let reloaded = false;
	if (active_changed && is_running) {
		reloaded = trigger_service_reload(options);
	}

	return {
		ok: all_ok,
		reloaded: reloaded,
		results: results
	};
}

function run_scheduled_updates(opts) {
	return update_profiles(null, { ...(opts || {}), due_only: true });
}

function has_auto_update_subscriptions(uci_cfg) {
	for (let item in get_profile_sections(uci_cfg)) {
		let sec = item.section;
		if ((sec.type || 'local') == 'subscription' &&
			(sec.auto_update == '1' || sec.auto_update === true)) {
			return true;
		}
	}
	return false;
}

function build_cron_line(uci_cfg, opts) {
	let options = opts || {};
	if (type(uci_cfg) == 'object' && opts == null &&
		!exists(uci_cfg, 'global') && !exists(uci_cfg, 'proxy')) {
		options = uci_cfg;
		uci_cfg = options.uci || null;
	}

	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = uci_data?.global || {};
	let global_enabled = exists(options, 'global_enabled')
		? options.global_enabled
		: (exists(g, 'enabled') ? g.enabled : '1');
	let want_cron = (global_enabled != '0' && global_enabled !== false) && ((options.enabled != null)
		? (options.enabled == '1' || options.enabled === true)
		: has_auto_update_subscriptions(uci_data));

	let expr = trim('' + (options.cron_expr || CRON_EXPR));
	if (want_cron && !common.is_valid_cron_expr(expr)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid 5-field cron expression: %s', expr)
		};
	}

	let tag = options.cron_tag || CRON_TAG;
	let crontab_path = options.crontab_path || options.crontab_file || common.CRONTABS_ROOT;
	let cmd = options.cron_cmd || CRON_CMD;
	let line = want_cron ? sprintf('%s %s', expr, cmd) : null;

	return {
		ok: true,
		want: want_cron,
		tag: tag,
		line: line,
		crontab_path: crontab_path
	};
}

function sync_cron(uci_cfg, opts) {
	let options = opts || {};
	if (type(uci_cfg) == 'object' && opts == null &&
		!exists(uci_cfg, 'global') && !exists(uci_cfg, 'proxy')) {
		options = uci_cfg;
	}

	let b = build_cron_line(uci_cfg, opts);
	if (!b.ok)
		return b;

	let main_res = common.cron_sync_tag(b.tag, b.line, b.crontab_path, {
		skip_reload: (options.skip_reload === true)
	});
	return {
		ok: (main_res.ok === true),
		changed: (main_res.changed === true),
		...(main_res.error ? { error: main_res.error } : {})
	};
}

const update_profile = update_profiles;

export {
	CRON_TAG,
	CRON_EXPR,
	list_profiles,
	update_profiles,
	update_profile,
	run_scheduled_updates,
	has_auto_update_subscriptions,
	build_cron_line,
	sync_cron
};
