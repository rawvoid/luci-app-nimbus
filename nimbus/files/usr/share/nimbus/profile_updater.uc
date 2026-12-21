'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cc from 'config_composer';
import * as cb from 'config_builder';
import * as cm from 'core_manager';

const CRON_TAG = 'nimbus-profile';
const CRON_EXPR = '0 * * * *';
const CRON_CMD = '/usr/bin/ucode -S -L /usr/share/nimbus -e \'import * as p from "profile_updater"; p.run_scheduled_updates();\'';
const DEFAULT_USER_AGENT = 'sing-box/nimbus';
const DEFAULT_INTERVAL_HOURS = 24;
const MAX_UPLOAD_PROFILE_BYTES = 10 * 1024 * 1024;
const CURL_CONNECT_TIMEOUT = '15';
const CURL_MAX_TIME = '60';

function parse_interval_hours(val) {
	return common.parse_int_range(val, 1, 720) ?? DEFAULT_INTERVAL_HOURS;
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

	return common.http_download(url, tmp_path, {
		...options,
		max_filesize: options.max_filesize || 10485760,
		connect_timeout: options.connect_timeout || CURL_CONNECT_TIMEOUT,
		max_time: options.max_time || CURL_MAX_TIME,
		user_agent: ua,
		via_proxy: (sec?.via_proxy == '1' || sec?.via_proxy === true)
	});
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
	if (!fs.access(argv[0], 'x'))
		return true;

	return (system(argv, 15000) == 0);
}

function update_profiles(section_id, opts) {
	let options = opts || {};

	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let bin_path = cm.resolve_active_core_bin(uci_data, options);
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

	if (length(targets) == 0)
		return { ok: true, reloaded: false, results: [] };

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
	let active_composer_raw = null;
	if (active_target.ok && active_target.kind == 'composer') {
		active_composer_path = options.composer_file || active_target.path;
		if (options.composer != null) {
			let norm = cc.normalize_composer(options.composer);
			if (!norm.ok)
				return { ok: false, code: norm.code, error: norm.error, reloaded: false, results: [] };
			active_composer = norm.composer;
		} else {
			let lf = cc.load_composer_file(active_composer_path, { include_raw: true });
			if (lf.exists && !lf.ok)
				return { ok: false, code: lf.code, error: lf.error, reloaded: false, results: [] };
			active_composer = lf.ok ? lf.composer : null;
			active_composer_raw = lf.ok ? lf.raw : null;
		}
	}

	let staged_commits = [];
	let results = [];
	let active_changed = false;
	let all_ok = true;
	let probed_core_version = null;
	let probed_core_release_type = null;
	let core_ver_probed = false;

	function ensure_probed_core_version() {
		if (!core_ver_probed && options.skip_check !== true && bin_path) {
			core_ver_probed = true;
			let pver = cb.probe_core_version(bin_path);
			if (pver.ok) {
				probed_core_version = pver.version;
				probed_core_release_type = pver.release_type;
			}
		}
	}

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

		if (!common.is_http_url(url)) {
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
				ensure_probed_core_version();
				let bres = cb.build_config({
					uci: uci_data,
					uci_confdir: options.uci_confdir,
					uci_savedir: options.uci_savedir,
					raw_config: parsed_json,
					bin_path: bin_path,
					core_version: probed_core_version,
					core_release_type: probed_core_release_type,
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
			ensure_probed_core_version();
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
				core_version: probed_core_version,
				core_release_type: probed_core_release_type,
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
			url: url,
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
	let fresh_comp_changed = (fresh_composer_path != active_composer_path);
	let fresh_active_comp = null;
	let fresh_comp_err = null;
	if (fresh_active.ok && fresh_active.kind == 'composer') {
		if (options.composer != null) {
			fresh_active_comp = active_composer;
		} else {
			let flf = cc.load_composer_file(fresh_composer_path, { include_raw: true });
			if (flf.exists && !flf.ok) {
				fresh_comp_err = flf.error;
			} else {
				let fresh_raw = flf.ok ? flf.raw : null;
				if (fresh_raw !== active_composer_raw)
					fresh_comp_changed = true;
				fresh_active_comp = flf.ok ? flf.composer : null;
			}
		}
	}

	for (let sc in staged_commits) {
		let cur_sec = fresh_uci?.[sc.id];
		if (type(cur_sec) != 'object' || cur_sec['.type'] != 'profile' ||
			(cur_sec.type || 'local') != 'subscription' || cur_sec.filename != sc.fname ||
			trim('' + (cur_sec.url || '')) != sc.url) {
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

	let valid_profile_ids = {};
	for (let mk, uci_sec in (fresh_uci || {})) {
		if (type(uci_sec) == 'object' && uci_sec['.type'] == 'profile')
			valid_profile_ids[mk] = true;
	}
	state_store.patch_meta(state_path, 'sub_meta', sub_meta_updates, valid_profile_ids);
	let st = state_store.read(state_path) || {};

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
	let uci_data = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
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
	let crontab_file = options.crontab_file || common.CRONTABS_ROOT;
	let cmd = options.cron_cmd || CRON_CMD;
	let line = want_cron ? sprintf('%s %s', expr, cmd) : null;

	return {
		ok: true,
		want: want_cron,
		tag: tag,
		line: line,
		crontab_file: crontab_file
	};
}

function sync_cron(uci_cfg, opts) {
	let options = opts || {};
	let b = build_cron_line(uci_cfg, options);
	return common.sync_built_cron(b, options);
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

function save_profile_content(filename, args, opts) {
	let a = args || {};
	let options = opts || {};
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	let state_file = options.state_file || common.STATE_FILE;
	let upload_path = options.upload_profile_path || common.UPLOAD_PROFILE_PATH;
	let from_upload = (a.from_upload === true);
	let want_validate = (a.validate !== false);

	if (!common.is_valid_profile_filename(filename))
		return common.fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + filename));

	let content = null;
	if (from_upload) {
		let lst = fs.lstat(upload_path);
		if (!lst)
			return common.fail(common.ERR_NOT_FOUND, sprintf('uploaded file not found: %s', upload_path));
		if (lst.type != 'file')
			return common.fail(common.ERR_INVALID_ARG, 'uploaded path must be a regular file (symlinks rejected)');
		if (lst.size > MAX_UPLOAD_PROFILE_BYTES) {
			fs.unlink(upload_path);
			return common.fail(common.ERR_INVALID_ARG, sprintf('uploaded profile exceeds %d bytes limit', MAX_UPLOAD_PROFILE_BYTES));
		}
		content = fs.readfile(upload_path);
		fs.unlink(upload_path);
		if (type(content) != 'string')
			return common.fail(common.ERR_INTERNAL, 'failed to read uploaded file');
	} else {
		if (type(a.content) != 'string')
			return common.fail(common.ERR_INVALID_ARG, 'content must be a string');
		if (length(a.content) > common.MAX_DIRECT_TEXT_BYTES) {
			return common.fail(common.ERR_INVALID_ARG,
				sprintf('content exceeds %d bytes direct transfer limit', common.MAX_DIRECT_TEXT_BYTES));
		}
		content = a.content;
	}

	let parsed = null;
	try {
		parsed = json(content);
	} catch (e) {
		parsed = null;
	}

	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let matching_ids = [];
	let as_config = false;
	for (let k, sec in (uci_cfg || {})) {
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
		if (type(parsed) != 'object')
			return common.fail(common.ERR_VALIDATE_FAILED, 'profile content must be a valid JSON object');
	} else {
		if (type(parsed) != 'object' && type(parsed) != 'array')
			return common.fail(common.ERR_VALIDATE_FAILED, 'profile content must be a valid JSON object or array');
		let ext = cc.extract_source_nodes(parsed, { exclude_types: [] }, {});
		if (!ext.ok)
			return common.fail(ext.code || common.ERR_VALIDATE_FAILED, ext.error);
		if (length(ext.nodes) == 0)
			return common.fail(common.ERR_VALIDATE_FAILED, 'profile contains no valid outbound entries');
	}

	let active_target = common.resolve_active_target(uci_cfg, {
		composers_dir: composers_dir,
		profiles_dir: profiles_dir
	});
	let used_as_active_profile = (active_target.ok && active_target.kind == 'profile' &&
		index(matching_ids, active_target.id) >= 0);
	let active_comp = null;
	let enabled_in_active_comp = [];
	if (active_target.ok && active_target.kind == 'composer') {
		let lf = cc.load_composer_file(active_target.path);
		if (lf.exists && !lf.ok)
			return common.fail(lf.code, lf.error);
		if (lf.ok) {
			active_comp = lf.composer;
			for (let pid in matching_ids) {
				if (length(cc.get_enabled_node_sets_for_profile(active_comp, pid)) > 0)
					push(enabled_in_active_comp, pid);
			}
		}
	}
	let used_by_active_composer = (length(enabled_in_active_comp) > 0);

	let bin_path = options.bin_path ?? cm.resolve_active_core_bin(uci_cfg, { bin_path: options.bin_path, bin_dir: options.bin_dir });
	let bin_ok = (bin_path != null && fs.stat(bin_path)?.type == 'file' && fs.access(bin_path, 'x'));
	let need_core_check = (want_validate && bin_ok && (as_config || used_by_active_composer));
	let checked_flag = false;

	if (need_core_check) {
		let bres = null;
		let check_opts = {
			...options,
			uci: uci_cfg,
			bin_path: bin_path,
			validate_only: true
		};
		if (as_config)
			bres = cb.build_config({ ...check_opts, raw_config: parsed });
		if ((!bres || bres.ok === true) && used_by_active_composer) {
			let ov_docs = {};
			for (let pid in enabled_in_active_comp)
				ov_docs[pid] = parsed;
			bres = cb.build_config({
				...check_opts,
				compose_from_composer: true,
				composer: active_comp,
				override_profile_docs: ov_docs
			});
		}
		if (!bres || bres.ok !== true)
			return common.fail(bres?.code || common.ERR_VALIDATE_FAILED, bres?.error || 'sing-box check failed');
		checked_flag = (bres.checked !== false);
	}

	let target = profiles_dir + '/' + filename;
	if (!common.atomic_write(target, content, 0600))
		return common.fail(common.ERR_INTERNAL, sprintf('failed to write profile: %s', filename));

	let st_file = fs.stat(target);
	let st_run = state_store.read(state_file);
	let active_svc = (st_run?.state == 'running' || st_run?.state == 'lockdown' || st_run?.state == 'waiting');
	let reload_required = (active_svc && (used_as_active_profile || used_by_active_composer));

	return {
		ok: true,
		filename: filename,
		size_bytes: st_file ? st_file.size : length(content),
		mtime: st_file ? st_file.mtime : time(),
		checked: checked_flag,
		reload_required: reload_required
	};
}

function preview_profile(profile_path, opts) {
	let options = opts || {};
	let bres = cb.build_config({ ...(options.opts || {}), profile_path: profile_path, validate_only: true, skip_check: true });
	if (!bres || !bres.ok) {
		return {
			ok: false,
			code: bres?.code || common.ERR_VALIDATE_FAILED,
			error: bres?.error || 'profile synthesis failed',
			warnings: bres?.warnings || []
		};
	}

	let pchk = cb.run_preview_check(bres.config, options);
	return {
		ok: true,
		effective: bres.config,
		effective_json: sprintf('%.2J\n', bres.config),
		warnings: bres.context?.warnings || [],
		checked: pchk.checked,
		check_ok: pchk.check_ok,
		check_error: pchk.check_error
	};
}

function save_profile_meta(args, opts) {
	let a = args || {};
	let options = opts || {};
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;

	let name = trim('' + (a.name || ''));
	if (length(name) == 0)
		return common.fail(common.ERR_INVALID_ARG, 'profile name is required');

	let ptype = trim('' + (a.type || 'subscription'));
	if (ptype != 'local' && ptype != 'subscription')
		return common.fail(common.ERR_INVALID_ARG, 'profile type must be local or subscription');

	let filename = a.filename;
	if (!common.is_valid_profile_filename(filename))
		return common.fail(common.ERR_INVALID_ARG, sprintf('invalid profile filename: %s', '' + filename));

	let url = trim('' + (a.url || ''));
	if (ptype == 'subscription' && !common.is_http_url(url))
		return common.fail(common.ERR_INVALID_ARG, 'subscription profile requires a valid http(s) URL');

	let interval_hours = 24;
	if (exists(a, 'update_interval_hours') && a.update_interval_hours != null) {
		interval_hours = common.parse_int_range(a.update_interval_hours, 1, 720);
		if (interval_hours == null)
			return common.fail(common.ERR_INVALID_ARG, 'update_interval_hours must be between 1 and 720');
	}

	let req_id = (type(a.section_id) == 'string') ? trim(a.section_id) : '';
	if (length(req_id) > 0 && !common.is_valid_section_id(req_id))
		return common.fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', req_id));

	let as_cfg = common.to_bool(a.as_config, false);
	let uci_cfg = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let target_id = req_id;
	let existing = null;
	let old_fname = '';

	if (length(target_id) > 0) {
		existing = uci_cfg?.[target_id];
		if (type(existing) != 'object' || existing['.type'] != 'profile')
			return common.fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', target_id));
		if (uci_cfg?.global?.active_profile == target_id && !as_cfg)
			return common.fail(common.ERR_CONFLICT, sprintf('cannot disable standalone config while profile "%s" is active', target_id));
		old_fname = existing.filename || '';
	} else {
		target_id = common.make_unique_section_id(uci_cfg, filename || name, 'profile');
	}

	let dup = find_profile_by_filename(uci_cfg, filename, target_id);
	if (dup)
		return common.fail(common.ERR_CONFLICT, sprintf('filename "%s" is already used by profile "%s"', filename, dup.id));

	let moved_from = null;
	let moved_to = null;
	if (existing && old_fname != filename && common.is_valid_profile_filename(old_fname)) {
		let src_path = profiles_dir + '/' + old_fname;
		let dst_path = profiles_dir + '/' + filename;
		if (fs.lstat(dst_path) != null)
			return common.fail(common.ERR_CONFLICT, sprintf('profile file "%s" already exists on disk', filename));
		let st_src = fs.lstat(src_path);
		if (st_src) {
			if (st_src.type != 'file')
				return common.fail(common.ERR_INVALID_ARG, 'profile path must be a regular file');
			if (!fs.rename(src_path, dst_path))
				return common.fail(common.ERR_INTERNAL, sprintf('failed to rename profile file "%s" to "%s"', old_fname, filename));
			moved_from = src_path;
			moved_to = dst_path;
		}
	}

	let ua = trim('' + (a.user_agent || ''));
	if (length(ua) == 0)
		ua = DEFAULT_USER_AGENT;

	let uci_res = common.uci_commit((cur) => {
		cur.set('nimbus', target_id, 'profile');
		cur.set('nimbus', target_id, 'name', name);
		cur.set('nimbus', target_id, 'type', ptype);
		cur.set('nimbus', target_id, 'filename', filename);
		cur.set('nimbus', target_id, 'as_config', as_cfg ? '1' : '0');
		cur.set('nimbus', target_id, 'url', (ptype == 'subscription') ? url : '');
		cur.set('nimbus', target_id, 'user_agent', ua);
		cur.set('nimbus', target_id, 'via_proxy', common.to_uci_bool(a.via_proxy, false));
		cur.set('nimbus', target_id, 'auto_update', common.to_uci_bool(a.auto_update, false));
		cur.set('nimbus', target_id, 'update_interval_hours', '' + interval_hours);
	}, {
		uci_confdir: options.uci_confdir,
		uci_savedir: options.uci_savedir,
		error: 'failed to commit profile metadata'
	});
	if (!uci_res.ok) {
		if (moved_from && moved_to)
			fs.rename(moved_to, moved_from);
		return uci_res;
	}

	return { ok: true, section_id: target_id };
}

function delete_profile(section_id, opts) {
	let options = opts || {};
	let profiles_dir = options.profiles_dir || common.PROFILES_DIR;
	let composers_dir = options.composers_dir || common.COMPOSERS_DIR;
	if (!common.is_valid_section_id(section_id))
		return common.fail(common.ERR_INVALID_ARG, sprintf('invalid section_id: %s', '' + section_id));

	let uci_cfg = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let sec = uci_cfg?.[section_id];
	if (type(sec) != 'object' || sec['.type'] != 'profile')
		return common.fail(common.ERR_NOT_FOUND, sprintf('profile section "%s" not found', section_id));

	if (uci_cfg?.global?.active_profile == section_id)
		return common.fail(common.ERR_CONFLICT, sprintf('cannot delete active profile "%s"', section_id));

	let refs = cc.find_composers_using_profile(uci_cfg, section_id, { composers_dir: composers_dir });
	if (length(refs) > 0) {
		let names = [];
		for (let r in refs)
			push(names, r.name || r.id);
		return common.fail(common.ERR_CONFLICT,
			sprintf('cannot delete profile "%s" while enabled in composer(s): %s', section_id, join(', ', names)));
	}

	let uci_res = common.uci_commit((cur) => {
		cur.delete('nimbus', section_id);
	}, {
		uci_confdir: options.uci_confdir,
		uci_savedir: options.uci_savedir,
		error: 'failed to delete profile section'
	});
	if (!uci_res.ok)
		return uci_res;

	let fname = sec.filename;
	let fresh_uci = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	if (common.is_valid_profile_filename(fname) && !find_profile_by_filename(fresh_uci, fname, null))
		fs.unlink(profiles_dir + '/' + fname);

	return { ok: true, section_id: section_id };
}

export {
	CRON_TAG,
	CRON_EXPR,
	MAX_UPLOAD_PROFILE_BYTES,
	list_profiles,
	save_profile_content,
	preview_profile,
	save_profile_meta,
	delete_profile,
	update_profiles,
	run_scheduled_updates,
	has_auto_update_subscriptions,
	build_cron_line,
	sync_cron
};
