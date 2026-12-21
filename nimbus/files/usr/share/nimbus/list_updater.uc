'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as ac from 'access_config';
import * as am from 'access_manager';

const CRON_TAG = 'nimbus-list-sync';
const CRON_CMD = '/usr/bin/ucode -S -L /usr/share/nimbus -e \'import * as l from "list_updater"; l.update_lists();\'';
const CURL_CONNECT_TIMEOUT = '10';
const CURL_MAX_TIME = '30';
const MAX_UPLOAD_LIST_BYTES = 10 * 1024 * 1024;

function download_url_to_tmp(url, tmp_path, sec, opts, cache_path) {
	let options = opts || {};
	if (type(options.fetcher) == 'function')
		return options.fetcher(url, tmp_path, sec, cache_path);

	return common.http_download(url, tmp_path, {
		...options,
		max_filesize: options.max_filesize || 10485760,
		connect_timeout: options.connect_timeout || CURL_CONNECT_TIMEOUT,
		max_time: options.max_time || CURL_MAX_TIME,
		if_modified_since_file: cache_path,
		via_proxy: (sec?.via_proxy == '1' || sec?.via_proxy === true)
	});
}

function save_local_list(filename, content_or_null, opts) {
	let options = opts || {};
	if (!common.is_valid_list_filename(filename)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid list filename: %s', '' + filename)
		};
	}

	let content = content_or_null;
	if (options.from_upload === true) {
		let up_path = options.upload_path || common.UPLOAD_LIST_PATH;
		let lst_up = fs.lstat(up_path);
		if (!lst_up) {
			return {
				ok: false,
				code: common.ERR_NOT_FOUND,
				error: sprintf('uploaded file not found: %s', up_path)
			};
		}
		if (lst_up.type != 'file') {
			return {
				ok: false,
				code: common.ERR_INVALID_ARG,
				error: 'uploaded path must be a regular file (symlinks rejected)'
			};
		}
		if (lst_up.size > MAX_UPLOAD_LIST_BYTES) {
			fs.unlink(up_path);
			return {
				ok: false,
				code: common.ERR_INVALID_ARG,
				error: sprintf('uploaded list exceeds %d bytes limit', MAX_UPLOAD_LIST_BYTES)
			};
		}
		content = fs.readfile(up_path);
		fs.unlink(up_path);
		if (type(content) != 'string') {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: 'failed to read uploaded file'
			};
		}
	} else if (type(content) != 'string') {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'content must be a string'
		};
	}

	let fmt = ac.normalize_list_format(options.format);
	let family = ac.normalize_list_family(fmt, options.family);
	let local_dir = options.local_dir || common.LOCAL_LISTS_DIR;
	let target_path = local_dir + '/' + filename;

	let lst_target = fs.lstat(target_path);
	if (lst_target && lst_target.type != 'file') {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'local list path must be a regular file'
		};
	}

	let parsed = ac.parse_list_content(content, {
		format: fmt,
		family: family,
		strict: (options.strict !== false)
	});
	if (!parsed.ok) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: parsed.is_html ? parsed.error : 'invalid entries found',
			invalid_lines: parsed.invalid_lines,
			invalid_count: parsed.invalid_count
		};
	}

	let prev_content = lst_target ? fs.readfile(target_path) : null;
	let changed = (prev_content !== content);
	if (changed) {
		if (!common.atomic_write(target_path, content, 0644)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write local list: %s', target_path)
			};
		}
	}

	let st_after = fs.stat(target_path);
	let hot_reloaded = false;
	let dns_reloaded = false;
	let warnings = [];

	if (changed && options.skip_reload !== true) {
		let rl_opts = {
			...options,
			ip_sets_only: (fmt == 'ip')
		};
		if (type(options.source_id) == 'string' && length(options.source_id) > 0)
			rl_opts.preparsed_sources = { [options.source_id]: parsed };

		let rl = am.reload_access_control(options.uci, rl_opts);
		if (!rl.ok)
			return rl;
		hot_reloaded = rl.hot_reloaded;
		dns_reloaded = rl.dns_reloaded;
		warnings = rl.warnings || [];
	}

	let out = {
		ok: true,
		filename: filename,
		path: target_path,
		format: fmt,
		changed: changed,
		size_bytes: st_after ? st_after.size : length(content),
		total_lines: parsed.total_lines,
		valid_count: parsed.valid_count,
		v4_count: parsed.v4_count,
		v6_count: parsed.v6_count,
		domain_count: parsed.domain_count,
		ignored_count: parsed.ignored_count,
		invalid_count: parsed.invalid_count,
		invalid_lines: parsed.invalid_lines,
		hot_reloaded: hot_reloaded,
		dns_reloaded: dns_reloaded,
		warnings: warnings
	};
	if (options.include_parsed === true)
		out._parsed = parsed;
	return out;
}

function update_lists(section_id, opts) {
	let options = opts || {};

	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let sections = ac.get_list_sections(uci_data);
	let targets = [];
	let single_target = (type(section_id) == 'string' && length(trim(section_id)) > 0);

	if (single_target) {
		let want_id = trim(section_id);
		for (let item in sections) {
			if (item.id == want_id) {
				if ((item.section.type || 'url') != 'url') {
					return {
						ok: false,
						code: common.ERR_INVALID_ARG,
						error: sprintf('list_source "%s" is not a remote url source', want_id)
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
				error: sprintf('list_source "%s" not found', want_id)
			};
		}
	} else {
		for (let item in sections) {
			let sec = item.section;
			if ((sec.type || 'url') == 'url' && sec.enabled != '0' && sec.enabled !== false)
				push(targets, item);
		}
	}

	if (length(targets) == 0 && options.force_reload !== true) {
		return {
			ok: true,
			all_succeeded: true,
			hot_reloaded: false,
			dns_reloaded: false,
			warnings: [],
			results: []
		};
	}

	let tmp_dir = options.tmp_dir || getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);

	let state_path = options.state_file || common.STATE_FILE;
	let prev_state = state_store.read(state_path);
	let list_meta_updates = {};
	let staged_commits = [];
	let results = [];
	let any_ip_changed = false;
	let any_domain_changed = false;
	let any_schema_drifted = false;
	let all_ok = true;
	let first_err_code = null;
	let first_err_msg = null;

	function record_fail(id, fmt, code, err) {
		all_ok = false;
		if (!first_err_code) {
			first_err_code = code;
			first_err_msg = err;
		}
		list_meta_updates[id] = {
			_merge: true,
			status: 'failed',
			error: err,
			updated_at: time()
		};
		push(results, {
			id: id,
			format: fmt,
			status: 'failed',
			changed: false,
			v4_count: 0,
			v6_count: 0,
			domain_count: 0,
			error: err
		});
	}

	for (let item in targets) {
		let id = item.id;
		let sec = item.section;
		let fmt = ac.normalize_list_format(sec.format);
		let family = ac.normalize_list_family(fmt, sec.family);
		let url = trim('' + (sec.url || ''));

		if (!common.is_http_url(url)) {
			record_fail(id, fmt, common.ERR_INVALID_ARG, 'invalid or empty URL');
			continue;
		}

		let target_path = ac.resolve_source_path(id, sec, options);
		let prev_url = prev_state?.list_meta?.[id]?.url;
		let cache_for_cond = (prev_url == null || prev_url == url) ? target_path : null;
		let tmp_path = common.next_tmp_path(sprintf('%s/nimbus-list-%s', tmp_dir, id));
		fs.unlink(tmp_path);

		let dl = download_url_to_tmp(url, tmp_path, sec, options, cache_for_cond);
		if (dl.ok && fs.stat(tmp_path) == null && target_path && fs.stat(target_path) != null) {
			let cached_raw = fs.readfile(target_path) || '';
			let cached_parsed = ac.parse_list_content(cached_raw, {
				format: fmt,
				family: family,
				strict: (options.strict === true),
				ignore_other_family: (options.ignore_other_family !== false)
			});
			let total_valid_304 = (fmt == 'domain')
				? cached_parsed.domain_count
				: (cached_parsed.v4_count + cached_parsed.v6_count);
			if (!cached_parsed.ok || total_valid_304 == 0) {
				record_fail(id, fmt, common.ERR_VALIDATE_FAILED, cached_parsed.error || 'cached list contains no valid entries');
				continue;
			}
			let cached_hash = common.sha256_file(target_path);
			let st_cached = fs.stat(target_path);
			push(staged_commits, {
				id: id,
				fmt: fmt,
				family: family,
				url: url,
				unchanged_304: true,
				target_path: target_path,
				new_hash: cached_hash,
				parsed: cached_parsed,
				size_bytes: st_cached ? st_cached.size : length(cached_raw),
				mtime: st_cached ? st_cached.mtime : time()
			});
			continue;
		}

		let raw = fs.readfile(tmp_path);
		if (!dl.ok || type(raw) != 'string' || length(trim(raw)) == 0) {
			fs.unlink(tmp_path);
			let err = !dl.ok ? sprintf('download failed (rc=%d)', dl.rc ?? -1) : 'downloaded file is empty';
			record_fail(id, fmt, !dl.ok ? common.ERR_NETWORK : common.ERR_VALIDATE_FAILED, err);
			continue;
		}

		let parsed = ac.parse_list_content(raw, {
			format: fmt,
			family: family,
			strict: (options.strict === true),
			ignore_other_family: (options.ignore_other_family !== false)
		});

		let total_valid = (fmt == 'domain') ? parsed.domain_count : (parsed.v4_count + parsed.v6_count);
		if (!parsed.ok || total_valid == 0) {
			fs.unlink(tmp_path);
			record_fail(id, fmt, common.ERR_VALIDATE_FAILED, parsed.error || 'downloaded list contains no valid entries');
			continue;
		}

		let new_hash = common.sha256_file(tmp_path);
		fs.unlink(tmp_path);

		push(staged_commits, {
			id: id,
			fmt: fmt,
			family: family,
			url: url,
			unchanged_304: false,
			target_path: target_path,
			payload: raw,
			new_hash: new_hash,
			parsed: parsed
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
				results: results
			};
		}
	}

	// Re-read UCI and state under lock to prevent TOCTOU writes to deleted/modified list_sources
	let fresh_uci = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let st = state_store.read(state_path) || {};

	let preparsed_sources = {};

	function mark_source_dirty(sc, prev_meta, family_drifted) {
		if (family_drifted)
			any_schema_drifted = true;
		if (sc.fmt == 'domain' || prev_meta?.format == 'domain')
			any_domain_changed = true;
		else
			any_ip_changed = true;
	}

	for (let sc in staged_commits) {
		let cur_sec = fresh_uci?.[sc.id];
		if (type(cur_sec) != 'object' || cur_sec['.type'] != 'list_source' || (cur_sec.type || 'url') != 'url')
			continue;

		let cur_url = trim('' + (cur_sec.url || ''));
		let cur_fmt = ac.normalize_list_format(cur_sec.format);
		let cur_family = ac.normalize_list_family(cur_fmt, cur_sec.family);
		if (cur_url != sc.url || cur_fmt != sc.fmt || cur_family != sc.family)
			continue;

		let prev_meta = st?.list_meta?.[sc.id];
		let meta_drifted = (
			(prev_meta?.family != null && prev_meta.family != sc.family) ||
			(prev_meta?.format != null && prev_meta.format != sc.fmt)
		);
		let family_drifted = (prev_meta?.family != null && prev_meta.family != sc.family);
		preparsed_sources[sc.id] = sc.parsed;

		if (sc.unchanged_304) {
			if (meta_drifted)
				mark_source_dirty(sc, prev_meta, family_drifted);
			list_meta_updates[sc.id] = {
				url: sc.url,
				format: sc.fmt,
				family: sc.family,
				sha256: sc.new_hash,
				status: 'unchanged',
				changed: false,
				v4_count: sc.parsed.v4_count,
				v6_count: sc.parsed.v6_count,
				domain_count: sc.parsed.domain_count,
				size_bytes: sc.size_bytes,
				mtime: sc.mtime,
				updated_at: time(),
				error: null
			};
			push(results, {
				id: sc.id,
				format: sc.fmt,
				status: 'unchanged',
				changed: false,
				sha256: sc.new_hash,
				v4_count: sc.parsed.v4_count,
				v6_count: sc.parsed.v6_count,
				domain_count: sc.parsed.domain_count,
				error: null
			});
			continue;
		}

		let old_hash = common.sha256_file(sc.target_path);
		let changed = (old_hash == null || sc.new_hash != old_hash);

		if (changed) {
			if (!common.atomic_write(sc.target_path, sc.payload, 0644)) {
				delete preparsed_sources[sc.id];
				record_fail(sc.id, sc.fmt, common.ERR_INTERNAL, sprintf('failed to write cache file: %s', sc.target_path));
				continue;
			}
			mark_source_dirty(sc, prev_meta, family_drifted);
		} else if (meta_drifted) {
			mark_source_dirty(sc, prev_meta, family_drifted);
		}

		let st_file = fs.stat(sc.target_path);
		let status_str = changed ? 'updated' : 'unchanged';
		list_meta_updates[sc.id] = {
			url: sc.url,
			format: sc.fmt,
			family: sc.family,
			sha256: sc.new_hash,
			status: status_str,
			changed: changed,
			v4_count: sc.parsed.v4_count,
			v6_count: sc.parsed.v6_count,
			domain_count: sc.parsed.domain_count,
			size_bytes: st_file ? st_file.size : length(sc.payload),
			mtime: st_file ? st_file.mtime : time(),
			updated_at: time(),
			error: null
		};

		push(results, {
			id: sc.id,
			format: sc.fmt,
			status: status_str,
			changed: changed,
			sha256: sc.new_hash,
			v4_count: sc.parsed.v4_count,
			v6_count: sc.parsed.v6_count,
			domain_count: sc.parsed.domain_count,
			error: null
		});
	}

	// Merge updates first, then prune deleted or non-url sections so failed pre-lock downloads never resurrect them
	let valid_list_ids = {};
	for (let mk, uci_sec in (fresh_uci || {})) {
		if (type(uci_sec) == 'object' && uci_sec['.type'] == 'list_source' && (uci_sec.type || 'url') == 'url')
			valid_list_ids[mk] = true;
	}
	state_store.patch_meta(state_path, 'list_meta', list_meta_updates, valid_list_ids);

	let any_changed = (any_ip_changed || any_domain_changed);
	let hot_reloaded = false;
	let dns_reloaded = false;
	let warnings = [];

	if (any_changed || options.force_reload === true) {
		let rl = am.reload_access_control(fresh_uci, {
			...options,
			skip_lock: true,
			preparsed_sources: preparsed_sources,
			ip_sets_only: (!any_domain_changed && !any_schema_drifted && options.force_reload !== true)
		});
		if (!rl.ok) {
			if (lock_fh)
				common.release_lock(lock_fh);
			return {
				ok: false,
				code: rl.code || common.ERR_INTERNAL,
				error: rl.error || 'failed to reload access control after list update',
				all_succeeded: false,
				hot_reloaded: false,
				dns_reloaded: false,
				warnings: [],
				results: results
			};
		}
		hot_reloaded = rl.hot_reloaded;
		dns_reloaded = rl.dns_reloaded;
		warnings = rl.warnings || [];
	}

	if (lock_fh)
		common.release_lock(lock_fh);

	let any_ok = length(filter(results, (r) => r.status != 'failed')) > 0;
	let ok_flag = single_target ? all_ok : (all_ok || length(targets) == 0 || any_ok);

	let out = {
		ok: ok_flag,
		all_succeeded: all_ok,
		hot_reloaded: hot_reloaded,
		dns_reloaded: dns_reloaded,
		warnings: warnings,
		results: results
	};
	if (!ok_flag) {
		let failed_r = filter(results, (r) => r.status == 'failed')[0];
		out.code = first_err_code || common.ERR_NETWORK;
		out.error = failed_r?.error || first_err_msg || 'list source update failed';
	}
	return out;
}

function build_cron_line(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = uci_data?.global || {};
	let acc = uci_data?.access || {};

	let global_enabled = exists(options, 'global_enabled')
		? options.global_enabled
		: (exists(g, 'enabled') ? g.enabled : '1');
	let enabled = (options.enabled ?? acc.enabled ?? '1');
	let auto_update = (options.auto_update ?? acc.auto_update ?? '1');
	let cron_expr = trim('' + (options.update_cron ?? acc.update_cron ?? ''));
	if (length(cron_expr) == 0)
		cron_expr = ac.DEFAULT_CRON_EXPR;

	let is_on = (global_enabled != '0' && global_enabled !== false) &&
		(enabled != '0' && enabled !== false) &&
		(auto_update == '1' || auto_update === true);

	if (is_on && !common.is_valid_cron_expr(cron_expr)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid 5-field cron expression: %s', cron_expr)
		};
	}

	let tag = options.cron_tag || CRON_TAG;
	let crontab_file = options.crontab_file || common.CRONTABS_ROOT;
	let cmd = options.cron_cmd || CRON_CMD;
	let line = is_on ? sprintf('%s %s', cron_expr, cmd) : null;

	return {
		ok: true,
		want: is_on,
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

function validate_local_list_file(path, opts) {
	let options = opts || {};
	let lst = fs.lstat(path);
	if (!lst)
		return { ok: true };
	if (lst.type != 'file')
		return common.fail(common.ERR_INVALID_ARG, 'local list path must be a regular file');

	let raw = fs.readfile(path);
	if (type(raw) != 'string')
		return common.fail(common.ERR_INTERNAL, 'failed to read local list file');
	if (length(trim(raw)) == 0)
		return { ok: true };

	let vchk = ac.parse_list_content(raw, {
		format: options.format,
		family: options.family,
		strict: true
	});
	if (!vchk.ok) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: sprintf('existing file "%s" contains entries incompatible with format "%s"', options.filename || '', options.format || 'ip'),
			invalid_lines: vchk.invalid_lines
		};
	}
	return { ok: true };
}

function save_local_list_and_sync(filename, content, opts) {
	let options = opts || {};
	let wopts = options.opts || {};
	let sv = save_local_list(filename, content, {
		...wopts,
		source_id: options.source_id,
		format: options.format,
		family: options.family,
		from_upload: (options.from_upload === true),
		upload_path: options.upload_path,
		skip_reload: true,
		include_parsed: true
	});
	if (!sv.ok)
		return sv;

	let hot_reloaded = false;
	let dns_reloaded = false;
	let warnings = [];
	let preparsed = options.source_id ? { [options.source_id]: sv._parsed } : null;

	if (sv.changed) {
		if (options.is_referenced === true) {
			let rl = am.reload_access_control(null, {
				...wopts,
				skip_lock: true,
				ip_sets_only: (sv.format == 'ip'),
				preparsed_sources: preparsed
			});
			if (!rl.ok)
				return rl;
			hot_reloaded = (rl.hot_reloaded === true);
			dns_reloaded = (rl.dns_reloaded === true);
			warnings = rl.warnings || [];
		} else {
			am.collect_access_model(null, {
				...wopts,
				need_entries: false,
				write_cache: true,
				preparsed_sources: preparsed
			});
		}
	}

	return {
		ok: true,
		filename: sv.filename,
		format: sv.format,
		changed: sv.changed,
		size_bytes: sv.size_bytes,
		v4_count: sv.v4_count,
		v6_count: sv.v6_count,
		domain_count: sv.domain_count,
		hot_reloaded: hot_reloaded,
		dns_reloaded: dns_reloaded,
		warnings: warnings
	};
}

export {
	CRON_TAG,
	validate_local_list_file,
	save_local_list,
	save_local_list_and_sync,
	update_lists,
	build_cron_line,
	sync_cron
};
