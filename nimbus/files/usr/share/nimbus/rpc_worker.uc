'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as cb from 'config_builder';
import * as cc from 'config_composer';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as ac from 'access_config';
import * as am from 'access_manager';
import * as lu from 'list_updater';
import * as pu from 'profile_updater';
import * as cm from 'core_manager';

function run_preview_check(cfg_obj, a) {
	if (a.validate === false || a.bin_ok !== true)
		return { checked: false, check_ok: null, check_error: null };

	let tmp_cfg = common.next_tmp_path(sprintf('%s/nimbus-preview', getenv('TMPDIR') || '/tmp'));
	if (!common.write_json_atomic(tmp_cfg, cfg_obj, 0600))
		return { checked: true, check_ok: false, check_error: 'failed to stage preview config for sing-box check' };

	let chk = null;
	try {
		chk = cb.run_singbox_check(a.bin_path, tmp_cfg, a.check_dir || a.opts?.check_dir || common.CHECK_DIR);
	} catch (e) {
		fs.unlink(tmp_cfg);
		die(e);
	}
	fs.unlink(tmp_cfg);

	let ok = (chk?.ok === true);
	return {
		checked: true,
		check_ok: ok,
		check_error: ok ? null : (chk?.error || 'sing-box check failed')
	};
}

let op = ARGV[0];
let args_p = ARGV[1];
let out_p = ARGV[2];
let res = null;

try {
	let a = common.read_json(args_p) || {};

	if (op == 'status_probe') {
		let cnt = a.need_nft ? nft.get_counters(a.nft_opts || {}) : null;
		let ver = a.need_ver ? cb.probe_core_version(a.bin_path) : null;
		let nftset = a.need_nftset ? dns.resolve_dnsmasq_nftset(a.dns_opts || {}) : null;
		let acc_m = (a.need_access_summary === true)
			? am.collect_access_model(null, { ...(a.access_opts || {}), need_entries: false })
			: null;
		let comp_sum = null;
		if (a.need_composer === true) {
			let copts = a.composer_opts || {};
			let uci_data = common.uci_get_all('nimbus', copts.uci_confdir, copts.uci_savedir);
			comp_sum = cc.summarize_composer(uci_data, copts);
		}
		res = {
			ok: true,
			counters: cnt,
			core_version: (ver && ver.ok) ? ver.version : null,
			core_release_type: (ver && ver.ok) ? (ver.release_type || 'unknown') : null,
			dnsmasq_nftset: nftset,
			access_summary: acc_m ? acc_m.summary : null,
			composer_summary: comp_sum
		};
	} else if (op == 'access_status') {
		res = am.get_access_status(null, a.opts || {});
	} else if (op == 'validate_local_list') {
		let lst = fs.lstat(a.path);
		if (!lst) {
			res = { ok: true };
		} else if (lst.type != 'file') {
			res = { ok: false, code: common.ERR_INVALID_ARG, error: 'local list path must be a regular file' };
		} else {
			let raw = fs.readfile(a.path);
			if (type(raw) != 'string') {
				res = { ok: false, code: common.ERR_INTERNAL, error: 'failed to read local list file' };
			} else if (length(trim(raw)) == 0) {
				res = { ok: true };
			} else {
				let vchk = ac.parse_list_content(raw, {
					format: a.format,
					family: a.family,
					strict: true
				});
				if (!vchk.ok) {
					res = {
						ok: false,
						code: common.ERR_VALIDATE_FAILED,
						error: sprintf('existing file "%s" contains entries incompatible with format "%s"', a.filename || '', a.format || 'ip'),
						invalid_lines: vchk.invalid_lines
					};
				} else {
					res = { ok: true };
				}
			}
		}
	} else if (op == 'list_save_and_reload') {
		let wopts = a.opts || {};
		let sv = lu.save_local_list(a.filename, a.content, {
			...wopts,
			source_id: a.source_id,
			format: a.format,
			family: a.family,
			from_upload: (a.from_upload === true),
			upload_path: a.upload_path,
			skip_reload: true,
			include_parsed: true
		});
		if (!sv.ok) {
			res = sv;
		} else {
			let hot_reloaded = false;
			let dns_reloaded = false;
			let warnings = [];
			let preparsed = a.source_id ? { [a.source_id]: sv._parsed } : null;

			if (sv.changed) {
				if (a.is_referenced === true) {
					let rl = am.reload_access_control(null, {
						...wopts,
						skip_lock: true,
						ip_sets_only: (sv.format == 'ip'),
						preparsed_sources: preparsed
					});
					if (!rl.ok) {
						res = rl;
					} else {
						hot_reloaded = (rl.hot_reloaded === true);
						dns_reloaded = (rl.dns_reloaded === true);
						warnings = rl.warnings || [];
					}
				} else {
					am.collect_access_model(null, {
						...wopts,
						need_entries: false,
						write_cache: true,
						preparsed_sources: preparsed
					});
				}
			}

			if (!res) {
				res = {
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
		}
	} else if (op == 'profile_check') {
		let raw = fs.readfile(a.raw_path);
		if (raw == null) {
			res = { ok: false, code: common.ERR_INTERNAL, error: 'failed to read staged profile' };
		} else {
			let parsed = null;
			try {
				parsed = json(raw);
			} catch (e) {
				parsed = null;
			}
			if (a.as_config === true) {
				if (type(parsed) != 'object') {
					res = { ok: false, code: common.ERR_VALIDATE_FAILED, error: 'profile content must be a valid JSON object' };
				} else {
					res = cb.build_config({ ...(a.opts || {}), raw_config: parsed, validate_only: true });
				}
			}
			if ((!res || res.ok === true) && a.check_composer === true) {
				if (type(parsed) != 'object' && type(parsed) != 'array') {
					res = { ok: false, code: common.ERR_VALIDATE_FAILED, error: 'profile content must be a valid JSON object or array' };
				} else {
					let pids = (type(a.profile_ids) == 'array') ? a.profile_ids : [];
					let ov_docs = {};
					for (let pid in pids) {
						if (length(cc.get_enabled_node_sets_for_profile(a.composer, pid)) > 0)
							ov_docs[pid] = parsed;
					}
					if (length(keys(ov_docs)) > 0)
						res = cb.build_config({
							...(a.opts || {}),
							compose_from_composer: true,
							composer: a.composer,
							override_profile_docs: ov_docs,
							validate_only: true
						});
				}
			}
			if (!res)
				res = { ok: true, checked: false };
		}
	} else if (op == 'profile_preview') {
		let bres = cb.build_config({ ...(a.opts || {}), profile_path: a.profile_path, validate_only: true, skip_check: true });
		if (!bres || !bres.ok) {
			res = {
				ok: false,
				code: bres?.code || common.ERR_VALIDATE_FAILED,
				error: bres?.error || 'profile synthesis failed',
				warnings: bres?.warnings || []
			};
		} else {
			let pchk = run_preview_check(bres.config, a);
			res = {
				ok: true,
				effective: bres.config,
				effective_json: sprintf('%.2J\n', bres.config),
				warnings: bres.context?.warnings || [],
				checked: pchk.checked,
				check_ok: pchk.check_ok,
				check_error: pchk.check_error
			};
		}
	} else if (op == 'composer_list') {
		res = cc.list_composers(a.uci, {
			composers_dir: a.composers_dir,
			profiles_dir: a.profiles_dir
		});
	} else if (op == 'composer_nodes') {
		res = cc.query_nodes(a.uci, a.qopts);
	} else if (op == 'composer_import_profile') {
		let st = (type(a.profile_path) == 'string') ? fs.lstat(a.profile_path) : null;
		if (!st) {
			res = { ok: false, code: common.ERR_NOT_FOUND, error: sprintf('profile file not found: %s', '' + (a.filename || '')) };
		} else if (st.type != 'file') {
			res = { ok: false, code: common.ERR_INVALID_ARG, error: 'profile path must be a regular file' };
		} else {
			let content = fs.readfile(a.profile_path);
			if (type(content) != 'string') {
				res = { ok: false, code: common.ERR_INTERNAL, error: 'failed to read profile file' };
			} else {
				let imp = cc.import_from_singbox(content);
				if (!imp || !imp.ok) {
					res = imp || { ok: false, code: common.ERR_VALIDATE_FAILED, error: 'failed to import sing-box configuration' };
				} else {
					res = {
						ok: true,
						composer: imp.composer,
						composer_json: sprintf('%.2J\n', imp.composer),
						warnings: imp.warnings || []
					};
				}
			}
		}
	} else if (op == 'composer_preview') {
		let bres = cb.build_config({
			...(a.opts || {}),
			compose_from_composer: true,
			composer: a.composer,
			composer_file: a.composer_file,
			validate_only: true,
			skip_check: true
		});
		if (!bres || !bres.ok) {
			res = {
				ok: false,
				code: bres?.code || common.ERR_VALIDATE_FAILED,
				error: bres?.error || 'composer transform failed',
				warnings: bres?.warnings || []
			};
		} else {
			let pchk = run_preview_check(bres.config, a);
			res = {
				ok: true,
				composed: bres.composed_config,
				effective: bres.config,
				composed_json: sprintf('%.2J\n', bres.composed_config),
				effective_json: sprintf('%.2J\n', bres.config),
				warnings: bres.context?.warnings || [],
				checked: pchk.checked,
				check_ok: pchk.check_ok,
				check_error: pchk.check_error,
				summary: bres.composer_summary || bres.context?.composer || null
			};
		}
	} else if (op == 'composer_save') {
		let want_check = (a.validate !== false && a.bin_ok === true);
		let bres = cb.build_config({
			...(a.opts || {}),
			compose_from_composer: true,
			composer: a.composer,
			validate_only: true,
			skip_check: !want_check
		});
		if (a.validate !== false && (!bres || !bres.ok)) {
			res = {
				ok: false,
				code: bres?.code || common.ERR_VALIDATE_FAILED,
				error: bres?.error || 'composer validation failed',
				warnings: bres?.warnings || []
			};
		}
		if (!res) {
			let sv = cc.save_composer(a.composer, a.composer_file);
			if (!sv || !sv.ok) {
				res = sv || { ok: false, code: common.ERR_INTERNAL, error: 'failed to save composer configuration' };
			} else {
				let w = bres?.ok ? (bres.context?.warnings || []) : (bres?.warnings || []);
				res = {
					ok: true,
					checked: want_check,
					changed: sv.changed,
					mtime: sv.mtime,
					composer: sv.composer,
					composer_json: sprintf('%.2J\n', sv.composer),
					warnings: w
				};
			}
		}
	} else if (op == 'profile_update') {
		res = pu.update_profiles(a.section_id, a.opts);
	} else if (op == 'list_update') {
		res = lu.update_lists(a.section_id, a.opts);
	} else if (op == 'reload_access') {
		res = am.reload_access_control(null, a.opts);
	} else if (op == 'core_info') {
		res = cm.get_core_info(null, a.opts);
	} else if (op == 'core_check_update') {
		res = cm.check_update(null, a.opts);
	} else if (op == 'core_install') {
		res = cm.install_core(a.opts);
	} else if (op == 'core_switch_precheck') {
		res = cm.precheck_switch_core(a.bin_path, a.opts);
	} else {
		res = { ok: false, code: common.ERR_INTERNAL, error: 'unknown worker op' };
	}
} catch (e) {
	res = { ok: false, code: common.ERR_INTERNAL, error: '' + (e?.message || e) };
}

if (out_p && length(out_p) > 0) {
	common.write_json_atomic(out_p, res, 0600);
} else if (!res || res.ok === false) {
	exit(1);
}
