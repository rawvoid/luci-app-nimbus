'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as cb from 'config_builder';
import * as cc from 'config_composer';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as lu from 'list_updater';
import * as pu from 'profile_updater';
import * as cm from 'core_manager';

let op = ARGV[0];
let args_p = ARGV[1];
let out_p = ARGV[2];
let a = common.read_json(args_p) || {};
let res = null;

if (op == 'status_probe') {
	let cnt = a.need_nft ? nft.get_counters(a.nft_opts || {}) : null;
	let ver = a.need_ver ? cb.probe_core_version(a.bin_path) : null;
	let nftset = a.need_nftset ? dns.probe_dnsmasq_capabilities(a.dns_opts || {}).nftset : null;
	let acc_m = (a.need_access_summary === true)
		? lu.collect_access_model(null, { ...(a.access_opts || {}), need_entries: false })
		: null;
	res = {
		ok: true,
		counters: cnt,
		core_version: (ver && ver.ok) ? ver.version : null,
		dnsmasq_nftset: nftset,
		access_summary: acc_m ? acc_m.summary : null
	};
} else if (op == 'access_status') {
	res = lu.get_access_status(null, a.opts || {});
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
				let src_err = null;
				for (let pid in pids) {
					if (a.composer?.sources?.[pid]?.enabled === true) {
						let s_ext = cc.extract_source_nodes(parsed, a.composer.sources[pid], {});
						if (!s_ext.ok) {
							src_err = s_ext;
							break;
						}
						ov_docs[pid] = parsed;
					}
				}
				if (src_err)
					res = src_err;
				else if (length(keys(ov_docs)) > 0)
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
		let checked = false, check_ok = null, check_error = null;
		if (a.validate !== false && a.bin_ok === true) {
			checked = true;
			let tmp_cfg = sprintf('%s/nimbus-profile-preview.%s.%d.json', getenv('TMPDIR') || '/tmp', fs.readlink('/proc/self') || '0', time());
			if (!common.write_json_atomic(tmp_cfg, bres.config, 0600)) {
				check_ok = false;
				check_error = 'failed to stage preview config for sing-box check';
			} else {
				let base_chk = a.check_dir || a.opts?.check_dir || common.CHECK_DIR;
				let uniq_chk = sprintf('%s.%s', base_chk, fs.readlink('/proc/self') || '0');
				let chk = cb.run_singbox_check(a.bin_path, tmp_cfg, uniq_chk);
				fs.unlink(tmp_cfg);
				check_ok = (chk.ok === true);
				check_error = check_ok ? null : (chk.error || 'sing-box check failed');
			}
		}
		res = {
			ok: true,
			effective: bres.config,
			effective_json: sprintf('%.2J\n', bres.config),
			warnings: bres.context?.warnings || [],
			checked: checked,
			check_ok: check_ok,
			check_error: check_error
		};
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
		let checked = false, check_ok = null, check_error = null;
		if (a.validate !== false && a.bin_ok === true) {
			checked = true;
			let tmp_cfg = sprintf('%s/nimbus-composer-preview.%s.%d.json', getenv('TMPDIR') || '/tmp', fs.readlink('/proc/self') || '0', time());
			if (!common.write_json_atomic(tmp_cfg, bres.config, 0600)) {
				check_ok = false;
				check_error = 'failed to stage preview config for sing-box check';
			} else {
				let base_chk = a.check_dir || a.opts?.check_dir || common.CHECK_DIR;
				let uniq_chk = sprintf('%s.%s', base_chk, fs.readlink('/proc/self') || '0');
				let chk = cb.run_singbox_check(a.bin_path, tmp_cfg, uniq_chk);
				fs.unlink(tmp_cfg);
				check_ok = (chk.ok === true);
				check_error = check_ok ? null : (chk.error || 'sing-box check failed');
			}
		}
		res = {
			ok: true,
			composed: bres.composed_config,
			effective: bres.config,
			composed_json: sprintf('%.2J\n', bres.composed_config),
			effective_json: sprintf('%.2J\n', bres.config),
			warnings: bres.context?.warnings || [],
			checked: checked,
			check_ok: check_ok,
			check_error: check_error,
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
	if (want_check && (!bres || !bres.ok)) {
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
	res = lu.reload_access_control(null, a.opts);
} else if (op == 'core_info') {
	res = cm.get_core_info(null, a.opts);
} else if (op == 'core_check_update') {
	res = cm.check_update(null, a.opts);
} else if (op == 'core_install') {
	res = cm.install_core(a.opts);
} else {
	res = { ok: false, code: common.ERR_INTERNAL, error: 'unknown worker op' };
}

if (out_p && length(out_p) > 0)
	common.write_json_atomic(out_p, res, 0600);
