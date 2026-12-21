'use strict';

import * as common from 'common';
import * as cb from 'config_builder';
import * as cc from 'config_composer';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as am from 'access_manager';
import * as lu from 'list_updater';
import * as pu from 'profile_updater';
import * as cm from 'core_manager';

const OPS = {
	status_probe: (a) => {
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
		return {
			ok: true,
			counters: cnt,
			core_version: (ver && ver.ok) ? ver.version : null,
			core_release_type: (ver && ver.ok) ? (ver.release_type || 'unknown') : null,
			dnsmasq_nftset: nftset,
			access_summary: acc_m ? acc_m.summary : null,
			composer_summary: comp_sum
		};
	},
	access_status: (a) => am.get_access_status(null, a.opts || {}),
	list_source_save: (a) => {
		if (a.need_local_validate === true) {
			let vres = lu.validate_local_list_file(a.validate_args?.path, a.validate_args || {});
			if (!vres || vres.ok !== true) {
				return {
					ok: false,
					code: vres?.code || common.ERR_VALIDATE_FAILED,
					error: vres?.error || 'existing local list file is incompatible with selected format',
					...(vres?.invalid_lines ? { invalid_lines: vres.invalid_lines } : {})
				};
			}
		}
		let c_res = am.commit_list_source_save(a.plan, a.dom_opts || {});
		if (!c_res || !c_res.ok)
			return c_res || common.fail(common.ERR_INTERNAL, 'failed to commit list_source');
		let rl = am.reload_access_control(null, { ...(a.reload_opts || {}), skip_lock: true });
		if (!rl || rl.ok === false)
			return common.fail(rl?.code || common.ERR_INTERNAL, rl?.error || 'failed to reload access control');
		return {
			ok: true,
			section_id: a.plan?.target_id,
			hot_reloaded: (rl.hot_reloaded === true),
			dns_reloaded: (rl.dns_reloaded === true),
			warnings: rl.warnings || []
		};
	},
	list_save_and_reload: (a) => lu.save_local_list_and_sync(a.filename, a.content, a),
	profile_save: (a) => pu.save_profile_content(a.filename, a.args, a.opts),
	profile_preview: (a) => pu.preview_profile(a.profile_path, a),
	composer_list: (a) => cc.list_composers(a.uci, {
		composers_dir: a.composers_dir,
		profiles_dir: a.profiles_dir
	}),
	composer_create: (a) => cc.create_composer(a.args, a.opts),
	composer_nodes: (a) => cc.query_nodes(a.uci, a.qopts),
	composer_import_profile: (a) => cc.import_from_profile_file(a.profile_path, a.filename),
	composer_preview: (a) => cb.preview_composer(a),
	composer_save: (a) => cb.validate_and_save_composer(a.composer, a.composer_file, a),
	profile_update: (a) => pu.update_profiles(a.section_id, a.opts),
	list_update: (a) => lu.update_lists(a.section_id, a.opts),
	reload_access: (a) => am.reload_access_control(null, a.opts),
	core_info: (a) => cm.get_core_info(null, a.opts),
	core_check_update: (a) => cm.check_update(null, a.opts),
	core_install: (a) => cm.install_core(a.opts),
	core_switch_precheck: (a) => cm.precheck_switch_core(a.bin_path, a.opts)
};

let op = ARGV[0];
let args_p = ARGV[1];
let out_p = ARGV[2];
let res = null;

try {
	let a = common.read_json(args_p) || {};
	let handler = exists(OPS, op) ? OPS[op] : null;
	res = handler ? handler(a) : common.fail(common.ERR_INTERNAL, 'unknown worker op');
} catch (e) {
	res = common.fail(common.ERR_INTERNAL, '' + (e?.message || e));
}

if (out_p && length(out_p) > 0) {
	common.write_json_atomic(out_p, res, 0600);
} else if (!res || res.ok === false) {
	exit(1);
}
