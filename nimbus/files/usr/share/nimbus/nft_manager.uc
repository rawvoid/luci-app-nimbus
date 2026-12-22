'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as net from 'network';
import * as nb from 'nft_builder';
import * as fd from 'fw4_diag';

const sanitize_set_token = nb.sanitize_set_token;
const make_src_set_names = nb.make_src_set_names;
const make_dom_set_names = nb.make_dom_set_names;
const filter_source_ip_list = nb.filter_source_ip_list;
const resolve_skgid = nb.resolve_skgid;
const get_declared_src_sets = nb.get_declared_src_sets;
const generate_rules = nb.generate_rules;
const build_static_guard_rules = nb.build_static_guard_rules;
const build_set_reload_script = nb.build_set_reload_script;
const check_fw4_lan_input = fd.check_fw4_lan_input;

const DEFAULT_NFT_BIN = '/usr/sbin/nft';
const NFT_TIMEOUT_MS = 10000;

function run_nft_cmd(argv, opts) {
	return common.run_cmd_capture(argv, opts?.timeout_ms || NFT_TIMEOUT_MS, opts?.runner);
}

function run_nft_direct_fallback(argv, opts) {
	let options = opts || {};
	let res = run_nft_cmd(argv, options);
	if (res.tmp_failed === true && type(options.runner) != 'function') {
		let rc = system(argv, options.timeout_ms || NFT_TIMEOUT_MS);
		return { rc: (type(rc) == 'int') ? rc : -1, output: '' };
	}
	return res;
}

function get_nft_bin(opts) {
	return opts?.nft_bin || getenv('NFT_BIN') || DEFAULT_NFT_BIN;
}

function parse_dynamic_dom_snapshot(raw_input, exclude_map) {
	let result = {};
	let excluded = (type(exclude_map) == 'object') ? exclude_map : {};
	let parsed = null;
	if (type(raw_input) == 'string') {
		if (length(trim(raw_input)) == 0)
			return result;
		try {
			parsed = json(raw_input);
		} catch (e) {
			return result;
		}
	} else if (type(raw_input) == 'object') {
		parsed = raw_input;
	} else {
		return result;
	}

	let entries = parsed?.nftables;
	if (type(entries) != 'array')
		return result;

	for (let entry in entries) {
		let s = entry?.set;
		if (type(s) != 'object' || s.table != 'nimbus' || type(s.name) != 'string')
			continue;
		if (!match(s.name, /^dom_[A-Za-z0-9_]+_v[46]$/) || excluded[s.name] === true)
			continue;
		let want_fam = (substr(s.name, -3) == '_v4') ? 4 : 6;
		let expected_bytes = (want_fam == 4) ? 4 : 16;
		let elems = [];
		let seen = {};
		if (type(s.elem) == 'array') {
			for (let item in s.elem) {
				let raw_ip = null;
				let has_expires = false;
				let expires = null;
				if (type(item) == 'string') {
					raw_ip = item;
				} else if (type(item) == 'object' && type(item.elem) == 'object') {
					raw_ip = item.elem.val;
					has_expires = exists(item.elem, 'expires');
					expires = item.elem.expires;
				}
				if (type(raw_ip) != 'string')
					continue;
				let ipb = iptoarr(trim(raw_ip));
				if (!ipb || length(ipb) != expected_bytes)
					continue;
				let canon = arrtoip(ipb);
				if (!canon || exists(seen, canon))
					continue;
				if (has_expires) {
					let exp = null;
					if (type(expires) == 'int')
						exp = expires;
					else if (type(expires) == 'double')
						exp = int(expires);
					if (exp == null || common.isnan(exp) || exp <= 0)
						continue;
					seen[canon] = true;
					let clamped = (exp > common.DOM_SET_TIMEOUT_SEC) ? common.DOM_SET_TIMEOUT_SEC : exp;
					push(elems, sprintf('%s timeout %s expires %ds', canon, nb.DOM_SET_TIMEOUT_EXPR, clamped));
				} else {
					seen[canon] = true;
					push(elems, canon);
				}
			}
		}
		if (length(elems) > 0)
			result[s.name] = elems;
	}

	return result;
}

function build_exclude_dom_map(exclude_sets) {
	let out = {};
	if (type(exclude_sets) == 'array') {
		for (let s in exclude_sets) {
			if (type(s) == 'string' && length(s) > 0)
				out[s] = true;
		}
	} else if (type(exclude_sets) == 'object') {
		for (let k, v in exclude_sets) {
			if (v)
				out[k] = true;
		}
	}
	return out;
}

function snapshot_dynamic_dom_sets(opts) {
	let options = opts || {};
	if (options.dry_run === true || options.check_only === true)
		return {};

	let excluded = build_exclude_dom_map(options.exclude_dom_sets);
	let wanted_map = null;
	if (type(options.target_dom_sets) == 'array') {
		wanted_map = {};
		let wanted_count = 0;
		for (let sname in options.target_dom_sets) {
			if (type(sname) == 'string' && match(sname, /^dom_[A-Za-z0-9_]+_v[46]$/) &&
				!excluded[sname] && !wanted_map[sname]) {
				wanted_map[sname] = true;
				wanted_count++;
			}
		}
		if (wanted_count == 0)
			return {};
	}

	let nft_bin = get_nft_bin(options);
	let res_terse = run_nft_cmd([ nft_bin, '-j', '-t', 'list', 'sets', 'table', 'inet', 'nimbus' ], options);
	if (res_terse.rc != 0 || type(res_terse.output) != 'string' || length(trim(res_terse.output)) == 0)
		return {};

	let parsed_terse = null;
	try {
		parsed_terse = json(res_terse.output);
	} catch (e) {
		return {};
	}
	if (type(parsed_terse?.nftables) != 'array')
		return {};

	let existing_dom_sets = [];
	let seen_sets = {};
	for (let entry in parsed_terse.nftables) {
		let s = entry?.set;
		if (type(s) != 'object' || s.table != 'nimbus' || type(s.name) != 'string')
			continue;
		if (!match(s.name, /^dom_[A-Za-z0-9_]+_v[46]$/) || excluded[s.name] === true || seen_sets[s.name])
			continue;
		if (wanted_map != null && !wanted_map[s.name])
			continue;
		seen_sets[s.name] = true;
		push(existing_dom_sets, s.name);
	}

	if (length(existing_dom_sets) == 0)
		return {};

	let combined = {};
	for (let sname in existing_dom_sets) {
		let r = run_nft_cmd([ nft_bin, '-j', 'list', 'set', 'inet', 'nimbus', sname ], options);
		if (r.rc != 0)
			continue;
		let part = parse_dynamic_dom_snapshot(r.output, excluded);
		if (part[sname])
			combined[sname] = part[sname];
	}
	return combined;
}

function replay_rules_file(file_path, opts) {
	let options = opts || {};
	if (type(file_path) != 'string' || length(file_path) == 0 || !fs.stat(file_path)) {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: sprintf('nftables rules file not found: %s', '' + file_path)
		};
	}

	if (options.dry_run === true)
		return { ok: true, output_path: file_path };

	let nft_bin = get_nft_bin(options);
	let argv = options.check_only
		? [ nft_bin, '-c', '-f', file_path ]
		: [ nft_bin, '-f', file_path ];
	let res = run_nft_cmd(argv, options);
	if (res.rc != 0) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft replay exited with code %d', res.rc),
			output_path: file_path
		};
	}

	return { ok: true, output_path: file_path };
}

function table_exists(opts) {
	let options = opts || {};
	if (options.dry_run === true)
		return true;
	let nft_bin = get_nft_bin(options);
	let res = run_nft_cmd([ nft_bin, '-j', 'list', 'counters', 'table', 'inet', 'nimbus' ], options);
	return (res.rc == 0);
}

function parse_counters(raw_input) {
	let result = {
		ok: true,
		tcp_packets: 0,
		tcp_bytes: 0,
		udp_packets: 0,
		udp_bytes: 0,
		acl_blocked_packets: 0,
		acl_blocked_bytes: 0,
		lockdown_rejected_packets: 0,
		lockdown_rejected_bytes: 0
	};

	let parsed = null;
	if (type(raw_input) == 'string') {
		if (length(trim(raw_input)) == 0)
			return result;
		try {
			parsed = json(raw_input);
		} catch (e) {
			return common.fail(common.ERR_VALIDATE_FAILED, 'invalid nft JSON output');
		}
	} else if (type(raw_input) == 'object') {
		parsed = raw_input;
	} else {
		return result;
	}

	let entries = parsed?.nftables;
	if (type(entries) != 'array')
		return result;

	for (let entry in entries) {
		if (type(entry) != 'object' || type(entry.counter) != 'object')
			continue;
		let c = entry.counter;
		if (c.table != null && c.table != 'nimbus')
			continue;
		let pkts = common.to_nonneg_int(c.packets);
		let bytes = common.to_nonneg_int(c.bytes);
		let cname = c.name || '';

		if (cname == 'tcp_proxied') {
			result.tcp_packets += pkts;
			result.tcp_bytes += bytes;
		} else if (cname == 'udp_proxied') {
			result.udp_packets += pkts;
			result.udp_bytes += bytes;
		} else if (cname == 'acl_blocked') {
			result.acl_blocked_packets += pkts;
			result.acl_blocked_bytes += bytes;
		} else if (cname == 'lockdown_dropped') {
			result.lockdown_rejected_packets += pkts;
			result.lockdown_rejected_bytes += bytes;
		}
	}

	return result;
}

function get_counters(opts) {
	let options = opts || {};
	let nft_bin = get_nft_bin(options);
	let res = run_nft_cmd([ nft_bin, '-j', 'list', 'counters', 'table', 'inet', 'nimbus' ], options);
	if (res.rc != 0) {
		return common.fail(
			common.ERR_INTERNAL,
			length(res.output) > 0 ? res.output : sprintf('nft list counters exited with code %d', res.rc)
		);
	}

	return parse_counters(res.output);
}

function resolve_sidecar_paths(out_path, opts) {
	let options = opts || {};
	let run_dir = fs.dirname(out_path);
	return {
		list_sets_path: options.list_sets_file ||
			((run_dir && run_dir != '.') ? common.run_path(run_dir, common.LIST_SETS_NFT_FILE) : null),
		wan_sets_path: options.wan_sets_file ||
			((run_dir && run_dir != '.') ? common.run_path(run_dir, common.WAN_SETS_NFT_FILE) : null)
	};
}

function unlink_sidecar_sets(out_path, opts) {
	let sidecars = resolve_sidecar_paths(out_path, opts);
	if (sidecars.list_sets_path != null)
		fs.unlink(sidecars.list_sets_path);
	if (sidecars.wan_sets_path != null)
		fs.unlink(sidecars.wan_sets_path);
}

function stage_and_commit_nft(exec_script, out_path, opts) {
	let options = opts || {};
	let label = options.label || 'nftables rules';
	let run_label = options.run_label || 'nft';
	let commit_script = (type(options.commit_script) == 'string') ? options.commit_script : exec_script;
	let same_script = (commit_script == exec_script);

	let exec_tmp = common.next_tmp_path(out_path);
	if (!common.write_new_file(exec_tmp, exec_script, 0600)) {
		return {
			ok: false,
			stage_failed: true,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage %s at %s', label, exec_tmp)
		};
	}

	let commit_tmp = exec_tmp;
	if (!same_script) {
		commit_tmp = common.next_tmp_path(out_path);
		if (!common.write_new_file(commit_tmp, commit_script, 0600)) {
			fs.unlink(exec_tmp);
			return {
				ok: false,
				stage_failed: true,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to stage %s at %s', label, commit_tmp)
			};
		}
	}

	let nft_bin = get_nft_bin(options);
	let argv = options.check_only
		? [ nft_bin, '-c', '-f', exec_tmp ]
		: [ nft_bin, '-f', exec_tmp ];
	let res = (options.allow_direct_fallback === true && !options.check_only)
		? run_nft_direct_fallback(argv, options)
		: run_nft_cmd(argv, options);
	if (res.rc != 0) {
		fs.unlink(exec_tmp);
		if (!same_script)
			fs.unlink(commit_tmp);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('%s exited with code %d', run_label, res.rc)
		};
	}

	if (!same_script)
		fs.unlink(exec_tmp);

	if (!fs.rename(commit_tmp, out_path)) {
		fs.unlink(commit_tmp);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit %s to %s', label, out_path)
		};
	}

	return { ok: true };
}

function apply_rules(opts) {
	let options = opts || {};
	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	if (options.source_entries == null && nb.has_active_list_rules(uci_cfg, options, 'ip')) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'source_entries is required when IP list access rules are active'
		};
	}

	let net_ctx = net.resolve_context(uci_cfg, options);
	let bundle = nb.build_rules_bundle(uci_cfg, net_ctx, options);
	if (!bundle.ok)
		return bundle;

	let out_path = options.output_path || common.RULES_NFT_FILE;
	let sidecars = resolve_sidecar_paths(out_path, options);

	if (options.dry_run === true) {
		let script = nb.render_rules_bundle(bundle, options.preserved_dom_sets, options.preserved_counters);
		if (!common.atomic_write(out_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write nftables rules to %s', out_path)
			};
		}
		return { ok: true, rules: script, output_path: out_path };
	}

	let structural_script = nb.render_rules_bundle(bundle, null, null);

	if (options.check_only === true) {
		let has_explicit_dyn = (
			(type(options.preserved_dom_sets) == 'object' && length(keys(options.preserved_dom_sets)) > 0) ||
			nb.has_nonzero_counters(options.preserved_counters)
		);
		let exec_script = has_explicit_dyn
			? nb.render_rules_bundle(bundle, options.preserved_dom_sets, options.preserved_counters)
			: structural_script;
		let sres = stage_and_commit_nft(exec_script, out_path, {
			...options,
			commit_script: structural_script
		});
		if (!sres.ok)
			return { ...sres, rules: exec_script, output_path: out_path };
		return { ok: true, rules: exec_script, output_path: out_path };
	}

	let table_present = null;
	let excluded_map = build_exclude_dom_map(options.exclude_dom_sets);
	if (options.force_apply !== true &&
		options.reset_counters !== true &&
		options.preserved_dom_sets == null &&
		options.preserved_counters == null &&
		length(keys(excluded_map)) == 0 &&
		(sidecars.list_sets_path == null || fs.stat(sidecars.list_sets_path) == null) &&
		(sidecars.wan_sets_path == null || fs.stat(sidecars.wan_sets_path) == null)) {
		let prev_structural = fs.readfile(out_path);
		if (type(prev_structural) == 'string' && prev_structural == structural_script) {
			table_present = table_exists(options);
			if (table_present) {
				return {
					ok: true,
					unchanged: true,
					rules: structural_script,
					output_path: out_path
				};
			}
		}
	}

	let preserved_dom = options.preserved_dom_sets;
	if (preserved_dom == null) {
		preserved_dom = (table_present === false)
			? {}
			: snapshot_dynamic_dom_sets({
				...options,
				target_dom_sets: options.target_dom_sets ?? bundle.target_dom_sets
			});
	}

	let preserved_counters = options.preserved_counters;
	if (preserved_counters == null && options.reset_counters !== true && table_present !== false) {
		let c = get_counters(options);
		if (c?.ok === true) {
			preserved_counters = {
				tcp_proxied: [ c.tcp_packets, c.tcp_bytes ],
				udp_proxied: [ c.udp_packets, c.udp_bytes ],
				acl_blocked: [ c.acl_blocked_packets, c.acl_blocked_bytes ]
			};
		}
	}

	let has_dom = (type(preserved_dom) == 'object' && length(keys(preserved_dom)) > 0);
	let has_ctrs = nb.has_nonzero_counters(preserved_counters);
	let live_script = (has_dom || has_ctrs)
		? nb.render_rules_bundle(bundle, preserved_dom, preserved_counters)
		: structural_script;

	let sres = stage_and_commit_nft(live_script, out_path, {
		...options,
		commit_script: structural_script
	});
	if (!sres.ok)
		return { ...sres, rules: live_script, output_path: out_path };

	unlink_sidecar_sets(out_path, options);

	return { ok: true, unchanged: false, rules: live_script, output_path: out_path };
}

function apply_static_guard(opts) {
	let options = opts || {};
	let script = build_static_guard_rules();
	let out_path = options.output_path || common.RULES_NFT_FILE;

	if (options.dry_run === true) {
		if (!common.atomic_write(out_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write static guard rules to %s', out_path)
			};
		}
		return { ok: true, rules: script, output_path: out_path, static_guard: true };
	}

	let sres = stage_and_commit_nft(script, out_path, {
		...options,
		allow_direct_fallback: true,
		label: 'static guard rules',
		run_label: 'nft static guard'
	});
	if (!sres.ok) {
		if (sres.stage_failed === true && !options.check_only) {
			let nft_bin = get_nft_bin(options);
			let fb = run_nft_direct_fallback([ nft_bin, script ], options);
			if (fb.rc == 0) {
				unlink_sidecar_sets(out_path, options);
				fs.unlink(out_path);
				return {
					ok: true,
					rules: script,
					output_path: out_path,
					static_guard: true,
					rules_file_unwritten: true
				};
			}
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: length(fb.output) > 0
					? fb.output
					: sprintf('%s (direct fallback exited with code %d)', sres.error, fb.rc),
				rules: script,
				output_path: out_path
			};
		}
		return { ...sres, rules: script, output_path: out_path };
	}

	if (!options.check_only)
		unlink_sidecar_sets(out_path, options);

	return { ok: true, rules: script, output_path: out_path, static_guard: true };
}

function delete_table(opts) {
	let options = opts || {};
	if (options.dry_run === true)
		return { ok: true };

	let nft_bin = get_nft_bin(options);
	let res = run_nft_direct_fallback([ nft_bin, 'add table inet nimbus; delete table inet nimbus' ], options);
	if (res.rc != 0) {
		if (res.rc > 0) {
			// If atomic table delete fails (e.g. kernel EBUSY), clear rules so base chains fall back to policy accept without creating a zombie table
			run_nft_direct_fallback([ nft_bin, 'flush table inet nimbus' ], options);
		}
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft delete table exited with code %d', res.rc)
		};
	}

	return { ok: true };
}

function reload_sets(sets_map, opts) {
	let options = opts || {};
	let parts = nb.build_set_reload_parts(sets_map, options);
	if (length(parts.target_names) == 0)
		return { ok: true, script: '', output_path: null, counts: {} };

	let script = parts.script;
	let is_wan_only = true;
	for (let sname in parts.target_names) {
		if (!match(sname, /^(lan_ifaces|(lan|wan)_(v4|v6))$/)) {
			is_wan_only = false;
			break;
		}
	}

	let out_path = options.output_path ||
		(is_wan_only ? common.WAN_SETS_NFT_FILE : common.LIST_SETS_NFT_FILE);

	if (options.dry_run === true) {
		if (!common.atomic_write(out_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write nftables set script to %s', out_path)
			};
		}
		return { ok: true, script: script, output_path: out_path, counts: parts.counts };
	}

	if (!options.check_only && options.force_apply !== true) {
		let prev_script = fs.readfile(out_path);
		if (type(prev_script) == 'string' &&
			prev_script == script &&
			table_exists(options)) {
			return {
				ok: true,
				unchanged: true,
				script: script,
				counts: parts.counts,
				output_path: out_path
			};
		}
	}

	let sres = stage_and_commit_nft(script, out_path, {
		...options,
		label: 'nftables set script',
		run_label: 'nft set reload'
	});
	if (!sres.ok)
		return { ...sres, script: script, output_path: out_path };

	return { ok: true, unchanged: false, script: script, output_path: out_path, counts: parts.counts };
}

function reload_iface_sets(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let net_ctx = net.resolve_context(uci_data, options);
	let sets_map = {
		lan_ifaces: net_ctx.lan_ifaces,
		lan_v4: net_ctx.lan_v4,
		lan_v6: net_ctx.lan_v6
	};
	if (net_ctx.topology == 'main') {
		sets_map.wan_v4 = net_ctx.wan_v4;
		sets_map.wan_v6 = net_ctx.wan_v6;
	}
	return reload_sets(sets_map, {
		...options,
		output_path: options.output_path || common.WAN_SETS_NFT_FILE
	});
}

export {
	sanitize_set_token,
	make_src_set_names,
	make_dom_set_names,
	filter_source_ip_list,
	resolve_skgid,
	parse_dynamic_dom_snapshot,
	snapshot_dynamic_dom_sets,
	get_declared_src_sets,
	generate_rules,
	build_static_guard_rules,
	apply_rules,
	apply_static_guard,
	replay_rules_file,
	table_exists,
	delete_table,
	build_set_reload_script,
	reload_sets,
	reload_iface_sets,
	parse_counters,
	get_counters,
	check_fw4_lan_input
};
