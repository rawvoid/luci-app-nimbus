'use strict';

import * as fs from 'fs';
import * as uci from 'uci';
import * as common from 'common';
import * as state_store from 'state_store';
import * as net from 'network';
import * as nft_builder from 'nft_builder';
import * as ac from 'access_config';

const BACKUP_FIELDS = [
	'noresolv',
	'resolvfile',
	'server',
	'cachesize',
	'dnssec',
	'rebind_protection'
];

const DNSMASQ_INIT = '/etc/init.d/dnsmasq';
const DEFAULT_DNSMASQ_BIN = '/usr/sbin/dnsmasq';
const DNSMASQ_TIMEOUT_MS = 5000;
const MAX_LINE_LEN = 480;

const DNSMASQ_REBIND_V4 = common.build_cidr_table([
	'0.0.0.0/8',
	'10.0.0.0/8',
	'100.64.0.0/10',
	'127.0.0.0/8',
	'169.254.0.0/16',
	'172.16.0.0/12',
	'192.168.0.0/16'
]);

const DNSMASQ_REBIND_V6 = common.build_cidr_table([
	'::/128',
	'::1/128',
	'::ffff:0:0/96',
	'fc00::/7',
	'fe80::/10'
]);

function cidr_str_overlaps_table(raw_cidr, family, tbl) {
	if (type(raw_cidr) != 'string')
		return false;
	let parts = split(trim(raw_cidr), '/');
	let b = iptoarr(parts[0]);
	let expected_len = (family == 4) ? 4 : 16;
	if (!b || length(b) != expected_len)
		return false;
	let plen = (length(parts) == 2 && match(parts[1], /^[0-9]+$/))
		? int(parts[1], 10)
		: ((family == 4) ? 32 : 128);
	if (common.isnan(plen) || plen <= 0 || plen > ((family == 4) ? 32 : 128))
		return false;
	let masked = common.mask_cidr_bytes(b, plen);
	return common.cidr_overlaps_table(masked, plen, tbl);
}

function fakeip_needs_rebind_disable(fakeip) {
	if (type(fakeip) != 'object')
		return false;
	if (type(fakeip.ipv4) == 'array') {
		for (let c4 in fakeip.ipv4) {
			if (cidr_str_overlaps_table(c4, 4, DNSMASQ_REBIND_V4))
				return true;
		}
	}
	if (type(fakeip.ipv6) == 'array') {
		for (let c6 in fakeip.ipv6) {
			if (cidr_str_overlaps_table(c6, 6, DNSMASQ_REBIND_V6))
				return true;
		}
	}
	return false;
}

function to_server_list(val) {
	if (type(val) == 'array') {
		let out = [];
		for (let item in val) {
			if (item != null && length(trim('' + item)) > 0)
				push(out, trim('' + item));
		}
		return out;
	}

	if (type(val) == 'string' && length(trim(val)) > 0) {
		let out = [];
		for (let part in split(trim(val), /[ \t\r\n,]+/)) {
			if (length(part) > 0)
				push(out, part);
		}
		return out;
	}

	return [];
}

function parse_dns_port(val, fallback) {
	if (val == null || val === '')
		return fallback;

	if (type(val) == 'int')
		return (val >= 1 && val <= 65535) ? val : null;

	if (type(val) != 'string' || !match(trim(val), /^[0-9]+$/))
		return null;

	let n = int(trim(val), 10);
	return (!common.isnan(n) && n >= 1 && n <= 65535) ? n : null;
}

function open_dhcp_cursor(opts) {
	let options = opts || {};
	return (options.uci_confdir || options.uci_savedir)
		? uci.cursor(options.uci_confdir, options.uci_savedir)
		: uci.cursor();
}

function uci_list_values(v) {
	if (type(v) == 'array')
		return v;
	if (type(v) == 'string' && length(trim(v)) > 0)
		return split(trim(v), /[ \t,]+/);
	return [];
}

function find_dnsmasq_section(cur, uci_cfg, opts) {
	if (!cur)
		return null;

	let lan_names = (type(opts?.net_ctx?.lan_interfaces) == 'array' && length(opts.net_ctx.lan_interfaces) > 0)
		? opts.net_ctx.lan_interfaces
		: net.resolve_lan_interfaces(uci_cfg, opts).names;

	let first_any = null;
	let first_enabled = null;
	let preferred = null;

	cur.foreach('dhcp', 'dnsmasq', (s) => {
		let name = s?.['.name'];
		if (type(name) != 'string')
			return;
		if (!first_any)
			first_any = name;
		if (s.disabled == '1' || s.disabled === true)
			return;
		if (!first_enabled)
			first_enabled = name;
		if (preferred)
			return;

		let ifaces = uci_list_values(s.interface);
		let notifaces = uci_list_values(s.notinterface);
		if (length(ifaces) > 0) {
			for (let ln in lan_names) {
				if (index(ifaces, ln) >= 0) {
					preferred = name;
					return;
				}
			}
		} else {
			let excluded = false;
			for (let ln in lan_names) {
				if (index(notifaces, ln) >= 0) {
					excluded = true;
					break;
				}
			}
			if (!excluded)
				preferred = name;
		}
	});
	return preferred || first_enabled || first_any;
}

function get_dnsmasq_bin(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_bin) == 'string' && length(options.dnsmasq_bin) > 0)
		return fs.access(options.dnsmasq_bin, 'x') ? options.dnsmasq_bin : null;
	if (fs.access(DEFAULT_DNSMASQ_BIN, 'x'))
		return DEFAULT_DNSMASQ_BIN;
	return null;
}

function run_capture_cmd(argv, timeout_ms) {
	return common.run_cmd_capture(argv, timeout_ms || DNSMASQ_TIMEOUT_MS);
}

function parse_dnsmasq_nftset_support(version_text) {
	if (type(version_text) != 'string' || length(version_text) == 0)
		return false;
	for (let line in split(version_text, '\n')) {
		let idx = index(line, 'Compile time options:');
		if (idx >= 0) {
			let tail = substr(line, idx + 21);
			let padded = ' ' + replace(tail, /[ \t\r]+/g, ' ') + ' ';
			return (index(padded, ' nftset ') >= 0 && index(padded, ' no-nftset ') < 0);
		}
	}
	return false;
}

function probe_dnsmasq_capabilities(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_has_nftset) == 'bool')
		return { available: true, nftset: options.dnsmasq_has_nftset };
	if (type(options.dnsmasq_version_output) == 'string')
		return { available: true, nftset: parse_dnsmasq_nftset_support(options.dnsmasq_version_output) };

	let bin = get_dnsmasq_bin(options);
	if (!bin)
		return { available: false, nftset: false };

	let res = run_capture_cmd([ bin, '--version' ], 3000);
	if (res.rc != 0)
		return { available: false, nftset: false };

	return {
		available: true,
		nftset: parse_dnsmasq_nftset_support(res.output)
	};
}

function resolve_dnsmasq_confdir(cur, sec_name, opts) {
	let options = opts || {};
	if (type(options.acl_conf_dir) == 'string' && length(trim(options.acl_conf_dir)) > 0)
		return trim(options.acl_conf_dir);

	if (cur && sec_name) {
		let uci_cdir = cur.get('dhcp', sec_name, 'confdir');
		if (type(uci_cdir) == 'string' && substr(trim(uci_cdir), 0, 1) == '/') {
			let base = split(trim(uci_cdir), ',')[0];
			if (length(base) > 1)
				return base;
		}
	}

	if (sec_name) {
		let gen_conf = options.var_dnsmasq_conf || ('/var/etc/dnsmasq.conf.' + sec_name);
		let raw_gen = fs.readfile(gen_conf);
		if (type(raw_gen) == 'string') {
			for (let line in split(raw_gen, '\n')) {
				let m = match(trim(line), /^conf-dir=(.+)$/);
				if (m) {
					let base = split(trim(m[1]), ',')[0];
					if (substr(base, 0, 1) == '/' && length(base) > 1)
						return base;
				}
			}
		}
	}

	let init_path = options.dnsmasq_init || DNSMASQ_INIT;
	let raw_init = fs.readfile(init_path);
	if (sec_name && type(raw_init) == 'string' && index(raw_init, '/tmp/dnsmasq${cfg:+.$cfg}.d') >= 0)
		return '/tmp/dnsmasq.' + sec_name + '.d';

	return '/tmp/dnsmasq.d';
}

function add_unique_path(arr, path) {
	if (type(path) == 'string' && length(path) > 0 && index(arr, path) < 0)
		push(arr, path);
}

function cleanup_acl_conf_files(opts) {
	let options = opts || {};
	let removed = false;

	if (type(options.acl_conf_dir) == 'string' && length(trim(options.acl_conf_dir)) > 0) {
		let p = trim(options.acl_conf_dir) + '/' + common.DNSMASQ_ACL_FILENAME;
		if (fs.stat(p)) {
			if (fs.unlink(p))
				removed = true;
		}
		return removed;
	}

	let candidates = [ '/tmp/dnsmasq.d/' + common.DNSMASQ_ACL_FILENAME ];

	let cur = open_dhcp_cursor(options);
	if (cur) {
		cur.foreach('dhcp', 'dnsmasq', (s) => {
			let sname = s?.['.name'];
			if (type(sname) == 'string') {
				let cdir = resolve_dnsmasq_confdir(cur, sname, options);
				if (type(cdir) == 'string' && length(cdir) > 1)
					add_unique_path(candidates, cdir + '/' + common.DNSMASQ_ACL_FILENAME);
			}
		});
		cur.unload('dhcp');
	}

	let gen_confs = fs.glob('/var/etc/dnsmasq.conf.*');
	if (type(gen_confs) == 'array') {
		for (let gc in gen_confs) {
			let raw_gen = fs.readfile(gc);
			if (type(raw_gen) != 'string')
				continue;
			for (let line in split(raw_gen, '\n')) {
				let m = match(trim(line), /^conf-dir=(.+)$/);
				if (m) {
					let base = split(trim(m[1]), ',')[0];
					if (substr(base, 0, 1) == '/' && length(base) > 1)
						add_unique_path(candidates, base + '/' + common.DNSMASQ_ACL_FILENAME);
				}
			}
		}
	}

	let globbed = fs.glob('/tmp/dnsmasq.*.d/' + common.DNSMASQ_ACL_FILENAME);
	if (type(globbed) == 'array') {
		for (let gp in globbed)
			add_unique_path(candidates, gp);
	}

	for (let p in candidates) {
		if (fs.stat(p)) {
			if (fs.unlink(p))
				removed = true;
		}
	}
	return removed;
}

function control_dnsmasq(action, opts) {
	let options = opts || {};
	if (options.skip_reload === true || options.dry_run === true)
		return { ok: true, reloaded: false, action: action };

	let argv = [ options.dnsmasq_init || DNSMASQ_INIT, action ];
	if (type(options.runner) == 'function') {
		let rc = options.runner(argv);
		let code = (type(rc) == 'object') ? (rc.rc ?? 0) : (rc ?? 0);
		return { ok: (code == 0), reloaded: true, action: action, rc: code };
	}

	if (!fs.access(argv[0], 'x'))
		return { ok: true, reloaded: false, action: action };

	let rc = system(argv, DNSMASQ_TIMEOUT_MS);
	return { ok: (rc == 0), reloaded: true, action: action, rc: rc };
}

function validate_dnsmasq_conf_file(conf_path, opts) {
	let options = opts || {};
	if (options.skip_test === true || options.dry_run === true)
		return { ok: true };

	let bin = get_dnsmasq_bin(options);
	if (!bin)
		return { ok: true };

	let res = run_capture_cmd([ bin, '--test', '-C', conf_path ], 3000);
	if (res.rc != 0) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: sprintf('dnsmasq syntax check failed: %s', res.output || sprintf('exit %d', res.rc))
		};
	}
	return { ok: true };
}

function compute_dnsmasq_bin_sig(opts) {
	let bin_path = (type(opts?.dnsmasq_bin) == 'string' && length(opts.dnsmasq_bin) > 0)
		? opts.dnsmasq_bin
		: DEFAULT_DNSMASQ_BIN;
	let st = fs.stat(bin_path);
	if (!st || st.type != 'file' || !fs.access(bin_path, 'x'))
		return null;
	return sprintf('%d:%d:%d', st.mtime, st.size, st.inode ?? 0);
}

function resolve_dnsmasq_cap_path(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_cap_file) == 'string' && length(options.dnsmasq_cap_file) > 0)
		return options.dnsmasq_cap_file;
	if (type(options.state_file) == 'string' && length(options.state_file) > 0)
		return common.run_path(fs.dirname(options.state_file), common.DNSMASQ_CAP_FILE);
	return common.DNSMASQ_CAP_FILE;
}

function persist_dnsmasq_cache(sig, nftset_bool, opts) {
	let options = opts || {};
	let cache_path = resolve_dnsmasq_cap_path(options);
	let cache_parent = fs.dirname(cache_path);
	if (options.write_cache !== true && (!cache_parent || fs.stat(cache_parent)?.type != 'directory'))
		return false;
	let raw_cache = common.read_json(cache_path);
	let want_bool = (nftset_bool === true);
	if (type(raw_cache) == 'object' && exists(raw_cache, 'dnsmasq_sig') && raw_cache.dnsmasq_sig === sig && raw_cache.dnsmasq_nftset === want_bool)
		return true;
	return common.write_json_atomic(cache_path, {
		dnsmasq_sig: sig,
		dnsmasq_nftset: want_bool
	}, 0600);
}

function try_get_cached_dnsmasq_nftset(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_has_nftset) == 'bool')
		return { hit: true, nftset: options.dnsmasq_has_nftset };

	let cur_sig = compute_dnsmasq_bin_sig(options);
	let raw_cache = common.read_json(resolve_dnsmasq_cap_path(options));

	if (cur_sig == null) {
		if (type(raw_cache) == 'object' && (!exists(raw_cache, 'dnsmasq_sig') || raw_cache.dnsmasq_sig !== null || raw_cache.dnsmasq_nftset !== false))
			persist_dnsmasq_cache(null, false, options);
		return { hit: true, nftset: false };
	}

	if (type(raw_cache) != 'object' ||
		!exists(raw_cache, 'dnsmasq_sig') ||
		raw_cache.dnsmasq_sig !== cur_sig ||
		type(raw_cache.dnsmasq_nftset) != 'bool') {
		return { hit: false };
	}

	return { hit: true, nftset: raw_cache.dnsmasq_nftset };
}

function resolve_dnsmasq_nftset(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_has_nftset) == 'bool')
		return options.dnsmasq_has_nftset;
	if (type(options.dnsmasq_version_output) == 'string')
		return (probe_dnsmasq_capabilities(options).nftset === true);

	let cached = try_get_cached_dnsmasq_nftset(options);
	if (cached.hit)
		return cached.nftset;

	let sig = compute_dnsmasq_bin_sig(options);
	let nftset = (sig != null) ? (probe_dnsmasq_capabilities(options).nftset === true) : false;
	persist_dnsmasq_cache(sig, nftset, options);
	return nftset;
}

function resolve_direct_dns_for_acl(uci_cfg, opts) {
	let options = opts || {};
	let kernel_ipv6 = common.has_kernel_ipv6(options);

	if (type(options.direct_dns_server) == 'string' && length(trim(options.direct_dns_server)) > 0) {
		let ov = net.validate_upstream_dns_ip(options.direct_dns_server, null, kernel_ipv6);
		if (ov)
			return ov.ip;
	}

	let wan = net.resolve_wan_upstream_dns(uci_cfg, options);
	return wan?.server || null;
}

function parent_domains(dom) {
	let out = [];
	let pos = index(dom, '.');
	// Require at least 2 labels in parent (e.g. a.b.example.com -> b.example.com, example.com; never TLD "com")
	while (pos >= 0) {
		let rest = substr(dom, pos + 1);
		let next_dot = index(rest, '.');
		if (next_dot < 0)
			break;
		push(out, rest);
		pos += 1 + next_dot;
	}
	return out;
}

function diff_dom_rule_sigs(old_sigs, next_sigs) {
	let out = [];
	if (type(old_sigs) != 'object')
		return out;
	let next_map = (type(next_sigs) == 'object') ? next_sigs : {};
	let seen = {};
	for (let rid in keys(old_sigs)) {
		if (old_sigs[rid] != next_map[rid]) {
			let dn = nft_builder.make_dom_set_names(rid);
			if (!exists(seen, dn.v4)) {
				seen[dn.v4] = true;
				push(out, dn.v4);
			}
			if (!exists(seen, dn.v6)) {
				seen[dn.v6] = true;
				push(out, dn.v6);
			}
		}
	}
	return out;
}

function append_batched_lines(out, prefix, domains, suffix) {
	if (type(domains) != 'array' || length(domains) == 0)
		return;

	let cur_doms = [];
	let cur_len = length(prefix) + length(suffix);

	for (let d in domains) {
		let add_len = length(d) + 1;
		if (length(cur_doms) > 0 && (cur_len + add_len) > MAX_LINE_LEN) {
			push(out, sprintf('%s/%s/%s', prefix, join('/', cur_doms), suffix));
			cur_doms = [ d ];
			cur_len = length(prefix) + length(suffix) + add_len;
		} else {
			push(cur_doms, d);
			cur_len += add_len;
		}
	}

	if (length(cur_doms) > 0)
		push(out, sprintf('%s/%s/%s', prefix, join('/', cur_doms), suffix));
}

function compile_acl_dns(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let d = uci_data?.dns || {};
	let acc_cfg = ac.parse_access_config(uci_data, options);

	let warnings = [];
	if (!acc_cfg.enabled) {
		return {
			ok: true,
			content: '',
			domain_count: 0,
			has_nftset_rules: false,
			uses_direct_dns: false,
			direct_dns: null,
			dom_rule_sigs: {},
			warnings: warnings
		};
	}

	let dns_mode = trim('' + (options.mode ?? d.mode ?? 'none'));
	let source_map = (type(options.source_entries) == 'object') ? options.source_entries : {};

	// Step 1: Extract raw domain rules in top-to-bottom priority order
	let dom_rules = [];
	for (let r in acc_cfg.rules) {
		if (!r.enabled)
			continue;

		let raw_doms = null;
		if (r.match_type == 'domain') {
			let dp = common.parse_domain_list(r.domains);
			raw_doms = dp.ok ? dp.domains : [];
			if (!dp.ok) {
				for (let tok in common.split_tokens(r.domains)) {
					let nd = common.normalize_domain_token(tok);
					if (nd)
						push(raw_doms, nd);
				}
			}
		} else if (r.match_type == 'list') {
			let sref = ac.resolve_list_source_ref(uci_data, r.list_id, source_map);
			if (!sref || sref.format != 'domain')
				continue;
			if (sref.override == null && options.source_entries == null) {
				return {
					ok: false,
					code: common.ERR_INVALID_ARG,
					error: 'source_entries is required when domain list rules are active',
					warnings: []
				};
			}
			raw_doms = (type(sref.override?.domains) == 'array') ? sref.override.domains : [];
		} else {
			continue;
		}

		if (!raw_doms || length(raw_doms) == 0)
			continue;

		// Intra-rule parent pruning: if both example.com and a.example.com exist in the same rule, keep example.com
		let r_set = {};
		let uniq_doms = [];
		for (let dm in raw_doms) {
			if (!exists(r_set, dm)) {
				r_set[dm] = true;
				push(uniq_doms, dm);
			}
		}
		let pruned = [];
		for (let dm in uniq_doms) {
			let redundant = false;
			for (let pdom in parent_domains(dm)) {
				if (exists(r_set, pdom)) {
					redundant = true;
					break;
				}
			}
			if (!redundant)
				push(pruned, dm);
		}

		if (length(pruned) > 0) {
			push(dom_rules, {
				id: r.id,
				policy: r.policy,
				domains: pruned,
				effective_domains: []
			});
		}
	}

	if (length(dom_rules) == 0) {
		return {
			ok: true,
			content: '',
			domain_count: 0,
			has_nftset_rules: false,
			uses_direct_dns: false,
			direct_dns: null,
			dom_rule_sigs: {},
			warnings: warnings
		};
	}

	// Step 2: Top-down suffix shadowing across rules (First-Match Wins)
	let max_domains = options.max_domains ?? common.MAX_ACL_DOMAINS;
	let n_rules = length(dom_rules);
	let claimed = {};
	let parent_owner_idx = {};
	let carved_by_idx = {};
	let has_block_parent = {};
	let has_bypass_parent = {};
	let total_domains = 0;
	let capped = false;
	let want_nftset = false;
	let want_direct_dns = false;

	for (let r_idx = 0; r_idx < n_rules; r_idx++) {
		let r = dom_rules[r_idx];
		let need_check_shadow = (r_idx > 0);
		let need_populate_parents = (r_idx < n_rules - 1);
		for (let dm in r.domains) {
			if (exists(claimed, dm))
				continue;
			let pdoms = (need_check_shadow || need_populate_parents) ? parent_domains(dm) : null;
			if (need_check_shadow) {
				let shadowed = false;
				for (let pdom in pdoms) {
					if (exists(claimed, pdom)) {
						shadowed = true;
						break;
					}
				}
				if (shadowed)
					continue;
			}

			if (total_domains >= max_domains) {
				capped = true;
				break;
			}

			claimed[dm] = true;
			push(r.effective_domains, dm);
			total_domains++;

			if (r_idx > 0 && exists(parent_owner_idx, dm)) {
				for (let sub_item in parent_owner_idx[dm]) {
					if (r.policy != 'block') {
						if (!carved_by_idx[r_idx])
							carved_by_idx[r_idx] = [];
						push(carved_by_idx[r_idx], sub_item.dm);
					}
					if (r.policy == 'block') {
						if (!has_block_parent[sub_item.idx])
							has_block_parent[sub_item.idx] = {};
						has_block_parent[sub_item.idx][sub_item.dm] = true;
					} else if (r.policy == 'bypass') {
						if (!has_bypass_parent[sub_item.idx])
							has_bypass_parent[sub_item.idx] = {};
						has_bypass_parent[sub_item.idx][sub_item.dm] = true;
					}
				}
			}

			if (need_populate_parents) {
				for (let pdom in pdoms) {
					if (!exists(parent_owner_idx, pdom))
						parent_owner_idx[pdom] = [];
					push(parent_owner_idx[pdom], { dm: dm, idx: r_idx });
				}
			}

			if (r.policy != 'block')
				want_nftset = true;
			if (r.policy == 'bypass' && dns_mode == 'dnsmasq_singbox')
				want_direct_dns = true;
		}
		if (capped)
			break;
	}

	// Compute effective scope signature ONLY for active bypass/proxy domain rules
	// (block domain rules never declare dom_<id>_v4/v6 sets in table inet nimbus)
	let dom_rule_sigs = {};
	for (let r_idx = 0; r_idx < n_rules; r_idx++) {
		let r = dom_rules[r_idx];
		if (r.policy == 'block' || length(r.effective_domains) == 0)
			continue;
		let eff_sorted = sort([ ...r.effective_domains ]);
		let carved = carved_by_idx[r_idx] ? sort([ ...carved_by_idx[r_idx] ]) : [];
		let sig_input = dns_mode + '\0' + r.policy + '\0' + join('\n', eff_sorted) + '\0' + join('\n', carved);
		dom_rule_sigs[r.id] = sprintf('%s:%s:%d:%d:%s',
			dns_mode, r.policy, length(eff_sorted), length(carved), common.fast_hash_hex(sig_input, true));
	}

	if (capped) {
		push(warnings, state_store.make_warning(state_store.W_ACL_DOMAIN_LIMIT, state_store.SCOPE_ACL, sprintf(
			'Access control domain count exceeded safety limit (%d); trailing domain entries were truncated to protect router memory',
			max_domains
		)));
	}

	let can_nftset = false;
	if (want_nftset)
		can_nftset = (resolve_dnsmasq_nftset(options) === true);
	if (want_nftset && !can_nftset) {
		push(warnings, state_store.make_warning(state_store.W_ACL_DNSMASQ_NO_NFTSET, state_store.SCOPE_ACL,
			'Installed dnsmasq binary lacks nftset support (no-nftset); domain bypass/proxy access rules are inactive until dnsmasq-full is installed'
		));
	}

	let uses_direct_dns = (want_direct_dns && can_nftset);
	let direct_dns = null;
	if (uses_direct_dns) {
		direct_dns = resolve_direct_dns_for_acl(uci_data, options);
		if (!direct_dns) {
			push(warnings, state_store.make_warning(state_store.W_ACL_NO_DIRECT_DNS, state_store.SCOPE_ACL,
				'dns.mode="dnsmasq_singbox" is active with domain bypass rules, but no valid non-loopback upstream DNS server was found; domain bypass rules may receive Fake-IPs'
			));
		}
	}

	let lines = [
		'# Auto-generated by nimbus access control (tmpfs); do not edit manually'
	];
	let emitted_domains = 0;

	for (let r_idx = 0; r_idx < n_rules; r_idx++) {
		let r = dom_rules[r_idx];
		if (length(r.effective_domains) == 0)
			continue;

		if (r.policy == 'block') {
			append_batched_lines(lines, 'local=', r.effective_domains, '');
			emitted_domains += length(r.effective_domains);
			continue;
		}

		if (!can_nftset) {
			// Even without nftset, preserve First-Match Wins exemptions over lower-priority parent block rules
			let blk_map = has_block_parent[r_idx];
			if (blk_map) {
				let need_block_exempt = [];
				for (let dm in r.effective_domains) {
					if (blk_map[dm])
						push(need_block_exempt, dm);
				}
				if (length(need_block_exempt) > 0) {
					append_batched_lines(lines, 'server=', need_block_exempt, '#');
					emitted_domains += length(need_block_exempt);
				}
			}
			continue;
		}

		let dsets = nft_builder.make_dom_set_names(r.id);
		let nftset_suffix = sprintf('4#inet#nimbus#%s,6#inet#nimbus#%s', dsets.v4, dsets.v6);

		append_batched_lines(lines, 'nftset=', r.effective_domains, nftset_suffix);
		emitted_domains += length(r.effective_domains);

		if (r.policy == 'bypass' && dns_mode == 'dnsmasq_singbox' && direct_dns) {
			append_batched_lines(lines, 'server=', r.effective_domains, direct_dns);
		} else {
			// Check if any subdomain needs server=/sub/# to override a lower-priority parent block/direct rule
			let blk_map = has_block_parent[r_idx];
			let byp_map = (dns_mode == 'dnsmasq_singbox' && direct_dns) ? has_bypass_parent[r_idx] : null;
			if (blk_map || byp_map) {
				let need_default_srv = [];
				for (let dm in r.effective_domains) {
					if (blk_map?.[dm] || byp_map?.[dm])
						push(need_default_srv, dm);
				}
				if (length(need_default_srv) > 0)
					append_batched_lines(lines, 'server=', need_default_srv, '#');
			}
		}
	}

	if (length(lines) <= 1) {
		return {
			ok: true,
			content: '',
			domain_count: 0,
			has_nftset_rules: false,
			dnsmasq_nftset: want_nftset ? can_nftset : null,
			uses_direct_dns: false,
			direct_dns: null,
			dom_rule_sigs: dom_rule_sigs,
			warnings: warnings
		};
	}

	return {
		ok: true,
		content: join('\n', lines) + '\n',
		domain_count: emitted_domains,
		has_nftset_rules: (want_nftset && can_nftset),
		dnsmasq_nftset: want_nftset ? can_nftset : null,
		uses_direct_dns: uses_direct_dns,
		direct_dns: direct_dns,
		dom_rule_sigs: dom_rule_sigs,
		warnings: warnings
	};
}

function stage_acl_conf_if_changed(content, confdir, opts) {
	let options = opts || {};
	let acl_file = options.acl_filename || common.DNSMASQ_ACL_FILENAME;
	let target_path = confdir + '/' + acl_file;
	if (type(content) != 'string' || length(trim(content)) == 0) {
		if (!fs.stat(target_path))
			return { ok: true, changed: false, remove: false, tmp_path: null, path: target_path };
		return { ok: true, changed: true, remove: true, tmp_path: null, path: target_path };
	}

	let old_raw = fs.readfile(target_path);
	if (type(old_raw) == 'string' && old_raw == content)
		return { ok: true, changed: false, remove: false, tmp_path: null, path: target_path };

	if (!common.ensure_dir(confdir, 0755)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to create dnsmasq confdir: %s', confdir)
		};
	}

	let tmp_path = common.next_tmp_path(target_path);
	if (!common.atomic_write(tmp_path, content, 0644)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage dnsmasq ACL config: %s', tmp_path)
		};
	}

	let vres = validate_dnsmasq_conf_file(tmp_path, options);
	if (!vres.ok) {
		fs.unlink(tmp_path);
		return vres;
	}

	return { ok: true, changed: true, remove: false, tmp_path: tmp_path, path: target_path };
}

function discard_staged_acl_conf(stage) {
	if (stage?.tmp_path)
		fs.unlink(stage.tmp_path);
}

function commit_staged_acl_conf(stage) {
	if (!stage || !stage.changed)
		return { ok: true, changed: false, path: stage?.path || null };
	if (stage.remove) {
		fs.unlink(stage.path);
		return { ok: true, changed: true, path: stage.path };
	}
	if (!fs.rename(stage.tmp_path, stage.path)) {
		fs.unlink(stage.tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit dnsmasq ACL config: %s', stage.path)
		};
	}
	return { ok: true, changed: true, path: stage.path };
}

function commit_acl_and_control_dnsmasq(stage, uci_changed, options, warnings, err_extra, label) {
	let wres = commit_staged_acl_conf(stage);
	if (!wres.ok)
		return { ...wres, warnings: warnings };

	let reloaded = false;
	if (wres.changed || uci_changed) {
		let action = wres.changed ? 'restart' : 'reload';
		let rl = control_dnsmasq(action, options);
		if (!rl.ok) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('dnsmasq %s failed%s (exit %d)', action, label || '', rl.rc ?? -1),
				...(err_extra || {}),
				reloaded: false,
				warnings: warnings
			};
		}
		reloaded = rl.reloaded;
	}
	return { ok: true, changed: wres.changed, reloaded: reloaded, path: wres.path };
}

function restore_field(cur, sec_name, field, val) {
	if (val == null)
		cur.delete('dhcp', sec_name, field);
	else
		cur.set('dhcp', sec_name, field, val);
}

function uci_values_equal(a, b) {
	if (a == null && b == null)
		return true;
	if (type(a) != type(b))
		return false;
	if (type(a) == 'array') {
		if (length(a) != length(b))
			return false;
		for (let i = 0; i < length(a); i++) {
			if (('' + a[i]) != ('' + b[i]))
				return false;
		}
		return true;
	}
	return (('' + a) == ('' + b));
}

function set_field_if_changed(cur, sec_name, field, val) {
	let current = cur.get('dhcp', sec_name, field);
	if (uci_values_equal(current, val))
		return false;
	restore_field(cur, sec_name, field, val);
	return true;
}

function restore_uci_from_backup(cur, sec_name, backup_path) {
	if (!fs.stat(backup_path))
		return { ok: true, restored: false };

	let snap = common.read_json(backup_path);
	if (type(snap) != 'object') {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: sprintf('invalid or corrupted DNS backup file: %s', backup_path)
		};
	}

	let target_sec = sec_name;
	if (type(snap._section) == 'string' && length(snap._section) > 0 && cur && cur.get('dhcp', snap._section) == 'dnsmasq')
		target_sec = snap._section;

	if (!cur || !target_sec) {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: 'dhcp.@dnsmasq section not found'
		};
	}

	let dirty = false;
	for (let field in BACKUP_FIELDS) {
		if (exists(snap, field)) {
			if (set_field_if_changed(cur, target_sec, field, snap[field]))
				dirty = true;
		}
	}

	if (dirty && !cur.commit('dhcp')) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: 'failed to commit restored dhcp configuration'
		};
	}

	fs.unlink(backup_path);
	return { ok: true, restored: true };
}

function restore_dns(opts) {
	let options = opts || {};
	let backup_path = options.backup_path || common.DNS_BACKUP_FILE;
	let acl_removed = cleanup_acl_conf_files(options);

	let has_backup = (fs.stat(backup_path) != null);
	if (!has_backup && !acl_removed)
		return { ok: true, restored: false, reloaded: false };

	let uci_restored = false;
	if (has_backup) {
		let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
		let cur = open_dhcp_cursor(options);
		let sec_name = find_dnsmasq_section(cur, uci_cfg, options);
		let ures = restore_uci_from_backup(cur, sec_name, backup_path);
		if (cur)
			cur.unload('dhcp');
		if (!ures.ok)
			return ures;
		uci_restored = ures.restored;
	}

	let action = acl_removed ? 'restart' : 'reload';
	let rl = control_dnsmasq(action, options);
	if (!rl.ok) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('dnsmasq %s failed after restore (exit %d)', action, rl.rc ?? -1),
			restored: (uci_restored || acl_removed),
			reloaded: false
		};
	}

	return {
		ok: true,
		restored: (uci_restored || acl_removed),
		reloaded: rl.reloaded
	};
}

function sync_acl_dns(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);

	let cur = open_dhcp_cursor(options);
	let sec_name = find_dnsmasq_section(cur, uci_data, options);
	let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
	if (cur)
		cur.unload('dhcp');

	let compiled = (type(options.precompiled) == 'object')
		? options.precompiled
		: compile_acl_dns(uci_data, options);
	if (!compiled.ok)
		return compiled;

	let stage = stage_acl_conf_if_changed(compiled.content, confdir, options);
	if (!stage.ok)
		return { ...stage, warnings: compiled.warnings };

	let cres = commit_acl_and_control_dnsmasq(stage, false, options, compiled.warnings, null, ' after ACL update');
	if (!cres.ok)
		return cres;

	return {
		ok: true,
		changed: cres.changed,
		reloaded: cres.reloaded,
		path: cres.path,
		domain_count: compiled.domain_count,
		uses_direct_dns: compiled.uses_direct_dns === true,
		direct_dns: compiled.direct_dns || null,
		dom_rule_sigs: compiled.dom_rule_sigs || {},
		dnsmasq_nftset: compiled.dnsmasq_nftset ?? resolve_dnsmasq_nftset(options),
		warnings: compiled.warnings
	};
}

function validate_dns_params(uci_cfg, opts) {
	let options = opts || {};
	let data = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let d = data?.dns || {};

	let mode = trim('' + (options.mode ?? d.mode ?? 'none'));
	if (mode == '')
		mode = 'none';

	if (mode != 'none' && mode != 'dnsmasq_singbox' && mode != 'dnsmasq_custom') {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('unsupported dns.mode: %s', mode)
		};
	}

	let dns_port = parse_dns_port(
		options.effective_dns_port ?? options.singbox_dns_port ?? d.singbox_dns_port,
		common.DEFAULT_DNS_PORT
	);
	if (dns_port == null) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'invalid singbox_dns_port'
		};
	}

	let custom_servers = to_server_list(options.custom_servers ?? d.custom_servers);
	if (mode == 'dnsmasq_custom' && length(custom_servers) == 0) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'dns.custom_servers must contain at least one server when dns.mode is "dnsmasq_custom"'
		};
	}

	return {
		ok: true,
		mode: mode,
		dns_port: dns_port,
		custom_servers: custom_servers
	};
}

function apply_dns(uci_cfg, opts) {
	let options = opts || {};
	uci_cfg = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let vparams = validate_dns_params(uci_cfg, options);
	if (!vparams.ok)
		return vparams;

	let mode = vparams.mode;
	let dns_port = vparams.dns_port;
	let custom_servers = vparams.custom_servers;

	let cur = open_dhcp_cursor(options);
	let sec_name = find_dnsmasq_section(cur, uci_cfg, options);
	let backup_path = options.backup_path || common.DNS_BACKUP_FILE;

	if (mode == 'none') {
		let compiled = (type(options.precompiled) == 'object' && options.precompiled.ok)
			? options.precompiled
			: compile_acl_dns(uci_cfg, { ...options, mode: 'none' });
		if (!compiled.ok) {
			if (cur)
				cur.unload('dhcp');
			return compiled;
		}

		let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
		let stage = stage_acl_conf_if_changed(compiled.content, confdir, options);
		if (!stage.ok) {
			if (cur)
				cur.unload('dhcp');
			return { ...stage, warnings: compiled.warnings };
		}

		let uci_changed = false;
		if (fs.stat(backup_path)) {
			let ures = restore_uci_from_backup(cur, sec_name, backup_path);
			if (!ures.ok) {
				discard_staged_acl_conf(stage);
				if (cur)
					cur.unload('dhcp');
				return ures;
			}
			uci_changed = ures.restored;
		}
		if (cur)
			cur.unload('dhcp');

		let cres = commit_acl_and_control_dnsmasq(stage, uci_changed, options, compiled.warnings, { mode: 'none' }, '');
		if (!cres.ok)
			return cres;

		return {
			ok: true,
			mode: 'none',
			restored: uci_changed,
			reloaded: cres.reloaded,
			acl_changed: cres.changed,
			domain_count: compiled.domain_count,
			uses_direct_dns: false,
			direct_dns: null,
			dom_rule_sigs: compiled.dom_rule_sigs || {},
			warnings: compiled.warnings
		};
	}

	if (!sec_name) {
		if (cur)
			cur.unload('dhcp');
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: 'dhcp.@dnsmasq section not found'
		};
	}

	let compiled = (type(options.precompiled) == 'object' && options.precompiled.ok)
		? options.precompiled
		: compile_acl_dns(uci_cfg, { ...options, mode: mode });
	if (!compiled.ok) {
		cur.unload('dhcp');
		return compiled;
	}

	let existing_snap = null;
	let has_existing_backup = (fs.stat(backup_path) != null);
	if (has_existing_backup) {
		existing_snap = common.read_json(backup_path);
		if (type(existing_snap) != 'object') {
			cur.unload('dhcp');
			return {
				ok: false,
				code: common.ERR_VALIDATE_FAILED,
				error: sprintf('invalid or corrupted DNS backup file: %s', backup_path)
			};
		}
	}

	let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
	let stage = stage_acl_conf_if_changed(compiled.content, confdir, options);
	if (!stage.ok) {
		cur.unload('dhcp');
		return { ...stage, warnings: compiled.warnings };
	}

	if (has_existing_backup) {
		let snap_dirty = false;
		if (!exists(existing_snap, '_section')) {
			existing_snap._section = sec_name;
			snap_dirty = true;
		}
		for (let field in BACKUP_FIELDS) {
			if (!exists(existing_snap, field)) {
				existing_snap[field] = cur.get('dhcp', sec_name, field);
				snap_dirty = true;
			}
		}
		if (snap_dirty)
			common.write_json_atomic(backup_path, existing_snap, 0600);
	} else {
		let snap = { _section: sec_name };
		for (let field in BACKUP_FIELDS)
			snap[field] = cur.get('dhcp', sec_name, field);

		if (!common.write_json_atomic(backup_path, snap, 0600)) {
			discard_staged_acl_conf(stage);
			cur.unload('dhcp');
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write DNS backup to %s', backup_path)
			};
		}
		existing_snap = snap;
	}

	let disable_rebind = false;
	let uci_changed = false;
	if (mode == 'dnsmasq_singbox') {
		let upstream = sprintf('127.0.0.1#%d', dns_port);
		if (set_field_if_changed(cur, sec_name, 'noresolv', '1'))
			uci_changed = true;
		if (set_field_if_changed(cur, sec_name, 'server', [ upstream ]))
			uci_changed = true;
		if (set_field_if_changed(cur, sec_name, 'cachesize', '0'))
			uci_changed = true;
		if (set_field_if_changed(cur, sec_name, 'dnssec', '0'))
			uci_changed = true;
		disable_rebind = fakeip_needs_rebind_disable(options.fakeip);
		if (disable_rebind) {
			if (set_field_if_changed(cur, sec_name, 'rebind_protection', '0'))
				uci_changed = true;
		} else if (type(existing_snap) == 'object' && exists(existing_snap, 'rebind_protection')) {
			if (set_field_if_changed(cur, sec_name, 'rebind_protection', existing_snap.rebind_protection))
				uci_changed = true;
		}
	} else {
		if (set_field_if_changed(cur, sec_name, 'noresolv', '1'))
			uci_changed = true;
		if (set_field_if_changed(cur, sec_name, 'server', custom_servers))
			uci_changed = true;
		if (type(existing_snap) == 'object') {
			if (set_field_if_changed(cur, sec_name, 'cachesize', existing_snap.cachesize))
				uci_changed = true;
			if (set_field_if_changed(cur, sec_name, 'dnssec', existing_snap.dnssec))
				uci_changed = true;
			if (exists(existing_snap, 'rebind_protection')) {
				if (set_field_if_changed(cur, sec_name, 'rebind_protection', existing_snap.rebind_protection))
					uci_changed = true;
			}
		}
	}

	if (uci_changed && !cur.commit('dhcp')) {
		discard_staged_acl_conf(stage);
		cur.unload('dhcp');
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: 'failed to commit dhcp configuration'
		};
	}
	cur.unload('dhcp');

	let cres = commit_acl_and_control_dnsmasq(stage, uci_changed, options, compiled.warnings, { mode: mode }, '');
	if (!cres.ok)
		return cres;

	return {
		ok: true,
		mode: mode,
		rebind_disabled: disable_rebind,
		reloaded: cres.reloaded,
		uci_changed: uci_changed,
		acl_changed: cres.changed,
		domain_count: compiled.domain_count,
		uses_direct_dns: compiled.uses_direct_dns === true,
		direct_dns: compiled.direct_dns || null,
		dom_rule_sigs: compiled.dom_rule_sigs || {},
		warnings: compiled.warnings
	};
}

export {
	BACKUP_FIELDS,
	parse_dnsmasq_nftset_support,
	probe_dnsmasq_capabilities,
	compute_dnsmasq_bin_sig,
	resolve_dnsmasq_cap_path,
	try_get_cached_dnsmasq_nftset,
	resolve_dnsmasq_nftset,
	resolve_dnsmasq_confdir,
	resolve_direct_dns_for_acl,
	diff_dom_rule_sigs,
	compile_acl_dns,
	sync_acl_dns,
	validate_dns_params,
	apply_dns,
	restore_dns
};
