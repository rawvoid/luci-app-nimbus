'use strict';

import * as fs from 'fs';
import * as uci from 'uci';
import * as common from 'common';
import * as nft from 'nft_manager';
import * as cb from 'config_builder';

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

function cidr_overlaps_table(raw_cidr, family, tbl) {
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
			if (cidr_overlaps_table(c4, 4, DNSMASQ_REBIND_V4))
				return true;
		}
	}
	if (type(fakeip.ipv6) == 'array') {
		for (let c6 in fakeip.ipv6) {
			if (cidr_overlaps_table(c6, 6, DNSMASQ_REBIND_V6))
				return true;
		}
	}
	return false;
}

function normalize_args(arg1, arg2) {
	if (arg2 != null)
		return { uci_cfg: arg1, opts: arg2 };

	if (type(arg1) == 'object') {
		if (exists(arg1, 'dns') || exists(arg1, 'global') || exists(arg1, 'proxy') || exists(arg1, 'access'))
			return { uci_cfg: arg1, opts: {} };
		return { uci_cfg: arg1.uci || null, opts: arg1 };
	}

	return { uci_cfg: null, opts: {} };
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

function find_dnsmasq_section(cur, uci_cfg) {
	if (!cur)
		return null;

	let lan_names = uci_list_values(uci_cfg?.global?.lan_interfaces);
	if (length(lan_names) == 0)
		lan_names = [ 'lan' ];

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
		return (type(options.cmd_runner) == 'function' || fs.access(options.dnsmasq_bin, 'x')) ? options.dnsmasq_bin : null;
	if (fs.access(DEFAULT_DNSMASQ_BIN, 'x'))
		return DEFAULT_DNSMASQ_BIN;
	return null;
}

function run_capture_cmd(argv, timeout_ms, opts) {
	return common.run_cmd_capture(argv, timeout_ms || DNSMASQ_TIMEOUT_MS, opts?.cmd_runner);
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

	let res = run_capture_cmd([ bin, '--version' ], 3000, options);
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

	let res = run_capture_cmd([ bin, '--test', '-C', conf_path ], 3000, options);
	if (res.rc != 0) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: sprintf('dnsmasq syntax check failed: %s', res.output || sprintf('exit %d', res.rc))
		};
	}
	return { ok: true };
}

function is_safe_direct_dns_ip(raw_ip, ipv4_enable, ipv6_enable) {
	if (type(raw_ip) != 'string')
		return null;
	let s = trim(raw_ip);
	if (length(s) == 0 || index(s, '/') >= 0 || index(s, '%') >= 0)
		return null;
	let b = iptoarr(s);
	if (!b)
		return null;
	if (length(b) == 4) {
		if (!ipv4_enable)
			return null;
		if (b[0] == 0 || b[0] == 127 || b[0] >= 224 || (b[0] == 169 && b[1] == 254))
			return null;
		return arrtoip(b);
	}
	if (length(b) == 16) {
		if (!ipv6_enable)
			return null;
		let all_zero = true;
		for (let i = 0; i < 15; i++) {
			if (b[i] != 0) {
				all_zero = false;
				break;
			}
		}
		if (all_zero && (b[15] == 0 || b[15] == 1))
			return null;
		if ((b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || b[0] == 0xff)
			return null;
		return arrtoip(b);
	}
	return null;
}

function resolve_direct_dns_for_acl(uci_cfg, opts) {
	let options = opts || {};
	let g = uci_cfg?.global || {};
	let d = uci_cfg?.dns || {};
	let ipv4_enable = ((options.ipv4_enable ?? g.ipv4_enable ?? '1') != '0' && options.ipv4_enable !== false);
	let ipv6_enable = ((options.ipv6_enable ?? g.ipv6_enable ?? '1') != '0' && options.ipv6_enable !== false);
	if (!ipv4_enable && !ipv6_enable)
		ipv4_enable = true;

	if (type(options.direct_dns_server) == 'string' && length(trim(options.direct_dns_server)) > 0) {
		let ov = is_safe_direct_dns_ip(options.direct_dns_server, ipv4_enable, ipv6_enable);
		if (ov)
			return ov;
	}

	let pol = lc(trim('' + (d.local_dns_policy || 'auto')));
	let raw_fb = exists(d, 'local_fallback_server') ? trim('' + (d.local_fallback_server ?? '')) : '223.5.5.5';
	let fb_ip = is_safe_direct_dns_ip(raw_fb, ipv4_enable, ipv6_enable);

	if (pol != 'fallback') {
		let wan = cb.resolve_wan_upstream_dns(uci_cfg, options);
		if (wan?.server) {
			let wip = is_safe_direct_dns_ip(wan.server, ipv4_enable, ipv6_enable);
			if (wip)
				return wip;
		}
	}

	return fb_ip;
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
			let dn = nft.make_dom_set_names(rid);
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
	let g = uci_data?.global || {};
	let d = uci_data?.dns || {};
	let acc = uci_data?.access || {};

	let warnings = [];
	let acc_enabled = (options.access_enabled != null)
		? (options.access_enabled !== false && options.access_enabled != '0')
		: (acc.enabled != '0' && acc.enabled !== false);
	if (!acc_enabled) {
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

	let ipv4_enable = ((options.ipv4_enable ?? g.ipv4_enable ?? '1') != '0' && options.ipv4_enable !== false);
	let ipv6_enable = ((options.ipv6_enable ?? g.ipv6_enable ?? '1') != '0' && options.ipv6_enable !== false);
	if (!ipv4_enable && !ipv6_enable)
		ipv4_enable = true;

	let dns_mode = trim('' + (options.mode ?? d.mode ?? 'none'));
	let source_map = (type(options.source_entries) == 'object') ? options.source_entries : {};

	let raw_rules = [];
	if (type(options.access_rules) == 'array') {
		for (let i = 0; i < length(options.access_rules); i++) {
			let r = options.access_rules[i];
			if (type(r) == 'object')
				push(raw_rules, { id: r.id || r['.name'] || sprintf('idx_%d', i), section: r });
		}
	} else {
		raw_rules = common.collect_ordered_sections(uci_data, 'access_rule');
	}

	// Step 1: Extract raw domain rules in top-to-bottom priority order
	let dom_rules = [];
	for (let item in raw_rules) {
		let id = item.id;
		let sec = item.section;
		if (sec.enabled == '0' || sec.enabled === false)
			continue;

		let mtype = lc(trim('' + (sec.match_type || '')));
		let pol = lc(trim('' + (sec.policy || 'bypass')));
		if (pol != 'bypass' && pol != 'proxy' && pol != 'block')
			pol = 'bypass';

		let raw_doms = null;
		if (mtype == 'domain') {
			let dp = common.parse_domain_list(sec.domains);
			raw_doms = dp.ok ? dp.domains : [];
			if (!dp.ok) {
				for (let tok in common.split_tokens(sec.domains)) {
					let nd = common.normalize_domain_token(tok);
					if (nd)
						push(raw_doms, nd);
				}
			}
		} else if (mtype == 'list') {
			let list_id = trim('' + (sec.list_id || ''));
			if (length(list_id) == 0)
				continue;
			let uci_src = uci_data?.[list_id];
			let src_ov = source_map[list_id];
			if (!src_ov && (type(uci_src) != 'object' || uci_src['.type'] != 'list_source'))
				continue;
			let src_on = src_ov
				? (src_ov.enabled !== false && src_ov.enabled != '0')
				: (uci_src.enabled != '0' && uci_src.enabled !== false);
			if (!src_on)
				continue;
			let fmt = lc(trim('' + (src_ov?.format ?? uci_src?.format ?? 'ip')));
			if (fmt != 'domain')
				continue;
			if (src_ov == null && options.source_entries == null) {
				return {
					ok: false,
					code: common.ERR_INVALID_ARG,
					error: 'source_entries is required when domain list rules are active',
					warnings: []
				};
			}
			raw_doms = (type(src_ov?.domains) == 'array') ? src_ov.domains : [];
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
				id: id,
				policy: pol,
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
			if (r.policy == 'bypass' && dns_mode == 'singbox')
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
		push(warnings, sprintf(
			'Access control domain count exceeded safety limit (%d); trailing domain entries were truncated to protect router memory',
			max_domains
		));
	}

	let caps = want_nftset ? probe_dnsmasq_capabilities(options) : { available: true, nftset: true };
	let can_nftset = (caps.nftset === true);
	if (want_nftset && !can_nftset) {
		push(warnings,
			'Installed dnsmasq binary lacks nftset support (no-nftset); domain bypass/proxy access rules are inactive until dnsmasq-full is installed'
		);
	}

	let uses_direct_dns = (want_direct_dns && can_nftset);
	let direct_dns = null;
	if (uses_direct_dns) {
		direct_dns = resolve_direct_dns_for_acl(uci_data, options);
		if (!direct_dns) {
			push(warnings,
				'dns.mode="singbox" is active with domain bypass rules, but no valid non-loopback WAN or fallback direct DNS server was found; domain bypass rules may receive Fake-IPs'
			);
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

		let dsets = nft.make_dom_set_names(r.id);
		let set_targets = [];
		if (ipv4_enable)
			push(set_targets, sprintf('4#inet#nimbus#%s', dsets.v4));
		if (ipv6_enable)
			push(set_targets, sprintf('6#inet#nimbus#%s', dsets.v6));
		let nftset_suffix = join(',', set_targets);

		append_batched_lines(lines, 'nftset=', r.effective_domains, nftset_suffix);
		emitted_domains += length(r.effective_domains);

		if (r.policy == 'bypass' && dns_mode == 'singbox' && direct_dns) {
			append_batched_lines(lines, 'server=', r.effective_domains, direct_dns);
		} else {
			// Check if any subdomain needs server=/sub/# to override a lower-priority parent block/direct rule
			let blk_map = has_block_parent[r_idx];
			let byp_map = (dns_mode == 'singbox' && direct_dns) ? has_bypass_parent[r_idx] : null;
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
			has_nftset_rules: want_nftset,
			dnsmasq_nftset: can_nftset,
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
		dnsmasq_nftset: can_nftset,
		uses_direct_dns: uses_direct_dns,
		direct_dns: direct_dns,
		dom_rule_sigs: dom_rule_sigs,
		warnings: warnings
	};
}

function write_acl_conf_if_changed(content, confdir, opts) {
	let options = opts || {};
	let target_path = confdir + '/' + common.DNSMASQ_ACL_FILENAME;

	if (type(content) != 'string' || length(content) == 0) {
		if (fs.stat(target_path)) {
			fs.unlink(target_path);
			return { ok: true, changed: true, path: target_path };
		}
		return { ok: true, changed: false, path: target_path };
	}

	let old_raw = fs.readfile(target_path);
	if (type(old_raw) == 'string' && old_raw == content)
		return { ok: true, changed: false, path: target_path };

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

	if (!fs.rename(tmp_path, target_path)) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit dnsmasq ACL config: %s', target_path)
		};
	}

	return { ok: true, changed: true, path: target_path };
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

	if (!cur || !sec_name) {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: 'dhcp.@dnsmasq[0] section not found'
		};
	}

	let dirty = false;
	for (let field in BACKUP_FIELDS) {
		if (exists(snap, field)) {
			if (set_field_if_changed(cur, sec_name, field, snap[field]))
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
		let sec_name = find_dnsmasq_section(cur, uci_cfg);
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
	let sec_name = find_dnsmasq_section(cur, uci_data);
	let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
	if (cur)
		cur.unload('dhcp');

	let compiled = (type(options.precompiled) == 'object')
		? options.precompiled
		: compile_acl_dns(uci_data, options);
	if (!compiled.ok)
		return compiled;

	let wres = write_acl_conf_if_changed(compiled.content, confdir, options);
	if (!wres.ok)
		return { ...wres, warnings: compiled.warnings };

	let reloaded = false;
	if (wres.changed) {
		let rl = control_dnsmasq('restart', options);
		if (!rl.ok) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('dnsmasq restart failed after ACL update (exit %d)', rl.rc ?? -1),
				warnings: compiled.warnings
			};
		}
		reloaded = rl.reloaded;
	}

	return {
		ok: true,
		changed: wres.changed,
		reloaded: reloaded,
		path: wres.path,
		domain_count: compiled.domain_count,
		uses_direct_dns: compiled.uses_direct_dns === true,
		direct_dns: compiled.direct_dns || null,
		dom_rule_sigs: compiled.dom_rule_sigs || {},
		dnsmasq_nftset: compiled.dnsmasq_nftset ?? probe_dnsmasq_capabilities(options).nftset,
		warnings: compiled.warnings
	};
}

function apply_dns(arg1, arg2) {
	let norm = normalize_args(arg1, arg2);
	let options = norm.opts || {};
	let uci_cfg = norm.uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let d = uci_cfg?.dns || {};

	let mode = trim('' + (options.mode ?? d.mode ?? 'none'));
	if (mode == '')
		mode = 'none';

	if (mode != 'none' && mode != 'singbox' && mode != 'custom') {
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
	if (mode == 'custom' && length(custom_servers) == 0) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'dns.custom_servers must contain at least one server when dns.mode is "custom"'
		};
	}

	let cur = open_dhcp_cursor(options);
	let sec_name = find_dnsmasq_section(cur, uci_cfg);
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

		let uci_changed = false;
		if (fs.stat(backup_path)) {
			let ures = restore_uci_from_backup(cur, sec_name, backup_path);
			if (!ures.ok) {
				if (cur)
					cur.unload('dhcp');
				return ures;
			}
			uci_changed = ures.restored;
		}
		let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
		if (cur)
			cur.unload('dhcp');

		let wres = write_acl_conf_if_changed(compiled.content, confdir, options);
		if (!wres.ok)
			return { ...wres, warnings: compiled.warnings };

		let reloaded = false;
		if (wres.changed) {
			let rl = control_dnsmasq('restart', options);
			if (!rl.ok) {
				return {
					ok: false,
					code: common.ERR_INTERNAL,
					error: sprintf('dnsmasq restart failed (exit %d)', rl.rc ?? -1),
					mode: 'none',
					reloaded: false,
					warnings: compiled.warnings
				};
			}
			reloaded = rl.reloaded;
		} else if (uci_changed) {
			let rl = control_dnsmasq('reload', options);
			if (!rl.ok) {
				return {
					ok: false,
					code: common.ERR_INTERNAL,
					error: sprintf('dnsmasq reload failed (exit %d)', rl.rc ?? -1),
					mode: 'none',
					reloaded: false,
					warnings: compiled.warnings
				};
			}
			reloaded = rl.reloaded;
		}

		return {
			ok: true,
			mode: 'none',
			restored: uci_changed,
			reloaded: reloaded,
			acl_changed: wres.changed,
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
			error: 'dhcp.@dnsmasq[0] section not found'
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
	if (fs.stat(backup_path)) {
		existing_snap = common.read_json(backup_path);
		if (type(existing_snap) == 'object') {
			let snap_dirty = false;
			for (let field in BACKUP_FIELDS) {
				if (!exists(existing_snap, field)) {
					existing_snap[field] = cur.get('dhcp', sec_name, field);
					snap_dirty = true;
				}
			}
			if (snap_dirty)
				common.write_json_atomic(backup_path, existing_snap, 0600);
		}
	} else {
		let snap = {};
		for (let field in BACKUP_FIELDS)
			snap[field] = cur.get('dhcp', sec_name, field);

		if (!common.write_json_atomic(backup_path, snap, 0600)) {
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
	if (mode == 'singbox') {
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

	let confdir = resolve_dnsmasq_confdir(cur, sec_name, options);
	if (uci_changed && !cur.commit('dhcp')) {
		cur.unload('dhcp');
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: 'failed to commit dhcp configuration'
		};
	}
	cur.unload('dhcp');

	let wres = write_acl_conf_if_changed(compiled.content, confdir, options);
	if (!wres.ok)
		return { ...wres, warnings: compiled.warnings };

	let reloaded = false;
	if (wres.changed || uci_changed) {
		let action = wres.changed ? 'restart' : 'reload';
		let rl = control_dnsmasq(action, options);
		if (!rl.ok) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('dnsmasq %s failed (exit %d)', action, rl.rc ?? -1),
				mode: mode,
				reloaded: false,
				warnings: compiled.warnings
			};
		}
		reloaded = rl.reloaded;
	}

	return {
		ok: true,
		mode: mode,
		rebind_disabled: disable_rebind,
		reloaded: reloaded,
		uci_changed: uci_changed,
		acl_changed: wres.changed,
		domain_count: compiled.domain_count,
		uses_direct_dns: compiled.uses_direct_dns === true,
		direct_dns: compiled.direct_dns || null,
		dom_rule_sigs: compiled.dom_rule_sigs || {},
		warnings: compiled.warnings
	};
}

const setup_dns = apply_dns;

export {
	BACKUP_FIELDS,
	parse_dnsmasq_nftset_support,
	probe_dnsmasq_capabilities,
	resolve_dnsmasq_confdir,
	resolve_direct_dns_for_acl,
	diff_dom_rule_sigs,
	compile_acl_dns,
	sync_acl_dns,
	apply_dns,
	setup_dns,
	restore_dns
};
