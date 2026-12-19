'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as net from 'network';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as cb from 'config_builder';

const CRON_TAG = 'nimbus-list-sync';
const CRON_CMD = '/usr/bin/ucode -S -L /usr/share/nimbus -e \'import * as l from "list_updater"; l.update_lists();\'';
const DEFAULT_CRON_EXPR = '30 4 * * *';
const CURL_CONNECT_TIMEOUT = '10';
const CURL_MAX_TIME = '30';
const MAX_UPLOAD_LIST_BYTES = 10 * 1024 * 1024;
const DEFAULT_DNSMASQ_BIN = '/usr/sbin/dnsmasq';

const RE_DIGITS = /^[0-9]+$/;
const RE_BRACKET_V6 = /^\[([^\]]+)\](:([0-9]+))?$/;
const RE_ENDPOINT_V4 = /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]+)$/;
const RE_HTML_TAG = /<\s*(!doctype|html|head|body|script)\b/;
const RE_HOSTS_LINE = /^(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255|::1|::|fe80:[^ \t]*|ff0[02]:[^ \t]*)[ \t]+(.+)$/;
const RE_ABP_CARET = /^\|\|([A-Za-z0-9._-]+)\^(\$(important|third-party|3p|all|doc|document)(,(important|third-party|3p|all|doc|document))*)?$/i;
const RE_ABP_PLAIN = /^\|\|([A-Za-z0-9._-]+)$/;
const RE_INLINE_WS = /[ \t]/;
const RE_WS_SPLIT = /[ \t]+/;
const RE_HTTP_URL = /^https?:\/\/.+/;

const IGNORED_HOSTS_NAMES = {
	'0.0.0.0': true,
	'127.0.0.1': true,
	'255.255.255.255': true,
	'::': true,
	'::1': true,
	'localhost': true,
	'localhost.localdomain': true,
	'local': true,
	'broadcasthost': true,
	'ip6-localhost': true,
	'ip6-loopback': true,
	'ip6-localnet': true,
	'ip6-mcastprefix': true,
	'ip6-allnodes': true,
	'ip6-allrouters': true,
	'ip6-allhosts': true
};

function normalize_list_format(raw) {
	let fmt = lc(trim('' + (raw || 'ip')));
	return (fmt == 'domain') ? 'domain' : 'ip';
}

function normalize_list_family(fmt, raw) {
	if (fmt == 'domain')
		return 'auto';
	let fam = lc(trim('' + (raw || 'auto')));
	return (fam == 'ipv4' || fam == 'ipv6') ? fam : 'auto';
}

function push_unique(arr, seen, val) {
	if (!exists(seen, val)) {
		seen[val] = true;
		push(arr, val);
	}
}

function is_reserved_ip(ip_bytes, family, prefix) {
	let tbl = (family == 4) ? common.SOURCE_RESERVED_V4_TABLE : common.RESERVED_V6_TABLE;
	let plen = (prefix != null) ? prefix : ((family == 4) ? 32 : 128);
	return common.cidr_overlaps_table(ip_bytes, plen, tbl);
}

function is_valid_port_str(s) {
	if (type(s) != 'string' || !match(s, RE_DIGITS))
		return false;
	let p = int(s, 10);
	return (!common.isnan(p) && p >= 1 && p <= 65535);
}

function strip_ws_prefixed_comment(str, marker) {
	let first = index(str, marker);
	if (first < 0)
		return str;
	if (first == 0)
		return '';
	let prev0 = substr(str, first - 1, 1);
	if (prev0 == ' ' || prev0 == '\t')
		return substr(str, 0, first);

	let mlen = length(marker);
	let offset = first + mlen;
	let slen = length(str);
	while (offset < slen) {
		let rel = index(substr(str, offset), marker);
		if (rel < 0)
			return str;
		let pos = offset + rel;
		let prev = substr(str, pos - 1, 1);
		if (prev == ' ' || prev == '\t')
			return substr(str, 0, pos);
		offset = pos + mlen;
	}
	return str;
}

function strip_line_comment(raw) {
	let out = raw;

	let idx_hash = index(out, '#');
	if (idx_hash >= 0)
		out = substr(out, 0, idx_hash);

	out = strip_ws_prefixed_comment(out, ';');
	out = strip_ws_prefixed_comment(out, '//');

	return trim(out);
}

function strip_endpoint_port(token) {
	if (substr(token, 0, 1) == '[') {
		let m6 = match(token, RE_BRACKET_V6);
		if (!m6)
			return { ok: false, reason: 'invalid bracketed IPv6 endpoint' };
		if (m6[3] != null && !is_valid_port_str(m6[3]))
			return { ok: false, reason: 'invalid port number' };
		return { ok: true, value: m6[1], had_port: (m6[3] != null) };
	}

	if (index(token, '/') < 0) {
		let m4 = match(token, RE_ENDPOINT_V4);
		if (m4) {
			if (!is_valid_port_str(m4[2]))
				return { ok: false, reason: 'invalid port number' };
			return { ok: true, value: m4[1], had_port: true };
		}
	}

	return { ok: true, value: token, had_port: false };
}

function clean_domain_line(token, strict) {
	let first_ch = substr(token, 0, 1);
	if (first_ch == '!' || first_ch == '[' || substr(token, 0, 2) == '@@')
		return { status: 'ignore' };

	let m_hosts = match(token, RE_HOSTS_LINE);
	if (m_hosts) {
		let aliases = split(m_hosts[2], RE_WS_SPLIT);
		let out_doms = [];
		let had_non_ignored = false;
		for (let alias in aliases) {
			if (length(alias) == 0)
				continue;
			if (exists(IGNORED_HOSTS_NAMES, lc(alias)))
				continue;
			had_non_ignored = true;
			let nd = common.normalize_domain_token(alias);
			if (!nd) {
				if (strict)
					return { status: 'invalid', reason: 'invalid domain name' };
				continue;
			}
			push(out_doms, nd);
		}
		if (!had_non_ignored)
			return { status: 'ignore' };
		if (length(out_doms) == 0)
			return { status: 'invalid', reason: 'invalid domain name' };
		return { status: 'ok', domains: out_doms };
	}

	let cand = token;
	let m_abp = match(cand, RE_ABP_CARET);
	if (m_abp) {
		cand = m_abp[1];
	} else if (substr(cand, 0, 2) == '||' && index(cand, '^$') > 2 && !match(cand, RE_INLINE_WS)) {
		return { status: 'ignore' };
	} else {
		let m_abp_plain = match(cand, RE_ABP_PLAIN);
		if (m_abp_plain)
			cand = m_abp_plain[1];
	}

	if (match(cand, RE_INLINE_WS))
		return { status: 'invalid', reason: 'unexpected whitespace in domain entry' };

	let norm_dom = common.normalize_domain_token(cand);
	if (!norm_dom)
		return { status: 'invalid', reason: 'invalid domain name' };

	return { status: 'ok', domains: [ norm_dom ] };
}

function classify_ip_token(token, fam_mode, ignore_other_family) {
	if (match(token, RE_INLINE_WS))
		return { status: 'invalid', reason: 'unexpected whitespace in IP/CIDR entry' };

	let ep = strip_endpoint_port(token);
	if (!ep.ok)
		return { status: 'invalid', reason: ep.reason };

	let clean_tok = ep.value;
	let parts = split(clean_tok, '/');
	if (length(parts) > 2 || length(parts[0]) == 0)
		return { status: 'invalid', reason: 'invalid IP/CIDR syntax' };

	let ip_bytes = iptoarr(parts[0]);
	if (!ip_bytes)
		return { status: 'invalid', reason: 'invalid IPv4/IPv6/CIDR entry' };

	let entry_fam = (length(ip_bytes) == 4) ? 4 : ((length(ip_bytes) == 16) ? 6 : 0);
	if (entry_fam == 0)
		return { status: 'invalid', reason: 'unsupported IP family' };

	let max_p = (entry_fam == 4) ? 32 : 128;
	let prefix = max_p;
	let has_prefix = (length(parts) == 2);
	if (has_prefix) {
		if (!match(parts[1], RE_DIGITS))
			return { status: 'invalid', reason: 'invalid CIDR prefix length' };
		prefix = int(parts[1], 10);
		if (common.isnan(prefix) || prefix < 0 || prefix > max_p)
			return { status: 'invalid', reason: 'CIDR prefix out of range' };
		if (prefix == 0)
			return { status: 'invalid', reason: 'default route /0 is not allowed' };
	}

	let min_p = (entry_fam == 4) ? common.LIST_MIN_PREFIX_V4 : common.LIST_MIN_PREFIX_V6;
	if (prefix < min_p) {
		return {
			status: 'invalid',
			reason: sprintf('CIDR prefix /%d is too broad (minimum /%d for IPv%d list)', prefix, min_p, entry_fam)
		};
	}

	let masked_bytes = has_prefix ? common.mask_cidr_bytes(ip_bytes, prefix) : ip_bytes;
	if (is_reserved_ip(masked_bytes, entry_fam, prefix))
		return { status: 'invalid', reason: 'loopback, private, or reserved IP range is not allowed' };

	if (fam_mode == 'ipv4' && entry_fam != 4)
		return ignore_other_family ? { status: 'ignore' } : { status: 'invalid', reason: 'IPv6 entry not allowed in ipv4 list' };

	if (fam_mode == 'ipv6' && entry_fam != 6)
		return ignore_other_family ? { status: 'ignore' } : { status: 'invalid', reason: 'IPv4 entry not allowed in ipv6 list' };

	let canon_ip = arrtoip(masked_bytes) || lc(parts[0]);
	let norm_entry = (has_prefix && prefix < max_p) ? sprintf('%s/%d', canon_ip, prefix) : canon_ip;
	return { status: 'ok', family: entry_fam, value: norm_entry };
}

function parse_list_content(content, opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let fmt = normalize_list_format(options.format);
	let fam_mode = lc(trim('' + (options.family || 'auto')));
	let strict = (options.strict !== false);
	let ignore_other_family = (options.ignore_other_family === true);

	let v4 = [];
	let v6 = [];
	let domains = [];
	let seen_v4 = {};
	let seen_v6 = {};
	let seen_dom = {};
	let invalid_lines = [];
	let invalid_count = 0;
	let ignored_count = 0;
	let is_html = false;

	if (type(content) != 'string') {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'list content must be a string',
			format: fmt,
			is_html: false,
			v4: v4,
			v6: v6,
			domains: domains,
			total_lines: 0,
			valid_count: 0,
			v4_count: 0,
			v6_count: 0,
			domain_count: 0,
			ignored_count: 0,
			invalid_lines: [],
			invalid_count: 0
		};
	}

	let lines = split(content, '\n');
	let total_lines = length(lines);
	if (total_lines > 0 && lines[total_lines - 1] == '')
		total_lines--;

	for (let i = 0; i < total_lines; i++) {
		let line_no = i + 1;
		let trimmed_raw = trim(lines[i]);
		if (length(trimmed_raw) == 0)
			continue;

		if (index(trimmed_raw, '<') >= 0 && match(lc(trimmed_raw), RE_HTML_TAG)) {
			is_html = true;
			invalid_count++;
			if (length(invalid_lines) < 10) {
				push(invalid_lines, {
					line: line_no,
					text: trimmed_raw,
					reason: 'HTML content detected'
				});
			}
			continue;
		}

		let token = strip_line_comment(trimmed_raw);
		if (length(token) == 0) {
			ignored_count++;
			continue;
		}

		if (fmt == 'domain') {
			let dres = clean_domain_line(token, strict);
			if (dres.status == 'ignore') {
				ignored_count++;
			} else if (dres.status == 'invalid') {
				invalid_count++;
				if (length(invalid_lines) < 10) {
					push(invalid_lines, {
						line: line_no,
						text: token,
						reason: dres.reason
					});
				}
			} else {
				for (let dm in dres.domains)
					push_unique(domains, seen_dom, dm);
			}
			continue;
		}

		let ipres = classify_ip_token(token, fam_mode, ignore_other_family);
		if (ipres.status == 'ignore') {
			ignored_count++;
		} else if (ipres.status == 'invalid') {
			invalid_count++;
			if (length(invalid_lines) < 10) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: ipres.reason
				});
			}
		} else if (ipres.family == 4) {
			push_unique(v4, seen_v4, ipres.value);
		} else {
			push_unique(v6, seen_v6, ipres.value);
		}
	}

	let valid_count = (fmt == 'domain') ? length(domains) : (length(v4) + length(v6));
	let ok = strict
		? (!is_html && invalid_count == 0)
		: (!is_html && (valid_count > 0 || invalid_count == 0));

	let err_msg = null;
	if (!ok) {
		if (is_html)
			err_msg = 'HTML content is not a valid rule list';
		else if (length(invalid_lines) > 0)
			err_msg = sprintf('line %d: %s (%s)', invalid_lines[0].line, invalid_lines[0].reason, invalid_lines[0].text);
		else
			err_msg = 'invalid entries found';
	}

	return {
		ok: ok,
		code: ok ? null : common.ERR_VALIDATE_FAILED,
		error: err_msg,
		format: fmt,
		is_html: is_html,
		v4: v4,
		v6: v6,
		domains: domains,
		total_lines: total_lines,
		valid_count: valid_count,
		v4_count: length(v4),
		v6_count: length(v6),
		domain_count: length(domains),
		ignored_count: ignored_count,
		invalid_lines: invalid_lines,
		invalid_count: invalid_count
	};
}

function clean_list_content(content, opts) {
	return parse_list_content(content, { ...(opts || {}), strict: false });
}

function resolve_source_path(sec_id, sec, opts) {
	let options = opts || {};
	let stype = sec?.type || 'url';

	if (stype == 'local') {
		let fname = sec?.filename || '';
		if (!common.is_valid_list_filename(fname))
			return null;
		let local_dir = options.local_dir || common.LOCAL_LISTS_DIR;
		return local_dir + '/' + fname;
	}

	let cache_dir = options.cache_dir || common.CACHE_LISTS_DIR;
	return sprintf('%s/%s.txt', cache_dir, sec_id);
}

function get_list_sections(uci_cfg) {
	return common.collect_ordered_sections(uci_cfg, 'list_source');
}

function find_rules_using_list(uci_cfg, list_id) {
	let refs = [];
	for (let item in common.collect_ordered_sections(uci_cfg, 'access_rule')) {
		if (item.section.match_type == 'list' && trim('' + (item.section.list_id || '')) == list_id) {
			push(refs, {
				id: item.id,
				name: item.section.name || item.id,
				proto: lc(trim('' + (item.section.proto || 'all'))),
				enabled: (item.section.enabled != '0' && item.section.enabled !== false)
			});
		}
	}
	return refs;
}

function resolve_access_cache_path(opts) {
	let options = opts || {};
	return options.access_cache_file ||
		(options.state_file ? common.run_path(fs.dirname(options.state_file), common.ACCESS_CACHE_FILE) : common.ACCESS_CACHE_FILE);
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

function persist_dnsmasq_cache(sig, nftset_bool, opts) {
	let options = opts || {};
	let cache_path = resolve_access_cache_path(options);
	let cache_parent = fs.dirname(cache_path);
	if (options.write_cache !== true && (!cache_parent || fs.stat(cache_parent)?.type != 'directory'))
		return false;
	let raw_cache = common.read_json(cache_path);
	let base = (type(raw_cache) == 'object') ? raw_cache : {};
	let want_bool = (nftset_bool === true);
	if (exists(base, 'dnsmasq_sig') && base.dnsmasq_sig === sig && base.dnsmasq_nftset === want_bool)
		return true;
	return common.write_json_atomic(cache_path, {
		...base,
		dnsmasq_sig: sig,
		dnsmasq_nftset: want_bool
	}, 0600);
}

function try_get_cached_dnsmasq_nftset(opts) {
	let options = opts || {};
	if (type(options.dnsmasq_has_nftset) == 'bool')
		return { hit: true, nftset: options.dnsmasq_has_nftset };

	let cur_sig = compute_dnsmasq_bin_sig(options);
	let raw_cache = common.read_json(resolve_access_cache_path(options));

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
	if (type(options.dnsmasq_version_output) == 'string' || type(options.cmd_runner) == 'function')
		return (dns.probe_dnsmasq_capabilities(options).nftset === true);

	let cached = try_get_cached_dnsmasq_nftset(options);
	if (cached.hit)
		return cached.nftset;

	let sig = compute_dnsmasq_bin_sig(options);
	let nftset = (sig != null) ? (dns.probe_dnsmasq_capabilities(options).nftset === true) : false;
	persist_dnsmasq_cache(sig, nftset, options);
	return nftset;
}

function is_cached_source_hit(ls, cs) {
	if (!ls.exists_file)
		return (cs == null);
	return (type(cs) == 'object' &&
		cs.path === (ls.path || '') &&
		cs.format === ls.fmt &&
		cs.family === ls.family &&
		cs.size_bytes === ls.st.size &&
		cs.mtime === ls.st.mtime &&
		cs.inode === (ls.st.inode ?? null) &&
		type(cs.v4_count) == 'int' &&
		type(cs.v6_count) == 'int' &&
		type(cs.domain_count) == 'int');
}

function build_source_info(ls, refs_by_list, v4_cnt, v6_cnt, dom_cnt) {
	let sec = ls.sec;
	let src_info = {
		id: ls.id,
		name: sec.name || ls.id,
		type: sec.type || 'url',
		format: ls.fmt,
		enabled: ls.enabled,
		family: ls.family,
		exists: ls.exists_file,
		size_bytes: ls.exists_file ? ls.st.size : 0,
		mtime: ls.exists_file ? ls.st.mtime : null,
		v4_count: v4_cnt,
		v6_count: v6_cnt,
		domain_count: dom_cnt,
		used_by_rules: refs_by_list[ls.id] || []
	};
	if (src_info.type == 'local') {
		src_info.filename = sec.filename || '';
	} else {
		src_info.url = sec.url || '';
		src_info.via_proxy = (sec.via_proxy == '1' || sec.via_proxy === true);
	}
	return src_info;
}

function format_access_status_payload(access, rules, devices, sources, nftset_cap) {
	return {
		ok: true,
		access: access,
		capabilities: {
			dnsmasq_nftset: (nftset_cap === true)
		},
		rules: rules,
		devices: devices,
		sources: sources
	};
}

function inspect_access_metadata(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let acc = uci_data?.access || {};

	let acc_enabled = (acc.enabled != '0' && acc.enabled !== false);
	let default_policy = lc(trim('' + (acc.default_policy || 'proxy')));
	if (default_policy != 'proxy' && default_policy != 'bypass' && default_policy != 'block')
		default_policy = 'proxy';
	let lan_device_mode = (lc(trim('' + (acc.lan_device_mode || 'default_proxy'))) == 'default_bypass')
		? 'default_bypass'
		: 'default_proxy';
	let auto_update = (acc.auto_update != '0' && acc.auto_update !== false);
	let update_cron = trim('' + (acc.update_cron || DEFAULT_CRON_EXPR));

	let access_cache_path = resolve_access_cache_path(options);

	let summary_parts = [
		sprintf('acc:%d:%s:%s', acc_enabled ? 1 : 0, default_policy, lan_device_mode)
	];
	let dom_summary_parts = [
		sprintf('acc:%d', acc_enabled ? 1 : 0)
	];

	let refs_by_list = {};
	let active_ref_map = {};
	let ordered_rule_secs = common.collect_ordered_sections(uci_data, 'access_rule');
	let rules = [];
	let active_rule_count = 0;

	let uniq_v4 = {};
	let uniq_v6 = {};
	let uniq_dom = {};

	for (let item in ordered_rule_secs) {
		let sec = item.section;
		let enabled = (sec.enabled != '0' && sec.enabled !== false);
		let mtype = lc(trim('' + (sec.match_type || 'ip')));
		let proto = lc(trim('' + (sec.proto || 'all')));
		let pol = lc(trim('' + (sec.policy || 'bypass')));
		if (pol != 'bypass' && pol != 'proxy' && pol != 'block')
			pol = 'bypass';

		let ips_res = common.parse_ip_cidr_list(sec.ips);
		let ports_res = common.parse_port_list(sec.ports);
		let doms_res = common.parse_domain_list(sec.domains);
		let list_id = trim('' + (sec.list_id || ''));

		let r_ips = ips_res.ok ? ips_res.ips : common.split_tokens(sec.ips);
		let r_ports = ports_res.ok ? ports_res.ports : common.split_tokens(sec.ports);
		let r_doms = doms_res.ok ? doms_res.domains : common.split_tokens(sec.domains);

		if (mtype == 'list' && length(list_id) > 0) {
			if (!exists(refs_by_list, list_id))
				refs_by_list[list_id] = [];
			push(refs_by_list[list_id], item.id);
		}

		if (enabled) {
			push(summary_parts, sprintf('r:%s:%s:%s:%s:%s:%s',
				item.id, mtype, join(',', r_ips), join(',', r_ports), join(',', r_doms), list_id));
			if (mtype == 'domain' || mtype == 'list') {
				push(dom_summary_parts, sprintf('dr:%s:%s:%s:%s',
					item.id, mtype, join(',', r_doms), list_id));
			}
		}

		if (acc_enabled && enabled) {
			active_rule_count++;
			if (mtype == 'ip' || mtype == 'ip_port') {
				for (let e4 in (ips_res.ok ? ips_res.v4 : []))
					uniq_v4[e4] = true;
				for (let e6 in (ips_res.ok ? ips_res.v6 : []))
					uniq_v6[e6] = true;
			} else if (mtype == 'domain') {
				for (let dm in (doms_res.ok ? doms_res.domains : []))
					uniq_dom[dm] = true;
			} else if (mtype == 'list' && length(list_id) > 0) {
				active_ref_map[list_id] = true;
			}
		}

		push(rules, {
			id: item.id,
			name: sec.name || '',
			enabled: enabled,
			match_type: mtype,
			proto: proto,
			ips: r_ips,
			ports: r_ports,
			domains: r_doms,
			list_id: list_id,
			policy: pol
		});
	}

	let devices = [];
	let active_device_count = 0;
	for (let item in common.collect_ordered_sections(uci_data, 'lan_device')) {
		let sec = item.section;
		let enabled = (sec.enabled != '0' && sec.enabled !== false);
		let pol = lc(trim('' + (sec.policy || 'bypass')));
		if (pol != 'bypass' && pol != 'proxy' && pol != 'block')
			pol = 'bypass';
		let mac_str = join(', ', common.split_tokens(sec.mac));
		let ip_str = join(', ', common.split_tokens(sec.ip));
		if (enabled && (length(mac_str) > 0 || length(ip_str) > 0)) {
			active_device_count++;
			push(summary_parts, sprintf('d:%s:%s:%s:%s', item.id, mac_str, ip_str, pol));
		}

		push(devices, {
			id: item.id,
			name: sec.name || '',
			enabled: enabled,
			mac: mac_str,
			ip: ip_str,
			policy: pol
		});
	}

	let stat_sources = [];
	let active_source_count = 0;
	let existing_file_count = 0;
	for (let item in get_list_sections(uci_data)) {
		let id = item.id;
		let sec = item.section;
		let enabled = (sec.enabled != '0' && sec.enabled !== false);
		let fmt = normalize_list_format(sec.format);
		let family = normalize_list_family(fmt, sec.family);
		let path = resolve_source_path(id, sec, options);
		let st = path ? fs.stat(path) : null;
		let exists_file = (st != null && st.type == 'file');
		if (exists_file)
			existing_file_count++;

		if (enabled) {
			active_source_count++;
			let s_line = sprintf('s:%s:%s:%s:%d:%s:%s:%d:%d',
				id, fmt, family, exists_file ? 1 : 0, path || '',
				'' + (st?.inode ?? ''), exists_file ? st.mtime : -1, exists_file ? st.size : 0);
			push(summary_parts, s_line);
			if (fmt == 'domain')
				push(dom_summary_parts, s_line);
		}

		push(stat_sources, {
			id: id,
			sec: sec,
			enabled: enabled,
			fmt: fmt,
			family: family,
			path: path,
			st: st,
			exists_file: exists_file
		});
	}

	let summary_key = sprintf('%d:%s', length(summary_parts), common.fast_hash_hex(join('\n', summary_parts)));
	let dom_summary_key = sprintf('%d:%s', length(dom_summary_parts), common.fast_hash_hex(join('\n', dom_summary_parts)));
	let raw_cache = common.read_json(access_cache_path);
	let cached_sources = (type(raw_cache?.sources) == 'object') ? raw_cache.sources : {};

	return {
		options: options,
		acc_enabled: acc_enabled,
		default_policy: default_policy,
		lan_device_mode: lan_device_mode,
		access: {
			enabled: acc_enabled,
			default_policy: default_policy,
			lan_device_mode: lan_device_mode,
			auto_update: auto_update,
			update_cron: update_cron
		},
		access_cache_path: access_cache_path,
		refs_by_list: refs_by_list,
		active_ref_map: active_ref_map,
		rules: rules,
		devices: devices,
		stat_sources: stat_sources,
		existing_file_count: existing_file_count,
		active_rule_count: active_rule_count,
		active_device_count: active_device_count,
		active_source_count: active_source_count,
		uniq_v4: uniq_v4,
		uniq_v6: uniq_v6,
		uniq_dom: uniq_dom,
		summary_key: summary_key,
		dom_summary_key: dom_summary_key,
		raw_cache: raw_cache,
		cached_sources: cached_sources
	};
}

function try_get_cached_access_summary(uci_cfg, opts) {
	let meta = inspect_access_metadata(uci_cfg, opts);
	let raw_cache = meta.raw_cache;
	if (type(raw_cache) != 'object' ||
		raw_cache.summary_key != meta.summary_key ||
		type(raw_cache.summary) != 'object') {
		return { hit: false };
	}

	for (let ls in meta.stat_sources) {
		if (ls.exists_file && !is_cached_source_hit(ls, meta.cached_sources[ls.id]))
			return { hit: false };
	}

	return {
		hit: true,
		summary: raw_cache.summary
	};
}

function try_get_cached_access_status(uci_cfg, nftset_cap, opts) {
	if (type(nftset_cap) != 'bool')
		return { hit: false };

	let meta = inspect_access_metadata(uci_cfg, opts);
	let sources = [];

	for (let ls in meta.stat_sources) {
		if (!ls.exists_file) {
			push(sources, build_source_info(ls, meta.refs_by_list, 0, 0, 0));
			continue;
		}
		let cs = meta.cached_sources[ls.id];
		if (!is_cached_source_hit(ls, cs))
			return { hit: false };
		push(sources, build_source_info(ls, meta.refs_by_list, cs.v4_count, cs.v6_count, cs.domain_count));
	}

	return {
		hit: true,
		status: format_access_status_payload(meta.access, meta.rules, meta.devices, sources, nftset_cap)
	};
}

function collect_access_model(uci_cfg, opts) {
	let meta = inspect_access_metadata(uci_cfg, opts);
	let options = meta.options;
	let need_entries = (options.need_entries !== false);
	let ip_sets_only = (options.ip_sets_only === true);
	let preparsed_map = (type(options.preparsed_sources) == 'object') ? options.preparsed_sources : null;

	let raw_cache = meta.raw_cache;
	let cached_sources = meta.cached_sources;
	let summary_key = meta.summary_key;
	let dom_summary_key = meta.dom_summary_key;
	let summary_hit = (!need_entries && raw_cache?.summary_key == summary_key && type(raw_cache?.summary) == 'object');
	let dom_summary_hit = (raw_cache?.dom_summary_key == dom_summary_key && type(raw_cache?.summary?.domain_count) == 'int');
	let cache_dirty = (type(raw_cache) != 'object' ||
		raw_cache.summary_key != summary_key ||
		raw_cache.dom_summary_key != dom_summary_key ||
		length(keys(cached_sources)) != meta.existing_file_count);

	let sources = [];
	let source_entries = {};
	let next_cached_sources = {};
	let skipped_active_dom = false;

	for (let ls in meta.stat_sources) {
		let id = ls.id;
		let enabled = ls.enabled;
		let fmt = ls.fmt;
		let family = ls.family;
		let path = ls.path;
		let st = ls.st;
		let exists_file = ls.exists_file;

		let cs = cached_sources[id];
		let src_hit = is_cached_source_hit(ls, cs);
		let is_active_ref = (enabled && meta.acc_enabled && meta.active_ref_map[id] === true);
		let want_entries = need_entries && !(ip_sets_only && fmt == 'domain');
		let need_summary_parse = is_active_ref && !summary_hit && !(ip_sets_only && fmt == 'domain' && dom_summary_hit);
		let must_parse = exists_file && (!src_hit || (is_active_ref && want_entries) || need_summary_parse);

		let v4_cnt = 0;
		let v6_cnt = 0;
		let dom_cnt = 0;

		if (!exists_file) {
			source_entries[id] = {
				format: fmt,
				enabled: enabled,
				family: family,
				v4: [],
				v6: [],
				domains: [],
				trusted: true
			};
			if (!src_hit)
				cache_dirty = true;
		} else if (must_parse) {
			let pre = preparsed_map ? preparsed_map[id] : null;
			let parsed = (type(pre) == 'object' && pre.format == fmt)
				? pre
				: parse_list_content(fs.readfile(path) || '', {
					format: fmt,
					family: family,
					strict: false,
					ignore_other_family: true
				});
			v4_cnt = parsed.v4_count;
			v6_cnt = parsed.v6_count;
			dom_cnt = parsed.domain_count;

			source_entries[id] = {
				format: fmt,
				enabled: enabled,
				family: family,
				v4: want_entries ? parsed.v4 : [],
				v6: want_entries ? parsed.v6 : [],
				domains: want_entries ? parsed.domains : [],
				trusted: want_entries
			};

			if (is_active_ref && !summary_hit) {
				for (let e4 in parsed.v4)
					meta.uniq_v4[e4] = true;
				for (let e6 in parsed.v6)
					meta.uniq_v6[e6] = true;
				for (let dm in parsed.domains)
					meta.uniq_dom[dm] = true;
			}

			next_cached_sources[id] = {
				path: path || '',
				format: fmt,
				family: family,
				size_bytes: st.size,
				mtime: st.mtime,
				inode: st.inode ?? null,
				v4_count: v4_cnt,
				v6_count: v6_cnt,
				domain_count: dom_cnt
			};
			if (!src_hit)
				cache_dirty = true;
		} else {
			v4_cnt = cs.v4_count;
			v6_cnt = cs.v6_count;
			dom_cnt = cs.domain_count;
			if (is_active_ref && fmt == 'domain')
				skipped_active_dom = true;
			source_entries[id] = {
				format: fmt,
				enabled: enabled,
				family: family,
				v4: [],
				v6: [],
				domains: [],
				trusted: false
			};
			next_cached_sources[id] = cs;
		}

		push(sources, build_source_info(ls, meta.refs_by_list, v4_cnt, v6_cnt, dom_cnt));
	}

	let final_dom_count = (skipped_active_dom && dom_summary_hit)
		? raw_cache.summary.domain_count
		: length(keys(meta.uniq_dom));

	let final_summary = summary_hit
		? raw_cache.summary
		: {
			enabled: meta.acc_enabled,
			default_policy: meta.default_policy,
			lan_device_mode: meta.lan_device_mode,
			rule_count: meta.active_rule_count,
			device_count: meta.active_device_count,
			source_count: meta.active_source_count,
			v4_count: length(keys(meta.uniq_v4)),
			v6_count: length(keys(meta.uniq_v6)),
			domain_count: final_dom_count
		};

	let cache_parent = fs.dirname(meta.access_cache_path);
	if (cache_dirty && (options.write_cache === true || (cache_parent && fs.stat(cache_parent)?.type == 'directory'))) {
		let cache_payload = {
			summary_key: summary_key,
			dom_summary_key: dom_summary_key,
			summary: final_summary,
			sources: next_cached_sources
		};
		if (type(raw_cache) == 'object' && exists(raw_cache, 'dnsmasq_sig') && type(raw_cache.dnsmasq_nftset) == 'bool') {
			cache_payload.dnsmasq_sig = raw_cache.dnsmasq_sig;
			cache_payload.dnsmasq_nftset = raw_cache.dnsmasq_nftset;
		}
		common.write_json_atomic(meta.access_cache_path, cache_payload, 0600);
	}

	return {
		access: meta.access,
		rules: meta.rules,
		devices: meta.devices,
		sources: sources,
		source_entries: source_entries,
		summary: final_summary
	};
}

function get_access_status(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let model = collect_access_model(uci_data, { ...options, need_entries: false });
	let nftset_cap = resolve_dnsmasq_nftset(options);

	return format_access_status_payload(model.access, model.rules, model.devices, model.sources, nftset_cap);
}

function download_url_to_tmp(url, tmp_path, sec, opts, cache_path) {
	let options = opts || {};
	if (type(options.fetcher) == 'function')
		return options.fetcher(url, tmp_path, sec, cache_path);

	let argv = [
		options.curl_bin || 'curl',
		'-fsSL',
		'--proto', '=http,https',
		'--proto-redir', '=http,https',
		'--max-filesize', '' + (options.max_filesize || 10485760),
		'--connect-timeout', '' + (options.connect_timeout || CURL_CONNECT_TIMEOUT),
		'--max-time', '' + (options.max_time || CURL_MAX_TIME),
		'-o', tmp_path
	];

	if (cache_path && fs.stat(cache_path) != null) {
		push(argv, '-z');
		push(argv, cache_path);
	}

	if ((sec?.via_proxy == '1' || sec?.via_proxy === true)) {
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

function build_runtime_ctx_from_state(st) {
	let eff = (type(st?.effective) == 'object') ? st.effective : {};
	let ctx = {};
	if (eff.outbound_mark != null)
		ctx.effective_outbound_mark = eff.outbound_mark;
	if (eff.redirect_port != null)
		ctx.effective_redirect_port = eff.redirect_port;
	if (eff.tproxy_port != null)
		ctx.effective_tproxy_port = eff.tproxy_port;
	if (type(eff.fakeip) == 'object')
		ctx.fakeip = eff.fakeip;
	return ctx;
}

function merge_acl_warnings(existing_warnings, new_acl_warnings) {
	let kept = [];
	if (type(existing_warnings) == 'array') {
		for (let w in existing_warnings) {
			if (type(w) != 'string')
				continue;
			// Strip stale ACL/dnsmasq-nftset and Fake-IP ACL interaction warnings before appending fresh ones
			if (index(w, 'Installed dnsmasq binary lacks nftset support') >= 0 ||
				index(w, 'Access control domain count exceeded safety limit') >= 0 ||
				index(w, 'domain bypass rules, but no valid non-loopback ') >= 0 ||
				index(w, 'Fake-IP is enabled alongside kernel port rules') >= 0 ||
				index(w, 'Fake-IP is active with dns.mode="dnsmasq_singbox" and direct-bypass') >= 0)
				continue;
			push(kept, w);
		}
	}
	if (type(new_acl_warnings) == 'array') {
		for (let nw in new_acl_warnings) {
			if (type(nw) == 'string' && index(kept, nw) < 0)
				push(kept, nw);
		}
	}
	return kept;
}

function reload_access_control(uci_cfg, opts) {
	let options = opts || {};
	let state_path = options.state_file || common.STATE_FILE;
	let lock_fh = null;
	if (options.skip_lock !== true) {
		lock_fh = common.acquire_lock(options.lock_timeout_ms ?? 5000, common.resolve_lock_path(options));
		if (!lock_fh) {
			return {
				ok: false,
				code: common.ERR_LOCKED,
				error: 'failed to acquire nimbus lock'
			};
		}
	}

	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let nftset_cap = resolve_dnsmasq_nftset(options);
	let model = collect_access_model(uci_data, options);
	let st = common.read_state(state_path) || {};

	let is_emg_lockdown = ((st.state == 'lockdown' || st.state == 'waiting') && st.emergency_lockdown === true && options.force_reload !== true);
	let is_waiting_guarded = (st.state == 'waiting' && st.fail_open !== true);
	let has_live_table = ((st.state == 'running' || st.state == 'lockdown' || is_waiting_guarded) && !is_emg_lockdown);
	let service_active = (options.force_reload === true) || has_live_table;

	let hot_reloaded = false;
	let dns_reloaded = false;
	let used_ip_set_only = false;
	let new_dom_sigs = null;
	let acl_warnings = [];
	let latest_uses_direct_dns = st?.effective?.acl_uses_direct_dns ?? false;
	let latest_acl_direct_dns = st?.effective?.acl_direct_dns ?? null;

	if (service_active) {
		let mode = (st.state == 'lockdown' || st.state == 'waiting') ? 'lockdown' : 'tproxy_redirect';
		let runtime_ctx = build_runtime_ctx_from_state(st);
		let live_topology = options.topology ?? ((has_live_table && (st.topology == 'side' || st.topology == 'main')) ? st.topology : null);
		let live_proxy_local = options.proxy_local ?? ((has_live_table && type(st?.effective?.proxy_local) == 'bool') ? st.effective.proxy_local : null);

		if (options.ip_sets_only === true) {
			let declared_src = model.access.enabled
				? nft.get_declared_src_sets(uci_data, {
					mode: mode,
					topology: live_topology,
					proxy_local: live_proxy_local,
					context: runtime_ctx,
					source_entries: model.source_entries,
					ubus_dump: options.ubus_dump,
					proc_route_path: options.proc_route_path,
					net_ctx: options.net_ctx
				})
				: {};
			let sets_map = {};
			for (let r in model.rules) {
				if (!r.enabled || r.match_type != 'list')
					continue;
				let se = model.source_entries[r.list_id];
				if (!se || !se.enabled || se.format != 'ip')
					continue;
				let sn = nft.make_src_set_names(r.list_id);
				if (declared_src[sn.v4])
					sets_map[sn.v4] = se.v4;
				if (declared_src[sn.v6])
					sets_map[sn.v6] = se.v6;
			}

			if (length(keys(sets_map)) > 0) {
				let sres = nft.reload_sets(sets_map, {
					output_path: options.list_sets_path || common.LIST_SETS_NFT_FILE,
					nft_bin: options.nft_bin,
					dry_run: options.nft_dry_run,
					check_only: options.nft_check_only,
					runner: options.nft_runner,
					trusted: true
				});
				if (sres.ok) {
					used_ip_set_only = true;
					hot_reloaded = (sres.unchanged !== true);
				}
			} else if (options.nft_dry_run === true || options.nft_check_only === true ||
				nft.table_exists({ nft_bin: options.nft_bin, runner: options.nft_runner })) {
				used_ip_set_only = true;
				hot_reloaded = false;
			}
		}

		if (!used_ip_set_only) {
			if (options.ip_sets_only === true)
				model = collect_access_model(uci_data, { ...options, ip_sets_only: false });
			let acl_net_opts = {
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				ubus_dump: options.ubus_dump,
				proc_route_path: options.proc_route_path,
				skip_ubus: options.skip_ubus,
				skip_network_uci: options.skip_network_uci,
				net_ctx: options.net_ctx
			};
			if (live_topology == 'side' || live_topology == 'main')
				acl_net_opts.topology = live_topology;
			let acl_net_ctx = net.resolve_context(uci_data, acl_net_opts);
			let dns_opts = {
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				net_ctx: acl_net_ctx,
				source_entries: model.source_entries,
				acl_conf_dir: options.acl_conf_dir,
				dnsmasq_bin: options.dnsmasq_bin,
				dnsmasq_init: options.dnsmasq_init,
				dnsmasq_has_nftset: nftset_cap,
				resolv_auto_path: options.resolv_auto_path,
				wan_dns_servers: options.wan_dns_servers,
				skip_reload: options.skip_dns_reload,
				skip_test: options.skip_dns_test,
				dry_run: options.nft_dry_run,
				runner: options.dns_runner
			};
			let pre_compiled = dns.compile_acl_dns(uci_data, dns_opts);
			if (!pre_compiled.ok) {
				if (lock_fh)
					common.release_lock(lock_fh);
				return {
					ok: false,
					code: pre_compiled.code || common.ERR_INTERNAL,
					error: pre_compiled.error || 'failed to compile dnsmasq domain access rules',
					hot_reloaded: false,
					dns_reloaded: false
				};
			}
			new_dom_sigs = pre_compiled.dom_rule_sigs || {};

			let merged_exclude_dom = [];
			if (type(options.exclude_dom_sets) == 'array') {
				for (let s in options.exclude_dom_sets) {
					if (type(s) == 'string' && length(s) > 0 && index(merged_exclude_dom, s) < 0)
						push(merged_exclude_dom, s);
				}
			} else if (type(options.exclude_dom_sets) == 'object') {
				for (let k, v in options.exclude_dom_sets) {
					if (v && index(merged_exclude_dom, k) < 0)
						push(merged_exclude_dom, k);
				}
			}
			for (let ds in dns.diff_dom_rule_sigs(st?.dom_rule_sigs, new_dom_sigs)) {
				if (index(merged_exclude_dom, ds) < 0)
					push(merged_exclude_dom, ds);
			}

			let pre_direct_dns = (mode == 'tproxy_redirect' && uci_data?.dns?.mode == 'dnsmasq_singbox' && pre_compiled.uses_direct_dns === true)
				? (pre_compiled.direct_dns || dns.resolve_direct_dns_for_acl(uci_data, dns_opts))
				: null;
			let nres = nft.apply_rules({
				uci: uci_data,
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				topology: acl_net_ctx.topology,
				net_ctx: acl_net_ctx,
				proxy_local: live_proxy_local,
				context: runtime_ctx,
				acl_direct_dns: pre_direct_dns,
				exclude_dom_sets: merged_exclude_dom,
				source_entries: model.source_entries,
				mode: mode,
				group_file: options.group_file,
				output_path: options.rules_file || common.RULES_NFT_FILE,
				list_sets_path: options.list_sets_path || common.LIST_SETS_NFT_FILE,
				nft_bin: options.nft_bin,
				dry_run: options.nft_dry_run,
				check_only: options.nft_check_only,
				runner: options.nft_runner
			});
			if (!nres.ok) {
				if (lock_fh)
					common.release_lock(lock_fh);
				return {
					ok: false,
					code: nres.code || common.ERR_INTERNAL,
					error: nres.error || 'failed to apply access control nftables rules',
					hot_reloaded: false
				};
			}
			hot_reloaded = (nres.unchanged !== true);

			if (options.skip_dns !== true) {
				let dres = dns.sync_acl_dns(uci_data, {
					...dns_opts,
					precompiled: pre_compiled
				});
				if (!dres.ok) {
					if (lock_fh)
						common.release_lock(lock_fh);
					return {
						ok: false,
						code: dres.code || common.ERR_INTERNAL,
						error: dres.error || 'failed to apply dnsmasq domain access rules',
						hot_reloaded: hot_reloaded,
						dns_reloaded: false
					};
				}
				dns_reloaded = (dres.reloaded === true);
				acl_warnings = [ ...(dres.warnings || []) ];
				latest_uses_direct_dns = (dres.uses_direct_dns === true);
				latest_acl_direct_dns = dres.direct_dns || null;
				if (type(dres.dnsmasq_nftset) == 'bool')
					nftset_cap = dres.dnsmasq_nftset;
			}

			for (let fw in cb.compute_fakeip_acl_warnings(uci_data, st?.effective?.fakeip, {
				dns_mode: st?.effective?.dns_mode || uci_data?.dns?.mode
			})) {
				if (index(acl_warnings, fw) < 0)
					push(acl_warnings, fw);
			}
		}
	}

	if (type(st) == 'object' && (fs.stat(state_path) != null || options.state_file != null)) {
		if (!st.state)
			st.state = 'stopped';
		st.access = {
			...model.summary,
			dnsmasq_nftset: (nftset_cap === true)
		};
		if (type(st.effective) != 'object')
			st.effective = {};
		st.effective.acl_uses_direct_dns = latest_uses_direct_dns;
		st.effective.acl_direct_dns = latest_acl_direct_dns;
		if (new_dom_sigs != null)
			st.dom_rule_sigs = new_dom_sigs;
		if (service_active && !used_ip_set_only && options.skip_dns !== true)
			st.warnings = merge_acl_warnings(st.warnings, acl_warnings);
		common.write_state(st, state_path);
	}

	if (lock_fh)
		common.release_lock(lock_fh);

	return {
		ok: true,
		hot_reloaded: hot_reloaded,
		dns_reloaded: dns_reloaded,
		warnings: acl_warnings,
		access: {
			...model.summary,
			dnsmasq_nftset: (nftset_cap === true)
		}
	};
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

	let fmt = normalize_list_format(options.format);
	let family = normalize_list_family(fmt, options.family);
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

	let parsed = parse_list_content(content, {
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

		let rl = reload_access_control(options.uci, rl_opts);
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
	if (type(section_id) == 'object' && opts == null) {
		options = section_id;
		section_id = options.section_id || null;
	}

	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let sections = get_list_sections(uci_data);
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

	let tmp_dir = options.tmp_dir || getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);

	let state_path = options.state_file || common.STATE_FILE;
	let prev_state = common.read_state(state_path);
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
		let fmt = normalize_list_format(sec.format);
		let family = normalize_list_family(fmt, sec.family);
		let url = trim('' + (sec.url || ''));

		if (!match(url, RE_HTTP_URL)) {
			record_fail(id, fmt, common.ERR_INVALID_ARG, 'invalid or empty URL');
			continue;
		}

		let target_path = resolve_source_path(id, sec, options);
		let prev_url = prev_state?.list_meta?.[id]?.url;
		let cache_for_cond = (prev_url == null || prev_url == url) ? target_path : null;
		let tmp_path = common.next_tmp_path(sprintf('%s/nimbus-list-%s', tmp_dir, id));
		fs.unlink(tmp_path);

		let dl = download_url_to_tmp(url, tmp_path, sec, options, cache_for_cond);
		if (dl.ok && fs.stat(tmp_path) == null && target_path && fs.stat(target_path) != null) {
			let cached_raw = fs.readfile(target_path) || '';
			let cached_parsed = parse_list_content(cached_raw, {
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

		let parsed = parse_list_content(raw, {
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
	let st = common.read_state(state_path) || {};
	if (!st.state)
		st.state = 'stopped';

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
		let cur_fmt = normalize_list_format(cur_sec.format);
		let cur_family = normalize_list_family(cur_fmt, cur_sec.family);
		if (cur_url != sc.url || cur_fmt != sc.fmt || cur_family != sc.family)
			continue;

		let prev_meta = st?.list_meta?.[sc.id];
		let meta_drifted = (prev_meta?.family != sc.family || prev_meta?.format != sc.fmt);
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
	let merged_meta = common.merge_meta_updates(st.list_meta, list_meta_updates);
	for (let mk in keys(merged_meta)) {
		let uci_sec = fresh_uci?.[mk];
		if (type(uci_sec) != 'object' || uci_sec['.type'] != 'list_source' || (uci_sec.type || 'url') != 'url')
			delete merged_meta[mk];
	}
	st.list_meta = merged_meta;
	common.write_state(st, state_path);

	let any_changed = (any_ip_changed || any_domain_changed);
	let hot_reloaded = false;
	let dns_reloaded = false;
	let warnings = [];

	if (any_changed || options.force_reload === true) {
		let rl = reload_access_control(fresh_uci, {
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

const is_valid_cron_expr = common.is_valid_cron_expr;

function build_cron_line(uci_cfg, opts) {
	let options = opts || {};
	if (type(uci_cfg) == 'object' && opts == null &&
		!exists(uci_cfg, 'access') && !exists(uci_cfg, 'global')) {
		options = uci_cfg;
		uci_cfg = options.uci || null;
	}

	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = uci_data?.global || {};
	let acc = uci_data?.access || {};

	let global_enabled = exists(options, 'global_enabled')
		? options.global_enabled
		: (exists(g, 'enabled') ? g.enabled : '1');
	let enabled = (options.enabled ?? acc.enabled ?? '1');
	let auto_update = (options.auto_update ?? acc.auto_update ?? '1');
	let cron_expr = trim('' + (options.update_cron ?? acc.update_cron ?? DEFAULT_CRON_EXPR));

	let is_on = (global_enabled != '0' && global_enabled !== false) &&
		(enabled != '0' && enabled !== false) &&
		(auto_update == '1' || auto_update === true);

	if (is_on && !is_valid_cron_expr(cron_expr)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid 5-field cron expression: %s', cron_expr)
		};
	}

	let tag = options.cron_tag || CRON_TAG;
	let crontab_path = options.crontab_path || options.crontab_file || common.CRONTABS_ROOT;
	let cmd = options.cron_cmd || CRON_CMD;
	let line = is_on ? sprintf('%s %s', cron_expr, cmd) : null;

	return {
		ok: true,
		want: is_on,
		tag: tag,
		line: line,
		crontab_path: crontab_path
	};
}

function sync_cron(uci_cfg, opts) {
	let options = opts || {};
	if (type(uci_cfg) == 'object' && opts == null &&
		!exists(uci_cfg, 'access') && !exists(uci_cfg, 'global')) {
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

export {
	CRON_TAG,
	parse_list_content,
	clean_list_content,
	find_rules_using_list,
	compute_dnsmasq_bin_sig,
	try_get_cached_dnsmasq_nftset,
	resolve_dnsmasq_nftset,
	try_get_cached_access_summary,
	try_get_cached_access_status,
	collect_access_model,
	get_access_status,
	save_local_list,
	reload_access_control,
	update_lists,
	is_valid_cron_expr,
	build_cron_line,
	sync_cron
};
