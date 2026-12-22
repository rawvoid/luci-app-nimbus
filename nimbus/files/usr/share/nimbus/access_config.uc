'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';

const DEFAULT_CRON_EXPR = '30 3 * * *';

const RE_DIGITS = /^[0-9]+$/;
const RE_BRACKET_V6 = /^\[([^\]]+)\](:([0-9]+))?$/;
const RE_ENDPOINT_V4 = /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]+)$/;
const RE_HTML_TAG = /<\s*(!doctype|html|head|body|script)\b/;
const RE_HOSTS_LINE = /^(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255|::1|::|fe80:[^ \t]*|ff0[02]:[^ \t]*)[ \t]+(.+)$/;
const RE_ABP_CARET = /^\|\|([A-Za-z0-9._-]+)\^(\$(important|third-party|3p|all|doc|document)(,(important|third-party|3p|all|doc|document))*)?$/i;
const RE_ABP_PLAIN = /^\|\|([A-Za-z0-9._-]+)$/;
const RE_INLINE_WS = /[ \t]/;
const RE_WS_SPLIT = /[ \t]+/;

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

function is_section_enabled(sec) {
	return (type(sec) == 'object' && sec.enabled != '0' && sec.enabled !== false);
}

function normalize_lan_mode(raw) {
	let m = lc(trim('' + (raw || 'default_proxy')));
	return (m == 'default_bypass') ? 'default_bypass' : 'default_proxy';
}

function normalize_policy(raw, fallback) {
	let p = lc(trim('' + (raw || fallback || 'proxy')));
	if (p == 'bypass' || p == 'proxy' || p == 'block')
		return p;
	return fallback || 'proxy';
}

function normalize_proto(raw) {
	let p = lc(trim('' + (raw || 'all')));
	if (p == 'tcp' || p == 'udp' || p == 'tcp_udp' || p == 'all')
		return p;
	return 'all';
}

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

function get_list_sections(uci_cfg) {
	return common.collect_ordered_sections(uci_cfg, 'list_source');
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

function resolve_access_cache_path(opts) {
	let options = opts || {};
	return options.access_cache_file ||
		(options.state_file ? common.run_path(fs.dirname(options.state_file), common.ACCESS_CACHE_FILE) : common.ACCESS_CACHE_FILE);
}

function parse_access_policy(uci_cfg, opts) {
	let options = opts || {};
	let acc = uci_cfg?.access || {};

	let enabled = (options.access_enabled != null)
		? (options.access_enabled !== false && options.access_enabled != '0')
		: (acc.enabled != '0' && acc.enabled !== false);
	let default_policy = normalize_policy(options.default_policy ?? acc.default_policy, 'proxy');
	let lan_device_mode = normalize_lan_mode(options.lan_device_mode ?? acc.lan_device_mode ?? 'default_proxy');
	let auto_update = (acc.auto_update != '0' && acc.auto_update !== false);
	let update_cron = trim('' + (acc.update_cron || DEFAULT_CRON_EXPR));

	return {
		enabled: enabled,
		default_policy: default_policy,
		lan_device_mode: lan_device_mode,
		auto_update: auto_update,
		update_cron: update_cron
	};
}

function parse_access_config(uci_cfg, opts) {
	let options = opts || {};
	let pol = parse_access_policy(uci_cfg, options);
	let enabled = pol.enabled;

	let raw_rules = [];
	if (type(options.access_rules) == 'array') {
		for (let i = 0; i < length(options.access_rules); i++) {
			let r = options.access_rules[i];
			if (type(r) == 'object')
				push(raw_rules, { id: r.id || r['.name'] || sprintf('idx_%d', i), section: r });
		}
	} else {
		raw_rules = common.collect_ordered_sections(uci_cfg, 'access_rule');
	}

	let rules = [];
	for (let item in raw_rules) {
		let sec = item.section;
		push(rules, {
			id: item.id,
			name: sec.name || '',
			enabled: is_section_enabled(sec),
			match_type: lc(trim('' + (sec.match_type || 'ip'))),
			proto: normalize_proto(sec.proto),
			policy: normalize_policy(sec.policy, 'bypass'),
			list_id: trim('' + (sec.list_id || '')),
			ips: sec.ips,
			ports: sec.ports,
			domains: sec.domains,
			section: sec
		});
	}

	let raw_devices = [];
	if (type(options.lan_devices) == 'array') {
		for (let i = 0; i < length(options.lan_devices); i++) {
			let d = options.lan_devices[i];
			if (type(d) == 'object')
				push(raw_devices, { id: d.id || d['.name'] || sprintf('dev_%d', i), section: d });
		}
	} else {
		raw_devices = common.collect_ordered_sections(uci_cfg, 'lan_device');
	}

	let devices = [];
	for (let item in raw_devices) {
		let sec = item.section;
		push(devices, {
			id: item.id,
			name: sec.name || '',
			enabled: is_section_enabled(sec),
			policy: normalize_policy(sec.policy, 'bypass'),
			mac: sec.mac,
			ip: sec.ip,
			section: sec
		});
	}

	let sources = [];
	let sources_by_id = {};
	for (let item in get_list_sections(uci_cfg)) {
		let sec = item.section;
		let fmt = normalize_list_format(sec.format);
		let family = normalize_list_family(fmt, sec.family);
		let entry = {
			id: item.id,
			name: sec.name || item.id,
			type: sec.type || 'url',
			enabled: is_section_enabled(sec),
			format: fmt,
			family: family,
			filename: sec.filename || '',
			url: sec.url || '',
			via_proxy: (sec.via_proxy == '1' || sec.via_proxy === true),
			section: sec
		};
		push(sources, entry);
		sources_by_id[item.id] = entry;
	}

	return {
		...pol,
		rules: rules,
		devices: devices,
		sources: sources,
		sources_by_id: sources_by_id
	};
}

function resolve_list_source_ref(uci_cfg, list_id, source_map) {
	let id = trim('' + (list_id || ''));
	if (length(id) == 0)
		return null;

	let uci_src = uci_cfg?.[id];
	let src_ov = (type(source_map) == 'object') ? source_map[id] : null;
	if (!src_ov && (type(uci_src) != 'object' || uci_src['.type'] != 'list_source'))
		return null;

	let src_on = src_ov
		? (src_ov.enabled !== false && src_ov.enabled != '0')
		: (uci_src.enabled != '0' && uci_src.enabled !== false);
	if (!src_on)
		return null;

	let fmt = normalize_list_format(src_ov?.format ?? uci_src?.format ?? 'ip');
	let raw_fam = (type(src_ov?.family) == 'string' && length(trim(src_ov.family)) > 0)
		? src_ov.family
		: uci_src?.family;
	let family = normalize_list_family(fmt, raw_fam);

	return {
		id: id,
		enabled: true,
		format: fmt,
		family: family,
		override: src_ov || null,
		uci_section: (type(uci_src) == 'object' && uci_src['.type'] == 'list_source') ? uci_src : null
	};
}

function find_rules_using_list(uci_cfg, list_id) {
	let refs = [];
	for (let item in common.collect_ordered_sections(uci_cfg, 'access_rule')) {
		if (lc(trim('' + (item.section.match_type || ''))) == 'list' && trim('' + (item.section.list_id || '')) == list_id) {
			push(refs, {
				id: item.id,
				name: item.section.name || item.id,
				proto: normalize_proto(item.section.proto),
				enabled: is_section_enabled(item.section)
			});
		}
	}
	return refs;
}

function push_unique_seen(arr, seen, val) {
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
	let fam_mode = normalize_list_family(fmt, options.family);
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
					push_unique_seen(domains, seen_dom, dm);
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
			push_unique_seen(v4, seen_v4, ipres.value);
		} else {
			push_unique_seen(v6, seen_v6, ipres.value);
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

function sanitize_set_token(raw_id) {
	if (raw_id != null && type(raw_id) != 'string' && type(raw_id) != 'int')
		die(sprintf('sanitize_set_token: expected string or int id, got %s', type(raw_id)));
	let str_id = (raw_id != null && raw_id !== '') ? ('' + raw_id) : 'id';
	let clean = replace(str_id, /[^A-Za-z0-9_]/g, '_');
	if (length(clean) == 0)
		clean = 'id';
	if (length(clean) > 40)
		clean = substr(clean, 0, 26) + '_' + substr(common.fast_hash_hex(str_id), 0, 12);
	return clean;
}

function make_src_set_names(list_id) {
	let tok = sanitize_set_token(list_id);
	return {
		v4: 'src_' + tok + '_v4',
		v6: 'src_' + tok + '_v6'
	};
}

function make_dom_set_names(rule_id) {
	let tok = sanitize_set_token(rule_id);
	return {
		v4: 'dom_' + tok + '_v4',
		v6: 'dom_' + tok + '_v6'
	};
}

function compute_fakeip_acl_warnings(uci_cfg, fakeip, opts) {
	let options = opts || {};
	let out = [];
	if (type(fakeip) != 'object')
		return out;

	let d = uci_cfg?.dns || {};
	let acc_cfg = parse_access_config(uci_cfg);

	let fip4 = (type(fakeip.ipv4) == 'array') ? fakeip.ipv4 : [];
	let fip6 = (type(fakeip.ipv6) == 'array') ? fakeip.ipv6 : [];
	let has_active_fakeip = (length(fip4) > 0) || (length(fip6) > 0);
	if (!has_active_fakeip)
		return out;

	let has_port_rule = false;
	if (acc_cfg.enabled) {
		for (let r in acc_cfg.rules) {
			if (!r.enabled)
				continue;
			if (r.match_type == 'port' || r.match_type == 'ip_port') {
				has_port_rule = true;
				break;
			}
		}
	}
	if (acc_cfg.enabled && (has_port_rule || acc_cfg.default_policy != 'proxy')) {
		push(out, state_store.make_warning(state_store.W_ACL_FAKEIP_CONFLICT, state_store.SCOPE_ACL,
			'Fake-IP is enabled alongside kernel port rules or non-proxy default policy: Fake-IP connections always enter sing-box to resolve virtual IPs; kernel port/default rules apply to real-IP traffic'
		));
	}

	let dns_mode = trim('' + (options.dns_mode ?? d.mode ?? 'none'));
	if (dns_mode == 'dnsmasq_singbox') {
		let has_bypass_dev = (acc_cfg.lan_device_mode == 'default_bypass');
		if (!has_bypass_dev) {
			for (let dev in acc_cfg.devices) {
				if (dev.enabled && dev.policy == 'bypass') {
					has_bypass_dev = true;
					break;
				}
			}
		}
		if (has_bypass_dev) {
			push(out, state_store.make_warning(state_store.W_ACL_FAKEIP_BYPASS, state_store.SCOPE_ACL,
				'Fake-IP is active with dns.mode="dnsmasq_singbox" and direct-bypass LAN device policy: bypassed devices querying router DNS will receive non-routable Fake-IPs unless assigned a real upstream DNS or excluded via sing-box dns.rules'
			));
		}
	}

	return out;
}

function clean_list_content(content, opts) {
	return parse_list_content(content, { ...(opts || {}), strict: false });
}

export {
	DEFAULT_CRON_EXPR,
	is_section_enabled,
	normalize_lan_mode,
	normalize_policy,
	normalize_proto,
	normalize_list_format,
	normalize_list_family,
	get_list_sections,
	resolve_source_path,
	resolve_access_cache_path,
	parse_access_policy,
	parse_access_config,
	resolve_list_source_ref,
	find_rules_using_list,
	parse_list_content,
	clean_list_content,
	sanitize_set_token,
	make_src_set_names,
	make_dom_set_names,
	compute_fakeip_acl_warnings
};
