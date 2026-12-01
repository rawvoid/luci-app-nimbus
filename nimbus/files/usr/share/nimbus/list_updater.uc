'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';

const CRON_TAG = 'nimbus-list-sync';
const CRON_CMD = '/usr/bin/ucode -S -L /usr/share/nimbus -e \'import * as l from "list_updater"; l.update_lists();\'';
const DEFAULT_CRON_EXPR = '30 4 * * *';
const CURL_CONNECT_TIMEOUT = '10';
const CURL_MAX_TIME = '30';

const RE_DIGITS = /^[0-9]+$/;
const RE_SLASH_COMMENT = /^(.*?)([ \t]|^)\/\/.*$/;
const RE_BRACKET_V6 = /^\[([^\]]+)\](:([0-9]+))?$/;
const RE_ENDPOINT_V4 = /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([0-9]+)$/;
const RE_TRAILING_CR = /\r+$/;
const RE_HTML_TAG = /<\s*(!doctype|html|head|body|script)\b/;
const RE_HOSTS_LINE = /^(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.255|::1|::|fe80:[^ \t]*|ff0[02]:[^ \t]*)[ \t]+([^ \t]+)$/;
const RE_ABP_CARET = /^\|\|([A-Za-z0-9._-]+)\^(\$[A-Za-z0-9_,=-]+)?$/;
const RE_ABP_PLAIN = /^\|\|([A-Za-z0-9._-]+)$/;
const RE_INLINE_WS = /[ \t]/;
const RE_HTTP_URL = /^https?:\/\/.+/;

const IGNORED_HOSTS_NAMES = {
	'0.0.0.0': true,
	'127.0.0.1': true,
	'255.255.255.255': true,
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

function strip_line_comment(line) {
	let out = line;

	let hash_idx = index(out, '#');
	if (hash_idx >= 0)
		out = substr(out, 0, hash_idx);

	let semi_idx = index(out, ';');
	if (semi_idx >= 0)
		out = substr(out, 0, semi_idx);

	let m_slash = match(out, RE_SLASH_COMMENT);
	if (m_slash)
		out = m_slash[1];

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

function parse_list_content(content, opts) {
	let options = (type(opts) == 'object') ? opts : {};
	let fmt = lc(trim('' + (options.format || 'ip')));
	if (fmt != 'ip' && fmt != 'domain')
		fmt = 'ip';

	let fam_mode = lc(trim('' + (options.family || 'auto')));
	let strict = (options.strict !== false);

	let v4 = [];
	let v6 = [];
	let domains = [];
	let seen_v4 = {};
	let seen_v6 = {};
	let seen_dom = {};
	let invalid_lines = [];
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
			v4_count: 0,
			v6_count: 0,
			domain_count: 0,
			invalid_lines: [],
			invalid_count: 0,
			cleaned_text: ''
		};
	}

	let lines = split(content, '\n');
	for (let i = 0; i < length(lines); i++) {
		let line_no = i + 1;
		let raw_line = replace(lines[i], RE_TRAILING_CR, '');
		let trimmed_raw = trim(raw_line);
		if (length(trimmed_raw) == 0)
			continue;

		if (match(lc(trimmed_raw), RE_HTML_TAG)) {
			is_html = true;
			push(invalid_lines, {
				line: line_no,
				text: trimmed_raw,
				reason: 'HTML content detected'
			});
			continue;
		}

		let token = strip_line_comment(trimmed_raw);
		if (length(token) == 0)
			continue;

		if (fmt == 'domain') {
			// Skip Adblock metadata headers, comment lines (! ...), and exception rules (@@||...)
			let first_ch = substr(token, 0, 1);
			if (first_ch == '!' || first_ch == '[' || substr(token, 0, 2) == '@@')
				continue;

			// Support both plain domain lines and standard hosts-format lines (0.0.0.0/127.0.0.1/255.255.255.255/fe80::/ff02:: domain)
			let m_hosts = match(token, RE_HOSTS_LINE);
			let cand = m_hosts ? m_hosts[2] : token;
			if (m_hosts && exists(IGNORED_HOSTS_NAMES, lc(cand)))
				continue;

			// Support Adblock ||example.com^ and ||example.com^$important syntax
			let m_abp = match(cand, RE_ABP_CARET);
			if (m_abp) {
				cand = m_abp[1];
			} else {
				let m_abp_plain = match(cand, RE_ABP_PLAIN);
				if (m_abp_plain)
					cand = m_abp_plain[1];
			}

			if (match(cand, RE_INLINE_WS)) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'unexpected whitespace in domain entry'
				});
				continue;
			}

			let norm_dom = common.normalize_domain_token(cand);
			if (!norm_dom) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'invalid domain name'
				});
				continue;
			}

			push_unique(domains, seen_dom, norm_dom);
			continue;
		}

		// format == 'ip'
		if (match(token, RE_INLINE_WS)) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: 'unexpected whitespace in IP/CIDR entry'
			});
			continue;
		}

		let ep = strip_endpoint_port(token);
		if (!ep.ok) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: ep.reason
			});
			continue;
		}

		let clean_tok = ep.value;
		let parts = split(clean_tok, '/');
		if (length(parts) > 2 || length(parts[0]) == 0) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: 'invalid IP/CIDR syntax'
			});
			continue;
		}

		let ip_bytes = iptoarr(parts[0]);
		if (!ip_bytes) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: 'invalid IPv4/IPv6/CIDR entry'
			});
			continue;
		}

		let entry_fam = (length(ip_bytes) == 4) ? 4 : ((length(ip_bytes) == 16) ? 6 : 0);
		if (entry_fam == 0) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: 'unsupported IP family'
			});
			continue;
		}

		let max_p = (entry_fam == 4) ? 32 : 128;
		let prefix = max_p;
		let has_prefix = (length(parts) == 2);
		if (has_prefix) {
			if (!match(parts[1], RE_DIGITS)) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'invalid CIDR prefix length'
				});
				continue;
			}
			prefix = int(parts[1], 10);
			if (common.isnan(prefix) || prefix < 0 || prefix > max_p) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'CIDR prefix out of range'
				});
				continue;
			}
			if (prefix == 0) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'default route /0 is not allowed'
				});
				continue;
			}
		}

		let min_p = (entry_fam == 4) ? common.LIST_MIN_PREFIX_V4 : common.LIST_MIN_PREFIX_V6;
		if (prefix < min_p) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: sprintf('CIDR prefix /%d is too broad (minimum /%d for IPv%d list)', prefix, min_p, entry_fam)
			});
			continue;
		}

		let masked_bytes = has_prefix ? common.mask_cidr_bytes(ip_bytes, prefix) : ip_bytes;
		if (is_reserved_ip(masked_bytes, entry_fam, prefix)) {
			push(invalid_lines, {
				line: line_no,
				text: token,
				reason: 'loopback, private, or reserved IP range is not allowed'
			});
			continue;
		}

		if (fam_mode == 'ipv4' && entry_fam != 4) {
			if (options.ignore_other_family !== true) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'IPv6 entry not allowed in ipv4 list'
				});
			}
			continue;
		}

		if (fam_mode == 'ipv6' && entry_fam != 6) {
			if (options.ignore_other_family !== true) {
				push(invalid_lines, {
					line: line_no,
					text: token,
					reason: 'IPv4 entry not allowed in ipv6 list'
				});
			}
			continue;
		}

		let canon_ip = arrtoip(masked_bytes) || lc(parts[0]);
		let norm_entry = has_prefix ? sprintf('%s/%d', canon_ip, prefix) : canon_ip;
		if (entry_fam == 4)
			push_unique(v4, seen_v4, norm_entry);
		else
			push_unique(v6, seen_v6, norm_entry);
	}

	let capped_invalid = [];
	for (let i = 0; i < length(invalid_lines) && i < 10; i++)
		push(capped_invalid, invalid_lines[i]);

	let cleaned_all = (fmt == 'domain') ? domains : [ ...v4, ...v6 ];
	let cleaned_text = (length(cleaned_all) > 0) ? (join('\n', cleaned_all) + '\n') : '';

	let ok = strict
		? (!is_html && length(invalid_lines) == 0)
		: (!is_html && (length(cleaned_all) > 0 || length(invalid_lines) == 0));

	let err_msg = null;
	if (!ok) {
		if (is_html)
			err_msg = 'HTML content is not a valid rule list';
		else if (length(capped_invalid) > 0)
			err_msg = sprintf('line %d: %s (%s)', capped_invalid[0].line, capped_invalid[0].reason, capped_invalid[0].text);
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
		v4_count: length(v4),
		v6_count: length(v6),
		domain_count: length(domains),
		invalid_lines: capped_invalid,
		all_invalid_lines: invalid_lines,
		invalid_count: length(invalid_lines),
		cleaned_text: cleaned_text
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

	let cache_dir = options.cache_dir || options.lists_dir || common.CACHE_LISTS_DIR;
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

function collect_access_model(uci_cfg, opts) {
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

	// Build rule reference map per list_id
	let refs_by_list = {};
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

		if (mtype == 'list' && length(list_id) > 0) {
			if (!exists(refs_by_list, list_id))
				refs_by_list[list_id] = [];
			push(refs_by_list[list_id], item.id);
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
			}
		}

		push(rules, {
			id: item.id,
			name: sec.name || '',
			enabled: enabled,
			match_type: mtype,
			proto: proto,
			ips: ips_res.ok ? ips_res.ips : common.split_tokens(sec.ips),
			ports: ports_res.ok ? ports_res.ports : common.split_tokens(sec.ports),
			domains: doms_res.ok ? doms_res.domains : common.split_tokens(sec.domains),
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
		if (enabled && (length(mac_str) > 0 || length(ip_str) > 0))
			active_device_count++;

		push(devices, {
			id: item.id,
			name: sec.name || '',
			enabled: enabled,
			mac: mac_str,
			ip: ip_str,
			policy: pol
		});
	}

	let sources = [];
	let source_entries = {};
	let active_source_count = 0;

	for (let item in get_list_sections(uci_data)) {
		let id = item.id;
		let sec = item.section;
		let enabled = (sec.enabled != '0' && sec.enabled !== false);
		let fmt = lc(trim('' + (sec.format || 'ip')));
		if (fmt != 'ip' && fmt != 'domain')
			fmt = 'ip';
		let family = (fmt == 'domain') ? 'auto' : (sec.family || 'auto');
		let path = resolve_source_path(id, sec, options);
		let st = path ? fs.stat(path) : null;
		let exists_file = (st != null && st.type == 'file');

		let parsed_v4 = [];
		let parsed_v6 = [];
		let parsed_doms = [];
		if (exists_file) {
			let raw = fs.readfile(path) || '';
			let parsed = parse_list_content(raw, {
				format: fmt,
				family: family,
				strict: false,
				ignore_other_family: true
			});
			parsed_v4 = parsed.v4;
			parsed_v6 = parsed.v6;
			parsed_doms = parsed.domains;
		}

		source_entries[id] = {
			format: fmt,
			enabled: enabled,
			family: family,
			v4: parsed_v4,
			v6: parsed_v6,
			domains: parsed_doms
		};

		let used_by = refs_by_list[id] || [];
		if (enabled) {
			active_source_count++;
			// Count entries if referenced by at least one enabled rule while access is enabled
			let active_ref = false;
			if (acc_enabled) {
				for (let r in rules) {
					if (r.enabled && r.match_type == 'list' && r.list_id == id) {
						active_ref = true;
						break;
					}
				}
			}
			if (active_ref) {
				for (let e4 in parsed_v4)
					uniq_v4[e4] = true;
				for (let e6 in parsed_v6)
					uniq_v6[e6] = true;
				for (let dm in parsed_doms)
					uniq_dom[dm] = true;
			}
		}

		let src_info = {
			id: id,
			name: sec.name || id,
			type: sec.type || 'url',
			format: fmt,
			enabled: enabled,
			family: family,
			exists: exists_file,
			size_bytes: exists_file ? st.size : 0,
			mtime: exists_file ? st.mtime : null,
			v4_count: length(parsed_v4),
			v6_count: length(parsed_v6),
			domain_count: length(parsed_doms),
			used_by_rules: used_by
		};
		if (src_info.type == 'local') {
			src_info.filename = sec.filename || '';
		} else {
			src_info.url = sec.url || '';
			src_info.via_proxy = (sec.via_proxy == '1' || sec.via_proxy === true);
		}
		push(sources, src_info);
	}

	return {
		access: {
			enabled: acc_enabled,
			default_policy: default_policy,
			lan_device_mode: lan_device_mode,
			auto_update: auto_update,
			update_cron: update_cron
		},
		rules: rules,
		devices: devices,
		sources: sources,
		source_entries: source_entries,
		summary: {
			enabled: acc_enabled,
			default_policy: default_policy,
			lan_device_mode: lan_device_mode,
			rule_count: active_rule_count,
			device_count: active_device_count,
			source_count: active_source_count,
			v4_count: length(keys(uniq_v4)),
			v6_count: length(keys(uniq_v6)),
			domain_count: length(keys(uniq_dom))
		}
	};
}

function get_access_status(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let model = collect_access_model(uci_data, options);
	let st = common.read_state(options.state_file || common.STATE_FILE);
	let nftset_cap = st?.access?.dnsmasq_nftset;
	if (type(nftset_cap) != 'bool')
		nftset_cap = dns.probe_dnsmasq_capabilities(options).nftset;

	return {
		ok: true,
		access: model.access,
		capabilities: {
			dnsmasq_nftset: (nftset_cap === true)
		},
		rules: model.rules,
		devices: model.devices,
		sources: model.sources
	};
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
			// Strip stale ACL/dnsmasq-nftset warnings before appending fresh ones
			if (index(w, 'Installed dnsmasq binary lacks nftset support') >= 0 ||
				index(w, 'Access control domain count exceeded safety limit') >= 0 ||
				index(w, 'domain bypass rules, but no valid non-loopback WAN') >= 0)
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
	let model = collect_access_model(uci_data, options);
	let st = common.read_state(state_path) || {};

	let is_emg_lockdown = (st.state == 'lockdown' && st.emergency_lockdown === true && options.force_reload !== true);
	let service_active = (options.force_reload === true) ||
		((st.state == 'running' || st.state == 'lockdown') && !is_emg_lockdown);

	let hot_reloaded = false;
	let dns_reloaded = false;
	let acl_warnings = [];
	let nftset_cap = st?.access?.dnsmasq_nftset;
	let latest_uses_direct_dns = st?.effective?.acl_uses_direct_dns ?? false;
	let latest_acl_direct_dns = st?.effective?.acl_direct_dns ?? null;

	if (service_active) {
		let g = uci_data?.global || {};
		let ipv4_enable = ((options.ipv4_enable ?? g.ipv4_enable ?? '1') != '0' && options.ipv4_enable !== false);
		let ipv6_enable = ((options.ipv6_enable ?? g.ipv6_enable ?? '1') != '0' && options.ipv6_enable !== false);
		if (!ipv4_enable && !ipv6_enable)
			ipv4_enable = true;

		let used_ip_set_only = false;
		if (options.ip_sets_only === true) {
			if (!model.access.enabled) {
				if (options.nft_dry_run === true || options.nft_check_only === true ||
					nft.table_exists({ nft_bin: options.nft_bin, runner: options.nft_runner })) {
					used_ip_set_only = true;
					hot_reloaded = false;
				}
			} else {
				let sets_map = {};
				for (let r in model.rules) {
					if (!r.enabled || r.match_type != 'list')
						continue;
					let se = model.source_entries[r.list_id];
					if (!se || !se.enabled || se.format != 'ip')
						continue;
					let sn = nft.make_src_set_names(r.list_id);
					if (ipv4_enable)
						sets_map[sn.v4] = se.v4;
					if (ipv6_enable)
						sets_map[sn.v6] = se.v6;
				}

				if (length(keys(sets_map)) > 0) {
					let sres = nft.reload_sets(sets_map, {
						output_path: options.list_sets_path || common.LIST_SETS_NFT_FILE,
						nft_bin: options.nft_bin,
						dry_run: options.nft_dry_run,
						check_only: options.nft_check_only,
						runner: options.nft_runner
					});
					if (sres.ok) {
						used_ip_set_only = true;
						hot_reloaded = true;
					}
				} else if (options.nft_dry_run === true || options.nft_check_only === true ||
					nft.table_exists({ nft_bin: options.nft_bin, runner: options.nft_runner })) {
					used_ip_set_only = true;
					hot_reloaded = false;
				}
			}
		}

		if (!used_ip_set_only) {
			let mode = (st.state == 'lockdown') ? 'lockdown' : 'tproxy_redirect';
			let pre_direct_dns = (mode == 'tproxy_redirect' && uci_data?.dns?.mode == 'singbox')
				? dns.resolve_direct_dns_for_acl(uci_data, options)
				: null;
			let nres = nft.apply_rules({
				uci: uci_data,
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				context: build_runtime_ctx_from_state(st),
				acl_direct_dns: pre_direct_dns,
				exclude_dom_sets: options.exclude_dom_sets,
				source_entries: model.source_entries,
				mode: mode,
				group_file: options.group_file,
				output_path: options.rules_file || common.RULES_NFT_FILE,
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
			fs.unlink(options.list_sets_path || common.LIST_SETS_NFT_FILE);
			hot_reloaded = true;

			if (options.skip_dns !== true) {
				let dres = dns.sync_acl_dns(uci_data, {
					uci_confdir: options.uci_confdir,
					uci_savedir: options.uci_savedir,
					source_entries: model.source_entries,
					acl_conf_dir: options.acl_conf_dir,
					dnsmasq_bin: options.dnsmasq_bin,
					dnsmasq_init: options.dnsmasq_init,
					dnsmasq_has_nftset: options.dnsmasq_has_nftset,
					resolv_auto_path: options.resolv_auto_path,
					ubus_dump: options.ubus_dump,
					wan_dns_servers: options.wan_dns_servers,
					skip_reload: options.skip_dns_reload,
					skip_test: options.skip_dns_test,
					dry_run: options.nft_dry_run,
					runner: options.dns_runner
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
				acl_warnings = dres.warnings || [];
				latest_uses_direct_dns = (dres.uses_direct_dns === true);
				latest_acl_direct_dns = dres.direct_dns || null;
				if (type(dres.dnsmasq_nftset) == 'bool')
					nftset_cap = dres.dnsmasq_nftset;
			}
		}
	}

	if (type(nftset_cap) != 'bool')
		nftset_cap = dns.probe_dnsmasq_capabilities(options).nftset;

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
		if (service_active && !options.ip_sets_only && options.skip_dns !== true)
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

function save_local_list(filename, content, opts) {
	let options = opts || {};
	if (!common.is_valid_list_filename(filename)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid list filename: %s', '' + filename)
		};
	}

	let fmt = lc(trim('' + (options.format || 'ip')));
	if (fmt != 'ip' && fmt != 'domain')
		fmt = 'ip';

	let parsed = parse_list_content(content, {
		format: fmt,
		family: options.family || 'auto',
		strict: (options.strict !== false)
	});
	if (!parsed.ok) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'invalid entries found',
			invalid_lines: parsed.invalid_lines
		};
	}

	let local_dir = options.local_dir || common.LOCAL_LISTS_DIR;
	let target_path = local_dir + '/' + filename;
	if (!common.atomic_write(target_path, content, 0644)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to write local list: %s', target_path)
		};
	}

	let rl = reload_access_control(options.uci, {
		...options,
		ip_sets_only: (fmt == 'ip')
	});
	if (!rl.ok)
		return rl;

	return {
		ok: true,
		filename: filename,
		format: fmt,
		v4_count: parsed.v4_count,
		v6_count: parsed.v6_count,
		domain_count: parsed.domain_count,
		hot_reloaded: rl.hot_reloaded,
		dns_reloaded: rl.dns_reloaded
	};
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

	if (type(section_id) == 'string' && length(trim(section_id)) > 0) {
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
	let list_meta_updates = {};
	let staged_commits = [];
	let results = [];
	let any_ip_changed = false;
	let any_domain_changed = false;
	let all_ok = true;

	for (let item in targets) {
		let id = item.id;
		let sec = item.section;
		let fmt = lc(trim('' + (sec.format || 'ip')));
		if (fmt != 'ip' && fmt != 'domain')
			fmt = 'ip';
		let url = trim('' + (sec.url || ''));

		if (!match(url, RE_HTTP_URL)) {
			all_ok = false;
			let err = 'invalid or empty URL';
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
			continue;
		}

		let target_path = resolve_source_path(id, sec, options);
		let tmp_path = common.next_tmp_path(sprintf('%s/nimbus-list-%s', tmp_dir, id));
		fs.unlink(tmp_path);

		let dl = download_url_to_tmp(url, tmp_path, sec, options, target_path);
		if (dl.ok && fs.stat(tmp_path) == null && target_path && fs.stat(target_path) != null) {
			let cached_raw = fs.readfile(target_path) || '';
			let cached_parsed = parse_list_content(cached_raw, {
				format: fmt,
				family: sec.family || 'auto',
				strict: false,
				ignore_other_family: true
			});
			let cached_hash = common.sha256_file(target_path);
			let st_cached = fs.stat(target_path);
			push(staged_commits, {
				id: id,
				fmt: fmt,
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
			all_ok = false;
			let err = !dl.ok ? sprintf('download failed (rc=%d)', dl.rc ?? -1) : 'downloaded file is empty';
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
			continue;
		}

		// Remote community lists (hosts/Adblock/IP feeds) default to lenient line filtering while rejecting HTML & empty lists
		let parsed = parse_list_content(raw, {
			format: fmt,
			family: sec.family || 'auto',
			strict: (options.strict === true),
			ignore_other_family: (options.ignore_other_family !== false)
		});

		let total_valid = (fmt == 'domain') ? parsed.domain_count : (parsed.v4_count + parsed.v6_count);
		if (!parsed.ok || total_valid == 0) {
			fs.unlink(tmp_path);
			all_ok = false;
			let err = parsed.error || 'downloaded list contains no valid entries';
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
			continue;
		}

		let new_hash = common.sha256_file(tmp_path);
		fs.unlink(tmp_path);

		push(staged_commits, {
			id: id,
			fmt: fmt,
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

	// Re-read UCI under lock to prevent TOCTOU writes to deleted/converted list_sources
	let fresh_uci = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let exclude_dom_sets = [];

	for (let sc in staged_commits) {
		let cur_sec = fresh_uci?.[sc.id];
		if (type(cur_sec) != 'object' || cur_sec['.type'] != 'list_source' || (cur_sec.type || 'url') != 'url')
			continue;

		if (sc.unchanged_304) {
			list_meta_updates[sc.id] = {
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
				all_ok = false;
				let err = sprintf('failed to write cache file: %s', sc.target_path);
				list_meta_updates[sc.id] = {
					_merge: true,
					status: 'failed',
					error: err,
					updated_at: time()
				};
				push(results, {
					id: sc.id,
					format: sc.fmt,
					status: 'failed',
					changed: false,
					v4_count: 0,
					v6_count: 0,
					domain_count: 0,
					error: err
				});
				continue;
			}
			if (sc.fmt == 'domain') {
				any_domain_changed = true;
				for (let rid in find_rules_using_list(fresh_uci, sc.id)) {
					let dn = nft.make_dom_set_names(rid);
					push(exclude_dom_sets, dn.v4);
					push(exclude_dom_sets, dn.v6);
				}
			} else {
				any_ip_changed = true;
			}
		}

		let st_file = fs.stat(sc.target_path);
		let status_str = changed ? 'updated' : 'unchanged';
		list_meta_updates[sc.id] = {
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

	let st = common.read_state(state_path) || {};
	if (!st.state)
		st.state = 'stopped';
	// Drop list_meta entries whose sections no longer exist in fresh_uci
	if (type(st.list_meta) == 'object') {
		for (let mk in keys(st.list_meta)) {
			if (type(fresh_uci?.[mk]) != 'object' || fresh_uci[mk]['.type'] != 'list_source')
				delete st.list_meta[mk];
		}
	}
	st.list_meta = common.merge_meta_updates(st.list_meta, list_meta_updates);
	common.write_state(st, state_path);

	let any_changed = (any_ip_changed || any_domain_changed);
	let hot_reloaded = false;
	let dns_reloaded = false;

	if (any_changed || options.force_reload === true) {
		let rl = reload_access_control(fresh_uci, {
			...options,
			skip_lock: true,
			exclude_dom_sets: exclude_dom_sets,
			ip_sets_only: (!any_domain_changed && options.force_reload !== true)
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
				results: results
			};
		}
		hot_reloaded = rl.hot_reloaded;
		dns_reloaded = rl.dns_reloaded;
	}

	if (lock_fh)
		common.release_lock(lock_fh);

	return {
		ok: all_ok || (length(results) > 0 && type(section_id) != 'string'),
		all_succeeded: all_ok,
		hot_reloaded: hot_reloaded,
		dns_reloaded: dns_reloaded,
		results: results
	};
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
	collect_access_model,
	get_access_status,
	save_local_list,
	reload_access_control,
	update_lists,
	is_valid_cron_expr,
	build_cron_line,
	sync_cron
};
