'use strict';

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as common from 'common';

const DEFAULT_NFT_BIN = '/usr/sbin/nft';
const NFT_TIMEOUT_MS = 10000;

let _nft_seq = 0;

function push_unique(arr, val) {
	if (val != null && val !== '' && index(arr, val) < 0)
		push(arr, val);
}

function to_list(val, fallback) {
	if (type(val) == 'array') {
		let out = [];
		let seen = {};
		for (let item in val) {
			if (item == null)
				continue;
			let s = trim('' + item);
			if (length(s) > 0 && !exists(seen, s)) {
				seen[s] = true;
				push(out, s);
			}
		}
		return length(out) > 0 ? out : (fallback || []);
	}

	if (type(val) == 'string' && length(trim(val)) > 0) {
		let out = [];
		let seen = {};
		for (let part in split(trim(val), /[ \t\r\n,;]+/)) {
			if (length(part) > 0 && !exists(seen, part)) {
				seen[part] = true;
				push(out, part);
			}
		}
		return length(out) > 0 ? out : (fallback || []);
	}

	return fallback || [];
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

function to_nonneg_int(v) {
	if (type(v) == 'int')
		return (v >= 0) ? v : 0;
	if (type(v) == 'string' && match(v, /^[0-9]+$/)) {
		let n = int(v, 10);
		return (!common.isnan(n) && n >= 0) ? n : 0;
	}
	return 0;
}

function format_counter_decl(name, ctrs) {
	let entry = (type(ctrs) == 'object') ? ctrs[name] : null;
	let pkts = 0;
	let bytes = 0;
	if (type(entry) == 'array') {
		pkts = to_nonneg_int(entry[0]);
		bytes = to_nonneg_int(entry[1]);
	} else if (type(entry) == 'object') {
		pkts = to_nonneg_int(entry.packets);
		bytes = to_nonneg_int(entry.bytes);
	}
	if (pkts > 0 || bytes > 0)
		return sprintf('\tcounter %s { packets %d bytes %d }', name, pkts, bytes);
	return sprintf('\tcounter %s {}', name);
}

function has_nonzero_counters(ctrs) {
	if (type(ctrs) != 'object')
		return false;
	for (let cname in [ 'tcp_proxied', 'udp_proxied', 'acl_blocked', 'lockdown_dropped' ]) {
		let entry = ctrs[cname];
		if (type(entry) == 'array') {
			if (to_nonneg_int(entry[0]) > 0 || to_nonneg_int(entry[1]) > 0)
				return true;
		} else if (type(entry) == 'object') {
			if (to_nonneg_int(entry.packets) > 0 || to_nonneg_int(entry.bytes) > 0)
				return true;
		}
	}
	return false;
}

function make_src_set_names(list_id) {
	let tok = sanitize_set_token(list_id);
	return {
		v4: 'src_' + tok + '_v4',
		v6: 'src_' + tok + '_v6'
	};
}

function make_rule_set_names(rule_id) {
	let tok = sanitize_set_token(rule_id);
	return {
		v4: 'rule_' + tok + '_v4',
		v6: 'rule_' + tok + '_v6',
		ports: 'rule_' + tok + '_ports'
	};
}

function make_dom_set_names(rule_id) {
	let tok = sanitize_set_token(rule_id);
	return {
		v4: 'dom_' + tok + '_v4',
		v6: 'dom_' + tok + '_v6'
	};
}

function parse_port_num(s) {
	if (type(s) == 'int')
		return (s >= 1 && s <= 65535) ? s : null;
	if (type(s) != 'string' || !match(s, /^[0-9]+$/))
		return null;
	let n = int(s, 10);
	return (!common.isnan(n) && n >= 1 && n <= 65535) ? n : null;
}

function parse_port_elements(val) {
	let out = [];
	let seen = {};
	for (let raw in to_list(val, [])) {
		let norm = common.parse_port_range_token(raw);
		if (norm && !exists(seen, norm)) {
			seen[norm] = true;
			push(out, norm);
		}
	}
	return out;
}

function is_valid_ifname(name) {
	if (type(name) != 'string')
		return false;
	let s = trim(name);
	if (length(s) < 1 || length(s) > 15 || s == '.' || s == '..')
		return false;
	return (match(s, /^[A-Za-z0-9_.+-]+$/) != null);
}

function filter_ifname_list(list) {
	let out = [];
	let seen = {};
	for (let item in to_list(list, [])) {
		if (is_valid_ifname(item)) {
			let s = trim(item);
			if (!exists(seen, s)) {
				seen[s] = true;
				push(out, s);
			}
		}
	}
	return out;
}

function classify_ip_or_cidr(text) {
	let p = common.parse_ip_or_cidr_token(text);
	if (!p)
		return null;
	let max_p = (p.family == 4) ? 32 : 128;
	let val = (p.has_prefix && p.prefix == max_p)
		? sprintf('%s/%d', p.canon_ip || p.normalized, p.prefix)
		: p.normalized;
	return {
		family: p.family,
		prefix: p.prefix,
		max_prefix: max_p,
		bytes: p.bytes,
		value: val
	};
}

function filter_ip_list(list, family) {
	let out = [];
	let seen = {};
	for (let item in to_list(list, [])) {
		let c = classify_ip_or_cidr('' + item);
		if (c && c.family == family && !exists(seen, c.value)) {
			seen[c.value] = true;
			push(out, c.value);
		}
	}
	return out;
}

function filter_source_ip_list(list, family) {
	let out = [];
	let seen = {};
	let min_p = (family == 4) ? common.LIST_MIN_PREFIX_V4 : common.LIST_MIN_PREFIX_V6;
	let reserved_tbl = (family == 4) ? common.SOURCE_RESERVED_V4_TABLE : common.RESERVED_V6_TABLE;
	for (let item in to_list(list, [])) {
		let c = classify_ip_or_cidr('' + item);
		if (!c || c.family != family)
			continue;
		if (c.prefix < min_p)
			continue;
		if (common.cidr_overlaps_table(c.bytes, c.prefix, reserved_tbl))
			continue;
		if (!exists(seen, c.value)) {
			seen[c.value] = true;
			push(out, c.value);
		}
	}
	return out;
}

function filter_mac_list(list) {
	let out = [];
	let seen = {};
	for (let item in to_list(list, [])) {
		if (common.is_valid_mac(item)) {
			let m = lc(trim(item));
			if (!exists(seen, m)) {
				seen[m] = true;
				push(out, m);
			}
		}
	}
	return out;
}

function netmask_to_prefix(mask_str) {
	let b = iptoarr(mask_str);
	if (!b || length(b) != 4)
		return null;

	let bits = 0;
	let seen_zero = false;
	for (let byte in b) {
		for (let bit = 7; bit >= 0; bit--) {
			if ((byte & (1 << bit)) != 0) {
				if (seen_zero)
					return null;
				bits++;
			} else {
				seen_zero = true;
			}
		}
	}
	return bits;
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

function resolve_uci_iface_devices(ifname, net_uci, depth) {
	if ((depth ?? 0) > 3 || type(net_uci) != 'object' || type(ifname) != 'string')
		return [];

	let sec = net_uci[ifname];
	if (type(sec) != 'object')
		return [];

	let out = [];
	let raw_dev = sec.device || sec.ifname;
	for (let tok in to_list(raw_dev, [])) {
		if (substr(tok, 0, 1) == '@') {
			let target = substr(tok, 1);
			if (length(target) > 0 && target != ifname) {
				for (let sub in resolve_uci_iface_devices(target, net_uci, (depth ?? 0) + 1))
					push_unique(out, sub);
			}
		} else if (is_valid_ifname(tok)) {
			push_unique(out, trim(tok));
		}
	}
	return out;
}

function query_network_context_sources(lan_names, wan_names, topology, opts) {
	let options = opts || {};
	let net_uci = common.uci_get_all('network', options.uci_confdir, options.uci_savedir);
	let lan_ifaces = [];
	let lan_v4 = [];
	let lan_v6 = [];
	let wan_v4 = [];
	let wan_v6 = [];

	let dump = options.ubus_dump;
	if (dump == null && options.skip_ubus !== true) {
		try {
			let ub = ubus.connect();
			if (ub) {
				dump = ub.call('network.interface', 'dump');
				ub.disconnect();
			}
		} catch (e) {
			dump = null;
		}
	}

	let ubus_ifaces = {};
	if (type(dump?.interface) == 'array') {
		for (let item in dump.interface) {
			if (type(item) == 'object' && type(item.interface) == 'string')
				ubus_ifaces[item.interface] = item;
		}
	}

	for (let lname in lan_names) {
		let uitem = ubus_ifaces[lname];
		let resolved_dev = false;
		let has_ubus_lan_ips = false;
		if (type(uitem) == 'object') {
			let ldev = uitem.l3_device || uitem.device;
			if (is_valid_ifname(ldev)) {
				push_unique(lan_ifaces, trim(ldev));
				resolved_dev = true;
			}
			if (type(uitem['ipv4-address']) == 'array') {
				for (let a4 in uitem['ipv4-address']) {
					let c = classify_ip_or_cidr(sprintf('%s/%s', '' + a4?.address, '' + (a4?.mask ?? 24)));
					if (c && c.family == 4) {
						push_unique(lan_v4, c.value);
						has_ubus_lan_ips = true;
					}
				}
			}
			for (let k6 in [ 'ipv6-address', 'ipv6-prefix-assignment' ]) {
				if (type(uitem[k6]) != 'array')
					continue;
				for (let a6 in uitem[k6]) {
					let c = classify_ip_or_cidr(sprintf('%s/%s', '' + a6?.address, '' + (a6?.mask ?? 64)));
					if (c && c.family == 6) {
						push_unique(lan_v6, c.value);
						has_ubus_lan_ips = true;
					}
				}
			}
			if (uitem.up === true)
				has_ubus_lan_ips = true;
		}

		let sec = net_uci?.[lname];
		let has_uci_dev = false;
		if (type(sec) == 'object') {
			let raw_dev = sec.device || sec.ifname;
			has_uci_dev = (length(to_list(raw_dev, [])) > 0);
			if (!resolved_dev && has_uci_dev) {
				for (let d in resolve_uci_iface_devices(lname, net_uci, 0)) {
					push_unique(lan_ifaces, d);
					resolved_dev = true;
				}
			}
			if (!has_ubus_lan_ips) {
				for (let ip4 in to_list(sec.ipaddr, [])) {
					if (index(ip4, '/') >= 0) {
						let c = classify_ip_or_cidr(ip4);
						if (c && c.family == 4)
							push_unique(lan_v4, c.value);
					} else {
						let plen = netmask_to_prefix(sec.netmask || '255.255.255.0') ?? 24;
						let c = classify_ip_or_cidr(sprintf('%s/%d', ip4, plen));
						if (c && c.family == 4)
							push_unique(lan_v4, c.value);
					}
				}
				for (let ip6 in to_list(sec.ip6addr, [])) {
					let c = classify_ip_or_cidr(ip6);
					if (c && c.family == 6)
						push_unique(lan_v6, c.value);
				}
			}
		}

		if (!resolved_dev && !has_uci_dev) {
			let fb_dev = (lname == 'lan') ? 'br-lan' : trim('' + lname);
			if (is_valid_ifname(fb_dev))
				push_unique(lan_ifaces, fb_dev);
		}
	}

	if (topology == 'main') {
		for (let wname in wan_names) {
			let uitem = ubus_ifaces[wname];
			let has_ubus_wan = false;
			if (type(uitem) == 'object') {
				if (type(uitem['ipv4-address']) == 'array') {
					for (let a4 in uitem['ipv4-address']) {
						let c = classify_ip_or_cidr('' + a4?.address);
						if (c && c.family == 4) {
							push_unique(wan_v4, c.value);
							has_ubus_wan = true;
						}
					}
				}
				if (type(uitem['ipv6-address']) == 'array') {
					for (let a6 in uitem['ipv6-address']) {
						let c = classify_ip_or_cidr('' + a6?.address);
						if (c && c.family == 6) {
							push_unique(wan_v6, c.value);
							has_ubus_wan = true;
						}
					}
				}
				for (let k6 in [ 'ipv6-prefix', 'ipv6-prefix-assignment' ]) {
					if (type(uitem[k6]) != 'array')
						continue;
					for (let p6 in uitem[k6]) {
						let c = classify_ip_or_cidr(sprintf('%s/%s', '' + p6?.address, '' + (p6?.mask ?? 64)));
						if (c && c.family == 6) {
							push_unique(wan_v6, c.value);
							has_ubus_wan = true;
						}
					}
				}
				if (uitem.up === true)
					has_ubus_wan = true;
			}

			if (has_ubus_wan)
				continue;

			let sec = net_uci?.[wname];
			if (type(sec) != 'object')
				continue;
			for (let ip4 in to_list(sec.ipaddr, [])) {
				let raw4 = (index(ip4, '/') >= 0) ? split(ip4, '/')[0] : ip4;
				let c = classify_ip_or_cidr(raw4);
				if (c && c.family == 4)
					push_unique(wan_v4, c.value);
			}
			for (let ip6 in to_list(sec.ip6addr, [])) {
				let raw6 = (index(ip6, '/') >= 0) ? split(ip6, '/')[0] : ip6;
				let c = classify_ip_or_cidr(raw6);
				if (c && c.family == 6)
					push_unique(wan_v6, c.value);
			}
			for (let p6 in to_list(sec.ip6prefix, [])) {
				let c = classify_ip_or_cidr(p6);
				if (c && c.family == 6)
					push_unique(wan_v6, c.value);
			}
		}
	}

	if (length(lan_ifaces) == 0)
		push(lan_ifaces, 'br-lan');

	return {
		lan_ifaces: lan_ifaces,
		lan_v4: lan_v4,
		lan_v6: lan_v6,
		wan_v4: wan_v4,
		wan_v6: wan_v6
	};
}

function resolve_network_context(uci_cfg, opts) {
	let options = opts || {};
	let g = uci_cfg?.global || {};
	let topology = (options.topology || g.topology || 'main') == 'side' ? 'side' : 'main';
	let lan_names = to_list(options.lan_interfaces ?? g.lan_interfaces, [ 'lan' ]);
	let wan_names = (topology == 'main')
		? to_list(options.wan_interfaces ?? g.wan_interfaces, [ 'wan', 'wan6' ])
		: [];

	let base = query_network_context_sources(lan_names, wan_names, topology, options);

	let lan_ifaces = (options.lan_ifaces != null) ? filter_ifname_list(options.lan_ifaces) : base.lan_ifaces;
	if (length(lan_ifaces) == 0)
		lan_ifaces = [ 'br-lan' ];

	let lan_v4 = (options.lan_v4 != null) ? filter_ip_list(options.lan_v4, 4) : base.lan_v4;
	let lan_v6 = (options.lan_v6 != null) ? filter_ip_list(options.lan_v6, 6) : base.lan_v6;
	let wan_v4 = (topology == 'main')
		? ((options.wan_v4 != null) ? filter_ip_list(options.wan_v4, 4) : base.wan_v4)
		: [];
	let wan_v6 = (topology == 'main')
		? ((options.wan_v6 != null) ? filter_ip_list(options.wan_v6, 6) : base.wan_v6)
		: [];

	return {
		topology: topology,
		lan_ifaces: lan_ifaces,
		lan_v4: lan_v4,
		lan_v6: lan_v6,
		wan_v4: wan_v4,
		wan_v6: wan_v6
	};
}

function parse_device_rules(uci_cfg, opts) {
	let options = opts || {};
	let raw_entries = [];

	if (type(options.lan_devices) == 'array') {
		raw_entries = options.lan_devices;
	} else {
		for (let item in common.collect_ordered_sections(uci_cfg, 'lan_device'))
			push(raw_entries, item.section);
	}

	let rules = [];
	for (let dev in raw_entries) {
		if (type(dev) != 'object' || dev.enabled == '0' || dev.enabled === false)
			continue;

		let pol = normalize_policy(dev.policy, 'bypass');
		let macs = filter_mac_list(dev.mac);
		let v4 = filter_ip_list(dev.ip, 4);
		let v6 = filter_ip_list(dev.ip, 6);
		if (length(macs) == 0 && length(v4) == 0 && length(v6) == 0)
			continue;

		push(rules, {
			policy: pol,
			macs: macs,
			v4: v4,
			v6: v6
		});
	}

	return rules;
}

function parse_access_rules(uci_cfg, opts) {
	let options = opts || {};
	let acc = uci_cfg?.access || {};
	let acc_enabled = (options.access_enabled != null)
		? (options.access_enabled !== false && options.access_enabled != '0')
		: (acc.enabled != '0' && acc.enabled !== false);

	if (!acc_enabled)
		return [];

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

	let source_map = (type(options.source_entries) == 'object') ? options.source_entries : {};
	let compiled = [];

	for (let item in raw_rules) {
		let id = item.id;
		let sec = item.section;
		if (sec.enabled == '0' || sec.enabled === false)
			continue;

		let mtype = lc(trim('' + (sec.match_type || '')));
		let pol = normalize_policy(sec.policy, 'bypass');
		let proto = normalize_proto(sec.proto);

		if (mtype == 'ip') {
			let v4 = filter_ip_list(sec.ips, 4);
			let v6 = filter_ip_list(sec.ips, 6);
			if (length(v4) == 0 && length(v6) == 0)
				continue;
			let sn = make_rule_set_names(id);
			push(compiled, {
				id: id,
				match_type: 'ip',
				proto: proto,
				policy: pol,
				v4: v4,
				v6: v6,
				set_v4: sn.v4,
				set_v6: sn.v6
			});
		} else if (mtype == 'port') {
			let ports = parse_port_elements(sec.ports);
			if (length(ports) == 0)
				continue;
			let p_proto = (proto == 'all') ? 'tcp_udp' : proto;
			let sn = make_rule_set_names(id);
			push(compiled, {
				id: id,
				match_type: 'port',
				proto: p_proto,
				policy: pol,
				ports: ports,
				set_ports: sn.ports
			});
		} else if (mtype == 'ip_port') {
			let v4 = filter_ip_list(sec.ips, 4);
			let v6 = filter_ip_list(sec.ips, 6);
			let ports = parse_port_elements(sec.ports);
			if ((length(v4) == 0 && length(v6) == 0) || length(ports) == 0)
				continue;
			let p_proto = (proto == 'all') ? 'tcp_udp' : proto;
			let sn = make_rule_set_names(id);
			push(compiled, {
				id: id,
				match_type: 'ip_port',
				proto: p_proto,
				policy: pol,
				v4: v4,
				v6: v6,
				ports: ports,
				set_v4: sn.v4,
				set_v6: sn.v6,
				set_ports: sn.ports
			});
		} else if (mtype == 'domain') {
			let d_parsed = common.parse_domain_list(sec.domains);
			let doms = d_parsed.ok ? d_parsed.domains : [];
			if (length(doms) == 0) {
				for (let tok in to_list(sec.domains, [])) {
					let nd = common.normalize_domain_token(tok);
					if (nd)
						push_unique(doms, nd);
				}
			}
			if (length(doms) == 0)
				continue;
			// Domain block is enforced at dnsmasq DNS layer (local=/.../) to avoid shared-CDN IP collateral damage
			if (pol == 'block')
				continue;
			let dn = make_dom_set_names(id);
			push(compiled, {
				id: id,
				match_type: 'domain',
				proto: 'all',
				policy: pol,
				set_v4: dn.v4,
				set_v6: dn.v6
			});
		} else if (mtype == 'list') {
			let list_id = trim('' + (sec.list_id || ''));
			if (length(list_id) == 0)
				continue;
			let uci_src = uci_cfg?.[list_id];
			let src_override = source_map[list_id];
			if (!src_override && (type(uci_src) != 'object' || uci_src['.type'] != 'list_source'))
				continue;
			let src_enabled = src_override
				? (src_override.enabled !== false && src_override.enabled != '0')
				: (uci_src.enabled != '0' && uci_src.enabled !== false);
			if (!src_enabled)
				continue;

			let fmt = lc(trim('' + (src_override?.format ?? uci_src?.format ?? 'ip')));
			if (fmt == 'domain') {
				if (pol == 'block')
					continue;
				let dn = make_dom_set_names(id);
				push(compiled, {
					id: id,
					match_type: 'domain_list',
					list_id: list_id,
					proto: 'all',
					policy: pol,
					set_v4: dn.v4,
					set_v6: dn.v6
				});
			} else {
				let sn = make_src_set_names(list_id);
				push(compiled, {
					id: id,
					match_type: 'ip_list',
					list_id: list_id,
					proto: proto,
					policy: pol,
					set_v4: sn.v4,
					set_v6: sn.v6
				});
			}
		}
	}

	return compiled;
}

function has_active_list_rules(uci_cfg, opts, want_fmt) {
	let options = opts || {};
	let acc = uci_cfg?.access || {};
	let acc_enabled = (options.access_enabled != null)
		? (options.access_enabled !== false && options.access_enabled != '0')
		: (acc.enabled != '0' && acc.enabled !== false);
	if (!acc_enabled)
		return false;

	let raw_rules = [];
	let explicit_rules = (type(options.access_rules) == 'array');
	if (explicit_rules) {
		for (let r in options.access_rules) {
			if (type(r) == 'object')
				push(raw_rules, r);
		}
	} else {
		for (let item in common.collect_ordered_sections(uci_cfg, 'access_rule'))
			push(raw_rules, item.section);
	}

	for (let sec in raw_rules) {
		if (sec.enabled == '0' || sec.enabled === false)
			continue;
		if (lc(trim('' + (sec.match_type || ''))) != 'list')
			continue;
		let list_id = trim('' + (sec.list_id || ''));
		if (length(list_id) == 0)
			continue;

		let uci_src = uci_cfg?.[list_id];
		if (type(uci_src) == 'object' && uci_src['.type'] == 'list_source') {
			if (uci_src.enabled == '0' || uci_src.enabled === false)
				continue;
			let fmt = lc(trim('' + (uci_src.format || 'ip')));
			if (fmt != 'domain')
				fmt = 'ip';
			if (want_fmt != null && fmt != want_fmt)
				continue;
			return true;
		} else if (explicit_rules && uci_src == null) {
			let fmt = lc(trim('' + (sec.format || 'ip')));
			if (fmt != 'domain')
				fmt = 'ip';
			if (want_fmt != null && fmt != want_fmt)
				continue;
			return true;
		}
	}

	return false;
}

function append_nfproto_guard(out, ipv4_enable, ipv6_enable) {
	if (!ipv6_enable)
		push(out, '\t\tmeta nfproto != ipv4 return');
	else if (!ipv4_enable)
		push(out, '\t\tmeta nfproto != ipv6 return');
}

function append_subchain(out, chain_name, body_lines) {
	push(out, '');
	push(out, sprintf('\tchain %s {', chain_name));
	for (let line in body_lines)
		push(out, line);
	push(out, '\t}');
}

function format_element_chunks(formatted, indent) {
	let n = length(formatted);
	if (n <= 16)
		return join(', ', formatted);

	let chunks = [];
	for (let i = 0; i < n; i += 16) {
		let end = (i + 16 < n) ? (i + 16) : n;
		push(chunks, join(', ', slice(formatted, i, end)));
	}
	return '\n' + indent + join(',\n' + indent, chunks) + '\n' + substr(indent, 0, length(indent) - 1);
}

function format_set_block(name, set_type, flags_line, elements, quote_elems) {
	let lines = [];
	push(lines, sprintf('\tset %s {', name));
	push(lines, sprintf('\t\ttype %s', set_type));
	if (flags_line) {
		for (let fl in flags_line)
			push(lines, sprintf('\t\t%s', fl));
	}
	if (type(elements) == 'array' && length(elements) > 0) {
		let formatted = [];
		for (let el in elements)
			push(formatted, quote_elems ? sprintf('"%s"', el) : ('' + el));
		push(lines, sprintf('\t\telements = { %s }', format_element_chunks(formatted, '\t\t\t')));
	}
	push(lines, '\t}');
	return join('\n', lines);
}

function resolve_skgid(opts) {
	let options = opts || {};
	if (exists(options, 'skgid')) {
		if (options.skgid === false || options.skgid === 0 || options.skgid == null || options.skgid === '')
			return null;
		if (type(options.skgid) == 'int')
			return (options.skgid > 0 && options.skgid <= 4294967294) ? options.skgid : null;
		if (type(options.skgid) == 'string' && match(trim(options.skgid), /^[0-9]+$/)) {
			let n = int(trim(options.skgid), 10);
			return (!common.isnan(n) && n > 0 && n <= 4294967294) ? n : null;
		}
		return null;
	}
	return common.resolve_group_gid(common.NIMBUS_GROUP, options.group_file);
}

function proto_prefixes(proto) {
	if (proto == 'tcp')
		return [ 'meta l4proto tcp ' ];
	if (proto == 'udp')
		return [ 'meta l4proto udp ' ];
	if (proto == 'tcp_udp')
		return [ 'meta l4proto tcp ', 'meta l4proto udp ' ];
	return [ '' ];
}

function port_l4_clauses(proto, set_ports) {
	let out = [];
	if (proto == 'tcp' || proto == 'tcp_udp')
		push(out, sprintf('tcp dport @%s', set_ports));
	if (proto == 'udp' || proto == 'tcp_udp')
		push(out, sprintf('udp dport @%s', set_ports));
	return out;
}

function emit_rule_matches(out, rule, ipv4_enable, ipv6_enable, verdict) {
	let mt = rule.match_type;
	if (mt == 'ip') {
		for (let pfx in proto_prefixes(rule.proto)) {
			if (ipv4_enable && length(rule.v4) > 0)
				push(out, sprintf('\t\t%sip daddr @%s %s', pfx, rule.set_v4, verdict));
			if (ipv6_enable && length(rule.v6) > 0)
				push(out, sprintf('\t\t%sip6 daddr @%s %s', pfx, rule.set_v6, verdict));
		}
	} else if (mt == 'ip_list' || mt == 'domain' || mt == 'domain_list') {
		for (let pfx in proto_prefixes(rule.proto)) {
			if (ipv4_enable)
				push(out, sprintf('\t\t%sip daddr @%s %s', pfx, rule.set_v4, verdict));
			if (ipv6_enable)
				push(out, sprintf('\t\t%sip6 daddr @%s %s', pfx, rule.set_v6, verdict));
		}
	} else if (mt == 'port') {
		for (let pc in port_l4_clauses(rule.proto, rule.set_ports))
			push(out, sprintf('\t\t%s %s', pc, verdict));
	} else if (mt == 'ip_port') {
		for (let pc in port_l4_clauses(rule.proto, rule.set_ports)) {
			if (ipv4_enable && length(rule.v4) > 0)
				push(out, sprintf('\t\tip daddr @%s %s %s', rule.set_v4, pc, verdict));
			if (ipv6_enable && length(rule.v6) > 0)
				push(out, sprintf('\t\tip6 daddr @%s %s %s', rule.set_v6, pc, verdict));
		}
	}
}

function emit_output_rule_matches(out, rule, l4_proto, ipv4_enable, ipv6_enable, verdict_v4, verdict_v6) {
	// Router-local outbound traffic only honors destination IP/domain bypass & proxy rules (never block or LAN port filters)
	if (rule.policy != 'bypass' && rule.policy != 'proxy')
		return;
	if (rule.match_type != 'ip' && rule.match_type != 'ip_list' &&
		rule.match_type != 'domain' && rule.match_type != 'domain_list')
		return;
	if (rule.proto != 'all' && rule.proto != 'tcp_udp' && rule.proto != l4_proto)
		return;

	if (rule.match_type == 'ip') {
		if (ipv4_enable && length(rule.v4) > 0)
			push(out, sprintf('\t\tip daddr @%s %s', rule.set_v4, verdict_v4));
		if (ipv6_enable && length(rule.v6) > 0)
			push(out, sprintf('\t\tip6 daddr @%s %s', rule.set_v6, verdict_v6));
	} else {
		if (ipv4_enable)
			push(out, sprintf('\t\tip daddr @%s %s', rule.set_v4, verdict_v4));
		if (ipv6_enable)
			push(out, sprintf('\t\tip6 daddr @%s %s', rule.set_v6, verdict_v6));
	}
}

function sanitize_host_ip(raw_val, ipv4_enable, ipv6_enable) {
	if (type(raw_val) != 'string')
		return null;
	let s = trim(raw_val);
	if (length(s) == 0 || index(s, '/') >= 0)
		return null;
	if (substr(s, 0, 1) == '[' && substr(s, -1) == ']')
		s = substr(s, 1, length(s) - 2);
	let b = iptoarr(s);
	if (!b)
		return null;
	if (length(b) == 4) {
		if (!ipv4_enable)
			return null;
		if (b[0] == 0 || b[0] == 127 || b[0] >= 224)
			return null;
		if (b[0] == 198 && (b[1] == 18 || b[1] == 19))
			return null;
		return { family: 4, ip: arrtoip(b) };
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
		if (b[0] == 0xff || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || (b[0] & 0xfe) == 0xfc)
			return null;
		return { family: 6, ip: arrtoip(b) };
	}
	return null;
}

function generate_rules(opts) {
	let options = opts || {};
	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = uci_cfg?.global || {};
	let p = uci_cfg?.proxy || {};
	let d = uci_cfg?.dns || {};
	let acc = uci_cfg?.access || {};
	let ctx = options.context || {};

	let raw_mode = lc(trim('' + (options.mode || options.state || g.proxy_mode || 'tproxy_redirect')));
	let is_lockdown = (raw_mode == 'lockdown');

	let ipv4_enable = ((options.ipv4_enable ?? g.ipv4_enable ?? '1') != '0' && options.ipv4_enable !== false);
	let ipv6_enable = ((options.ipv6_enable ?? g.ipv6_enable ?? '1') != '0' && options.ipv6_enable !== false);
	if (!ipv4_enable && !ipv6_enable)
		ipv4_enable = true;

	let proxy_local_raw = options.proxy_local ?? g.proxy_local ?? '0';
	let proxy_local = (proxy_local_raw == '1' || proxy_local_raw === 1 || proxy_local_raw === true);
	let skgid = proxy_local ? resolve_skgid(options) : null;

	let hijack_dns_raw = options.hijack_lan_dns ?? d.hijack_lan_dns ?? '0';
	let hijack_lan_dns = (hijack_dns_raw == '1' || hijack_dns_raw === 1 || hijack_dns_raw === true);

	let lan_mode = normalize_lan_mode(options.lan_device_mode ?? acc.lan_device_mode ?? 'default_proxy');
	let default_policy = normalize_policy(options.default_policy ?? acc.default_policy, 'proxy');

	let outbound_mark_int = common.hex_u32_parse(
		options.outbound_mark ?? ctx.effective_outbound_mark ?? p.outbound_mark ?? common.DEFAULT_OUTBOUND_MARK
	) ?? common.DEFAULT_OUTBOUND_MARK;
	let proxy_mark_int = common.hex_u32_parse(
		options.proxy_mark ?? p.proxy_mark ?? common.DEFAULT_PROXY_MARK
	) ?? common.DEFAULT_PROXY_MARK;

	let outbound_mark_hex = common.format_hex_u32(outbound_mark_int);
	let proxy_mark_hex = common.format_hex_u32(proxy_mark_int);

	let redirect_port = parse_port_num(
		'' + (options.redirect_port ?? ctx.effective_redirect_port ?? p.redirect_port ?? common.DEFAULT_REDIRECT_PORT)
	) ?? common.DEFAULT_REDIRECT_PORT;
	let tproxy_port = parse_port_num(
		'' + (options.tproxy_port ?? ctx.effective_tproxy_port ?? p.tproxy_port ?? common.DEFAULT_TPROXY_PORT)
	) ?? common.DEFAULT_TPROXY_PORT;

	let net_ctx = resolve_network_context(uci_cfg, options);
	let dev_rules = parse_device_rules(uci_cfg, options);
	let acl_rules = parse_access_rules(uci_cfg, options);

	let fakeip_v4 = filter_ip_list(options.fakeip_v4 ?? ctx?.fakeip?.ipv4, 4);
	let fakeip_v6 = filter_ip_list(options.fakeip_v6 ?? ctx?.fakeip?.ipv6, 6);
	let source_map = (type(options.source_entries) == 'object') ? options.source_entries : {};
	let preserved_dom = (type(options.preserved_dom_sets) == 'object') ? options.preserved_dom_sets : {};
	let preserved_counters = (type(options.preserved_counters) == 'object') ? options.preserved_counters : null;

	let interval_flags = [ 'flags interval', 'auto-merge' ];
	let dom_flags = [ 'flags timeout', 'timeout 2h' ];
	let out = [];

	push(out, 'table inet nimbus');
	push(out, 'delete table inet nimbus');
	push(out, '');
	push(out, 'table inet nimbus {');

	// Core static & interface sets
	push(out, format_set_block('lan_ifaces', 'ifname', null, net_ctx.lan_ifaces, true));
	push(out, format_set_block('reserved_v4', 'ipv4_addr', interval_flags, common.RESERVED_V4, false));
	push(out, format_set_block('reserved_v6', 'ipv6_addr', interval_flags, common.RESERVED_V6, false));
	push(out, format_set_block('lan_v4', 'ipv4_addr', interval_flags, net_ctx.lan_v4, false));
	push(out, format_set_block('lan_v6', 'ipv6_addr', interval_flags, net_ctx.lan_v6, false));
	push(out, format_set_block('wan_v4', 'ipv4_addr', interval_flags, net_ctx.wan_v4, false));
	push(out, format_set_block('wan_v6', 'ipv6_addr', interval_flags, net_ctx.wan_v6, false));
	push(out, format_set_block('fakeip_v4', 'ipv4_addr', interval_flags, fakeip_v4, false));
	push(out, format_set_block('fakeip_v6', 'ipv6_addr', interval_flags, fakeip_v6, false));

	// Deduplicated list_source IP sets & per-rule sets
	let declared_sets = {};
	for (let r in acl_rules) {
		if (r.match_type == 'ip_list') {
			let src_data = source_map[r.list_id] || {};
			if (ipv4_enable && !exists(declared_sets, r.set_v4)) {
				declared_sets[r.set_v4] = true;
				let elems4 = (src_data.trusted === true)
					? ((type(src_data.v4) == 'array') ? src_data.v4 : [])
					: filter_source_ip_list(src_data.v4, 4);
				push(out, format_set_block(r.set_v4, 'ipv4_addr', interval_flags, elems4, false));
			}
			if (ipv6_enable && !exists(declared_sets, r.set_v6)) {
				declared_sets[r.set_v6] = true;
				let elems6 = (src_data.trusted === true)
					? ((type(src_data.v6) == 'array') ? src_data.v6 : [])
					: filter_source_ip_list(src_data.v6, 6);
				push(out, format_set_block(r.set_v6, 'ipv6_addr', interval_flags, elems6, false));
			}
		} else if (r.match_type == 'ip') {
			if (ipv4_enable && length(r.v4) > 0 && !exists(declared_sets, r.set_v4)) {
				declared_sets[r.set_v4] = true;
				push(out, format_set_block(r.set_v4, 'ipv4_addr', interval_flags, r.v4, false));
			}
			if (ipv6_enable && length(r.v6) > 0 && !exists(declared_sets, r.set_v6)) {
				declared_sets[r.set_v6] = true;
				push(out, format_set_block(r.set_v6, 'ipv6_addr', interval_flags, r.v6, false));
			}
		} else if (r.match_type == 'port') {
			if (!exists(declared_sets, r.set_ports)) {
				declared_sets[r.set_ports] = true;
				push(out, format_set_block(r.set_ports, 'inet_service', interval_flags, r.ports, false));
			}
		} else if (r.match_type == 'ip_port') {
			if (ipv4_enable && length(r.v4) > 0 && !exists(declared_sets, r.set_v4)) {
				declared_sets[r.set_v4] = true;
				push(out, format_set_block(r.set_v4, 'ipv4_addr', interval_flags, r.v4, false));
			}
			if (ipv6_enable && length(r.v6) > 0 && !exists(declared_sets, r.set_v6)) {
				declared_sets[r.set_v6] = true;
				push(out, format_set_block(r.set_v6, 'ipv6_addr', interval_flags, r.v6, false));
			}
			if (!exists(declared_sets, r.set_ports)) {
				declared_sets[r.set_ports] = true;
				push(out, format_set_block(r.set_ports, 'inet_service', interval_flags, r.ports, false));
			}
		} else if (r.match_type == 'domain' || r.match_type == 'domain_list') {
			if (ipv4_enable && !exists(declared_sets, r.set_v4)) {
				declared_sets[r.set_v4] = true;
				push(out, format_set_block(r.set_v4, 'ipv4_addr', dom_flags, preserved_dom[r.set_v4] || [], false));
			}
			if (ipv6_enable && !exists(declared_sets, r.set_v6)) {
				declared_sets[r.set_v6] = true;
				push(out, format_set_block(r.set_v6, 'ipv6_addr', dom_flags, preserved_dom[r.set_v6] || [], false));
			}
		}
	}

	push(out, format_counter_decl('tcp_proxied', preserved_counters));
	push(out, format_counter_decl('udp_proxied', preserved_counters));
	push(out, format_counter_decl('acl_blocked', preserved_counters));
	push(out, format_counter_decl('lockdown_dropped', preserved_counters));

	let has_proxy_dev = false;
	let has_block_dev = false;
	for (let dr in dev_rules) {
		let active_fam = (length(dr.macs) > 0) ||
			(ipv4_enable && length(dr.v4) > 0) ||
			(ipv6_enable && length(dr.v6) > 0);
		if (!active_fam)
			continue;
		if (dr.policy == 'proxy')
			has_proxy_dev = true;
		else if (dr.policy == 'block')
			has_block_dev = true;
	}

	let need_traffic_eval = (lan_mode == 'default_proxy') || has_proxy_dev;
	let short_circuit_bypass = (!need_traffic_eval && !has_block_dev && lan_mode == 'default_bypass');

	if (is_lockdown) {
		if (need_traffic_eval) {
			let lock_eval = [];
			if (ipv4_enable)
				push(lock_eval, '\t\tip daddr @fakeip_v4 counter name "lockdown_dropped" reject with icmpx type admin-prohibited');
			if (ipv6_enable)
				push(lock_eval, '\t\tip6 daddr @fakeip_v6 counter name "lockdown_dropped" reject with icmpx type admin-prohibited');
			for (let pfx in [ 'reserved', 'wan' ]) {
				if (ipv4_enable)
					push(lock_eval, sprintf('\t\tip daddr @%s_v4 return', pfx));
				if (ipv6_enable)
					push(lock_eval, sprintf('\t\tip6 daddr @%s_v6 return', pfx));
			}

			for (let r in acl_rules) {
				let l_verdict = 'counter name "lockdown_dropped" reject with icmpx type admin-prohibited';
				if (r.policy == 'bypass')
					l_verdict = 'return';
				else if (r.policy == 'block')
					l_verdict = 'counter name "acl_blocked" reject with icmpx type admin-prohibited';
				emit_rule_matches(lock_eval, r, ipv4_enable, ipv6_enable, l_verdict);
			}

			if (default_policy == 'bypass')
				push(lock_eval, '\t\treturn');
			else if (default_policy == 'block')
				push(lock_eval, '\t\tcounter name "acl_blocked" reject with icmpx type admin-prohibited');
			else
				push(lock_eval, '\t\tcounter name "lockdown_dropped" reject with icmpx type admin-prohibited');

			append_subchain(out, 'forward_lockdown_eval', lock_eval);
		}

		push(out, '');
		push(out, '\tchain forward_lockdown {');
		push(out, '\t\ttype filter hook forward priority filter - 1; policy accept;');
		push(out, '\t\tiifname != @lan_ifaces return');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		push(out, '\t\tct status dnat return');
		push(out, '\t\tct direction reply return');
		if (ipv4_enable)
			push(out, '\t\tip daddr @lan_v4 return');
		if (ipv6_enable) {
			push(out, '\t\tip6 daddr @lan_v6 return');
			push(out, '\t\tmeta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return');
		}

		if (short_circuit_bypass) {
			push(out, '\t\treturn');
		} else {
			for (let dr in dev_rules) {
				let d_verdict = 'return';
				if (dr.policy == 'block')
					d_verdict = 'counter name "acl_blocked" reject with icmpx type admin-prohibited';
				else if (dr.policy == 'proxy')
					d_verdict = 'goto forward_lockdown_eval';

				for (let mac in dr.macs)
					push(out, sprintf('\t\tether saddr %s %s', mac, d_verdict));
				if (ipv4_enable) {
					for (let ip4 in dr.v4)
						push(out, sprintf('\t\tip saddr %s %s', ip4, d_verdict));
				}
				if (ipv6_enable) {
					for (let ip6 in dr.v6)
						push(out, sprintf('\t\tip6 saddr %s %s', ip6, d_verdict));
				}
			}

			if (lan_mode == 'default_bypass')
				push(out, '\t\treturn');
			else
				push(out, '\t\tgoto forward_lockdown_eval');
		}
		push(out, '\t}');

		if (net_ctx.topology == 'side' && ipv6_enable) {
			push(out, '');
			push(out, '\tchain output_side_v6 {');
			push(out, '\t\ttype filter hook output priority filter; policy accept;');
			push(out, '\t\ticmpv6 type nd-redirect oifname @lan_ifaces drop');
			push(out, '\t}');
		}

		push(out, '}');
		return join('\n', out) + '\n';
	}

	// === Running state: tproxy_redirect ===
	let has_any_proxy = proxy_local || (need_traffic_eval && (
		default_policy == 'proxy' ||
		(ipv4_enable && length(fakeip_v4) > 0) ||
		(ipv6_enable && length(fakeip_v6) > 0)
	));
	let has_any_block = has_block_dev || (need_traffic_eval && default_policy == 'block');
	if (need_traffic_eval) {
		for (let r in acl_rules) {
			if (r.policy == 'proxy')
				has_any_proxy = true;
			else if (r.policy == 'block')
				has_any_block = true;
		}
	}

	if (has_any_proxy) {
		if (ipv4_enable) {
			append_subchain(out, 'tproxy_udp_v4', [
				sprintf('\t\tmeta nfproto ipv4 meta l4proto udp tproxy ip to :%d meta mark set %s counter name "udp_proxied" accept', tproxy_port, proxy_mark_hex),
				'\t\tdrop'
			]);
		}
		if (ipv6_enable) {
			append_subchain(out, 'tproxy_udp_v6', [
				sprintf('\t\tmeta nfproto ipv6 meta l4proto udp tproxy ip6 to :%d meta mark set %s counter name "udp_proxied" accept', tproxy_port, proxy_mark_hex),
				'\t\tdrop'
			]);
		}

		let mark_proxy_lines = [
			'\t\tct mark set ct mark & 0xffffffcf | 0x20'
		];
		if (ipv4_enable)
			push(mark_proxy_lines, '\t\tmeta l4proto udp meta nfproto ipv4 goto tproxy_udp_v4');
		if (ipv6_enable)
			push(mark_proxy_lines, '\t\tmeta l4proto udp meta nfproto ipv6 goto tproxy_udp_v6');
		push(mark_proxy_lines, '\t\treturn');
		append_subchain(out, 'acl_mark_proxy', mark_proxy_lines);
	}

	let verdict_bypass = 'ct mark set ct mark & 0xffffffcf | 0x10 return';
	let verdict_block = 'ct mark set ct mark & 0xffffffcf | 0x30 return';
	let verdict_proxy = 'goto acl_mark_proxy';

	if (need_traffic_eval) {
		let eval_lines = [];
		if (has_any_proxy) {
			if (ipv4_enable)
				push(eval_lines, sprintf('\t\tip daddr @fakeip_v4 %s', verdict_proxy));
			if (ipv6_enable)
				push(eval_lines, sprintf('\t\tip6 daddr @fakeip_v6 %s', verdict_proxy));
		}

		for (let pfx in [ 'reserved', 'wan' ]) {
			if (ipv4_enable)
				push(eval_lines, sprintf('\t\tip daddr @%s_v4 %s', pfx, verdict_bypass));
			if (ipv6_enable)
				push(eval_lines, sprintf('\t\tip6 daddr @%s_v6 %s', pfx, verdict_bypass));
		}

		for (let r in acl_rules) {
			let v = verdict_bypass;
			if (r.policy == 'proxy')
				v = verdict_proxy;
			else if (r.policy == 'block')
				v = verdict_block;
			emit_rule_matches(eval_lines, r, ipv4_enable, ipv6_enable, v);
		}

		if (default_policy == 'bypass')
			push(eval_lines, '\t\t' + verdict_bypass);
		else if (default_policy == 'block')
			push(eval_lines, '\t\t' + verdict_block);
		else
			push(eval_lines, '\t\t' + verdict_proxy);

		append_subchain(out, 'acl_traffic_eval', eval_lines);
	}

	if (hijack_lan_dns) {
		let dns_tail = [
			'\t\tmeta l4proto tcp redirect to :53',
			'\t\tmeta l4proto udp redirect to :53'
		];
		if (has_proxy_dev && need_traffic_eval)
			append_subchain(out, 'prerouting_dns_hijack', dns_tail);

		push(out, '');
		push(out, '\tchain prerouting_dns {');
		push(out, '\t\ttype nat hook prerouting priority dstnat + 1; policy accept;');
		push(out, '\t\tiifname != @lan_ifaces return');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		push(out, '\t\tmeta l4proto != { tcp, udp } return');
		push(out, '\t\tth dport != 53 return');
		push(out, sprintf('\t\tmeta mark %s return', outbound_mark_hex));
		push(out, '\t\tct status dnat return');
		push(out, '\t\tfib daddr type { local, broadcast, multicast, anycast } return');
		if (ipv4_enable) {
			push(out, '\t\tip daddr @lan_v4 return');
			push(out, '\t\tip daddr @reserved_v4 return');
		}
		if (ipv6_enable) {
			push(out, '\t\tip6 daddr @lan_v6 return');
			push(out, '\t\tip6 daddr @reserved_v6 return');
		}

		if (!need_traffic_eval) {
			push(out, '\t\treturn');
		} else {
			for (let dr in dev_rules) {
				let d_act = (dr.policy == 'proxy') ? 'goto prerouting_dns_hijack' : 'return';
				for (let mac in dr.macs)
					push(out, sprintf('\t\tether saddr %s %s', mac, d_act));
				if (ipv4_enable) {
					for (let ip4 in dr.v4)
						push(out, sprintf('\t\tip saddr %s %s', ip4, d_act));
				}
				if (ipv6_enable) {
					for (let ip6 in dr.v6)
						push(out, sprintf('\t\tip6 saddr %s %s', ip6, d_act));
				}
			}
			if (lan_mode == 'default_bypass') {
				push(out, '\t\treturn');
			} else if (has_proxy_dev) {
				push(out, '\t\tgoto prerouting_dns_hijack');
			} else {
				for (let line in dns_tail)
					push(out, line);
			}
		}
		push(out, '\t}');
	}

	if (!short_circuit_bypass && need_traffic_eval) {
		let lan_proxy_lines = [
			'\t\tct mark & 0x30 == 0x10 return'
		];
		if (has_any_block)
			push(lan_proxy_lines, '\t\tct mark & 0x30 == 0x30 return');
		if (has_any_proxy) {
			if (ipv4_enable)
				push(lan_proxy_lines, '\t\tct mark & 0x30 == 0x20 meta l4proto udp meta nfproto ipv4 goto tproxy_udp_v4');
			if (ipv6_enable)
				push(lan_proxy_lines, '\t\tct mark & 0x30 == 0x20 meta l4proto udp meta nfproto ipv6 goto tproxy_udp_v6');
			push(lan_proxy_lines, '\t\tct mark & 0x30 == 0x20 return');
		}
		push(lan_proxy_lines, '\t\tgoto acl_traffic_eval');
		append_subchain(out, 'acl_lan_proxy', lan_proxy_lines);
	}

	// prerouting_acl: unified LAN decision chain + loopback local UDP sink
	push(out, '');
	push(out, '\tchain prerouting_acl {');
	push(out, '\t\ttype filter hook prerouting priority dstnat + 2; policy accept;');
	append_nfproto_guard(out, ipv4_enable, ipv6_enable);

	if (proxy_local) {
		if (ipv4_enable)
			push(out, sprintf('\t\tiifname "lo" meta l4proto udp meta mark %s meta nfproto ipv4 goto tproxy_udp_v4', proxy_mark_hex));
		if (ipv6_enable)
			push(out, sprintf('\t\tiifname "lo" meta l4proto udp meta mark %s meta nfproto ipv6 goto tproxy_udp_v6', proxy_mark_hex));
	}

	push(out, '\t\tiifname != @lan_ifaces return');
	push(out, sprintf('\t\tmeta mark %s return', outbound_mark_hex));
	push(out, '\t\tct status dnat return');
	push(out, '\t\tct direction reply return');
	push(out, '\t\tfib daddr type { local, broadcast, multicast, anycast } return');
	if (ipv4_enable) {
		push(out, '\t\tip daddr @lan_v4 return');
		push(out, '\t\tmeta l4proto icmp icmp type { 3, 11, 12 } return');
	}
	if (ipv6_enable) {
		push(out, '\t\tip6 daddr @lan_v6 return');
		push(out, '\t\tmeta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return');
	}

	if (short_circuit_bypass) {
		push(out, '\t\t' + verdict_bypass);
	} else {
		for (let dr in dev_rules) {
			let d_act = verdict_bypass;
			if (dr.policy == 'block')
				d_act = verdict_block;
			else if (dr.policy == 'proxy')
				d_act = 'goto acl_lan_proxy';

			for (let mac in dr.macs)
				push(out, sprintf('\t\tether saddr %s %s', mac, d_act));
			if (ipv4_enable) {
				for (let ip4 in dr.v4)
					push(out, sprintf('\t\tip saddr %s %s', ip4, d_act));
			}
			if (ipv6_enable) {
				for (let ip6 in dr.v6)
					push(out, sprintf('\t\tip6 saddr %s %s', ip6, d_act));
			}
		}

		if (lan_mode == 'default_bypass')
			push(out, '\t\t' + verdict_bypass);
		else
			push(out, '\t\tgoto acl_lan_proxy');
	}
	push(out, '\t}');

	// prerouting_tcp: minimal NAT redirect stub for ct mark == 0x20
	push(out, '');
	push(out, '\tchain prerouting_tcp {');
	push(out, '\t\ttype nat hook prerouting priority dstnat + 3; policy accept;');
	if (!need_traffic_eval || !has_any_proxy) {
		push(out, '\t\treturn');
	} else {
		push(out, '\t\tiifname != @lan_ifaces return');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		push(out, '\t\tmeta l4proto != tcp return');
		push(out, '\t\tct status dnat return');
		push(out, '\t\tct mark & 0x30 != 0x20 return');
		if (ipv4_enable)
			push(out, sprintf('\t\tmeta nfproto ipv4 meta l4proto tcp counter name "tcp_proxied" redirect to :%d', redirect_port));
		if (ipv6_enable)
			push(out, sprintf('\t\tmeta nfproto ipv6 meta l4proto tcp counter name "tcp_proxied" redirect to :%d', redirect_port));
	}
	push(out, '\t}');

	// forward_acl: instant TCP RST / ICMP admin-prohibited rejection for ct mark == 0x30 + 0x20 related/Fake-IP/TCP/non-ICMP leak guard
	if (has_any_block || (need_traffic_eval && has_any_proxy)) {
		push(out, '');
		push(out, '\tchain forward_acl {');
		push(out, '\t\ttype filter hook forward priority filter - 1; policy accept;');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		if (need_traffic_eval && has_any_proxy) {
			push(out, '\t\tct mark & 0x30 == 0x20 ct direction original ct state related drop');
			if (ipv4_enable && length(fakeip_v4) > 0)
				push(out, '\t\tct mark & 0x30 == 0x20 ip daddr @fakeip_v4 reject with icmpx type admin-prohibited');
			if (ipv6_enable && length(fakeip_v6) > 0)
				push(out, '\t\tct mark & 0x30 == 0x20 ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited');
			push(out, '\t\tct mark & 0x30 == 0x20 meta l4proto tcp reject with tcp reset');
			push(out, '\t\tct mark & 0x30 == 0x20 meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited');
		}
		if (has_any_block) {
			push(out, '\t\tct mark & 0x30 != 0x30 return');
			push(out, '\t\tmeta l4proto tcp counter name "acl_blocked" reject with tcp reset');
			push(out, '\t\tcounter name "acl_blocked" reject with icmpx type admin-prohibited');
		}
		push(out, '\t}');
	}

	// Router-local outbound chains (only bypass vs proxy on destination IPs/domains; never self-blocks)
	if (proxy_local) {
		let acl_direct_dns = null;
		let raw_direct_dns = options.acl_direct_dns ?? ctx.acl_direct_dns ?? null;
		if (raw_direct_dns == null) {
			let dns_mode = trim('' + (options.dns_mode ?? d.mode ?? 'none'));
			if (dns_mode == 'singbox') {
				let has_dom_bypass = false;
				for (let r in acl_rules) {
					if (r.policy == 'bypass' && (r.match_type == 'domain' || r.match_type == 'domain_list')) {
						has_dom_bypass = true;
						break;
					}
				}
				if (has_dom_bypass)
					raw_direct_dns = options.direct_dns_server ?? (exists(d, 'local_fallback_server') ? d.local_fallback_server : '223.5.5.5');
			}
		}
		if (type(raw_direct_dns) == 'string')
			acl_direct_dns = sanitize_host_ip(raw_direct_dns, ipv4_enable, ipv6_enable);

		let out_tcp_redir = sprintf('meta l4proto tcp counter name "tcp_proxied" redirect to :%d', redirect_port);
		push(out, '');
		push(out, '\tchain output_tcp {');
		push(out, '\t\ttype nat hook output priority -98; policy accept;');
		push(out, '\t\tmeta l4proto != tcp return');
		push(out, sprintf('\t\tmeta mark %s return', outbound_mark_hex));
		if (skgid != null)
			push(out, sprintf('\t\tmeta skgid %d return', skgid));
		push(out, '\t\toifname "lo" return');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		push(out, '\t\tct status dnat return');
		push(out, '\t\tfib daddr type { local, broadcast, multicast, anycast } return');
		if (ipv4_enable)
			push(out, sprintf('\t\tip daddr @fakeip_v4 %s', out_tcp_redir));
		if (ipv6_enable)
			push(out, sprintf('\t\tip6 daddr @fakeip_v6 %s', out_tcp_redir));
		for (let pfx in [ 'reserved', 'lan', 'wan' ]) {
			if (ipv4_enable)
				push(out, sprintf('\t\tip daddr @%s_v4 return', pfx));
			if (ipv6_enable)
				push(out, sprintf('\t\tip6 daddr @%s_v6 return', pfx));
		}
		if (acl_direct_dns) {
			if (acl_direct_dns.family == 4)
				push(out, sprintf('\t\tip daddr %s tcp dport 53 return', acl_direct_dns.ip));
			else
				push(out, sprintf('\t\tip6 daddr %s tcp dport 53 return', acl_direct_dns.ip));
		}
		for (let r in acl_rules) {
			let v = (r.policy == 'bypass') ? 'return' : out_tcp_redir;
			emit_output_rule_matches(out, r, 'tcp', ipv4_enable, ipv6_enable, v, v);
		}
		if (default_policy == 'bypass') {
			push(out, '\t\treturn');
		} else {
			if (ipv4_enable)
				push(out, sprintf('\t\tmeta nfproto ipv4 %s', out_tcp_redir));
			if (ipv6_enable)
				push(out, sprintf('\t\tmeta nfproto ipv6 %s', out_tcp_redir));
		}
		push(out, '\t}');

		let out_udp_proxy = sprintf('ct mark set ct mark & 0xffffffcf | 0x20 meta mark set %s accept', proxy_mark_hex);
		push(out, '');
		push(out, '\tchain output_udp {');
		push(out, '\t\ttype route hook output priority mangle; policy accept;');
		push(out, '\t\tmeta l4proto != udp return');
		push(out, sprintf('\t\tmeta mark %s return', outbound_mark_hex));
		if (skgid != null)
			push(out, sprintf('\t\tmeta skgid %d return', skgid));
		push(out, '\t\toifname "lo" return');
		append_nfproto_guard(out, ipv4_enable, ipv6_enable);
		push(out, '\t\tct status dnat return');
		push(out, '\t\tct direction reply return');
		push(out, '\t\tfib daddr type { local, broadcast, multicast, anycast } return');
		if (ipv4_enable)
			push(out, '\t\tmeta nfproto ipv4 udp sport 68 udp dport 67 return');
		if (ipv6_enable)
			push(out, '\t\tmeta nfproto ipv6 udp sport 546 udp dport 547 return');
		push(out, '\t\tudp dport 123 return');
		push(out, '\t\tct mark & 0x30 == 0x10 return');
		if (default_policy != 'bypass' || length(acl_rules) > 0)
			push(out, sprintf('\t\tct mark & 0x30 == 0x20 meta mark set %s accept', proxy_mark_hex));
		if (ipv4_enable)
			push(out, sprintf('\t\tip daddr @fakeip_v4 %s', out_udp_proxy));
		if (ipv6_enable)
			push(out, sprintf('\t\tip6 daddr @fakeip_v6 %s', out_udp_proxy));
		for (let pfx in [ 'reserved', 'lan', 'wan' ]) {
			if (ipv4_enable)
				push(out, sprintf('\t\tip daddr @%s_v4 %s', pfx, verdict_bypass));
			if (ipv6_enable)
				push(out, sprintf('\t\tip6 daddr @%s_v6 %s', pfx, verdict_bypass));
		}
		if (acl_direct_dns) {
			if (acl_direct_dns.family == 4)
				push(out, sprintf('\t\tip daddr %s udp dport 53 %s', acl_direct_dns.ip, verdict_bypass));
			else
				push(out, sprintf('\t\tip6 daddr %s udp dport 53 %s', acl_direct_dns.ip, verdict_bypass));
		}
		for (let r in acl_rules) {
			let v = (r.policy == 'bypass') ? verdict_bypass : out_udp_proxy;
			emit_output_rule_matches(out, r, 'udp', ipv4_enable, ipv6_enable, v, v);
		}
		if (default_policy == 'bypass') {
			push(out, '\t\t' + verdict_bypass);
		} else {
			if (ipv4_enable)
				push(out, sprintf('\t\tmeta nfproto ipv4 %s', out_udp_proxy));
			if (ipv6_enable)
				push(out, sprintf('\t\tmeta nfproto ipv6 %s', out_udp_proxy));
		}
		push(out, '\t}');
	}

	if (net_ctx.topology == 'side' && ipv6_enable) {
		push(out, '');
		push(out, '\tchain output_side_v6 {');
		push(out, '\t\ttype filter hook output priority filter; policy accept;');
		push(out, '\t\ticmpv6 type nd-redirect oifname @lan_ifaces drop');
		push(out, '\t}');
	}

	push(out, '}');
	return join('\n', out) + '\n';
}

function run_nft_cmd(argv, opts) {
	return common.run_cmd_capture(argv, opts?.timeout_ms || NFT_TIMEOUT_MS, opts?.runner);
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
					push(elems, sprintf('%s timeout 2h expires %ds', canon, clamped));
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

function parse_set_elem_count(raw_input, expected_name) {
	let parsed = null;
	if (type(raw_input) == 'string') {
		if (length(trim(raw_input)) == 0)
			return { ok: false, count: null };
		try {
			parsed = json(raw_input);
		} catch (e) {
			return { ok: false, count: null };
		}
	} else if (type(raw_input) == 'object') {
		parsed = raw_input;
	} else {
		return { ok: false, count: null };
	}

	let entries = parsed?.nftables;
	if (type(entries) != 'array')
		return { ok: false, count: null };

	for (let entry in entries) {
		let s = entry?.set;
		if (type(s) != 'object')
			continue;
		if (s.table != null && s.table != 'nimbus')
			continue;
		if (expected_name != null && s.name != expected_name)
			continue;
		let count = (type(s.elem) == 'array') ? length(s.elem) : 0;
		return { ok: true, count: count };
	}

	return { ok: false, count: null };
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

function collect_target_dom_sets(options) {
	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = uci_cfg?.global || {};
	let ipv4_enable = ((options.ipv4_enable ?? g.ipv4_enable ?? '1') != '0' && options.ipv4_enable !== false);
	let ipv6_enable = ((options.ipv6_enable ?? g.ipv6_enable ?? '1') != '0' && options.ipv6_enable !== false);
	if (!ipv4_enable && !ipv6_enable)
		ipv4_enable = true;

	let acl_rules = parse_access_rules(uci_cfg, options);
	let needed = [];
	for (let r in acl_rules) {
		if (r.match_type == 'domain' || r.match_type == 'domain_list') {
			if (ipv4_enable && r.set_v4)
				push_unique(needed, r.set_v4);
			if (ipv6_enable && r.set_v6)
				push_unique(needed, r.set_v6);
		}
	}
	return needed;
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
		tun_packets: 0,
		tun_bytes: 0,
		acl_blocked_packets: 0,
		acl_blocked_bytes: 0,
		lockdown_rejected_packets: 0,
		lockdown_rejected_bytes: 0,
		lockdown_dropped_packets: 0,
		lockdown_dropped_bytes: 0
	};

	let parsed = null;
	if (type(raw_input) == 'string') {
		if (length(trim(raw_input)) == 0)
			return result;
		try {
			parsed = json(raw_input);
		} catch (e) {
			return { ...result, ok: false, code: common.ERR_VALIDATE_FAILED, error: 'invalid nft JSON output' };
		}
	} else if (type(raw_input) == 'object') {
		parsed = raw_input;
	} else {
		return result;
	}

	let entries = parsed?.nftables;
	if (type(entries) != 'array')
		return result;

	let named_tcp_p = 0, named_tcp_b = 0;
	let named_udp_p = 0, named_udp_b = 0;
	let named_tun_p = 0, named_tun_b = 0;
	let named_blk_p = 0, named_blk_b = 0;
	let named_lock_p = 0, named_lock_b = 0;

	let rule_tcp_p = 0, rule_tcp_b = 0;
	let rule_udp_p = 0, rule_udp_b = 0;
	let rule_blk_p = 0, rule_blk_b = 0;
	let rule_lock_p = 0, rule_lock_b = 0;

	for (let entry in entries) {
		if (type(entry) != 'object')
			continue;

		if (type(entry.counter) == 'object') {
			let c = entry.counter;
			if (c.table != null && c.table != 'nimbus')
				continue;
			let pkts = to_nonneg_int(c.packets);
			let bytes = to_nonneg_int(c.bytes);
			let cname = c.name || '';

			if (cname == 'tcp_proxied' || cname == 'tcp') {
				named_tcp_p += pkts;
				named_tcp_b += bytes;
			} else if (cname == 'udp_proxied' || cname == 'udp') {
				named_udp_p += pkts;
				named_udp_b += bytes;
			} else if (cname == 'tun_proxied' || cname == 'tun') {
				named_tun_p += pkts;
				named_tun_b += bytes;
			} else if (cname == 'acl_blocked') {
				named_blk_p += pkts;
				named_blk_b += bytes;
			} else if (cname == 'lockdown_dropped' || cname == 'lockdown_rejected' || cname == 'lockdown') {
				named_lock_p += pkts;
				named_lock_b += bytes;
			}
		}

		if (type(entry.rule) == 'object') {
			let r = entry.rule;
			if (r.table != null && r.table != 'nimbus')
				continue;
			let chain = r.chain || '';
			if (type(r.expr) != 'array')
				continue;

			for (let ex in r.expr) {
				if (type(ex) != 'object' || type(ex.counter) != 'object')
					continue;
				let pkts = to_nonneg_int(ex.counter.packets);
				let bytes = to_nonneg_int(ex.counter.bytes);

				if (chain == 'prerouting_tcp' || chain == 'output_tcp') {
					rule_tcp_p += pkts;
					rule_tcp_b += bytes;
				} else if (chain == 'tproxy_udp_v4' || chain == 'tproxy_udp_v6') {
					rule_udp_p += pkts;
					rule_udp_b += bytes;
				} else if (chain == 'forward_acl') {
					rule_blk_p += pkts;
					rule_blk_b += bytes;
				} else if (chain == 'forward_lockdown' || chain == 'forward_lockdown_eval') {
					rule_lock_p += pkts;
					rule_lock_b += bytes;
				}
			}
		}
	}

	result.tcp_packets = max(named_tcp_p, rule_tcp_p);
	result.tcp_bytes = max(named_tcp_b, rule_tcp_b);
	result.udp_packets = max(named_udp_p, rule_udp_p);
	result.udp_bytes = max(named_udp_b, rule_udp_b);
	result.tun_packets = named_tun_p;
	result.tun_bytes = named_tun_b;
	result.acl_blocked_packets = max(named_blk_p, rule_blk_p);
	result.acl_blocked_bytes = max(named_blk_b, rule_blk_b);

	let lock_p = max(named_lock_p, rule_lock_p);
	let lock_b = max(named_lock_b, rule_lock_b);
	result.lockdown_rejected_packets = lock_p;
	result.lockdown_rejected_bytes = lock_b;
	result.lockdown_dropped_packets = lock_p;
	result.lockdown_dropped_bytes = lock_b;

	return result;
}

function has_named_counter_entry(raw_output) {
	if (type(raw_output) != 'string' || length(trim(raw_output)) == 0)
		return false;
	try {
		let parsed = json(raw_output);
		if (type(parsed?.nftables) != 'array')
			return false;
		for (let entry in parsed.nftables) {
			if (type(entry?.counter) == 'object')
				return true;
		}
	} catch (e) {
		return false;
	}
	return false;
}

function get_counters(opts) {
	if (type(opts) == 'string' || (type(opts) == 'object' && exists(opts, 'nftables')))
		return parse_counters(opts);

	let options = opts || {};
	if (options.raw_json != null)
		return parse_counters(options.raw_json);

	let nft_bin = get_nft_bin(options);
	let res = run_nft_cmd([ nft_bin, '-j', 'list', 'counters', 'table', 'inet', 'nimbus' ], options);
	if (res.rc != 0) {
		let err_lc = lc(res.output || '');
		if (index(err_lc, 'no such file or directory') >= 0 || index(err_lc, 'does not exist') >= 0)
			return parse_counters(null);
		res = run_nft_cmd([ nft_bin, '-j', '-t', 'list', 'table', 'inet', 'nimbus' ], options);
		if (res.rc != 0)
			return parse_counters(null);
	} else if (!has_named_counter_entry(res.output)) {
		res = run_nft_cmd([ nft_bin, '-j', '-t', 'list', 'table', 'inet', 'nimbus' ], options);
		if (res.rc != 0)
			return parse_counters(null);
	}

	return parse_counters(res.output);
}

function apply_rules(opts) {
	let options = opts || {};
	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	if (options.source_entries == null && has_active_list_rules(uci_cfg, options, 'ip')) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'source_entries is required when IP list access rules are active'
		};
	}

	let base_opts = (options.uci != null) ? options : { ...options, uci: uci_cfg };
	let out_path = base_opts.output_path || common.RULES_NFT_FILE;
	let run_dir = fs.dirname(out_path);
	let list_sets_path = base_opts.list_sets_file || base_opts.list_sets_path ||
		((run_dir && run_dir != '.') ? (run_dir + '/list_sets.nft') : null);
	let wan_sets_path = base_opts.wan_sets_file || base_opts.wan_sets_path ||
		((run_dir && run_dir != '.') ? (run_dir + '/wan_sets.nft') : null);

	if (base_opts.dry_run === true) {
		let script = generate_rules(base_opts);
		if (!common.atomic_write(out_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write nftables rules to %s', out_path)
			};
		}
		return { ok: true, rules: script, output_path: out_path };
	}

	if (base_opts.check_only === true) {
		let script = generate_rules(base_opts);
		let tmp_path = common.next_tmp_path(out_path);
		if (!common.atomic_write(tmp_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to stage nftables rules at %s', tmp_path)
			};
		}

		let nft_bin = get_nft_bin(base_opts);
		let res = run_nft_cmd([ nft_bin, '-c', '-f', tmp_path ], base_opts);
		if (res.rc != 0) {
			fs.unlink(tmp_path);
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: length(res.output) > 0 ? res.output : sprintf('nft exited with code %d', res.rc),
				rules: script,
				output_path: out_path
			};
		}

		if (!fs.rename(tmp_path, out_path)) {
			fs.unlink(tmp_path);
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to commit nftables rules to %s', out_path),
				rules: script,
				output_path: out_path
			};
		}

		return { ok: true, rules: script, output_path: out_path };
	}

	let structural_script = generate_rules({
		...base_opts,
		preserved_dom_sets: null,
		preserved_counters: null
	});

	let excluded_map = build_exclude_dom_map(base_opts.exclude_dom_sets);
	if (base_opts.force_apply !== true &&
		base_opts.reset_counters !== true &&
		base_opts.preserved_dom_sets == null &&
		base_opts.preserved_counters == null &&
		length(keys(excluded_map)) == 0 &&
		(list_sets_path == null || fs.stat(list_sets_path) == null) &&
		(wan_sets_path == null || fs.stat(wan_sets_path) == null)) {
		let prev_structural = fs.readfile(out_path);
		if (type(prev_structural) == 'string' &&
			prev_structural == structural_script &&
			table_exists(base_opts)) {
			return {
				ok: true,
				unchanged: true,
				rules: structural_script,
				output_path: out_path
			};
		}
	}

	let preserved_dom = base_opts.preserved_dom_sets;
	if (preserved_dom == null) {
		let target_dom_sets = base_opts.target_dom_sets ?? collect_target_dom_sets(base_opts);
		preserved_dom = snapshot_dynamic_dom_sets({ ...base_opts, target_dom_sets: target_dom_sets });
	}

	let preserved_counters = base_opts.preserved_counters;
	if (preserved_counters == null && base_opts.reset_counters !== true) {
		let c = get_counters(base_opts);
		if (c?.ok === true) {
			preserved_counters = {
				tcp_proxied: [ c.tcp_packets, c.tcp_bytes ],
				udp_proxied: [ c.udp_packets, c.udp_bytes ],
				acl_blocked: [ c.acl_blocked_packets, c.acl_blocked_bytes ],
				lockdown_dropped: [ c.lockdown_rejected_packets, c.lockdown_rejected_bytes ]
			};
		}
	}

	let has_dom = (type(preserved_dom) == 'object' && length(keys(preserved_dom)) > 0);
	let has_ctrs = has_nonzero_counters(preserved_counters);
	let live_script = (has_dom || has_ctrs)
		? generate_rules({
			...base_opts,
			preserved_dom_sets: preserved_dom,
			preserved_counters: preserved_counters
		})
		: structural_script;

	let tmp_path = common.next_tmp_path(out_path);
	if (!common.atomic_write(tmp_path, live_script, 0600)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage nftables rules at %s', tmp_path)
		};
	}

	let nft_bin = get_nft_bin(base_opts);
	let res = run_nft_cmd([ nft_bin, '-f', tmp_path ], base_opts);
	fs.unlink(tmp_path);
	if (res.rc != 0) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft exited with code %d', res.rc),
			rules: live_script,
			output_path: out_path
		};
	}

	if (!common.atomic_write(out_path, structural_script, 0600)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit nftables rules to %s', out_path),
			rules: live_script,
			output_path: out_path
		};
	}

	if (list_sets_path != null)
		fs.unlink(list_sets_path);
	if (wan_sets_path != null)
		fs.unlink(wan_sets_path);

	return { ok: true, unchanged: false, rules: live_script, output_path: out_path };
}

function build_emergency_lockdown_rules() {
	return join('\n', [
		'table inet nimbus',
		'delete table inet nimbus',
		'',
		'table inet nimbus {',
		'\tcounter lockdown_dropped {}',
		'',
		'\tchain forward_lockdown {',
		'\t\ttype filter hook forward priority filter - 1; policy accept;',
		'\t\tct status dnat return',
		'\t\tct direction reply return',
		'\t\tmeta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return',
		'\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return',
		'\t\tip6 daddr { fc00::/7, fe80::/10, ff00::/8 } return',
		'\t\tcounter name "lockdown_dropped" reject with icmpx type admin-prohibited',
		'\t}',
		'}',
		''
	]);
}

function apply_emergency_lockdown(opts) {
	let options = opts || {};
	let script = build_emergency_lockdown_rules();
	let out_path = options.output_path || common.RULES_NFT_FILE;

	if (options.dry_run === true) {
		if (!common.atomic_write(out_path, script, 0600)) {
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: sprintf('failed to write emergency lockdown rules to %s', out_path)
			};
		}
		return { ok: true, rules: script, output_path: out_path, emergency: true };
	}

	let tmp_path = common.next_tmp_path(out_path);
	if (!common.atomic_write(tmp_path, script, 0600)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage emergency lockdown rules at %s', tmp_path)
		};
	}

	let nft_bin = get_nft_bin(options);
	let argv = options.check_only
		? [ nft_bin, '-c', '-f', tmp_path ]
		: [ nft_bin, '-f', tmp_path ];
	let res = run_nft_cmd(argv, options);
	if (res.rc != 0) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft emergency lockdown exited with code %d', res.rc),
			rules: script,
			output_path: out_path
		};
	}

	if (!fs.rename(tmp_path, out_path)) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit emergency lockdown rules to %s', out_path),
			rules: script,
			output_path: out_path
		};
	}

	if (!options.check_only) {
		let run_dir = fs.dirname(out_path);
		let list_sets_path = options.list_sets_file || options.list_sets_path ||
			((run_dir && run_dir != '.') ? (run_dir + '/list_sets.nft') : null);
		let wan_sets_path = options.wan_sets_file || options.wan_sets_path ||
			((run_dir && run_dir != '.') ? (run_dir + '/wan_sets.nft') : null);
		if (list_sets_path != null)
			fs.unlink(list_sets_path);
		if (wan_sets_path != null)
			fs.unlink(wan_sets_path);
	}

	return { ok: true, rules: script, output_path: out_path, emergency: true };
}

function apply_lockdown(opts) {
	let options = { ...(opts || {}), mode: 'lockdown' };
	return apply_rules(options);
}

function delete_table(opts) {
	let options = opts || {};
	if (options.dry_run === true)
		return { ok: true };

	let tmp_dir = getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);
	_nft_seq++;
	let pid = fs.readlink('/proc/self') || '0';
	let del_path = sprintf('%s/nimbus-del.%s.%d.nft', tmp_dir, pid, _nft_seq);
	if (!common.atomic_write(del_path, 'table inet nimbus\ndelete table inet nimbus\n', 0600)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage delete script at %s', del_path)
		};
	}

	let nft_bin = get_nft_bin(options);
	let res = run_nft_cmd([ nft_bin, '-f', del_path ], options);
	fs.unlink(del_path);

	if (res.rc != 0) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft delete table exited with code %d', res.rc)
		};
	}

	return { ok: true };
}

function is_reloadable_set_name(name) {
	if (type(name) != 'string')
		return false;
	return (match(name, /^(lan_ifaces|(lan|wan|fakeip|src_[A-Za-z0-9_]+)_(v4|v6))$/) != null);
}

function sanitize_set_elements(set_name, raw_list, trusted) {
	if (trusted === true)
		return (type(raw_list) == 'array') ? raw_list : [];
	if (set_name == 'lan_ifaces')
		return filter_ifname_list(raw_list);
	if (match(set_name, /^src_[A-Za-z0-9_]+_v4$/))
		return filter_source_ip_list(raw_list, 4);
	if (match(set_name, /^src_[A-Za-z0-9_]+_v6$/))
		return filter_source_ip_list(raw_list, 6);
	if (match(set_name, /_v4$/))
		return filter_ip_list(raw_list, 4);
	if (match(set_name, /_v6$/))
		return filter_ip_list(raw_list, 6);
	return [];
}

function build_set_reload_parts(sets_map, opts) {
	let options = opts || {};
	let trusted = (options.trusted === true);
	let input = (type(sets_map) == 'object') ? sets_map : {};
	let target_names = [];
	let sorted_keys = sort([ ...keys(input) ]);
	for (let sname in sorted_keys) {
		if (is_reloadable_set_name(sname))
			push(target_names, sname);
	}

	let combined_lines = [];
	let flush_lines = [];
	let add_lines = [];
	let sanitized_counts = {};
	for (let sname in target_names) {
		let fl = sprintf('flush set inet nimbus %s', sname);
		push(combined_lines, fl);
		push(flush_lines, fl);
		let elems = sanitize_set_elements(sname, input[sname], trusted);
		sanitized_counts[sname] = length(elems);
		if (length(elems) > 0) {
			let formatted = [];
			let quote = (sname == 'lan_ifaces');
			for (let el in elems)
				push(formatted, quote ? sprintf('"%s"', el) : ('' + el));
			let al = sprintf('add element inet nimbus %s { %s }', sname, format_element_chunks(formatted, '\t'));
			push(combined_lines, al);
			push(add_lines, al);
		}
	}

	return {
		target_names: target_names,
		script: (length(combined_lines) > 0) ? (join('\n', combined_lines) + '\n') : '',
		flush_script: (length(flush_lines) > 0) ? (join('\n', flush_lines) + '\n') : '',
		add_script: (length(add_lines) > 0) ? (join('\n', add_lines) + '\n') : null,
		counts: sanitized_counts
	};
}

function build_set_reload_script(sets_map, opts) {
	return build_set_reload_parts(sets_map, opts).script;
}

function reload_sets(sets_map, opts) {
	let options = opts || {};
	let parts = build_set_reload_parts(sets_map, options);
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

	let tmp_path = common.next_tmp_path(out_path);
	if (!common.atomic_write(tmp_path, script, 0600)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to stage nftables set script at %s', tmp_path)
		};
	}

	let nft_bin = get_nft_bin(options);
	let argv = options.check_only
		? [ nft_bin, '-c', '-f', tmp_path ]
		: [ nft_bin, '-f', tmp_path ];
	let res = run_nft_cmd(argv, options);

	// Fallback for Linux 5.15 nft_rbtree single-batch flush+add EEXIST/interval edge case
	if (res.rc != 0 && !options.check_only && parts.add_script != null) {
		let err_lc = lc(res.output || '');
		if (index(err_lc, 'file exists') >= 0 || index(err_lc, 'interval') >= 0) {
			let flush_tmp = common.next_tmp_path(out_path + '.flush');
			let add_tmp = common.next_tmp_path(out_path + '.add');
			if (common.atomic_write(flush_tmp, parts.flush_script, 0600) &&
				common.atomic_write(add_tmp, parts.add_script, 0600)) {
				let r_fl = run_nft_cmd([ nft_bin, '-f', flush_tmp ], options);
				if (r_fl.rc == 0)
					res = run_nft_cmd([ nft_bin, '-f', add_tmp ], options);
			}
			fs.unlink(flush_tmp);
			fs.unlink(add_tmp);
		}
	}

	if (res.rc != 0) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: length(res.output) > 0 ? res.output : sprintf('nft set reload exited with code %d', res.rc),
			script: script,
			output_path: out_path
		};
	}

	if (!fs.rename(tmp_path, out_path)) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to commit nftables set script to %s', out_path),
			script: script,
			output_path: out_path
		};
	}

	return { ok: true, unchanged: false, script: script, output_path: out_path, counts: parts.counts };
}

function reload_iface_sets(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let net_ctx = resolve_network_context(uci_data, options);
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

function device_pattern_matches(pat, dev) {
	if (type(pat) != 'string' || type(dev) != 'string')
		return false;
	if (pat == dev)
		return true;
	if (length(pat) > 1 && substr(pat, -1) == '*') {
		let prefix = substr(pat, 0, length(pat) - 1);
		return (substr(dev, 0, length(prefix)) == prefix);
	}
	return false;
}

function check_fw4_lan_input(uci_cfg, opts) {
	let options = opts || {};
	let nimbus_uci = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let g = nimbus_uci?.global || {};
	let d = nimbus_uci?.dns || {};
	let topology = (g.topology == 'side') ? 'side' : 'main';
	let ipv6_enable = (g.ipv6_enable != '0');
	let lan_names = to_list(g.lan_interfaces, [ 'lan' ]);
	let net_ctx = resolve_network_context(nimbus_uci, options);
	let fw_uci = options.firewall_uci || common.uci_get_all('firewall', options.uci_confdir, options.uci_savedir);
	let warnings = [];

	if (type(fw_uci) == 'object') {
		let default_input = 'ACCEPT';
		let syn_flood = false;
		let drop_invalid = false;
		let has_fw_config = false;
		let covered_lan = {};
		let any_lan_zone_matched = false;
		let any_lan_zone_unmasq = false;

		for (let k, sec in fw_uci) {
			if (type(sec) != 'object')
				continue;
			if (sec['.type'] == 'defaults') {
				has_fw_config = true;
				if (sec.input != null && length(trim('' + sec.input)) > 0)
					default_input = uc(trim('' + sec.input));
				if (sec.syn_flood == '1' || sec.synflood_protect == '1')
					syn_flood = true;
				if (sec.drop_invalid == '1')
					drop_invalid = true;
			}
		}

		for (let k, sec in fw_uci) {
			if (type(sec) != 'object' || sec['.type'] != 'zone')
				continue;
			if (sec.enabled == '0' || sec.enabled === false)
				continue;

			has_fw_config = true;
			let zname = sec.name || k;
			let has_explicit_binding = (sec.network != null || sec.device != null || sec.subnet != null);
			let nets = to_list(sec.network, (!has_explicit_binding && type(sec.name) == 'string') ? [ sec.name ] : []);
			let devs = to_list(sec.device, []);
			let matched_lan = false;
			for (let ln in lan_names) {
				if (index(nets, ln) >= 0) {
					covered_lan[ln] = true;
					matched_lan = true;
					continue;
				}
				if (length(devs) > 0) {
					let ln_devs = (length(lan_names) == 1)
						? net_ctx.lan_ifaces
						: resolve_network_context({
							global: { topology: topology, lan_interfaces: [ ln ] }
						}, options).lan_ifaces;
					let dev_hit = false;
					for (let dev in ln_devs) {
						for (let dpat in devs) {
							if (device_pattern_matches(dpat, dev) || device_pattern_matches(dpat, ln)) {
								dev_hit = true;
								break;
							}
						}
						if (dev_hit)
							break;
					}
					if (dev_hit) {
						covered_lan[ln] = true;
						matched_lan = true;
					}
				}
			}
			if (!matched_lan)
				continue;

			any_lan_zone_matched = true;
			if (sec.masq != '1')
				any_lan_zone_unmasq = true;

			let policy = uc(trim('' + ((sec.input != null && length(trim('' + sec.input)) > 0) ? sec.input : default_input)));
			if (policy != 'ACCEPT') {
				push(warnings, sprintf(
					'fw4 zone "%s" has input policy "%s" (expected ACCEPT); TCP REDIRECT, UDP TPROXY, and DNS hijack traffic may be blocked',
					zname, policy
				));
			}
		}

		if (has_fw_config && default_input != 'ACCEPT') {
			for (let ln in lan_names) {
				if (!exists(covered_lan, ln)) {
					push(warnings, sprintf(
						'LAN interface "%s" is not assigned to any fw4 zone while defaults.input is "%s" (expected ACCEPT); TCP REDIRECT, UDP TPROXY, and DNS hijack traffic may be blocked',
						ln, default_input
					));
				}
			}
		}

		if (syn_flood) {
			push(warnings,
				'fw4 defaults.syn_flood="1" (25/s burst 50) applies to LAN TCP REDIRECT connections entering INPUT; consider disabling syn_flood or raising synflood_rate/burst if high-concurrency LAN traffic experiences stalls'
			);
		}

		if (topology == 'side' && drop_invalid && (!any_lan_zone_matched || any_lan_zone_unmasq)) {
			push(warnings,
				'side-router mode with fw4 defaults.drop_invalid="1" and unmasqueraded LAN zone drops asymmetric bypassed TCP connections as ct state invalid; disable drop_invalid or enable masquerading on the LAN zone'
			);
		}
	}

	let hijack_lan_dns = (d.hijack_lan_dns == '1' || d.hijack_lan_dns === 1 || d.hijack_lan_dns === true);
	if (hijack_lan_dns && ipv6_enable && length(net_ctx.lan_v6) == 0) {
		let dhcp_uci = options.dhcp_uci || common.uci_get_all('dhcp', options.uci_confdir, options.uci_savedir);
		if (type(dhcp_uci) == 'object') {
			for (let k, sec in dhcp_uci) {
				if (type(sec) == 'object' && sec['.type'] == 'dnsmasq') {
					if (sec.disabled == '1' || sec.disabled === true)
						continue;
					if (sec.localservice != '0') {
						push(warnings,
							'dns.hijack_lan_dns="1" with ipv6_enable="1" while LAN has no IPv6 prefix and dnsmasq localservice="1": hijacked IPv6 GUA DNS queries may be dropped by dnsmasq unless LAN has an IPv6 prefix or localservice is set to 0'
						);
					}
					break;
				}
			}
		}
	}

	return warnings;
}

const build_rules_nft = generate_rules;

export {
	sanitize_set_token,
	make_src_set_names,
	make_rule_set_names,
	make_dom_set_names,
	is_valid_ifname,
	classify_ip_or_cidr,
	filter_source_ip_list,
	resolve_network_context,
	resolve_skgid,
	parse_device_rules,
	parse_access_rules,
	has_active_list_rules,
	parse_port_elements,
	parse_dynamic_dom_snapshot,
	snapshot_dynamic_dom_sets,
	generate_rules,
	build_rules_nft,
	build_emergency_lockdown_rules,
	apply_rules,
	apply_lockdown,
	apply_emergency_lockdown,
	replay_rules_file,
	table_exists,
	delete_table,
	build_set_reload_script,
	reload_sets,
	reload_iface_sets,
	parse_set_elem_count,
	parse_counters,
	get_counters,
	check_fw4_lan_input
};
