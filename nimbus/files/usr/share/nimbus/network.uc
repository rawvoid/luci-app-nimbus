'use strict';

import * as fs from 'fs';
import * as ubus from 'ubus';
import * as common from 'common';

const DYNAMIC_WAN_PROTOS = [ 'pppoe', 'dhcp', 'dhcpv6', 'qmi', 'ncm', 'mbim', 'wwan' ];
const TUNNEL_PROTOS = [ 'wireguard', 'tun', 'gre', 'vti' ];
const PROC_ROUTE_PATH = '/proc/net/route';

function extract_uci_list(val) {
	if (val == null || val === '')
		return [];
	let items = (type(val) == 'array') ? val : [ val ];
	let out = [];
	for (let item in items) {
		if (item == null)
			continue;
		let s = trim('' + item);
		if (length(s) > 0)
			common.push_unique(out, s);
	}
	return out;
}

function is_fw_enabled(sec) {
	return (type(sec) == 'object' && sec.enabled != '0' && sec.enabled !== 0 && sec.enabled !== false);
}

function is_net_enabled(sec) {
	return (type(sec) == 'object' && sec.disabled != '1' && sec.disabled !== 1 && sec.disabled !== true);
}

function is_valid_uci_iface(name) {
	if (type(name) != 'string')
		return false;
	let s = trim(name);
	if (length(s) < 1 || length(s) > 64 || s == '.' || s == '..')
		return false;
	return (match(s, /^[A-Za-z0-9_.+-]+$/) != null);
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
	for (let item in common.to_list(list, [])) {
		if (is_valid_ifname(item))
			common.push_unique(out, trim(item));
	}
	return out;
}

function classify_ip_or_cidr(text) {
	let p = common.parse_ip_or_cidr_token(text);
	if (!p)
		return null;
	let max_p = (p.family == 4) ? 32 : 128;
	let val = (p.has_prefix && p.prefix == max_p)
		? sprintf('%s/%d', p.normalized, p.prefix)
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
	for (let item in common.to_list(list, [])) {
		let c = classify_ip_or_cidr('' + item);
		if (c && c.family == family)
			common.push_unique(out, c.value);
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

function is_ipv6_link_local(c) {
	return !!(c && c.family == 6 && type(c.bytes) == 'array' && length(c.bytes) == 16 &&
		c.bytes[0] == 0xfe && (c.bytes[1] & 0xc0) == 0x80);
}

function get_zone_networks(sec) {
	if (type(sec) != 'object')
		return [];
	let has_explicit = (sec.network != null || sec.device != null || sec.subnet != null);
	let zname = (type(sec.name) == 'string') ? trim(sec.name) : '';
	let raw = common.to_list(sec.network, (!has_explicit && length(zname) > 0) ? [ zname ] : []);
	let out = [];
	for (let n in raw) {
		if (n != 'loopback')
			common.push_unique(out, n);
	}
	return out;
}

function validate_lan_interfaces(uci_cfg) {
	let items = extract_uci_list(uci_cfg?.global?.lan_interfaces);
	for (let s in items) {
		if (!is_valid_uci_iface(s)) {
			return {
				ok: false,
				code: common.ERR_VALIDATE_FAILED,
				error: sprintf('invalid global.lan_interfaces entry "%s": must be 1-64 characters matching [A-Za-z0-9_.+-]', s)
			};
		}
	}
	return { ok: true, names: items };
}

function load_ubus_ifaces(opts) {
	let options = opts || {};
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
	let out = {};
	if (type(dump?.interface) == 'array') {
		for (let item in dump.interface) {
			if (type(item) == 'object' && type(item.interface) == 'string')
				out[item.interface] = item;
		}
	}
	return out;
}

function resolve_lan_interfaces(uci_cfg, opts) {
	let options = opts || {};
	let explicit = [];
	for (let item in extract_uci_list(options.lan_interfaces ?? uci_cfg?.global?.lan_interfaces)) {
		if (is_valid_uci_iface(item))
			common.push_unique(explicit, item);
	}
	if (length(explicit) > 0)
		return { names: explicit, explicit: true };

	let fw_uci = options.firewall_uci;
	if (type(fw_uci) != 'object' && options.skip_network_uci !== true)
		fw_uci = common.uci_get_all('firewall', options.uci_confdir, options.uci_savedir);

	if (type(fw_uci) == 'object') {
		let z_lan = [];
		for (let k, sec in fw_uci) {
			if (!is_fw_enabled(sec) || sec['.type'] != 'zone')
				continue;
			if (lc(trim('' + (sec.name || k))) != 'lan')
				continue;
			for (let n in get_zone_networks(sec))
				common.push_unique(z_lan, n);
		}
		if (length(z_lan) > 0)
			return { names: z_lan, explicit: false };
	}

	return { names: [ 'lan' ], explicit: false };
}

function resolve_uci_iface_devices(ifname, net_uci, depth) {
	if ((depth ?? 0) > 3 || type(net_uci) != 'object' || type(ifname) != 'string')
		return [];
	let sec = net_uci[ifname];
	if (type(sec) != 'object')
		return [];

	let out = [];
	for (let tok in common.to_list(sec.device || sec.ifname, [])) {
		if (substr(tok, 0, 1) == '@') {
			let target = substr(tok, 1);
			if (length(target) > 0 && target != ifname) {
				for (let sub in resolve_uci_iface_devices(target, net_uci, (depth ?? 0) + 1))
					common.push_unique(out, sub);
			}
		} else if (is_valid_ifname(tok)) {
			common.push_unique(out, trim(tok));
		}
	}
	return out;
}

function resolve_lan_devices(lan_names, net_uci, ubus_ifaces) {
	let out = [];
	for (let lname in lan_names) {
		let uitem = ubus_ifaces?.[lname];
		let resolved = false;
		if (type(uitem) == 'object') {
			let ldev = uitem.l3_device || uitem.device;
			if (is_valid_ifname(ldev)) {
				common.push_unique(out, trim(ldev));
				resolved = true;
			}
		}
		let sec = net_uci?.[lname];
		let has_uci_dev = (type(sec) == 'object' && length(common.to_list(sec.device || sec.ifname, [])) > 0);
		if (!resolved && has_uci_dev) {
			for (let d in resolve_uci_iface_devices(lname, net_uci, 0)) {
				common.push_unique(out, d);
				resolved = true;
			}
		}
		if (!resolved && !has_uci_dev) {
			let fb = (lname == 'lan') ? 'br-lan' : trim('' + lname);
			if (is_valid_ifname(fb))
				common.push_unique(out, fb);
		}
	}
	return (length(out) > 0) ? out : [ 'br-lan' ];
}

function collect_lan_aliases(lan_names, lan_ifaces, net_uci, ubus_ifaces) {
	let aliases = [];
	for (let ln in lan_names)
		common.push_unique(aliases, ln);

	if (type(net_uci) == 'object') {
		for (let ifname, sec in net_uci) {
			if (ifname == 'loopback' || !is_net_enabled(sec) || sec['.type'] != 'interface')
				continue;
			for (let tok in common.to_list(sec.device || sec.ifname, [])) {
				if (substr(tok, 0, 1) == '@' && index(lan_names, substr(tok, 1)) >= 0) {
					common.push_unique(aliases, ifname);
					break;
				}
			}
		}
	}

	for (let ifname, uitem in ubus_ifaces) {
		if (ifname == 'loopback' || type(uitem) != 'object')
			continue;
		let udev = trim('' + (uitem.l3_device || uitem.device || ''));
		if (is_valid_ifname(udev) && index(lan_ifaces, udev) >= 0)
			common.push_unique(aliases, ifname);
	}
	return aliases;
}

function collect_lan_prefixes(lan_alias_names, net_uci, ubus_ifaces) {
	let lan_v4 = [];
	let lan_v6 = [];

	for (let lname in lan_alias_names) {
		let uitem = ubus_ifaces?.[lname];
		let has_ubus = false;
		if (type(uitem) == 'object') {
			if (type(uitem['ipv4-address']) == 'array') {
				for (let a4 in uitem['ipv4-address']) {
					let c = classify_ip_or_cidr(sprintf('%s/%s', '' + a4?.address, '' + (a4?.mask ?? 24)));
					if (c && c.family == 4) {
						common.push_unique(lan_v4, c.value);
						has_ubus = true;
					}
				}
			}
			for (let k6 in [ 'ipv6-address', 'ipv6-prefix-assignment' ]) {
				if (type(uitem[k6]) != 'array')
					continue;
				for (let a6 in uitem[k6]) {
					let c = classify_ip_or_cidr(sprintf('%s/%s', '' + a6?.address, '' + (a6?.mask ?? 64)));
					if (c && c.family == 6) {
						common.push_unique(lan_v6, c.value);
						has_ubus = true;
					}
				}
			}
			if (uitem.up === true)
				has_ubus = true;
		}
		if (has_ubus)
			continue;

		let sec = net_uci?.[lname];
		if (type(sec) != 'object')
			continue;
		for (let ip4 in common.to_list(sec.ipaddr, [])) {
			let expr = (index(ip4, '/') >= 0)
				? ip4
				: sprintf('%s/%d', ip4, netmask_to_prefix(sec.netmask || '255.255.255.0') ?? 24);
			let c = classify_ip_or_cidr(expr);
			if (c && c.family == 4)
				common.push_unique(lan_v4, c.value);
		}
		for (let ip6 in common.to_list(sec.ip6addr, [])) {
			let c = classify_ip_or_cidr(ip6);
			if (c && c.family == 6)
				common.push_unique(lan_v6, c.value);
		}
	}

	return { lan_v4: lan_v4, lan_v6: lan_v6 };
}

function collect_wan_prefixes(wan_names, net_uci, ubus_ifaces) {
	let wan_v4 = [];
	let wan_v6 = [];

	for (let wname in wan_names) {
		let uitem = ubus_ifaces?.[wname];
		let has_ubus = false;
		if (type(uitem) == 'object') {
			if (type(uitem['ipv4-address']) == 'array') {
				for (let a4 in uitem['ipv4-address']) {
					let c = classify_ip_or_cidr('' + a4?.address);
					if (c && c.family == 4) {
						common.push_unique(wan_v4, c.value);
						has_ubus = true;
					}
				}
			}
			if (type(uitem['ipv6-address']) == 'array') {
				for (let a6 in uitem['ipv6-address']) {
					let c = classify_ip_or_cidr('' + a6?.address);
					if (c && c.family == 6 && !is_ipv6_link_local(c)) {
						common.push_unique(wan_v6, c.value);
						has_ubus = true;
					}
				}
			}
			for (let k6 in [ 'ipv6-prefix', 'ipv6-prefix-assignment' ]) {
				if (type(uitem[k6]) != 'array')
					continue;
				for (let p6 in uitem[k6]) {
					let c = classify_ip_or_cidr(sprintf('%s/%s', '' + p6?.address, '' + (p6?.mask ?? 64)));
					if (c && c.family == 6 && !is_ipv6_link_local(c)) {
						common.push_unique(wan_v6, c.value);
						has_ubus = true;
					}
				}
			}
			if (uitem.up === true)
				has_ubus = true;
		}
		if (has_ubus)
			continue;

		let sec = net_uci?.[wname];
		if (type(sec) != 'object')
			continue;
		for (let ip4 in common.to_list(sec.ipaddr, [])) {
			let c = classify_ip_or_cidr((index(ip4, '/') >= 0) ? split(ip4, '/')[0] : ip4);
			if (c && c.family == 4)
				common.push_unique(wan_v4, c.value);
		}
		for (let ip6 in common.to_list(sec.ip6addr, [])) {
			let c = classify_ip_or_cidr((index(ip6, '/') >= 0) ? split(ip6, '/')[0] : ip6);
			if (c && c.family == 6 && !is_ipv6_link_local(c))
				common.push_unique(wan_v6, c.value);
		}
		for (let p6 in common.to_list(sec.ip6prefix, [])) {
			let c = classify_ip_or_cidr(p6);
			if (c && c.family == 6 && !is_ipv6_link_local(c))
				common.push_unique(wan_v6, c.value);
		}
	}

	return { wan_v4: wan_v4, wan_v6: wan_v6 };
}

function collect_own_ips(ubus_ifaces, net_uci) {
	let own = {};
	for (let _, uitem in (ubus_ifaces || {})) {
		if (type(uitem) != 'object')
			continue;
		if (type(uitem['ipv4-address']) == 'array') {
			for (let a4 in uitem['ipv4-address']) {
				let b = iptoarr('' + (a4?.address ?? ''));
				if (b && length(b) == 4)
					own[arrtoip(b)] = true;
			}
		}
		for (let k6 in [ 'ipv6-address', 'ipv6-prefix-assignment' ]) {
			if (type(uitem[k6]) != 'array')
				continue;
			for (let a6 in uitem[k6]) {
				let b = iptoarr('' + (a6?.address ?? ''));
				if (b && length(b) == 16)
					own[arrtoip(b)] = true;
				let lb = iptoarr('' + (a6?.['local-address']?.address ?? ''));
				if (lb && length(lb) == 16)
					own[arrtoip(lb)] = true;
			}
		}
	}
	for (let _, sec in (net_uci || {})) {
		if (type(sec) != 'object')
			continue;
		for (let raw4 in common.to_list(sec.ipaddr, [])) {
			let b = iptoarr((index(raw4, '/') >= 0) ? split(raw4, '/')[0] : raw4);
			if (b && length(b) == 4)
				own[arrtoip(b)] = true;
		}
		for (let raw6 in common.to_list(sec.ip6addr, [])) {
			let b = iptoarr((index(raw6, '/') >= 0) ? split(raw6, '/')[0] : raw6);
			if (b && length(b) == 16)
				own[arrtoip(b)] = true;
		}
	}
	return own;
}

function parse_proc_default_routes(proc_path) {
	let raw = fs.readfile(proc_path);
	if (type(raw) != 'string' || length(raw) == 0)
		return [];
	let out = [];
	let lines = split(raw, '\n');
	for (let i = 1; i < length(lines); i++) {
		let cols = split(trim(lines[i]), /[ \t]+/);
		if (length(cols) < 8 || cols[0] == 'lo' || !is_valid_ifname(cols[0]))
			continue;
		if (cols[1] != '00000000' || cols[7] != '00000000')
			continue;
		let flags = int(cols[3], 16);
		if (common.isnan(flags) || (flags & 1) == 0)
			continue;
		push(out, { iface: null, dev: cols[0], metric: common.to_nonneg_int(cols[6]), family: 4 });
	}
	return out;
}

function collect_default_routes(ubus_ifaces, proc_routes) {
	let routes = [];
	let seen = {};
	for (let ifname, uitem in ubus_ifaces) {
		if (ifname == 'loopback' || type(uitem) != 'object' || uitem.up !== true || type(uitem.route) != 'array')
			continue;
		let dev = trim('' + (uitem.l3_device || uitem.device || ''));
		if (dev == 'lo')
			continue;
		let valid_dev = is_valid_ifname(dev) ? dev : null;
		for (let r in uitem.route) {
			if (type(r) != 'object')
				continue;
			let tbl = r.table;
			if (tbl != null && tbl != 254 && tbl != '254' && tbl != 'main')
				continue;
			if (r.mask != 0 && r.mask != '0')
				continue;
			let fam = (r.target == '0.0.0.0') ? 4 : ((r.target == '::' || r.target == '0:0:0:0:0:0:0:0') ? 6 : 0);
			if (fam == 0)
				continue;
			push(routes, { iface: ifname, dev: valid_dev, metric: common.to_nonneg_int(r.metric), family: fam });
			if (valid_dev)
				seen[valid_dev + ':' + fam] = true;
		}
	}
	for (let pr in (proc_routes || [])) {
		let key = pr.dev + ':' + pr.family;
		if (!seen[key]) {
			seen[key] = true;
			push(routes, pr);
		}
	}
	sort(routes, (a, b) => (a.metric != b.metric) ? (a.metric - b.metric) : (a.family - b.family));
	return routes;
}

function detect_topology(default_routes, lan_ifaces, lan_alias_names, net_uci, opts) {
	if (opts?.topology == 'side' || opts?.topology == 'main')
		return opts.topology;
	if (length(default_routes) > 0) {
		for (let r in default_routes) {
			if ((r.dev != null && index(lan_ifaces, r.dev) >= 0) ||
				(r.iface != null && index(lan_alias_names, r.iface) >= 0))
				return 'side';
		}
		return 'main';
	}
	for (let lname in lan_alias_names) {
		let sec = net_uci?.[lname];
		if (!is_net_enabled(sec) || sec.defaultroute == '0' || sec.defaultroute === false)
			continue;
		let proto = lc(trim('' + (sec.proto || '')));
		if ((type(sec.gateway) == 'string' && length(trim(sec.gateway)) > 0) ||
			(type(sec.ip6gw) == 'string' && length(trim(sec.ip6gw)) > 0) ||
			proto == 'dhcp' || proto == 'dhcpv6')
			return 'side';
	}
	return 'main';
}

function discover_wan_interfaces(topology, lan_names, lan_alias_names, lan_ifaces, default_routes, ubus_ifaces, net_uci, fw_uci, opts) {
	if (topology != 'main')
		return [];

	let wan_names = [];
	function is_lan_like(name) {
		if (type(name) != 'string' || length(name) == 0 || name == 'loopback' || index(lan_alias_names, name) >= 0)
			return true;
		let udev = trim('' + (ubus_ifaces[name]?.l3_device || ubus_ifaces[name]?.device || ''));
		return (is_valid_ifname(udev) && index(lan_ifaces, udev) >= 0);
	}
	function concrete_single_dev(val) {
		if (type(val) != 'string')
			return null;
		let s = trim(val);
		if (length(s) == 0 || substr(s, 0, 1) == '@' || index(s, ' ') >= 0)
			return null;
		return is_valid_ifname(s) ? s : null;
	}
	function add_wan(name) {
		let n = (type(name) == 'string') ? trim(name) : '';
		if (length(n) > 0 && !is_lan_like(n))
			common.push_unique(wan_names, n);
	}
	function add_wan_with_siblings(name) {
		let n = (type(name) == 'string') ? trim(name) : '';
		if (length(n) == 0 || is_lan_like(n))
			return;
		common.push_unique(wan_names, n);
		let v6_dyn = n + '_6';
		if (type(ubus_ifaces[v6_dyn]) == 'object')
			add_wan(v6_dyn);
		let base_devs = [];
		for (let raw_d in [ ubus_ifaces[n]?.device, ubus_ifaces[n]?.l3_device, net_uci?.[n]?.device, net_uci?.[n]?.ifname ]) {
			let cd = concrete_single_dev(raw_d);
			if (cd != null)
				common.push_unique(base_devs, cd);
		}
		if (length(base_devs) > 0) {
			for (let ifname, uitem in ubus_ifaces) {
				if (ifname == n || type(uitem) != 'object')
					continue;
				let ud = concrete_single_dev(uitem.device);
				let ul = concrete_single_dev(uitem.l3_device);
				if ((ud != null && index(base_devs, ud) >= 0) || (ul != null && index(base_devs, ul) >= 0))
					add_wan(ifname);
			}
		}
		for (let ifname, sec in (net_uci || {})) {
			if (ifname == n || !is_net_enabled(sec) || sec['.type'] != 'interface')
				continue;
			if (index(common.to_list(sec.device || sec.ifname, []), '@' + n) >= 0) {
				add_wan(ifname);
			} else if (length(base_devs) > 0) {
				let sd = concrete_single_dev(sec.device || sec.ifname);
				if (sd != null && index(base_devs, sd) >= 0)
					add_wan(ifname);
			}
		}
	}

	if (opts?.wan_interfaces != null) {
		for (let w in common.to_list(opts.wan_interfaces, []))
			add_wan_with_siblings(w);
		return wan_names;
	}

	// 1. Default-route interfaces (metric-sorted), skipping tunnel protocols
	for (let r in default_routes) {
		if (r.iface == null)
			continue;
		let proto = lc(trim('' + (net_uci?.[r.iface]?.proto || ubus_ifaces[r.iface]?.proto || '')));
		if (index(TUNNEL_PROTOS, proto) >= 0)
			continue;
		add_wan_with_siblings(r.iface);
	}

	// 2. fw4 zones named 'wan' OR targeted by LAN forwarding AND masqueraded (never unmasqueraded iot/guest or unforwarded docker)
	if (type(fw_uci) == 'object') {
		let lan_zones = {};
		for (let k, sec in fw_uci) {
			if (!is_fw_enabled(sec) || sec['.type'] != 'zone')
				continue;
			let zname = trim('' + (sec.name || k));
			if (lc(zname) == 'lan') {
				lan_zones[zname] = true;
				continue;
			}
			for (let zn in get_zone_networks(sec)) {
				if (index(lan_names, zn) >= 0) {
					lan_zones[zname] = true;
					break;
				}
			}
		}
		let fwd_dests = {};
		for (let k, sec in fw_uci) {
			if (!is_fw_enabled(sec) || sec['.type'] != 'forwarding')
				continue;
			if (type(sec.src) == 'string' && lan_zones[trim(sec.src)] && type(sec.dest) == 'string')
				fwd_dests[trim(sec.dest)] = true;
		}
		for (let k, sec in fw_uci) {
			if (!is_fw_enabled(sec) || sec['.type'] != 'zone')
				continue;
			let zname = trim('' + (sec.name || k));
			if (lan_zones[zname])
				continue;
			let is_masq = (sec.masq == '1' || sec.masq === 1 || sec.masq === true);
			if (lc(zname) == 'wan' || (fwd_dests[zname] && is_masq)) {
				for (let wn in get_zone_networks(sec))
					add_wan_with_siblings(wn);
			}
		}
	}

	// 3. Cold-boot / no-fw4 fallback when no WAN found yet
	if (length(wan_names) == 0) {
		for (let ifname, sec in (net_uci || {})) {
			if (!is_net_enabled(sec) || sec['.type'] != 'interface' || is_lan_like(ifname))
				continue;
			let proto = lc(trim('' + (sec.proto || '')));
			if (index(DYNAMIC_WAN_PROTOS, proto) >= 0 ||
				(type(sec.gateway) == 'string' && length(trim(sec.gateway)) > 0) ||
				(type(sec.ip6gw) == 'string' && length(trim(sec.ip6gw)) > 0))
				add_wan_with_siblings(ifname);
		}
		for (let conv in [ 'wan', 'wan6' ]) {
			if ((is_net_enabled(net_uci?.[conv]) && net_uci[conv]['.type'] == 'interface') || type(ubus_ifaces[conv]) == 'object')
				add_wan_with_siblings(conv);
		}
	}

	return wan_names;
}

function resolve_context(uci_cfg, opts) {
	let options = opts || {};
	if (type(options.net_ctx) == 'object' &&
		(options.topology == null || options.topology == options.net_ctx.topology) &&
		options.lan_interfaces == null &&
		options.lan_ifaces == null &&
		options.wan_interfaces == null &&
		options.lan_v4 == null &&
		options.lan_v6 == null &&
		options.wan_v4 == null &&
		options.wan_v6 == null)
		return options.net_ctx;

	let ubus_ifaces = load_ubus_ifaces(options);
	let net_uci = (type(options.network_uci) == 'object')
		? options.network_uci
		: ((options.skip_network_uci === true) ? {} : common.uci_get_all('network', options.uci_confdir, options.uci_savedir));
	let fw_uci = (type(options.firewall_uci) == 'object')
		? options.firewall_uci
		: ((options.skip_network_uci === true) ? {} : common.uci_get_all('firewall', options.uci_confdir, options.uci_savedir));

	let lan_info = resolve_lan_interfaces(uci_cfg, { ...options, firewall_uci: fw_uci });
	let lan_names = lan_info.names;
	let opt_lan_ifaces = (options.lan_ifaces != null) ? filter_ifname_list(options.lan_ifaces) : null;
	let lan_ifaces = (opt_lan_ifaces != null)
		? ((length(opt_lan_ifaces) > 0) ? opt_lan_ifaces : [ 'br-lan' ])
		: resolve_lan_devices(lan_names, net_uci, ubus_ifaces);
	let lan_alias_names = collect_lan_aliases(lan_names, lan_ifaces, net_uci, ubus_ifaces);

	let proc_routes = [];
	let proc_path = options.proc_route_path;
	if (proc_path === false)
		proc_path = null;
	else if (proc_path === true || (proc_path == null && options.ubus_dump == null && options.skip_ubus !== true))
		proc_path = PROC_ROUTE_PATH;
	if (type(proc_path) == 'string' && length(proc_path) > 0)
		proc_routes = parse_proc_default_routes(proc_path);

	let default_routes = collect_default_routes(ubus_ifaces, proc_routes);
	let topology = detect_topology(default_routes, lan_ifaces, lan_alias_names, net_uci, options);
	let wan_names = discover_wan_interfaces(
		topology, lan_names, lan_alias_names, lan_ifaces,
		default_routes, ubus_ifaces, net_uci, fw_uci, options
	);

	let lp = collect_lan_prefixes(lan_alias_names, net_uci, ubus_ifaces);
	let wp = (topology == 'main') ? collect_wan_prefixes(wan_names, net_uci, ubus_ifaces) : { wan_v4: [], wan_v6: [] };

	let unknown_lan = [];
	if (lan_info.explicit && (length(keys(ubus_ifaces)) > 0 || length(keys(net_uci)) > 0)) {
		for (let ln in lan_names) {
			if (type(ubus_ifaces[ln]) != 'object' && net_uci[ln]?.['.type'] != 'interface')
				common.push_unique(unknown_lan, ln);
		}
	}

	return {
		topology: topology,
		lan_interfaces: lan_names,
		lan_aliases: lan_alias_names,
		wan_interfaces: wan_names,
		lan_ifaces: lan_ifaces,
		lan_v4: (options.lan_v4 != null) ? filter_ip_list(options.lan_v4, 4) : lp.lan_v4,
		lan_v6: (options.lan_v6 != null) ? filter_ip_list(options.lan_v6, 6) : lp.lan_v6,
		wan_v4: (topology == 'main') ? ((options.wan_v4 != null) ? filter_ip_list(options.wan_v4, 4) : wp.wan_v4) : [],
		wan_v6: (topology == 'main') ? ((options.wan_v6 != null) ? filter_ip_list(options.wan_v6, 6) : wp.wan_v6) : [],
		unknown_lan_interfaces: unknown_lan,
		ubus_ifaces: ubus_ifaces,
		net_uci: net_uci,
		fw_uci: fw_uci
	};
}

function validate_upstream_dns_ip(raw_ip, own_ips, kernel_ipv6) {
	if (type(raw_ip) != 'string')
		return null;
	let s = trim(raw_ip);
	if (length(s) == 0 || index(s, '%') >= 0 || index(s, '/') >= 0 || match(s, /[ \t\r\n]/))
		return null;

	let bytes = iptoarr(s);
	if (!bytes)
		return null;

	if (length(bytes) == 4) {
		if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224)
			return null;
		if (bytes[0] == 169 && bytes[1] == 254)
			return null;
		let canon = arrtoip(bytes);
		if (own_ips && exists(own_ips, canon))
			return null;
		return { family: 4, ip: canon };
	}

	if (length(bytes) == 16) {
		if (kernel_ipv6 === false)
			return null;
		let all_zero = true;
		for (let i = 0; i < 15; i++) {
			if (bytes[i] != 0) {
				all_zero = false;
				break;
			}
		}
		if (all_zero && (bytes[15] == 0 || bytes[15] == 1))
			return null;
		if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
			return null;
		if (bytes[0] == 0xff)
			return null;
		let canon = arrtoip(bytes);
		if (own_ips && exists(own_ips, canon))
			return null;
		return { family: 6, ip: canon };
	}

	return null;
}

function resolve_wan_upstream_dns(uci_cfg, opts) {
	let options = opts || {};
	let kernel_ipv6 = common.has_kernel_ipv6(options);
	let net_ctx = resolve_context(uci_cfg, options);
	let topology = net_ctx.topology;
	let lan_names = net_ctx.lan_aliases;
	let wan_names = net_ctx.wan_interfaces;
	let ubus_ifaces = net_ctx.ubus_ifaces || {};
	let own_ips = collect_own_ips(ubus_ifaces, net_ctx.net_uci);
	let lan_v4_tbl = common.build_cidr_table(net_ctx.lan_v4 || []);
	let lan_v6_tbl = common.build_cidr_table(net_ctx.lan_v6 || []);

	let candidates = [];
	let seen_cand = {};
	function add_candidate(raw_ip, iface_name) {
		let s = trim('' + (raw_ip ?? ''));
		if (length(s) == 0 || exists(seen_cand, s))
			return;
		seen_cand[s] = true;
		push(candidates, { ip: s, iface: iface_name || null });
	}

	if (type(options.wan_dns_servers) == 'array') {
		for (let c in options.wan_dns_servers)
			add_candidate(c, options.wan_dns_interface || 'wan');
	} else {
		let primary_ifaces = (topology == 'side') ? [ ...lan_names, ...wan_names ] : wan_names;
		for (let pname in primary_ifaces) {
			let uitem = ubus_ifaces[pname];
			if (uitem?.up !== true)
				continue;
			if (type(uitem?.['dns-server']) == 'array') {
				for (let ds in uitem['dns-server'])
					add_candidate(ds, pname);
			}
		}
		for (let ifname, uitem in ubus_ifaces) {
			if (ifname == 'loopback' || index(primary_ifaces, ifname) >= 0)
				continue;
			if (topology != 'side' && index(lan_names, ifname) >= 0)
				continue;
			if (uitem?.up === true && type(uitem?.['dns-server']) == 'array') {
				for (let ds in uitem['dns-server'])
					add_candidate(ds, ifname);
			}
		}
		let resolv_path = options.resolv_auto_path || '/tmp/resolv.conf.d/resolv.conf.auto';
		let rtxt = fs.readfile(resolv_path);
		if (type(rtxt) == 'string') {
			let cur_iface = null;
			for (let line in split(rtxt, '\n')) {
				let tline = trim(line);
				let mi = match(tline, /^#[ \t]*Interface[ \t]+([^ \t\r\n]+)/);
				if (mi) {
					cur_iface = mi[1];
					continue;
				}
				let m = match(tline, /^nameserver[ \t]+([^ \t\r\n#;]+)/);
				if (m) {
					if (topology != 'side' && cur_iface && index(lan_names, cur_iface) >= 0)
						continue;
					if (cur_iface && exists(ubus_ifaces, cur_iface) && ubus_ifaces[cur_iface]?.up !== true)
						continue;
					add_candidate(m[1], cur_iface || 'resolv.conf.auto');
				}
			}
		}
	}

	let safe_v4 = [];
	let safe_v6 = [];
	let iface_by_ip = {};
	for (let cand in candidates) {
		let v = validate_upstream_dns_ip(cand.ip, own_ips, kernel_ipv6);
		if (!v)
			continue;
		if (!exists(iface_by_ip, v.ip) && cand.iface)
			iface_by_ip[v.ip] = cand.iface;
		if (v.family == 4)
			common.push_unique(safe_v4, v.ip);
		else
			common.push_unique(safe_v6, v.ip);
	}

	let chosen = (length(safe_v4) > 0) ? safe_v4[0] : ((length(safe_v6) > 0) ? safe_v6[0] : null);
	let chosen_iface = chosen ? (iface_by_ip[chosen] ?? null) : null;
	let side_lan_risk = false;
	if (topology == 'side' && chosen) {
		let cb = iptoarr(chosen);
		if (cb && length(cb) == 4 && common.cidr_overlaps_table(cb, 32, lan_v4_tbl))
			side_lan_risk = true;
		else if (cb && length(cb) == 16 && common.cidr_overlaps_table(cb, 128, lan_v6_tbl))
			side_lan_risk = true;
	}

	return {
		server: chosen,
		interface: chosen_iface,
		candidates_v4: safe_v4,
		candidates_v6: safe_v6,
		side_lan_risk: side_lan_risk
	};
}

export {
	is_valid_uci_iface,
	is_valid_ifname,
	filter_ifname_list,
	classify_ip_or_cidr,
	filter_ip_list,
	get_zone_networks,
	validate_lan_interfaces,
	resolve_lan_interfaces,
	resolve_lan_devices,
	collect_own_ips,
	validate_upstream_dns_ip,
	resolve_wan_upstream_dns,
	resolve_context
};
