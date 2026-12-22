'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cc from 'config_composer';
import * as net from 'network';
import * as ac from 'access_config';

const VALID_LOG_LEVELS = [
	'trace',
	'debug',
	'info',
	'warn',
	'error',
	'fatal',
	'panic'
];

const CHECK_TIMEOUT_MS = 15000;
const NON_REMOTE_OUTBOUND_TYPES = [ 'direct', 'block', 'dns', 'selector', 'urltest' ];

function fail(code, error, warnings) {
	return common.fail(code || common.ERR_VALIDATE_FAILED, error, { warnings: warnings || [] });
}

function parse_port(val, fallback) {
	if (val == null || val === '')
		return fallback;

	if (type(val) == 'int')
		return (val >= 1 && val <= 65535) ? val : null;

	if (type(val) != 'string')
		return null;

	let s = trim(val);
	if (!match(s, /^[0-9]+$/))
		return null;

	let n = int(s, 10);
	if (common.isnan(n) || n < 1 || n > 65535)
		return null;

	return n;
}

function is_valid_cidr(cidr, family) {
	if (type(cidr) != 'string')
		return false;

	let parts = split(trim(cidr), '/');
	if (length(parts) != 2)
		return false;

	let ip_bytes = iptoarr(parts[0]);
	if (!ip_bytes)
		return false;

	if (!match(parts[1], /^[0-9]+$/))
		return false;

	let prefix = int(parts[1], 10);
	if (common.isnan(prefix))
		return false;

	if (family == 4)
		return (length(ip_bytes) == 4 && prefix >= 1 && prefix <= 32);

	if (family == 6)
		return (length(ip_bytes) == 16 && prefix >= 1 && prefix <= 128);

	return false;
}

function supports_udp(inb) {
	if (!exists(inb, 'network') || inb.network == null || inb.network === '')
		return true;

	if (type(inb.network) == 'string')
		return (inb.network == 'udp');

	if (type(inb.network) == 'array')
		return (index(inb.network, 'udp') >= 0);

	return false;
}

function is_loopback_addr(addr) {
	if (type(addr) != 'string')
		return false;
	let s = trim(addr);
	let b = iptoarr(s);
	if (!b)
		return false;
	if (length(b) == 4)
		return (b[0] == 127);
	if (length(b) == 16) {
		for (let i = 0; i < 15; i++) {
			if (b[i] != 0)
				return false;
		}
		return (b[15] == 1);
	}
	return false;
}

function is_wildcard_listen(addr) {
	if (addr == null || addr === '')
		return true;
	let s = trim('' + addr);
	return (s == '' || s == '0.0.0.0' || s == '::');
}

function is_ipv6_listen(addr) {
	return (type(addr) == 'string' && index(addr, ':') >= 0);
}

function is_ipv4_loopback_reachable(addr) {
	return (addr == '127.0.0.1' || addr == '0.0.0.0' || addr == '::');
}

function classify_core_release_type(version) {
	if (type(version) != 'string' || length(trim(version)) == 0)
		return 'unknown';
	let v = trim(version);
	if ((substr(v, 0, 1) == 'v' || substr(v, 0, 1) == 'V') && match(substr(v, 1), /^[0-9]/))
		v = substr(v, 1);
	if (match(v, /^[0-9]+\.[0-9]+\.[0-9]+(\+[0-9A-Za-z.-]+)?$/))
		return 'stable';
	if (match(v, /^[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+(\+[0-9A-Za-z.-]+)?$/))
		return 'prerelease';
	return 'unknown';
}

function probe_core_version(bin_path) {
	if (type(bin_path) != 'string' || length(bin_path) == 0)
		return fail(common.ERR_NOT_FOUND, 'No active sing-box core configured; please select or install one in Core Management');

	let st = fs.stat(bin_path);
	if (!st || st.type != 'file' || !fs.access(bin_path, 'x'))
		return fail(common.ERR_NOT_FOUND, sprintf('sing-box binary not found or not executable: %s', bin_path));

	let res = common.run_cmd_capture([ bin_path, 'version' ], 10000);
	if (res.rc != 0)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('sing-box version failed (rc=%d): %s', res.rc, res.output));

	let m = match(res.output, /sing-box[ \t]+version[ \t]+([^\r\n\t ]+)/);
	if (!m || length(m[1]) == 0)
		return fail(common.ERR_VALIDATE_FAILED, 'unable to parse sing-box version output');

	let ver = m[1];
	if ((substr(ver, 0, 1) == 'v' || substr(ver, 0, 1) == 'V') && match(substr(ver, 1), /^[0-9]/))
		ver = substr(ver, 1);

	let m_env = match(res.output, /Environment:[ \t]*([^\r\n]+)/);
	let m_rev = match(res.output, /Revision:[ \t]*([^\r\n]+)/);

	return {
		ok: true,
		version: ver,
		release_type: classify_core_release_type(ver),
		environment: m_env ? trim(m_env[1]) : null,
		revision: m_rev ? trim(m_rev[1]) : null
	};
}

function extract_fakeip(cfg) {
	let ipv4 = [];
	let ipv6 = [];
	let servers = cfg?.dns?.servers;

	if (type(servers) != 'array')
		return { ok: true, ipv4: ipv4, ipv6: ipv6 };

	for (let srv in servers) {
		if (type(srv) != 'object' || srv.type != 'fakeip')
			continue;

		if (exists(srv, 'inet4_range') && srv.inet4_range != null && srv.inet4_range !== '') {
			if (!is_valid_cidr(srv.inet4_range, 4))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid fakeip inet4_range: %s', '' + srv.inet4_range));
			common.push_unique(ipv4, trim(srv.inet4_range));
		}

		if (exists(srv, 'inet6_range') && srv.inet6_range != null && srv.inet6_range !== '') {
			if (!is_valid_cidr(srv.inet6_range, 6))
				return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid fakeip inet6_range: %s', '' + srv.inet6_range));
			common.push_unique(ipv6, trim(srv.inet6_range));
		}
	}

	return { ok: true, ipv4: ipv4, ipv6: ipv6 };
}

function parse_clash_controller(ctrl) {
	let s = trim(ctrl);
	let m6 = match(s, /^\[([^\]]+)\]:([0-9]+)$/);
	if (m6) {
		let p = parse_port(m6[2], null);
		if (p == null)
			return null;
		return { listen: length(m6[1]) > 0 ? m6[1] : '::', port: p };
	}

	let m4 = match(s, /^([^:]*):([0-9]+)$/);
	if (m4) {
		let p = parse_port(m4[2], null);
		if (p == null)
			return null;
		return { listen: length(m4[1]) > 0 ? m4[1] : '::', port: p };
	}

	return null;
}

function probe_apis_internal(cfg) {
	let sb = {
		detected: false,
		scheme: null,
		listen: null,
		port: null,
		has_secret: false,
		dashboard_enabled: false,
		dashboard_path: null,
		loopback_only: false,
		no_secret: false
	};
	let sb_secret = null;

	if (type(cfg?.services) == 'array') {
		for (let svc in cfg.services) {
			if (type(svc) != 'object' || svc.type != 'api')
				continue;

			let listen = (type(svc.listen) == 'string' && length(trim(svc.listen)) > 0)
				? trim(svc.listen)
				: '127.0.0.1';
			let port = parse_port(svc.listen_port, null);
			let has_tls = (type(svc.tls) == 'object' && svc.tls.enabled === true);
			let secret = (type(svc.secret) == 'string' && length(svc.secret) > 0) ? svc.secret : null;
			let has_secret = (secret != null);

			let dash_enabled = false;
			if (svc.dashboard === true)
				dash_enabled = true;
			else if (type(svc.dashboard) == 'string' && length(trim(svc.dashboard)) > 0)
				dash_enabled = true;
			else if (type(svc.dashboard) == 'object' && svc.dashboard.enabled === true)
				dash_enabled = true;

			let loopback = is_loopback_addr(listen);
			sb = {
				detected: true,
				scheme: has_tls ? 'https' : 'http',
				listen: listen,
				port: port,
				has_secret: has_secret,
				dashboard_enabled: dash_enabled,
				dashboard_path: dash_enabled ? '/dashboard/' : null,
				loopback_only: loopback,
				no_secret: (!loopback && !has_secret)
			};
			sb_secret = secret;
			break;
		}
	}

	let clash = {
		detected: false,
		listen: null,
		port: null,
		has_secret: false,
		external_ui: false,
		loopback_only: false,
		no_secret: false
	};
	let clash_secret = null;

	let ca = cfg?.experimental?.clash_api;
	if (type(ca) == 'object' && type(ca.external_controller) == 'string' && length(trim(ca.external_controller)) > 0) {
		let parsed = parse_clash_controller(ca.external_controller);
		if (parsed) {
			let secret = (type(ca.secret) == 'string' && length(ca.secret) > 0) ? ca.secret : null;
			let has_secret = (secret != null);
			let has_ui = (type(ca.external_ui) == 'string' && length(trim(ca.external_ui)) > 0);
			let loopback = is_loopback_addr(parsed.listen);
			clash = {
				detected: true,
				listen: parsed.listen,
				port: parsed.port,
				has_secret: has_secret,
				external_ui: has_ui,
				loopback_only: loopback,
				no_secret: (!loopback && !has_secret)
			};
			clash_secret = secret;
		}
	}

	return {
		apis: {
			singbox_api: sb,
			clash_api: clash
		},
		secrets: {
			singbox_api_secret: sb_secret,
			clash_api_secret: clash_secret
		}
	};
}

function probe_apis(cfg) {
	return probe_apis_internal(cfg).apis;
}

function extract_api_secrets(cfg) {
	return probe_apis_internal(cfg).secrets;
}

function inbound_has_tag(inbound_val, tag) {
	if (type(inbound_val) == 'string')
		return (inbound_val == tag);

	if (type(inbound_val) == 'array')
		return (index(inbound_val, tag) >= 0);

	return false;
}

function has_hijack_dns_for_tag(rules, tag) {
	if (type(rules) != 'array')
		return false;

	for (let r in rules) {
		if (type(r) != 'object')
			continue;

		if (r.action == 'hijack-dns' && inbound_has_tag(r.inbound, tag))
			return true;

		if (r.type == 'logical' && type(r.rules) == 'array' && has_hijack_dns_for_tag(r.rules, tag))
			return true;
	}

	return false;
}

function remap_rules_recursive(rules, stripped_tags, replacement) {
	let out = [];
	for (let r in rules) {
		if (type(r) != 'object')
			continue;

		if (r.type == 'logical' && type(r.rules) == 'array') {
			r.rules = remap_rules_recursive(r.rules, stripped_tags, replacement);
			if (length(r.rules) == 0)
				continue;
		}

		if (exists(r, 'inbound')) {
			if (type(r.inbound) == 'string') {
				if (index(stripped_tags, r.inbound) >= 0) {
					r.inbound = common.deep_clone(replacement);
				} else if (length(r.inbound) == 0) {
					continue;
				}
			} else if (type(r.inbound) == 'array') {
				let mapped = [];
				for (let tag in r.inbound) {
					if (type(tag) != 'string' || length(tag) == 0)
						continue;
					if (index(stripped_tags, tag) >= 0) {
						for (let rep in replacement)
							common.push_unique(mapped, rep);
					} else {
						common.push_unique(mapped, tag);
					}
				}
				if (length(mapped) == 0)
					continue;
				r.inbound = mapped;
			}
		}

		push(out, r);
	}
	return out;
}

function has_other_ipv6_inbound(inbounds, kind, skip_idx, expected_port) {
	for (let i = 0; i < length(inbounds); i++) {
		if (i == skip_idx)
			continue;
		let inb = inbounds[i];
		if (type(inb) != 'object' || inb.type != kind)
			continue;
		if (kind == 'tproxy' && !supports_udp(inb))
			continue;
		if (expected_port != null && parse_port(inb.listen_port, null) != expected_port)
			continue;
		if (is_ipv6_listen(inb.listen))
			return true;
	}
	return false;
}

function is_unset_mark_val(raw) {
	if (raw == null || raw === 0 || raw === '')
		return true;
	if (type(raw) == 'string') {
		let s = lc(trim(raw));
		return (s == '' || s == '0' || s == '0x0');
	}
	return false;
}

function parse_singbox_mark(val) {
	if (type(val) == 'int')
		return (val >= 1 && val <= 0xffffffff) ? val : null;
	if (type(val) != 'string')
		return null;
	let s = trim(val);
	let n = null;
	if (match(s, /^0[xX][0-9a-fA-F]+$/))
		n = int(s, 16);
	else if (match(s, /^[0-9]+$/))
		n = int(s, 10);
	else
		return null;
	return (!common.isnan(n) && n >= 1 && n <= 0xffffffff) ? n : null;
}

function audit_item_routing_mark(item, label, proxy_mark, effective_outbound_mark, proxy_local, warnings) {
	if (type(item) != 'object' || !exists(item, 'routing_mark') || is_unset_mark_val(item.routing_mark))
		return null;

	let parsed = parse_singbox_mark(item.routing_mark);
	if (parsed == null)
		return sprintf('%s has invalid routing_mark: %s', label, '' + item.routing_mark);

	if (parsed == proxy_mark) {
		return sprintf(
			'%s routing_mark (%s) collides with proxy.proxy_mark (%s), which would cause a policy-routing self-loop',
			label, common.format_hex_u32(parsed), common.format_hex_u32(proxy_mark)
		);
	}

	if (proxy_local && parsed != effective_outbound_mark) {
		push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf(
			'%s overrides routing_mark (%s != %s) while global.proxy_local="1"; ensure nimbus group skgid isolation is active to avoid outbound loops',
			label, common.format_hex_u32(parsed), common.format_hex_u32(effective_outbound_mark)
		)));
	}

	return null;
}

function audit_config_routing_marks(cfg, proxy_mark, effective_outbound_mark, proxy_local, warnings) {
	let array_groups = [
		[ cfg?.outbounds, 'outbound' ],
		[ cfg?.endpoints, 'endpoint' ],
		[ cfg?.dns?.servers, 'dns server' ],
		[ cfg?.http_clients, 'http_client' ],
		[ cfg?.certificate_providers, 'certificate_provider' ]
	];
	for (let grp in array_groups) {
		let arr = grp[0];
		let kind = grp[1];
		if (type(arr) != 'array')
			continue;
		for (let i = 0; i < length(arr); i++) {
			let item = arr[i];
			if (type(item) != 'object')
				continue;
			let tag = (type(item.tag) == 'string' && length(trim(item.tag)) > 0)
				? trim(item.tag)
				: sprintf('#%d', i);
			let err = audit_item_routing_mark(
				item, sprintf('%s "%s"', kind, tag),
				proxy_mark, effective_outbound_mark, proxy_local, warnings
			);
			if (err)
				return err;
		}
	}

	if (type(cfg?.ntp) == 'object') {
		let err = audit_item_routing_mark(
			cfg.ntp, 'ntp', proxy_mark, effective_outbound_mark, proxy_local, warnings
		);
		if (err)
			return err;
	}

	return null;
}

function has_domain_server_target(cfg) {
	if (type(cfg?.outbounds) == 'array') {
		for (let ob in cfg.outbounds) {
			if (type(ob) != 'object' || index(NON_REMOTE_OUTBOUND_TYPES, ob.type) >= 0)
				continue;
			if (type(ob.server) == 'string' && length(trim(ob.server)) > 0 && !iptoarr(trim(ob.server)))
				return true;
		}
	}
	if (type(cfg?.endpoints) == 'array') {
		for (let ep in cfg.endpoints) {
			if (type(ep) != 'object')
				continue;
			if (type(ep.server) == 'string' && length(trim(ep.server)) > 0 && !iptoarr(trim(ep.server)))
				return true;
			if (type(ep.peers) == 'array') {
				for (let peer in ep.peers) {
					if (type(peer?.address) == 'string' && length(trim(peer.address)) > 0 && !iptoarr(trim(peer.address)))
						return true;
				}
			}
		}
	}
	return false;
}

function compute_fakeip_acl_warnings(uci_cfg, fakeip, opts) {
	let options = opts || {};
	let out = [];
	if (type(fakeip) != 'object')
		return out;

	let d = uci_cfg?.dns || {};
	let acc_cfg = ac.parse_access_config(uci_cfg);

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

function normalize_cache_file(cfg, warnings) {
	let cf = cfg?.experimental?.cache_file;
	if (type(cf) != 'object' || cf.enabled !== true)
		return;
	if (cf.path != null && type(cf.path) != 'string')
		return;

	let raw_path = (type(cf.path) == 'string') ? trim(cf.path) : '';
	if (substr(raw_path, 0, 1) == '/') {
		cf.path = raw_path;
		return;
	}

	if (length(raw_path) > 0 && raw_path != common.CACHE_DB_NAME) {
		push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf(
			'experimental.cache_file.path "%s" normalized to "%s"',
			raw_path, common.CACHE_DB_NAME
		)));
	}
	cf.path = common.CACHE_DB_NAME;
}

function parse_transform_params(uci_cfg, options) {
	let g = uci_cfg?.global || {};
	let p = uci_cfg?.proxy || {};
	let d = uci_cfg?.dns || {};

	let proxy_mode = g.proxy_mode || 'tproxy_redirect';
	if (proxy_mode != 'tproxy_redirect')
		return fail(common.ERR_VALIDATE_FAILED, sprintf('unsupported proxy_mode "%s"', '' + proxy_mode));

	let outbound_mark = common.hex_u32_parse(p.outbound_mark ?? common.DEFAULT_OUTBOUND_MARK);
	if (outbound_mark == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid proxy.outbound_mark: %s', '' + p.outbound_mark));

	let proxy_mark = common.hex_u32_parse(p.proxy_mark ?? common.DEFAULT_PROXY_MARK);
	if (proxy_mark == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid proxy.proxy_mark: %s', '' + p.proxy_mark));

	if (outbound_mark == proxy_mark)
		return fail(common.ERR_VALIDATE_FAILED, 'proxy.outbound_mark and proxy.proxy_mark must not be equal');

	let cfg_redirect_port = parse_port(p.redirect_port, common.DEFAULT_REDIRECT_PORT);
	if (cfg_redirect_port == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid proxy.redirect_port: %s', '' + p.redirect_port));

	let cfg_tproxy_port = parse_port(p.tproxy_port, common.DEFAULT_TPROXY_PORT);
	if (cfg_tproxy_port == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid proxy.tproxy_port: %s', '' + p.tproxy_port));

	let cfg_dns_port = parse_port(d.singbox_dns_port, common.DEFAULT_DNS_PORT);
	if (cfg_dns_port == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid dns.singbox_dns_port: %s', '' + d.singbox_dns_port));

	let route_table = (p.route_table == null || p.route_table === '')
		? common.DEFAULT_ROUTE_TABLE
		: common.parse_int_range(p.route_table, 1, 252);
	if (route_table == null)
		return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid proxy.route_table: %s', '' + p.route_table));

	return {
		ok: true,
		kernel_ipv6: common.has_kernel_ipv6(options),
		outbound_mark: outbound_mark,
		proxy_mark: proxy_mark,
		route_table: route_table,
		cfg_redirect_port: cfg_redirect_port,
		cfg_tproxy_port: cfg_tproxy_port,
		cfg_dns_port: cfg_dns_port,
		log_level: (type(g.log_level) == 'string' && index(VALID_LOG_LEVELS, g.log_level) >= 0) ? g.log_level : 'warn',
		proxy_local: common.is_proxy_local(uci_cfg),
		dns_mode: d.mode || 'none',
		hijack_lan_dns: (d.hijack_lan_dns == '1' || d.hijack_lan_dns === 1 || d.hijack_lan_dns === true)
	};
}

function apply_log_and_route_marks(cfg, params, warnings) {
	if (type(cfg.log) != 'object')
		cfg.log = {};
	cfg.log.disabled = false;
	cfg.log.level = params.log_level;
	cfg.log.output = common.LOG_FILE;
	cfg.log.timestamp = true;

	if (type(cfg.route) != 'object')
		cfg.route = {};
	if (type(cfg.route.rules) != 'array')
		cfg.route.rules = [];

	let effective_outbound_mark = params.outbound_mark;
	let raw_default_mark = cfg.route.default_mark;

	if (!is_unset_mark_val(raw_default_mark)) {
		let parsed_dm = parse_singbox_mark(raw_default_mark);
		if (parsed_dm == null)
			return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid route.default_mark: %s', '' + raw_default_mark));
		if (parsed_dm == params.proxy_mark)
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('route.default_mark (%s) collides with proxy.proxy_mark (%s)',
					common.format_hex_u32(parsed_dm), common.format_hex_u32(params.proxy_mark)));
		effective_outbound_mark = parsed_dm;
	} else {
		cfg.route.default_mark = params.outbound_mark;
	}

	let rm_err = audit_config_routing_marks(cfg, params.proxy_mark, effective_outbound_mark, params.proxy_local, warnings);
	if (rm_err)
		return fail(common.ERR_VALIDATE_FAILED, rm_err, warnings);

	if (type(cfg.route.final) != 'string' || length(trim(cfg.route.final)) == 0) {
		if (type(cfg.outbounds) == 'array' && length(cfg.outbounds) > 0 &&
			type(cfg.outbounds[0]) == 'object' && type(cfg.outbounds[0].tag) == 'string' &&
			length(cfg.outbounds[0].tag) > 0) {
			cfg.route.final = cfg.outbounds[0].tag;
		}
	}

	return { ok: true, effective_outbound_mark: effective_outbound_mark };
}

function configure_transparent_inbounds(cfg, params, warnings) {
	let default_listen = params.kernel_ipv6 ? '::' : '0.0.0.0';
	let raw_inbounds = (type(cfg.inbounds) == 'array') ? cfg.inbounds : [];
	let surviving_inbounds = [];
	let stripped_tags = [];
	let used_ports = {};

	for (let inb in raw_inbounds) {
		if (type(inb) != 'object')
			continue;

		if (inb.type == 'tun') {
			if (type(inb.tag) == 'string' && length(inb.tag) > 0)
				common.push_unique(stripped_tags, inb.tag);
			continue;
		}

		let lp = parse_port(inb.listen_port, null);
		if (lp != null)
			used_ports['' + lp] = inb.tag || inb.type;

		push(surviving_inbounds, inb);
	}
	cfg.inbounds = surviving_inbounds;

	let inbound_sources = { redirect: null, tproxy: null };
	let redirect_tag = null;
	let effective_redirect_port = null;
	let tproxy_tag = null;
	let effective_tproxy_port = null;

	// Find or inject redirect inbound
	let redir_idx = -1;
	for (let i = 0; i < length(cfg.inbounds); i++) {
		if (cfg.inbounds[i].type == 'redirect') {
			redir_idx = i;
			break;
		}
	}

	if (redir_idx >= 0) {
		let r_inb = cfg.inbounds[redir_idx];
		let r_port = parse_port(r_inb.listen_port, null);
		if (r_port == null)
			return fail(common.ERR_VALIDATE_FAILED, 'existing redirect inbound has invalid listen_port');

		if (type(r_inb.tag) != 'string' || length(r_inb.tag) == 0)
			r_inb.tag = common.TAG_REDIRECT_IN;
		redirect_tag = r_inb.tag;
		effective_redirect_port = r_port;
		inbound_sources.redirect = 'user';

		if (is_loopback_addr(r_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('redirect inbound "%s" loopback listen "%s" rewritten to "%s"',
				redirect_tag, r_inb.listen, default_listen)));
			r_inb.listen = default_listen;
		} else if (!params.kernel_ipv6 && is_ipv6_listen(r_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('redirect inbound "%s" listens on IPv6 "%s" while kernel IPv6 is disabled; binding may fail',
				redirect_tag, r_inb.listen)));
		} else if (params.kernel_ipv6 && r_inb.listen == '0.0.0.0' && !has_other_ipv6_inbound(cfg.inbounds, 'redirect', redir_idx, r_port)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('redirect inbound "%s" listens on "0.0.0.0"; IPv6 TCP redirect is not covered',
				redirect_tag)));
		} else if (params.proxy_local && !is_wildcard_listen(r_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('redirect inbound "%s" binds specific address "%s" while global.proxy_local="1"; router-local TCP redirect to loopback may fail',
				redirect_tag, r_inb.listen)));
		}
	} else {
		if (exists(used_ports, '' + params.cfg_redirect_port))
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('proxy.redirect_port (%d) collides with existing inbound "%s"',
					params.cfg_redirect_port, used_ports['' + params.cfg_redirect_port]));

		push(cfg.inbounds, {
			type: 'redirect',
			tag: common.TAG_REDIRECT_IN,
			listen: default_listen,
			listen_port: params.cfg_redirect_port
		});
		used_ports['' + params.cfg_redirect_port] = common.TAG_REDIRECT_IN;
		redirect_tag = common.TAG_REDIRECT_IN;
		effective_redirect_port = params.cfg_redirect_port;
		inbound_sources.redirect = 'auto';
	}

	// Find or inject UDP-capable tproxy inbound
	let tp_idx = -1;
	for (let i = 0; i < length(cfg.inbounds); i++) {
		let inb = cfg.inbounds[i];
		if (inb.type == 'tproxy' && supports_udp(inb)) {
			tp_idx = i;
			break;
		}
	}

	if (tp_idx >= 0) {
		let t_inb = cfg.inbounds[tp_idx];
		let t_port = parse_port(t_inb.listen_port, null);
		if (t_port == null)
			return fail(common.ERR_VALIDATE_FAILED, 'existing tproxy inbound has invalid listen_port');

		if (type(t_inb.tag) != 'string' || length(t_inb.tag) == 0)
			t_inb.tag = common.TAG_TPROXY_IN;
		tproxy_tag = t_inb.tag;
		effective_tproxy_port = t_port;
		inbound_sources.tproxy = 'user';

		if (is_loopback_addr(t_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('tproxy inbound "%s" loopback listen "%s" rewritten to "%s"',
				tproxy_tag, t_inb.listen, default_listen)));
			t_inb.listen = default_listen;
		} else if (!params.kernel_ipv6 && is_ipv6_listen(t_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('tproxy inbound "%s" listens on IPv6 "%s" while kernel IPv6 is disabled; binding may fail',
				tproxy_tag, t_inb.listen)));
		} else if (params.kernel_ipv6 && t_inb.listen == '0.0.0.0' && !has_other_ipv6_inbound(cfg.inbounds, 'tproxy', tp_idx, t_port)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('tproxy inbound "%s" listens on "0.0.0.0"; IPv6 UDP tproxy is not covered',
				tproxy_tag)));
		} else if (!is_wildcard_listen(t_inb.listen)) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf('tproxy inbound "%s" binds specific address "%s"; nftables tproxy requires wildcard "::" or "0.0.0.0" listen',
				tproxy_tag, t_inb.listen)));
		}
	} else {
		if (exists(used_ports, '' + params.cfg_tproxy_port))
			return fail(common.ERR_VALIDATE_FAILED,
				sprintf('proxy.tproxy_port (%d) collides with existing inbound "%s"',
					params.cfg_tproxy_port, used_ports['' + params.cfg_tproxy_port]));

		push(cfg.inbounds, {
			type: 'tproxy',
			tag: common.TAG_TPROXY_IN,
			listen: default_listen,
			listen_port: params.cfg_tproxy_port,
			network: 'udp'
		});
		used_ports['' + params.cfg_tproxy_port] = common.TAG_TPROXY_IN;
		tproxy_tag = common.TAG_TPROXY_IN;
		effective_tproxy_port = params.cfg_tproxy_port;
		inbound_sources.tproxy = 'auto';
	}

	if (length(stripped_tags) > 0) {
		let rep_tags = [ redirect_tag, tproxy_tag ];
		cfg.route.rules = remap_rules_recursive(cfg.route.rules, stripped_tags, rep_tags);
		if (type(cfg.dns) == 'object' && type(cfg.dns.rules) == 'array')
			cfg.dns.rules = remap_rules_recursive(cfg.dns.rules, stripped_tags, rep_tags);
	}

	return {
		ok: true,
		used_ports: used_ports,
		effective_redirect_port: effective_redirect_port,
		effective_tproxy_port: effective_tproxy_port,
		inbound_sources: inbound_sources
	};
}

function resolve_dns_and_inbound(cfg, uci_cfg, params, used_ports, options, warnings) {
	let effective_dns_port = null;
	let local_dns_source = 'none';
	let local_dns_server = null;
	let local_dns_interface = null;
	let waiting_upstream = false;

	if (params.hijack_lan_dns && params.dns_mode == 'none') {
		push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG,
			'dns.hijack_lan_dns="1" is enabled while dns.mode="none": intercepted LAN DNS queries go to system dnsmasq using unproxied upstream resolvers unless dnsmasq is externally configured'
		));
	}
	let dns_servers = cfg?.dns?.servers;
	if (params.dns_mode == 'dnsmasq_singbox' && (type(dns_servers) != 'array' || length(dns_servers) == 0))
		return fail(common.ERR_VALIDATE_FAILED, 'dns.servers must be non-empty when dns.mode is "dnsmasq_singbox"', warnings);

	if (params.proxy_local && (type(dns_servers) != 'array' || length(dns_servers) == 0) && has_domain_server_target(cfg)) {
		push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG,
			'global.proxy_local="1" is enabled with domain-based outbounds/endpoints but no dns.servers configured; Go fallback to /etc/resolv.conf (dnsmasq) may cause a bootstrap DNS loop'
		));
	}

	if (type(dns_servers) == 'array' && length(dns_servers) > 0) {
		let local_servers = [];
		for (let srv in dns_servers) {
			if (type(srv) == 'object' && (srv.type == 'local' || srv.address == 'local'))
				push(local_servers, srv);
		}

		if (length(local_servers) > 0) {
			let wan_res = net.resolve_wan_upstream_dns(uci_cfg, options);
			if (wan_res.server) {
				local_dns_server = wan_res.server;
				local_dns_interface = wan_res.interface;
				local_dns_source = 'wan';
				if (wan_res.side_lan_risk) {
					push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, sprintf(
						'side-router mode uses LAN-subnet upstream DNS "%s"; ensure your main router DNS does not forward back to this device to avoid a DNS loop, or configure a static DNS server',
						local_dns_server)));
				}
				for (let srv in local_servers) {
					srv.type = 'udp';
					srv.server = local_dns_server;
					delete srv.address;
					delete srv.prefer_go;
					delete srv.address_resolver;
					delete srv.strategy;
				}
			} else {
				local_dns_source = 'pending';
				waiting_upstream = true;
				push(warnings, state_store.make_warning(state_store.W_UPSTREAM_DNS_PENDING, state_store.SCOPE_CONFIG,
					'No upstream DNS detected from OpenWrt network interfaces yet; service will wait until an upstream interface provides DNS'));
			}
		}
	}

	if (params.dns_mode == 'dnsmasq_singbox') {
		let reused_dns = null;
		for (let inb in cfg.inbounds) {
			if (inb.type != 'direct')
				continue;
			if (!is_ipv4_loopback_reachable(inb.listen) || !supports_udp(inb))
				continue;
			if (type(inb.tag) != 'string' || length(inb.tag) == 0)
				continue;
			if (has_hijack_dns_for_tag(cfg.route.rules, inb.tag)) {
				reused_dns = inb;
				break;
			}
		}

		if (reused_dns) {
			let d_port = parse_port(reused_dns.listen_port, null);
			if (d_port == null)
				return fail(common.ERR_VALIDATE_FAILED, 'existing direct DNS inbound has invalid listen_port', warnings);
			effective_dns_port = d_port;
		} else {
			if (exists(used_ports, '' + params.cfg_dns_port))
				return fail(common.ERR_VALIDATE_FAILED,
					sprintf('dns.singbox_dns_port (%d) collides with existing inbound "%s"',
						params.cfg_dns_port, used_ports['' + params.cfg_dns_port]),
					warnings);

			push(cfg.inbounds, {
				type: 'direct',
				tag: common.TAG_DNS_IN,
				listen: '127.0.0.1',
				listen_port: params.cfg_dns_port
			});
			used_ports['' + params.cfg_dns_port] = common.TAG_DNS_IN;
			splice(cfg.route.rules, 0, 0, {
				inbound: [ common.TAG_DNS_IN ],
				action: 'hijack-dns'
			});
			effective_dns_port = params.cfg_dns_port;
		}
	}

	return {
		ok: true,
		effective_dns_port: effective_dns_port,
		local_dns_source: local_dns_source,
		local_dns_server: local_dns_server,
		local_dns_interface: local_dns_interface,
		waiting_upstream: waiting_upstream
	};
}

function check_fakeip_warnings(cfg, uci_cfg, params, warnings) {
	let fakeip_res = extract_fakeip(cfg);
	if (!fakeip_res.ok)
		return fail(common.ERR_VALIDATE_FAILED, fakeip_res.error, warnings);

	let has_active_fakeip = (length(fakeip_res.ipv4) > 0) || (length(fakeip_res.ipv6) > 0);
	if (has_active_fakeip) {
		if (params.dns_mode == 'dnsmasq_singbox' && !params.proxy_local) {
			push(warnings, state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG,
				'Fake-IP is active with dns.mode="dnsmasq_singbox" while global.proxy_local="0": direct router connections to Fake-IP domains will blackhole unless routed through a local mixed/http/socks inbound or enabling proxy_local'
			));
		}
		for (let w in compute_fakeip_acl_warnings(uci_cfg, fakeip_res, {
			dns_mode: params.dns_mode
		})) {
			push(warnings, w);
		}
	}

	return {
		ok: true,
		fakeip: {
			ipv4: fakeip_res.ipv4,
			ipv6: fakeip_res.ipv6
		}
	};
}

function transform_config(raw_cfg, uci_cfg, opts) {
	if (type(raw_cfg) != 'object')
		return fail(common.ERR_VALIDATE_FAILED, 'source configuration top-level must be a JSON object');

	let options = opts || {};
	let cfg = common.deep_clone(raw_cfg);
	let warnings = [];

	let params = parse_transform_params(uci_cfg, options);
	if (!params.ok)
		return params;

	let mark_res = apply_log_and_route_marks(cfg, params, warnings);
	if (!mark_res.ok)
		return mark_res;

	let inb_res = configure_transparent_inbounds(cfg, params, warnings);
	if (!inb_res.ok)
		return inb_res;

	let dns_res = resolve_dns_and_inbound(cfg, uci_cfg, params, inb_res.used_ports, options, warnings);
	if (!dns_res.ok)
		return dns_res;

	let fip_res = check_fakeip_warnings(cfg, uci_cfg, params, warnings);
	if (!fip_res.ok)
		return fip_res;

	// Normalize experimental.cache_file.path for deterministic tmpfs persistence
	normalize_cache_file(cfg, warnings);

	// Dual API & dashboard probe
	let apis = probe_apis(cfg);

	return {
		ok: true,
		config: cfg,
		context: {
			core_version: options.core_version || null,
			core_release_type: options.core_release_type || null,
			proxy_local: params.proxy_local,
			effective_outbound_mark: mark_res.effective_outbound_mark,
			effective_proxy_mark: params.proxy_mark,
			effective_route_table: params.route_table,
			effective_redirect_port: inb_res.effective_redirect_port,
			effective_tproxy_port: inb_res.effective_tproxy_port,
			effective_dns_port: dns_res.effective_dns_port,
			local_dns_source: dns_res.local_dns_source,
			local_dns_server: dns_res.local_dns_server,
			local_dns_interface: dns_res.local_dns_interface,
			waiting_upstream: dns_res.waiting_upstream,
			inbound_sources: inb_res.inbound_sources,
			fakeip: fip_res.fakeip,
			apis: apis,
			warnings: warnings
		}
	};
}

function run_singbox_check(bin_path, config_path, check_dir) {
	if (type(bin_path) != 'string' || length(bin_path) == 0)
		return fail(common.ERR_NOT_FOUND, 'No active sing-box core configured; please select or install one in Core Management');
	if (!fs.access(bin_path, 'x'))
		return fail(common.ERR_NOT_FOUND, sprintf('sing-box binary not found or not executable: %s', '' + bin_path));

	let cdir = common.next_tmp_path(check_dir || common.CHECK_DIR);
	common.remove_tree(cdir);
	if (!common.ensure_dir(cdir, 0700))
		return fail(common.ERR_INTERNAL, sprintf('failed to prepare check directory: %s', cdir));

	let res = common.run_cmd_capture([ bin_path, 'check', '-c', config_path, '-D', cdir ], CHECK_TIMEOUT_MS);
	common.remove_tree(cdir);

	if (res.rc != 0) {
		return fail(common.ERR_VALIDATE_FAILED,
			length(res.output) > 0 ? res.output : sprintf('sing-box check exited with code %d', res.rc));
	}

	return { ok: true };
}

function build_config(opts) {
	let options = opts || {};
	let uci_cfg = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let bin_path = (type(options.bin_path) == 'string' && length(trim(options.bin_path)) > 0)
		? (common.normalize_abs_file(options.bin_path) || trim(options.bin_path))
		: common.normalize_abs_file(uci_cfg?.core?.active_bin);
	let validate_only = (options.validate_only === true);
	let skip_check = (options.skip_check === true);

	let core_version = options.core_version || null;
	let core_release_type = options.core_release_type || (core_version ? classify_core_release_type(core_version) : null);
	if (!skip_check && !core_version) {
		let ver = probe_core_version(bin_path);
		if (!ver.ok)
			return ver;
		core_version = ver.version;
		core_release_type = ver.release_type;
	}

	let has_raw_config = (exists(options, 'raw_config') && options.raw_config != null);
	let has_profile_path = (type(options.profile_path) == 'string' && length(options.profile_path) > 0);
	let explicit_composer = (options.compose_from_composer === true ||
		options.composer != null ||
		(type(options.composer_file) == 'string' && length(options.composer_file) > 0) ||
		(type(options.composer_id) == 'string' && length(options.composer_id) > 0));

	let use_composer = explicit_composer;
	let resolved_target = null;
	if (!explicit_composer && !has_raw_config && !has_profile_path) {
		resolved_target = common.resolve_active_target(uci_cfg, {
			composers_dir: options.composers_dir,
			profiles_dir: options.profiles_dir
		});
		if (!resolved_target.ok)
			return resolved_target;
		use_composer = (resolved_target.kind == 'composer');
	}

	let raw_cfg = null;
	let stage_a_warnings = [];
	let composer_summary = null;
	let composed_snapshot = null;

	if (use_composer) {
		let comp_res = cc.compose(uci_cfg, {
			composer: options.composer,
			composer_file: options.composer_file || (resolved_target ? resolved_target.path : null),
			composer_id: options.composer_id,
			composers_dir: options.composers_dir,
			profiles_dir: options.profiles_dir,
			override_profile_docs: options.override_profile_docs
		});
		if (!comp_res.ok)
			return comp_res;
		raw_cfg = comp_res.config;
		stage_a_warnings = comp_res.warnings || [];
		composer_summary = comp_res.summary || null;
		composed_snapshot = common.deep_clone(raw_cfg);
	} else if (has_raw_config) {
		if (type(options.raw_config) == 'string') {
			try {
				raw_cfg = json(options.raw_config);
			} catch (e) {
				return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid source JSON: %s', '' + e));
			}
		} else {
			raw_cfg = options.raw_config;
		}
	} else {
		let p_path = has_profile_path ? options.profile_path : resolved_target.path;
		let raw_text = fs.readfile(p_path);
		if (raw_text == null)
			return fail(common.ERR_NOT_FOUND, sprintf('failed to read profile: %s', p_path));

		try {
			raw_cfg = json(raw_text);
		} catch (e) {
			return fail(common.ERR_VALIDATE_FAILED, sprintf('invalid profile JSON (%s): %s', p_path, '' + e));
		}
	}

	let tr = transform_config(raw_cfg, uci_cfg, {
		core_version: core_version,
		core_release_type: core_release_type,
		uci_confdir: options.uci_confdir,
		uci_savedir: options.uci_savedir,
		wan_dns_servers: options.wan_dns_servers,
		resolv_auto_path: options.resolv_auto_path,
		ubus_dump: options.ubus_dump,
		proc_route_path: options.proc_route_path,
		net_ctx: options.net_ctx,
		skip_ubus: options.skip_ubus,
		skip_network_uci: options.skip_network_uci,
		kernel_ipv6: options.kernel_ipv6
	});
	if (!tr.ok) {
		if (length(stage_a_warnings) > 0)
			tr.warnings = [ ...stage_a_warnings, ...(tr.warnings || []) ];
		return tr;
	}

	if (length(stage_a_warnings) > 0)
		tr.context.warnings = [ ...stage_a_warnings, ...(tr.context.warnings || []) ];
	tr.context.active_kind = use_composer ? 'composer' : 'profile';
	tr.context.composer = use_composer ? composer_summary : null;
	if (use_composer) {
		tr.composed_config = composed_snapshot;
		tr.composer_summary = composer_summary;
	}

	if (skip_check && validate_only)
		return tr;

	let output_path = options.output_path || common.CONFIG_FILE;
	let tmp_dir = validate_only ? (getenv('TMPDIR') || '/tmp') : fs.dirname(output_path);
	if (!common.ensure_dir(tmp_dir, 0755))
		return fail(common.ERR_INTERNAL, sprintf('failed to create directory: %s', tmp_dir));

	let tmp_path = validate_only
		? common.next_tmp_path(sprintf('%s/%s', tmp_dir, 'nimbus-validate'))
		: common.next_tmp_path(sprintf('%s/%s', tmp_dir, fs.basename(output_path)));

	let fh = fs.open(tmp_path, 'wx', 0600);
	if (!fh)
		return fail(common.ERR_INTERNAL, sprintf('failed to create temp config file: %s', tmp_path));

	let payload = sprintf('%.2J\n', tr.config);
	let written = fh.write(payload);
	if (written == null || written != length(payload) || !fh.flush()) {
		fh.close();
		fs.unlink(tmp_path);
		return fail(common.ERR_INTERNAL, 'failed to write temp config file');
	}
	if (!fh.close()) {
		fs.unlink(tmp_path);
		return fail(common.ERR_INTERNAL, 'failed to close temp config file');
	}
	fs.chmod(tmp_path, 0600);

	if (!skip_check) {
		let chk = run_singbox_check(bin_path, tmp_path, options.check_dir);
		if (!chk.ok) {
			fs.unlink(tmp_path);
			let err_res = fail(chk.code, chk.error, tr.context.warnings);
			if (use_composer) {
				err_res.composed_config = composed_snapshot;
				err_res.effective_config = tr.config;
				err_res.summary = composer_summary;
			}
			return err_res;
		}
	}

	if (validate_only) {
		fs.unlink(tmp_path);
		return tr;
	}

	if (tr.context.waiting_upstream === true) {
		fs.unlink(tmp_path);
		return {
			ok: false,
			code: common.ERR_WAIT_UPSTREAM,
			waiting_upstream: true,
			error: 'waiting for upstream DNS from OpenWrt network interfaces',
			context: tr.context,
			warnings: tr.context.warnings || []
		};
	}

	if (!fs.chmod(tmp_path, 0600) || !fs.rename(tmp_path, output_path)) {
		fs.unlink(tmp_path);
		return fail(common.ERR_INTERNAL, sprintf('failed to publish runtime config to %s', output_path));
	}

	tr.output_path = output_path;
	return tr;
}

function run_preview_check(cfg_obj, opts) {
	let options = opts || {};
	if (options.validate === false || options.bin_ok !== true)
		return { checked: false, check_ok: null, check_error: null };

	let tmp_cfg = common.next_tmp_path(sprintf('%s/nimbus-preview', getenv('TMPDIR') || '/tmp'));
	if (!common.write_json_atomic(tmp_cfg, cfg_obj, 0600))
		return { checked: true, check_ok: false, check_error: 'failed to stage preview config for sing-box check' };

	let chk = null;
	try {
		chk = run_singbox_check(options.bin_path, tmp_cfg, options.check_dir || options.opts?.check_dir || common.CHECK_DIR);
	} catch (e) {
		fs.unlink(tmp_cfg);
		die(e);
	}
	fs.unlink(tmp_cfg);

	let ok = (chk?.ok === true);
	return {
		checked: true,
		check_ok: ok,
		check_error: ok ? null : (chk?.error || 'sing-box check failed')
	};
}

function preview_composer(opts) {
	let options = opts || {};
	let bres = build_config({
		...(options.opts || {}),
		compose_from_composer: true,
		composer: options.composer,
		composer_file: options.composer_file,
		validate_only: true,
		skip_check: true
	});
	if (!bres || !bres.ok) {
		return {
			ok: false,
			code: bres?.code || common.ERR_VALIDATE_FAILED,
			error: bres?.error || 'composer transform failed',
			warnings: bres?.warnings || []
		};
	}

	let pchk = run_preview_check(bres.config, options);
	return {
		ok: true,
		composed: bres.composed_config,
		effective: bres.config,
		composed_json: sprintf('%.2J\n', bres.composed_config),
		effective_json: sprintf('%.2J\n', bres.config),
		warnings: bres.context?.warnings || [],
		checked: pchk.checked,
		check_ok: pchk.check_ok,
		check_error: pchk.check_error,
		summary: bres.composer_summary || bres.context?.composer || null
	};
}

function validate_and_save_composer(composer, composer_file, opts) {
	let options = opts || {};
	let want_check = (options.validate !== false && options.bin_ok === true);
	let bres = build_config({
		...(options.opts || {}),
		compose_from_composer: true,
		composer: composer,
		validate_only: true,
		skip_check: !want_check
	});
	if (options.validate !== false && (!bres || !bres.ok)) {
		return {
			ok: false,
			code: bres?.code || common.ERR_VALIDATE_FAILED,
			error: bres?.error || 'composer validation failed',
			warnings: bres?.warnings || []
		};
	}

	let sv = cc.save_composer(composer, composer_file);
	if (!sv || !sv.ok)
		return sv || { ok: false, code: common.ERR_INTERNAL, error: 'failed to save composer configuration' };

	let w = bres?.ok ? (bres.context?.warnings || []) : (bres?.warnings || []);
	return {
		ok: true,
		checked: want_check,
		changed: sv.changed,
		mtime: sv.mtime,
		composer: sv.composer,
		composer_json: sprintf('%.2J\n', sv.composer),
		warnings: w
	};
}

export {
	classify_core_release_type,
	probe_core_version,
	extract_fakeip,
	compute_fakeip_acl_warnings,
	probe_apis,
	extract_api_secrets,
	transform_config,
	run_singbox_check,
	build_config,
	run_preview_check,
	preview_composer,
	validate_and_save_composer
};
