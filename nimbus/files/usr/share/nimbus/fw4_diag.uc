'use strict';

import * as common from 'common';
import * as state_store from 'state_store';
import * as net from 'network';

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

function dnsmasq_serves_lan(sec, lan_names) {
	let ifaces = common.to_list(sec.interface, []);
	let notifaces = common.to_list(sec.notinterface, []);
	for (let ln in lan_names) {
		if (index(notifaces, ln) >= 0)
			continue;
		if (length(ifaces) == 0 || index(ifaces, ln) >= 0)
			return true;
	}
	return false;
}

function check_system_policies(uci_cfg, opts) {
	let options = opts || {};
	let nimbus_uci = uci_cfg || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let d = nimbus_uci?.dns || {};
	let net_ctx = net.resolve_context(nimbus_uci, options);
	let topology = net_ctx.topology;
	let lan_names = net_ctx.lan_interfaces;
	let fw_uci = options.firewall_uci || net_ctx.fw_uci;
	let warnings = [];

	for (let ln in (net_ctx.unknown_lan_interfaces || [])) {
		push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4, sprintf(
			'configured LAN interface "%s" not found in OpenWrt network configuration or active interfaces; verify global.lan_interfaces',
			ln
		)));
	}

	if (type(fw_uci) == 'object') {
		let default_input = 'ACCEPT';
		let syn_flood = false;
		let synflood_rate = '25/s';
		let synflood_burst = '50';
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
				if (common.to_bool(sec.syn_flood, false) || common.to_bool(sec.synflood_protect, false))
					syn_flood = true;
				if (sec.synflood_rate != null && length(trim('' + sec.synflood_rate)) > 0)
					synflood_rate = trim('' + sec.synflood_rate);
				if (sec.synflood_burst != null && length(trim('' + sec.synflood_burst)) > 0)
					synflood_burst = trim('' + sec.synflood_burst);
				if (common.to_bool(sec.drop_invalid, false))
					drop_invalid = true;
			}
		}

		let lan_devs_by_name = {};
		function get_lan_devs(ln) {
			if (length(lan_names) == 1)
				return net_ctx.lan_ifaces;
			if (!exists(lan_devs_by_name, ln))
				lan_devs_by_name[ln] = net.resolve_lan_devices([ ln ], net_ctx.net_uci, net_ctx.ubus_ifaces);
			return lan_devs_by_name[ln];
		}

		for (let k, sec in fw_uci) {
			if (type(sec) != 'object' || sec['.type'] != 'zone')
				continue;
			if (!common.to_bool(sec.enabled, true))
				continue;

			has_fw_config = true;
			let zname = sec.name || k;
			let nets = net.get_zone_networks(sec);
			let devs = common.to_list(sec.device, []);
			let matched_lan = false;
			for (let ln in lan_names) {
				if (index(nets, ln) >= 0) {
					covered_lan[ln] = true;
					matched_lan = true;
					continue;
				}
				if (length(devs) > 0) {
					let ln_devs = get_lan_devs(ln);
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
			if (!common.to_bool(sec.masq, false))
				any_lan_zone_unmasq = true;

			let policy = uc(trim('' + ((sec.input != null && length(trim('' + sec.input)) > 0) ? sec.input : default_input)));
			if (policy != 'ACCEPT') {
				push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4, sprintf(
					'fw4 zone "%s" has input policy "%s" (expected ACCEPT); TCP REDIRECT, UDP TPROXY, and DNS hijack traffic may be blocked',
					zname, policy
				)));
			}
		}

		if (has_fw_config && default_input != 'ACCEPT') {
			for (let ln in lan_names) {
				if (!exists(covered_lan, ln)) {
					push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4, sprintf(
						'LAN interface "%s" is not assigned to any fw4 zone while defaults.input is "%s" (expected ACCEPT); TCP REDIRECT, UDP TPROXY, and DNS hijack traffic may be blocked',
						ln, default_input
					)));
				}
			}
		}

		if (syn_flood) {
			push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4, sprintf(
				'fw4 defaults.syn_flood="1" (%s burst %s) applies to LAN TCP REDIRECT connections entering INPUT; consider disabling syn_flood or raising synflood_rate/burst if high-concurrency LAN traffic experiences stalls',
				synflood_rate, synflood_burst
			)));
		}

		if (topology == 'side' && drop_invalid && (!any_lan_zone_matched || any_lan_zone_unmasq)) {
			push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4,
				'side-router mode with fw4 defaults.drop_invalid="1" and unmasqueraded LAN zone drops asymmetric bypassed TCP connections as ct state invalid; disable drop_invalid or enable masquerading on the LAN zone'
			));
		}
	}

	let hijack_lan_dns = common.to_bool(d.hijack_lan_dns, false);
	let check_ipv6_localservice = (hijack_lan_dns && common.has_kernel_ipv6(options) && length(net_ctx.lan_v6) == 0);
	let dhcp_uci = options.dhcp_uci || common.uci_get_all('dhcp', options.uci_confdir, options.uci_savedir);
	if (type(dhcp_uci) == 'object') {
		let warned_dns_redirect = false;
		let warned_localservice = false;
		for (let k, sec in dhcp_uci) {
			if (type(sec) != 'object' || sec['.type'] != 'dnsmasq')
				continue;
			if (common.to_bool(sec.disabled, false))
				continue;

			if (!warned_dns_redirect && common.to_bool(sec.dns_redirect, false)) {
				warned_dns_redirect = true;
				push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4,
					'dhcp dnsmasq dns_redirect="1" creates type nat table inet dnsmasq (priority dstnat + 5, inside the -100 nf_nat_inet_fn hook) after nimbus prerouting_tcp (dstnat + 3) and before type filter prerouting_tproxy (dstnat + 4), causing split TCP/UDP port-53 hijacking on proxied devices and overriding bypass/block device DNS isolation; disable dnsmasq dns_redirect and use nimbus dns.hijack_lan_dns instead'
				));
			}

			if (check_ipv6_localservice && !warned_localservice &&
				sec.port != '0' && sec.port !== 0 &&
				dnsmasq_serves_lan(sec, lan_names) &&
				common.to_bool(sec.localservice, true)) {
				warned_localservice = true;
				push(warnings, state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4,
					'dns.hijack_lan_dns="1" while LAN has no IPv6 prefix and dnsmasq localservice="1": hijacked IPv6 GUA DNS queries may be dropped by dnsmasq unless LAN has an IPv6 prefix or localservice is set to 0'
				));
			}
		}
	}

	return warnings;
}


export {
	check_system_policies
};
