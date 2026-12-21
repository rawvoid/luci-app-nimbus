'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as net from 'network';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as cb from 'config_builder';
import * as ac from 'access_config';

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
	let acc_cfg = ac.parse_access_config(uci_data);

	let acc_enabled = acc_cfg.enabled;
	let default_policy = acc_cfg.default_policy;
	let lan_device_mode = acc_cfg.lan_device_mode;
	let auto_update = acc_cfg.auto_update;
	let update_cron = acc_cfg.update_cron;

	let access_cache_path = ac.resolve_access_cache_path(options);

	let summary_parts = [
		sprintf('acc:%d:%s:%s', acc_enabled ? 1 : 0, default_policy, lan_device_mode)
	];
	let dom_summary_parts = [
		sprintf('acc:%d', acc_enabled ? 1 : 0)
	];

	let refs_by_list = {};
	let active_ref_map = {};
	let rules = [];
	let active_rule_count = 0;

	let uniq_v4 = {};
	let uniq_v6 = {};
	let uniq_dom = {};

	for (let r in acc_cfg.rules) {
		let enabled = r.enabled;
		let mtype = r.match_type;
		let proto = r.proto;
		let pol = r.policy;

		let ips_res = common.parse_ip_cidr_list(r.ips);
		let ports_res = common.parse_port_list(r.ports);
		let doms_res = common.parse_domain_list(r.domains);
		let list_id = r.list_id;

		let r_ips = ips_res.ok ? ips_res.ips : common.split_tokens(r.ips);
		let r_ports = ports_res.ok ? ports_res.ports : common.split_tokens(r.ports);
		let r_doms = doms_res.ok ? doms_res.domains : common.split_tokens(r.domains);

		if (mtype == 'list' && length(list_id) > 0) {
			if (!exists(refs_by_list, list_id))
				refs_by_list[list_id] = [];
			push(refs_by_list[list_id], r.id);
		}

		if (enabled) {
			push(summary_parts, sprintf('r:%s:%s:%s:%s:%s:%s',
				r.id, mtype, join(',', r_ips), join(',', r_ports), join(',', r_doms), list_id));
			if (mtype == 'domain' || mtype == 'list') {
				push(dom_summary_parts, sprintf('dr:%s:%s:%s:%s',
					r.id, mtype, join(',', r_doms), list_id));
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
			id: r.id,
			name: r.name,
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
	for (let d in acc_cfg.devices) {
		let mac_str = join(', ', common.split_tokens(d.mac));
		let ip_str = join(', ', common.split_tokens(d.ip));
		if (d.enabled && (length(mac_str) > 0 || length(ip_str) > 0)) {
			active_device_count++;
			push(summary_parts, sprintf('d:%s:%s:%s:%s', d.id, mac_str, ip_str, d.policy));
		}

		push(devices, {
			id: d.id,
			name: d.name,
			enabled: d.enabled,
			mac: mac_str,
			ip: ip_str,
			policy: d.policy
		});
	}

	let stat_sources = [];
	let active_source_count = 0;
	let existing_file_count = 0;
	for (let s in acc_cfg.sources) {
		let id = s.id;
		let sec = s.section;
		let enabled = s.enabled;
		let fmt = s.format;
		let family = s.family;
		let path = ac.resolve_source_path(id, sec, options);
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
				: ac.parse_list_content(fs.readfile(path) || '', {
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
	let nftset_cap = dns.resolve_dnsmasq_nftset(options);

	return format_access_status_payload(model.access, model.rules, model.devices, model.sources, nftset_cap);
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
	let nftset_cap = dns.resolve_dnsmasq_nftset(options);
	let model = collect_access_model(uci_data, options);
	let st = state_store.read(state_path) || {};

	let has_live_table = (st.state == 'running' || (st.state == 'lockdown' && st.static_guard !== true));
	let service_active = (options.force_reload === true) || has_live_table;

	let hot_reloaded = false;
	let dns_reloaded = false;
	let used_ip_set_only = false;
	let new_dom_sigs = null;
	let acl_warnings = [];
	let latest_uses_direct_dns = st?.effective?.acl_uses_direct_dns ?? false;
	let latest_acl_direct_dns = st?.effective?.acl_direct_dns ?? null;

	if (service_active) {
		let runtime_ctx = build_runtime_ctx_from_state(st);
		let live_topology = options.topology ?? ((has_live_table && (st.topology == 'side' || st.topology == 'main')) ? st.topology : null);
		let live_proxy_local = options.proxy_local ?? ((has_live_table && type(st?.effective?.proxy_local) == 'bool') ? st.effective.proxy_local : null);

		if (options.ip_sets_only === true) {
			let declared_src = model.access.enabled
				? nft.get_declared_src_sets(uci_data, {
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
					output_path: options.list_sets_file || common.LIST_SETS_NFT_FILE,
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

			let pre_direct_dns = (uci_data?.dns?.mode == 'dnsmasq_singbox' && pre_compiled.uses_direct_dns === true)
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
				group_file: options.group_file,
				output_path: options.rules_file || common.RULES_NFT_FILE,
				list_sets_file: options.list_sets_file || common.LIST_SETS_NFT_FILE,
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

			acl_warnings = state_store.merge_warnings(acl_warnings, cb.compute_fakeip_acl_warnings(uci_data, st?.effective?.fakeip, {
				dns_mode: st?.effective?.dns_mode || uci_data?.dns?.mode
			}));
		}
	}

	state_store.patch_access_reload(state_path, {
		access: {
			...model.summary,
			dnsmasq_nftset: (nftset_cap === true)
		},
		acl_uses_direct_dns: latest_uses_direct_dns,
		acl_direct_dns: latest_acl_direct_dns,
		dom_rule_sigs: new_dom_sigs,
		replace_acl_warnings: (service_active && !used_ip_set_only && options.skip_dns !== true),
		acl_warnings: acl_warnings
	});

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

export {
	try_get_cached_access_summary,
	try_get_cached_access_status,
	collect_access_model,
	get_access_status,
	reload_access_control
};
