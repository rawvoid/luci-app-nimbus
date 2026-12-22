#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uloop from 'uloop';
import * as common from 'common';
import * as state_store from 'state_store';
import * as rctx from 'runtime_ctx';

const ALLOWED_MODS = {
	network: true,
	config_builder: true,
	nft_manager: true,
	fw4_diag: true,
	route_manager: true,
	dns_manager: true,
	access_config: true,
	access_manager: true,
	list_updater: true,
	profile_updater: true,
	core_manager: true
};

let mod_cache = {};

function load_mod(name) {
	if (!exists(ALLOWED_MODS, name))
		die(sprintf('disallowed supervisor module: %s', '' + name));
	if (!exists(mod_cache, name)) {
		try {
			mod_cache[name] = loadstring(sprintf("import * as m from '%s'; return m;", name))();
		} catch (e) {
			// Direct execution (/usr/share/nimbus/supervisor.uc without -L) resolves via /usr/share/ucode/nimbus symlink.
			if (index('' + e, 'Unable to resolve path for module') < 0)
				die(e);
			mod_cache[name] = loadstring(sprintf("import * as m from 'nimbus.%s'; return m;", name))();
		}
	}
	return mod_cache[name];
}

const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_WINDOW_SEC = 60;
const DEFAULT_RETRY_BACKOFF_MS = 1000;
const DEFAULT_LOG_TIMER_MS = 30000;
const DEFAULT_KILL_GRACE_MS = 5000;
const DEFAULT_WAIT_EXIT_MS = 6000;
const LOCK_TIMEOUT_MS = 5000;
const LOCK_STOP_TIMEOUT_MS = 10000;
const CACHE_SPACE_RESERVE_BYTES = 524288;

const env_int = rctx.env_int;
const get_runtime_paths = rctx.from_env;

function make_route_opts(uci_cfg, paths, extra) {
	return {
		uci: uci_cfg,
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		route_state_path: paths.route_state_path,
		sysctl_backup_path: paths.sysctl_backup_path,
		...(extra || {})
	};
}

function compute_gomemlimit(uci_val) {
	if (type(uci_val) == 'string' && length(trim(uci_val)) > 0 && trim(uci_val) != 'auto')
		return trim(uci_val);

	let meminfo = fs.readfile('/proc/meminfo') || '';
	let m = match(meminfo, /MemTotal:[ \t]*([0-9]+)[ \t]*kB/);
	if (!m)
		return '128MiB';

	let kb = int(m[1], 10);
	if (common.isnan(kb) || kb <= 0)
		return '128MiB';

	let mib = int((kb * 4) / 10 / 1024);
	if (mib > 256)
		mib = 256;
	if (mib < 32)
		mib = 32;

	return sprintf('%dMiB', mib);
}

function unlink_own_pid(pid_path, expected_pid) {
	if (expected_pid == null)
		return;
	let raw = fs.readfile(pid_path);
	if (type(raw) == 'string' && trim(raw) == ('' + expected_pid))
		fs.unlink(pid_path);
}

function cmd_wait_exit(paths) {
	let max_ms = env_int('NIMBUS_WAIT_EXIT_MS', DEFAULT_WAIT_EXIT_MS);
	let waited = 0;
	while (waited < max_ms && common.is_pid_alive(paths.pid_file)) {
		sleep(50);
		waited += 50;
	}
	return 0;
}

function get_cache_free_bytes(dir_path) {
	let raw_override = getenv('NIMBUS_CACHE_FREE_BYTES');
	if (type(raw_override) == 'string' && match(trim(raw_override), /^[0-9]+$/)) {
		let ov = int(trim(raw_override), 10);
		if (!common.isnan(ov) && ov >= 0)
			return ov;
	}
	return common.get_fs_free(dir_path)?.free_bytes ?? null;
}

function has_explicit_abs_cache_path(paths) {
	let cf = common.read_json(paths.config_file)?.experimental?.cache_file;
	return (type(cf) == 'object' && cf.enabled === true &&
		type(cf.path) == 'string' && substr(trim(cf.path), 0, 1) == '/');
}

function restore_cache_snapshot(paths) {
	if (has_explicit_abs_cache_path(paths) || fs.lstat(paths.runtime_cache_file) != null)
		return false;

	let st = fs.lstat(paths.persist_cache_file);
	if (!st || st.type != 'file' || st.size <= 0)
		return false;

	if (!common.copy_file_atomic(paths.persist_cache_file, paths.runtime_cache_file, 0600)) {
		common.log_msg('warn', sprintf('failed to restore cache.db from %s', paths.persist_cache_file), paths.log_file);
		return false;
	}

	return true;
}

function persist_cache_snapshot(paths) {
	if (common.is_pid_alive(paths.pid_file) || has_explicit_abs_cache_path(paths))
		return false;

	let st = fs.lstat(paths.runtime_cache_file);
	if (!st || st.type != 'file' || st.size <= 0)
		return false;

	let dst_st = fs.lstat(paths.persist_cache_file);
	if (dst_st && dst_st.type == 'file' && dst_st.size == st.size) {
		let src_sha = common.sha256_file(paths.runtime_cache_file);
		let dst_sha = src_sha ? common.sha256_file(paths.persist_cache_file) : null;
		if (src_sha && src_sha == dst_sha)
			return true;
	}

	let avail = get_cache_free_bytes(fs.dirname(paths.persist_cache_file));
	let need = st.size + CACHE_SPACE_RESERVE_BYTES;
	if (avail == null || avail < need) {
		common.log_msg(
			'warn',
			sprintf('skipping cache.db persist: insufficient free space (%s bytes available, need %d bytes)',
				(avail == null) ? 'unknown' : ('' + avail), need),
			paths.log_file
		);
		return false;
	}

	if (!common.copy_file_atomic(paths.runtime_cache_file, paths.persist_cache_file, 0600)) {
		common.log_msg('warn', sprintf('failed to persist cache.db to %s', paths.persist_cache_file), paths.log_file);
		return false;
	}

	return true;
}

function cmd_persist_cache(paths) {
	let lock_ms = env_int('NIMBUS_LOCK_TIMEOUT_MS', LOCK_TIMEOUT_MS);
	let lock_fh = common.acquire_lock(lock_ms, paths.lock_file);
	if (!lock_fh)
		return 0;
	let st = state_store.read(paths.state_file);
	if (st?.state != 'lockdown')
		persist_cache_snapshot(paths);
	common.release_lock(lock_fh);
	return 0;
}

function resolve_core_bin(paths, uci_cfg) {
	return common.resolve_active_core_bin(uci_cfg, { bin_path: paths.bin_path, bin_dir: paths.bin_dir });
}

function compute_core_stamp(core_bin, version_str, bin_sha256, gomemlimit) {
	let ver = version_str || '';
	let mem = gomemlimit || '';
	if (type(bin_sha256) == 'string' && length(bin_sha256) > 0)
		return sprintf('%s:%s:%s:%s', core_bin, ver, bin_sha256, mem);
	let st_bin = fs.stat(core_bin);
	return sprintf('%s:%s:%d:%d:%s', core_bin, ver, st_bin?.size ?? 0, st_bin?.mtime ?? 0, mem);
}

function maybe_apply_dns(uci_cfg, effective_dns_port, fakeip, source_entries, paths, precompiled, net_ctx) {
	return load_mod('dns_manager').apply_dns(uci_cfg, {
		effective_dns_port: effective_dns_port,
		fakeip: fakeip,
		source_entries: source_entries,
		precompiled: precompiled,
		net_ctx: net_ctx,
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		backup_path: paths.dns_backup_file,
		acl_conf_dir: paths.acl_conf_dir,
		dnsmasq_bin: paths.dnsmasq_bin,
		dnsmasq_init: paths.dnsmasq_init,
		dnsmasq_has_nftset: paths.dnsmasq_has_nftset,
		resolv_auto_path: paths.resolv_auto_path,
		wan_dns_servers: paths.wan_dns_servers,
		skip_reload: paths.skip_dns_reload,
		dry_run: paths.nft_dry_run
	});
}

function maybe_restore_dns(paths) {
	return load_mod('dns_manager').restore_dns({
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		backup_path: paths.dns_backup_file,
		acl_conf_dir: paths.acl_conf_dir,
		dnsmasq_init: paths.dnsmasq_init,
		skip_reload: paths.skip_dns_reload,
		dry_run: paths.nft_dry_run
	});
}

function default_access_summary(uci_cfg, prev_access) {
	let acc_pol = load_mod('access_config').parse_access_policy(uci_cfg);

	return {
		enabled: acc_pol.enabled,
		default_policy: acc_pol.default_policy,
		lan_device_mode: acc_pol.lan_device_mode,
		rule_count: prev_access?.rule_count ?? 0,
		device_count: prev_access?.device_count ?? 0,
		source_count: prev_access?.source_count ?? 0,
		v4_count: prev_access?.v4_count ?? 0,
		v6_count: prev_access?.v6_count ?? 0,
		domain_count: prev_access?.domain_count ?? 0,
		dnsmasq_nftset: prev_access?.dnsmasq_nftset ?? false
	};
}

function str_arrays_equal(a, b) {
	if (type(a) != 'array' || type(b) != 'array' || length(a) != length(b))
		return false;
	for (let i = 0; i < length(a); i++) {
		if (a[i] !== b[i])
			return false;
	}
	return true;
}

function extract_net_effective(net_ctx) {
	return {
		lan_interfaces: net_ctx.lan_interfaces,
		lan_ifaces: net_ctx.lan_ifaces,
		wan_interfaces: net_ctx.wan_interfaces
	};
}

function resolve_runtime_network(uci_cfg, paths, override_topology) {
	let nopts = {
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		ubus_dump: paths.ubus_dump_file ? common.read_json(paths.ubus_dump_file) : null,
		proc_route_path: paths.proc_route_path
	};
	if (override_topology == 'side' || override_topology == 'main')
		nopts.topology = override_topology;
	return load_mod('network').resolve_context(uci_cfg, nopts);
}

function resolve_effective_proxy_fields(bctx, prev, uci_cfg) {
	let peff = (type(prev?.effective) == 'object') ? prev.effective : {};
	let p = uci_cfg?.proxy || {};
	let out_mark_int = common.hex_u32_parse(bctx?.effective_outbound_mark) ??
		common.hex_u32_parse(peff.outbound_mark) ??
		common.hex_u32_parse(p.outbound_mark) ??
		common.DEFAULT_OUTBOUND_MARK;
	let prx_mark_int = common.hex_u32_parse(bctx?.effective_proxy_mark) ??
		common.hex_u32_parse(peff.proxy_mark) ??
		common.hex_u32_parse(p.proxy_mark) ??
		common.DEFAULT_PROXY_MARK;
	let rt_table = common.parse_int_range(bctx?.effective_route_table, 1, 252) ??
		common.parse_int_range(peff.route_table, 1, 252) ??
		common.parse_int_range(p.route_table, 1, 252) ??
		common.DEFAULT_ROUTE_TABLE;
	return {
		outbound_mark: common.format_hex_u32(out_mark_int),
		proxy_mark: common.format_hex_u32(prx_mark_int),
		route_table: rt_table
	};
}

function build_state_payload(state_name, uci_cfg, ctx, config_hash, warnings, last_error, acc_summary, old_state, paths) {
	let g = uci_cfg?.global || {};
	let d = uci_cfg?.dns || {};
	let bctx = ctx || {};
	let prev = (type(old_state) == 'object') ? old_state : {};
	let proxy_eff = resolve_effective_proxy_fields(bctx, prev, uci_cfg);
	let active_target = common.resolve_active_target(uci_cfg, {
		composers_dir: paths?.composers_dir,
		profiles_dir: paths?.profiles_dir
	});
	let active_kind = active_target.ok ? active_target.kind : (bctx.active_kind ?? null);
	let cbin = exists(bctx, 'core_bin')
		? bctx.core_bin
		: common.resolve_active_core_bin(uci_cfg, { bin_path: paths?.bin_path, bin_dir: paths?.bin_dir });
	let slot_ch = cbin ? load_mod('core_manager').resolve_managed_slot_channel(cbin, uci_cfg, { bin_dir: paths?.bin_dir }) : null;

	let payload = {
		state: state_name,
		static_guard: false,
		enabled: (g.enabled == '1'),
		topology: (bctx.topology == 'side' || bctx.topology == 'main')
			? bctx.topology
			: ((prev.topology == 'side') ? 'side' : 'main'),
		proxy_mode: g.proxy_mode || 'tproxy_redirect',
		fail_open: (g.fail_open == '1'),
		active_profile: g.active_profile || '',
		active_kind: active_kind,
		active_name: active_target.ok ? active_target.name : '',
		composer: (active_kind == 'composer')
			? (bctx.composer ?? ((prev?.active_profile == (g.active_profile || '')) ? (prev?.composer ?? null) : null))
			: null,
		config_hash: config_hash || null,
		core: {
			bin_path: cbin,
			managed: (slot_ch != null),
			channel: slot_ch,
			release_type: bctx.core_release_type ?? null,
			version: bctx.core_version || null,
			bin_sha256: bctx.bin_sha256 ?? null,
			bin_size: bctx.bin_size ?? null,
			bin_mtime: bctx.bin_mtime ?? null,
			bin_inode: bctx.bin_inode ?? null
		},
		effective: {
			...proxy_eff,
			proxy_local: exists(bctx, 'proxy_local')
				? (bctx.proxy_local === true)
				: common.is_proxy_local(uci_cfg),
			skgid: exists(bctx, 'effective_skgid') ? bctx.effective_skgid : (prev?.effective?.skgid ?? null),
			gomemlimit: exists(bctx, 'effective_gomemlimit') ? bctx.effective_gomemlimit : (prev?.effective?.gomemlimit ?? null),
			redirect_port: bctx.effective_redirect_port ?? null,
			tproxy_port: bctx.effective_tproxy_port ?? null,
			dns_mode: d.mode || 'none',
			dns_port: bctx.effective_dns_port ?? null,
			local_dns_source: exists(bctx, 'local_dns_source') ? (bctx.local_dns_source || 'none') : (prev?.effective?.local_dns_source ?? 'none'),
			local_dns_server: exists(bctx, 'local_dns_server') ? (bctx.local_dns_server ?? null) : (prev?.effective?.local_dns_server ?? null),
			local_dns_interface: exists(bctx, 'local_dns_interface') ? (bctx.local_dns_interface ?? null) : (prev?.effective?.local_dns_interface ?? null),
			lan_interfaces: (type(bctx.lan_interfaces) == 'array') ? bctx.lan_interfaces : (prev?.effective?.lan_interfaces ?? []),
			lan_ifaces: (type(bctx.lan_ifaces) == 'array') ? bctx.lan_ifaces : (prev?.effective?.lan_ifaces ?? []),
			wan_interfaces: (type(bctx.wan_interfaces) == 'array') ? bctx.wan_interfaces : (prev?.effective?.wan_interfaces ?? []),
			acl_uses_direct_dns: exists(bctx, 'acl_uses_direct_dns') ? (bctx.acl_uses_direct_dns === true) : (prev?.effective?.acl_uses_direct_dns ?? false),
			acl_direct_dns: exists(bctx, 'acl_direct_dns') ? (bctx.acl_direct_dns ?? null) : (prev?.effective?.acl_direct_dns ?? null),
			inbound_sources: bctx.inbound_sources || { redirect: null, tproxy: null },
			fakeip: bctx.fakeip || { ipv4: [], ipv6: [] }
		},
		access: acc_summary || default_access_summary(uci_cfg, prev.access),
		apis: bctx.apis || {
			singbox_api: { detected: false },
			clash_api: { detected: false }
		},
		warnings: warnings || [],
		last_error: last_error || null,
		updated_at: time()
	};

	if (type(bctx.dom_rule_sigs) == 'object')
		payload.dom_rule_sigs = bctx.dom_rule_sigs;
	else if (type(prev.dom_rule_sigs) == 'object')
		payload.dom_rule_sigs = prev.dom_rule_sigs;
	if (type(prev.list_meta) == 'object')
		payload.list_meta = prev.list_meta;
	if (type(prev.sub_meta) == 'object')
		payload.sub_meta = prev.sub_meta;

	return payload;
}

function build_standby_base_state(is_waiting, uci_cfg, old_state, net_ctx, bctx, extra, paths, fail_open) {
	let eff_fakeip = bctx?.fakeip || old_state?.effective?.fakeip;
	let eff_dns_port = bctx?.effective_dns_port ?? old_state?.effective?.dns_port;
	let net_eff = extract_net_effective(net_ctx);
	let next_effective = is_waiting
		? {
			...resolve_effective_proxy_fields(bctx, old_state, uci_cfg),
			proxy_local: common.is_proxy_local(uci_cfg),
			skgid: common.resolve_group_gid(common.NIMBUS_GROUP, paths.group_file),
			gomemlimit: compute_gomemlimit(uci_cfg?.global?.gomemlimit),
			redirect_port: bctx?.effective_redirect_port ?? null,
			tproxy_port: bctx?.effective_tproxy_port ?? null,
			dns_mode: uci_cfg?.dns?.mode || 'none',
			dns_port: eff_dns_port ?? null,
			local_dns_source: 'pending',
			local_dns_server: null,
			local_dns_interface: null,
			...net_eff,
			acl_uses_direct_dns: false,
			acl_direct_dns: null,
			inbound_sources: bctx?.inbound_sources || { redirect: null, tproxy: null },
			fakeip: eff_fakeip || { ipv4: [], ipv6: [] }
		}
		: ((old_state?.effective?.local_dns_source == 'pending')
			? {
				...(old_state?.effective || {}),
				local_dns_source: 'none',
				local_dns_server: null,
				local_dns_interface: null,
				...net_eff
			}
			: {
				...(old_state?.effective || {}),
				...net_eff
			});
	let next_apis = (is_waiting && type(bctx?.apis) == 'object') ? bctx.apis : old_state?.apis;
	let st_core_bin = (is_waiting && extra.core_bin) ? fs.stat(extra.core_bin) : null;
	let wait_slot_ch = (is_waiting && extra.core_bin)
		? load_mod('core_manager').resolve_managed_slot_channel(extra.core_bin, uci_cfg, { bin_dir: paths?.bin_dir })
		: null;
	let next_core = (is_waiting && extra.core_bin)
		? {
			bin_path: extra.core_bin,
			managed: (wait_slot_ch != null),
			channel: wait_slot_ch,
			release_type: bctx?.core_release_type ?? old_state?.core?.release_type ?? null,
			version: bctx?.core_version || old_state?.core?.version || null,
			bin_sha256: null,
			bin_size: st_core_bin?.size ?? null,
			bin_mtime: st_core_bin?.mtime ?? null
		}
		: old_state?.core;

	let active_target = common.resolve_active_target(uci_cfg, {
		composers_dir: paths.composers_dir,
		profiles_dir: paths.profiles_dir
	});
	let active_kind = active_target.ok ? active_target.kind : null;
	return {
		...old_state,
		enabled: (uci_cfg?.global?.enabled == '1'),
		topology: net_ctx.topology,
		active_profile: uci_cfg?.global?.active_profile || '',
		active_kind: active_kind,
		active_name: active_target.ok ? active_target.name : '',
		composer: (active_kind == 'composer')
			? (bctx?.composer ?? ((old_state?.active_profile == (uci_cfg?.global?.active_profile || '')) ? (old_state?.composer ?? null) : null))
			: null,
		core: next_core,
		effective: next_effective,
		apis: next_apis,
		fail_open: fail_open,
		updated_at: time()
	};
}

function apply_lockdown_in_place(sctx) {
	let merged_warnings = sctx.warnings;
	if (type(sctx.extra.warnings) != 'array' && type(sctx.old_state.warnings) == 'array')
		merged_warnings = state_store.merge_warnings(merged_warnings, sctx.old_state.warnings);

	let live_eff = (type(sctx.old_state.effective) == 'object')
		? { ...sctx.old_state.effective }
		: { ...sctx.base_state.effective };
	if (type(live_eff.dns_mode) != 'string' || length(live_eff.dns_mode) == 0)
		live_eff.dns_mode = sctx.uci_cfg?.dns?.mode || 'none';
	if (type(live_eff.proxy_local) != 'bool')
		live_eff.proxy_local = common.is_proxy_local(sctx.uci_cfg);
	if (live_eff.dns_mode == 'dnsmasq_singbox') {
		merged_warnings = state_store.merge_warnings(merged_warnings, [
			state_store.make_warning(state_store.W_LOCKDOWN_DNS, state_store.SCOPE_RUNTIME,
				'LOCKDOWN active while dns.mode="dnsmasq_singbox": router local DNS resolution is blocked to prevent DNS leaks; stop service to restore dnsmasq')
		]);
	}
	if (live_eff.proxy_local) {
		merged_warnings = state_store.merge_warnings(merged_warnings, [
			state_store.make_warning(state_store.W_LOCKDOWN_PROXY_LOCAL, state_store.SCOPE_RUNTIME,
				'LOCKDOWN active while global.proxy_local="1": router-local proxied outbound traffic is blocked to prevent IP leaks; stop service to restore direct router outbound')
		]);
	}
	let live_topo = (sctx.old_state.topology == 'side' || sctx.old_state.topology == 'main')
		? sctx.old_state.topology
		: sctx.net_ctx.topology;
	state_store.write({
		...sctx.base_state,
		state: 'lockdown',
		static_guard: false,
		topology: live_topo,
		effective: live_eff,
		access: sctx.old_state.access || default_access_summary(sctx.uci_cfg, sctx.old_state.access),
		dom_rule_sigs: (type(sctx.old_state.dom_rule_sigs) == 'object') ? sctx.old_state.dom_rule_sigs : {},
		warnings: merged_warnings,
		last_error: sctx.reason
	}, sctx.paths.state_file);
}

function apply_static_guard_standby(sctx) {
	let merged_warnings = sctx.warnings;
	let paths = sctx.paths;
	let guard_res = load_mod('nft_manager').apply_static_guard({
		output_path: paths.rules_file,
		list_sets_file: paths.list_sets_file,
		wan_sets_file: paths.wan_sets_file,
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run,
		check_only: paths.nft_check_only
	});
	let guard_ok = (guard_res.ok === true);
	let final_error = sctx.is_waiting ? null : sctx.reason;

	if (!paths.skip_routes)
		load_mod('route_manager').cleanup_routes(make_route_opts(sctx.uci_cfg, paths));

	if (guard_ok) {
		let dns_res = maybe_restore_dns(paths);
		if (type(dns_res) == 'object' && dns_res.ok === false) {
			let dns_err = sprintf('failed to restore dnsmasq while entering static guard: %s', dns_res.error || 'dns error');
			common.log_msg('warn', dns_err, paths.log_file);
			merged_warnings = state_store.merge_warnings(merged_warnings, [
				state_store.make_warning(state_store.W_LOCKDOWN_DNS_RESTORE, state_store.SCOPE_RUNTIME, dns_err)
			]);
		}
	} else {
		final_error = sprintf(
			'%s (CRITICAL: failed to apply static guard rules: %s)',
			sctx.reason,
			guard_res.error || 'nft error'
		);
		common.log_msg('error', final_error, paths.log_file);
	}

	state_store.write({
		...sctx.base_state,
		state: guard_ok ? (sctx.is_waiting ? 'waiting' : 'lockdown') : 'stopped',
		static_guard: guard_ok,
		access: default_access_summary(sctx.uci_cfg, sctx.old_state.access),
		dom_rule_sigs: {},
		warnings: merged_warnings,
		last_error: final_error
	}, paths.state_file);
}

function apply_fail_open_standby(sctx) {
	let merged_warnings = sctx.warnings;
	let paths = sctx.paths;
	fs.unlink(paths.list_sets_file);
	fs.unlink(paths.wan_sets_file);
	let del_res = load_mod('nft_manager').delete_table({
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run
	});
	if (!del_res.ok) {
		let del_warn = sprintf('failed to delete table inet nimbus during fail-open recovery: %s', del_res.error || 'nft error');
		common.log_msg('error', del_warn, paths.log_file);
		merged_warnings = state_store.merge_warnings(merged_warnings, [
			state_store.make_warning(state_store.W_LOCKDOWN_NFT_DELETE, state_store.SCOPE_RUNTIME, del_warn)
		]);
	}

	if (!paths.skip_routes)
		load_mod('route_manager').cleanup_routes(make_route_opts(sctx.uci_cfg, paths));

	let dns_res = maybe_restore_dns(paths);
	if (type(dns_res) == 'object' && dns_res.ok === false) {
		let dns_err = sprintf('failed to restore dnsmasq during fail-open recovery: %s', dns_res.error || 'dns error');
		common.log_msg('error', dns_err, paths.log_file);
		merged_warnings = state_store.merge_warnings(merged_warnings, [
			state_store.make_warning(state_store.W_LOCKDOWN_DNS_RESTORE, state_store.SCOPE_RUNTIME, dns_err)
		]);
	}

	state_store.write({
		...sctx.base_state,
		state: sctx.is_waiting ? 'waiting' : 'stopped',
		static_guard: false,
		access: default_access_summary(sctx.uci_cfg, sctx.old_state.access),
		dom_rule_sigs: {},
		warnings: merged_warnings,
		last_error: sctx.is_waiting ? null : sctx.reason
	}, paths.state_file);
}

function apply_standby_state(mode_kind, reason, paths, existing_lock, extra_opts) {
	let is_waiting = (mode_kind == 'waiting');
	let extra = extra_opts || {};
	let lock_fh = existing_lock || common.acquire_lock(LOCK_TIMEOUT_MS, paths.lock_file);
	if (!lock_fh) {
		common.log_msg('error', sprintf('failed to acquire lock for standby state (%s); aborting to avoid racing active operation: %s', mode_kind, reason), paths.log_file);
		return;
	}

	let uci_cfg = extra.uci_cfg || common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let old_state = extra.old_state || state_store.read(paths.state_file) || {};

	if (extra.from_daemon === true && (uci_cfg?.global?.enabled != '1' || old_state.state == 'stopped')) {
		common.log_msg('info', sprintf('daemon standby ignored because service is already stopped or disabled: %s', reason), paths.log_file);
		if (!existing_lock)
			common.release_lock(lock_fh);
		return;
	}

	if (!(extra.preserve_live_pid === true && common.is_pid_alive(paths.pid_file)))
		fs.unlink(paths.pid_file);

	let fail_open = (uci_cfg?.global?.fail_open == '1');
	let warnings = state_store.dedupe_warnings(extra.warnings || []);

	if (is_waiting)
		common.log_msg('info', sprintf('entering waiting state (fail_open=%s): %s', fail_open ? '1' : '0', reason), paths.log_file);
	else
		common.log_msg('error', sprintf('fail handler triggered (fail_open=%s): %s', fail_open ? '1' : '0', reason), paths.log_file);

	let bctx = (type(extra.context) == 'object') ? extra.context : null;
	let net_ctx = extra.net_ctx || resolve_runtime_network(uci_cfg, paths, null);
	let base_state = build_standby_base_state(is_waiting, uci_cfg, old_state, net_ctx, bctx, extra, paths, fail_open);
	let sctx = {
		base_state: base_state,
		uci_cfg: uci_cfg,
		old_state: old_state,
		net_ctx: net_ctx,
		is_waiting: is_waiting,
		reason: reason,
		warnings: warnings,
		extra: extra,
		paths: paths
	};

	if (!fail_open) {
		let keep_in_place = (
			!is_waiting &&
			extra.allow_in_place === true &&
			old_state.state == 'running' &&
			old_state.static_guard !== true &&
			(paths.nft_dry_run || paths.nft_check_only || load_mod('nft_manager').table_exists({ nft_bin: paths.nft_bin }))
		);

		if (keep_in_place)
			apply_lockdown_in_place(sctx);
		else
			apply_static_guard_standby(sctx);
	} else {
		apply_fail_open_standby(sctx);
	}

	if (!existing_lock && lock_fh)
		common.release_lock(lock_fh);
}

function execute_fail_handler(reason, paths, existing_lock, extra_opts) {
	return apply_standby_state('fail', reason, paths, existing_lock, extra_opts || null);
}

function enter_waiting_upstream(bres, paths, existing_lock, uci_cfg, old_state, core_bin, preserve_live_pid, net_ctx) {
	return apply_standby_state('waiting', bres?.error || 'waiting for upstream DNS from OpenWrt network interfaces', paths, existing_lock, {
		uci_cfg: uci_cfg,
		old_state: old_state,
		core_bin: core_bin,
		net_ctx: net_ctx,
		context: bres?.context,
		warnings: bres?.warnings || bres?.context?.warnings || [],
		preserve_live_pid: (preserve_live_pid === true)
	});
}

function record_preserved_live_error(reason, paths, old_state) {
	common.log_msg('error', sprintf('live reload precheck failed (preserving running service): %s', reason), paths.log_file);
	let next_state = {
		...(old_state || {}),
		state: 'running',
		static_guard: false,
		last_error: reason,
		updated_at: time()
	};
	state_store.write(next_state, paths.state_file);
	return common.EXIT_PRESERVE_LIVE_FAIL;
}

function cmd_boot_guard(paths) {
	let lock_ms = env_int('NIMBUS_LOCK_TIMEOUT_MS', LOCK_TIMEOUT_MS);
	let lock_fh = common.acquire_lock(lock_ms, paths.lock_file);
	if (!lock_fh)
		return 0;

	let uci_cfg = common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let g = uci_cfg?.global || {};
	if (g.enabled != '1' || g.fail_open == '1') {
		common.release_lock(lock_fh);
		return 0;
	}

	let old_state = state_store.read(paths.state_file) || {};
	if (old_state.state == 'running' && common.is_pid_alive(paths.pid_file)) {
		common.release_lock(lock_fh);
		return 0;
	}

	let gres = load_mod('nft_manager').apply_static_guard({
		output_path: paths.rules_file,
		list_sets_file: paths.list_sets_file,
		wan_sets_file: paths.wan_sets_file,
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run,
		check_only: paths.nft_check_only
	});
	if (gres.ok) {
		let st = build_state_payload('preparing', uci_cfg, {}, null, [], null, null, old_state, paths);
		st.static_guard = true;
		state_store.write(st, paths.state_file);
	} else {
		common.log_msg('error', sprintf('boot guard failed to load static rules: %s', gres.error || 'nft error'), paths.log_file);
	}

	common.release_lock(lock_fh);
	return gres.ok ? 0 : 1;
}

function cmd_prepare_start(paths, mode) {
	let is_reload = (mode == 'reload');
	let is_live_transition = (mode == 'reload' || mode == 'restart');
	let lock_ms = env_int('NIMBUS_LOCK_TIMEOUT_MS', LOCK_TIMEOUT_MS);
	let lock_fh = common.acquire_lock(lock_ms, paths.lock_file);
	if (!lock_fh) {
		common.log_msg('error', 'failed to acquire lock for service preparation', paths.log_file);
		return common.EXIT_LOCKED;
	}

	let uci_cfg = common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let old_state = state_store.read(paths.state_file) || {};
	if (is_reload && getenv('NIMBUS_HOTPLUG_WAKEUP') == '1' && old_state.state != 'waiting') {
		common.release_lock(lock_fh);
		return common.EXIT_SKIP_RESTART;
	}

	let has_healthy_live = (is_live_transition && old_state.state == 'running' && common.is_pid_alive(paths.pid_file));

	let net = load_mod('network');
	let cb = load_mod('config_builder');
	let dns = load_mod('dns_manager');
	let lan_chk = net.validate_lan_interfaces(uci_cfg);
	if (!lan_chk.ok) {
		let rc = has_healthy_live
			? record_preserved_live_error(lan_chk.error, paths, old_state)
			: (execute_fail_handler(lan_chk.error, paths, lock_fh, { preserve_live_pid: is_live_transition }), 1);
		common.release_lock(lock_fh);
		return rc;
	}
	let old_hash = old_state.config_hash || common.sha256_file(paths.config_file);
	let core_bin = resolve_core_bin(paths, uci_cfg);
	if (!core_bin) {
		let err_msg = 'No active sing-box core configured; please select or install one in Core Management';
		let rc = has_healthy_live
			? record_preserved_live_error(err_msg, paths, old_state)
			: (execute_fail_handler(err_msg, paths, lock_fh, { preserve_live_pid: is_live_transition }), 1);
		common.release_lock(lock_fh);
		return rc;
	}

	let pre_dns_vcheck = dns.validate_dns_params(uci_cfg);
	if (!pre_dns_vcheck.ok) {
		let err_msg = pre_dns_vcheck.error || 'invalid DNS configuration';
		let rc = has_healthy_live
			? record_preserved_live_error(err_msg, paths, old_state)
			: (execute_fail_handler(err_msg, paths, lock_fh, { preserve_live_pid: is_live_transition }), 1);
		common.release_lock(lock_fh);
		return rc;
	}

	let net_ctx = resolve_runtime_network(uci_cfg, paths, null);
	if (!is_live_transition) {
		let prep_state = build_state_payload('preparing', uci_cfg, {
			topology: net_ctx.topology,
			...extract_net_effective(net_ctx),
			core_bin: core_bin,
			bin_sha256: old_state?.core?.bin_sha256 ?? null
		}, old_hash, [], null, null, old_state, paths);
		prep_state.static_guard = (old_state.static_guard === true);
		state_store.write(prep_state, paths.state_file);
	}

	let build_opts = {
		uci: uci_cfg,
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		bin_path: core_bin,
		profile_path: paths.profile_path,
		composers_dir: paths.composers_dir,
		profiles_dir: paths.profiles_dir,
		output_path: paths.config_file,
		check_dir: paths.check_dir,
		resolv_auto_path: paths.resolv_auto_path,
		net_ctx: net_ctx,
		wan_dns_servers: paths.wan_dns_servers
	};
	let bres = cb.build_config(build_opts);

	if (!bres.ok && bres.waiting_upstream === true) {
		// Re-check once before applying standby guard (in case WAN DNS arrived during sing-box check)
		net_ctx = resolve_runtime_network(uci_cfg, paths, null);
		build_opts.net_ctx = net_ctx;
		let recheck_pre = net.resolve_wan_upstream_dns(uci_cfg, build_opts);
		if (recheck_pre.server) {
			bres = cb.build_config(build_opts);
		} else {
			enter_waiting_upstream(bres, paths, lock_fh, uci_cfg, old_state, core_bin, is_live_transition, net_ctx);
			has_healthy_live = false;
			// Re-check once after applying standby guard while still holding nimbus.lock so a
			// concurrent hotplug ifup that timed out on nimbus.lock cannot cause a lost wakeup.
			net_ctx = resolve_runtime_network(uci_cfg, paths, null);
			build_opts.net_ctx = net_ctx;
			let recheck_post = net.resolve_wan_upstream_dns(uci_cfg, build_opts);
			if (recheck_post.server) {
				old_state = state_store.read(paths.state_file) || old_state;
				bres = cb.build_config(build_opts);
			}
		}
	}

	if (!bres.ok) {
		if (bres.waiting_upstream === true) {
			if (state_store.read(paths.state_file)?.state != 'waiting')
				enter_waiting_upstream(bres, paths, lock_fh, uci_cfg, old_state, core_bin, is_live_transition, net_ctx);
			common.release_lock(lock_fh);
			return common.EXIT_WAIT_UPSTREAM;
		}
		let err_msg = bres.error || 'configuration validation failed';
		let rc = has_healthy_live
			? record_preserved_live_error(err_msg, paths, old_state)
			: (execute_fail_handler(err_msg, paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx }), 1);
		common.release_lock(lock_fh);
		return rc;
	}

	let ver_str = bres.context?.core_version || null;
	let ver_rel_type = bres.context?.core_release_type || null;
	if (!ver_str || !ver_rel_type) {
		let pver = common.probe_core_version(core_bin);
		if (pver.ok) {
			if (!ver_str)
				ver_str = pver.version;
			if (!ver_rel_type)
				ver_rel_type = pver.release_type || 'unknown';
		}
	}
	let st_core_bin = fs.stat(core_bin);
	let old_core = old_state?.core;
	let can_reuse_sha = (
		type(old_core?.bin_sha256) == 'string' && length(old_core.bin_sha256) > 0 &&
		old_core.bin_path == core_bin &&
		st_core_bin != null &&
		old_core.bin_size == st_core_bin.size &&
		old_core.bin_mtime == st_core_bin.mtime &&
		old_core.bin_inode != null &&
		old_core.bin_inode == st_core_bin.inode
	);
	let new_bin_sha = can_reuse_sha ? old_core.bin_sha256 : common.sha256_file(core_bin);
	let effective_gomemlimit = compute_gomemlimit(uci_cfg?.global?.gomemlimit);
	let core_stamp = compute_core_stamp(core_bin, ver_str, new_bin_sha, effective_gomemlimit);

	let new_hash = common.sha256_file(paths.config_file);
	let proxy_local = common.is_proxy_local(uci_cfg);
	let expected_skgid = common.resolve_group_gid(common.NIMBUS_GROUP, paths.group_file);
	let warnings = state_store.dedupe_warnings(bres.context?.warnings || []);
	if (proxy_local && expected_skgid == null) {
		warnings = state_store.merge_warnings(warnings, [
			state_store.make_warning(state_store.W_NO_NIMBUS_GROUP, state_store.SCOPE_RUNTIME,
				'system group "nimbus" not found; router outbound proxy relies solely on SO_MARK anti-loop protection')
		]);
	}
	warnings = state_store.merge_warnings(warnings, load_mod('fw4_diag').check_system_policies(uci_cfg, {
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		net_ctx: net_ctx
	}));

	let acc_model = load_mod('access_manager').collect_access_model(uci_cfg, {
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		local_dir: paths.local_lists_dir,
		cache_dir: paths.cache_lists_dir,
		state_file: paths.state_file
	});

	let dns_vcheck = dns.validate_dns_params(uci_cfg, { effective_dns_port: bres.context?.effective_dns_port });
	if (!dns_vcheck.ok) {
		let err_msg = dns_vcheck.error || 'invalid DNS configuration';
		let rc = has_healthy_live
			? record_preserved_live_error(err_msg, paths, old_state)
			: (execute_fail_handler(err_msg, paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx }), 1);
		common.release_lock(lock_fh);
		return rc;
	}

	let pre_dns_comp = dns.compile_acl_dns(uci_cfg, {
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		net_ctx: net_ctx,
		source_entries: acc_model.source_entries,
		dnsmasq_bin: paths.dnsmasq_bin,
		dnsmasq_has_nftset: paths.dnsmasq_has_nftset,
		resolv_auto_path: paths.resolv_auto_path,
		wan_dns_servers: paths.wan_dns_servers
	});
	if (!pre_dns_comp.ok) {
		let err_msg = pre_dns_comp.error || 'failed to compile ACL DNS configuration';
		let rc = has_healthy_live
			? record_preserved_live_error(err_msg, paths, old_state)
			: (execute_fail_handler(err_msg, paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx }), 1);
		common.release_lock(lock_fh);
		return rc;
	}

	// Always set up policy routes BEFORE applying nftables rules so marked UDP has zero leak window
	if (!paths.skip_routes) {
		let rt_res = load_mod('route_manager').setup_routes(make_route_opts(uci_cfg, paths, {
			net_ctx: net_ctx,
			proxy_mark: bres.context?.effective_proxy_mark,
			route_table: bres.context?.effective_route_table
		}));
		if (!rt_res.ok) {
			execute_fail_handler(rt_res.error || 'failed to apply policy routes', paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx });
			common.release_lock(lock_fh);
			return 1;
		}
	}

	let reload_exclude_dom = dns.diff_dom_rule_sigs(
		old_state?.dom_rule_sigs,
		pre_dns_comp.dom_rule_sigs
	);
	let pre_acl_direct_dns = (uci_cfg?.dns?.mode == 'dnsmasq_singbox' && pre_dns_comp.uses_direct_dns === true)
		? (pre_dns_comp.direct_dns || dns.resolve_direct_dns_for_acl(uci_cfg, {
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			net_ctx: net_ctx,
			resolv_auto_path: paths.resolv_auto_path,
			wan_dns_servers: paths.wan_dns_servers
		}))
		: null;

	let nft_res = load_mod('nft_manager').apply_rules({
		uci: uci_cfg,
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		net_ctx: net_ctx,
		context: bres.context,
		acl_direct_dns: pre_acl_direct_dns,
		exclude_dom_sets: reload_exclude_dom,
		source_entries: acc_model.source_entries,
		reset_counters: !(is_reload && old_state.state == 'running'),
		group_file: paths.group_file,
		output_path: paths.rules_file,
		list_sets_file: paths.list_sets_file,
		wan_sets_file: paths.wan_sets_file,
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run,
		check_only: paths.nft_check_only
	});

	if (!nft_res.ok) {
		execute_fail_handler(nft_res.error || 'failed to apply nftables rules', paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx });
		common.release_lock(lock_fh);
		return 1;
	}

	let dns_res = maybe_apply_dns(uci_cfg, bres.context?.effective_dns_port, bres.context?.fakeip, acc_model.source_entries, paths, pre_dns_comp, net_ctx);
	if (type(dns_res) == 'object' && dns_res.ok === false) {
		execute_fail_handler(dns_res.error || 'failed to apply dnsmasq configuration', paths, lock_fh, { preserve_live_pid: is_live_transition, net_ctx: net_ctx });
		common.release_lock(lock_fh);
		return 1;
	}
	if (type(dns_res?.warnings) == 'array')
		warnings = state_store.merge_warnings(warnings, dns_res.warnings);

	if (!paths.skip_cron_sync) {
		let lu_cr = load_mod('list_updater').sync_cron(uci_cfg, {
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			crontab_file: paths.crontab_file
		});
		if (type(lu_cr) == 'object' && lu_cr.ok === false)
			common.log_msg('warn', sprintf('list cron sync failed: %s', lu_cr.error || 'cron error'), paths.log_file);
		let pu_cr = load_mod('profile_updater').sync_cron(uci_cfg, {
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			crontab_file: paths.crontab_file
		});
		if (type(pu_cr) == 'object' && pu_cr.ok === false)
			common.log_msg('warn', sprintf('profile cron sync failed: %s', pu_cr.error || 'cron error'), paths.log_file);
	}

	common.atomic_write(paths.core_stamp_file, core_stamp + '\n', 0600);

	let nftset_cap = dns.resolve_dnsmasq_nftset({
		dnsmasq_bin: paths.dnsmasq_bin,
		dnsmasq_has_nftset: paths.dnsmasq_has_nftset,
		state_file: paths.state_file,
		write_cache: false
	});

	let state_ctx = {
		...(bres.context || {}),
		topology: net_ctx.topology,
		...extract_net_effective(net_ctx),
		proxy_local: proxy_local,
		effective_skgid: expected_skgid,
		effective_gomemlimit: effective_gomemlimit,
		acl_uses_direct_dns: (dns_res?.uses_direct_dns === true),
		acl_direct_dns: dns_res?.direct_dns ?? null,
		dom_rule_sigs: dns_res?.dom_rule_sigs || {},
		core_bin: core_bin,
		core_version: ver_str,
		core_release_type: ver_rel_type,
		bin_sha256: new_bin_sha,
		bin_size: st_core_bin?.size ?? null,
		bin_mtime: st_core_bin?.mtime ?? null,
		bin_inode: st_core_bin?.inode ?? null
	};
	let acc_for_state = {
		...acc_model.summary,
		dnsmasq_nftset: (nftset_cap === true)
	};
	let running_state = build_state_payload('running', uci_cfg, state_ctx, new_hash, warnings, null, acc_for_state, old_state, paths);
	state_store.write(running_state, paths.state_file);

	let skip_restart = false;
	if (is_reload) {
		let old_bin_path = old_state?.core?.bin_path;
		let old_bin_sha = old_state?.core?.bin_sha256;
		let old_core_ver = old_state?.core?.version;
		let core_changed = (
			old_bin_path != core_bin ||
			(old_bin_sha != null && new_bin_sha != old_bin_sha) ||
			(old_bin_sha == null && old_core_ver != null && ver_str != null && old_core_ver != ver_str)
		);
		let old_mem = old_state?.effective?.gomemlimit;
		let mem_changed = (old_mem != null && old_mem != effective_gomemlimit);
		let live_gid = common.read_pid_gid(paths.pid_file);
		let gid_changed = (expected_skgid != null && live_gid != null && live_gid != expected_skgid);
		skip_restart = (
			old_state.state == 'running' &&
			old_hash != null &&
			new_hash == old_hash &&
			!core_changed &&
			!mem_changed &&
			!gid_changed &&
			common.is_pid_alive(paths.pid_file));
	}

	common.release_lock(lock_fh);
	return skip_restart ? common.EXIT_SKIP_RESTART : 0;
}

function cmd_stop(paths) {
	let lock_ms = env_int('NIMBUS_LOCK_TIMEOUT_MS', LOCK_STOP_TIMEOUT_MS);
	let lock_fh = common.acquire_lock(lock_ms, paths.lock_file);
	let uci_cfg = common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let old_state = state_store.read(paths.state_file) || {};
	let stop_warnings = [];
	let last_error = null;
	let had_error = false;

	if (!lock_fh) {
		let lock_err = sprintf('timed out acquiring nimbus lock after %dms during stop; proceeding with forced teardown', lock_ms);
		common.log_msg('error', lock_err, paths.log_file);
		warn(lock_err + '\n');
		push(stop_warnings, state_store.make_warning(state_store.W_STOP_LOCK_TIMEOUT, state_store.SCOPE_RUNTIME, lock_err));
		last_error = lock_err;
		had_error = true;
	}

	let active_target = common.resolve_active_target(uci_cfg, {
		composers_dir: paths.composers_dir,
		profiles_dir: paths.profiles_dir
	});
	let active_kind = active_target.ok ? active_target.kind : null;
	let stopped_effective = (type(old_state?.effective) == 'object')
		? {
			...old_state.effective,
			local_dns_source: 'none',
			local_dns_server: null,
			local_dns_interface: null
		}
		: old_state?.effective;

	function write_stopped_state(warnings_list, err_text) {
		state_store.write({
			...old_state,
			state: 'stopped',
			static_guard: false,
			enabled: (uci_cfg?.global?.enabled == '1'),
			active_profile: uci_cfg?.global?.active_profile || '',
			active_kind: active_kind,
			active_name: active_target.ok ? active_target.name : '',
			composer: (active_kind == 'composer' && old_state?.active_profile == (uci_cfg?.global?.active_profile || ''))
				? (old_state?.composer ?? null)
				: null,
			effective: stopped_effective,
			access: default_access_summary(uci_cfg, old_state.access),
			dom_rule_sigs: {},
			warnings: warnings_list,
			last_error: err_text,
			updated_at: time()
		}, paths.state_file);
	}

	if (old_state.state == 'running' && persist_cache_snapshot(paths))
		fs.unlink(paths.runtime_cache_file);
	fs.unlink(paths.pid_file);
	fs.unlink(paths.list_sets_file);
	fs.unlink(paths.wan_sets_file);
	// During lockless forced teardown (!lock_fh), mark stopped BEFORE tearing down firewall/DNS so concurrent hotplug skips self-heal or wakeup reload
	if (!lock_fh)
		write_stopped_state(stop_warnings, last_error);

	let del_res = load_mod('nft_manager').delete_table({
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run
	});
	if (!del_res.ok) {
		let del_err = sprintf('failed to delete table inet nimbus on stop: %s', del_res.error || 'nft error');
		common.log_msg('error', del_err, paths.log_file);
		warn(del_err + '\n');
		push(stop_warnings, state_store.make_warning(state_store.W_STOP_NFT_DELETE, state_store.SCOPE_RUNTIME, del_err));
		last_error = del_err;
		had_error = true;
	}

	if (!paths.skip_routes)
		load_mod('route_manager').cleanup_routes(make_route_opts(uci_cfg, paths));

	let dns_res = maybe_restore_dns(paths);
	if (type(dns_res) == 'object' && dns_res.ok === false) {
		let dns_err = sprintf('failed to restore dnsmasq on stop: %s', dns_res.error || 'dns error');
		common.log_msg('error', dns_err, paths.log_file);
		warn(dns_err + '\n');
		push(stop_warnings, state_store.make_warning(state_store.W_STOP_DNS_RESTORE, state_store.SCOPE_RUNTIME, dns_err));
		if (!last_error)
			last_error = dns_err;
		had_error = true;
	}

	if (!paths.skip_cron_sync && uci_cfg?.global?.enabled == '0') {
		let lu_cr = load_mod('list_updater').sync_cron(uci_cfg, {
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			crontab_file: paths.crontab_file
		});
		if (type(lu_cr) == 'object' && lu_cr.ok === false)
			common.log_msg('warn', sprintf('list cron sync failed on stop: %s', lu_cr.error || 'cron error'), paths.log_file);
		let pu_cr = load_mod('profile_updater').sync_cron(uci_cfg, {
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			crontab_file: paths.crontab_file
		});
		if (type(pu_cr) == 'object' && pu_cr.ok === false)
			common.log_msg('warn', sprintf('profile cron sync failed on stop: %s', pu_cr.error || 'cron error'), paths.log_file);
	}

	write_stopped_state(stop_warnings, last_error);

	if (lock_fh)
		common.release_lock(lock_fh);
	return had_error ? 1 : 0;
}

function cmd_hotplug(paths, hotplug_action) {
	let lock_fh = common.acquire_lock(LOCK_TIMEOUT_MS, paths.lock_file);
	if (!lock_fh)
		return 0;

	let st = state_store.read(paths.state_file);
	if (type(st) != 'object' || (st.state != 'running' && st.state != 'lockdown' && st.state != 'waiting')) {
		common.release_lock(lock_fh);
		return 0;
	}

	let uci_cfg = common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let net = load_mod('network');
	let nft = load_mod('nft_manager');
	let detected_ctx = null;
	let get_detected_ctx = () => {
		if (!detected_ctx)
			detected_ctx = resolve_runtime_network(uci_cfg, paths, null);
		return detected_ctx;
	};

	if (st.state == 'waiting') {
		if (uci_cfg?.global?.enabled == '1' && hotplug_action != 'ifdown') {
			let wan_res = net.resolve_wan_upstream_dns(uci_cfg, {
				uci_confdir: paths.uci_confdir,
				uci_savedir: paths.uci_savedir,
				net_ctx: get_detected_ctx(),
				resolv_auto_path: paths.resolv_auto_path,
				wan_dns_servers: paths.wan_dns_servers
			});
			if (wan_res.server) {
				common.log_msg('info', sprintf('hotplug detected upstream DNS "%s"; waking service from waiting state', wan_res.server), paths.log_file);
				common.release_lock(lock_fh);
				if (!paths.skip_hotplug_reload && fs.access(paths.init_script, 'x'))
					system([ '/usr/bin/env', 'NIMBUS_HOTPLUG_WAKEUP=1', paths.init_script, 'reload' ], 15000);
				return 0;
			}
		}

		if (st.fail_open === true) {
			common.release_lock(lock_fh);
			return 0;
		}
	}

	if (st.static_guard === true || st.state == 'waiting') {
		if (!paths.nft_dry_run && !paths.nft_check_only && !nft.table_exists({ nft_bin: paths.nft_bin })) {
			let st_rules = fs.stat(paths.rules_file);
			let healed = false;
			if (st_rules && st_rules.type == 'file') {
				common.log_msg('warn', 'hotplug detected missing static guard table; replaying rules.nft', paths.log_file);
				healed = (nft.replay_rules_file(paths.rules_file, { nft_bin: paths.nft_bin }).ok === true);
			}
			if (!healed) {
				common.log_msg('warn', 'hotplug static guard rules.nft missing or replay failed; rebuilding static guard', paths.log_file);
				let sg_res = nft.apply_static_guard({ output_path: paths.rules_file, nft_bin: paths.nft_bin });
				if (type(sg_res) == 'object' && sg_res.ok === false)
					common.log_msg('error', sprintf('hotplug static guard rebuild failed: %s', sg_res.error || 'nft error'), paths.log_file);
			}
		}
		common.release_lock(lock_fh);
		return 0;
	}

	detected_ctx = get_detected_ctx();
	let live_topology = (st.topology == 'side' || st.topology == 'main') ? st.topology : detected_ctx.topology;
	let live_net_ctx = (detected_ctx.topology == live_topology)
		? detected_ctx
		: resolve_runtime_network(uci_cfg, paths, live_topology);
	let iface_res = nft.reload_iface_sets(uci_cfg, {
		uci_confdir: paths.uci_confdir,
		uci_savedir: paths.uci_savedir,
		topology: live_topology,
		net_ctx: live_net_ctx,
		output_path: paths.wan_sets_file,
		nft_bin: paths.nft_bin,
		dry_run: paths.nft_dry_run,
		check_only: paths.nft_check_only
	});
	let iface_synced = (iface_res.ok === true);
	if (!iface_res.ok && !paths.nft_dry_run && !paths.nft_check_only) {
		let tbl_present = nft.table_exists({ nft_bin: paths.nft_bin });
		if (!tbl_present) {
			let st_rules = fs.stat(paths.rules_file);
			let healed = false;
			if (st_rules && st_rules.type == 'file') {
				common.log_msg('warn', 'hotplug detected missing table inet nimbus; replaying rules.nft to self-heal', paths.log_file);
				let heal_res = nft.replay_rules_file(paths.rules_file, { nft_bin: paths.nft_bin });
				if (heal_res.ok) {
					healed = true;
					let st_lst = fs.stat(paths.list_sets_file);
					if (st_lst && st_lst.type == 'file') {
						let lst_res = nft.replay_rules_file(paths.list_sets_file, { nft_bin: paths.nft_bin });
						if (!lst_res.ok)
							common.log_msg('warn', sprintf('hotplug list_sets.nft replay failed: %s', lst_res.error || 'nft error'), paths.log_file);
					}
					let retry_if = nft.reload_iface_sets(uci_cfg, {
						uci_confdir: paths.uci_confdir,
						uci_savedir: paths.uci_savedir,
						topology: live_topology,
						net_ctx: live_net_ctx,
						output_path: paths.wan_sets_file,
						nft_bin: paths.nft_bin,
						force_apply: true
					});
					if (retry_if.ok)
						iface_synced = true;
					else
						common.log_msg('warn', sprintf('hotplug post-heal iface set reload failed: %s', retry_if.error || 'nft error'), paths.log_file);
				}
			}
			if (!healed) {
				execute_fail_handler('hotplug detected missing table inet nimbus and failed to replay rules.nft', paths, lock_fh, { preserve_live_pid: true, net_ctx: live_net_ctx });
				common.release_lock(lock_fh);
				if (!paths.skip_hotplug_reload && fs.access(paths.init_script, 'x'))
					system([ paths.init_script, 'stop_daemon' ], 15000);
				return 0;
			}
		} else {
			common.log_msg('warn', sprintf('hotplug iface set reload failed while table exists: %s', iface_res.error || 'nft error'), paths.log_file);
		}
	}

	let need_full_reload = false;
	let need_acl_reload = false;
	if (hotplug_action != 'ifdown' &&
		detected_ctx.topology != live_topology &&
		st.state == 'running') {
		common.log_msg('info', sprintf('hotplug detected topology change (%s -> %s); triggering reload', live_topology, detected_ctx.topology), paths.log_file);
		need_full_reload = true;
	}

	if (!need_full_reload && iface_synced && live_net_ctx != null) {
		let cur_eff = (type(st.effective) == 'object') ? st.effective : {};
		if (!str_arrays_equal(cur_eff.lan_interfaces, live_net_ctx.lan_interfaces) ||
			!str_arrays_equal(cur_eff.lan_ifaces, live_net_ctx.lan_ifaces) ||
			!str_arrays_equal(cur_eff.wan_interfaces, live_net_ctx.wan_interfaces)) {
			st.effective = {
				...cur_eff,
				...extract_net_effective(live_net_ctx)
			};
			st.updated_at = time();
			state_store.write(st, paths.state_file);
		}
	}

	if (!need_full_reload && (st.state == 'running' || st.state == 'lockdown') && !paths.skip_routes) {
		let er_res = load_mod('route_manager').ensure_routes(make_route_opts(uci_cfg, paths, {
			topology: live_topology,
			net_ctx: live_net_ctx,
			proxy_mark: st?.effective?.proxy_mark,
			route_table: st?.effective?.route_table
		}));
		if (type(er_res) == 'object' && er_res.ok === false)
			common.log_msg('warn', sprintf('hotplug route ensure failed: %s', er_res.error || 'route error'), paths.log_file);
	}

	if (!need_full_reload && st.state == 'running' && hotplug_action != 'ifdown') {
		let sb_uses_wan = (st?.effective?.local_dns_source == 'wan');
		let acl_uses_wan = (st?.effective?.acl_uses_direct_dns === true);
		if (sb_uses_wan || acl_uses_wan) {
			let wan_res = net.resolve_wan_upstream_dns(uci_cfg, {
				uci_confdir: paths.uci_confdir,
				uci_savedir: paths.uci_savedir,
				net_ctx: live_net_ctx,
				resolv_auto_path: paths.resolv_auto_path,
				wan_dns_servers: paths.wan_dns_servers
			});
			if (wan_res.server) {
				if (sb_uses_wan && wan_res.server != st?.effective?.local_dns_server)
					need_full_reload = true;
				else if (acl_uses_wan && wan_res.server != st?.effective?.acl_direct_dns)
					need_acl_reload = true;
			}
		}
	}

	if (need_acl_reload && !need_full_reload) {
		let acl_rl = load_mod('access_manager').reload_access_control(uci_cfg, {
			skip_lock: true,
			uci_confdir: paths.uci_confdir,
			uci_savedir: paths.uci_savedir,
			local_dir: paths.local_lists_dir,
			cache_dir: paths.cache_lists_dir,
			state_file: paths.state_file,
			rules_file: paths.rules_file,
			list_sets_file: paths.list_sets_file,
			group_file: paths.group_file,
			nft_bin: paths.nft_bin,
			acl_conf_dir: paths.acl_conf_dir,
			dnsmasq_bin: paths.dnsmasq_bin,
			dnsmasq_init: paths.dnsmasq_init,
			dnsmasq_has_nftset: paths.dnsmasq_has_nftset,
			resolv_auto_path: paths.resolv_auto_path,
			net_ctx: live_net_ctx,
			wan_dns_servers: paths.wan_dns_servers,
			skip_dns_reload: paths.skip_dns_reload,
			nft_dry_run: paths.nft_dry_run,
			nft_check_only: paths.nft_check_only
		});
		if (type(acl_rl) == 'object' && acl_rl.ok === false)
			common.log_msg('warn', sprintf('hotplug ACL reload failed: %s', acl_rl.error || 'acl error'), paths.log_file);
	}

	common.release_lock(lock_fh);

	if (need_full_reload && !paths.skip_hotplug_reload && fs.access(paths.init_script, 'x'))
		system([ paths.init_script, 'reload' ], 15000);

	return 0;
}

function run_supervisor_daemon(paths) {
	let uci_cfg = common.uci_get_all('nimbus', paths.uci_confdir, paths.uci_savedir);
	let bin_path = resolve_core_bin(paths, uci_cfg);
	if (!bin_path) {
		execute_fail_handler('No active sing-box core configured; please select or install one in Core Management', paths, null, { allow_in_place: true, from_daemon: true });
		return 1;
	}
	let gomemlimit = getenv('GOMEMLIMIT') || compute_gomemlimit(uci_cfg?.global?.gomemlimit);
	let gogc = getenv('GOGC') || '50';

	let max_retries = env_int('NIMBUS_MAX_RETRIES', DEFAULT_MAX_RETRIES);
	let retry_window_sec = env_int('NIMBUS_RETRY_WINDOW_SEC', DEFAULT_RETRY_WINDOW_SEC);
	let retry_backoff_ms = env_int('NIMBUS_RETRY_BACKOFF_MS', DEFAULT_RETRY_BACKOFF_MS);
	let log_timer_ms = env_int('NIMBUS_LOG_TIMER_MS', DEFAULT_LOG_TIMER_MS);
	let kill_grace_ms = env_int('NIMBUS_KILL_GRACE_MS', DEFAULT_KILL_GRACE_MS);

	let stopping = false;
	let child_proc = null;
	let child_pid = null;
	let retry_count = 0;
	let window_start = 0;
	let last_spawn_ts = 0;
	let retry_timer = null;
	let kill_timer = null;
	let log_timer = null;
	let sig_term = null;
	let sig_int = null;

	function cleanup_timers() {
		if (retry_timer) {
			retry_timer.cancel();
			retry_timer = null;
		}
		if (kill_timer) {
			kill_timer.cancel();
			kill_timer = null;
		}
		if (log_timer) {
			log_timer.cancel();
			log_timer = null;
		}
	}

	function cleanup_signals() {
		if (sig_term) {
			sig_term.delete();
			sig_term = null;
		}
		if (sig_int) {
			sig_int.delete();
			sig_int = null;
		}
	}

	function spawn_child() {
		if (stopping)
			return;

		last_spawn_ts = clock(true)[0];
		let child_env = {
			PATH: getenv('PATH') || '/usr/sbin:/usr/bin:/sbin:/bin',
			HOME: paths.work_dir,
			GOMEMLIMIT: gomemlimit,
			GOGC: gogc
		};

		child_proc = uloop.process(
			bin_path,
			[ 'run', '-c', paths.config_file, '-D', paths.work_dir ],
			child_env,
			(exit_code) => {
				let exited_pid = child_pid;
				child_proc = null;
				child_pid = null;
				unlink_own_pid(paths.pid_file, exited_pid);

				if (stopping) {
					cleanup_timers();
					uloop.end();
					return;
				}

				let now = clock(true)[0];
				if (window_start == 0 || (now - window_start) >= retry_window_sec ||
					(last_spawn_ts > 0 && (now - last_spawn_ts) >= retry_window_sec)) {
					window_start = now;
					retry_count = 0;
				}

				retry_count++;
				if (retry_count <= max_retries) {
					common.log_msg(
						'warn',
						sprintf('sing-box (pid=%s) exited with code %d; retry %d/%d in %dms',
							'' + exited_pid, exit_code, retry_count, max_retries, retry_backoff_ms),
						paths.log_file
					);
					retry_timer = uloop.timer(retry_backoff_ms, () => {
						retry_timer = null;
						spawn_child();
					});
					return;
				}

				cleanup_timers();
				let reason = sprintf(
					'sing-box crashed repeatedly (%d retries exhausted within %ds, last exit code %d)',
					max_retries, retry_window_sec, exit_code
				);
				execute_fail_handler(reason, paths, null, { allow_in_place: true, from_daemon: true });
				uloop.end();
			}
		);

		if (!child_proc) {
			cleanup_timers();
			execute_fail_handler(sprintf('failed to spawn sing-box binary: %s', bin_path), paths, null, { allow_in_place: true, from_daemon: true });
			uloop.end();
			return;
		}

		child_pid = child_proc.pid();
		common.atomic_write(paths.pid_file, sprintf('%d\n', child_pid), 0644);
	}

	function handle_stop_signal() {
		if (stopping)
			return;
		stopping = true;

		if (retry_timer) {
			retry_timer.cancel();
			retry_timer = null;
		}
		if (log_timer) {
			log_timer.cancel();
			log_timer = null;
		}

		if (child_proc && child_pid != null) {
			let stopping_pid = child_pid;
			system([ '/bin/kill', '-TERM', '' + stopping_pid ]);
			kill_timer = uloop.timer(kill_grace_ms, () => {
				if (child_pid != null)
					system([ '/bin/kill', '-KILL', '' + child_pid ]);
				unlink_own_pid(paths.pid_file, stopping_pid);
				cleanup_timers();
				uloop.end();
			});
			return;
		}

		cleanup_timers();
		uloop.end();
	}

	function schedule_log_truncation() {
		if (stopping)
			return;
		log_timer = uloop.timer(log_timer_ms, () => {
			common.truncate_log_hysteresis(paths.log_file, common.LOG_HIGH_BYTES, common.LOG_KEEP_BYTES);
			if (!stopping)
				schedule_log_truncation();
		});
	}

	try {
		common.ensure_dir(paths.work_dir, 0755);
		restore_cache_snapshot(paths);
		uloop.init();

		sig_term = uloop.signal('SIGTERM', handle_stop_signal);
		sig_int = uloop.signal('SIGINT', handle_stop_signal);

		common.truncate_log_hysteresis(paths.log_file, common.LOG_HIGH_BYTES, common.LOG_KEEP_BYTES);
		schedule_log_truncation();
		spawn_child();

		uloop.run();
		cleanup_signals();
		cleanup_timers();
		return 0;
	} catch (err) {
		cleanup_signals();
		cleanup_timers();
		if (child_proc && child_pid != null)
			system([ '/bin/kill', '-TERM', '' + child_pid ]);
		if (!stopping) {
			let msg = err?.message || ('' + err) || 'unknown runtime error';
			execute_fail_handler(sprintf('supervisor unexpected error: %s', msg), paths, null, { allow_in_place: true, from_daemon: true });
			return 1;
		}
		unlink_own_pid(paths.pid_file, child_pid);
		return 0;
	}
}

let paths = get_runtime_paths();
let cmd = ARGV[0] || '--daemon';

if (cmd == '--prepare-start')
	exit(cmd_prepare_start(paths, 'start'));
else if (cmd == '--prepare-reload')
	exit(cmd_prepare_start(paths, 'reload'));
else if (cmd == '--prepare-restart')
	exit(cmd_prepare_start(paths, 'restart'));
else if (cmd == '--stop')
	exit(cmd_stop(paths));
else if (cmd == '--wait-exit')
	exit(cmd_wait_exit(paths));
else if (cmd == '--persist-cache')
	exit(cmd_persist_cache(paths));
else if (cmd == '--boot-guard')
	exit(cmd_boot_guard(paths));
else if (cmd == '--hotplug')
	exit(cmd_hotplug(paths, ARGV[1] || ''));
else if (cmd == '--fail-handler')
	exit((execute_fail_handler(ARGV[1] || 'service error', paths, null, { allow_in_place: true }), 0));
else
	exit(run_supervisor_daemon(paths));
