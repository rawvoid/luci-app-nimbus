'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cb from 'config_builder';

const DEFAULT_BIN_DIR = common.BIN_DIR;
const DEFAULT_REPO = 'SagerNet/sing-box';
const DEFAULT_WORK_DIR = '/tmp/nimbus-core-dl';
const CORE_STABLE_NAME = 'sing-box-stable';
const CORE_PRERELEASE_NAME = 'sing-box-prerelease';
const SYSTEM_CORE_DIRS = [ '/usr/bin', '/usr/sbin', '/usr/local/bin', '/bin' ];

const SPACE_RESERVE_BYTES = 3 * 1024 * 1024;

function normalize_core_channel(val) {
	return (lc(trim('' + (val ?? ''))) == 'prerelease') ? 'prerelease' : 'stable';
}

function is_path_in_dir(file_path, dir_path) {
	if (type(file_path) != 'string' || type(dir_path) != 'string' || length(dir_path) == 0)
		return false;
	let prefix = (substr(dir_path, -1) == '/') ? dir_path : (dir_path + '/');
	return (file_path == dir_path || substr(file_path, 0, length(prefix)) == prefix);
}

function resolve_core_dir(uci_cfg, opts) {
	let options = opts || {};
	let cand = options.bin_dir || uci_cfg?.core?.bin_dir || null;
	if (type(cand) == 'string' && length(trim(cand)) > 0) {
		let norm = common.normalize_abs_dir(cand);
		if (norm)
			return norm;
	}
	return common.BIN_DIR;
}

function resolve_slot_bin_path(channel, uci_cfg, opts) {
	let ch = normalize_core_channel(channel);
	let dir = resolve_core_dir(uci_cfg, opts);
	let fname = (ch == 'prerelease') ? CORE_PRERELEASE_NAME : CORE_STABLE_NAME;
	return dir + '/' + fname;
}

function same_bin_path(a, b) {
	if (type(a) != 'string' || type(b) != 'string' || length(a) == 0 || length(b) == 0)
		return false;
	if (a == b)
		return true;
	let ra = fs.realpath(a);
	let rb = fs.realpath(b);
	return (ra != null && rb != null && ra == rb);
}

function resolve_managed_slot_channel(bin_path, uci_cfg, opts) {
	let norm = common.normalize_abs_file(bin_path);
	if (!norm)
		return null;
	for (let ch in [ 'stable', 'prerelease' ]) {
		if (same_bin_path(norm, resolve_slot_bin_path(ch, uci_cfg, opts)))
			return ch;
	}
	return null;
}

function discover_system_cores(uci_cfg, opts) {
	let options = opts || {};
	let dirs = [];
	let seen_dirs = {};

	function add_dir(raw_d) {
		let nd = common.normalize_abs_dir(raw_d);
		if (!nd || exists(seen_dirs, nd))
			return;
		seen_dirs[nd] = true;
		push(dirs, nd);
	}

	if (type(options.system_core_dirs) == 'array') {
		for (let d in options.system_core_dirs)
			add_dir(d);
	} else {
		for (let d in SYSTEM_CORE_DIRS)
			add_dir(d);
		let env_path = options.env_path ?? getenv('PATH') ?? '';
		if (type(env_path) == 'string' && length(env_path) > 0) {
			for (let d in split(env_path, ':'))
				add_dir(d);
		}
	}

	let managed_dir = resolve_core_dir(uci_cfg, options);
	let managed_dir_real = fs.realpath(managed_dir) || managed_dir;
	let out = [];
	let seen_paths = {};
	let seen_inodes = {};

	for (let d in dirs) {
		let cand = d + '/sing-box';
		let st = fs.stat(cand);
		if (!st || st.type != 'file' || !fs.access(cand, 'x'))
			continue;
		let canon = fs.realpath(cand) || cand;
		let norm_canon = common.normalize_abs_file(canon) || canon;
		if (is_path_in_dir(norm_canon, managed_dir) || is_path_in_dir(norm_canon, managed_dir_real))
			continue;
		if (exists(seen_paths, norm_canon))
			continue;
		let dev_id = common.format_stat_dev(st);
		let dev_key = (dev_id != null && st.inode != null) ? sprintf('%s:%d', dev_id, st.inode) : null;
		if (dev_key && exists(seen_inodes, dev_key))
			continue;
		seen_paths[norm_canon] = true;
		if (dev_key)
			seen_inodes[dev_key] = true;
		push(out, norm_canon);
	}

	return out;
}

function resolve_active_core_bin(uci_cfg, opts) {
	let options = opts || {};
	if (type(options.bin_path) == 'string' && length(trim(options.bin_path)) > 0)
		return common.normalize_abs_file(options.bin_path) || trim(options.bin_path);
	let active = uci_cfg?.core?.active_bin;
	if (type(active) != 'string' || length(trim(active)) == 0)
		return null;
	return common.normalize_abs_file(active);
}

const API_CONNECT_TIMEOUT = 6;
const API_MAX_TIME = 12;
const API_TOTAL_BUDGET = 15;
const RELEASES_PER_PAGE = 6;

function parse_pos_int(val, fallback) {
	if (type(val) == 'int')
		return (val > 0) ? val : fallback;
	if (type(val) == 'string' && match(trim(val), /^[0-9]+$/)) {
		let n = int(trim(val), 10);
		if (!common.isnan(n) && n > 0)
			return n;
	}
	return fallback;
}

function find_gzip_bin() {
	if (fs.access('/bin/gzip', 'x'))
		return '/bin/gzip';
	if (fs.access('/usr/bin/gzip', 'x'))
		return '/usr/bin/gzip';
	return null;
}

function is_gzip_file(path) {
	let fh = fs.open(path, 'r');
	if (!fh)
		return false;
	let head = fh.read(2);
	fh.close();
	return (type(head) == 'string' && length(head) == 2 &&
		ord(head, 0) == 0x1f && ord(head, 1) == 0x8b);
}

function read_gzip_isize(path) {
	let st = fs.stat(path);
	if (!st || st.size < 18)
		return null;
	let fh = fs.open(path, 'r');
	if (!fh)
		return null;
	let head = fh.read(2);
	let tail = (type(head) == 'string' && length(head) == 2 &&
		ord(head, 0) == 0x1f && ord(head, 1) == 0x8b && fh.seek(-4, 2))
		? fh.read(4)
		: null;
	fh.close();
	if (type(tail) != 'string' || length(tail) != 4)
		return null;
	let isize = ord(tail, 0) + (ord(tail, 1) * 256) + (ord(tail, 2) * 65536) + (ord(tail, 3) * 16777216);
	return (isize > 0) ? isize : null;
}

function has_explicit_bin_override(opts) {
	return (type(opts?.bin_path) == 'string' && length(trim(opts.bin_path)) > 0);
}

function resolve_channel_bin_path(channel, uci_cfg, opts) {
	if (has_explicit_bin_override(opts))
		return trim(opts.bin_path);
	return resolve_slot_bin_path(channel, uci_cfg, opts);
}

function read_openwrt_arch(opts) {
	let options = opts || {};
	if (type(options.openwrt_arch) == 'string' && length(trim(options.openwrt_arch)) > 0)
		return trim(options.openwrt_arch);
	if (type(options.arch) == 'string' && length(trim(options.arch)) > 0)
		return trim(options.arch);

	let rel_path = options.openwrt_release_path || '/etc/openwrt_release';
	let rel_raw = fs.readfile(rel_path);
	if (type(rel_raw) == 'string') {
		let m = match(rel_raw, /DISTRIB_ARCH=['"]?([^'"\r\n]+)['"]?/);
		if (m && length(trim(m[1])) > 0)
			return trim(m[1]);
	}

	if (type(options.uname_m) == 'string' && length(trim(options.uname_m)) > 0)
		return trim(options.uname_m);

	let ures = common.run_cmd_capture([ '/bin/uname', '-m' ], 5000);
	if (ures.rc == 0 && length(ures.output) > 0)
		return ures.output;

	return 'unknown';
}

function map_arch_to_target(openwrt_arch) {
	let a = lc(trim('' + openwrt_arch));

	if (a == 'x86_64' || a == 'amd64')
		return 'amd64';
	if (match(a, /^i[3456]86(_|$)/) || a == 'x86' || a == '386')
		return '386';
	if (match(a, /^(aarch64|arm64)(_|$)/))
		return 'arm64';
	if (match(a, /^arm_cortex-a(5|7|8|9|15)/) || match(a, /^armv7/))
		return 'armv7';
	if (match(a, /^arm_(arm1176|mpcore)/) || match(a, /^armv6/))
		return 'armv6';
	if (match(a, /^arm_(arm926|xscale|fa526)/) || match(a, /^armv5/) || match(a, /^arm_/))
		return 'armv5';
	if (match(a, /^mips64el(_|$)/) || match(a, /^mips64le(_|$)/))
		return 'mips64le';
	if (match(a, /^mips64(_|$)/))
		return 'mips64';
	if (match(a, /^mipsel(_|$)/) || match(a, /^mipsle(_|$)/))
		return 'mipsle-softfloat';
	if (match(a, /^mips(_|$)/))
		return 'mips-softfloat';
	if (match(a, /^riscv64(_|$)/))
		return 'riscv64';
	if (match(a, /^(loongarch64|loong64)(_|$)/))
		return 'loong64';

	return null;
}

function detect_arch(opts) {
	let options = opts || {};
	let openwrt_arch = read_openwrt_arch(options);
	let target = map_arch_to_target(openwrt_arch);

	if (!target) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: sprintf('unsupported OpenWrt architecture: %s', openwrt_arch),
			openwrt_arch: openwrt_arch,
			target: null
		};
	}

	let is_arm32 = (target == 'armv7' || target == 'armv6' || target == 'armv5');
	let abi = 'musl';
	let preferred_suffix = sprintf('linux-%s-musl.tar.gz', target);
	let fallback_suffix = sprintf('linux-%s.tar.gz', target);
	let candidates = [ preferred_suffix, fallback_suffix ];

	if (is_arm32) {
		let is_hf = null;
		if (options.has_armhf != null) {
			is_hf = (options.has_armhf === true);
		} else if (options.abi != null || options.float_abi != null) {
			let raw_abi = lc(trim('' + (options.abi || options.float_abi)));
			is_hf = (index(raw_abi, 'hf') >= 0 || raw_abi == 'hard');
		} else {
			let lib_dir = options.lib_dir || '/lib';
			if (fs.stat(lib_dir + '/ld-musl-armhf.so.1') != null)
				is_hf = true;
			else if (fs.stat(lib_dir + '/ld-musl-arm.so.1') != null)
				is_hf = false;
			else
				is_hf = (target == 'armv7' && index(lc(openwrt_arch), 'soft') < 0);
		}

		if (is_hf) {
			abi = 'musleabihf';
			preferred_suffix = sprintf('linux-%s-musl.tar.gz', target);
			fallback_suffix = sprintf('linux-%s.tar.gz', target);
			candidates = [
				sprintf('linux-%s-musl.tar.gz', target),
				sprintf('linux-%s-musleabihf.tar.gz', target),
				sprintf('linux-%s.tar.gz', target)
			];
		} else {
			abi = 'musleabi';
			preferred_suffix = sprintf('linux-%s.tar.gz', target);
			fallback_suffix = sprintf('linux-%s.tar.gz', target);
			candidates = [
				sprintf('linux-%s.tar.gz', target),
				sprintf('linux-%s-musleabi.tar.gz', target),
				sprintf('linux-%s-musl.tar.gz', target)
			];
		}
	}

	return {
		ok: true,
		openwrt_arch: openwrt_arch,
		target: target,
		libc: 'musl',
		abi: abi,
		preferred_suffix: preferred_suffix,
		fallback_suffix: fallback_suffix,
		candidates: candidates
	};
}

function parse_sha256sums(sums_text, asset_name) {
	if (type(sums_text) != 'string' || length(trim(sums_text)) == 0)
		return null;

	let lines = split(sums_text, '\n');
	for (let raw in lines) {
		let line = trim(replace(raw, /\r+$/, ''));
		if (length(line) == 0)
			continue;

		let m = match(line, /^([0-9a-fA-F]{64})[ \t]+\*?(.+)$/);
		if (m) {
			let fname = trim(m[2]);
			if (asset_name == null || fname == asset_name || fs.basename(fname) == asset_name)
				return lc(m[1]);
			continue;
		}

		if (asset_name == null || length(lines) <= 2) {
			let m_single = match(line, /^([0-9a-fA-F]{64})$/);
			if (m_single)
				return lc(m_single[1]);
		}
	}

	return null;
}

function apply_mirror_prefix(url, mirror_prefix) {
	if (type(url) != 'string' || length(url) == 0)
		return url;
	if (type(mirror_prefix) != 'string' || !match(trim(mirror_prefix), /^https?:\/\//))
		return url;

	let prefix = replace(trim(mirror_prefix), /\/+$/, '');
	if (substr(url, 0, length(prefix) + 1) == (prefix + '/'))
		return url;

	return prefix + '/' + url;
}

function parse_release_info(release_input, arch_info, opts) {
	let options = opts || {};
	let channel = normalize_core_channel(options.channel);
	let mirror_prefix = options.mirror_prefix || '';

	let arch = arch_info || detect_arch(options);
	if (!arch || arch.ok === false)
		return arch || { ok: false, code: common.ERR_VALIDATE_FAILED, error: 'failed to detect architecture' };

	let rel_data = release_input;
	if (type(release_input) == 'string') {
		try {
			rel_data = json(release_input);
		} catch (e) {
			return {
				ok: false,
				code: common.ERR_VALIDATE_FAILED,
				error: 'invalid GitHub Release JSON'
			};
		}
	}

	let rel = null;
	if (type(rel_data) == 'array') {
		for (let item in rel_data) {
			if (type(item) != 'object' || item.draft === true)
				continue;
			if (channel == 'prerelease') {
				if (item.prerelease !== true)
					continue;
			} else {
				if (item.prerelease === true)
					continue;
			}
			rel = item;
			break;
		}
	} else if (type(rel_data) == 'object') {
		if (rel_data.draft !== true) {
			if (channel == 'prerelease' && rel_data.prerelease !== true)
				rel = null;
			else if (channel == 'stable' && rel_data.prerelease === true)
				rel = null;
			else
				rel = rel_data;
		}
	}

	if (type(rel) != 'object' || type(rel.assets) != 'array') {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: (channel == 'prerelease')
				? 'no prerelease version found in GitHub releases'
				: 'no valid stable GitHub release found'
		};
	}

	let tag_name = trim('' + (rel.tag_name || rel.name || ''));
	let latest_version = replace(tag_name, /^[vV]/, '');
	if (length(latest_version) == 0) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'release is missing tag_name'
		};
	}

	let matched_asset = null;
	for (let cand in arch.candidates) {
		let suffix = '-' + cand;
		for (let a in rel.assets) {
			if (type(a) != 'object' || type(a.name) != 'string')
				continue;
			if (substr(a.name, -length(suffix)) == suffix || a.name == cand) {
				matched_asset = a;
				break;
			}
		}
		if (matched_asset)
			break;
	}

	if (!matched_asset) {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: sprintf('no matching sing-box asset found for architecture %s (%s)',
				arch.openwrt_arch, arch.preferred_suffix)
		};
	}

	let checksum_asset = null;
	for (let a in rel.assets) {
		if (type(a) != 'object' || type(a.name) != 'string')
			continue;
		let lname = lc(a.name);
		if (lname == 'sha256sums' || lname == 'checksums.txt' || lname == 'sha256sum.txt' ||
			a.name == (matched_asset.name + '.sha256')) {
			checksum_asset = a;
			break;
		}
	}

	let digest = null;
	if (type(matched_asset.digest) == 'string' && match(matched_asset.digest, /^sha256:[0-9a-fA-F]{64}$/i)) {
		digest = lc(matched_asset.digest);
	} else if (type(options.sha256sums_text) == 'string') {
		let h = parse_sha256sums(options.sha256sums_text, matched_asset.name);
		if (h)
			digest = 'sha256:' + h;
	} else if (type(rel.body) == 'string') {
		let h = parse_sha256sums(rel.body, matched_asset.name);
		if (h)
			digest = 'sha256:' + h;
	}

	let dl_url = apply_mirror_prefix(matched_asset.browser_download_url || '', mirror_prefix);
	let sums_url = checksum_asset
		? apply_mirror_prefix(checksum_asset.browser_download_url || '', mirror_prefix)
		: null;

	return {
		ok: true,
		tag_name: tag_name,
		latest_version: latest_version,
		prerelease: (rel.prerelease === true),
		published_at: rel.published_at || null,
		release_url: rel.html_url || null,
		asset: {
			name: matched_asset.name,
			size_bytes: (type(matched_asset.size) == 'int') ? matched_asset.size : 0,
			download_url: dl_url,
			digest: digest
		},
		checksum_asset: checksum_asset ? {
			name: checksum_asset.name,
			download_url: sums_url
		} : null
	};
}

function get_disk_info(bin_path, opts) {
	let options = opts || {};
	let tmp_dir = options.tmp_dir || getenv('TMPDIR') || '/tmp';
	let target_dir = options.target_dir || null;
	if (!target_dir) {
		let p = bin_path || DEFAULT_BIN_DIR;
		let pst = fs.stat(p);
		target_dir = (pst && pst.type == 'directory') ? p : fs.dirname(p);
	}

	let tmp_df = (options.tmp_free_kb != null)
		? { free_kb: options.tmp_free_kb, dev: 'mock_tmp' }
		: ((options.tmp_free_bytes != null)
			? { free_kb: int(options.tmp_free_bytes / 1024), dev: 'mock_tmp' }
			: (common.get_fs_free(tmp_dir) || { free_kb: 0, dev: tmp_dir }));

	let target_df = (options.target_free_kb != null)
		? { free_kb: options.target_free_kb, dev: 'mock_target' }
		: ((options.target_free_bytes != null)
			? { free_kb: int(options.target_free_bytes / 1024), dev: 'mock_target' }
			: (common.get_fs_free(target_dir) || { free_kb: 0, dev: target_dir }));

	let tmp_bytes = options.tmp_free_bytes ?? (tmp_df.free_kb * 1024);
	let target_bytes = options.target_free_bytes ?? (target_df.free_kb * 1024);
	let same_fs = false;
	if (options.same_fs != null) {
		same_fs = (options.same_fs === true);
	} else if (tmp_df.mount != null && tmp_df.mount == target_df.mount) {
		same_fs = (tmp_df.dev != null && tmp_df.dev == target_df.dev);
	}

	return {
		tmp_free_kb: int(tmp_bytes / 1024),
		target_free_kb: int(target_bytes / 1024),
		tmp_free_bytes: tmp_bytes,
		target_free_bytes: target_bytes,
		same_fs: same_fs
	};
}

function format_mib(bytes) {
	return sprintf('%.1f MiB', (bytes || 0) / 1048576.0);
}

function is_service_active(opts) {
	let options = opts || {};
	let st = state_store.read(options.state_file || common.STATE_FILE);
	if (type(st) == 'object' &&
		(st.state == 'preparing' || st.state == 'waiting' || st.state == 'running' || st.state == 'lockdown'))
		return true;
	return common.is_pid_alive(options.pid_file || common.PID_FILE);
}

function check_space_requirement(size_bytes, bin_path, label, opts) {
	let options = opts || {};
	if (options.skip_space_check === true)
		return { ok: true };

	let disk = get_disk_info(bin_path, options);
	let size = (type(size_bytes) == 'int' && size_bytes > 0) ? size_bytes : 0;
	let reserve = options.space_reserve_bytes ?? SPACE_RESERVE_BYTES;
	let req = size + reserve;

	if (disk.same_fs) {
		if (disk.tmp_free_bytes < req) {
			return {
				ok: false,
				code: common.ERR_DISK_SPACE,
				error: sprintf('insufficient shared disk space%s: need %s, available %s',
					label, format_mib(req), format_mib(disk.tmp_free_bytes))
			};
		}
		return { ok: true, disk: disk };
	}

	if (disk.tmp_free_bytes < req) {
		return {
			ok: false,
			code: common.ERR_DISK_SPACE,
			error: sprintf('insufficient /tmp disk space%s: need %s, available %s',
				label, format_mib(req), format_mib(disk.tmp_free_bytes))
		};
	}

	if (disk.target_free_bytes < req) {
		return {
			ok: false,
			code: common.ERR_DISK_SPACE,
			error: sprintf('insufficient target directory disk space: need %s, available %s',
				format_mib(req), format_mib(disk.target_free_bytes))
		};
	}

	return { ok: true, disk: disk };
}

function check_pre_download_space(asset_size, bin_path, opts) {
	return check_space_requirement(asset_size, bin_path, '', opts);
}

function check_pre_extract_space(uncompressed_size, bin_path, opts) {
	return check_space_requirement(uncompressed_size, bin_path, ' to extract archive', opts);
}

function check_post_extract_space(bin_size, bin_path, opts) {
	let options = opts || {};
	if (options.skip_space_check === true)
		return { ok: true };

	let disk = get_disk_info(bin_path, options);
	let size = (type(bin_size) == 'int' && bin_size > 0) ? bin_size : 0;
	let reserve = options.space_reserve_bytes ?? SPACE_RESERVE_BYTES;
	let needed = disk.same_fs ? reserve : (size + reserve);
	if (disk.target_free_bytes < needed) {
		return {
			ok: false,
			code: common.ERR_DISK_SPACE,
			error: sprintf('insufficient target space after extraction: need %s, available %s',
				format_mib(needed), format_mib(disk.target_free_bytes))
		};
	}

	return { ok: true, disk: disk };
}

function probe_core_entry(bin_path, is_active, extra) {
	let st = fs.stat(bin_path);
	let exists_bin = (st != null && st.type == 'file');
	let is_exec = (exists_bin && fs.access(bin_path, 'x'));
	let ver_res = is_exec ? cb.probe_core_version(bin_path) : { ok: false };
	let managed = (extra?.managed === true);
	let deletable = (managed && exists_bin && (is_active !== true || extra?.service_active !== true));

	let entry = {
		managed: managed,
		active: (is_active === true),
		deletable: deletable,
		exists: exists_bin,
		executable: is_exec,
		bin_path: bin_path,
		version: ver_res.ok ? ver_res.version : null,
		release_type: ver_res.ok ? (ver_res.release_type || 'unknown') : null,
		environment: ver_res.ok ? (ver_res.environment || null) : null,
		revision: ver_res.ok ? (ver_res.revision || null) : null,
		size_bytes: exists_bin ? st.size : 0,
		mtime: exists_bin ? st.mtime : null
	};
	if (managed)
		entry.channel = extra.channel;
	return entry;
}

function get_core_info(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let c = uci_data?.core || {};
	let active_bin = resolve_active_core_bin(uci_data, options);
	let active_st = active_bin ? fs.stat(active_bin) : null;
	let active_missing = (active_bin != null && !(active_st != null && active_st.type == 'file' && fs.access(active_bin, 'x')));
	let svc_active = is_service_active(options);
	let bin_dir = resolve_core_dir(uci_data, options);
	let arch = detect_arch(options);
	let has_override = has_explicit_bin_override(options);

	let stable_path = resolve_slot_bin_path('stable', uci_data, options);
	let prerelease_path = resolve_slot_bin_path('prerelease', uci_data, options);

	let stable_slot = probe_core_entry(stable_path, same_bin_path(stable_path, active_bin), {
		managed: true,
		channel: 'stable',
		service_active: svc_active
	});
	let prerelease_slot = probe_core_entry(prerelease_path, same_bin_path(prerelease_path, active_bin), {
		managed: true,
		channel: 'prerelease',
		service_active: svc_active
	});

	let sys_paths = discover_system_cores(uci_data, options);
	let system_cores = [];
	for (let sp in sys_paths)
		push(system_cores, probe_core_entry(sp, same_bin_path(sp, active_bin), { managed: false }));

	let disk = get_disk_info(
		has_override ? trim(options.bin_path) : bin_dir,
		has_override ? options : { ...options, target_dir: bin_dir }
	);

	return {
		ok: true,
		active_bin: active_bin,
		active_missing: active_missing,
		service_active: svc_active,
		settings: {
			bin_dir: bin_dir,
			repo: trim('' + (c.repo || DEFAULT_REPO)),
			mirror_prefix: trim('' + (c.mirror_prefix || '')),
			download_via_proxy: (c.download_via_proxy == '1' || c.download_via_proxy === true)
		},
		arch: {
			openwrt_arch: arch.openwrt_arch,
			target: arch.target,
			libc: arch.libc || 'musl',
			abi: arch.abi || 'musl',
			preferred_suffix: arch.preferred_suffix
		},
		system_cores: system_cores,
		slots: {
			stable: stable_slot,
			prerelease: prerelease_slot
		},
		disk: {
			tmp_free_kb: disk.tmp_free_kb,
			target_free_kb: disk.target_free_kb
		}
	};
}

function curl_download(url, out_path, via_proxy, opts) {
	let options = opts || {};
	if (type(options.fetcher) == 'function')
		return options.fetcher(url, out_path);

	return common.http_download(url, out_path, {
		...options,
		via_proxy: (via_proxy === true),
		connect_timeout: parse_pos_int(options.connect_timeout, 15),
		max_time: parse_pos_int(options.max_time, 180)
	});
}

function format_curl_error(rc) {
	if (rc == 28 || (type(rc) == 'int' && rc < 0))
		return 'GitHub API request timed out';
	if (rc == 6)
		return 'failed to resolve api.github.com';
	if (rc == 7)
		return 'failed to connect to api.github.com';
	if (rc == 22)
		return 'GitHub API returned an HTTP error (rate limit or repository not found)';
	if (type(rc) == 'int' && rc > 0)
		return sprintf('failed to fetch GitHub release information (curl exit %d)', rc);
	return 'failed to fetch GitHub release information';
}

function fetch_github_api_json(api_url, via_proxy, opts) {
	let options = opts || {};
	let tmp_dir = options.tmp_dir || getenv('TMPDIR') || '/tmp';
	common.ensure_dir(tmp_dir, 0755);
	let tmp_api = common.next_tmp_path(tmp_dir + '/nimbus-gh-release');

	let gzip_bin = (options.disable_gzip === true) ? null : find_gzip_bin();
	let headers = [ 'Accept: application/vnd.github+json' ];
	if (gzip_bin)
		push(headers, 'Accept-Encoding: gzip');

	let dl = curl_download(api_url, tmp_api, via_proxy, {
		...options,
		max_filesize: options.max_filesize ?? (4 * 1024 * 1024),
		headers: headers
	});
	if (!dl.ok) {
		fs.unlink(tmp_api);
		return {
			ok: false,
			code: common.ERR_NETWORK,
			error: format_curl_error(dl.rc)
		};
	}

	let release_raw = null;
	if (is_gzip_file(tmp_api)) {
		let decomp_bin = gzip_bin || find_gzip_bin();
		if (!decomp_bin) {
			fs.unlink(tmp_api);
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: 'gzip binary not available to decompress GitHub API response'
			};
		}
		let tmp_plain = common.next_tmp_path(tmp_dir + '/nimbus-gh-plain');
		let pfh = fs.open(tmp_plain, 'wx', 0600);
		if (!pfh) {
			fs.unlink(tmp_api);
			return {
				ok: false,
				code: common.ERR_INTERNAL,
				error: 'failed to create temporary decompression file'
			};
		}
		pfh.close();
		let drc = system([ '/bin/sh', '-c', 'exec "$1" -dc "$2" >"$3"', 'sh', decomp_bin, tmp_api, tmp_plain ], 15000);
		fs.unlink(tmp_api);
		if (drc != 0) {
			fs.unlink(tmp_plain);
			return {
				ok: false,
				code: common.ERR_NETWORK,
				error: 'failed to decompress GitHub API response'
			};
		}
		release_raw = fs.readfile(tmp_plain);
		fs.unlink(tmp_plain);
	} else {
		release_raw = fs.readfile(tmp_api);
		fs.unlink(tmp_api);
	}

	if (release_raw == null || length(trim(release_raw)) == 0) {
		return {
			ok: false,
			code: common.ERR_NETWORK,
			error: 'empty response from GitHub API'
		};
	}

	let parsed = null;
	try {
		parsed = json(release_raw);
	} catch (e) {
		return {
			ok: false,
			code: common.ERR_VALIDATE_FAILED,
			error: 'invalid GitHub Release JSON'
		};
	}

	return {
		ok: true,
		data: parsed
	};
}

function has_channel_release(rel_data, channel) {
	let ch = normalize_core_channel(channel);
	if (type(rel_data) == 'array') {
		for (let item in rel_data) {
			if (type(item) != 'object' || item.draft === true)
				continue;
			if (ch == 'prerelease' ? (item.prerelease === true) : (item.prerelease !== true))
				return true;
		}
		return false;
	}
	if (type(rel_data) == 'object' && rel_data.draft !== true)
		return (ch == 'prerelease') ? (rel_data.prerelease === true) : (rel_data.prerelease !== true);
	return false;
}

function build_channel_update_result(channel, release_input, uci_data, mirror_prefix, arch, options) {
	let parsed = parse_release_info(release_input, arch, {
		...options,
		channel: channel,
		mirror_prefix: mirror_prefix
	});
	if (!parsed.ok) {
		return {
			...parsed,
			channel: channel
		};
	}

	let bin_path = resolve_channel_bin_path(channel, uci_data, options);
	let cur_ver = cb.probe_core_version(bin_path);
	let installed_version = cur_ver.ok ? cur_ver.version : null;

	return {
		ok: true,
		channel: channel,
		latest_version: parsed.latest_version,
		installed_version: installed_version,
		prerelease: parsed.prerelease,
		published_at: parsed.published_at,
		release_url: parsed.release_url,
		asset: parsed.asset,
		checksum_asset: parsed.checksum_asset,
		update_available: (installed_version == null || installed_version != parsed.latest_version)
	};
}

function check_update(uci_cfg, opts) {
	let options = opts || {};
	let uci_data = uci_cfg || options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let c = uci_data?.core || {};
	let repo = trim('' + (options.repo ?? c.repo ?? DEFAULT_REPO));
	if (!match(repo, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/)) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('invalid GitHub repository format: %s', repo)
		};
	}

	let mirror_prefix = options.mirror_prefix ?? c.mirror_prefix ?? '';
	let via_proxy = common.to_bool(options.download_via_proxy ?? c.download_via_proxy, false);

	let arch = detect_arch(options);
	if (!arch.ok)
		return arch;

	let start_sec = clock(true)[0];
	let conn_t = parse_pos_int(options.connect_timeout, API_CONNECT_TIMEOUT);
	let req_max_t = parse_pos_int(options.max_time, API_MAX_TIME);
	let total_budget = parse_pos_int(options.total_budget, max(API_TOTAL_BUDGET, req_max_t));
	let per_page = parse_pos_int(options.per_page, RELEASES_PER_PAGE);

	function remaining_budget() {
		return total_budget - (clock(true)[0] - start_sec);
	}

	function api_opts() {
		let rem = remaining_budget();
		let mt = min(req_max_t, max(rem, 1));
		let ct = min(conn_t, mt);
		return {
			...options,
			connect_timeout: ct,
			max_time: mt
		};
	}

	let latest_url = sprintf('https://api.github.com/repos/%s/releases/latest', repo);
	let list_url_p1 = sprintf('https://api.github.com/repos/%s/releases?per_page=%d', repo, per_page);
	let list_url_p2 = sprintf('https://api.github.com/repos/%s/releases?per_page=%d&page=2', repo, per_page);

	function fetch_single_channel(channel) {
		let injected = null;
		if (channel == 'stable' && options.stable_release_json != null)
			injected = options.stable_release_json;
		else if (channel == 'prerelease' && options.prerelease_release_json != null)
			injected = options.prerelease_release_json;
		else if (options.release_json != null)
			injected = options.release_json;

		if (injected != null)
			return build_channel_update_result(channel, injected, uci_data, mirror_prefix, arch, options);

		let url = (channel == 'prerelease') ? list_url_p1 : latest_url;
		let fetched = fetch_github_api_json(url, via_proxy, api_opts());
		if (!fetched.ok) {
			return {
				ok: false,
				channel: channel,
				code: fetched.code || common.ERR_NETWORK,
				error: fetched.error || 'failed to fetch GitHub release information'
			};
		}

		let rel_data = fetched.data;
		if (channel == 'prerelease' &&
			!has_channel_release(rel_data, 'prerelease') &&
			type(rel_data) == 'array' && length(rel_data) >= per_page &&
			remaining_budget() >= 4) {
			let fb = fetch_github_api_json(list_url_p2, via_proxy, api_opts());
			if (fb.ok)
				rel_data = fb.data;
		}

		return build_channel_update_result(channel, rel_data, uci_data, mirror_prefix, arch, options);
	}

	let req_ch = lc(trim('' + (options.channel || 'all')));
	if (req_ch == 'stable' || req_ch == 'prerelease')
		return fetch_single_channel(req_ch);

	let st_res = null;
	let pre_res = null;

	if (options.stable_release_json != null || options.prerelease_release_json != null || options.release_json != null) {
		st_res = fetch_single_channel('stable');
		pre_res = fetch_single_channel('prerelease');
	} else {
		let fetched = fetch_github_api_json(list_url_p1, via_proxy, api_opts());
		if (!fetched.ok) {
			let err_code = fetched.code || common.ERR_NETWORK;
			let err_msg = fetched.error || 'failed to fetch GitHub release information';
			return {
				ok: false,
				code: err_code,
				error: err_msg,
				channels: {
					stable: { ok: false, channel: 'stable', code: err_code, error: err_msg },
					prerelease: { ok: false, channel: 'prerelease', code: err_code, error: err_msg }
				}
			};
		}

		let rel_list = fetched.data;
		st_res = build_channel_update_result('stable', rel_list, uci_data, mirror_prefix, arch, options);
		pre_res = build_channel_update_result('prerelease', rel_list, uci_data, mirror_prefix, arch, options);

		if (!st_res.ok && !has_channel_release(rel_list, 'stable') && remaining_budget() >= 4) {
			let fb_st = fetch_github_api_json(latest_url, via_proxy, api_opts());
			if (fb_st.ok)
				st_res = build_channel_update_result('stable', fb_st.data, uci_data, mirror_prefix, arch, options);
		}

		if (!pre_res.ok && !has_channel_release(rel_list, 'prerelease') &&
			type(rel_list) == 'array' && length(rel_list) >= per_page &&
			remaining_budget() >= 4) {
			let fb_pre = fetch_github_api_json(list_url_p2, via_proxy, api_opts());
			if (fb_pre.ok)
				pre_res = build_channel_update_result('prerelease', fb_pre.data, uci_data, mirror_prefix, arch, options);
		}
	}

	if (!st_res.ok && !pre_res.ok) {
		return {
			ok: false,
			code: st_res.code || pre_res.code || common.ERR_NETWORK,
			error: st_res.error || pre_res.error || 'failed to fetch GitHub release information',
			channels: {
				stable: st_res,
				prerelease: pre_res
			}
		};
	}
	return {
		ok: true,
		channels: {
			stable: st_res,
			prerelease: pre_res
		}
	};
}

function write_task_state(state, progress, message, installed_version, error, opts) {
	let options = opts || {};
	let task_file = options.task_file || common.CORE_TASK_FILE;
	let payload = {
		ok: (state != 'failed'),
		channel: options.task_channel || null,
		state: state,
		progress: progress,
		message: message,
		installed_version: installed_version || null,
		error: error || null,
		updated_at: time()
	};
	common.write_json_atomic(task_file, payload, 0600);
	return payload;
}

function get_task_status(opts) {
	let options = opts || {};
	let task_file = options.task_file || common.CORE_TASK_FILE;
	let data = common.read_json(task_file);
	if (type(data) != 'object') {
		return {
			ok: true,
			channel: null,
			state: 'idle',
			progress: 0,
			message: null,
			installed_version: null,
			error: null,
			updated_at: null
		};
	}
	return {
		ok: true,
		channel: data.channel ?? null,
		state: data.state || 'idle',
		progress: (type(data.progress) == 'int') ? data.progress : 0,
		message: data.message ?? null,
		installed_version: data.installed_version ?? null,
		error: data.error ?? null,
		updated_at: data.updated_at ?? null
	};
}

function find_singbox_in_dir(dir_path) {
	let entries = fs.lsdir(dir_path);
	if (!entries)
		return null;

	for (let entry in entries) {
		if (entry == '.' || entry == '..')
			continue;
		let full = dir_path + '/' + entry;
		let st = fs.lstat(full);
		if (!st)
			continue;
		if (st.type == 'file' && entry == 'sing-box')
			return full;
		if (st.type == 'directory') {
			let sub = find_singbox_in_dir(full);
			if (sub)
				return sub;
		}
	}
	return null;
}

function extract_or_stage_binary(src_path, extract_dir) {
	common.ensure_dir(extract_dir, 0700);

	if (is_gzip_file(src_path)) {
		let rc = system([ '/bin/tar', '-xzf', src_path, '-C', extract_dir ], 60000);
		if (rc != 0) {
			return {
				ok: false,
				code: common.ERR_VALIDATE_FAILED,
				error: 'failed to extract sing-box tar.gz archive'
			};
		}
		let found = find_singbox_in_dir(extract_dir);
		if (!found) {
			return {
				ok: false,
				code: common.ERR_VALIDATE_FAILED,
				error: 'sing-box binary not found inside extracted archive'
			};
		}
		return { ok: true, bin_path: found };
	}

	let staged = extract_dir + '/sing-box';
	if (fs.rename(src_path, staged))
		return { ok: true, bin_path: staged };

	let rc = system([ '/bin/cp', '-f', src_path, staged ], 15000);
	if (rc != 0 || !fs.stat(staged)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: 'failed to stage uploaded sing-box binary'
		};
	}
	return { ok: true, bin_path: staged };
}

function atomic_replace_binary(src_bin, target_bin) {
	let target_dir = fs.dirname(target_bin);
	if (!common.ensure_dir(target_dir, 0755)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to create target directory: %s', target_dir)
		};
	}

	if (fs.chmod(src_bin, 0755) && fs.rename(src_bin, target_bin))
		return { ok: true };

	if (!common.copy_file_atomic(src_bin, target_bin, 0755)) {
		return {
			ok: false,
			code: common.ERR_INTERNAL,
			error: sprintf('failed to atomically replace %s', target_bin)
		};
	}

	return { ok: true };
}

function resolve_core_lock_path(opts) {
	let options = opts || {};
	if (type(options.core_lock_file) == 'string' && length(options.core_lock_file) > 0)
		return options.core_lock_file;
	if (type(options.lock_file) == 'string' && length(options.lock_file) > 0)
		return common.run_path(fs.dirname(options.lock_file), common.CORE_INSTALL_LOCK_FILE);
	if (type(options.state_file) == 'string' && length(options.state_file) > 0)
		return common.run_path(fs.dirname(options.state_file), common.CORE_INSTALL_LOCK_FILE);
	if (type(options.task_file) == 'string' && length(options.task_file) > 0)
		return common.run_path(fs.dirname(options.task_file), common.CORE_INSTALL_LOCK_FILE);
	return common.CORE_INSTALL_LOCK_FILE;
}

function is_core_install_lock_held(opts) {
	let lpath = resolve_core_lock_path(opts);
	if (!fs.stat(lpath))
		return false;
	let fh = fs.open(lpath, 'r+e');
	if (!fh)
		return false;
	if (fh.lock('xn')) {
		try {
			fh.lock('u');
		} catch (e) {
			// Best-effort unlock before closing probe handle
		}
		fh.close();
		return false;
	}
	fh.close();
	return true;
}

function validate_install_args(args, opts) {
	let a = args || {};
	let options = opts || {};
	let source = trim('' + (a.source || 'github'));
	if (source != 'github' && source != 'upload')
		return common.fail(common.ERR_INVALID_ARG, sprintf('unsupported core installation source "%s"', source));

	let raw_ch = (type(a.channel) == 'string') ? lc(trim(a.channel)) : '';
	if (source == 'github') {
		if (raw_ch != 'stable' && raw_ch != 'prerelease')
			return common.fail(common.ERR_INVALID_ARG, 'channel must be "stable" or "prerelease" for GitHub installation');
	} else if (length(raw_ch) > 0 && raw_ch != 'auto' && raw_ch != 'stable' && raw_ch != 'prerelease') {
		return common.fail(common.ERR_INVALID_ARG, 'channel must be empty, "auto", "stable", or "prerelease"');
	}

	let dl_url = trim('' + (a.download_url || ''));
	if (length(dl_url) > 0 && !common.is_http_url(dl_url))
		return common.fail(common.ERR_INVALID_ARG, 'invalid download_url');

	let digest = trim('' + (a.digest || ''));
	if (length(digest) > 0 && !match(digest, /^(sha256:)?[0-9a-fA-F]{64}$/i))
		return common.fail(common.ERR_INVALID_ARG, 'invalid sha256 digest format');

	let asset_size = 0;
	if (a.asset_size != null && a.asset_size !== '' && a.asset_size !== 0 && a.asset_size !== '0') {
		asset_size = common.parse_int_range(a.asset_size, 1, 2147483647);
		if (asset_size == null)
			return common.fail(common.ERR_INVALID_ARG, 'asset_size must be a positive integer');
	}

	if (options.check_upload_file === true && source == 'upload') {
		let up_path = (type(options.upload_bin_path) == 'string' && length(options.upload_bin_path) > 0)
			? options.upload_bin_path
			: common.UPLOAD_BIN_PATH;
		let lst = fs.lstat(up_path);
		if (!lst)
			return common.fail(common.ERR_NOT_FOUND, 'uploaded core file not found');
		if (lst.type != 'file')
			return common.fail(common.ERR_INVALID_ARG, 'uploaded core path must be a regular file (symlinks rejected)');
	}

	return {
		ok: true,
		source: source,
		raw_channel: raw_ch,
		target_channel: (raw_ch == 'stable' || raw_ch == 'prerelease') ? raw_ch : null,
		download_url: dl_url,
		digest: digest,
		asset_size: asset_size
	};
}

function install_core(opts) {
	let options = opts || {};
	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let vargs = validate_install_args(options, { check_upload_file: false });
	if (!vargs.ok)
		return vargs;
	let source = vargs.source;

	let core_lock = null;
	if (options.skip_core_lock !== true) {
		core_lock = common.acquire_lock(0, resolve_core_lock_path(options));
		if (!core_lock)
			return common.fail(common.ERR_LOCKED, 'another core installation task is already in progress');
	}

	function run_locked_install() {
		let target_channel = vargs.target_channel;
		let has_override = has_explicit_bin_override(options);
		let bin_path = target_channel
			? resolve_channel_bin_path(target_channel, uci_data, options)
			: (has_override ? trim(options.bin_path) : null);
		let has_explicit_work_dir = (type(options.work_dir) == 'string' && length(options.work_dir) > 0);
		let work_dir = null;
		if (has_explicit_work_dir) {
			work_dir = options.work_dir;
			common.remove_tree(work_dir);
			if (!common.ensure_dir(work_dir, 0700)) {
				return {
					ok: false,
					code: common.ERR_INTERNAL,
					error: sprintf('failed to create work directory: %s', work_dir)
				};
			}
		} else {
			for (let i = 0; i < 8; i++) {
				let cand = common.next_tmp_path(DEFAULT_WORK_DIR);
				if (fs.mkdir(cand, 0700)) {
					work_dir = cand;
					break;
				}
			}
			if (!work_dir) {
				return {
					ok: false,
					code: common.ERR_INTERNAL,
					error: sprintf('failed to create unique work directory under %s', fs.dirname(DEFAULT_WORK_DIR))
				};
			}
		}
		let space_opts = {
			...options,
			tmp_dir: options.tmp_dir || work_dir
		};
		let task_opts = {
			...options,
			task_channel: target_channel
		};

		let upload_bin_path = (type(options.upload_bin_path) == 'string' && length(options.upload_bin_path) > 0)
			? options.upload_bin_path
			: common.UPLOAD_BIN_PATH;

		function cleanup_all() {
			common.remove_tree(work_dir);
			if (source == 'upload')
				fs.unlink(upload_bin_path);
		}

		function fail_install(code, err_msg) {
			cleanup_all();
			write_task_state('failed', 0, err_msg, null, err_msg, task_opts);
			return {
				ok: false,
				channel: target_channel,
				code: code,
				error: err_msg
			};
		}

		function compute_is_active_target() {
			if (has_override)
				return true;
			let fresh_uci = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
			return same_bin_path(bin_path, resolve_active_core_bin(fresh_uci, options));
		}

		let candidate_archive_or_bin = null;

		if (source == 'github') {
			write_task_state('checking_space', 10, 'Checking release and available disk space', null, null, task_opts);

			let dl_url = vargs.download_url;
			let asset_name = options.asset_name || 'sing-box.tar.gz';
			let asset_size = vargs.asset_size;
			let expected_sha256 = null;
			let sums_url = options.checksum_url || null;

			if (type(options.expected_sha256) == 'string' && match(options.expected_sha256, /^[0-9a-fA-F]{64}$/)) {
				expected_sha256 = lc(options.expected_sha256);
			} else if (length(vargs.digest) > 0) {
				expected_sha256 = lc(replace(vargs.digest, /^sha256:/i, ''));
			}

			if (length(dl_url) == 0) {
				let upd = check_update(uci_data, {
					connect_timeout: 10,
					max_time: 20,
					total_budget: 30,
					...options,
					channel: target_channel
				});
				if (!upd.ok)
					return fail_install(upd.code || common.ERR_NETWORK, upd.error || 'failed to query GitHub release');

				dl_url = upd.asset.download_url;
				asset_name = upd.asset.name;
				asset_size = upd.asset.size_bytes;
				if (!expected_sha256 && type(upd.asset.digest) == 'string')
					expected_sha256 = lc(replace(upd.asset.digest, /^sha256:/i, ''));
				if (!sums_url && upd.checksum_asset)
					sums_url = upd.checksum_asset.download_url;
			}

			if (!common.is_http_url(dl_url))
				return fail_install(common.ERR_INVALID_ARG, 'invalid asset download_url');

			let sp1 = check_pre_download_space(asset_size, bin_path, space_opts);
			if (!sp1.ok)
				return fail_install(sp1.code, sp1.error);

			write_task_state('downloading', 40, sprintf('Downloading %s', asset_name), null, null, task_opts);
			let via_proxy = common.to_bool(options.download_via_proxy ?? uci_data?.core?.download_via_proxy, false);

			let archive_path = work_dir + '/asset.download';
			let dl_res = curl_download(dl_url, archive_path, via_proxy, options);
			if (!dl_res.ok || !fs.stat(archive_path))
				return fail_install(common.ERR_NETWORK, sprintf('failed to download %s', asset_name));

			write_task_state('verifying', 65, 'Verifying archive SHA256 checksum', null, null, task_opts);

			let checksum_advertised = (type(options.sha256sums_text) == 'string' ||
				(type(sums_url) == 'string' && length(sums_url) > 0));

			if (!expected_sha256 && type(options.sha256sums_text) == 'string')
				expected_sha256 = parse_sha256sums(options.sha256sums_text, asset_name);

			if (!expected_sha256 && type(sums_url) == 'string' && length(sums_url) > 0) {
				let sums_path = work_dir + '/SHA256SUMS';
				let sdl = curl_download(sums_url, sums_path, via_proxy, options);
				if (!sdl.ok)
					return fail_install(common.ERR_NETWORK, sprintf('failed to download SHA256 checksum file for %s', asset_name));
				let sums_txt = fs.readfile(sums_path);
				expected_sha256 = parse_sha256sums(sums_txt, asset_name);
			}

			if ((checksum_advertised || options.require_checksum === true) && !expected_sha256)
				return fail_install(common.ERR_VALIDATE_FAILED, sprintf('missing SHA256 checksum entry for %s', asset_name));

			if (expected_sha256) {
				let actual_sha256 = common.sha256_file(archive_path);
				if (!actual_sha256 || actual_sha256 != expected_sha256) {
					return fail_install(
						common.ERR_VALIDATE_FAILED,
						sprintf('SHA256 mismatch for %s: expected %s, got %s',
							asset_name, expected_sha256, '' + actual_sha256)
					);
				}
			}

			candidate_archive_or_bin = archive_path;
		} else {
			// source == 'upload'
			write_task_state('checking_space', 10, 'Validating uploaded core package', null, null, task_opts);

			let lst = fs.lstat(upload_bin_path);
			if (!lst)
				return fail_install(common.ERR_NOT_FOUND, 'uploaded core file not found in /tmp');
			if (lst.type != 'file')
				return fail_install(common.ERR_INVALID_ARG, 'uploaded core path must be a regular file (symlinks rejected)');

			if (lst.size <= 0)
				return fail_install(common.ERR_VALIDATE_FAILED, 'uploaded core file is empty');

			candidate_archive_or_bin = upload_bin_path;
		}

		if (is_gzip_file(candidate_archive_or_bin)) {
			let isize = read_gzip_isize(candidate_archive_or_bin);
			if (isize == null)
				return fail_install(common.ERR_VALIDATE_FAILED, 'invalid gzip archive (missing or zero ISIZE)');
			let arc_size = fs.stat(candidate_archive_or_bin)?.size ?? 0;
			let sp_ext = check_pre_extract_space(max(isize, arc_size), bin_path || resolve_core_dir(uci_data, options), space_opts);
			if (!sp_ext.ok)
				return fail_install(sp_ext.code, sp_ext.error);
		}

		write_task_state('verifying', 75, 'Extracting and verifying sing-box binary', null, null, task_opts);
		let extract_dir = work_dir + '/extract';
		let ext = extract_or_stage_binary(candidate_archive_or_bin, extract_dir);
		if (!ext.ok)
			return fail_install(ext.code, ext.error);

		let tmp_bin = ext.bin_path;
		let bin_st = fs.stat(tmp_bin);
		if (!bin_st || bin_st.size <= 0)
			return fail_install(common.ERR_VALIDATE_FAILED, 'extracted sing-box binary is empty');

		if (!fs.chmod(tmp_bin, 0755))
			return fail_install(common.ERR_INTERNAL, 'failed to chmod 0755 extracted sing-box binary');

		let ver = cb.probe_core_version(tmp_bin);
		if (!ver.ok)
			return fail_install(common.ERR_VALIDATE_FAILED, ver.error || 'extracted sing-box binary failed version check');

		if (candidate_archive_or_bin && candidate_archive_or_bin != tmp_bin)
			fs.unlink(candidate_archive_or_bin);

		let rel_type = ver.release_type || 'unknown';
		if (!target_channel) {
			target_channel = (rel_type == 'prerelease') ? 'prerelease' : 'stable';
			task_opts = {
				...options,
				task_channel: target_channel
			};
		}
		if (!bin_path)
			bin_path = resolve_channel_bin_path(target_channel, uci_data, options);

		let sp2 = check_post_extract_space(bin_st.size, bin_path, space_opts);
		if (!sp2.ok)
			return fail_install(sp2.code, sp2.error);

		let is_active_target = compute_is_active_target();

		write_task_state('installing', 85, sprintf('Installing sing-box %s to %s', ver.version, bin_path), null, null, task_opts);
		let install_lock = null;
		if (options.skip_lock !== true) {
			install_lock = common.acquire_lock(options.lock_timeout_ms ?? 5000, common.resolve_lock_path(options));
			if (!install_lock)
				return fail_install(common.ERR_LOCKED, 'timed out acquiring nimbus lock before replacing core binary');
		}
		let rep = atomic_replace_binary(tmp_bin, bin_path);
		if (install_lock) {
			common.release_lock(install_lock);
			install_lock = null;
		}
		if (!rep.ok)
			return fail_install(rep.code, rep.error);

		cleanup_all();

		let state_path = options.state_file || common.STATE_FILE;
		let initial_st = state_store.read(state_path);
		let was_running = (options.service_running === true) || (initial_st?.state == 'running' || initial_st?.state == 'waiting');
		let reloaded = false;
		let reload_attempted = false;

		if (is_active_target && was_running && options.skip_reload !== true) {
			reload_attempted = true;
			write_task_state('reloading', 95, 'Reloading nimbus service', ver.version, null, task_opts);
			let init_bin = options.init_script || '/etc/init.d/nimbus';
			if (type(options.on_reload) == 'function') {
				reloaded = (options.on_reload() !== false);
			} else if (fs.access(init_bin, 'x')) {
				reloaded = (system([ init_bin, 'reload' ], 15000) == 0);
			}
		}

		if (is_active_target) {
			let lock_fh = null;
			if (options.skip_lock !== true) {
				lock_fh = common.acquire_lock(options.lock_timeout_ms ?? 5000, common.resolve_lock_path(options));
			}

			if (options.skip_lock === true || lock_fh) {
				if (compute_is_active_target()) {
					let final_st = fs.stat(bin_path);
					state_store.patch(state_path, (st) => {
						let prev_core = (type(st.core) == 'object') ? st.core : {};
						st.core = {
							...prev_core,
							managed: true,
							channel: target_channel,
							release_type: rel_type,
							bin_path: bin_path,
							version: ver.version,
							bin_sha256: reload_attempted ? (prev_core.bin_sha256 ?? null) : null,
							bin_size: final_st?.size ?? null,
							bin_mtime: final_st?.mtime ?? null
						};
						return true;
					});
				}
				if (lock_fh)
					common.release_lock(lock_fh);
			}
		}

		write_task_state('done', 100, sprintf('Installed sing-box %s', ver.version), ver.version, null, task_opts);

		return {
			ok: true,
			channel: target_channel,
			release_type: rel_type,
			source: source,
			bin_path: bin_path,
			installed_version: ver.version,
			reloaded: reloaded
		};
	}

	try {
		let res = run_locked_install();
		common.release_lock(core_lock);
		return res;
	} catch (e) {
		common.release_lock(core_lock);
		die(e);
	}
}

function precheck_switch_core(bin_path, opts) {
	let options = opts || {};
	let norm = common.normalize_abs_file(bin_path);
	if (!norm) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: 'bin_path must be a valid absolute file path'
		};
	}

	let uci_data = options.uci || common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let slot_ch = resolve_managed_slot_channel(norm, uci_data, options);
	let target_bin = null;
	if (slot_ch) {
		target_bin = resolve_slot_bin_path(slot_ch, uci_data, options);
	} else if (has_explicit_bin_override(options) && same_bin_path(norm, trim(options.bin_path))) {
		target_bin = norm;
	} else {
		let sys_paths = discover_system_cores(uci_data, options);
		for (let sp in sys_paths) {
			if (same_bin_path(norm, sp)) {
				target_bin = sp;
				break;
			}
		}
	}

	if (!target_bin) {
		return {
			ok: false,
			code: common.ERR_INVALID_ARG,
			error: sprintf('bin_path "%s" is neither a managed core slot nor a discovered system sing-box binary', norm)
		};
	}

	let st = fs.stat(target_bin);
	if (!st || st.type != 'file' || !fs.access(target_bin, 'x')) {
		return {
			ok: false,
			code: common.ERR_NOT_FOUND,
			error: sprintf('sing-box binary is not installed or not executable (%s)', target_bin)
		};
	}

	let ver = cb.probe_core_version(target_bin);
	if (!ver.ok)
		return ver;

	let state_path = options.state_file || common.STATE_FILE;
	let cur_state = state_store.read(state_path) || {};
	let svc_active = (cur_state.state == 'running' || cur_state.state == 'lockdown' || cur_state.state == 'waiting');

	if (svc_active && length(trim('' + (uci_data?.global?.active_profile || ''))) > 0) {
		let bres = cb.build_config({
			uci: uci_data,
			uci_confdir: options.uci_confdir,
			uci_savedir: options.uci_savedir,
			bin_path: target_bin,
			core_version: ver.version,
			core_release_type: ver.release_type,
			composers_dir: options.composers_dir,
			profiles_dir: options.profiles_dir,
			check_dir: options.check_dir,
			validate_only: true
		});
		if (!bres.ok) {
			return {
				ok: false,
				code: bres.code || common.ERR_VALIDATE_FAILED,
				error: sprintf('active configuration failed sing-box %s check: %s',
					ver.version, bres.error || 'validation failed')
			};
		}
	}

	return {
		ok: true,
		bin_path: target_bin,
		managed: (slot_ch != null),
		channel: slot_ch,
		release_type: ver.release_type || 'unknown',
		version: ver.version,
		bin_size: st.size,
		bin_mtime: st.mtime,
		svc_active: svc_active
	};
}

function remove_core_slot(channel, opts) {
	let options = opts || {};
	let raw_ch = (type(channel) == 'string') ? lc(trim(channel)) : '';
	if (raw_ch != 'stable' && raw_ch != 'prerelease')
		return common.fail(common.ERR_INVALID_ARG, 'channel must be "stable" or "prerelease"');

	let uci_cfg = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let target_bin = resolve_slot_bin_path(raw_ch, uci_cfg, { bin_dir: options.bin_dir });
	let active_bin = resolve_active_core_bin(uci_cfg, { bin_path: options.bin_path, bin_dir: options.bin_dir });
	let is_active = same_bin_path(target_bin, active_bin);
	if (is_active && is_service_active({ state_file: options.state_file, pid_file: options.pid_file }))
		return common.fail(common.ERR_CONFLICT, 'cannot remove the active core binary while service is running; stop the service or switch to another core first');

	let lst = fs.lstat(target_bin);
	if (lst && lst.type == 'directory')
		return common.fail(common.ERR_INVALID_ARG, 'target binary path is a directory');

	if (is_active) {
		let prev_active_bin = uci_cfg?.core?.active_bin;
		let uci_res = common.uci_commit((cur) => {
			if (!uci_cfg?.core)
				cur.set('nimbus', 'core', 'core');
			cur.set('nimbus', 'core', 'active_bin', '');
		}, {
			uci_confdir: options.uci_confdir,
			uci_savedir: options.uci_savedir,
			error: 'failed to clear active_bin in UCI'
		});
		if (!uci_res.ok)
			return uci_res;

		if (lst && !fs.unlink(target_bin)) {
			// Roll back UCI active_bin if binary removal fails
			let rb = common.uci_commit((cur) => {
				if (prev_active_bin != null && prev_active_bin != '')
					cur.set('nimbus', 'core', 'active_bin', prev_active_bin);
				else
					cur.delete('nimbus', 'core', 'active_bin');
			}, {
				uci_confdir: options.uci_confdir,
				uci_savedir: options.uci_savedir,
				error: 'failed to roll back active_bin in UCI'
			});
			let err_msg = sprintf('failed to remove %s', target_bin);
			if (!rb.ok)
				err_msg += sprintf(' (and failed to roll back active_bin in UCI: %s)', rb.error || 'commit error');
			return common.fail(common.ERR_INTERNAL, err_msg);
		}

		state_store.patch_core(options.state_file || common.STATE_FILE, {
			managed: false,
			channel: null,
			release_type: null,
			bin_path: null,
			version: null,
			bin_sha256: null,
			bin_size: null,
			bin_mtime: null
		}, { require_core: true });
	} else if (lst) {
		if (!fs.unlink(target_bin))
			return common.fail(common.ERR_INTERNAL, sprintf('failed to remove %s', target_bin));
	}

	return {
		ok: true,
		channel: raw_ch,
		cleared_active: is_active
	};
}

function save_core_settings(args, opts) {
	let a = args || {};
	let options = opts || {};

	let bin_dir = common.normalize_abs_dir((type(a.bin_dir) == 'string') ? a.bin_dir : '');
	if (!bin_dir)
		return common.fail(common.ERR_INVALID_ARG, 'bin_dir must be a valid absolute directory path');

	let dst_st = fs.stat(bin_dir);
	if (dst_st && dst_st.type != 'directory')
		return common.fail(common.ERR_INVALID_ARG, 'bin_dir points to a file instead of a directory');

	let repo = (type(a.repo) == 'string') ? trim(a.repo) : '';
	if (!match(repo, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/))
		return common.fail(common.ERR_INVALID_ARG, 'repo must match owner/repo format (e.g. SagerNet/sing-box)');

	let mirror_prefix = (type(a.mirror_prefix) == 'string') ? trim(a.mirror_prefix) : '';
	if (length(mirror_prefix) > 0 && !common.is_http_url(mirror_prefix))
		return common.fail(common.ERR_INVALID_ARG, 'mirror_prefix must be empty or start with http:// or https://');

	let via_proxy = common.to_uci_bool(a.download_via_proxy, false);

	let uci_cfg = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let old_dir = resolve_core_dir(uci_cfg, {});
	let old_active_bin = resolve_active_core_bin(uci_cfg, { bin_dir: old_dir });
	let old_slot_ch = old_active_bin ? resolve_managed_slot_channel(old_active_bin, uci_cfg, { bin_dir: old_dir }) : null;
	let dir_changed = (old_dir != bin_dir);
	let remapped_bin = (dir_changed && old_slot_ch) ? resolve_slot_bin_path(old_slot_ch, null, { bin_dir: bin_dir }) : null;

	if (!common.ensure_dir(bin_dir, 0755))
		return common.fail(common.ERR_INTERNAL, sprintf('failed to create core directory: %s', bin_dir));

	let uci_res = common.uci_commit((cur) => {
		if (!uci_cfg?.core)
			cur.set('nimbus', 'core', 'core');
		cur.set('nimbus', 'core', 'bin_dir', bin_dir);
		if (remapped_bin)
			cur.set('nimbus', 'core', 'active_bin', remapped_bin);
		cur.set('nimbus', 'core', 'repo', repo);
		if (length(mirror_prefix) > 0)
			cur.set('nimbus', 'core', 'mirror_prefix', mirror_prefix);
		else
			cur.delete('nimbus', 'core', 'mirror_prefix');
		cur.set('nimbus', 'core', 'download_via_proxy', via_proxy);
	}, {
		uci_confdir: options.uci_confdir,
		uci_savedir: options.uci_savedir,
		error: 'failed to commit core settings'
	});
	if (!uci_res.ok)
		return uci_res;

	if (!remapped_bin) {
		return {
			ok: true,
			need_reload: false,
			core_missing: false
		};
	}

	let new_bin_ok = (fs.stat(remapped_bin)?.type == 'file' && fs.access(remapped_bin, 'x'));
	let st_before = state_store.read(options.state_file || common.STATE_FILE) || {};
	let svc_active = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
	let svc_enabled = (uci_cfg?.global?.enabled == '1');
	let need_reload = (svc_active && svc_enabled && new_bin_ok && !options.skip_reload);

	return {
		ok: true,
		need_reload: need_reload,
		core_missing: !new_bin_ok
	};
}

function commit_switch_core(precheck_res, opts) {
	let options = opts || {};
	let cur_uci = common.uci_get_all('nimbus', options.uci_confdir, options.uci_savedir);
	let uci_res = common.uci_commit((cur) => {
		if (!cur_uci?.core)
			cur.set('nimbus', 'core', 'core');
		if (!cur_uci?.core?.bin_dir)
			cur.set('nimbus', 'core', 'bin_dir', resolve_core_dir(cur_uci, { bin_dir: options.bin_dir }));
		cur.set('nimbus', 'core', 'active_bin', precheck_res.bin_path);
	}, {
		uci_confdir: options.uci_confdir,
		uci_savedir: options.uci_savedir,
		error: 'failed to commit active_bin to UCI'
	});
	if (!uci_res.ok)
		return uci_res;

	let state_path = options.state_file || common.STATE_FILE;
	let st_before = state_store.read(state_path) || {};
	let svc_active = (st_before.state == 'running' || st_before.state == 'lockdown' || st_before.state == 'waiting');
	let svc_enabled = (cur_uci?.global?.enabled == '1');
	let need_reload = (!options.skip_reload && svc_active && svc_enabled);

	if (!need_reload) {
		state_store.patch_core(state_path, {
			bin_path: precheck_res.bin_path,
			managed: (precheck_res.managed === true),
			channel: precheck_res.channel ?? null,
			release_type: precheck_res.release_type || 'unknown',
			version: precheck_res.version,
			bin_sha256: null,
			bin_size: precheck_res.bin_size,
			bin_mtime: precheck_res.bin_mtime
		}, { require_state: true });
	}

	return {
		ok: true,
		need_reload: need_reload,
		payload: {
			ok: true,
			bin_path: precheck_res.bin_path,
			managed: (precheck_res.managed === true),
			channel: precheck_res.channel ?? null,
			release_type: precheck_res.release_type || 'unknown',
			version: precheck_res.version,
			reloaded: need_reload
		}
	};
}

export {
	DEFAULT_BIN_DIR,
	DEFAULT_REPO,
	CORE_STABLE_NAME,
	CORE_PRERELEASE_NAME,
	SYSTEM_CORE_DIRS,
	SPACE_RESERVE_BYTES,
	normalize_core_channel,
	resolve_core_dir,
	resolve_slot_bin_path,
	same_bin_path,
	resolve_managed_slot_channel,
	discover_system_cores,
	resolve_active_core_bin,
	detect_arch,
	map_arch_to_target,
	parse_sha256sums,
	parse_release_info,
	read_gzip_isize,
	get_disk_info,
	is_service_active,
	check_pre_download_space,
	check_pre_extract_space,
	check_post_extract_space,
	get_core_info,
	check_update,
	get_task_status,
	resolve_core_lock_path,
	is_core_install_lock_held,
	validate_install_args,
	install_core,
	precheck_switch_core,
	commit_switch_core,
	remove_core_slot,
	save_core_settings
};
