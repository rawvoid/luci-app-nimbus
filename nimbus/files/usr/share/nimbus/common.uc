'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

// Runtime paths (/var/run/nimbus)
const RUN_DIR = '/var/run/nimbus';
const STATE_FILE = '/var/run/nimbus/state.json';
const CONFIG_FILE = '/var/run/nimbus/config.json';
const PID_FILE = '/var/run/nimbus/sing-box.pid';
const LOCK_FILE = '/var/run/nimbus/nimbus.lock';
const CORE_STAMP_FILE = '/var/run/nimbus/core.stamp';
const RULES_NFT_FILE = '/var/run/nimbus/rules.nft';
const LIST_SETS_NFT_FILE = '/var/run/nimbus/list_sets.nft';
const WAN_SETS_NFT_FILE = '/var/run/nimbus/wan_sets.nft';
const ROUTE_STATE_FILE = '/var/run/nimbus/route_state.json';
const SYSCTL_BACKUP_FILE = '/var/run/nimbus/sysctl_backup.json';
const ACCESS_CACHE_FILE = '/var/run/nimbus/access_cache.json';
const DNSMASQ_CAP_FILE = '/var/run/nimbus/dnsmasq_cap.json';
const CORE_TASK_FILE = '/var/run/nimbus/core_task.json';
const CORE_INSTALL_LOCK_FILE = '/var/run/nimbus/core_install.lock';
const RUNTIME_CACHE_FILE = '/var/run/nimbus/cache.db';

// Persistent paths (/etc/nimbus)
const COMPOSERS_DIR = '/etc/nimbus/composers';
const PROFILES_DIR = '/etc/nimbus/profiles';
const LOCAL_LISTS_DIR = '/etc/nimbus/lists/local';
const CACHE_LISTS_DIR = '/etc/nimbus/lists/cache';
const BIN_DIR = '/etc/nimbus/bin';
const DNS_BACKUP_FILE = '/etc/nimbus/dns_backup.json';
const PERSIST_CACHE_FILE = '/etc/nimbus/cache.db';

// Temporary paths (/tmp)
const CHECK_DIR = '/tmp/nimbus-check-dir';
const UPLOAD_PROFILE_PATH = '/tmp/nimbus-upload.json';
const UPLOAD_LIST_PATH = '/tmp/nimbus-upload.txt';
const UPLOAD_BIN_PATH = '/tmp/nimbus-upload.bin';

// System paths
const LOG_FILE = '/var/log/nimbus.log';
const CRONTABS_ROOT = '/etc/crontabs/root';
const GROUP_FILE = '/etc/group';

// Bare filenames
const CACHE_DB_NAME = 'cache.db';
const DNSMASQ_ACL_FILENAME = '99-nimbus-acl.conf';

const MAX_DIRECT_TEXT_BYTES = 262144;
const LOG_HIGH_BYTES = 524288;
const LOG_KEEP_BYTES = 262144;

const NIMBUS_GROUP = 'nimbus';
const LIST_MIN_PREFIX_V4 = 8;
const LIST_MIN_PREFIX_V6 = 16;
const MAX_ACL_DOMAINS = 50000;
const DOM_SET_TIMEOUT_SEC = 7200;
const RULE_PRIO_PROXY = 1000;

const DEFAULT_REDIRECT_PORT = 7891;
const DEFAULT_TPROXY_PORT = 7892;
const DEFAULT_DNS_PORT = 5353;
const DEFAULT_OUTBOUND_MARK = 0xff;
const DEFAULT_PROXY_MARK = 0x1;
const DEFAULT_ROUTE_TABLE = 100;

const TAG_REDIRECT_IN = 'nimbus-redirect-in';
const TAG_TPROXY_IN = 'nimbus-tproxy-in';
const TAG_DNS_IN = 'nimbus-dns-in';

const ERR_INVALID_ARG = 'E_INVALID_ARG';
const ERR_NOT_FOUND = 'E_NOT_FOUND';
const ERR_CONFLICT = 'E_CONFLICT';
const ERR_VALIDATE_FAILED = 'E_VALIDATE_FAILED';
const ERR_LOCKED = 'E_LOCKED';
const ERR_NETWORK = 'E_NETWORK';
const ERR_DISK_SPACE = 'E_DISK_SPACE';
// Internal config_builder -> supervisor sentinel (converted to EXIT_WAIT_UPSTREAM / waiting state; not in public RPC contract).
const ERR_WAIT_UPSTREAM = 'E_WAIT_UPSTREAM';
const ERR_INTERNAL = 'E_INTERNAL';

const EXIT_SKIP_RESTART = 10;
const EXIT_LOCKED = 11;
const EXIT_WAIT_UPSTREAM = 12;
const EXIT_PRESERVE_LIVE_FAIL = 13;

const RESERVED_V4 = [
	'0.0.0.0/8',
	'10.0.0.0/8',
	'100.64.0.0/10',
	'127.0.0.0/8',
	'169.254.0.0/16',
	'172.16.0.0/12',
	'192.0.0.0/24',
	'192.0.2.0/24',
	'192.88.99.0/24',
	'192.168.0.0/16',
	'198.51.100.0/24',
	'203.0.113.0/24',
	'224.0.0.0/4',
	'240.0.0.0/4'
];

const RESERVED_V6 = [
	'::/128',
	'::1/128',
	'::ffff:0:0/96',
	'64:ff9b::/96',
	'100::/64',
	'2001::/32',
	'2001:db8::/32',
	'fc00::/7',
	'fe80::/10',
	'ff00::/8'
];

const SOURCE_RESERVED_V4 = [
	...RESERVED_V4,
	'198.18.0.0/15'
];

const RE_TOKEN_SPLIT = /[ \t\r\n,;]+/;
const RE_DOMAIN_LABEL = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/;
const RE_DOMAIN_TLD = /^([a-z]+|xn--[a-z0-9-]+)$/;
const RE_DOMAIN_PREFIX = /^(domain:|full:|\*\.|\+\.|\.)/;
const RE_PORT_RANGE = /^([0-9]{1,5})-([0-9]{1,5})$/;
const RE_PORT_NUM = /^[0-9]{1,5}$/;
const RE_DIGITS = /^[0-9]+$/;
const RE_MAC = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/;
const RE_SHA256_OUT = /^([0-9a-fA-F]{64})([ \t]|$)/;
const RE_CRON_WS = /[ \t]+/;
const RE_CRON_STEP = /^[1-9][0-9]*$/;
const RE_CRON_TAG_PREFIX = /^#+\s*/;
const RE_REGEX_ESCAPE = /([][().*+?^${}|\\])/g;
const RE_PROF_FNAME = /^[A-Za-z0-9._-]+\.json$/;
const RE_LIST_FNAME = /^[A-Za-z0-9._-]+\.txt$/;
const RE_HEX_U32 = /^(0[xX])?[0-9a-fA-F]+$/;
const RE_PROC_GID = /^Gid:[ \t]+([0-9]+)[ \t]+([0-9]+)/;

let _tmp_seq = 0;

function isnan(v) {
	return (v != v);
}

function get_pid() {
	let p = fs.readlink('/proc/self');
	return (type(p) == 'string' && length(p) > 0) ? p : '0';
}

function next_tmp_path(prefix) {
	_tmp_seq++;
	return sprintf('%s.tmp.%s.%d', prefix, get_pid(), _tmp_seq);
}

function ensure_dir(path, mode) {
	if (type(path) != 'string' || length(path) == 0)
		return false;

	let dir_mode = (mode != null) ? mode : 0755;
	let st = fs.stat(path);
	if (st)
		return st.type == 'directory';

	let parent = fs.dirname(path);
	if (parent && parent != path && parent != '.' && parent != '/') {
		if (!ensure_dir(parent, dir_mode))
			return false;
	}

	if (fs.mkdir(path, dir_mode)) {
		fs.chmod(path, dir_mode);
		return true;
	}

	let st2 = fs.stat(path);
	return (st2 != null && st2.type == 'directory');
}

function write_new_file(path, content, mode) {
	if (type(path) != 'string' || length(path) == 0 || type(content) != 'string')
		return false;

	let file_mode = (mode != null) ? mode : 0644;
	let parent = fs.dirname(path);
	if (parent && parent != '.' && parent != '/' && !ensure_dir(parent, 0755))
		return false;

	let fh = fs.open(path, 'wx', 0600);
	if (!fh)
		return false;

	let written = fh.write(content);
	if (written == null || written != length(content)) {
		fh.close();
		fs.unlink(path);
		return false;
	}

	if (!fh.flush()) {
		fh.close();
		fs.unlink(path);
		return false;
	}

	if (!fh.close()) {
		fs.unlink(path);
		return false;
	}

	if (!fs.chmod(path, file_mode)) {
		fs.unlink(path);
		return false;
	}

	return true;
}

function atomic_write(path, content, mode) {
	if (type(path) != 'string' || length(path) == 0 || type(content) != 'string')
		return false;

	let file_mode = (mode != null) ? mode : 0644;
	let tmp_path = next_tmp_path(path);
	if (!write_new_file(tmp_path, content, file_mode))
		return false;

	if (!fs.rename(tmp_path, path)) {
		fs.unlink(tmp_path);
		return false;
	}

	return true;
}

function copy_file_atomic(src, dst, mode) {
	if (type(src) != 'string' || length(src) == 0 || type(dst) != 'string' || length(dst) == 0)
		return false;

	let st = fs.lstat(src);
	if (!st || st.type != 'file')
		return false;

	let file_mode = (mode != null) ? mode : 0600;
	let parent = fs.dirname(dst);
	if (parent && parent != '.' && parent != '/' && !ensure_dir(parent, 0755))
		return false;

	let in_fh = fs.open(src, 'r');
	if (!in_fh)
		return false;

	let tmp_path = next_tmp_path(dst);
	let out_fh = fs.open(tmp_path, 'wx', 0600);
	if (!out_fh) {
		in_fh.close();
		return false;
	}

	let ok = true;
	while (true) {
		let chunk = in_fh.read(65536);
		if (chunk == null) {
			ok = false;
			break;
		}
		if (length(chunk) == 0)
			break;
		let written = out_fh.write(chunk);
		if (written == null || written != length(chunk)) {
			ok = false;
			break;
		}
	}

	in_fh.close();

	if (!ok) {
		out_fh.close();
		fs.unlink(tmp_path);
		return false;
	}

	if (!out_fh.flush()) {
		out_fh.close();
		fs.unlink(tmp_path);
		return false;
	}

	if (!out_fh.close()) {
		fs.unlink(tmp_path);
		return false;
	}

	if (!fs.chmod(tmp_path, file_mode) || !fs.rename(tmp_path, dst)) {
		fs.unlink(tmp_path);
		return false;
	}

	return true;
}

function read_json(path) {
	if (type(path) != 'string' || length(path) == 0)
		return null;

	let raw = fs.readfile(path);
	if (raw == null)
		return null;

	try {
		return json(raw);
	} catch (e) {
		return null;
	}
}

function write_json_atomic(path, obj, mode) {
	let text = sprintf('%.2J\n', obj);
	return atomic_write(path, text, mode);
}

function elapsed_ms(t0, t1) {
	return ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
}

function acquire_lock(blocking_timeout_ms, lock_path) {
	let lpath = lock_path || LOCK_FILE;
	let parent = fs.dirname(lpath);
	if (parent && parent != '.' && parent != '/' && !ensure_dir(parent, 0755))
		return null;

	let fh = fs.open(lpath, 'a+e', 0600);
	if (!fh)
		return null;

	if (fh.lock('xn'))
		return fh;

	let timeout_ms = (blocking_timeout_ms != null) ? blocking_timeout_ms : 0;
	if (timeout_ms <= 0) {
		fh.close();
		return null;
	}

	let start_ts = clock(true);
	while (true) {
		let spent = elapsed_ms(start_ts, clock(true));
		let rem = timeout_ms - spent;
		if (rem <= 0)
			break;

		sleep(rem < 25 ? rem : 25);
		if (fh.lock('xn'))
			return fh;
	}

	fh.close();
	return null;
}

function release_lock(fh) {
	if (!fh)
		return;

	fh.lock('u');
	fh.close();
}

function normalize_dir(raw) {
	if (type(raw) != 'string')
		return null;
	let s = trim(raw);
	if (length(s) == 0)
		return null;
	let d = replace(s, /\/+$/, '');
	return (length(d) > 0) ? d : '/';
}

function run_path(dir, default_file) {
	let d = normalize_dir(dir);
	if (d == null)
		return default_file;
	let base = fs.basename(default_file);
	return (d == '/') ? ('/' + base) : (d + '/' + base);
}

function resolve_lock_path(opts) {
	let options = opts || {};
	return options.lock_file ||
		(options.state_file ? run_path(fs.dirname(options.state_file), LOCK_FILE) : LOCK_FILE);
}

function uci_get_all(package_name, confdir, savedir) {
	let pkg = package_name || 'nimbus';
	let cur = (confdir || savedir) ? uci.cursor(confdir, savedir) : uci.cursor();
	if (!cur)
		return {};

	let data = cur.get_all(pkg);
	cur.unload(pkg);
	return (type(data) == 'object') ? data : {};
}

function to_bool(val, fallback) {
	if (val === true || val === '1' || val === 1)
		return true;
	if (val === false || val === '0' || val === 0)
		return false;
	return fallback;
}

function to_uci_bool(val, fallback) {
	return to_bool(val, fallback) ? '1' : '0';
}

function is_valid_section_id(id) {
	return (type(id) == 'string' && match(id, /^[A-Za-z0-9_]+$/) != null);
}

function is_http_url(url) {
	return (type(url) == 'string' && match(trim(url), /^https?:\/\/[^ \t\r\n]+$/) != null);
}

function parse_int_range(val, min_v, max_v) {
	let n = null;
	if (type(val) == 'int') {
		n = val;
	} else if (type(val) == 'string' && match(trim(val), /^[0-9]+$/)) {
		n = int(trim(val), 10);
		if (isnan(n))
			n = null;
	}
	if (n == null || n < min_v || n > max_v)
		return null;
	return n;
}

function make_unique_section_id(uci_cfg, preferred, prefix) {
	let base = lc(replace(trim('' + (preferred || '')), /\.[^.]+$/, ''));
	base = replace(base, /[^a-z0-9_]+/g, '_');
	base = replace(base, /^_+|_+$/g, '');
	if (length(base) == 0)
		base = prefix;
	if (!match(base, /^[a-z_]/))
		base = prefix + '_' + base;

	let cand = base;
	let seq = 2;
	while (exists(uci_cfg, cand)) {
		cand = sprintf('%s_%d', base, seq);
		seq++;
	}
	return cand;
}

function uci_commit(mutate_fn, opts) {
	let options = opts || {};
	let pkg = options.package || 'nimbus';
	if (options.uci_confdir) {
		ensure_dir(options.uci_confdir, 0755);
		let pkg_file = options.uci_confdir + '/' + pkg;
		if (!fs.stat(pkg_file))
			atomic_write(pkg_file, '', 0644);
	}
	if (options.uci_savedir)
		ensure_dir(options.uci_savedir, 0755);

	let cur = (options.uci_confdir || options.uci_savedir)
		? uci.cursor(options.uci_confdir, options.uci_savedir)
		: uci.cursor();
	if (!cur)
		return fail(ERR_INTERNAL, 'failed to open UCI cursor');

	let mres = null;
	try {
		mres = mutate_fn(cur);
	} catch (e) {
		cur.unload(pkg);
		return fail(ERR_INTERNAL, '' + (e?.message || e));
	}
	if (type(mres) == 'object' && mres.ok === false) {
		cur.unload(pkg);
		return mres;
	}

	let committed = cur.commit(pkg);
	cur.unload(pkg);
	if (!committed)
		return fail(ERR_INTERNAL, options.error || 'failed to commit UCI changes');
	return { ok: true };
}

function collect_ordered_sections(uci_cfg, sec_type) {
	let items = [];
	if (type(uci_cfg) != 'object')
		return [];

	for (let k, sec in uci_cfg) {
		if (type(sec) != 'object' || sec['.type'] != sec_type)
			continue;
		let raw_idx = sec['.index'];
		let idx = (type(raw_idx) == 'int') ? raw_idx : null;
		if (idx == null && type(raw_idx) == 'string' && match(trim(raw_idx), RE_DIGITS)) {
			let n = int(trim(raw_idx), 10);
			if (!isnan(n))
				idx = n;
		}
		push(items, {
			seq: length(items),
			idx: idx,
			id: sec['.name'] || k,
			section: sec
		});
	}

	sort(items, (a, b) => {
		if (a.idx != null && b.idx != null)
			return (a.idx != b.idx) ? (a.idx - b.idx) : (a.seq - b.seq);
		if (a.idx != null)
			return -1;
		if (b.idx != null)
			return 1;
		return a.seq - b.seq;
	});

	let clean = [];
	for (let item in items)
		push(clean, { id: item.id, section: item.section });
	return clean;
}

function find_section_by_filename(uci_cfg, sec_type, filename, skip_id, filter_fn) {
	for (let k, sec in (uci_cfg || {})) {
		if (type(sec) != 'object' || sec['.type'] != sec_type)
			continue;
		if (type(filter_fn) == 'function' && !filter_fn(sec))
			continue;
		let id = sec['.name'] || k;
		if (skip_id && id == skip_id)
			continue;
		if (sec.filename == filename)
			return { id: id, section: sec };
	}
	return null;
}

function split_tokens(val) {
	let out = [];
	if (type(val) == 'array') {
		for (let item in val) {
			if (item == null)
				continue;
			for (let part in split(trim('' + item), RE_TOKEN_SPLIT)) {
				if (length(part) > 0)
					push(out, part);
			}
		}
		return out;
	}
	if (type(val) == 'string' && length(trim(val)) > 0) {
		for (let part in split(trim(val), RE_TOKEN_SPLIT)) {
			if (length(part) > 0)
				push(out, part);
		}
	}
	return out;
}

function is_valid_domain_lower(s) {
	if (type(s) != 'string' || length(s) == 0 || length(s) > 253)
		return false;

	if (index(s, '.') < 0)
		return false;

	let labels = split(s, '.');
	if (length(labels) < 2)
		return false;

	for (let lbl in labels) {
		if (length(lbl) < 1 || length(lbl) > 63)
			return false;
		if (!match(lbl, RE_DOMAIN_LABEL))
			return false;
	}

	let tld = labels[length(labels) - 1];
	let tl = length(tld);
	if (tl < 2 || tl > 63 || (substr(tld, 0, 4) == 'xn--' && tl < 6))
		return false;
	return (match(tld, RE_DOMAIN_TLD) != null);
}

function is_valid_domain_name(s) {
	if (type(s) != 'string')
		return false;
	return is_valid_domain_lower(lc(s));
}

function normalize_domain_token(raw) {
	if (type(raw) != 'string')
		return null;
	let s = lc(trim(raw));
	s = replace(s, RE_DOMAIN_PREFIX, '');
	if (substr(s, -1) == '.')
		s = substr(s, 0, length(s) - 1);
	if (!is_valid_domain_lower(s))
		return null;
	return s;
}

function parse_domain_list(val) {
	let tokens = split_tokens(val);
	let domains = [];
	let seen = {};
	for (let tok in tokens) {
		let dom = normalize_domain_token(tok);
		if (!dom) {
			return {
				ok: false,
				code: ERR_VALIDATE_FAILED,
				invalid: tok,
				error: sprintf('invalid domain "%s"', tok)
			};
		}
		if (!exists(seen, dom)) {
			seen[dom] = true;
			push(domains, dom);
		}
	}
	return { ok: true, domains: domains };
}

function parse_port_range_token(raw) {
	if (type(raw) == 'int')
		return (raw >= 1 && raw <= 65535) ? ('' + raw) : null;
	if (type(raw) != 'string')
		return null;

	let s = trim(raw);
	let mr = match(s, RE_PORT_RANGE);
	if (mr) {
		let p1 = int(mr[1], 10);
		let p2 = int(mr[2], 10);
		if (isnan(p1) || isnan(p2) || p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2)
			return null;
		return (p1 == p2) ? ('' + p1) : sprintf('%d-%d', p1, p2);
	}

	if (match(s, RE_PORT_NUM)) {
		let p = int(s, 10);
		if (!isnan(p) && p >= 1 && p <= 65535)
			return '' + p;
	}
	return null;
}

function parse_port_list(val) {
	let tokens = split_tokens(val);
	let ports = [];
	let seen = {};
	for (let tok in tokens) {
		let norm = parse_port_range_token(tok);
		if (!norm) {
			return {
				ok: false,
				code: ERR_VALIDATE_FAILED,
				invalid: tok,
				error: sprintf('invalid port or range "%s" (expected 1-65535 or start-end)', tok)
			};
		}
		if (!exists(seen, norm)) {
			seen[norm] = true;
			push(ports, norm);
		}
	}
	return { ok: true, ports: ports };
}

function mask_cidr_bytes(bytes, prefix) {
	let out = [ ...bytes ];
	let full_bytes = int(prefix / 8);
	let rem_bits = prefix % 8;
	if (full_bytes < length(out)) {
		if (rem_bits > 0) {
			let mask = (0xff << (8 - rem_bits)) & 0xff;
			out[full_bytes] = out[full_bytes] & mask;
			for (let i = full_bytes + 1; i < length(out); i++)
				out[i] = 0;
		} else {
			for (let i = full_bytes; i < length(out); i++)
				out[i] = 0;
		}
	}
	return out;
}

function cidr_bytes_match_prefix(ip_bytes, net_bytes, prefix_len) {
	let full_bytes = int(prefix_len / 8);
	let rem_bits = prefix_len % 8;

	for (let i = 0; i < full_bytes; i++) {
		if (ip_bytes[i] != net_bytes[i])
			return false;
	}

	if (rem_bits > 0) {
		let mask = (0xff << (8 - rem_bits)) & 0xff;
		if ((ip_bytes[full_bytes] & mask) != (net_bytes[full_bytes] & mask))
			return false;
	}

	return true;
}

function build_cidr_table(cidr_list) {
	let out = [];
	if (type(cidr_list) != 'array')
		return out;
	for (let item in cidr_list) {
		if (type(item) != 'string')
			continue;
		let parts = split(trim(item), '/');
		if (length(parts) != 2 || !match(parts[1], RE_DIGITS))
			continue;
		let b = iptoarr(parts[0]);
		if (!b)
			continue;
		let max_p = (length(b) == 4) ? 32 : ((length(b) == 16) ? 128 : 0);
		let p = int(parts[1], 10);
		if (max_p > 0 && !isnan(p) && p >= 0 && p <= max_p)
			push(out, { bytes: mask_cidr_bytes(b, p), prefix: p, cidr: item });
	}
	return out;
}

function cidr_overlaps_table(masked_bytes, prefix, tbl) {
	if (type(masked_bytes) != 'array' || type(tbl) != 'array')
		return false;
	for (let entry in tbl) {
		let min_p = (prefix < entry.prefix) ? prefix : entry.prefix;
		if (cidr_bytes_match_prefix(masked_bytes, entry.bytes, min_p))
			return true;
	}
	return false;
}

const RESERVED_V4_TABLE = build_cidr_table(RESERVED_V4);
const SOURCE_RESERVED_V4_TABLE = build_cidr_table(SOURCE_RESERVED_V4);
const RESERVED_V6_TABLE = build_cidr_table(RESERVED_V6);

function parse_ip_or_cidr_token(raw) {
	if (type(raw) != 'string')
		return null;
	let s = trim(raw);
	if (length(s) == 0)
		return null;

	let parts = split(s, '/');
	if (length(parts) > 2 || length(parts[0]) == 0)
		return null;

	let bytes = iptoarr(parts[0]);
	if (!bytes)
		return null;

	let fam = (length(bytes) == 4) ? 4 : ((length(bytes) == 16) ? 6 : 0);
	if (fam == 0)
		return null;

	let max_p = (fam == 4) ? 32 : 128;
	let has_prefix = (length(parts) == 2);
	let prefix = max_p;
	if (has_prefix) {
		if (!match(parts[1], RE_DIGITS))
			return null;
		prefix = int(parts[1], 10);
		if (isnan(prefix) || prefix <= 0 || prefix > max_p)
			return null;
	}

	let masked = has_prefix ? mask_cidr_bytes(bytes, prefix) : bytes;
	let canon_ip = arrtoip(masked);
	if (!canon_ip)
		return null;

	return {
		family: fam,
		bytes: masked,
		prefix: prefix,
		has_prefix: has_prefix,
		normalized: (has_prefix && prefix < max_p) ? sprintf('%s/%d', canon_ip, prefix) : canon_ip
	};
}

function parse_ip_cidr_list(val) {
	let tokens = split_tokens(val);
	let all = [];
	let v4 = [];
	let v6 = [];
	let seen = {};
	for (let tok in tokens) {
		let parsed = parse_ip_or_cidr_token(tok);
		if (!parsed) {
			return {
				ok: false,
				code: ERR_VALIDATE_FAILED,
				invalid: tok,
				error: sprintf('invalid IP/CIDR "%s" (default route /0 is not allowed)', tok)
			};
		}
		if (!exists(seen, parsed.normalized)) {
			seen[parsed.normalized] = true;
			push(all, parsed.normalized);
			if (parsed.family == 4)
				push(v4, parsed.normalized);
			else
				push(v6, parsed.normalized);
		}
	}
	return { ok: true, ips: all, v4: v4, v6: v6 };
}

function is_valid_mac(mac) {
	return (type(mac) == 'string' && match(trim(mac), RE_MAC) != null);
}

function parse_mac_list(val) {
	let tokens = split_tokens(val);
	let macs = [];
	let seen = {};
	for (let tok in tokens) {
		if (!is_valid_mac(tok)) {
			return {
				ok: false,
				code: ERR_VALIDATE_FAILED,
				invalid: tok,
				error: sprintf('invalid MAC address "%s" (expected XX:XX:XX:XX:XX:XX)', tok)
			};
		}
		let norm = lc(trim(tok));
		if (!exists(seen, norm)) {
			seen[norm] = true;
			push(macs, norm);
		}
	}
	return { ok: true, macs: macs };
}

function find_sha256_bin() {
	if (fs.access('/usr/bin/sha256sum', 'x'))
		return '/usr/bin/sha256sum';
	if (fs.access('/bin/sha256sum', 'x'))
		return '/bin/sha256sum';
	return null;
}

function fail(code, error, extra) {
	return {
		ok: false,
		code: code || ERR_INTERNAL,
		error: error || 'unexpected error',
		...(extra || {})
	};
}

function deep_clone(v) {
	if (type(v) == 'array') {
		let arr = [];
		for (let item in v)
			push(arr, deep_clone(item));
		return arr;
	}
	if (type(v) == 'object') {
		let obj = {};
		for (let k, val in v)
			obj[k] = deep_clone(val);
		return obj;
	}
	return v;
}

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

function to_nonneg_int(v) {
	if (type(v) == 'int')
		return (v >= 0) ? v : 0;
	if (type(v) == 'string' && match(v, /^[0-9]+$/)) {
		let n = int(v, 10);
		return (!isnan(n) && n >= 0) ? n : 0;
	}
	return 0;
}

function remove_tree(path) {
	if (type(path) != 'string' || length(path) == 0)
		return true;
	let stripped = replace(path, /\/+$/, '');
	if (length(stripped) == 0 || stripped == '.' || stripped == '..' || match(stripped, /\/\.\.?$/))
		return true;

	let st = fs.lstat(path);
	if (!st)
		return true;

	if (st.type != 'directory')
		return fs.unlink(path);

	let entries = fs.lsdir(path);
	if (entries) {
		for (let entry in entries) {
			if (entry == '.' || entry == '..')
				continue;
			remove_tree(path + '/' + entry);
		}
	}

	return fs.rmdir(path);
}

function create_secure_tmp_file(prefix) {
	let tmp_dir = getenv('TMPDIR') || '/tmp';
	ensure_dir(tmp_dir, 0755);
	for (let i = 0; i < 8; i++) {
		let path = next_tmp_path(sprintf('%s/%s', tmp_dir, prefix));
		let fh = fs.open(path, 'wx', 0600);
		if (fh)
			return { path: path, fh: fh };
	}
	return null;
}

function run_cmd_capture(argv, timeout_ms, runner_fn) {
	if (type(runner_fn) == 'function') {
		let r = runner_fn(argv);
		if (type(r) == 'int')
			return { rc: r, output: '' };
		if (type(r) == 'object' && type(r.rc) == 'int')
			return { rc: r.rc, output: r.output || '' };
		return { rc: -1, output: 'invalid runner return value' };
	}

	if (type(argv) != 'array' || length(argv) == 0)
		return { rc: -1, output: 'invalid command argv' };

	let tmp_out = create_secure_tmp_file('nimbus-cmd-out');
	if (!tmp_out)
		return { rc: -1, output: 'failed to create temporary output file', tmp_failed: true };
	tmp_out.fh.close();

	let sh_argv = [ '/bin/sh', '-c', 'out=$1; shift; exec "$@" >"$out" 2>&1', 'sh', tmp_out.path, ...argv ];
	let rc = system(sh_argv, timeout_ms || 5000);
	let raw_out = fs.readfile(tmp_out.path);
	fs.unlink(tmp_out.path);

	return { rc: rc, output: trim(raw_out || '') };
}

function find_existing_dir(path) {
	let cur = path;
	while (type(cur) == 'string' && length(cur) > 0) {
		let st = fs.stat(cur);
		if (st && st.type == 'directory')
			return cur;
		let parent = fs.dirname(cur);
		if (!parent || parent == cur)
			break;
		cur = parent;
	}
	return '/';
}

function format_stat_dev(st) {
	if (type(st?.dev) == 'object')
		return sprintf('%d:%d', st.dev.major, st.dev.minor);
	return (st?.dev != null) ? ('' + st.dev) : null;
}

function get_fs_free(dir_path) {
	let target = find_existing_dir(dir_path);
	let dev = format_stat_dev(fs.stat(target));
	let res = run_cmd_capture([ '/bin/df', '-P', '-k', target ], 5000, null);
	if (res.rc != 0 || type(res.output) != 'string')
		return null;
	let lines = split(res.output, '\n');
	if (length(lines) < 2)
		return null;
	let cols = split(trim(lines[length(lines) - 1]), /[ \t]+/);
	if (length(cols) < 6 || !match(cols[3], RE_DIGITS))
		return null;
	let free_kb = int(cols[3], 10);
	if (isnan(free_kb) || free_kb < 0)
		return null;
	return {
		free_kb: free_kb,
		free_bytes: free_kb * 1024,
		dev: dev,
		mount: join(' ', slice(cols, 5))
	};
}

function sha256_file(path) {
	if (type(path) != 'string' || length(path) == 0)
		return null;

	let st = fs.stat(path);
	if (!st || st.type != 'file')
		return null;

	let sha_bin = find_sha256_bin();
	if (!sha_bin)
		return null;

	let res = run_cmd_capture([ sha_bin, '--', path ], 5000, null);
	if (res.rc != 0 || type(res.output) != 'string')
		return null;

	let m = match(res.output, RE_SHA256_OUT);
	return m ? lc(m[1]) : null;
}

function fast_hash_hex(s, allow_file_hash) {
	let str = (type(s) == 'string') ? s : ('' + (s ?? ''));
	if (allow_file_hash === true && length(str) > 4096) {
		let tmp = next_tmp_path((getenv('TMPDIR') || '/tmp') + '/nimbus-hash');
		if (atomic_write(tmp, str, 0600)) {
			let sha = sha256_file(tmp);
			fs.unlink(tmp);
			if (type(sha) == 'string' && length(sha) >= 16)
				return substr(sha, 0, 16);
		}
	}
	let h1 = 0x811c9dc5;
	let h2 = 5381;
	for (let i = 0; i < length(str); i++) {
		let c = ord(str, i);
		h1 = ((h1 ^ c) * 16777619) & 0xffffffff;
		h2 = (((h2 * 33) ^ c) & 0xffffffff);
	}
	return sprintf('%08x%08x', h1 & 0xffffffff, h2 & 0xffffffff);
}

const CRON_FIELD_BOUNDS = [
	[ 0, 59 ],
	[ 0, 23 ],
	[ 1, 31 ],
	[ 1, 12 ],
	[ 0, 7 ]
];

function is_valid_cron_expr(expr) {
	if (type(expr) != 'string')
		return false;
	let s = trim(expr);
	if (length(s) == 0 || index(s, '\n') >= 0 || index(s, '\r') >= 0)
		return false;
	let fields = split(s, RE_CRON_WS);
	if (length(fields) != 5)
		return false;

	for (let fi = 0; fi < 5; fi++) {
		let f = fields[fi];
		if (length(f) == 0)
			return false;
		let lo = CRON_FIELD_BOUNDS[fi][0];
		let hi = CRON_FIELD_BOUNDS[fi][1];
		let max_span = (hi - lo) + 1;

		let items = split(f, ',');
		if (length(items) == 0)
			return false;
		for (let item in items) {
			if (length(item) == 0)
				return false;
			let slash_parts = split(item, '/');
			if (length(slash_parts) > 2)
				return false;
			let base = slash_parts[0];
			let has_step = (length(slash_parts) == 2);
			if (has_step) {
				let step_str = slash_parts[1];
				if (!match(step_str, RE_CRON_STEP))
					return false;
				let step_val = int(step_str, 10);
				if (isnan(step_val) || step_val < 1 || step_val > max_span)
					return false;
			}

			if (base == '*') {
				continue;
			} else if (index(base, '-') >= 0) {
				let rparts = split(base, '-');
				if (length(rparts) != 2 || !match(rparts[0], RE_DIGITS) || !match(rparts[1], RE_DIGITS))
					return false;
				let a = int(rparts[0], 10);
				let b = int(rparts[1], 10);
				if (isnan(a) || isnan(b) || a < lo || b > hi || a > b)
					return false;
			} else {
				if (has_step || !match(base, RE_DIGITS))
					return false;
				let v = int(base, 10);
				if (isnan(v) || v < lo || v > hi)
					return false;
			}
		}
	}
	return true;
}

function is_pid_alive(pid_path) {
	let raw = fs.readfile(pid_path || PID_FILE);
	if (type(raw) != 'string')
		return false;
	let pstr = trim(raw);
	if (!match(pstr, RE_DIGITS))
		return false;
	let pid = int(pstr, 10);
	if (isnan(pid) || pid <= 1)
		return false;
	if (fs.stat('/proc/self') != null)
		return (fs.stat('/proc/' + pstr) != null);
	return true;
}

function detect_local_proxy_url(opts) {
	let options = opts || {};
	if (type(options.proxy_url) == 'string' && length(options.proxy_url) > 0)
		return options.proxy_url;

	let custom_cfg = (options.config_file != null);
	if (options.state_file != null || !custom_cfg) {
		let st = read_json(options.state_file || STATE_FILE);
		if (st?.state != 'running')
			return null;
	}
	if (options.pid_file != null || !custom_cfg) {
		if (!is_pid_alive(options.pid_file || PID_FILE))
			return null;
	}

	let cfg = read_json(options.config_file || CONFIG_FILE);
	if (type(cfg?.inbounds) != 'array')
		return null;

	for (let inb in cfg.inbounds) {
		if (type(inb) != 'object')
			continue;
		let p = inb.listen_port;
		if (type(p) != 'int' || p < 1 || p > 65535)
			continue;
		if (type(inb.users) == 'array' && length(inb.users) > 0)
			continue;

		let listen_addr = (type(inb.listen) == 'string') ? trim(inb.listen) : '';
		let host = null;
		if (listen_addr == '' || listen_addr == '0.0.0.0' || listen_addr == '::' || listen_addr == '127.0.0.1')
			host = '127.0.0.1';
		else if (listen_addr == '::1')
			host = '[::1]';
		if (!host)
			continue;

		if (inb.type == 'mixed' || inb.type == 'http')
			return sprintf('http://%s:%d', host, p);
		if (inb.type == 'socks')
			return sprintf('socks5h://%s:%d', host, p);
	}
	return null;
}

function parse_pos_timeout(val, fallback) {
	if (type(val) == 'int')
		return (val > 0) ? val : fallback;
	if (type(val) == 'string' && match(trim(val), /^[0-9]+$/)) {
		let n = int(trim(val), 10);
		return (!isnan(n) && n > 0) ? n : fallback;
	}
	return fallback;
}

function http_download(url, out_path, opts) {
	let options = opts || {};
	let conn_timeout = parse_pos_timeout(options.connect_timeout, 15);
	let max_time = parse_pos_timeout(options.max_time, 60);

	let argv = [
		options.curl_bin || 'curl',
		'-fsSL',
		'--proto', '=http,https',
		'--proto-redir', '=http,https'
	];

	if (options.max_filesize != null) {
		push(argv, '--max-filesize');
		push(argv, '' + options.max_filesize);
	}

	push(argv, '--connect-timeout');
	push(argv, '' + conn_timeout);
	push(argv, '--max-time');
	push(argv, '' + max_time);

	if (type(options.user_agent) == 'string' && length(options.user_agent) > 0) {
		push(argv, '-A');
		push(argv, options.user_agent);
	}

	push(argv, '-o');
	push(argv, out_path);

	if (type(options.headers) == 'array') {
		for (let h in options.headers) {
			if (type(h) == 'string' && length(h) > 0) {
				push(argv, '-H');
				push(argv, h);
			}
		}
	}

	if (type(options.if_modified_since_file) == 'string' &&
		length(options.if_modified_since_file) > 0 &&
		fs.stat(options.if_modified_since_file) != null) {
		push(argv, '-z');
		push(argv, options.if_modified_since_file);
	}

	if (options.via_proxy === true) {
		let proxy_url = detect_local_proxy_url(options);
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

	let rc = system(argv, (max_time + 5) * 1000);
	return { ok: (rc == 0), rc: rc, argv: argv };
}

function cron_sync_tag(tag, line_or_null, crontab_path, opts) {
	if (type(tag) != 'string' || length(trim(tag)) == 0 || index(tag, '\n') >= 0 || index(tag, '\r') >= 0)
		return { ok: false, changed: false, error: 'invalid cron tag' };

	let clean_tag = replace(trim(tag), RE_CRON_TAG_PREFIX, '');
	if (length(clean_tag) == 0)
		return { ok: false, changed: false, error: 'empty cron tag' };

	let marker = '# ' + clean_tag;
	let escaped_marker = replace(marker, RE_REGEX_ESCAPE, '\\$1');
	let marker_re = regexp('(^|\\s)' + escaped_marker + '(\\s|$)');

	let cpath = crontab_path || CRONTABS_ROOT;
	let old_raw = fs.readfile(cpath);
	let want_add = (type(line_or_null) == 'string' && length(trim(line_or_null)) > 0);

	if (old_raw == null && !want_add)
		return { ok: true, changed: false };

	let kept = [];
	if (type(old_raw) == 'string' && length(old_raw) > 0) {
		let lines = split(old_raw, '\n');
		if (length(lines) > 0 && lines[length(lines) - 1] == '')
			pop(lines);

		for (let line in lines) {
			if (!match(line, marker_re))
				push(kept, line);
		}
	}

	if (want_add) {
		let newline = trim(line_or_null);
		if (index(newline, '\n') >= 0 || index(newline, '\r') >= 0)
			return { ok: false, changed: false, error: 'invalid cron line' };
		if (!match(newline, marker_re))
			newline = newline + ' ' + marker;
		push(kept, newline);
	}

	let new_raw = length(kept) ? (join('\n', kept) + '\n') : '';
	if (old_raw != null && new_raw == old_raw)
		return { ok: true, changed: false };

	if (!atomic_write(cpath, new_raw, 0600))
		return { ok: false, changed: false, error: 'failed to write crontab' };

	if (opts?.skip_reload !== true && cpath == CRONTABS_ROOT && fs.access('/etc/init.d/cron', 'x'))
		system([ '/etc/init.d/cron', 'reload' ], 5000);

	return { ok: true, changed: true };
}

function sync_built_cron(b, opts) {
	if (!b || !b.ok)
		return b;
	let main_res = cron_sync_tag(b.tag, b.line, b.crontab_file, {
		skip_reload: (opts?.skip_reload === true)
	});
	return {
		ok: (main_res.ok === true),
		changed: (main_res.changed === true),
		...(main_res.error ? { error: main_res.error } : {})
	};
}

function truncate_log_hysteresis(log_path, high_bytes, keep_bytes) {
	let path = log_path || LOG_FILE;
	let high = (high_bytes != null) ? high_bytes : LOG_HIGH_BYTES;
	let keep = (keep_bytes != null) ? keep_bytes : LOG_KEEP_BYTES;

	if (keep <= 0 || high < keep)
		return { ok: false, truncated: false, error: 'invalid hysteresis thresholds' };

	let st = fs.lstat(path);
	if (!st)
		return { ok: true, truncated: false, size: 0 };

	if (st.type != 'file')
		return { ok: false, truncated: false, error: 'log path is not a regular file' };

	if (st.size <= high)
		return { ok: true, truncated: false, size: st.size };

	let fh = fs.open(path, 'r+');
	if (!fh)
		return { ok: false, truncated: false, error: fs.error() || 'failed to open log file' };

	if (!fh.seek(0, 2)) {
		let err = fs.error() || 'seek end failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	let total = fh.tell();
	if (total == null || total <= high) {
		fh.close();
		return { ok: true, truncated: false, size: total || 0 };
	}

	let to_read = min(keep, total);
	if (!fh.seek(-to_read, 2)) {
		let err = fs.error() || 'seek tail failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	let tail = fh.read(to_read);
	if (type(tail) != 'string') {
		let err = fs.error() || 'read tail failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	let nl = index(tail, '\n');
	if (nl >= 0 && nl + 1 < length(tail))
		tail = substr(tail, nl + 1);

	if (!fh.seek(0, 0)) {
		let err = fs.error() || 'seek start failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	let written = fh.write(tail);
	if (written == null || written != length(tail) || !fh.flush()) {
		let err = fs.error() || 'write tail failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	if (!fh.truncate(length(tail))) {
		let err = fs.error() || 'truncate failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	fh.close();
	return {
		ok: true,
		truncated: true,
		old_size: total,
		new_size: length(tail)
	};
}

function is_valid_profile_filename(name) {
	if (type(name) != 'string')
		return false;
	if (!match(name, RE_PROF_FNAME))
		return false;
	if (index(name, '..') >= 0 || name == '.json')
		return false;
	return true;
}

function is_valid_list_filename(name) {
	if (type(name) != 'string')
		return false;
	if (!match(name, RE_LIST_FNAME))
		return false;
	if (index(name, '..') >= 0 || name == '.txt')
		return false;
	return true;
}

function resolve_active_target(uci_cfg, opts) {
	let options = opts || {};
	let active = uci_cfg?.global?.active_profile;
	if (type(active) != 'string' || length(trim(active)) == 0)
		return { ok: false, code: ERR_NOT_FOUND, error: 'global.active_profile is not configured' };

	let id = trim(active);
	let sec = uci_cfg?.[id];
	if (type(sec) != 'object')
		return { ok: false, code: ERR_NOT_FOUND, error: sprintf('active configuration "%s" not found', id) };

	let stype = sec['.type'];
	if (stype == 'composer') {
		if (!is_valid_profile_filename(sec.filename))
			return { ok: false, code: ERR_INVALID_ARG, error: sprintf('invalid composer filename: %s', '' + sec.filename) };
		return {
			ok: true,
			kind: 'composer',
			id: id,
			name: sec.name || id,
			section: sec,
			path: (options.composers_dir || COMPOSERS_DIR) + '/' + sec.filename
		};
	}

	if (stype == 'profile') {
		if (sec.as_config != '1' && sec.as_config !== true)
			return { ok: false, code: ERR_VALIDATE_FAILED, error: sprintf('profile "%s" is not enabled as a standalone configuration (as_config=0)', id) };
		if (!is_valid_profile_filename(sec.filename))
			return { ok: false, code: ERR_INVALID_ARG, error: sprintf('invalid profile filename: %s', '' + sec.filename) };
		return {
			ok: true,
			kind: 'profile',
			id: id,
			name: sec.name || id,
			section: sec,
			path: (options.profiles_dir || PROFILES_DIR) + '/' + sec.filename
		};
	}

	return { ok: false, code: ERR_NOT_FOUND, error: sprintf('active configuration "%s" has unsupported type "%s"', id, '' + stype) };
}

function hex_u32_parse(val) {
	if (type(val) == 'int')
		return (val >= 1 && val <= 0xffffffff) ? val : null;

	if (type(val) != 'string')
		return null;

	let s = trim(val);
	if (!match(s, RE_HEX_U32))
		return null;

	let n = int(s, 16);
	if (isnan(n) || n < 1 || n > 0xffffffff)
		return null;

	return n;
}

function format_hex_u32(n) {
	if (type(n) != 'int' || n < 0 || n > 0xffffffff)
		return null;

	return sprintf('0x%x', n);
}

function is_proxy_local(uci_cfg) {
	return to_bool(uci_cfg?.global?.proxy_local, false);
}

function resolve_group_gid(group_name, group_file) {
	let gname = (type(group_name) == 'string' && length(trim(group_name)) > 0)
		? trim(group_name)
		: NIMBUS_GROUP;
	let gpath = group_file || getenv('NIMBUS_GROUP_FILE') || GROUP_FILE;
	let raw = fs.readfile(gpath);
	if (type(raw) != 'string' || length(raw) == 0)
		return null;

	for (let line in split(raw, '\n')) {
		let s = trim(line);
		if (length(s) == 0 || substr(s, 0, 1) == '#')
			continue;
		let parts = split(s, ':');
		if (length(parts) >= 3 && parts[0] == gname) {
			if (!match(parts[2], RE_DIGITS))
				return null;
			let gid = int(parts[2], 10);
			if (!isnan(gid) && gid > 0 && gid <= 4294967294)
				return gid;
			return null;
		}
	}
	return null;
}

function read_pid_gid(pid_path) {
	let raw_pid = fs.readfile(pid_path);
	if (type(raw_pid) != 'string' || !match(trim(raw_pid), RE_DIGITS))
		return null;

	let status = fs.readfile('/proc/' + trim(raw_pid) + '/status');
	if (type(status) != 'string')
		return null;

	for (let line in split(status, '\n')) {
		let m = match(line, RE_PROC_GID);
		if (m) {
			let egid = int(m[2], 10);
			if (!isnan(egid) && egid >= 0)
				return egid;
			return null;
		}
	}
	return null;
}

function normalize_abs_dir(raw_path) {
	if (type(raw_path) != 'string')
		return null;
	let s = trim(raw_path);
	if (length(s) == 0 || substr(s, 0, 1) != '/' || match(s, /[\r\n\t]/))
		return null;

	s = replace(s, /\/+/g, '/');
	if (length(s) > 1)
		s = replace(s, /\/+$/, '');
	if (s == '/' || length(s) == 0)
		return null;

	for (let seg in split(substr(s, 1), '/')) {
		if (length(seg) == 0 || seg == '.' || seg == '..')
			return null;
	}
	return s;
}

function normalize_abs_file(raw_path) {
	return normalize_abs_dir(raw_path);
}

function has_kernel_ipv6(opts) {
	if (type(opts) == 'object' && type(opts.kernel_ipv6) == 'bool')
		return opts.kernel_ipv6;
	if (fs.stat('/proc/net/if_inet6') == null)
		return false;
	let lo_dis = fs.readfile('/proc/sys/net/ipv6/conf/lo/disable_ipv6');
	if (type(lo_dis) == 'string' && trim(lo_dis) == '1')
		return false;
	return true;
}

function resolve_active_core_bin(uci_cfg, opts) {
	let options = opts || {};
	if (type(options.bin_path) == 'string' && length(trim(options.bin_path)) > 0)
		return normalize_abs_file(options.bin_path) || trim(options.bin_path);
	let active = uci_cfg?.core?.active_bin;
	if (type(active) != 'string' || length(trim(active)) == 0)
		return null;
	return normalize_abs_file(active);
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
		return fail(ERR_NOT_FOUND, 'No active sing-box core configured; please select or install one in Core Management');

	let st = fs.stat(bin_path);
	if (!st || st.type != 'file' || !fs.access(bin_path, 'x'))
		return fail(ERR_NOT_FOUND, sprintf('sing-box binary not found or not executable: %s', bin_path));

	let res = run_cmd_capture([ bin_path, 'version' ], 10000);
	if (res.rc != 0)
		return fail(ERR_VALIDATE_FAILED, sprintf('sing-box version failed (rc=%d): %s', res.rc, res.output));

	let m = match(res.output, /sing-box[ \t]+version[ \t]+([^\r\n\t ]+)/);
	if (!m || length(m[1]) == 0)
		return fail(ERR_VALIDATE_FAILED, 'unable to parse sing-box version output');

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

function log_msg(level, msg, log_path) {
	let path = log_path || LOG_FILE;
	let parent = fs.dirname(path);
	if (parent && parent != '.' && parent != '/' && !ensure_dir(parent, 0755))
		return false;

	let tm = localtime();
	let ts = sprintf('%04d-%02d-%02d %02d:%02d:%02d',
		tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec);
	let lvl = level || 'info';
	let line = sprintf('[%s] [nimbus] [%s] %s\n', ts, lvl, '' + msg);

	let lst = fs.lstat(path);
	if (lst && lst.type != 'file')
		return false;

	let fh = fs.open(path, 'a', 0644);
	if (!fh)
		return false;

	let w = fh.write(line);
	let ok = (w != null && w == length(line) && fh.flush() === true);
	if (!fh.close())
		ok = false;
	return ok;
}

let _lazy_mod_cache = {};

function load_module(name) {
	if (type(name) != 'string' || !match(name, /^[a-z0-9_]+$/))
		die(sprintf('invalid module name: %s', '' + name));
	if (!exists(_lazy_mod_cache, name)) {
		try {
			_lazy_mod_cache[name] = loadstring(sprintf("import * as m from '%s'; return m;", name))();
		} catch (e) {
			// Direct execution without -L (or rpcd-mod-ucode) resolves via /usr/share/ucode/nimbus symlink.
			if (index('' + e, 'Unable to resolve path for module') < 0)
				die(e);
			_lazy_mod_cache[name] = loadstring(sprintf("import * as m from 'nimbus.%s'; return m;", name))();
		}
	}
	return _lazy_mod_cache[name];
}

export {
	RUN_DIR,
	STATE_FILE,
	CONFIG_FILE,
	PID_FILE,
	LOCK_FILE,
	CORE_STAMP_FILE,
	RULES_NFT_FILE,
	LIST_SETS_NFT_FILE,
	WAN_SETS_NFT_FILE,
	ROUTE_STATE_FILE,
	SYSCTL_BACKUP_FILE,
	ACCESS_CACHE_FILE,
	DNSMASQ_CAP_FILE,
	CORE_TASK_FILE,
	CORE_INSTALL_LOCK_FILE,
	RUNTIME_CACHE_FILE,
	LOG_FILE,
	COMPOSERS_DIR,
	PROFILES_DIR,
	LOCAL_LISTS_DIR,
	CACHE_LISTS_DIR,
	BIN_DIR,
	DNS_BACKUP_FILE,
	CACHE_DB_NAME,
	PERSIST_CACHE_FILE,
	DNSMASQ_ACL_FILENAME,
	CRONTABS_ROOT,
	CHECK_DIR,
	UPLOAD_PROFILE_PATH,
	UPLOAD_LIST_PATH,
	UPLOAD_BIN_PATH,
	MAX_DIRECT_TEXT_BYTES,
	LOG_HIGH_BYTES,
	LOG_KEEP_BYTES,
	NIMBUS_GROUP,
	LIST_MIN_PREFIX_V4,
	LIST_MIN_PREFIX_V6,
	MAX_ACL_DOMAINS,
	DOM_SET_TIMEOUT_SEC,
	RULE_PRIO_PROXY,
	DEFAULT_REDIRECT_PORT,
	DEFAULT_TPROXY_PORT,
	DEFAULT_DNS_PORT,
	DEFAULT_OUTBOUND_MARK,
	DEFAULT_PROXY_MARK,
	DEFAULT_ROUTE_TABLE,
	TAG_REDIRECT_IN,
	TAG_TPROXY_IN,
	TAG_DNS_IN,
	ERR_INVALID_ARG,
	ERR_NOT_FOUND,
	ERR_CONFLICT,
	ERR_VALIDATE_FAILED,
	ERR_LOCKED,
	ERR_NETWORK,
	ERR_DISK_SPACE,
	ERR_WAIT_UPSTREAM,
	ERR_INTERNAL,
	EXIT_SKIP_RESTART,
	EXIT_LOCKED,
	EXIT_WAIT_UPSTREAM,
	EXIT_PRESERVE_LIVE_FAIL,
	RESERVED_V4,
	SOURCE_RESERVED_V4,
	RESERVED_V6,
	RESERVED_V4_TABLE,
	SOURCE_RESERVED_V4_TABLE,
	RESERVED_V6_TABLE,
	isnan,
	fail,
	deep_clone,
	push_unique,
	to_list,
	to_nonneg_int,
	remove_tree,
	next_tmp_path,
	create_secure_tmp_file,
	ensure_dir,
	write_new_file,
	atomic_write,
	copy_file_atomic,
	read_json,
	write_json_atomic,
	fast_hash_hex,
	acquire_lock,
	release_lock,
	normalize_dir,
	run_path,
	resolve_lock_path,
	uci_get_all,
	to_bool,
	to_uci_bool,
	is_valid_section_id,
	is_http_url,
	parse_int_range,
	make_unique_section_id,
	uci_commit,
	collect_ordered_sections,
	find_section_by_filename,
	split_tokens,
	is_valid_domain_name,
	normalize_domain_token,
	parse_domain_list,
	parse_port_range_token,
	parse_port_list,
	parse_ip_or_cidr_token,
	parse_ip_cidr_list,
	is_valid_mac,
	parse_mac_list,
	run_cmd_capture,
	http_download,
	format_stat_dev,
	get_fs_free,
	sha256_file,
	is_valid_cron_expr,
	is_pid_alive,
	detect_local_proxy_url,
	cron_sync_tag,
	sync_built_cron,
	truncate_log_hysteresis,
	is_valid_profile_filename,
	is_valid_list_filename,
	resolve_active_target,
	resolve_active_core_bin,
	classify_core_release_type,
	probe_core_version,
	hex_u32_parse,
	format_hex_u32,
	is_proxy_local,
	mask_cidr_bytes,
	cidr_bytes_match_prefix,
	build_cidr_table,
	cidr_overlaps_table,
	resolve_group_gid,
	read_pid_gid,
	normalize_abs_dir,
	normalize_abs_file,
	has_kernel_ipv6,
	log_msg,
	load_module
};
