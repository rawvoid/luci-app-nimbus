'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const RUN_DIR = '/var/run/nimbus';
const STATE_FILE = '/var/run/nimbus/state.json';
const CONFIG_FILE = '/var/run/nimbus/config.json';
const CONFIG_TMP_FILE = '/var/run/nimbus/config.json.tmp';
const PID_FILE = '/var/run/nimbus/sing-box.pid';
const LOCK_FILE = '/var/run/nimbus/nimbus.lock';
const CORE_STAMP_FILE = '/var/run/nimbus/core.stamp';
const RULES_NFT_FILE = '/var/run/nimbus/rules.nft';
const LIST_SETS_NFT_FILE = '/var/run/nimbus/list_sets.nft';
const WAN_SETS_NFT_FILE = '/var/run/nimbus/wan_sets.nft';
const ROUTE_STATE_FILE = '/var/run/nimbus/route_state.json';
const CORE_TASK_FILE = '/var/run/nimbus/core_task.json';
const LOG_FILE = '/var/log/nimbus.log';

const ETC_DIR = '/etc/nimbus';
const COMPOSERS_DIR = '/etc/nimbus/composers';
const PROFILES_DIR = '/etc/nimbus/profiles';
const LISTS_DIR = '/etc/nimbus/lists';
const LOCAL_LISTS_DIR = '/etc/nimbus/lists/local';
const CACHE_LISTS_DIR = '/etc/nimbus/lists/cache';
const BIN_DIR = '/etc/nimbus/bin';
const DEFAULT_CORE_PATH = '/etc/nimbus/bin/sing-box';
const DNS_BACKUP_FILE = '/etc/nimbus/dns_backup.json';
const DNSMASQ_ACL_FILENAME = '99-nimbus-acl.conf';
const CRONTABS_ROOT = '/etc/crontabs/root';

const CHECK_DIR = '/tmp/nimbus-check-dir';
const UPLOAD_PROFILE_PATH = '/tmp/nimbus-upload.json';
const UPLOAD_LIST_PATH = '/tmp/nimbus-upload.txt';
const UPLOAD_BIN_PATH = '/tmp/nimbus-upload.bin';

const MAX_DIRECT_TEXT_BYTES = 262144;
const LOG_HIGH_BYTES = 524288;
const LOG_KEEP_BYTES = 262144;

const TABLE_NAME = 'inet nimbus';
const NIMBUS_GROUP = 'nimbus';
const GROUP_FILE = '/etc/group';
const LIST_MIN_PREFIX_V4 = 8;
const LIST_MIN_PREFIX_V6 = 16;
const MAX_ACL_DOMAINS = 50000;
const DOM_SET_TIMEOUT_SEC = 7200;
const CT_BYPASS_BIT = 0x10;
const CT_PROXY_BIT = 0x20;
const CT_BLOCK_BITS = 0x30;
const CT_MARK_MASK = 0x30;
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
const ERR_INTERNAL = 'E_INTERNAL';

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

function atomic_write(path, content, mode) {
	if (type(path) != 'string' || length(path) == 0 || type(content) != 'string')
		return false;

	let file_mode = (mode != null) ? mode : 0644;
	let parent = fs.dirname(path);
	if (parent && parent != '.' && parent != '/' && !ensure_dir(parent, 0755))
		return false;

	let tmp_path = next_tmp_path(path);
	let fh = fs.open(tmp_path, 'wx', 0600);
	if (!fh)
		return false;

	let written = fh.write(content);
	if (written == null || written != length(content)) {
		fh.close();
		fs.unlink(tmp_path);
		return false;
	}

	if (fh.flush() === false) {
		fh.close();
		fs.unlink(tmp_path);
		return false;
	}

	if (!fh.close()) {
		fs.unlink(tmp_path);
		return false;
	}

	if (!fs.chmod(tmp_path, file_mode)) {
		fs.unlink(tmp_path);
		return false;
	}

	if (!fs.rename(tmp_path, path)) {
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

	let fh = fs.open(lpath, 'a+', 0600);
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

function resolve_lock_path(opts) {
	let options = opts || {};
	return options.lock_file ||
		(options.state_file ? fs.dirname(options.state_file) + '/nimbus.lock' : LOCK_FILE);
}

function merge_meta_updates(existing_meta, updates) {
	let merged = (type(existing_meta) == 'object') ? { ...existing_meta } : {};
	for (let id, upd in (updates || {})) {
		if (upd._merge) {
			let prev = (type(merged[id]) == 'object') ? merged[id] : {};
			merged[id] = {
				...prev,
				status: upd.status,
				error: upd.error,
				updated_at: upd.updated_at
			};
		} else {
			merged[id] = upd;
		}
	}
	return merged;
}

function strip_secrets_recursive(val) {
	if (type(val) == 'array') {
		let arr = [];
		for (let item in val)
			push(arr, strip_secrets_recursive(item));
		return arr;
	}

	if (type(val) == 'object') {
		let copy = {};
		for (let k, v in val) {
			if (k == 'secret' || k == 'singbox_api_secret' || k == 'clash_api_secret')
				continue;
			copy[k] = strip_secrets_recursive(v);
		}
		return copy;
	}

	return val;
}

function read_state(state_path) {
	return read_json(state_path || STATE_FILE);
}

function write_state(state_obj, state_path) {
	if (type(state_obj) != 'object')
		return false;

	return write_json_atomic(state_path || STATE_FILE, strip_secrets_recursive(state_obj), 0600);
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

function collect_ordered_sections(uci_cfg, sec_type) {
	let items = [];
	if (type(uci_cfg) != 'object')
		return [];

	for (let k, sec in uci_cfg) {
		if (type(sec) != 'object' || sec['.type'] != sec_type)
			continue;
		push(items, {
			seq: length(items),
			id: sec['.name'] || k,
			section: sec
		});
	}

	sort(items, (a, b) => {
		let ai = (type(a.section['.index']) == 'int') ? a.section['.index'] : null;
		let bi = (type(b.section['.index']) == 'int') ? b.section['.index'] : null;
		if (ai != null && bi != null)
			return (ai != bi) ? (ai - bi) : (a.seq - b.seq);
		if (ai != null)
			return -1;
		if (bi != null)
			return 1;
		return a.seq - b.seq;
	});

	return items;
}

function split_tokens(val) {
	let out = [];
	if (type(val) == 'array') {
		for (let item in val) {
			if (item == null)
				continue;
			for (let part in split(trim('' + item), /[ \t\r\n,;]+/)) {
				if (length(part) > 0)
					push(out, part);
			}
		}
		return out;
	}
	if (type(val) == 'string' && length(trim(val)) > 0) {
		for (let part in split(trim(val), /[ \t\r\n,;]+/)) {
			if (length(part) > 0)
				push(out, part);
		}
	}
	return out;
}

function is_valid_domain_name(s) {
	if (type(s) != 'string' || length(s) == 0 || length(s) > 253)
		return false;

	if (index(s, '.') < 0)
		return false;

	let labels = split(lc(s), '.');
	if (length(labels) < 2)
		return false;

	for (let lbl in labels) {
		if (length(lbl) < 1 || length(lbl) > 63)
			return false;
		if (!match(lbl, /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/))
			return false;
	}

	let tld = labels[length(labels) - 1];
	return (match(tld, /^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/) != null);
}

function normalize_domain_token(raw) {
	if (type(raw) != 'string')
		return null;
	let s = lc(trim(raw));
	s = replace(s, /^(domain:|full:|\*\.|\.)/, '');
	s = replace(s, /\.$/, '');
	if (!is_valid_domain_name(s))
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
	let mr = match(s, /^([0-9]{1,5})-([0-9]{1,5})$/);
	if (mr) {
		let p1 = int(mr[1], 10);
		let p2 = int(mr[2], 10);
		if (isnan(p1) || isnan(p2) || p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2)
			return null;
		return (p1 == p2) ? ('' + p1) : sprintf('%d-%d', p1, p2);
	}

	if (match(s, /^[0-9]{1,5}$/)) {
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
		if (!match(parts[1], /^[0-9]+$/))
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
	return (type(mac) == 'string' && match(trim(mac), /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/) != null);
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

function create_secure_tmp_file(prefix) {
	let tmp_dir = getenv('TMPDIR') || '/tmp';
	ensure_dir(tmp_dir, 0755);
	let path = next_tmp_path(sprintf('%s/%s', tmp_dir, prefix));
	let fh = fs.open(path, 'wx', 0600);
	if (!fh)
		return null;
	return { path: path, fh: fh };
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

	let tmp_out = create_secure_tmp_file('nimbus-sha256-out');
	if (!tmp_out)
		return null;
	tmp_out.fh.close();

	let rc = system(['/bin/sh', '-c', 'exec "$1" -- "$2" > "$3"', 'sh', sha_bin, path, tmp_out.path]);
	let out = fs.readfile(tmp_out.path);
	fs.unlink(tmp_out.path);

	if (rc != 0 || type(out) != 'string')
		return null;

	let m = match(out, /^([0-9a-fA-F]{64})\s/);
	return m ? lc(m[1]) : null;
}

const SHA256_K = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr32(x, n) {
	let u = x & 0xffffffff;
	return ((u >> n) | ((u << (32 - n)) & 0xffffffff)) & 0xffffffff;
}

function sha256_pure(str) {
	let len = length(str);
	let bytes = [];
	for (let i = 0; i < len; i++)
		push(bytes, ord(str, i) & 0xff);
	push(bytes, 0x80);
	while ((length(bytes) % 64) != 56)
		push(bytes, 0);

	let bit_len = len * 8;
	for (let shift = 56; shift >= 0; shift -= 8)
		push(bytes, (bit_len >> shift) & 0xff);

	let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
	let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
	let w = [];

	for (let off = 0; off < length(bytes); off += 64) {
		for (let i = 0; i < 16; i++) {
			let j = off + (i * 4);
			w[i] = (((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) & 0xffffffff);
		}
		for (let i = 16; i < 64; i++) {
			let u15 = w[i - 15] & 0xffffffff;
			let u2 = w[i - 2] & 0xffffffff;
			let s0 = rotr32(u15, 7) ^ rotr32(u15, 18) ^ (u15 >> 3);
			let s1 = rotr32(u2, 17) ^ rotr32(u2, 19) ^ (u2 >> 10);
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
		}

		let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
		for (let i = 0; i < 64; i++) {
			let S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
			let ch = (e & f) ^ (((~e) & 0xffffffff) & g);
			let temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) & 0xffffffff;
			let S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
			let maj = (a & b) ^ (a & c) ^ (b & c);
			let temp2 = (S0 + maj) & 0xffffffff;

			h = g;
			g = f;
			f = e;
			e = (d + temp1) & 0xffffffff;
			d = c;
			c = b;
			b = a;
			a = (temp1 + temp2) & 0xffffffff;
		}

		h0 = (h0 + a) & 0xffffffff;
		h1 = (h1 + b) & 0xffffffff;
		h2 = (h2 + c) & 0xffffffff;
		h3 = (h3 + d) & 0xffffffff;
		h4 = (h4 + e) & 0xffffffff;
		h5 = (h5 + f) & 0xffffffff;
		h6 = (h6 + g) & 0xffffffff;
		h7 = (h7 + h) & 0xffffffff;
	}

	return sprintf('%08x%08x%08x%08x%08x%08x%08x%08x', h0, h1, h2, h3, h4, h5, h6, h7);
}

function sha256_str(str) {
	if (type(str) != 'string')
		return null;

	// In-memory FIPS 180-4 SHA-256 for config/RPC strings (zero system() subprocesses)
	if (length(str) <= 262144)
		return sha256_pure(str);

	let tmp_in = create_secure_tmp_file('nimbus-sha256-in');
	if (!tmp_in)
		return sha256_pure(str);

	let w = tmp_in.fh.write(str);
	if (w == null || w != length(str) || tmp_in.fh.flush() === false || tmp_in.fh.close() === false) {
		tmp_in.fh.close();
		fs.unlink(tmp_in.path);
		return sha256_pure(str);
	}

	let digest = sha256_file(tmp_in.path);
	fs.unlink(tmp_in.path);
	return digest || sha256_pure(str);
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
	let fields = split(s, /[ \t]+/);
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
				if (!match(step_str, /^[1-9][0-9]*$/))
					return false;
				let step_val = int(step_str, 10);
				if (isnan(step_val) || step_val < 1 || step_val > max_span)
					return false;
			}

			if (base == '*') {
				continue;
			} else if (index(base, '-') >= 0) {
				let rparts = split(base, '-');
				if (length(rparts) != 2 || !match(rparts[0], /^[0-9]+$/) || !match(rparts[1], /^[0-9]+$/))
					return false;
				let a = int(rparts[0], 10);
				let b = int(rparts[1], 10);
				if (isnan(a) || isnan(b) || a < lo || b > hi || a > b)
					return false;
			} else {
				if (has_step || !match(base, /^[0-9]+$/))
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
	if (!match(pstr, /^[0-9]+$/))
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
		let st = read_state(options.state_file || STATE_FILE);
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

function cron_sync_tag(tag, line_or_null, crontab_path) {
	if (type(tag) != 'string' || length(trim(tag)) == 0 || index(tag, '\n') >= 0 || index(tag, '\r') >= 0)
		return { ok: false, changed: false, error: 'invalid cron tag' };

	let clean_tag = replace(trim(tag), /^#+\s*/, '');
	if (length(clean_tag) == 0)
		return { ok: false, changed: false, error: 'empty cron tag' };

	let marker = '# ' + clean_tag;
	let escaped_marker = replace(marker, /([][().*+?^${}|\\])/g, '\\$1');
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

	let changed = true;
	if (changed === true && cpath == CRONTABS_ROOT && fs.access('/etc/init.d/cron', 'x'))
		system([ '/etc/init.d/cron', 'reload' ], 5000);

	return { ok: true, changed: changed };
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
	if (written == null || written != length(tail)) {
		let err = fs.error() || 'write tail failed';
		fh.close();
		return { ok: false, truncated: false, error: err };
	}

	fh.flush();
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
	if (!match(name, /^[A-Za-z0-9._-]+\.json$/))
		return false;
	if (index(name, '..') >= 0 || name == '.json')
		return false;
	return true;
}

function is_valid_list_filename(name) {
	if (type(name) != 'string')
		return false;
	if (!match(name, /^[A-Za-z0-9._-]+\.txt$/))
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
	if (!match(s, /^(0[xX])?[0-9a-fA-F]+$/))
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
	let g = uci_cfg?.global || {};
	let raw = g.proxy_local ?? '0';
	return (raw == '1' || raw === 1 || raw === true);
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
			if (!match(parts[2], /^[0-9]+$/))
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
	if (type(raw_pid) != 'string' || !match(trim(raw_pid), /^[0-9]+$/))
		return null;

	let status = fs.readfile('/proc/' + trim(raw_pid) + '/status');
	if (type(status) != 'string')
		return null;

	for (let line in split(status, '\n')) {
		let m = match(line, /^Gid:[ \t]+([0-9]+)[ \t]+([0-9]+)/);
		if (m) {
			let egid = int(m[2], 10);
			if (!isnan(egid) && egid >= 0)
				return egid;
			return null;
		}
	}
	return null;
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
	fh.flush();
	fh.close();
	return (w != null && w == length(line));
}

export {
	RUN_DIR,
	STATE_FILE,
	CONFIG_FILE,
	CONFIG_TMP_FILE,
	PID_FILE,
	LOCK_FILE,
	CORE_STAMP_FILE,
	RULES_NFT_FILE,
	LIST_SETS_NFT_FILE,
	WAN_SETS_NFT_FILE,
	ROUTE_STATE_FILE,
	CORE_TASK_FILE,
	LOG_FILE,
	ETC_DIR,
	COMPOSERS_DIR,
	PROFILES_DIR,
	LISTS_DIR,
	LOCAL_LISTS_DIR,
	CACHE_LISTS_DIR,
	BIN_DIR,
	DEFAULT_CORE_PATH,
	DNS_BACKUP_FILE,
	DNSMASQ_ACL_FILENAME,
	CRONTABS_ROOT,
	CHECK_DIR,
	UPLOAD_PROFILE_PATH,
	UPLOAD_LIST_PATH,
	UPLOAD_BIN_PATH,
	MAX_DIRECT_TEXT_BYTES,
	LOG_HIGH_BYTES,
	LOG_KEEP_BYTES,
	TABLE_NAME,
	NIMBUS_GROUP,
	GROUP_FILE,
	LIST_MIN_PREFIX_V4,
	LIST_MIN_PREFIX_V6,
	MAX_ACL_DOMAINS,
	DOM_SET_TIMEOUT_SEC,
	CT_BYPASS_BIT,
	CT_PROXY_BIT,
	CT_BLOCK_BITS,
	CT_MARK_MASK,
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
	ERR_INTERNAL,
	RESERVED_V4,
	RESERVED_V6,
	isnan,
	next_tmp_path,
	ensure_dir,
	atomic_write,
	read_json,
	write_json_atomic,
	acquire_lock,
	release_lock,
	resolve_lock_path,
	merge_meta_updates,
	read_state,
	write_state,
	uci_get_all,
	collect_ordered_sections,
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
	sha256_file,
	sha256_str,
	is_valid_cron_expr,
	is_pid_alive,
	detect_local_proxy_url,
	cron_sync_tag,
	truncate_log_hysteresis,
	is_valid_profile_filename,
	is_valid_list_filename,
	resolve_active_target,
	hex_u32_parse,
	format_hex_u32,
	is_proxy_local,
	mask_cidr_bytes,
	cidr_bytes_match_prefix,
	resolve_group_gid,
	read_pid_gid,
	log_msg
};
