#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as cm from 'core_manager';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/common_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'ensure_dir creates work_dir');

// 1. Constants check
check(common.RUN_DIR == '/var/run/nimbus', 'RUN_DIR constant');
check(common.STATE_FILE == '/var/run/nimbus/state.json', 'STATE_FILE constant');
check(common.CONFIG_FILE == '/var/run/nimbus/config.json', 'CONFIG_FILE constant');
check(common.PID_FILE == '/var/run/nimbus/sing-box.pid', 'PID_FILE constant');
check(common.LOCK_FILE == '/var/run/nimbus/nimbus.lock', 'LOCK_FILE constant');
check(common.LOG_FILE == '/var/log/nimbus.log', 'LOG_FILE constant');
check(common.COMPOSERS_DIR == '/etc/nimbus/composers', 'COMPOSERS_DIR constant');
check(common.PROFILES_DIR == '/etc/nimbus/profiles', 'PROFILES_DIR constant');
check(common.LOCAL_LISTS_DIR == '/etc/nimbus/lists/local', 'LOCAL_LISTS_DIR constant');
check(common.CACHE_LISTS_DIR == '/etc/nimbus/lists/cache', 'CACHE_LISTS_DIR constant');
check(common.DNS_BACKUP_FILE == '/etc/nimbus/dns_backup.json', 'DNS_BACKUP_FILE constant');
check(common.CRONTABS_ROOT == '/etc/crontabs/root', 'CRONTABS_ROOT constant');
check(common.LIST_SETS_NFT_FILE == '/var/run/nimbus/list_sets.nft', 'LIST_SETS_NFT_FILE constant');
check(common.SYSCTL_BACKUP_FILE == '/var/run/nimbus/sysctl_backup.json', 'SYSCTL_BACKUP_FILE constant');
check(common.ACCESS_CACHE_FILE == '/var/run/nimbus/access_cache.json', 'ACCESS_CACHE_FILE constant');
check(common.RUNTIME_CACHE_FILE == '/var/run/nimbus/cache.db', 'RUNTIME_CACHE_FILE constant');
check(common.normalize_dir('/tmp/a///') == '/tmp/a', 'normalize_dir strips trailing slashes');
check(common.normalize_dir('///') == '/', 'normalize_dir preserves root slash');
check(common.normalize_dir('   ') == null && common.normalize_dir(null) == null, 'normalize_dir returns null on empty/non-string');
check(common.run_path('/tmp/r/', common.PID_FILE) == '/tmp/r/sing-box.pid', 'run_path strips trailing slash');
check(common.run_path('/', common.LOCK_FILE) == '/nimbus.lock', 'run_path handles root dir');
check(common.run_path('///', common.LOCK_FILE) == '/nimbus.lock', 'run_path handles repeated slashes as root dir');
check(common.run_path('', common.STATE_FILE) == common.STATE_FILE, 'run_path falls back to default file');
check(common.run_path(null, common.STATE_FILE) == common.STATE_FILE, 'run_path handles null dir');
check(common.resolve_lock_path({ state_file: '/tmp/custom/state.json' }) == '/tmp/custom/nimbus.lock', 'resolve_lock_path uses run_path');
check(common.DNSMASQ_ACL_FILENAME == '99-nimbus-acl.conf', 'DNSMASQ_ACL_FILENAME constant');
check(common.DOM_SET_TIMEOUT_SEC == 7200, 'DOM_SET_TIMEOUT_SEC constant');
check(common.RULE_PRIO_PROXY == 1000, 'RULE_PRIO_PROXY constant');
check(index(common.RESERVED_V4, '198.18.0.0/15') < 0, 'RESERVED_V4 excludes fakeip range');
check(index(common.SOURCE_RESERVED_V4, '198.18.0.0/15') >= 0, 'SOURCE_RESERVED_V4 includes fakeip range');
check(index(common.RESERVED_V6, 'fc00::/7') >= 0, 'RESERVED_V6 includes fc00::/7');

// 2. ensure_dir recursive + idempotent
let nested = work_dir + '/a/b/c';
check(common.ensure_dir(nested, 0755), 'ensure_dir recursive');
check(common.ensure_dir(nested, 0755), 'ensure_dir idempotent');
check(fs.stat(nested)?.type == 'directory', 'ensure_dir created directory');

// 3. atomic_write (0600 + no leftover tmp files)
let atomic_path = work_dir + '/sub/secret.txt';
check(common.atomic_write(atomic_path, 'hello nimbus\n', 0600), 'atomic_write succeeds');
check(fs.readfile(atomic_path) == 'hello nimbus\n', 'atomic_write content matches');
let st_atomic = fs.stat(atomic_path);
check(st_atomic != null && (st_atomic.mode & 0777) == 0600, 'atomic_write sets 0600 permissions');
let sub_entries = fs.lsdir(work_dir + '/sub');
check(length(sub_entries) == 1 && sub_entries[0] == 'secret.txt', 'atomic_write leaves no temp files');

// 4. read_json / write_json_atomic
let json_path = work_dir + '/data.json';
check(common.write_json_atomic(json_path, { k: 'v', n: 42 }, 0644), 'write_json_atomic succeeds');
let st_json = fs.stat(json_path);
check(st_json != null && (st_json.mode & 0777) == 0644, 'write_json_atomic sets 0644 permissions');
let parsed = common.read_json(json_path);
check(parsed?.k == 'v' && parsed?.n == 42, 'read_json roundtrip');
check(common.read_json(work_dir + '/missing.json') == null, 'read_json missing returns null');
check(common.atomic_write(work_dir + '/bad.json', '{not json', 0600), 'write bad json');
check(common.read_json(work_dir + '/bad.json') == null, 'read_json invalid returns null');

// 6. Non-blocking acquire_lock(0) + bounded timeout
let lock_path = work_dir + '/test.lock';
let lh1 = common.acquire_lock(0, lock_path);
check(lh1 != null, 'acquire_lock(0) acquires uncontended lock');
let lh2 = common.acquire_lock(0, lock_path);
check(lh2 == null, 'acquire_lock(0) immediately returns null on contention');
let t0 = clock(true);
let lh3 = common.acquire_lock(80, lock_path);
let t1 = clock(true);
let dt_ms = ((t1[0] - t0[0]) * 1000) + int((t1[1] - t0[1]) / 1000000);
check(lh3 == null && dt_ms >= 60, 'acquire_lock(80) times out after ~80ms on contention');
common.release_lock(lh1);
let lh4 = common.acquire_lock(0, lock_path);
check(lh4 != null, 'acquire_lock(0) succeeds after release_lock');
common.release_lock(lh4);

// 7. uci_get_all with isolated confdir
let uci_conf = work_dir + '/uci_conf';
let uci_save = work_dir + '/uci_save';
common.ensure_dir(uci_conf, 0755);
common.ensure_dir(uci_save, 0755);
let repo_root = getenv('NIMBUS_REPO_ROOT') || '';
let sample_uci = fs.readfile(repo_root + '/nimbus/files/etc/config/nimbus');
check(type(sample_uci) == 'string' && length(sample_uci) > 0, 'repo default uci config readable');
common.atomic_write(uci_conf + '/nimbus', sample_uci, 0644);
let all_uci = common.uci_get_all('nimbus', uci_conf, uci_save);
check(!exists(all_uci?.global || {}, 'config_mode'), 'default UCI omits legacy global.config_mode');
check(!exists(all_uci?.global || {}, 'ipv4_enable') && !exists(all_uci?.global || {}, 'ipv6_enable'),
	'default UCI omits removed ipv4_enable and ipv6_enable options');
check(!exists(all_uci || {}, 'whitelist'), 'default UCI omits legacy whitelist section');
check(all_uci?.global?.proxy_mode == 'tproxy_redirect', 'uci_get_all reads global.proxy_mode');
check(all_uci?.global?.fail_open == '0', 'uci_get_all reads global.fail_open');
check(all_uci?.proxy?.outbound_mark == '0xff', 'uci_get_all reads proxy.outbound_mark');
check(all_uci?.proxy?.route_table == '100', 'uci_get_all reads proxy.route_table');
check(!exists(all_uci?.proxy || {}, 'sniff') && !exists(all_uci?.proxy || {}, 'block_quic'),
	'default UCI omits removed proxy.sniff and proxy.block_quic options');
check(all_uci?.access?.enabled == '1' && all_uci?.access?.default_policy == 'proxy' &&
	all_uci?.access?.lan_device_mode == 'default_proxy', 'uci_get_all reads access global defaults');
check(all_uci?.custom_direct?.filename == 'custom_direct.txt' &&
	all_uci?.custom_direct?.format == 'ip', 'uci_get_all reads custom_direct with format=ip');
check(all_uci?.rule_custom_direct?.match_type == 'list' &&
	all_uci?.rule_custom_direct?.list_id == 'custom_direct' &&
	all_uci?.rule_custom_direct?.policy == 'bypass', 'uci_get_all reads default access_rule sections');

// 8. hex_u32_parse & format_hex_u32
check(common.hex_u32_parse('0xff') == 255, 'hex_u32_parse 0xff');
check(common.hex_u32_parse('0x1') == 1, 'hex_u32_parse 0x1');
check(common.hex_u32_parse('ff') == 255, 'hex_u32_parse ff');
check(common.hex_u32_parse('0X10') == 16, 'hex_u32_parse 0X10');
check(common.hex_u32_parse('0xffffffff') == 0xffffffff, 'hex_u32_parse max u32');
check(common.hex_u32_parse('0x0') == null, 'hex_u32_parse rejects 0x0');
check(common.hex_u32_parse('0') == null, 'hex_u32_parse rejects 0');
check(common.hex_u32_parse('-1') == null, 'hex_u32_parse rejects -1');
check(common.hex_u32_parse('0x100000000') == null, 'hex_u32_parse rejects overflow');
check(common.hex_u32_parse('0x1g') == null, 'hex_u32_parse rejects trailing invalid char');
check(common.hex_u32_parse('xyz') == null, 'hex_u32_parse rejects non-hex');
check(common.hex_u32_parse('') == null, 'hex_u32_parse rejects empty');
check(common.hex_u32_parse(null) == null, 'hex_u32_parse rejects null');
check(common.format_hex_u32(255) == '0xff', 'format_hex_u32 255');
check(common.format_hex_u32(1) == '0x1', 'format_hex_u32 1');
check(common.format_hex_u32(-1) == null, 'format_hex_u32 rejects negative');

// 9. Filename validation
check(common.is_valid_profile_filename('main_sub.json'), 'valid profile filename');
check(common.is_valid_profile_filename('cfg-1.2.json'), 'valid profile filename with dash/dot');
check(!common.is_valid_profile_filename('../etc/shadow'), 'rejects path traversal in profile');
check(!common.is_valid_profile_filename('../bad.json'), 'rejects ../ in profile');
check(!common.is_valid_profile_filename('a/b.json'), 'rejects slash in profile');
check(!common.is_valid_profile_filename('a..b.json'), 'rejects .. in profile');
check(!common.is_valid_profile_filename('.json'), 'rejects bare .json');
check(!common.is_valid_profile_filename('test.sh'), 'rejects non-json profile');
check(!common.is_valid_profile_filename('bad name.json'), 'rejects space in profile');
check(!common.is_valid_profile_filename(null), 'rejects null profile');

check(common.is_valid_list_filename('custom_direct.txt'), 'valid list filename');
check(common.is_valid_list_filename('list-v4.1.txt'), 'valid list filename with dash/dot');
check(!common.is_valid_list_filename('../bad.txt'), 'rejects ../ in list');
check(!common.is_valid_list_filename('dir/list.txt'), 'rejects slash in list');
check(!common.is_valid_list_filename('list.json'), 'rejects non-txt list');
check(!common.is_valid_list_filename('.txt'), 'rejects bare .txt');

// 9b. Active configuration target resolution (composer & standalone profile)
let rt_empty = common.resolve_active_target({ global: { active_profile: '' } });
check(rt_empty.ok === false && rt_empty.code == common.ERR_NOT_FOUND, 'resolve_active_target rejects empty active_profile');

let rt_missing = common.resolve_active_target({ global: { active_profile: 'no_such' } });
check(rt_missing.ok === false && rt_missing.code == common.ERR_NOT_FOUND, 'resolve_active_target rejects missing section');

let rt_comp = common.resolve_active_target({
	global: { active_profile: 'home_router' },
	home_router: { '.type': 'composer', name: 'Home Router', filename: 'home_router.json' }
}, { composers_dir: '/tmp/composers' });
check(rt_comp.ok === true && rt_comp.kind == 'composer' && rt_comp.id == 'home_router' &&
	rt_comp.name == 'Home Router' && rt_comp.path == '/tmp/composers/home_router.json',
	'resolve_active_target resolves composer section cleanly');

let rt_comp_bad = common.resolve_active_target({
	global: { active_profile: 'bad_comp' },
	bad_comp: { '.type': 'composer', name: 'Bad', filename: '../escape.json' }
});
check(rt_comp_bad.ok === false && rt_comp_bad.code == common.ERR_INVALID_ARG,
	'resolve_active_target rejects path traversal in composer filename');

let rt_prof_ok = common.resolve_active_target({
	global: { active_profile: 'standalone_sub' },
	standalone_sub: { '.type': 'profile', name: 'Standalone Sub', filename: 'sub.json', as_config: '1' }
}, { profiles_dir: '/tmp/profiles' });
check(rt_prof_ok.ok === true && rt_prof_ok.kind == 'profile' && rt_prof_ok.id == 'standalone_sub' &&
	rt_prof_ok.name == 'Standalone Sub' && rt_prof_ok.path == '/tmp/profiles/sub.json',
	'resolve_active_target resolves profile with as_config=1');

let rt_prof_denied = common.resolve_active_target({
	global: { active_profile: 'nodes_only' },
	nodes_only: { '.type': 'profile', name: 'Nodes Only', filename: 'nodes.json', as_config: '0' }
});
check(rt_prof_denied.ok === false && rt_prof_denied.code == common.ERR_VALIDATE_FAILED,
	'resolve_active_target rejects profile with as_config=0');

let rt_wrong_type = common.resolve_active_target({
	global: { active_profile: 'proxy' },
	proxy: { '.type': 'proxy', redirect_port: '7891' }
});
check(rt_wrong_type.ok === false && rt_wrong_type.code == common.ERR_NOT_FOUND,
	'resolve_active_target rejects unsupported section type');

// 10. sha256_file & run_cmd_capture
check(!exists(common, 'sha256_str'), 'pure-ucode sha256_str is removed from common exports');
let empty_file = work_dir + '/empty.txt';
check(common.atomic_write(empty_file, '', 0644), 'write empty file');
check(common.sha256_file(empty_file) == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'sha256_file empty file');
let special_file = work_dir + "/my file 'quoted' $(id).txt";
check(common.atomic_write(special_file, 'abc', 0644), 'write special filename');
check(common.sha256_file(special_file) == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256_file handles special chars safely');
let orig_cwd = fs.getcwd();
check(fs.chdir(work_dir), 'chdir to work_dir for leading-dash filename test');
let dash_wrote = common.atomic_write('-dash-file.txt', 'abc', 0644);
let dash_digest = dash_wrote ? common.sha256_file('-dash-file.txt') : null;
if (orig_cwd)
	fs.chdir(orig_cwd);
check(dash_wrote && dash_digest == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'sha256_file handles leading-dash filename safely');
check(common.sha256_file(work_dir + '/nonexistent') == null, 'sha256_file missing returns null');

let cap_mock = common.run_cmd_capture([ 'nft', '-f', '/tmp/x' ], 1000, (argv) => ({ rc: 42, output: join(':', argv) }));
check(cap_mock.rc == 42 && cap_mock.output == 'nft:-f:/tmp/x', 'run_cmd_capture delegates to custom runner_fn');
let cap_ok = common.run_cmd_capture([ '/bin/sh', '-c', 'printf "out-%s\n" "$1"; printf "err\n" >&2', 'sh', 'arg1' ], 5000, null);
check(cap_ok.rc == 0 && cap_ok.output == 'out-arg1\nerr', 'run_cmd_capture captures stdout and stderr safely');
let cap_fail = common.run_cmd_capture([ '/bin/sh', '-c', 'echo boom >&2; exit 7' ], 5000, null);
check(cap_fail.rc != 0 && cap_fail.output == 'boom', 'run_cmd_capture returns non-zero rc and trimmed error output');

// 11. cron_sync_tag
let crontab = work_dir + '/crontab';
check(common.cron_sync_tag('nimbus-list-sync', null, crontab).changed === false, 'cron_sync_tag noop on missing file');
check(fs.stat(crontab) == null, 'cron_sync_tag does not create file when removing');

check(common.atomic_write(crontab, '0 3 * * * /sbin/other\n0 * * * * /usr/bin/sub # nimbus-profile\n', 0600), 'seed crontab');
let c1 = common.cron_sync_tag('nimbus-list-sync', '30 4 * * * /usr/bin/lsync', crontab);
check(c1.ok === true && c1.changed === true, 'cron_sync_tag adds list-sync line');
let c2 = common.cron_sync_tag('nimbus-list-sync', '30 4 * * * /usr/bin/lsync # nimbus-list-sync', crontab);
check(c2.ok === true && c2.changed === false, 'cron_sync_tag is idempotent');
let cron_txt = fs.readfile(crontab);
check(index(cron_txt, '0 3 * * * /sbin/other') >= 0, 'cron_sync_tag preserves unrelated lines');
check(index(cron_txt, '# nimbus-profile') >= 0, 'cron_sync_tag preserves other nimbus tags');
check(index(cron_txt, '30 4 * * * /usr/bin/lsync # nimbus-list-sync') >= 0, 'cron_sync_tag wrote tagged line');

let c3 = common.cron_sync_tag('nimbus-list-sync', '15 5 * * * /usr/bin/lsync2', crontab);
check(c3.ok === true && c3.changed === true, 'cron_sync_tag updates changed schedule');
let cron_txt2 = fs.readfile(crontab);
check(index(cron_txt2, '15 5 * * * /usr/bin/lsync2 # nimbus-list-sync') >= 0, 'cron_sync_tag updated line present');
check(index(cron_txt2, '30 4 * * * /usr/bin/lsync') < 0, 'cron_sync_tag removed old line');

let c4 = common.cron_sync_tag('nimbus-list-sync', null, crontab);
check(c4.ok === true && c4.changed === true, 'cron_sync_tag removes tagged line');
let cron_txt3 = fs.readfile(crontab);
check(index(cron_txt3, 'nimbus-list-sync') < 0 && index(cron_txt3, 'nimbus-profile') >= 0, 'cron_sync_tag removal keeps other lines');
check((fs.stat(crontab).mode & 0777) == 0600, 'cron_sync_tag keeps 0600 mode');
let c5 = common.cron_sync_tag('nimbus-list-sync', '20 4 * * * /usr/bin/lsync3', crontab, { skip_reload: true });
check(c5.ok === true && c5.changed === true &&
	index(fs.readfile(crontab) || '', '20 4 * * * /usr/bin/lsync3 # nimbus-list-sync') >= 0,
	'cron_sync_tag supports opts.skip_reload when updating crontab');
let common_src = fs.readfile((getenv('NIMBUS_REPO_ROOT') || '/work') + '/nimbus/files/usr/share/nimbus/common.uc') || '';
check(index(common_src, "system([ '/etc/init.d/cron', 'reload' ], 5000)") >= 0 &&
	index(common_src, 'opts?.skip_reload !== true') >= 0,
	'cron_sync_tag reloads /etc/init.d/cron when CRONTABS_ROOT changes unless skip_reload is true');

// 12. truncate_log_hysteresis (>512KB -> <=256KB newline-aligned, same inode)
let log_path = work_dir + '/nimbus.log';
let fh_log = fs.open(log_path, 'w', 0644);
check(fh_log != null, 'create test log file');
let line_idx = 0;
let written_total = 0;
while (written_total <= common.LOG_HIGH_BYTES + 65536) {
	let row = sprintf('line-%06d 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n', line_idx);
	fh_log.write(row);
	written_total += length(row);
	line_idx++;
}
fh_log.close();

let st_before = fs.stat(log_path);
check(st_before.size > common.LOG_HIGH_BYTES, 'test log exceeds 512KB high watermark');
let trunc_res = common.truncate_log_hysteresis(log_path);
check(trunc_res.ok === true && trunc_res.truncated === true, 'truncate_log_hysteresis truncated large log');
let st_after = fs.stat(log_path);
check(st_after.size <= common.LOG_KEEP_BYTES, 'truncated log is <= 256KB');
check(st_after.size > common.LOG_KEEP_BYTES - 256, 'truncated log preserved ~256KB tail');
check(st_after.inode == st_before.inode, 'truncate_log_hysteresis preserved inode in-place');

let log_content = fs.readfile(log_path);
let first_line_end = index(log_content, '\n');
let first_line = substr(log_content, 0, first_line_end);
check(match(first_line, /^line-[0-9]{6} 0123456789/) != null, 'truncated log starts at clean newline boundary');
let last_expected = sprintf('line-%06d ', line_idx - 1);
check(index(log_content, last_expected) >= 0, 'truncated log kept newest lines at tail');

let trunc_noop = common.truncate_log_hysteresis(log_path);
check(trunc_noop.ok === true && trunc_noop.truncated === false, 'truncate_log_hysteresis skips below high watermark');

let hugeline_path = work_dir + '/hugeline.log';
let huge_line = '';
for (let i = 0; i < 149; i++)
	huge_line += 'x';
huge_line += '\n';
check(common.atomic_write(hugeline_path, huge_line, 0644), 'create huge single-line log');
let huge_res = common.truncate_log_hysteresis(hugeline_path, 100, 50);
check(huge_res.ok === true && huge_res.truncated === true && huge_res.new_size == 50, 'truncate_log_hysteresis preserves trailing huge line instead of truncating to 0');
check(fs.readfile(hugeline_path) == substr(huge_line, 100), 'truncate_log_hysteresis keeps exact 50-byte tail on single huge line');

let sym_target = work_dir + '/symlink_target.txt';
let sym_log = work_dir + '/symlink.log';
check(common.atomic_write(sym_target, huge_line, 0644), 'create symlink target log');
check(fs.symlink(sym_target, sym_log), 'create log symlink');
let sym_res = common.truncate_log_hysteresis(sym_log, 100, 50);
check(sym_res.ok === false && sym_res.truncated === false, 'truncate_log_hysteresis rejects symlink path');
check(length(fs.readfile(sym_target)) == 150, 'truncate_log_hysteresis leaves symlink target untouched');

// 13. log_msg helper
check(common.log_msg('warn', 'test warning message', log_path), 'log_msg appends cleanly');
let after_msg = fs.readfile(log_path);
check(index(after_msg, '[nimbus] [warn] test warning message\n') >= 0, 'log_msg format matches');

// 14. resolve_group_gid & read_pid_gid
let mock_group = work_dir + '/mock_group';
check(common.atomic_write(mock_group,
	'# comment\nroot:x:0:\nnimbus:x:450:\nzero_grp:x:0:\nbad_grp:x:abc:\n', 0644),
	'write mock_group fixture');
check(common.resolve_group_gid('nimbus', mock_group) == 450 &&
	common.resolve_group_gid('zero_grp', mock_group) == null &&
	common.resolve_group_gid('root', mock_group) == null &&
	common.resolve_group_gid('bad_grp', mock_group) == null &&
	common.resolve_group_gid('missing', mock_group) == null &&
	common.resolve_group_gid('nimbus', work_dir + '/no_such_group') == null,
	'resolve_group_gid parses valid non-zero GID and strictly rejects gid=0/invalid/missing');

let mock_pid = work_dir + '/self.pid';
let self_pid = fs.readlink('/proc/self');
check(common.atomic_write(mock_pid, self_pid + '\n', 0644), 'write self.pid');
let self_gid = common.read_pid_gid(mock_pid);
check(type(self_gid) == 'int' && self_gid >= 0, 'read_pid_gid reads live process effective GID from /proc/<pid>/status');
check(common.read_pid_gid(work_dir + '/nonexistent.pid') == null, 'read_pid_gid returns null when PID file missing');

// 15. is_proxy_local, mask_cidr_bytes, cidr_bytes_match_prefix, and Access Control parsers
check(common.is_proxy_local({ global: { proxy_local: '1' } }) === true &&
	common.is_proxy_local({ global: { proxy_local: '0' } }) === false &&
	common.is_proxy_local({ global: {} }) === false,
	'is_proxy_local evaluates global.proxy_local strictly');
check(arrtoip(common.mask_cidr_bytes(iptoarr('192.168.10.254'), 24)) == '192.168.10.0' &&
	arrtoip(common.mask_cidr_bytes(iptoarr('2409:8a1e:1:2:c2d4::1'), 64)) == '2409:8a1e:1:2::' &&
	common.cidr_bytes_match_prefix(iptoarr('128.0.0.0'), iptoarr('192.168.0.0'), 1) === true,
	'mask_cidr_bytes and cidr_bytes_match_prefix mask host bits and match prefixes accurately');

let custom_tbl = common.build_cidr_table([ '10.20.30.0/24', '2001:db8:abcd::/48' ]);
check(length(custom_tbl) == 2 &&
	common.cidr_overlaps_table(iptoarr('10.20.30.99'), 32, custom_tbl) === true &&
	common.cidr_overlaps_table(iptoarr('10.20.0.0'), 16, custom_tbl) === true &&
	common.cidr_overlaps_table(iptoarr('10.21.0.0'), 16, custom_tbl) === false &&
	common.cidr_overlaps_table(iptoarr('198.19.0.1'), 32, common.SOURCE_RESERVED_V4_TABLE) === true &&
	common.cidr_overlaps_table(iptoarr('198.19.0.1'), 32, common.RESERVED_V4_TABLE) === false &&
	common.cidr_overlaps_table(iptoarr('fd12:3456::1'), 128, common.RESERVED_V6_TABLE) === true &&
	common.cidr_overlaps_table(iptoarr('2400:3200::1'), 128, common.RESERVED_V6_TABLE) === false,
	'build_cidr_table and cidr_overlaps_table detect subnet and supernet overlaps across IPv4/IPv6');

check(common.is_valid_domain_name('Example.COM') === true,
	'is_valid_domain_name accepts mixed-case domains directly');
check(common.normalize_domain_token('+.Example.COM.') == 'example.com' &&
	common.normalize_domain_token('domain:Sub.Example.ORG.') == 'sub.example.org' &&
	common.normalize_domain_token('full:Host.Example.NET') == 'host.example.net',
	'normalize_domain_token strips leading +., domain:, full:, and trailing dot');

let tld63 = '';
for (let i = 0; i < 63; i++)
	tld63 += 'a';
let tld64 = tld63 + 'a';
check(common.is_valid_domain_name('example.xn--fiqs8s') === true &&
	common.normalize_domain_token('+.Example.XN--FIQS8S.') == 'example.xn--fiqs8s' &&
	common.is_valid_domain_name('example.' + tld63) === true,
	'domain validator accepts Punycode TLD (>=6 chars) and 63-char TLD');
check(common.is_valid_domain_name('example.xn--a') === false &&
	common.is_valid_domain_name('example.xn--') === false &&
	common.is_valid_domain_name('example.' + tld64) === false &&
	common.is_valid_domain_name('example.a') === false,
	'domain validator rejects short Punycode TLD (<6 chars), 1-char TLD, and 64-char TLD');

let dom_ok = common.parse_domain_list('*.Example.COM., .icloud.com\nsub_1.test-domain.org, *.example.com, +.example.com');
check(dom_ok.ok === true && length(dom_ok.domains) == 3 &&
	dom_ok.domains[0] == 'example.com' &&
	dom_ok.domains[1] == 'icloud.com' &&
	dom_ok.domains[2] == 'sub_1.test-domain.org',
	'parse_domain_list normalizes leading */+/., trailing ., case, and deduplicates');
for (let bad_dom in [ '1.2.3.4', '2400:3200::1', 'localhost', 'foo..bar.com', '-bad.com', 'bad-.com', 'foo.123', 'bad/path.com' ]) {
	check(common.parse_domain_list(bad_dom).ok === false,
		sprintf('parse_domain_list rejects invalid domain "%s"', bad_dom));
}

let port_ok = common.parse_port_list('80, 443\n6881-6999, 8080-8080, 443');
check(port_ok.ok === true && length(port_ok.ports) == 4 &&
	port_ok.ports[0] == '80' && port_ok.ports[2] == '6881-6999' && port_ok.ports[3] == '8080',
	'parse_port_list normalizes single-port ranges and deduplicates');
for (let bad_p in [ '0', '65536', '7000-6000', 'abc', '80-abc' ]) {
	check(common.parse_port_list(bad_p).ok === false,
		sprintf('parse_port_list rejects invalid port/range "%s"', bad_p));
}

let ip_ok = common.parse_ip_cidr_list('1.1.1.1/32, 192.168.1.99/24\n2400:3200::9/32');
check(ip_ok.ok === true && ip_ok.v4[0] == '1.1.1.1' && ip_ok.v4[1] == '192.168.1.0/24' &&
	ip_ok.v6[0] == '2400:3200::/32',
	'parse_ip_cidr_list canonicalizes host/CIDR prefixes across IPv4 and IPv6');
check(common.parse_ip_cidr_list('0.0.0.0/0').ok === false &&
	common.parse_ip_cidr_list('::/0').ok === false,
	'parse_ip_cidr_list rejects /0 default routes');

let mac_ok = common.parse_mac_list('AA:BB:CC:DD:EE:FF, aa:bb:cc:dd:ee:ff, 11:22:33:44:55:66');
check(mac_ok.ok === true && length(mac_ok.macs) == 2 && mac_ok.macs[0] == 'aa:bb:cc:dd:ee:ff',
	'parse_mac_list validates, lowercases, and deduplicates MAC addresses');
check(common.parse_mac_list('AA:BB:CC:DD:EE:GG').ok === false, 'parse_mac_list rejects invalid hex MAC');

// 16. Adversarial hardening regressions: multi-block sha256_file, strict cron grammar, live proxy URL detection, log_msg symlink guard
let long_str = '';
for (let i = 0; i < 60; i++)
	long_str += sprintf('block-%03d-0123456789abcdef\n', i);
let long_file = work_dir + '/long_sha.txt';
check(common.atomic_write(long_file, long_str, 0600), 'write multi-block sha256 test file');
let long_digest = common.sha256_file(long_file);
check(type(long_digest) == 'string' && length(long_digest) == 64,
	'sha256_file computes 64-char hex digest for multi-block payload');

check(common.is_valid_cron_expr('30 4 * * *') === true &&
	common.is_valid_cron_expr('*/15 0-23/2 1,15 1-12 0-7') === true,
	'is_valid_cron_expr accepts valid cron expressions');
for (let bad_cron in [ '* * * * */0', '99 0 * * *', '0 24 * * *', '0 0 0 * *', '0 0 1 13 *', '0 0 1 1 8', '10-2 * * * *', '5/15 * * * *', '--- * * * *' ]) {
	check(common.is_valid_cron_expr(bad_cron) === false, sprintf('is_valid_cron_expr rejects malformed cron "%s"', bad_cron));
}

let proxy_cfg_file = work_dir + '/proxy_cfg.json';
let proxy_st_file = work_dir + '/proxy_st.json';
let proxy_pid_file = work_dir + '/proxy.pid';
let my_pid = fs.readlink('/proc/self') || '2';
check(common.write_json_atomic(proxy_cfg_file, {
	inbounds: [
		{ type: 'mixed', listen: '127.0.0.1', listen_port: 7890, users: [ { username: 'u', password: 'p' } ] },
		{ type: 'socks', listen: '::1', listen_port: 1080 }
	]
}, 0600), 'write proxy config fixture');
check(state_store.write({ state: 'lockdown' }, proxy_st_file), 'seed lockdown state for proxy URL check');
check(common.atomic_write(proxy_pid_file, my_pid + '\n', 0600), 'seed live PID for proxy URL check');
check(common.detect_local_proxy_url({ config_file: proxy_cfg_file, state_file: proxy_st_file, pid_file: proxy_pid_file }) == null,
	'detect_local_proxy_url returns null when service state is not running');
check(state_store.write({ state: 'running' }, proxy_st_file), 'seed running state for proxy URL check');
check(common.detect_local_proxy_url({ config_file: proxy_cfg_file, state_file: proxy_st_file, pid_file: proxy_pid_file }) == 'socks5h://[::1]:1080',
	'detect_local_proxy_url skips authenticated inbound and formats IPv6 ::1 loopback URL');

let sym_log_msg = work_dir + '/sym_log_msg.log';
fs.symlink(work_dir + '/target.log', sym_log_msg);
check(common.log_msg('info', 'blocked', sym_log_msg) === false, 'log_msg refuses to follow symlink log path');

// 17. fast_hash_hex & acquire_lock O_CLOEXEC
let h_short_a = common.fast_hash_hex('rule_1:bypass');
let h_short_b = common.fast_hash_hex('rule_1:proxy');
let big_payload = '';
for (let i = 0; i < 300; i++)
	big_payload += sprintf('domain-%04d.example.org\n', i);
let h_big_a = common.fast_hash_hex(big_payload, true);
let h_big_b = common.fast_hash_hex(big_payload + 'x', true);
check(length(h_short_a) == 16 && h_short_a != h_short_b &&
	length(h_big_a) == 16 && h_big_a != h_big_b &&
	common.fast_hash_hex(big_payload, true) == h_big_a,
	'fast_hash_hex produces deterministic 16-char digests for both small in-memory and >4KB payloads');

let cloexec_lock_path = work_dir + '/cloexec.lock';
let cloexec_fh = common.acquire_lock(0, cloexec_lock_path);
let child_lock_rc = system([
	'/usr/bin/ucode', '-S', '-e',
	'import * as fs from "fs"; for (let d in (fs.lsdir("/proc/self/fd") || [])) { let t = fs.readlink("/proc/self/fd/" + d) || ""; if (index(t, "cloexec.lock") >= 0) exit(1); } exit(0);'
]);
common.release_lock(cloexec_fh);
check(cloexec_fh != null && child_lock_rc == 0,
	'acquire_lock opens lock file with O_CLOEXEC so child processes do not inherit lock fd');

check(common.has_kernel_ipv6({ kernel_ipv6: true }) === true &&
	common.has_kernel_ipv6({ kernel_ipv6: false }) === false &&
	common.has_kernel_ipv6({ kernel_ipv6: null }) === common.has_kernel_ipv6(),
	'has_kernel_ipv6 honors explicit boolean overrides and ignores null passthrough');

// 18. Active core resolution (strict fail-fast) and system sing-box auto-discovery
check(common.normalize_abs_file('/usr/bin/sing-box') == '/usr/bin/sing-box' &&
	common.normalize_abs_file('/usr/bin//sing-box') == '/usr/bin/sing-box' &&
	common.normalize_abs_file('relative/sing-box') == null &&
	common.normalize_abs_file('/usr/bin/../sbin/sing-box') == null &&
	common.normalize_abs_file('') == null,
	'normalize_abs_file validates and normalizes absolute file paths');

check(common.resolve_active_core_bin({ core: { bin_dir: '/etc/nimbus/bin', active_bin: '' } }) == null &&
	common.resolve_active_core_bin({ core: { bin_dir: '/etc/nimbus/bin' } }) == null &&
	common.resolve_active_core_bin({ core: { bin_dir: '/etc/nimbus/bin', active_bin: '' } }, { channel: 'prerelease' }) == null &&
	common.resolve_active_core_bin({ core: { bin_dir: '/etc/nimbus/bin', active_bin: '/etc/nimbus/bin/sing-box-stable' } }, { channel: 'prerelease' }) == '/etc/nimbus/bin/sing-box-stable' &&
	common.resolve_active_core_bin({ core: { bin_dir: '/etc/nimbus/bin', active_bin: '/usr/bin/sing-box' } }) == '/usr/bin/sing-box' &&
	common.resolve_active_core_bin({ core: { active_bin: '' } }, { bin_path: '/tmp/custom-sb' }) == '/tmp/custom-sb',
	'resolve_active_core_bin fails fast (returns null) when core.active_bin is empty, ignores options.channel, and honors explicit bin_path overrides');

let disc_root = work_dir + '/core_disc';
let disc_managed = disc_root + '/managed_bin';
let disc_sys1 = disc_root + '/sys1';
let disc_sys2 = disc_root + '/sys2';
let disc_sys3 = disc_root + '/sys3';
let disc_real = disc_root + '/real_store';
check(common.ensure_dir(disc_managed, 0755) &&
	common.ensure_dir(disc_sys1, 0755) &&
	common.ensure_dir(disc_sys2, 0755) &&
	common.ensure_dir(disc_sys3, 0755) &&
	common.ensure_dir(disc_real, 0755),
	'create core discovery test directories');

check(common.atomic_write(disc_managed + '/sing-box-stable', '#!/bin/sh\nexit 0\n', 0755) &&
	common.atomic_write(disc_real + '/sb-a', '#!/bin/sh\nexit 0\n', 0755) &&
	common.atomic_write(disc_sys2 + '/sing-box', '#!/bin/sh\nexit 0\n', 0755) &&
	common.atomic_write(disc_sys3 + '/sing-box', '#!/bin/sh\nexit 0\n', 0644),
	'seed managed, system, and non-executable sing-box files');

// Symlink in sys1 -> real_store/sb-a, duplicate symlink in sys1_dup -> real_store/sb-a,
// symlink in sys_managed_link -> managed_bin/sing-box-stable (must be excluded!),
// broken symlink in sys_broken -> /nonexistent/sing-box (must be excluded!)
let disc_sys1_dup = disc_root + '/sys1_dup';
let disc_sys2_hlink = disc_root + '/sys2_hlink';
let disc_sys_mlink = disc_root + '/sys_mlink';
let disc_sys_broken = disc_root + '/sys_broken';
check(common.ensure_dir(disc_sys1_dup, 0755) &&
	common.ensure_dir(disc_sys2_hlink, 0755) &&
	common.ensure_dir(disc_sys_mlink, 0755) &&
	common.ensure_dir(disc_sys_broken, 0755),
	'create symlink and hardlink discovery test directories');
check(fs.symlink(disc_real + '/sb-a', disc_sys1 + '/sing-box') === true &&
	fs.symlink(disc_real + '/sb-a', disc_sys1_dup + '/sing-box') === true &&
	system([ '/bin/ln', disc_sys2 + '/sing-box', disc_sys2_hlink + '/sing-box' ]) == 0 &&
	fs.symlink(disc_managed + '/sing-box-stable', disc_sys_mlink + '/sing-box') === true &&
	fs.symlink('/nonexistent/sing-box-broken', disc_sys_broken + '/sing-box') === true,
	'create test symlinks and hardlink for discover_system_cores');

check(cm.same_bin_path(disc_sys1 + '/sing-box', disc_real + '/sb-a') === true &&
	cm.same_bin_path(disc_sys2 + '/sing-box', disc_sys2 + '/sing-box') === true &&
	cm.same_bin_path(disc_real + '/sb-a', disc_sys2 + '/sing-box') === false &&
	cm.same_bin_path('', disc_sys2 + '/sing-box') === false,
	'same_bin_path matches identical paths and symlinks to the same binary');

let disc_uci = { core: { bin_dir: disc_managed, active_bin: disc_managed + '/sing-box-stable' } };
check(cm.resolve_managed_slot_channel(disc_managed + '/sing-box-stable', disc_uci) == 'stable' &&
	cm.resolve_managed_slot_channel(disc_managed + '/sing-box-prerelease', disc_uci) == 'prerelease' &&
	cm.resolve_managed_slot_channel(disc_sys2 + '/sing-box', disc_uci) == null,
	'resolve_managed_slot_channel distinguishes managed slots from system paths');

let discovered = cm.discover_system_cores(disc_uci, {
	system_core_dirs: [ disc_sys1, disc_sys1_dup, disc_sys2, disc_sys2_hlink, disc_sys3, disc_sys_mlink, disc_sys_broken, disc_managed ]
});
let canon_a = fs.realpath(disc_real + '/sb-a');
let canon_b = fs.realpath(disc_sys2 + '/sing-box');
check(length(discovered) == 2 &&
	discovered[0] == canon_a &&
	discovered[1] == canon_b,
	'discover_system_cores canonicalizes symlinks, deduplicates symlink and (dev, inode) hardlink targets, excludes managed bin_dir, and filters broken/non-exec entries');

// 19. Shared utility primitives: fail, deep_clone, push_unique, to_list, to_nonneg_int, remove_tree, http_download
let f_res = common.fail(common.ERR_CONFLICT, 'busy', { extra_flag: 1 });
check(f_res.ok === false && f_res.code == common.ERR_CONFLICT && f_res.error == 'busy' && f_res.extra_flag == 1,
	'common.fail builds normalized error payload with extra fields');

let src_obj = { a: 1, nested: [ 1, { b: 2 } ] };
let cloned_obj = common.deep_clone(src_obj);
cloned_obj.nested[1].b = 99;
check(src_obj.nested[1].b == 2 && cloned_obj.nested[1].b == 99,
	'common.deep_clone performs deep isolation across nested arrays and objects');

let uniq_arr = [ 'a' ];
common.push_unique(uniq_arr, 'a');
common.push_unique(uniq_arr, '');
common.push_unique(uniq_arr, null);
common.push_unique(uniq_arr, 'b');
check(length(uniq_arr) == 2 && uniq_arr[0] == 'a' && uniq_arr[1] == 'b',
	'common.push_unique ignores empty/null/duplicate values');

let tl1 = common.to_list(' foo, bar\nfoo; baz ', []);
let tl2 = common.to_list([ ' x ', '', null, 'x', 'y' ], []);
let tl3 = common.to_list('', [ 'fb' ]);
check(length(tl1) == 3 && tl1[0] == 'foo' && tl1[2] == 'baz' &&
	length(tl2) == 2 && tl2[0] == 'x' && tl2[1] == 'y' &&
	length(tl3) == 1 && tl3[0] == 'fb',
	'common.to_list splits, trims, deduplicates, and preserves fallback');

check(common.to_nonneg_int(0) == 0 &&
	common.to_nonneg_int(42) == 42 &&
	common.to_nonneg_int(-3) == 0 &&
	common.to_nonneg_int('123') == 123 &&
	common.to_nonneg_int('-1') == 0 &&
	common.to_nonneg_int('abc') == 0,
	'common.to_nonneg_int parses non-negative integers strictly');

let rm_dir = work_dir + '/rm_tree_test';
check(common.ensure_dir(rm_dir + '/sub/deep', 0755) &&
	common.atomic_write(rm_dir + '/sub/deep/f.txt', 'x', 0644),
	'seed nested directory for remove_tree test');
check(common.remove_tree('/') === true && fs.stat('/') != null,
	'common.remove_tree refuses to delete root directory');
check(common.remove_tree('//') === true && common.remove_tree('/.') === true && common.remove_tree('/..') === true && fs.stat('/') != null,
	'common.remove_tree refuses non-canonical root paths');
check(common.remove_tree(rm_dir) === true && fs.stat(rm_dir) == null,
	'common.remove_tree recursively removes nested directory');
check(common.run_cmd_capture([ 'x' ], 1000, () => null).rc == -1 &&
	common.run_cmd_capture([ 'x' ], 1000, () => ({ output: 'no rc' })).rc == -1,
	'common.run_cmd_capture fails fast on malformed runner return value');

let ims_file = work_dir + '/ims_ref.txt';
check(common.atomic_write(ims_file, 'cached', 0644), 'create IMS reference file');
let seen_curl = null;
let dl_res = common.http_download('https://example.com/list.txt', work_dir + '/dl.out', {
	curl_bin: 'mock-curl',
	max_filesize: 1024,
	connect_timeout: '10',
	max_time: '90',
	user_agent: 'nimbus-test/1.0',
	headers: [ 'Accept: text/plain' ],
	if_modified_since_file: ims_file,
	via_proxy: true,
	config_file: proxy_cfg_file,
	state_file: proxy_st_file,
	pid_file: proxy_pid_file,
	runner: (argv) => {
		seen_curl = argv;
		return 0;
	}
});
check(dl_res.ok === true &&
	seen_curl != null &&
	seen_curl[0] == 'mock-curl' &&
	index(seen_curl, '--max-filesize') >= 0 &&
	index(seen_curl, '1024') >= 0 &&
	index(seen_curl, '--connect-timeout') >= 0 &&
	index(seen_curl, '10') >= 0 &&
	index(seen_curl, '--max-time') >= 0 &&
	index(seen_curl, '90') >= 0 &&
	index(seen_curl, '-A') >= 0 &&
	index(seen_curl, 'nimbus-test/1.0') >= 0 &&
	index(seen_curl, '-H') >= 0 &&
	index(seen_curl, 'Accept: text/plain') >= 0 &&
	index(seen_curl, '-z') >= 0 &&
	index(seen_curl, ims_file) >= 0 &&
	index(seen_curl, '--proxy') >= 0 &&
	index(seen_curl, 'socks5h://[::1]:1080') >= 0 &&
	seen_curl[length(seen_curl) - 1] == 'https://example.com/list.txt',
	'common.http_download builds full curl argv with string timeouts, UA, headers, IMS, and proxy');

let dl_bad_to = common.http_download('https://example.com/x', work_dir + '/dl2.out', {
	connect_timeout: 'bad',
	max_time: -5,
	via_proxy: '1',
	runner: (argv) => {
		seen_curl = argv;
		return 28;
	}
});
check(dl_bad_to.ok === false && dl_bad_to.rc == 28 &&
	index(seen_curl, '15') >= 0 && index(seen_curl, '60') >= 0 &&
	index(seen_curl, '--proxy') < 0,
	'common.http_download falls back on invalid timeouts, requires strict bool via_proxy, and reports non-zero rc');

// Exit code constants & shared UCI helpers
check(common.EXIT_SKIP_RESTART == 10 &&
	common.EXIT_LOCKED == 11 &&
	common.EXIT_WAIT_UPSTREAM == 12 &&
	common.EXIT_PRESERVE_LIVE_FAIL == 13,
	'common.EXIT_* constants match init.d/nimbus contract');
check(common.is_valid_section_id('rule_1') === true &&
	common.is_valid_section_id('bad-id') === false &&
	common.is_valid_section_id('') === false,
	'common.is_valid_section_id validates [A-Za-z0-9_]+');
check(common.make_unique_section_id({ r1: {}, r1_2: {} }, 'r1', 'rule') == 'r1_3' &&
	common.make_unique_section_id({}, '123-abc.json', 'rule') == 'rule_123_abc',
	'common.make_unique_section_id sanitizes, prefixes digits, and deduplicates');
let uci_c_dir = work_dir + '/uci_commit_conf';
let uci_s_dir = work_dir + '/uci_commit_save';
check(common.uci_commit((cur) => {
	cur.set('nimbus', 'sec_test', 'profile');
	cur.set('nimbus', 'sec_test', 'name', 'Unit Test');
}, { uci_confdir: uci_c_dir, uci_savedir: uci_s_dir }).ok === true &&
	common.uci_get_all('nimbus', uci_c_dir, uci_s_dir)?.sec_test?.name == 'Unit Test',
	'common.uci_commit persists UCI section changes');
let uci_abort = common.uci_commit(() => common.fail(common.ERR_CONFLICT, 'abort'), {
	uci_confdir: uci_c_dir,
	uci_savedir: uci_s_dir
});
check(uci_abort.ok === false && uci_abort.code == common.ERR_CONFLICT,
	'common.uci_commit unloads without committing when mutate_fn returns error');

let ord_uci = {
	p_str: { '.type': 'profile', '.name': 'p_str', '.index': '2' },
	p_int: { '.type': 'profile', '.name': 'p_int', '.index': 1 },
	p_tie_a: { '.type': 'profile', '.name': 'p_tie_a', '.index': 2 },
	p_none: { '.type': 'profile', '.name': 'p_none' },
	other: { '.type': 'composer', '.name': 'other', '.index': 0 }
};
let ord_list = common.collect_ordered_sections(ord_uci, 'profile');
check(length(ord_list) == 4 &&
	ord_list[0].id == 'p_int' &&
	ord_list[1].id == 'p_str' &&
	ord_list[2].id == 'p_tie_a' &&
	ord_list[3].id == 'p_none' &&
	!exists(ord_list[0], 'seq') &&
	!exists(ord_list[0], '_order'),
	'common.collect_ordered_sections parses numeric-string .index, breaks ties stably, and omits internal seq');

let fn_uci = {
	l_url: { '.type': 'list_source', '.name': 'l_url', type: 'url', filename: 'a.txt' },
	l_loc: { '.type': 'list_source', '.name': 'l_loc', type: 'local', filename: 'a.txt' },
	p_sub: { '.type': 'profile', '.name': 'p_sub', type: 'subscription', filename: 's.json' }
};
check(common.find_section_by_filename(fn_uci, 'list_source', 'a.txt', null, (s) => (s.type || 'url') == 'local')?.id == 'l_loc' &&
	common.find_section_by_filename(fn_uci, 'list_source', 'a.txt', 'l_loc', (s) => (s.type || 'url') == 'local') == null &&
	common.find_section_by_filename(fn_uci, 'profile', 's.json', null)?.id == 'p_sub',
	'common.find_section_by_filename honors skip_id and optional filter_fn without restricting profiles');

let m1 = common.load_module('state_store');
let m2 = common.load_module('state_store');
check(type(m1) == 'object' && m1 === m2 && type(m1.read) == 'function',
	'common.load_module loads module cleanly and caches the module object');

for (let bad in [ '../foo', "a'; exit(1); '", '', null, 'State_store', 'nimbus.common' ]) {
	let threw_invalid = false;
	try {
		common.load_module(bad);
	} catch (e) {
		threw_invalid = (index('' + e, 'invalid module name') >= 0);
	}
	check(threw_invalid, sprintf('common.load_module rejects invalid module name: %s', '' + bad));
}

for (let attempt = 0; attempt < 2; attempt++) {
	let threw_missing = false;
	try {
		common.load_module('no_such_mod_xyz');
	} catch (e) {
		threw_missing = true;
	}
	check(threw_missing, sprintf('common.load_module throws on missing module without poisoning cache (attempt %d)', attempt + 1));
}

printf('test_common.uc: %d assertions passed\n', passed);
