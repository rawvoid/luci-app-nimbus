#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as lu from 'list_updater';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let repo_root = getenv('NIMBUS_REPO_ROOT') || '/work';
let dirty_fixture = repo_root + '/tests/fixtures/list_dirty.txt';
let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/list_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

// 1. Parse and clean dirty IP fixture (comments, CRLF, :port, [ipv6]:port, deduplication, and /0 + loopback + reserved + domain + invalid CIDR rejection)
let dirty_raw = fs.readfile(dirty_fixture);
check(type(dirty_raw) == 'string' && length(dirty_raw) > 0, 'read tests/fixtures/list_dirty.txt');

let strict_res = lu.parse_list_content(dirty_raw, { format: 'ip', family: 'auto', strict: true });
check(strict_res.ok === false && strict_res.code == common.ERR_VALIDATE_FAILED,
	'strict parse_list_content(format=ip) rejects dirty fixture containing domains, /0, reserved, and malformed lines');
check(length(strict_res.invalid_lines) == 10 && strict_res.invalid_count == 17,
	'parse_list_content caps invalid_lines at 10 while recording all 17 invalid IP lines');
check(strict_res.invalid_lines[0].line == 16 && strict_res.invalid_lines[0].text == 'baidu.com',
	'first invalid line in ip mode accurately identifies domain line 16');
check(strict_res.invalid_lines[2].line == 20 && strict_res.invalid_lines[2].text == '0.0.0.0/0',
	'invalid_lines accurately identifies 0.0.0.0/0 at line 20');

let clean_res = lu.clean_list_content(dirty_raw, { format: 'ip', family: 'auto' });
check(clean_res.ok === true, 'clean_list_content(format=ip) succeeds on dirty fixture');
check(clean_res.v4_count == 4 &&
	clean_res.v4[0] == '1.0.1.0/24' &&
	clean_res.v4[1] == '1.0.2.0/23' &&
	clean_res.v4[2] == '223.5.5.5' &&
	clean_res.v4[3] == '114.114.114.114',
	'clean_list_content extracts 4 deduplicated public IPv4 entries and strips :53 port');
check(clean_res.v6_count == 3 &&
	clean_res.v6[0] == '2400:3200::/32' &&
	clean_res.v6[1] == '2400:3200::1' &&
	clean_res.v6[2] == '2408:8000::/20',
	'clean_list_content extracts 3 deduplicated public IPv6 entries and strips [ipv6]:443 brackets/port');
check(clean_res.domain_count == 0, 'format=ip never populates domain_count');

let all_entries = [ ...clean_res.v4, ...clean_res.v6 ];
for (let bad in [
	'baidu.com', '0.0.0.0/0', '::/0', '1.2.3.4/0', '127.0.0.1', '::1', '10.0.0.1',
	'172.16.5.0/24', '192.168.1.0/24', '169.254.1.1', '198.18.0.1',
	'fe80::1', 'fc00::1', '1.2.3.999/24', '1.2.3.4/33', '2400:3200::/129'
]) {
	check(index(all_entries, bad) < 0, sprintf('rejected entry "%s" did not leak into cleaned IP output', bad));
}

// 2. Typed Domain list parsing (plain domains, hosts 0.0.0.0/127.0.0.1, localhost ignored, ||domain^ Adblock)
let domain_sample =
	'# Domain blocklist / direct list\r\n' +
	'127.0.0.1 localhost\r\n' +
	'::1 ip6-localhost\r\n' +
	'0.0.0.0 Ads.Example.COM # hosts line\r\n' +
	'127.0.0.1 tracker.example.net\r\n' +
	'||telemetry.vendor.org^\r\n' +
	'*.apple.com\r\n' +
	'.icloud.com.\r\n' +
	'ads.example.com\r\n';
let dom_parsed = lu.parse_list_content(domain_sample, { format: 'domain', strict: true });
check(dom_parsed.ok === true && dom_parsed.format == 'domain' && dom_parsed.domain_count == 5 &&
	dom_parsed.domains[0] == 'ads.example.com' &&
	dom_parsed.domains[1] == 'tracker.example.net' &&
	dom_parsed.domains[2] == 'telemetry.vendor.org' &&
	dom_parsed.domains[3] == 'apple.com' &&
	dom_parsed.domains[4] == 'icloud.com',
	'parse_list_content(format=domain) parses plain, hosts, Adblock, wildcard, and ignores localhost');

let dom_bad = lu.parse_list_content('apple.com\n1.2.3.4\n-bad.domain.com\n', { format: 'domain', strict: true });
check(dom_bad.ok === false && dom_bad.invalid_count == 2 && dom_bad.invalid_lines[0].line == 2,
	'strict domain parser rejects raw IP addresses and malformed labels with line numbers');

// 3. HTML error page detection and family filtering ('ipv4' vs 'ipv6')
let html_res = lu.parse_list_content('1.0.1.0/24\r\n<!DOCTYPE html>\r\n<html><body>502 Bad Gateway</body></html>\r\n',
	{ format: 'ip', family: 'auto', strict: true });
check(html_res.ok === false && html_res.is_html === true && html_res.invalid_lines[0].line == 2,
	'HTML error page is rejected with accurate line number');
check(lu.clean_list_content('<html><body>error</body></html>', { format: 'domain' }).ok === false,
	'clean_list_content also rejects HTML error pages in domain mode');

let v4_only_bad = lu.parse_list_content('1.0.1.0/24\n2400:3200::/32\n', { format: 'ip', family: 'ipv4', strict: true });
check(v4_only_bad.ok === false && v4_only_bad.invalid_lines[0].line == 2,
	'ipv4-only list rejects IPv6 entry in strict mode');
let v6_only_ok = lu.parse_list_content('2400:3200::/32\r\n[2400:3200::2]:443\r\n', { format: 'ip', family: 'ipv6', strict: true });
check(v6_only_ok.ok === true && v6_only_ok.v6_count == 2 && v6_only_ok.v4_count == 0,
	'ipv6-only list accepts valid IPv6 CIDR and [ipv6]:port with CRLF');

// 4. Local list saving, differential reload (ip_sets_only vs full nft+dns), and remote SHA256 cache update
let local_dir = work_dir + '/lists/local';
let cache_dir = work_dir + '/lists/cache';
let state_file = work_dir + '/state.json';
let rules_file = work_dir + '/rules.nft';
let list_sets_file = work_dir + '/list_sets.nft';
let acl_conf_dir = work_dir + '/dnsmasq.d';
let conf_dir = work_dir + '/etc_config';
let save_dir = work_dir + '/tmp_uci';
for (let d in [ local_dir, cache_dir, acl_conf_dir, conf_dir, save_dir ])
	check(common.ensure_dir(d, 0755), 'create ' + d);

check(common.atomic_write(conf_dir + '/dhcp', "config dnsmasq\n\toption cachesize '1000'\n", 0644), 'seed dhcp uci');

let uci_text =
	"config main 'global'\n" +
	"\toption ipv4_enable '1'\n" +
	"\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n" +
	"\toption mode 'none'\n\n" +
	"config access 'access'\n" +
	"\toption enabled '1'\n" +
	"\toption default_policy 'proxy'\n" +
	"\toption lan_device_mode 'default_proxy'\n" +
	"\toption auto_update '1'\n" +
	"\toption update_cron '30 4 * * *'\n\n" +
	"config list_source 'cn_ipv4'\n" +
	"\toption name 'China IPv4'\n" +
	"\toption type 'url'\n" +
	"\toption format 'ip'\n" +
	"\toption enabled '1'\n" +
	"\toption family 'ipv4'\n" +
	"\toption url 'https://example.com/chnroutes.txt'\n\n" +
	"config list_source 'custom_direct'\n" +
	"\toption name 'Custom Direct'\n" +
	"\toption type 'local'\n" +
	"\toption format 'ip'\n" +
	"\toption enabled '1'\n" +
	"\toption family 'auto'\n" +
	"\toption filename 'custom_direct.txt'\n\n" +
	"config list_source 'ad_domains'\n" +
	"\toption name 'Ad Domains'\n" +
	"\toption type 'local'\n" +
	"\toption format 'domain'\n" +
	"\toption enabled '1'\n" +
	"\toption filename 'ad_domains.txt'\n\n" +
	"config access_rule 'r_custom'\n" +
	"\toption name 'Custom Direct'\n" +
	"\toption enabled '1'\n" +
	"\toption match_type 'list'\n" +
	"\toption proto 'all'\n" +
	"\toption list_id 'custom_direct'\n" +
	"\toption policy 'bypass'\n\n" +
	"config access_rule 'r_cn'\n" +
	"\toption name 'China IPv4'\n" +
	"\toption enabled '1'\n" +
	"\toption match_type 'list'\n" +
	"\toption proto 'all'\n" +
	"\toption list_id 'cn_ipv4'\n" +
	"\toption policy 'bypass'\n\n" +
	"config access_rule 'r_ads'\n" +
	"\toption name 'Block Ads'\n" +
	"\toption enabled '1'\n" +
	"\toption match_type 'list'\n" +
	"\toption proto 'all'\n" +
	"\toption list_id 'ad_domains'\n" +
	"\toption policy 'block'\n";
check(common.atomic_write(conf_dir + '/nimbus', uci_text, 0644), 'seed nimbus uci config');
let uci_hash_before = common.sha256_file(conf_dir + '/nimbus');

check(common.write_state({ state: 'running', warnings: [], last_error: null }, state_file), 'seed running state');

let list_opts = {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	local_dir: local_dir,
	cache_dir: cache_dir,
	state_file: state_file,
	rules_file: rules_file,
	list_sets_path: list_sets_file,
	acl_conf_dir: acl_conf_dir,
	dnsmasq_has_nftset: true,
	skip_dns_test: true,
	skip_dns_reload: true,
	nft_dry_run: true
};

// Save valid local IP list -> takes ip_sets_only fast path
let save_ok = lu.save_local_list(
	'custom_direct.txt',
	'# local direct\n1.1.8.0/24\n2400:3200::/32\n',
	{ ...list_opts, format: 'ip', family: 'auto' }
);
check(save_ok.ok === true && save_ok.format == 'ip' &&
	save_ok.v4_count == 1 && save_ok.v6_count == 1 && save_ok.hot_reloaded === true &&
	fs.stat(list_sets_file) != null,
	'save_local_list(format=ip) writes valid file and hot-reloads list_sets.nft');

// Save valid local Domain list -> takes full nft + dnsmasq 99-nimbus-acl.conf sync path
let save_dom_ok = lu.save_local_list(
	'ad_domains.txt',
	'# ads\n0.0.0.0 ads.bad.example\n||track.bad.example^\n',
	{ ...list_opts, format: 'domain' }
);
check(save_dom_ok.ok === true && save_dom_ok.format == 'domain' &&
	save_dom_ok.domain_count == 2 && save_dom_ok.hot_reloaded === true &&
	index(fs.readfile(acl_conf_dir + '/' + common.DNSMASQ_ACL_FILENAME) || '', 'local=/ads.bad.example/') >= 0,
	'save_local_list(format=domain) writes domain list and compiles 99-nimbus-acl.conf');

// Attempt to save invalid local list -> must fail and preserve original custom_direct.txt
let save_bad = lu.save_local_list(
	'custom_direct.txt',
	'1.1.8.0/24\n1.2.3.999/24\n',
	{ ...list_opts, format: 'ip', family: 'auto' }
);
check(save_bad.ok === false && save_bad.code == common.ERR_VALIDATE_FAILED &&
	save_bad.invalid_lines[0].line == 2,
	'save_local_list rejects invalid CIDR at line 2');
check(index(fs.readfile(local_dir + '/custom_direct.txt') || '', '1.2.3.999') < 0,
	'save_local_list preserves original local list file on validation failure');

// 5. Remote list_source download via curl runner, SHA256 comparison, and state.json list_meta
let remote_payload_v1 = '# BGP export\n1.0.1.0/24\n1.0.2.0/23\n1.0.8.0/21\n';
let recorded_curl_argv = null;
let nft_reload_count = 0;

let upd1 = lu.update_lists(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		nft_reload_count++;
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		recorded_curl_argv = argv;
		let out_idx = index(argv, '-o');
		if (out_idx >= 0 && out_idx + 1 < length(argv))
			common.atomic_write(argv[out_idx + 1], remote_payload_v1, 0600);
		return 0;
	}
});

check(upd1.ok === true && upd1.hot_reloaded === true && upd1.dns_reloaded === false && nft_reload_count == 1,
	'initial IP update_lists downloads remote list and triggers IP-only nft set hot reload without touching dnsmasq');
check(type(recorded_curl_argv) == 'array' &&
	index(recorded_curl_argv, '--connect-timeout') >= 0 &&
	index(recorded_curl_argv, '10') >= 0 &&
	index(recorded_curl_argv, '--max-time') >= 0 &&
	index(recorded_curl_argv, '30') >= 0 &&
	index(recorded_curl_argv, '-fsSL') >= 0,
	'update_lists passes array curl arguments (--connect-timeout 10 --max-time 30 -fsSL)');
check(length(upd1.results) == 1 && upd1.results[0].id == 'cn_ipv4' &&
	upd1.results[0].format == 'ip' &&
	upd1.results[0].status == 'updated' && upd1.results[0].changed === true &&
	upd1.results[0].v4_count == 3,
	'update_lists reports cn_ipv4 updated with 3 IPv4 entries');

let cache_file = cache_dir + '/cn_ipv4.txt';
let st_cache1 = fs.stat(cache_file);
check(st_cache1 != null, 'cn_ipv4.txt written to cache_dir');

// Re-run update_lists with identical payload -> SHA256 matches -> must NOT overwrite cache file or re-trigger nft reload
let recorded_curl_argv2 = null;
let upd2 = lu.update_lists('cn_ipv4', {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		nft_reload_count++;
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		recorded_curl_argv2 = argv;
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], remote_payload_v1, 0600);
		return 0;
	}
});
let st_cache2 = fs.stat(cache_file);
check(type(recorded_curl_argv2) == 'array' &&
	index(recorded_curl_argv2, '-z') >= 0 &&
	index(recorded_curl_argv2, cache_file) >= 0,
	'update_lists appends -z <cache_file> for conditional If-Modified-Since fetch when cache exists');
check(upd2.ok === true && upd2.results[0].status == 'unchanged' &&
	upd2.results[0].changed === false && upd2.hot_reloaded === false &&
	nft_reload_count == 1 && st_cache2.inode == st_cache1.inode,
	'identical SHA256 skips cache file write (inode preserved) and skips redundant nft reload');

// Simulate HTTP 304 Not Modified where curl -z exits 0 without writing tmp_path
let upd_304 = lu.update_lists('cn_ipv4', {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		nft_reload_count++;
		return { rc: 0, output: '' };
	},
	runner: () => 0
});
let ref_v1_file = work_dir + '/ref_v1.txt';
check(common.atomic_write(ref_v1_file, remote_payload_v1, 0600), 'stage reference v1 payload file');
let expected_v1_sha = common.sha256_file(ref_v1_file);

let st_cache3 = fs.stat(cache_file);
check(upd_304.ok === true && upd_304.results[0].status == 'unchanged' &&
	upd_304.results[0].changed === false &&
	upd_304.results[0].v4_count == 3 &&
	upd_304.results[0].sha256 == expected_v1_sha &&
	upd_304.hot_reloaded === false && nft_reload_count == 1 &&
	st_cache3.inode == st_cache1.inode,
	'HTTP 304 Not Modified (no tmp_path written by curl -z) preserves cache file and computes counts/sha256');

// Verify runtime metadata is stored in state.json list_meta & access and NEVER in UCI
let st_after = common.read_state(state_file);
check(type(st_after.list_meta?.cn_ipv4) == 'object' &&
	st_after.list_meta.cn_ipv4.sha256 == expected_v1_sha &&
	st_after.list_meta.cn_ipv4.v4_count == 3 &&
	st_after.access?.v4_count == 4 && st_after.access?.v6_count == 1 && st_after.access?.domain_count == 2,
	'runtime list_meta and access counts stored in state.json');
check(common.sha256_file(conf_dir + '/nimbus') == uci_hash_before,
	'UCI config file on disk was never modified with runtime metadata');

// 6. Remote download of HTML error page fails and preserves existing cache file
let upd_html = lu.update_lists('cn_ipv4', {
	...list_opts,
	runner: (argv) => {
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], '<html><body>404 Not Found</body></html>\n', 0600);
		return 0;
	}
});
check(upd_html.ok === false && upd_html.results[0].status == 'failed',
	'remote HTML error response is rejected');
check(fs.readfile(cache_file) == remote_payload_v1,
	'existing cn_ipv4.txt cache preserved when remote returns HTML error page');

// 7. Cron synchronization (# nimbus-list-sync), build_cron_line, & global.enabled=0 suppression
let crontab_file = work_dir + '/crontab_root';
let cron_built = lu.build_cron_line(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_path: crontab_file
});
check(cron_built.ok === true && cron_built.want === true && cron_built.tag == lu.CRON_TAG &&
	index(cron_built.line || '', '30 4 * * *') == 0,
	'build_cron_line constructs valid list-sync cron descriptor');
check(common.atomic_write(crontab_file, '0 2 * * * /usr/bin/other_job\n', 0600), 'seed crontab');
let cron_on = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_path: crontab_file,
	skip_reload: true
});
let cron_content = fs.readfile(crontab_file) || '';
check(cron_on.ok === true && cron_on.changed === true &&
	index(cron_content, '30 4 * * *') >= 0 &&
	index(cron_content, '# nimbus-list-sync') >= 0 &&
	index(cron_content, 'other_job') >= 0,
	'sync_cron writes # nimbus-list-sync while preserving unrelated crontab entries');

let cron_global_off = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_path: crontab_file,
	global_enabled: '0'
});
check(cron_global_off.ok === true &&
	index(fs.readfile(crontab_file) || '', '# nimbus-list-sync') < 0,
	'sync_cron removes # nimbus-list-sync when global.enabled=0');
check(lu.sync_cron(null, { uci_confdir: conf_dir, uci_savedir: save_dir, crontab_path: crontab_file }).ok === true,
	're-enable # nimbus-list-sync before auto_update=0 test');

let cron_off = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_path: crontab_file,
	auto_update: '0'
});
let cron_off_txt = fs.readfile(crontab_file) || '';
check(cron_off.ok === true && cron_off.changed === true &&
	index(cron_off_txt, '# nimbus-list-sync') < 0,
	'sync_cron removes # nimbus-list-sync when auto_update=0');

// 8. Concurrent state transition during slow download & nimbus.lock serialization
let remote_payload_v2 = '# BGP export v2\n1.0.1.0/24\n223.5.5.5/32\n';
check(common.write_state({
	state: 'running',
	warnings: [ 'before' ],
	core: { version: '1.14.4' },
	last_error: null
}, state_file), 'seed running state before concurrent stop test');

let nft_called_after_stop = 0;
let upd_conc = lu.update_lists('cn_ipv4', {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		nft_called_after_stop++;
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.write_state({
			state: 'stopped',
			warnings: [ 'stopped-during-curl' ],
			core: { version: '1.14.4' },
			last_error: null
		}, state_file);
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], remote_payload_v2, 0600);
		return 0;
	}
});
let st_conc = common.read_state(state_file);
check(upd_conc.ok === true && upd_conc.hot_reloaded === false && nft_called_after_stop == 0,
	'update_lists skips nft reload when state transitioned to stopped during download');
check(st_conc.state == 'stopped' &&
	st_conc.warnings[0] == 'stopped-during-curl' &&
	st_conc.list_meta?.cn_ipv4?.status == 'updated' &&
	st_conc.access?.v4_count == 3,
	'update_lists preserves concurrent state=stopped while committing fresh list_meta and access counts');

// Lock contention returns E_LOCKED cleanly
let lock_path = work_dir + '/nimbus.lock';
let held_fh = common.acquire_lock(0, lock_path);
check(held_fh != null, 'acquire nimbus.lock for contention test');
let upd_locked = lu.update_lists('cn_ipv4', {
	...list_opts,
	lock_file: lock_path,
	lock_timeout_ms: 40,
	runner: (argv) => {
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], remote_payload_v1, 0600);
		return 0;
	}
});
check(upd_locked.ok === false && upd_locked.code == common.ERR_LOCKED,
	'update_lists returns E_LOCKED when nimbus.lock is held');
let rel_locked = lu.reload_access_control(null, {
	...list_opts,
	lock_file: lock_path,
	lock_timeout_ms: 40
});
check(rel_locked.ok === false && rel_locked.code == common.ERR_LOCKED,
	'reload_access_control returns E_LOCKED when nimbus.lock is held');
common.release_lock(held_fh);

// 9. reload_access_control surfaces nft -f failure & preserves emergency_lockdown
check(common.write_state({ state: 'running', access: { enabled: true, v4_count: 99 } }, state_file),
	'seed running state before nft reload failure test');
let rel_fail = lu.reload_access_control(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => ({ rc: 1, output: 'simulated nft syntax failure' })
});
check(rel_fail.ok === false && rel_fail.code == common.ERR_INTERNAL &&
	index(rel_fail.error, 'simulated nft syntax failure') >= 0,
	'reload_access_control propagates nft.apply_rules failure instead of swallowing it');
check(common.read_state(state_file)?.access?.v4_count == 99,
	'reload_access_control preserves previous state.json access count on nft failure');

check(common.write_state({
	state: 'lockdown',
	emergency_lockdown: true,
	access: { enabled: true, v4_count: 0, v6_count: 0, domain_count: 0 }
}, state_file), 'seed emergency_lockdown state');
let emg_reload_calls = 0;
let rel_emg = lu.reload_access_control(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		emg_reload_calls++;
		return { rc: 1, output: 'should not run nft during emergency_lockdown' };
	}
});
check(rel_emg.ok === true && rel_emg.hot_reloaded === false && emg_reload_calls == 0,
	'reload_access_control skips live nft reload during emergency_lockdown');

// 10. get_access_status, find_rules_using_list, and supernet CIDR poisoning protection
let acc_st = lu.get_access_status(null, list_opts);
check(acc_st.ok === true &&
	acc_st.capabilities.dnsmasq_nftset === true &&
	length(acc_st.rules) == 3 &&
	length(acc_st.sources) == 3 &&
	acc_st.sources[2].id == 'ad_domains' &&
	acc_st.sources[2].used_by_rules[0] == 'r_ads',
	'get_access_status returns capabilities, ordered rules, and per-source used_by_rules');
check(length(lu.find_rules_using_list(common.uci_get_all('nimbus', conf_dir, save_dir), 'cn_ipv4')) == 1,
	'find_rules_using_list locates referencing access_rule');

for (let poison in [ '1.0.0.0/1', '128.0.0.0/1', '198.0.0.0/8', '172.0.0.0/8', '32.0.0.0/3', '1::/1', '8000::/1', '2000::/3', 'f000::/4' ]) {
	let pr = lu.parse_list_content(poison + '\n', { format: 'ip', family: 'auto', strict: true });
	check(pr.ok === false && pr.v4_count == 0 && pr.v6_count == 0,
		sprintf('parse_list_content rejects supernet/reserved-overlap CIDR %s', poison));
}
let masked_ok = lu.parse_list_content('1.0.1.99/24\n2400:3200::99/32\n', { format: 'ip', family: 'auto', strict: true });
check(masked_ok.ok === true && masked_ok.v4[0] == '1.0.1.0/24' && masked_ok.v6[0] == '2400:3200::/32',
	'parse_list_content masks host bits to canonical network prefixes');

// 11. Adversarial hardening: real-world community hosts/Adblock remote update tolerance & TOCTOU deleted-source protection
let uci_with_remote_dom = uci_text +
	"\nconfig list_source 'remote_ads'\n" +
	"\toption name 'Community Adblock'\n" +
	"\toption type 'url'\n" +
	"\toption format 'domain'\n" +
	"\toption enabled '1'\n" +
	"\toption url 'https://example.com/adblock.txt'\n";
check(common.atomic_write(conf_dir + '/nimbus', uci_with_remote_dom, 0644), 'add remote_ads list_source');
check(common.write_state({ state: 'running', warnings: [], last_error: null }, state_file), 'reset running state for community list test');
let community_adblock =
	'[Adblock Plus 2.0]\n' +
	'! Title: StevenBlack + AdGuard Combined\n' +
	'255.255.255.255 broadcasthost\n' +
	'fe80::1%lo0 localhost\n' +
	'0.0.0.0 0.0.0.0\n' +
	'0.0.0.0 telemetry.bad.org\n' +
	'@@||whitelist.bad.org^\n' +
	'||tracker.bad.org^$third-party,important\n' +
	'/regex-rule-ignored-in-lenient/\n';
let upd_comm = lu.update_lists('remote_ads', {
	...list_opts,
	runner: (argv) => {
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], community_adblock, 0600);
		return 0;
	}
});
check(upd_comm.ok === true &&
	upd_comm.results[0].status == 'updated' &&
	upd_comm.results[0].domain_count == 2,
	'remote update_lists tolerates real-world hosts/Adblock headers, exceptions, $options, and non-domain lines');

// Simulate TOCTOU: remote_ads deleted from UCI while curl download is in flight -> must NOT resurrect cache file!
fs.unlink(cache_dir + '/remote_ads.txt');
let upd_toctou = lu.update_lists('remote_ads', {
	...list_opts,
	runner: (argv) => {
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], '0.0.0.0 resurrected.bad.org\n', 0600);
		// Concurrent user deletes remote_ads from UCI before update_lists acquires lock
		common.atomic_write(conf_dir + '/nimbus', uci_text, 0644);
		return 0;
	}
});
check(upd_toctou.ok === true && fs.stat(cache_dir + '/remote_ads.txt') == null,
	'update_lists re-verifies UCI under lock and refuses to write deleted list_source to Flash');

// 12. Centralized dom_* set invalidation (remote domain list r.id fix, rule reorder, and carved subdomain block above parent bypass)
let dom_test_dir = work_dir + '/dom_inval';
let dom_conf_dir = dom_test_dir + '/etc_config';
let dom_save_dir = dom_test_dir + '/tmp_uci';
let dom_cache_dir = dom_test_dir + '/cache';
let dom_local_dir = dom_test_dir + '/local';
let dom_acl_dir = dom_test_dir + '/dnsmasq.d';
let dom_state_file = dom_test_dir + '/state.json';
let dom_rules_file = dom_test_dir + '/rules.nft';
let dom_list_sets = dom_test_dir + '/list_sets.nft';
for (let d in [ dom_test_dir, dom_conf_dir, dom_save_dir, dom_cache_dir, dom_local_dir, dom_acl_dir ])
	check(common.ensure_dir(d, 0755), 'create ' + d);
check(common.atomic_write(dom_conf_dir + '/dhcp', "config dnsmasq\n\toption cachesize '1000'\n", 0644), 'seed dom_conf_dir dhcp');

let live_dom_elems = {};
let last_applied_live_nft = '';
let dom_nft_runner = (argv) => {
	let f_idx = index(argv, '-f');
	if (f_idx >= 0 && f_idx + 1 < length(argv)) {
		last_applied_live_nft = fs.readfile(argv[f_idx + 1]) || '';
		return { rc: 0, output: '' };
	}
	if (index(argv, 'counters') >= 0) {
		return {
			rc: 0,
			output: '{"nftables":[{"counter":{"table":"nimbus","name":"tcp_proxied","packets":0,"bytes":0}}]}'
		};
	}
	if (index(argv, 'sets') >= 0) {
		let entries = [];
		for (let sname in keys(live_dom_elems))
			push(entries, { set: { table: 'nimbus', name: sname } });
		return { rc: 0, output: sprintf('%J', { nftables: entries }) };
	}
	let set_idx = index(argv, 'set');
	if (set_idx >= 0) {
		let sname = argv[length(argv) - 1];
		let ip_val = live_dom_elems[sname];
		let elems = ip_val ? [ { elem: { val: ip_val, expires: 3600 } } ] : [];
		return {
			rc: 0,
			output: sprintf('%J', { nftables: [ { set: { table: 'nimbus', name: sname, elem: elems } } ] })
		};
	}
	return { rc: 0, output: '' };
};

let dom_opts = {
	uci_confdir: dom_conf_dir,
	uci_savedir: dom_save_dir,
	local_dir: dom_local_dir,
	cache_dir: dom_cache_dir,
	state_file: dom_state_file,
	rules_file: dom_rules_file,
	list_sets_path: dom_list_sets,
	acl_conf_dir: dom_acl_dir,
	dnsmasq_has_nftset: true,
	skip_dns_test: true,
	skip_dns_reload: true,
	nft_dry_run: false,
	nft_runner: dom_nft_runner
};

// 12a. Updating a remote domain list_source properly invalidates dom_<rule_id>_v4/v6 (r.id regression) while preserving unrelated dom_* sets
let dom_uci_1 =
	"config main 'global'\n\toption ipv4_enable '1'\n\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config list_source 'remote_dom'\n\toption name 'Remote Dom'\n\toption type 'url'\n\toption format 'domain'\n\toption enabled '1'\n\toption url 'https://example.com/doms.txt'\n\n" +
	"config access_rule 'r_rem_dom'\n\toption name 'Remote Dom Bypass'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'remote_dom'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_1, 0644), 'seed dom_uci_1');
check(common.write_state({ state: 'running', warnings: [], last_error: null }, dom_state_file), 'seed dom_state_file');

let upd_dom_1 = lu.update_lists('remote_dom', {
	...dom_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], 'alpha.example.org\n', 0600);
		return 0;
	}
});
check(upd_dom_1.ok === true && upd_dom_1.hot_reloaded === true,
	'initial remote domain list update succeeds without tripping sanitize_set_token');

live_dom_elems = {
	dom_r_rem_dom_v4: '1.1.1.1',
	dom_r_keep_v4: '8.8.4.4'
};
last_applied_live_nft = '';
let upd_dom_2 = lu.update_lists('remote_dom', {
	...dom_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], 'beta.example.org\n', 0600);
		return 0;
	}
});
check(upd_dom_2.ok === true && upd_dom_2.hot_reloaded === true &&
	index(last_applied_live_nft, '1.1.1.1') < 0 &&
	index(last_applied_live_nft, '8.8.4.4') >= 0,
	'updating remote domain list_source invalidates referencing rule dom_r_rem_dom_v4 while preserving unrelated dom_r_keep_v4');

// 12b. Reordering two domain rules (r1: api.example.com -> proxy, r2: example.com -> bypass) invalidates affected dom_* sets
let dom_uci_order_a =
	"config main 'global'\n\toption ipv4_enable '1'\n\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r1'\n\toption name 'Sub Proxy'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'api.example.com'\n\toption policy 'proxy'\n\n" +
	"config access_rule 'r2'\n\toption name 'Parent Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'example.com'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_order_a, 0644), 'seed dom_uci_order_a');
check(lu.reload_access_control(null, dom_opts).ok === true, 'apply initial domain rule order (r1 above r2)');

// Swap r2 above r1
let dom_uci_order_b =
	"config main 'global'\n\toption ipv4_enable '1'\n\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r2'\n\toption name 'Parent Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'example.com'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r1'\n\toption name 'Sub Proxy'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'api.example.com'\n\toption policy 'proxy'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_order_b, 0644), 'swap r2 above r1');
live_dom_elems = {
	dom_r1_v4: '93.184.216.10',
	dom_r2_v4: '93.184.216.34',
	dom_r_keep_v4: '8.8.4.4'
};
last_applied_live_nft = '';
let rel_reord = lu.reload_access_control(null, dom_opts);
check(rel_reord.ok === true && rel_reord.hot_reloaded === true &&
	index(last_applied_live_nft, '93.184.216.10') < 0 &&
	index(last_applied_live_nft, '93.184.216.34') < 0 &&
	index(last_applied_live_nft, '8.8.4.4') >= 0,
	'reordering domain rules invalidates both shadowed r1 and uncarved r2 dom_* sets while preserving unrelated r_keep');

// 12c. Adding a subdomain block rule (ads.example.com -> block) ABOVE parent bypass rule (example.com -> bypass) MUST invalidate dom_r2_v4!
let dom_uci_carved_blk =
	"config main 'global'\n\toption ipv4_enable '1'\n\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r0_blk'\n\toption name 'Block Subdomain Ads'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'ads.example.com'\n\toption policy 'block'\n\n" +
	"config access_rule 'r2'\n\toption name 'Parent Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'example.com'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_carved_blk, 0644), 'seed r2 + r_keep first without r0_blk');
// First establish baseline with only r2 + r_keep so structural nftables script matches r0_blk + r2 + r_keep!
let dom_uci_base_parent = replace(dom_uci_carved_blk,
	"config access_rule 'r0_blk'\n\toption name 'Block Subdomain Ads'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'ads.example.com'\n\toption policy 'block'\n\n",
	'');
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_base_parent, 0644), 'seed baseline r2 + r_keep');
check(lu.reload_access_control(null, dom_opts).ok === true, 'apply baseline r2 + r_keep');

// Now insert r0_blk (ads.example.com -> block) above r2 (example.com -> bypass):
// Note: structural nftables script is 100% identical because domain block has no nftables set/rule, and r2.effective_domains is STILL ['example.com']!
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_carved_blk, 0644), 'insert r0_blk above r2');
live_dom_elems = {
	dom_r2_v4: '93.184.216.34',
	dom_r_keep_v4: '8.8.4.4'
};
last_applied_live_nft = '';
let rel_carved = lu.reload_access_control(null, dom_opts);
check(rel_carved.ok === true && rel_carved.hot_reloaded === true &&
	index(last_applied_live_nft, '93.184.216.34') < 0 &&
	index(last_applied_live_nft, '8.8.4.4') >= 0,
	'adding subdomain block rule above parent bypass rule invalidates parent dom_r2_v4 despite unchanged effective_domains and structural rules');

// 13. curl -z URL change bypass & HTTP 304 empty/incompatible cache validation failure
let url_change_argv = null;
let dom_uci_new_url = replace(uci_text, 'https://example.com/chnroutes.txt', 'https://mirror.example.org/chnroutes-v2.txt');
check(common.atomic_write(conf_dir + '/nimbus', dom_uci_new_url, 0644), 'change cn_ipv4 URL in UCI');
check(common.write_state({
	state: 'running',
	list_meta: {
		cn_ipv4: {
			url: 'https://example.com/chnroutes.txt',
			status: 'updated',
			v4_count: 2
		}
	}
}, state_file), 'seed state.json with previous cn_ipv4 URL');
let upd_new_url = lu.update_lists('cn_ipv4', {
	...list_opts,
	runner: (argv) => {
		url_change_argv = argv;
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.1.0/24\n', 0600);
		return 0;
	}
});
check(upd_new_url.ok === true &&
	type(url_change_argv) == 'array' &&
	index(url_change_argv, '-z') < 0 &&
	common.read_state(state_file)?.list_meta?.cn_ipv4?.url == 'https://mirror.example.org/chnroutes-v2.txt',
	'changing remote list_source URL skips curl -z conditional mtime trap and updates list_meta.url');

// Flip cn_ipv4 format to domain while cache holds IP CIDR (1.0.1.0/24) and server returns HTTP 304 (no -o written)
let dom_uci_bad_304 = replace(dom_uci_new_url,
	"config list_source 'cn_ipv4'\n\toption name 'China IPv4'\n\toption type 'url'\n\toption format 'ip'",
	"config list_source 'cn_ipv4'\n\toption name 'China IPv4'\n\toption type 'url'\n\toption format 'domain'");
check(common.atomic_write(conf_dir + '/nimbus', dom_uci_bad_304, 0644), 'flip cn_ipv4 format to domain');
let upd_empty_304 = lu.update_lists('cn_ipv4', {
	...list_opts,
	runner: () => 0
});
check(upd_empty_304.ok === false &&
	upd_empty_304.all_succeeded === false &&
	upd_empty_304.results[0].status == 'failed' &&
	common.read_state(state_file)?.list_meta?.cn_ipv4?.status == 'failed',
	'HTTP 304 with 0 valid entries for current format fails cleanly instead of reporting status=unchanged');

// 14. Dynamic Fake-IP + bypass lan_device warnings added & cleared on reload_access_control
let fip_uci_with_dev =
	"config main 'global'\n\toption ipv4_enable '1'\n\toption ipv6_enable '1'\n\n" +
	"config dns 'dns'\n\toption mode 'singbox'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config lan_device 'dev_tv'\n\toption name 'Apple TV'\n\toption enabled '1'\n\toption ip '192.168.1.88'\n\toption policy 'bypass'\n";
check(common.atomic_write(conf_dir + '/nimbus', fip_uci_with_dev, 0644), 'seed fip_uci_with_dev');
check(common.write_state({
	state: 'running',
	effective: {
		dns_mode: 'singbox',
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] }
	},
	warnings: [ 'keep-existing-core-warning' ],
	last_error: null
}, state_file), 'seed state.json with active Fake-IP');

let rel_fip_add = lu.reload_access_control(null, list_opts);
let st_fip_add = common.read_state(state_file);
check(rel_fip_add.ok === true &&
	length(filter(rel_fip_add.warnings || [], (w) => index(w, 'direct-bypass LAN device policy') >= 0)) == 1 &&
	length(filter(st_fip_add.warnings || [], (w) => index(w, 'direct-bypass LAN device policy') >= 0)) == 1 &&
	index(st_fip_add.warnings || [], 'keep-existing-core-warning') >= 0,
	'reload_access_control emits and persists Fake-IP + bypass LAN device warning while preserving unrelated warnings');

let fip_uci_no_dev = replace(fip_uci_with_dev,
	"config lan_device 'dev_tv'\n\toption name 'Apple TV'\n\toption enabled '1'\n\toption ip '192.168.1.88'\n\toption policy 'bypass'\n",
	'');
check(common.atomic_write(conf_dir + '/nimbus', fip_uci_no_dev, 0644), 'remove bypass lan_device');
let rel_fip_del = lu.reload_access_control(null, list_opts);
let st_fip_del = common.read_state(state_file);
check(rel_fip_del.ok === true &&
	length(filter(rel_fip_del.warnings || [], (w) => index(w, 'direct-bypass LAN device policy') >= 0)) == 0 &&
	length(filter(st_fip_del.warnings || [], (w) => index(w, 'direct-bypass LAN device policy') >= 0)) == 0 &&
	index(st_fip_del.warnings || [], 'keep-existing-core-warning') >= 0,
	'deleting bypass lan_device clears stale Fake-IP warning from state.json without touching unrelated warnings');

// 15. access_cache.json metadata caching & lazy unreferenced source skip
check(common.atomic_write(local_dir + '/unused_big.txt', '1.0.1.0/24\n1.0.2.0/23\n223.5.5.5\n', 0644), 'seed unused_big.txt');
let cache_uci = uci_text +
	"\nconfig list_source 'unused_big'\n\toption name 'Unused Big'\n\toption type 'local'\n\toption format 'ip'\n\toption enabled '1'\n\toption filename 'unused_big.txt'\n";
check(common.atomic_write(conf_dir + '/nimbus', cache_uci, 0644), 'seed cache_uci with unreferenced unused_big');
let m_first = lu.collect_access_model(null, list_opts);
let access_cache_file = work_dir + '/access_cache.json';
check(fs.stat(access_cache_file) != null && (fs.stat(access_cache_file).mode & 0777) == 0600 &&
	m_first.source_entries.custom_direct.trusted === true,
	'collect_access_model writes 0600 access_cache.json and marks parsed active source_entries as trusted');
let m_second = lu.collect_access_model(null, list_opts);
let unused_src_meta = filter(m_second.sources, (s) => s.id == 'unused_big')[0];
check(m_second.source_entries.unused_big.lazy === true && unused_src_meta?.v4_count == 3,
	'subsequent collect_access_model lazily skips parsing unreferenced list_source while preserving cached v4_count');
let st_fast = lu.get_access_status(null, list_opts);
check(st_fast.ok === true && filter(st_fast.sources, (s) => s.id == 'unused_big')[0]?.v4_count == 3,
	'get_access_status(need_entries=false) serves cached source counts without re-parsing files');

printf('test_list_updater.uc: %d assertions passed\n', passed);
