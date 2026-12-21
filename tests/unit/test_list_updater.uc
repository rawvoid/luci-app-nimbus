#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';
import * as nft from 'nft_manager';
import * as dns from 'dns_manager';
import * as ac from 'access_config';
import * as am from 'access_manager';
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

let strict_res = ac.parse_list_content(dirty_raw, { format: 'ip', family: 'auto', strict: true });
check(strict_res.ok === false && strict_res.code == common.ERR_VALIDATE_FAILED,
	'strict parse_list_content(format=ip) rejects dirty fixture containing domains, /0, reserved, and malformed lines');
check(length(strict_res.invalid_lines) == 10 && strict_res.invalid_count == 17,
	'parse_list_content caps invalid_lines at 10 while recording all 17 invalid IP lines');
check(strict_res.invalid_lines[0].line == 16 && strict_res.invalid_lines[0].text == 'baidu.com',
	'first invalid line in ip mode accurately identifies domain line 16');
check(strict_res.invalid_lines[2].line == 20 && strict_res.invalid_lines[2].text == '0.0.0.0/0',
	'invalid_lines accurately identifies 0.0.0.0/0 at line 20');

let clean_res = ac.clean_list_content(dirty_raw, { format: 'ip', family: 'auto' });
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
let dom_parsed = ac.parse_list_content(domain_sample, { format: 'domain', strict: true });
check(dom_parsed.ok === true && dom_parsed.format == 'domain' && dom_parsed.domain_count == 5 &&
	dom_parsed.domains[0] == 'ads.example.com' &&
	dom_parsed.domains[1] == 'tracker.example.net' &&
	dom_parsed.domains[2] == 'telemetry.vendor.org' &&
	dom_parsed.domains[3] == 'apple.com' &&
	dom_parsed.domains[4] == 'icloud.com',
	'parse_list_content(format=domain) parses plain, hosts, Adblock, wildcard, and ignores localhost');

let dom_bad = ac.parse_list_content('apple.com\n1.2.3.4\n-bad.domain.com\n', { format: 'domain', strict: true });
check(dom_bad.ok === false && dom_bad.invalid_count == 2 && dom_bad.invalid_lines[0].line == 2,
	'strict domain parser rejects raw IP addresses and malformed labels with line numbers');

// 3. HTML error page detection and family filtering ('ipv4' vs 'ipv6')
let html_res = ac.parse_list_content('1.0.1.0/24\r\n<!DOCTYPE html>\r\n<html><body>502 Bad Gateway</body></html>\r\n',
	{ format: 'ip', family: 'auto', strict: true });
check(html_res.ok === false && html_res.is_html === true && html_res.invalid_lines[0].line == 2,
	'HTML error page is rejected with accurate line number');
check(ac.clean_list_content('<html><body>error</body></html>', { format: 'domain' }).ok === false,
	'clean_list_content also rejects HTML error pages in domain mode');

let v4_only_bad = ac.parse_list_content('1.0.1.0/24\n2400:3200::/32\n', { format: 'ip', family: 'ipv4', strict: true });
check(v4_only_bad.ok === false && v4_only_bad.invalid_lines[0].line == 2,
	'ipv4-only list rejects IPv6 entry in strict mode');
let v6_only_ok = ac.parse_list_content('2400:3200::/32\r\n[2400:3200::2]:443\r\n', { format: 'ip', family: 'ipv6', strict: true });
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
	"config main 'global'\n\n" +
	"config dns 'dns'\n" +
	"\toption mode 'none'\n\n" +
	"config access 'access'\n" +
	"\toption enabled '1'\n" +
	"\toption default_policy 'proxy'\n" +
	"\toption lan_device_mode 'default_proxy'\n" +
	"\toption auto_update '1'\n" +
	"\toption update_cron '30 3 * * *'\n\n" +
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

check(state_store.write({ state: 'running', warnings: [], last_error: null }, state_file), 'seed running state');

let list_opts = {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	local_dir: local_dir,
	cache_dir: cache_dir,
	state_file: state_file,
	rules_file: rules_file,
	list_sets_file: list_sets_file,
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
let st_after = state_store.read(state_file);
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
	crontab_file: crontab_file
});
check(cron_built.ok === true && cron_built.want === true && cron_built.tag == lu.CRON_TAG &&
	index(cron_built.line || '', '30 3 * * *') == 0,
	'build_cron_line constructs valid list-sync cron descriptor');
let cron_default_built = lu.build_cron_line({
	global: { enabled: '1' },
	access: { auto_update: '1' }
}, {
	crontab_file: crontab_file
});
check(cron_default_built.ok === true && cron_default_built.want === true &&
	index(cron_default_built.line || '', '30 3 * * *') == 0,
	'build_cron_line falls back to 03:30 nightly default when update_cron is unset');
check(common.atomic_write(crontab_file, '0 2 * * * /usr/bin/other_job\n', 0600), 'seed crontab');
let cron_on = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_file: crontab_file,
	skip_reload: true
});
let cron_content = fs.readfile(crontab_file) || '';
check(cron_on.ok === true && cron_on.changed === true &&
	index(cron_content, '30 3 * * *') >= 0 &&
	index(cron_content, '# nimbus-list-sync') >= 0 &&
	index(cron_content, 'other_job') >= 0,
	'sync_cron writes # nimbus-list-sync while preserving unrelated crontab entries');

let cron_global_off = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_file: crontab_file,
	global_enabled: '0'
});
check(cron_global_off.ok === true &&
	index(fs.readfile(crontab_file) || '', '# nimbus-list-sync') < 0,
	'sync_cron removes # nimbus-list-sync when global.enabled=0');
check(lu.sync_cron(null, { uci_confdir: conf_dir, uci_savedir: save_dir, crontab_file: crontab_file }).ok === true,
	're-enable # nimbus-list-sync before auto_update=0 test');

let cron_off = lu.sync_cron(null, {
	uci_confdir: conf_dir,
	uci_savedir: save_dir,
	crontab_file: crontab_file,
	auto_update: '0'
});
let cron_off_txt = fs.readfile(crontab_file) || '';
check(cron_off.ok === true && cron_off.changed === true &&
	index(cron_off_txt, '# nimbus-list-sync') < 0,
	'sync_cron removes # nimbus-list-sync when auto_update=0');

// 8. Concurrent state transition during slow download & nimbus.lock serialization
let remote_payload_v2 = '# BGP export v2\n1.0.1.0/24\n223.5.5.5/32\n';
check(state_store.write({
	state: 'running',
	warnings: [ state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'before') ],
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
		state_store.write({
			state: 'stopped',
			warnings: [ state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'stopped-during-curl') ],
			core: { version: '1.14.4' },
			last_error: null
		}, state_file);
		let out_idx = index(argv, '-o');
		common.atomic_write(argv[out_idx + 1], remote_payload_v2, 0600);
		return 0;
	}
});
let st_conc = state_store.read(state_file);
check(upd_conc.ok === true && upd_conc.hot_reloaded === false && nft_called_after_stop == 0,
	'update_lists skips nft reload when state transitioned to stopped during download');
check(st_conc.state == 'stopped' &&
	st_conc.warnings[0]?.message == 'stopped-during-curl' &&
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
let rel_locked = am.reload_access_control(null, {
	...list_opts,
	lock_file: lock_path,
	lock_timeout_ms: 40
});
check(rel_locked.ok === false && rel_locked.code == common.ERR_LOCKED,
	'reload_access_control returns E_LOCKED when nimbus.lock is held');
common.release_lock(held_fh);

// 9. reload_access_control surfaces nft -f failure & preserves static_guard
check(state_store.write({ state: 'running', access: { enabled: true, v4_count: 99 } }, state_file),
	'seed running state before nft reload failure test');
let rel_fail = am.reload_access_control(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => ({ rc: 1, output: 'simulated nft syntax failure' })
});
check(rel_fail.ok === false && rel_fail.code == common.ERR_INTERNAL &&
	index(rel_fail.error, 'simulated nft syntax failure') >= 0,
	'reload_access_control propagates nft.apply_rules failure instead of swallowing it');
check(state_store.read(state_file)?.access?.v4_count == 99,
	'reload_access_control preserves previous state.json access count on nft failure');

check(state_store.write({
	state: 'lockdown',
	static_guard: true,
	access: { enabled: true, v4_count: 0, v6_count: 0, domain_count: 0 }
}, state_file), 'seed static_guard lockdown state');
let sg_reload_calls = 0;
let rel_sg = am.reload_access_control(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		sg_reload_calls++;
		return { rc: 1, output: 'should not run nft during static_guard' };
	}
});
check(rel_sg.ok === true && rel_sg.hot_reloaded === false && sg_reload_calls == 0,
	'reload_access_control skips live nft reload during static_guard lockdown');

check(state_store.write({
	state: 'waiting',
	static_guard: true,
	fail_open: false,
	access: { enabled: true, v4_count: 0, v6_count: 0, domain_count: 0 }
}, state_file), 'seed static_guard waiting state');
let rel_wait_sg = am.reload_access_control(null, {
	...list_opts,
	nft_dry_run: false,
	nft_runner: () => {
		sg_reload_calls++;
		return { rc: 1, output: 'should not run nft during waiting static_guard' };
	}
});
check(rel_wait_sg.ok === true && rel_wait_sg.hot_reloaded === false && sg_reload_calls == 0,
	'reload_access_control skips live nft reload during waiting state');

// 10. get_access_status, find_rules_using_list, and supernet CIDR poisoning protection
let acc_st = am.get_access_status(null, list_opts);
check(acc_st.ok === true &&
	acc_st.capabilities.dnsmasq_nftset === true &&
	length(acc_st.rules) == 3 &&
	length(acc_st.sources) == 3 &&
	acc_st.sources[2].id == 'ad_domains' &&
	acc_st.sources[2].used_by_rules[0] == 'r_ads',
	'get_access_status returns capabilities, ordered rules, and per-source used_by_rules');
check(length(ac.find_rules_using_list(common.uci_get_all('nimbus', conf_dir, save_dir), 'cn_ipv4')) == 1,
	'find_rules_using_list locates referencing access_rule');

for (let poison in [ '1.0.0.0/1', '128.0.0.0/1', '198.0.0.0/8', '172.0.0.0/8', '32.0.0.0/3', '1::/1', '8000::/1', '2000::/3', 'f000::/4' ]) {
	let pr = ac.parse_list_content(poison + '\n', { format: 'ip', family: 'auto', strict: true });
	check(pr.ok === false && pr.v4_count == 0 && pr.v6_count == 0,
		sprintf('parse_list_content rejects supernet/reserved-overlap CIDR %s', poison));
}
let masked_ok = ac.parse_list_content('1.0.1.99/24\n2400:3200::99/32\n', { format: 'ip', family: 'auto', strict: true });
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
check(state_store.write({ state: 'running', warnings: [], last_error: null }, state_file), 'reset running state for community list test');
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
	list_sets_file: dom_list_sets,
	acl_conf_dir: dom_acl_dir,
	dnsmasq_has_nftset: true,
	skip_dns_test: true,
	skip_dns_reload: true,
	nft_dry_run: false,
	nft_runner: dom_nft_runner
};

// 12a. Updating a remote domain list_source properly invalidates dom_<rule_id>_v4/v6 (r.id regression) while preserving unrelated dom_* sets
let dom_uci_1 =
	"config main 'global'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config list_source 'remote_dom'\n\toption name 'Remote Dom'\n\toption type 'url'\n\toption format 'domain'\n\toption enabled '1'\n\toption url 'https://example.com/doms.txt'\n\n" +
	"config access_rule 'r_rem_dom'\n\toption name 'Remote Dom Bypass'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'remote_dom'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_1, 0644), 'seed dom_uci_1');
check(state_store.write({ state: 'running', warnings: [], last_error: null }, dom_state_file), 'seed dom_state_file');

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
	"config main 'global'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\n" +
	"config access_rule 'r1'\n\toption name 'Sub Proxy'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'api.example.com'\n\toption policy 'proxy'\n\n" +
	"config access_rule 'r2'\n\toption name 'Parent Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'example.com'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_keep'\n\toption name 'Keep Bypass'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'keep.example.net'\n\toption policy 'bypass'\n";
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_order_a, 0644), 'seed dom_uci_order_a');
check(am.reload_access_control(null, dom_opts).ok === true, 'apply initial domain rule order (r1 above r2)');

// Swap r2 above r1
let dom_uci_order_b =
	"config main 'global'\n\n" +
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
let rel_reord = am.reload_access_control(null, dom_opts);
check(rel_reord.ok === true && rel_reord.hot_reloaded === true &&
	index(last_applied_live_nft, '93.184.216.10') < 0 &&
	index(last_applied_live_nft, '93.184.216.34') < 0 &&
	index(last_applied_live_nft, '8.8.4.4') >= 0,
	'reordering domain rules invalidates both shadowed r1 and uncarved r2 dom_* sets while preserving unrelated r_keep');

// 12c. Adding a subdomain block rule (ads.example.com -> block) ABOVE parent bypass rule (example.com -> bypass) MUST invalidate dom_r2_v4!
let dom_uci_carved_blk =
	"config main 'global'\n\n" +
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
check(am.reload_access_control(null, dom_opts).ok === true, 'apply baseline r2 + r_keep');

// Now insert r0_blk (ads.example.com -> block) above r2 (example.com -> bypass):
// Note: structural nftables script is 100% identical because domain block has no nftables set/rule, and r2.effective_domains is STILL ['example.com']!
check(common.atomic_write(dom_conf_dir + '/nimbus', dom_uci_carved_blk, 0644), 'insert r0_blk above r2');
live_dom_elems = {
	dom_r2_v4: '93.184.216.34',
	dom_r_keep_v4: '8.8.4.4'
};
last_applied_live_nft = '';
let rel_carved = am.reload_access_control(null, dom_opts);
check(rel_carved.ok === true && rel_carved.hot_reloaded === true &&
	index(last_applied_live_nft, '93.184.216.34') < 0 &&
	index(last_applied_live_nft, '8.8.4.4') >= 0,
	'adding subdomain block rule above parent bypass rule invalidates parent dom_r2_v4 despite unchanged effective_domains and structural rules');

// 13. curl -z URL change bypass & HTTP 304 empty/incompatible cache validation failure
let url_change_argv = null;
let dom_uci_new_url = replace(uci_text, 'https://example.com/chnroutes.txt', 'https://mirror.example.org/chnroutes-v2.txt');
check(common.atomic_write(conf_dir + '/nimbus', dom_uci_new_url, 0644), 'change cn_ipv4 URL in UCI');
check(state_store.write({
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
	state_store.read(state_file)?.list_meta?.cn_ipv4?.url == 'https://mirror.example.org/chnroutes-v2.txt',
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
	state_store.read(state_file)?.list_meta?.cn_ipv4?.status == 'failed',
	'HTTP 304 with 0 valid entries for current format fails cleanly instead of reporting status=unchanged');

// 14. Dynamic Fake-IP + bypass lan_device warnings added & cleared on reload_access_control
let fip_uci_with_dev =
	"config main 'global'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_singbox'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config lan_device 'dev_tv'\n\toption name 'Apple TV'\n\toption enabled '1'\n\toption ip '192.168.1.88'\n\toption policy 'bypass'\n";
check(common.atomic_write(conf_dir + '/nimbus', fip_uci_with_dev, 0644), 'seed fip_uci_with_dev');
check(state_store.write({
	state: 'running',
	effective: {
		dns_mode: 'dnsmasq_singbox',
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] }
	},
	warnings: [ state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'keep-existing-core-warning') ],
	last_error: null
}, state_file), 'seed state.json with active Fake-IP');

let rel_fip_add = am.reload_access_control(null, list_opts);
let st_fip_add = state_store.read(state_file);
check(rel_fip_add.ok === true &&
	length(filter(rel_fip_add.warnings || [], (w) => w.code == state_store.W_ACL_FAKEIP_BYPASS)) == 1 &&
	length(filter(st_fip_add.warnings || [], (w) => w.code == state_store.W_ACL_FAKEIP_BYPASS)) == 1 &&
	length(filter(st_fip_add.warnings || [], (w) => w.message == 'keep-existing-core-warning')) == 1,
	'reload_access_control emits and persists Fake-IP + bypass LAN device warning while preserving unrelated warnings');

let fip_uci_no_dev = replace(fip_uci_with_dev,
	"config lan_device 'dev_tv'\n\toption name 'Apple TV'\n\toption enabled '1'\n\toption ip '192.168.1.88'\n\toption policy 'bypass'\n",
	'');
check(common.atomic_write(conf_dir + '/nimbus', fip_uci_no_dev, 0644), 'remove bypass lan_device');
let rel_fip_del = am.reload_access_control(null, list_opts);
let st_fip_del = state_store.read(state_file);
check(rel_fip_del.ok === true &&
	length(filter(rel_fip_del.warnings || [], (w) => w.code == state_store.W_ACL_FAKEIP_BYPASS)) == 0 &&
	length(filter(st_fip_del.warnings || [], (w) => w.code == state_store.W_ACL_FAKEIP_BYPASS)) == 0 &&
	length(filter(st_fip_del.warnings || [], (w) => w.message == 'keep-existing-core-warning')) == 1,
	'deleting bypass lan_device clears stale Fake-IP warning from state.json without touching unrelated warnings');

// 15. access_cache.json metadata caching & lazy unreferenced source skip
check(common.atomic_write(local_dir + '/unused_big.txt', '1.0.1.0/24\n1.0.2.0/23\n223.5.5.5\n', 0644), 'seed unused_big.txt');
let cache_uci = uci_text +
	"\nconfig list_source 'unused_big'\n\toption name 'Unused Big'\n\toption type 'local'\n\toption format 'ip'\n\toption enabled '1'\n\toption filename 'unused_big.txt'\n";
check(common.atomic_write(conf_dir + '/nimbus', cache_uci, 0644), 'seed cache_uci with unreferenced unused_big');
let m_first = am.collect_access_model(null, list_opts);
let access_cache_file = work_dir + '/access_cache.json';
check(fs.stat(access_cache_file) != null && (fs.stat(access_cache_file).mode & 0777) == 0600 &&
	m_first.source_entries.custom_direct.trusted === true,
	'collect_access_model writes 0600 access_cache.json and marks parsed active source_entries as trusted');
let m_second = am.collect_access_model(null, list_opts);
let unused_src_meta = filter(m_second.sources, (s) => s.id == 'unused_big')[0];
let raw_acc_cache = common.read_json(access_cache_file);
check(m_second.source_entries.unused_big.trusted === false &&
	length(m_second.source_entries.unused_big.v4) == 0 &&
	unused_src_meta?.v4_count == 3 &&
	!exists(raw_acc_cache?.sources || {}, 'cn_ipv4_nonexistent'),
	'subsequent collect_access_model lazily skips parsing unreferenced list_source while preserving cached v4_count');
let st_fast = am.get_access_status(null, list_opts);
check(st_fast.ok === true && filter(st_fast.sources, (s) => s.id == 'unused_big')[0]?.v4_count == 3,
	'get_access_status(need_entries=false) serves cached source counts without re-parsing files');

// 16. Track 2 parser, cache slimming, dnsmasq stat signature & update_lists regressions

// 16.1 Greedy POSIX ERE // comment & ; comment stripping + Adblock unsafe modifier filtering + multi-alias hosts + /32 & /128 normalization
let comment_and_abp_sample =
	'// header // subheader\n' +
	'; leading semicolon // with slashes\n' +
	'example.com // a // b\n' +
	'sub.example.org ; first semi ; second semi\n' +
	'||safe1.example.net^\n' +
	'||safe2.example.net^$important,third-party,3p,doc,document,all\n' +
	'||skip1.example.net^$badfilter\n' +
	'||skip2.example.net^$important,badfilter\n' +
	'||skip3.example.net^$dnstype=SVCB\n' +
	'||skip4.example.net^$dnsrewrite=NOERROR;A;1.2.3.4\n' +
	'||skip5.example.net^$ctag=device_tv\n' +
	'127.0.0.1 localhost localhost.localdomain local broadcasthost\n' +
	'::1 localhost ip6-localhost ip6-loopback\n' +
	'0.0.0.0 alias1.example.io alias2.example.io # multi-alias hosts\n';

let p_strict_dom = ac.parse_list_content(comment_and_abp_sample, { format: 'domain', strict: true });
check(p_strict_dom.ok === true &&
	p_strict_dom.invalid_count == 0 &&
	p_strict_dom.ignored_count == 9 &&
	p_strict_dom.domain_count == 6 &&
	p_strict_dom.domains[0] == 'example.com' &&
	p_strict_dom.domains[1] == 'sub.example.org' &&
	p_strict_dom.domains[2] == 'safe1.example.net' &&
	p_strict_dom.domains[3] == 'safe2.example.net' &&
	p_strict_dom.domains[4] == 'alias1.example.io' &&
	p_strict_dom.domains[5] == 'alias2.example.io' &&
	!exists(p_strict_dom, 'cleaned_text') &&
	!exists(p_strict_dom, 'all_invalid_lines'),
	'strict domain parser strips // a // b, ignores unsafe Adblock modifiers ($badfilter/$dnstype/$dnsrewrite) & multi-alias localhost, and extracts multi-alias hosts');

let p_bad_hosts_alias = ac.parse_list_content('0.0.0.0 good.example.com -bad_alias\n', { format: 'domain', strict: true });
check(p_bad_hosts_alias.ok === false && p_bad_hosts_alias.invalid_count == 1 && p_bad_hosts_alias.domain_count == 0,
	'strict domain parser rejects multi-alias hosts line when any non-placeholder alias is invalid');

let p_host_cidr = ac.parse_list_content('223.5.5.5/32\n223.5.5.5\n2400:3200::1/128\n2400:3200::1\n1.0.1.0/24\n2400:3200::/32\n', {
	format: 'ip',
	family: 'auto',
	strict: true
});
check(p_host_cidr.ok === true &&
	p_host_cidr.v4_count == 2 && p_host_cidr.v4[0] == '223.5.5.5' && p_host_cidr.v4[1] == '1.0.1.0/24' &&
	p_host_cidr.v6_count == 2 && p_host_cidr.v6[0] == '2400:3200::1' && p_host_cidr.v6[1] == '2400:3200::/32',
	'classify_ip_token strips /32 and /128 host prefixes and deduplicates against bare host IPs');

// 16.2 save_local_list from_upload, unchanged skip, and metadata fields
let up_tmp = work_dir + '/upload_list.txt';
check(common.atomic_write(up_tmp, '# header\n8.8.8.8/32\n8.8.4.4\n', 0600), 'stage upload_list.txt');
let sv_up1 = lu.save_local_list('custom_direct.txt', null, {
	...list_opts,
	from_upload: true,
	upload_path: up_tmp,
	format: 'ip',
	family: 'auto',
	skip_reload: true
});
let st_custom_1 = fs.stat(local_dir + '/custom_direct.txt');
check(sv_up1.ok === true && sv_up1.changed === true &&
	fs.stat(up_tmp) == null &&
	sv_up1.total_lines == 3 && sv_up1.valid_count == 2 && sv_up1.v4_count == 2 && sv_up1.ignored_count == 1,
	'save_local_list(from_upload=true) validates, writes atomically, unlinks upload file, and returns line stats');

let sv_up2 = lu.save_local_list('custom_direct.txt', '# header\n8.8.8.8/32\n8.8.4.4\n', {
	...list_opts,
	format: 'ip',
	family: 'auto',
	skip_reload: true
});
let st_custom_2 = fs.stat(local_dir + '/custom_direct.txt');
check(sv_up2.ok === true && sv_up2.changed === false && st_custom_2.inode == st_custom_1.inode,
	'save_local_list skips atomic_write when content is unchanged');

// 16.3 update_lists all-failed batch ok:false + code/error, deleted/local list_meta non-resurrection, family drift on 304, & warnings propagation
let batch_fail_uci =
	"config main 'global'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_singbox'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config lan_device 'dev_tv'\n\toption name 'TV'\n\toption enabled '1'\n\toption ip '192.168.1.99'\n\toption policy 'bypass'\n\n" +
	"config list_source 'u1'\n\toption name 'U1'\n\toption type 'url'\n\toption format 'ip'\n\toption enabled '1'\n\toption family 'ipv4'\n\toption url 'https://example.com/u1.txt'\n\n" +
	"config list_source 'u2_del'\n\toption name 'U2 Del'\n\toption type 'url'\n\toption format 'ip'\n\toption enabled '1'\n\toption family 'ipv4'\n\toption url 'https://example.com/u2.txt'\n\n" +
	"config list_source 'u3_loc'\n\toption name 'U3 Local'\n\toption type 'local'\n\toption format 'ip'\n\toption enabled '1'\n\toption filename 'custom_direct.txt'\n\n" +
	"config access_rule 'r_u1'\n\toption name 'Rule U1'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'u1'\n\toption policy 'bypass'\n";
check(common.atomic_write(conf_dir + '/nimbus', batch_fail_uci, 0644), 'seed batch_fail_uci');
check(state_store.write({
	state: 'running',
	effective: {
		dns_mode: 'dnsmasq_singbox',
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] }
	},
	list_meta: {
		u2_del: { status: 'updated', v4_count: 5 },
		u3_loc: { status: 'updated', v4_count: 2 },
		ghost_old: { status: 'updated', v4_count: 1 }
	},
	warnings: []
}, state_file), 'seed state with stale/local/deleted list_meta');

let uci_without_u2 = replace(batch_fail_uci,
	"config list_source 'u2_del'\n\toption name 'U2 Del'\n\toption type 'url'\n\toption format 'ip'\n\toption enabled '1'\n\toption family 'ipv4'\n\toption url 'https://example.com/u2.txt'\n\n",
	'');

let upd_all_fail = lu.update_lists(null, {
	...list_opts,
	runner: (argv) => {
		// Delete u2_del while pre-lock downloads are failing -> failed u2_del must NOT resurrect in st.list_meta!
		common.atomic_write(conf_dir + '/nimbus', uci_without_u2, 0644);
		return 28;
	}
});
let st_after_all_fail = state_store.read(state_file);
check(upd_all_fail.ok === false &&
	upd_all_fail.all_succeeded === false &&
	upd_all_fail.code == common.ERR_NETWORK &&
	type(upd_all_fail.error) == 'string' && length(upd_all_fail.error) > 0,
	'update_lists batch returns ok=false with code & error when every target fails');
check(!exists(st_after_all_fail.list_meta || {}, 'u2_del') &&
	!exists(st_after_all_fail.list_meta || {}, 'u3_loc') &&
	!exists(st_after_all_fail.list_meta || {}, 'ghost_old') &&
	st_after_all_fail.list_meta?.u1?.status == 'failed',
	'update_lists prunes deleted and local sections from list_meta after merging failed pre-lock updates');

// Seed u1 with dual-stack payload under family='ipv4', then drift family='ipv4' -> 'auto' and return HTTP 304
let dual_stack_payload = '1.0.1.0/24\n2400:3200::/32\n';
let upd_u1_init = lu.update_lists('u1', {
	...list_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], dual_stack_payload, 0600);
		return 0;
	}
});
check(upd_u1_init.ok === true && upd_u1_init.results[0].v4_count == 1 && upd_u1_init.results[0].v6_count == 0 &&
	state_store.read(state_file)?.access?.v6_count == 0,
	'initial u1 update with family=ipv4 loads only IPv4 entry');

let uci_u1_auto = replace(uci_without_u2, "\toption family 'ipv4'\n", "\toption family 'auto'\n");
check(common.atomic_write(conf_dir + '/nimbus', uci_u1_auto, 0644), 'change u1 family from ipv4 to auto');
let drift_nft_cmds = [];
fs.unlink(list_sets_file);
fs.unlink(rules_file);
let upd_u1_304_drift = lu.update_lists('u1', {
	...list_opts,
	nft_dry_run: false,
	nft_runner: (argv) => {
		push(drift_nft_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: () => 0
});
let drift_rules_txt = fs.readfile(rules_file) || '';
let drift_tried_list_sets = (length(filter(drift_nft_cmds, (c) => index(c, 'list_sets.nft') >= 0)) > 0);
check(upd_u1_304_drift.ok === true &&
	upd_u1_304_drift.results[0].status == 'unchanged' &&
	upd_u1_304_drift.results[0].v6_count == 1 &&
	upd_u1_304_drift.hot_reloaded === true &&
	!drift_tried_list_sets &&
	index(drift_rules_txt, 'set src_u1_v4 {') >= 0 &&
	index(drift_rules_txt, 'set src_u1_v6 {') >= 0 &&
	state_store.read(state_file)?.access?.v6_count == 1,
	'changing list family (ipv4 -> auto) skips ip_sets_only and directly runs full table rebuild even on HTTP 304');

// Verify warnings propagation from reload_access_control in update_lists (domain update triggers full reload + Fake-IP warning)
let uci_dom_warn = uci_u1_auto +
	"\nconfig list_source 'u_dom'\n\toption name 'UDom'\n\toption type 'url'\n\toption format 'domain'\n\toption enabled '1'\n\toption url 'https://example.com/udom.txt'\n" +
	"config access_rule 'r_udom'\n\toption name 'R UDom'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'u_dom'\n\toption policy 'block'\n";
check(common.atomic_write(conf_dir + '/nimbus', uci_dom_warn, 0644), 'add u_dom for warnings propagation test');
let upd_dom_warn = lu.update_lists('u_dom', {
	...list_opts,
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], 'ads.warn.example\n', 0600);
		return 0;
	}
});
check(upd_dom_warn.ok === true &&
	type(upd_dom_warn.warnings) == 'array' &&
	length(filter(upd_dom_warn.warnings, (w) => w.code == state_store.W_ACL_FAKEIP_BYPASS)) == 1,
	'update_lists propagates warnings array from reload_access_control');

// 16.4 compute_dnsmasq_bin_sig & try_get_cached_dnsmasq_nftset invalidation via fs.stat
let mock_dnsmasq = work_dir + '/mock-dnsmasq';
let dns_cache_opts = {
	dnsmasq_bin: mock_dnsmasq,
	state_file: state_file,
	write_cache: true
};
fs.unlink(mock_dnsmasq);
let miss_none = dns.try_get_cached_dnsmasq_nftset(dns_cache_opts);
check(miss_none.hit === true && miss_none.nftset === false && dns.compute_dnsmasq_bin_sig(dns_cache_opts) === null,
	'missing dnsmasq binary returns sig=null and nftset=false');

check(common.atomic_write(mock_dnsmasq, '#!/bin/sh\necho "Dnsmasq version 2.90"\necho "Compile time options: IPv6 GNU-getopt no-DBus"\n', 0755),
	'create mock minimal dnsmasq without nftset');
check(dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).hit === false,
	'installing minimal dnsmasq invalidates null dnsmasq_sig cache');
check(dns.resolve_dnsmasq_nftset(dns_cache_opts) === false &&
	dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).hit === true &&
	dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).nftset === false,
	'resolve_dnsmasq_nftset probes minimal dnsmasq and caches nftset=false with binary stat sig');

check(common.atomic_write(mock_dnsmasq, '#!/bin/sh\necho "Dnsmasq version 2.90 (full)"\necho "Compile time options: IPv6 GNU-getopt no-DBus nftset"\n', 0755),
	'replace mock dnsmasq with dnsmasq-full supporting nftset');
check(dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).hit === false,
	'replacing dnsmasq with dnsmasq-full immediately invalidates cached dnsmasq_sig via fs.stat');
check(dns.resolve_dnsmasq_nftset(dns_cache_opts) === true &&
	dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).hit === true &&
	dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).nftset === true,
	'resolve_dnsmasq_nftset re-probes dnsmasq-full and caches nftset=true');

fs.unlink(mock_dnsmasq);
check(dns.try_get_cached_dnsmasq_nftset(dns_cache_opts).nftset === false,
	'removing dnsmasq-full immediately invalidates nftset=true back to false');

// Verify collect_access_model(ip_sets_only=true) skips parsing cached active domain list files while preserving summary.domain_count
let ip_only_model = am.collect_access_model(null, { ...list_opts, ip_sets_only: true });
check(ip_only_model.source_entries.u_dom.trusted === false &&
	length(ip_only_model.source_entries.u_dom.domains) == 0 &&
	ip_only_model.summary.domain_count == 1,
	'collect_access_model(ip_sets_only=true) skips reading cached active domain list while preserving summary.domain_count');

// 17. Verify reload_access_control strips stale "no valid non-loopback upstream DNS" warning once upstream DNS is available
check(state_store.write({
	state: 'running',
	warnings: [
		state_store.make_warning(state_store.W_ACL_NO_DIRECT_DNS, state_store.SCOPE_ACL,
			'dns.mode="dnsmasq_singbox" is active with domain bypass rules, but no valid non-loopback upstream DNS server was found; domain bypass rules may receive Fake-IPs'),
		state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'unrelated-warning')
	],
	last_error: null
}, state_file), 'seed state.json with stale upstream DNS ACL warning');
let rel_clr_warn = am.reload_access_control(null, {
	...list_opts,
	wan_dns_servers: [ '202.96.128.86' ]
});
let st_clr_warn = state_store.read(state_file);
check(rel_clr_warn.ok === true &&
	length(filter(st_clr_warn.warnings || [], (w) => w.code == state_store.W_ACL_NO_DIRECT_DNS)) == 0 &&
	length(filter(st_clr_warn.warnings || [], (w) => w.message == 'unrelated-warning')) == 1,
	'reload_access_control strips stale no-valid-non-loopback-upstream-DNS warning while keeping unrelated warnings');

// 18. Single-family IP list ip_sets_only hot-reload, first-download fast-path, and schema drift full rebuild
let fam_dir = work_dir + '/fam_hot';
let fam_conf = fam_dir + '/etc_config';
let fam_save = fam_dir + '/tmp_uci';
let fam_cache = fam_dir + '/cache';
let fam_local = fam_dir + '/local';
let fam_acl_dir = fam_dir + '/dnsmasq.d';
for (let d in [ fam_dir, fam_conf, fam_save, fam_cache, fam_local, fam_acl_dir ])
	check(common.ensure_dir(d, 0755), 'create ' + d);
check(common.atomic_write(fam_conf + '/dhcp', "config dnsmasq\n\toption cachesize '1000'\n", 0644), 'seed fam dhcp uci');

let fam_uci_v4 =
	"config main 'global'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv4'\n\toption enabled '1'\n\toption url 'https://example.com/v4.txt'\n\n" +
	"config list_source 'only_v6'\n\toption name 'Only V6'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv6'\n\toption enabled '1'\n\toption url 'https://example.com/v6.txt'\n\n" +
	"config list_source 'both_auto'\n\toption name 'Auto'\n\toption type 'local'\n\toption format 'ip'\n\toption family 'auto'\n\toption enabled '1'\n\toption filename 'both.txt'\n\n" +
	"config access_rule 'r_v4'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'only_v4'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_v6'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'only_v6'\n\toption policy 'bypass'\n\n" +
	"config access_rule 'r_auto'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'both_auto'\n\toption policy 'bypass'\n";
check(common.atomic_write(fam_conf + '/nimbus', fam_uci_v4, 0644), 'write fam_hot nimbus uci');
check(common.atomic_write(fam_local + '/both.txt', '1.0.8.0/24\n2408:8000::/20\n', 0644), 'write both.txt');
check(common.atomic_write(fam_cache + '/only_v6.txt', '2400:3200::/32\n', 0644), 'seed only_v6 cache');

let fam_state = fam_dir + '/state.json';
let fam_rules = fam_dir + '/rules.nft';
let fam_list_sets = fam_dir + '/list_sets.nft';
let fam_opts = {
	uci_confdir: fam_conf,
	uci_savedir: fam_save,
	local_dir: fam_local,
	cache_dir: fam_cache,
	state_file: fam_state,
	rules_file: fam_rules,
	list_sets_file: fam_list_sets,
	acl_conf_dir: fam_acl_dir,
	dnsmasq_has_nftset: true,
	skip_dns_test: true,
	skip_dns_reload: true,
	nft_dry_run: false
};

// First download (prev_meta == null) MUST stay on ip_sets_only fast-path and only emit single-family sets!
check(state_store.write({ state: 'running', warnings: [], last_error: null }, fam_state), 'seed clean running state without list_meta');
let first_dl_cmds = [];
let first_dl = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(first_dl_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.1.0/24\n2400:3200::/32\n', 0600);
		return 0;
	}
});
let fam_sets_txt = fs.readfile(fam_list_sets) || '';
check(first_dl.ok === true && first_dl.hot_reloaded === true &&
	fs.stat(fam_rules) == null && fs.stat(fam_list_sets) != null &&
	length(first_dl_cmds) == 1 && index(first_dl_cmds[0], 'list_sets.nft') >= 0 &&
	index(fam_sets_txt, 'flush set inet nimbus src_only_v4_v4') >= 0 &&
	index(fam_sets_txt, 'src_only_v4_v6') < 0 &&
	index(fam_sets_txt, 'flush set inet nimbus src_only_v6_v6') >= 0 &&
	index(fam_sets_txt, 'src_only_v6_v4') < 0 &&
	index(fam_sets_txt, 'flush set inet nimbus src_both_auto_v4') >= 0 &&
	index(fam_sets_txt, 'flush set inet nimbus src_both_auto_v6') >= 0,
	'first download (prev_meta == null) uses ip_sets_only and flushes only declared single-family sets');

// Failed first download (prev_meta has status=failed but no family/format) -> retry still uses ip_sets_only
check(state_store.write({
	state: 'running',
	list_meta: { only_v4: { status: 'failed', error: 'timeout' } },
	warnings: [],
	last_error: null
}, fam_state), 'seed failed-only list_meta without prior schema');
fs.unlink(fam_list_sets);
let retry_cmds = [];
let retry_dl = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(retry_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.2.0/24\n', 0600);
		return 0;
	}
});
check(retry_dl.ok === true && fs.stat(fam_rules) == null &&
	length(retry_cmds) == 1 && index(retry_cmds[0], 'list_sets.nft') >= 0,
	'retry after initial download failure (no prior family/format) keeps ip_sets_only fast-path');

// Existing source with prev_meta.family='ipv4' changed to 'auto' -> skips ip_sets_only and runs full table rebuild
let fam_uci_drifted = replace(fam_uci_v4, "list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv4'",
	"list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'auto'");
check(common.atomic_write(fam_conf + '/nimbus', fam_uci_drifted, 0644), 'drift only_v4 family from ipv4 to auto');
let schema_drift_cmds = [];
let schema_drift = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(schema_drift_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.2.0/24\n2400:3200::/32\n', 0600);
		return 0;
	}
});
let drifted_rules_txt = fs.readfile(fam_rules) || '';
check(schema_drift.ok === true && schema_drift.hot_reloaded === true &&
	length(filter(schema_drift_cmds, (c) => index(c, 'list_sets.nft') >= 0)) == 0 &&
	index(drifted_rules_txt, 'set src_only_v4_v4 {') >= 0 &&
	index(drifted_rules_txt, 'set src_only_v4_v6 {') >= 0 &&
	index(drifted_rules_txt, 'set src_only_v6_v4 {') < 0,
	'existing source family drift (ipv4 -> auto) skips ip_sets_only and directly rebuilds full table with both families');

// 19. ip_sets_only fallback to full reload MUST re-collect domain lists so dnsmasq 99-nimbus-acl.conf is never wiped!
let fb_uci = fam_uci_v4 +
	"\nconfig list_source 'dom_keep'\n\toption name 'Dom Keep'\n\toption type 'local'\n\toption format 'domain'\n\toption enabled '1'\n\toption filename 'dom_keep.txt'\n\n" +
	"config access_rule 'r_dom_keep'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'dom_keep'\n\toption policy 'bypass'\n";
check(common.atomic_write(fam_conf + '/nimbus', fb_uci, 0644), 'add active domain_list to fam_hot uci');
check(common.atomic_write(fam_local + '/dom_keep.txt', 'keep.example.org\n', 0644), 'write dom_keep.txt');
fs.unlink(fam_rules);
fs.unlink(fam_list_sets);
let fb_rl = am.reload_access_control(null, {
	...fam_opts,
	ip_sets_only: true,
	nft_runner: (argv) => {
		let joined = join(' ', argv);
		if (index(joined, 'list_sets.nft') >= 0)
			return { rc: 1, output: 'Error: No such file or directory' };
		return { rc: 0, output: '' };
	}
});
let fb_acl_conf = fs.readfile(fam_acl_dir + '/99-nimbus-acl.conf') || '';
check(fb_rl.ok === true && fb_rl.hot_reloaded === true &&
	index(fb_acl_conf, 'keep.example.org') >= 0,
	'ip_sets_only fallback to full reload re-collects domain lists and preserves 99-nimbus-acl.conf');

// 20. Format drift from domain -> ip WITH new content (changed=true) MUST still trigger full rebuild (not ip_sets_only)
check(state_store.write({
	state: 'running',
	list_meta: { only_v4: { format: 'domain', family: 'auto', sha256: 'oldhash' } },
	warnings: [],
	last_error: null
}, fam_state), 'seed prior domain metadata for only_v4');
fs.unlink(fam_rules);
fs.unlink(fam_list_sets);
let fmt_drift_cmds = [];
let fmt_drift = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(fmt_drift_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.9.0/24\n', 0600);
		return 0;
	}
});
check(fmt_drift.ok === true && fmt_drift.hot_reloaded === true &&
	length(filter(fmt_drift_cmds, (c) => index(c, 'list_sets.nft') >= 0)) == 0 &&
	fs.stat(fam_rules) != null,
	'format drift (domain -> ip) with changed content disables ip_sets_only and runs full rebuild');

// 21. Reverse drift cases: shrinking family (auto -> ipv4) and format (ip -> domain) both skip ip_sets_only
let uci_shrink_v4 = replace(fam_uci_drifted,
	"list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'auto'",
	"list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv4'");
check(common.atomic_write(fam_conf + '/nimbus', uci_shrink_v4, 0644), 'shrink only_v4 family from auto back to ipv4');
check(state_store.write({
	state: 'running',
	list_meta: { only_v4: { format: 'ip', family: 'auto', sha256: 'oldhash2' } },
	warnings: [],
	last_error: null
}, fam_state), 'seed prior auto family metadata for shrink test');
fs.unlink(fam_rules);
let shrink_cmds = [];
let shrink_res = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(shrink_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], '1.0.10.0/24\n', 0600);
		return 0;
	}
});
let shrink_rules_txt = fs.readfile(fam_rules) || '';
check(shrink_res.ok === true && shrink_res.hot_reloaded === true &&
	length(filter(shrink_cmds, (c) => index(c, 'list_sets.nft') >= 0)) == 0 &&
	index(shrink_rules_txt, 'set src_only_v4_v4 {') >= 0 &&
	index(shrink_rules_txt, 'set src_only_v4_v6 {') < 0,
	'shrinking family drift (auto -> ipv4) skips ip_sets_only and removes stale v6 set via full rebuild');

let uci_ip_to_dom = replace(uci_shrink_v4,
	"list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv4'",
	"list_source 'only_v4'\n\toption name 'Only V4'\n\toption type 'url'\n\toption format 'domain'\n\toption family 'auto'");
check(common.atomic_write(fam_conf + '/nimbus', uci_ip_to_dom, 0644), 'change only_v4 format from ip to domain');
fs.unlink(fam_rules);
let ip2dom_cmds = [];
let ip2dom_res = lu.update_lists('only_v4', {
	...fam_opts,
	nft_runner: (argv) => {
		push(ip2dom_cmds, join(' ', argv));
		return { rc: 0, output: '' };
	},
	runner: (argv) => {
		common.atomic_write(argv[index(argv, '-o') + 1], 'migrated.example.net\n', 0600);
		return 0;
	}
});
check(ip2dom_res.ok === true && ip2dom_res.hot_reloaded === true &&
	length(filter(ip2dom_cmds, (c) => index(c, 'list_sets.nft') >= 0)) == 0 &&
	index(fs.readfile(fam_acl_dir + '/99-nimbus-acl.conf') || '', 'migrated.example.net') >= 0,
	'format drift (ip -> domain) disables ip_sets_only, rebuilds full table, and syncs dnsmasq');

// 22. Live nft -f integration: ip_sets_only flushes ONLY sets declared in rules.nft (v4-only output_proxy + auto ip_list, and short_circuit_bypass)
let live_nft_bin = getenv('NFT_BIN') || '/usr/sbin/nft';
let live_uci_out =
	"config main 'global'\n\toption proxy_local '1'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'bypass'\n\toption lan_device_mode 'default_bypass'\n\n" +
	"config list_source 'both_auto'\n\toption name 'Auto'\n\toption type 'local'\n\toption format 'ip'\n\toption family 'auto'\n\toption enabled '1'\n\toption filename 'both.txt'\n\n" +
	"config access_rule 'r_auto'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'both_auto'\n\toption policy 'bypass'\n";
check(common.atomic_write(fam_conf + '/nimbus', live_uci_out, 0644), 'write live v4-only output_proxy uci');
check(state_store.write({
	state: 'running',
	effective: { fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] } },
	warnings: [],
	last_error: null
}, fam_state), 'seed running state with v4-only fakeip');
let live_full = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin });
check(live_full.ok === true &&
	index(fs.readfile(fam_rules) || '', 'set src_both_auto_v4 {') >= 0 &&
	index(fs.readfile(fam_rules) || '', 'set src_both_auto_v6 {') < 0,
	'live nft apply_rules declares only src_both_auto_v4 under v4-only output proxy');
check(common.atomic_write(fam_local + '/both.txt', '1.0.9.0/24\n2408:8000::/20\n', 0644), 'update both.txt');
let live_hot = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, ip_sets_only: true });
let live_list_txt = fs.readfile(fam_list_sets) || '';
check(live_hot.ok === true && live_hot.hot_reloaded === true &&
	index(live_list_txt, 'flush set inet nimbus src_both_auto_v4') >= 0 &&
	index(live_list_txt, 'src_both_auto_v6') < 0,
	'live nft ip_sets_only succeeds with zero ENOENT by flushing only declared src_both_auto_v4');

// Under short_circuit_bypass (no fakeip, no output proxy), live ip_sets_only sees 0 declared src_* sets and stays no-op without failing
check(state_store.write({ state: 'running', effective: { fakeip: { ipv4: [], ipv6: [] } }, warnings: [], last_error: null }, fam_state),
	'seed running state without fakeip for short_circuit_bypass live check');
let live_sc_full = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin });
fs.unlink(fam_list_sets);
let live_sc_hot = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, ip_sets_only: true });
check(live_sc_full.ok === true && live_sc_hot.ok === true && live_sc_hot.hot_reloaded === false &&
	fs.stat(fam_list_sets) == null,
	'live nft ip_sets_only under short_circuit_bypass cleanly no-ops when zero src_* sets are declared');
// 23. reload_access_control pins live state.topology and state.effective.proxy_local against unreloaded network/UCI drift
// 23a. Live main + proxy_local=true, network edited to side (lan.gateway) & UCI proxy_local=0 before service reload
let drift_uci_off =
	"config main 'global'\n\toption proxy_local '0'\n\n" +
	"config dns 'dns'\n\toption mode 'none'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'bypass'\n\toption lan_device_mode 'default_bypass'\n\n" +
	"config list_source 'both_auto'\n\toption name 'Auto'\n\toption type 'local'\n\toption format 'ip'\n\toption family 'auto'\n\toption enabled '1'\n\toption filename 'both.txt'\n\n" +
	"config access_rule 'r_auto'\n\toption enabled '1'\n\toption match_type 'list'\n\toption proto 'all'\n\toption list_id 'both_auto'\n\toption policy 'bypass'\n";
check(common.atomic_write(fam_conf + '/nimbus', drift_uci_off, 0644), 'write pending UCI edit (proxy_local=0)');
check(common.atomic_write(fam_conf + '/network',
	"config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.2'\n\toption netmask '255.255.255.0'\n\toption gateway '192.168.1.1'\n",
	0644), 'write pending network drift (side via lan.gateway)');
check(state_store.write({
	state: 'running',
	topology: 'main',
	effective: {
		proxy_local: true,
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] }
	},
	warnings: [],
	last_error: null
}, fam_state), 'seed live running state (topology=main, effective.proxy_local=true)');
let pin_full_1 = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, skip_ubus: true });
let pin_rules_1 = fs.readfile(fam_rules) || '';
check(pin_full_1.ok === true &&
	index(pin_rules_1, 'set wan_v4 {') >= 0 &&
	index(pin_rules_1, 'chain output_side_v6 {') < 0 &&
	index(pin_rules_1, 'chain output_tcp {') >= 0 &&
	index(pin_rules_1, 'set src_both_auto_v4 {') >= 0,
	'reload_access_control full rebuild honors live state topology=main & proxy_local=true over unreloaded side network & proxy_local=0');
check(common.atomic_write(fam_local + '/both.txt', '1.0.11.0/24\n2408:8000::/20\n', 0644), 'update both.txt for pinned ip_sets_only');
fs.unlink(fam_list_sets);
let pin_hot_1 = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, skip_ubus: true, ip_sets_only: true });
let pin_list_1 = fs.readfile(fam_list_sets) || '';
check(pin_hot_1.ok === true && pin_hot_1.hot_reloaded === true &&
	index(pin_list_1, 'flush set inet nimbus src_both_auto_v4') >= 0 &&
	index(pin_list_1, '1.0.11.0/24') >= 0,
	'reload_access_control ip_sets_only honors live effective.proxy_local=true and still refreshes src_both_auto_v4 after UCI proxy_local=0');

// 23b. Reverse: live side + proxy_local=false, network edited to main (static without gateway) & UCI proxy_local=1 before service reload
let drift_uci_on = replace(drift_uci_off, "option proxy_local '0'", "option proxy_local '1'");
check(common.atomic_write(fam_conf + '/nimbus', drift_uci_on, 0644), 'write pending UCI edit (proxy_local=1)');
check(common.atomic_write(fam_conf + '/network',
	"config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.1.1'\n\toption netmask '255.255.255.0'\n",
	0644), 'write pending network drift (main static lan)');
check(state_store.write({
	state: 'running',
	topology: 'side',
	effective: {
		proxy_local: false,
		fakeip: { ipv4: [ '198.18.0.0/15' ], ipv6: [] }
	},
	warnings: [],
	last_error: null
}, fam_state), 'seed live running state (topology=side, effective.proxy_local=false)');
let pin_full_2 = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, skip_ubus: true });
let pin_rules_2 = fs.readfile(fam_rules) || '';
check(pin_full_2.ok === true &&
	index(pin_rules_2, 'set wan_v4 {') < 0 &&
	index(pin_rules_2, 'chain output_side_v6 {') >= 0 &&
	index(pin_rules_2, 'chain output_tcp {') < 0 &&
	index(pin_rules_2, 'set src_both_auto_v4 {') < 0,
	'reload_access_control full rebuild honors live state topology=side & proxy_local=false over unreloaded main network & proxy_local=1');
fs.unlink(fam_list_sets);
let pin_hot_2 = am.reload_access_control(null, { ...fam_opts, nft_bin: live_nft_bin, skip_ubus: true, ip_sets_only: true });
check(pin_hot_2.ok === true && pin_hot_2.hot_reloaded === false &&
	fs.stat(fam_list_sets) == null,
	'reload_access_control ip_sets_only honors live effective.proxy_local=false and stays no-op without ENOENT after UCI proxy_local=1');

check(nft.delete_table({ nft_bin: live_nft_bin }).ok === true, 'clean up live list_updater nft table');

// 24. reload_access_control gates port-53 WAN DNS bypass in output_tcp strictly on pre_compiled.uses_direct_dns
let dd_dir = work_dir + '/direct_dns_gate';
check(common.ensure_dir(dd_dir, 0755) && common.ensure_dir(dd_dir + '/acl_d', 0755), 'create dd_dir');
let dd_resolv = dd_dir + '/resolv.conf.auto';
check(common.atomic_write(dd_resolv, 'nameserver 202.96.128.86\n', 0644), 'seed dd_resolv');
let dd_uci_blk =
	"config main 'global'\n\toption proxy_local '1'\n\n" +
	"config dns 'dns'\n\toption mode 'dnsmasq_singbox'\n\n" +
	"config access 'access'\n\toption enabled '1'\n\toption default_policy 'proxy'\n\toption lan_device_mode 'default_proxy'\n\n" +
	"config access_rule 'r_blk'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'ads.example.com'\n\toption policy 'block'\n";
check(common.atomic_write(fam_conf + '/nimbus', dd_uci_blk, 0644), 'write dd_uci_blk (no domain bypass)');
check(state_store.write({
	state: 'running',
	topology: 'main',
	effective: { proxy_local: true },
	warnings: [],
	last_error: null
}, fam_state), 'seed running state for direct_dns gate test');
let dd_rules_file = dd_dir + '/rules.nft';
let dd_opts = {
	uci_confdir: fam_conf,
	uci_savedir: fam_save,
	state_file: fam_state,
	rules_file: dd_rules_file,
	acl_conf_dir: dd_dir + '/acl_d',
	resolv_auto_path: dd_resolv,
	dnsmasq_has_nftset: true,
	skip_dns_reload: true,
	skip_dns_test: true,
	skip_ubus: true,
	nft_bin: live_nft_bin,
	nft_dry_run: true,
	skip_lock: true
};
let dd_res_no_byp = am.reload_access_control(null, dd_opts);
check(dd_res_no_byp.ok === true && index(fs.readfile(dd_rules_file) || '', '202.96.128.86 tcp dport 53') < 0,
	'reload_access_control does NOT emit port-53 WAN DNS bypass when no domain bypass rules exist');

let dd_uci_byp = dd_uci_blk +
	"\nconfig access_rule 'r_byp'\n\toption enabled '1'\n\toption match_type 'domain'\n\toption proto 'all'\n\tlist domains 'cn.example.com'\n\toption policy 'bypass'\n";
check(common.atomic_write(fam_conf + '/nimbus', dd_uci_byp, 0644), 'write dd_uci_byp (with domain bypass)');
let dd_res_with_byp = am.reload_access_control(null, dd_opts);
let st_with_byp = state_store.read(fam_state);
check(dd_res_with_byp.ok === true &&
	index(fs.readfile(dd_rules_file) || '', '202.96.128.86 tcp dport 53 return') >= 0 &&
	index(fs.readfile(dd_rules_file) || '', '202.96.128.86 udp dport 53') >= 0 &&
	st_with_byp?.effective?.acl_uses_direct_dns === true &&
	st_with_byp?.effective?.acl_direct_dns == '202.96.128.86',
	'reload_access_control emits port-53 WAN DNS bypass and records acl_uses_direct_dns/acl_direct_dns when domain bypass exists');

// Regression: disabling the last domain bypass rule when state.json had acl_uses_direct_dns=true & acl_direct_dns='202.96.128.86'
// MUST remove the 202.96.128.86 :53 bypass rule from rules.nft and clear state.json fields!
let dd_uci_byp_disabled = replace(dd_uci_byp,
	"config access_rule 'r_byp'\n\toption enabled '1'",
	"config access_rule 'r_byp'\n\toption enabled '0'");
check(common.atomic_write(fam_conf + '/nimbus', dd_uci_byp_disabled, 0644), 'disable last domain bypass rule');
let dd_res_dis = am.reload_access_control(null, dd_opts);
let dd_rules_dis = fs.readfile(dd_rules_file) || '';
let st_after_dis = state_store.read(fam_state);
check(dd_res_dis.ok === true &&
	index(dd_rules_dis, '202.96.128.86') < 0 &&
	st_after_dis?.effective?.acl_uses_direct_dns === false &&
	st_after_dis?.effective?.acl_direct_dns === null,
	'reload_access_control removes stale :53 WAN DNS bypass rule and clears state.effective.acl_* when last domain bypass rule is disabled');

// Also verify deleting the last domain bypass rule from a state with acl_uses_direct_dns=true & acl_direct_dns='202.96.128.86'
check(state_store.write({
	state: 'running',
	topology: 'main',
	effective: {
		proxy_local: true,
		acl_uses_direct_dns: true,
		acl_direct_dns: '202.96.128.86'
	},
	warnings: [],
	last_error: null
}, fam_state), 'seed running state with prior acl_uses_direct_dns=true and acl_direct_dns=202.96.128.86');
check(common.atomic_write(fam_conf + '/nimbus', dd_uci_blk, 0644), 'delete last domain bypass rule');
let dd_res_del = am.reload_access_control(null, dd_opts);
let dd_rules_del = fs.readfile(dd_rules_file) || '';
let st_after_del = state_store.read(fam_state);
check(dd_res_del.ok === true &&
	index(dd_rules_del, '202.96.128.86') < 0 &&
	st_after_del?.effective?.acl_uses_direct_dns === false &&
	st_after_del?.effective?.acl_direct_dns === null,
	'reload_access_control removes stale :53 WAN DNS bypass rule and clears state.effective.acl_* when last domain bypass rule is deleted');

// Post-reboot regression: missing list_meta in tmpfs state.json + HTTP 304 must NOT trigger spurious reload
let pr_dir = work_dir + '/post_reboot_304';
let pr_conf = pr_dir + '/conf';
let pr_save = pr_dir + '/save';
let pr_cache = pr_dir + '/cache';
let pr_state = pr_dir + '/state.json';
let pr_lock = pr_dir + '/nimbus.lock';
common.ensure_dir(pr_conf, 0755);
common.ensure_dir(pr_save, 0755);
common.ensure_dir(pr_cache, 0755);
check(common.atomic_write(pr_conf + '/nimbus',
	"config list_source 'pr_src'\n\toption name 'PR'\n\toption type 'url'\n\toption format 'ip'\n\toption family 'ipv4'\n\toption enabled '1'\n\toption url 'https://example.com/pr.txt'\n",
	0644), 'write post-reboot list_source UCI');
check(common.atomic_write(pr_cache + '/pr_src.txt', '1.1.1.1/32\n', 0644), 'seed cached pr_src.txt');
check(state_store.write({ state: 'running', warnings: [], last_error: null }, pr_state), 'seed tmpfs state without list_meta');
let pr_reloads = 0;
let pr_res = lu.update_lists('pr_src', {
	uci_confdir: pr_conf,
	uci_savedir: pr_save,
	cache_dir: pr_cache,
	state_file: pr_state,
	lock_file: pr_lock,
	fetcher: () => ({ ok: true, rc: 0 }),
	on_reload: () => { pr_reloads++; return true; }
});
check(pr_res.ok === true && pr_res.hot_reloaded === false && pr_res.dns_reloaded === false && pr_reloads == 0 &&
	pr_res.results?.[0]?.status == 'unchanged',
	'update_lists skips spurious reload on HTTP 304 when state.json lacks list_meta after reboot');

// No-op update_lists with zero enabled url sources returns early without writing state.json
let noop_conf = pr_dir + '/noop_conf';
let noop_state = pr_dir + '/noop_state.json';
common.ensure_dir(noop_conf, 0755);
check(common.atomic_write(noop_conf + '/nimbus', "config access 'access'\n\toption enabled '1'\n", 0644), 'write empty list_source UCI');
let noop_res = lu.update_lists(null, { uci_confdir: noop_conf, uci_savedir: pr_save, state_file: noop_state, lock_file: pr_lock });
check(noop_res.ok === true && noop_res.all_succeeded === true && noop_res.hot_reloaded === false &&
	noop_res.dns_reloaded === false && length(noop_res.results) == 0 && fs.stat(noop_state) == null,
	'update_lists with zero targets returns early without creating state.json');

// Local list_source rename preserves file contents, rejects existing target, and validates old file on format change
let rn_dir = work_dir + '/list_rename';
let rn_conf = rn_dir + '/conf';
let rn_save = rn_dir + '/save';
let rn_local = rn_dir + '/local';
let rn_cache = rn_dir + '/cache';
common.ensure_dir(rn_conf, 0755);
common.ensure_dir(rn_save, 0755);
common.ensure_dir(rn_local, 0755);
common.ensure_dir(rn_cache, 0755);
check(common.atomic_write(rn_conf + '/nimbus',
	"config list_source 'rn1'\n\toption name 'RN1'\n\toption type 'local'\n\toption format 'ip'\n\toption family 'ipv4'\n\toption enabled '1'\n\toption filename 'old.txt'\n",
	0644), 'write local list_source UCI for rename test');
check(common.atomic_write(rn_local + '/old.txt', '10.10.10.0/24\n', 0644), 'seed old.txt');
check(common.atomic_write(rn_local + '/taken.txt', '10.20.20.0/24\n', 0644), 'seed taken.txt');
let rn_opts = { uci_confdir: rn_conf, uci_savedir: rn_save, local_dir: rn_local, cache_dir: rn_cache };
let rn_conflict = am.prepare_list_source_save({
	section_id: 'rn1', name: 'RN1', type: 'local', format: 'ip', family: 'ipv4', filename: 'taken.txt'
}, rn_opts);
check(rn_conflict.ok === false && rn_conflict.code == common.ERR_CONFLICT,
	'prepare_list_source_save rejects rename when destination file already exists');

let rn_fmt_change = am.prepare_list_source_save({
	section_id: 'rn1', name: 'RN1', type: 'local', format: 'domain', family: 'auto', filename: 'new.txt'
}, rn_opts);
check(rn_fmt_change.ok === true && rn_fmt_change.need_local_validate === true &&
	rn_fmt_change.validate_args?.path == rn_local + '/old.txt',
	'prepare_list_source_save points format-change validation at old file during rename');

let rn_ok = am.prepare_list_source_save({
	section_id: 'rn1', name: 'RN1', type: 'local', format: 'ip', family: 'ipv4', filename: 'new.txt'
}, rn_opts);
check(rn_ok.ok === true, 'prepare_list_source_save allows rename to free filename');
let rn_commit = am.commit_list_source_save(rn_ok.plan, rn_opts);
check(rn_commit.ok === true &&
	fs.stat(rn_local + '/old.txt') == null &&
	fs.readfile(rn_local + '/new.txt') == '10.10.10.0/24\n',
	'commit_list_source_save renames local list file without losing contents');

printf('test_list_updater.uc: %d assertions passed\n', passed);
