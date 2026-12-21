#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as common from 'common';
import * as state_store from 'state_store';

let passed = 0;

function check(cond, msg) {
	if (!cond) {
		warn(sprintf('FAIL: %s\n', msg));
		exit(1);
	}
	passed++;
}

let tmp_root = getenv('TMPDIR') || '/tmp';
let work_dir = sprintf('%s/state_store_test_%d', tmp_root, time());
check(common.ensure_dir(work_dir, 0755), 'create work_dir');

// 1. write / read secret stripping & 0600 permissions
let state_path = work_dir + '/state.json';
let state_in = {
	state: 'running',
	secret: 'top-secret',
	singbox_api_secret: 'top-sb-secret',
	effective: {
		outbound_mark: '0xff',
		clash_api_secret: 'nested-clash-secret'
	},
	extra: [
		{ label: 'keep', secret: 'array-secret' }
	],
	apis: {
		singbox_api: {
			detected: true,
			port: 9091,
			has_secret: true,
			secret: 'super-secret-sb'
		},
		clash_api: {
			detected: true,
			port: 9090,
			has_secret: true,
			secret: 'super-secret-clash'
		}
	},
	warnings: []
};
check(state_store.write(state_in, state_path), 'state_store.write succeeds');
let st_state = fs.stat(state_path);
check(st_state != null && (st_state.mode & 0777) == 0600, 'state.json has 0600 permissions');
let state_disk_raw = fs.readfile(state_path);
check(index(state_disk_raw, 'top-secret') < 0, 'state.json strips top-level secret on disk');
check(index(state_disk_raw, 'top-sb-secret') < 0, 'state.json strips top-level singbox_api_secret on disk');
check(index(state_disk_raw, 'nested-clash-secret') < 0, 'state.json strips nested clash_api_secret outside apis');
check(index(state_disk_raw, 'array-secret') < 0, 'state.json strips secret inside array elements');
check(index(state_disk_raw, 'super-secret-sb') < 0, 'state.json strips singbox_api secret on disk');
check(index(state_disk_raw, 'super-secret-clash') < 0, 'state.json strips clash_api secret on disk');
let state_out = state_store.read(state_path);
check(!exists(state_out, 'secret') && !exists(state_out, 'singbox_api_secret'), 'read has no top-level secrets');
check(!exists(state_out?.effective, 'clash_api_secret'), 'read has no secret in effective');
check(state_out?.extra?.[0]?.label == 'keep' && !exists(state_out?.extra?.[0], 'secret'), 'read strips secret in array while keeping non-secret fields');
check(state_out?.apis?.singbox_api?.has_secret === true, 'state.json preserves has_secret');
check(!exists(state_out?.apis?.singbox_api, 'secret'), 'read has no secret key in singbox_api');
check(!exists(state_out?.apis?.clash_api, 'secret'), 'read has no secret key in clash_api');
check(state_in.secret == 'top-secret' && state_in.apis.singbox_api.secret == 'super-secret-sb', 'write does not mutate caller object');

// 2. Structured warnings: dedupe, merge, and scope replacement
let w_cfg = state_store.make_warning(state_store.W_CONFIG_SYNTH, state_store.SCOPE_CONFIG, 'cfg warn');
let w_fw4 = state_store.make_warning(state_store.W_FW4_DIAG, state_store.SCOPE_FW4, 'fw4 warn');
let w_acl1 = state_store.make_warning(state_store.W_ACL_DNSMASQ_NO_NFTSET, state_store.SCOPE_ACL, 'old acl warn');
let w_acl2 = state_store.make_warning(state_store.W_ACL_FAKEIP_BYPASS, state_store.SCOPE_ACL, 'new acl warn');

let deduped = state_store.dedupe_warnings([ w_cfg, w_cfg, 'raw-invalid', { code: 'x' }, w_acl1 ]);
check(length(deduped) == 2 && deduped[0].code == state_store.W_CONFIG_SYNTH && deduped[1].code == state_store.W_ACL_DNSMASQ_NO_NFTSET,
	'dedupe_warnings filters invalid items and deduplicates identical structured warnings');

let replaced = state_store.replace_warnings_by_scope([ w_cfg, w_acl1, w_fw4 ], state_store.SCOPE_ACL, [ w_acl2 ]);
check(length(replaced) == 3 &&
	replaced[0].scope == state_store.SCOPE_CONFIG &&
	replaced[1].scope == state_store.SCOPE_FW4 &&
	replaced[2].code == state_store.W_ACL_FAKEIP_BYPASS,
	'replace_warnings_by_scope replaces only target scope while preserving unrelated scopes');

// 3. patch_core, patch_meta (merge before prune), and patch_access_reload
let p_path = work_dir + '/patch_state.json';
check(state_store.patch_core(p_path, { version: '1.0' }) === false, 'patch_core returns false when state.json missing');
let missing_acc_path = work_dir + '/missing_acc_state.json';
check(state_store.patch_access_reload(missing_acc_path, {
	access: { enabled: true, v4_count: 1 },
	acl_uses_direct_dns: false,
	acl_direct_dns: null
}) === false && fs.stat(missing_acc_path) == null, 'patch_access_reload returns false and does not create missing state.json');

let no_core_path = work_dir + '/no_core_state.json';
check(state_store.write({ state: 'stopped' }, no_core_path), 'seed no_core_state.json');
check(state_store.patch_core(no_core_path, { version: '1.0' }, { require_core: true }) === false,
	'patch_core with require_core returns false when state.core is missing');

let no_state_path = work_dir + '/no_state_field.json';
check(state_store.write({ core: { version: '1.0' } }, no_state_path), 'seed no_state_field.json');
check(state_store.patch_core(no_state_path, { version: '1.1' }, { require_state: true }) === false,
	'patch_core with require_state returns false when state.state is missing');

check(state_store.write({
	state: 'running',
	core: { bin_path: '/usr/bin/sing-box', version: '1.0' },
	warnings: [ w_cfg, w_acl1 ]
}, p_path), 'seed patch_state.json');

check(state_store.patch_core(p_path, { version: '1.1' }), 'patch_core updates existing core');
let after_core = state_store.read(p_path);
check(after_core.core.bin_path == '/usr/bin/sing-box' && after_core.core.version == '1.1',
	'patch_core preserves sibling core fields');

check(state_store.patch_meta(p_path, 'list_meta', {
	keep: { status: 'ok', v4_count: 10 },
	stale: { _merge: true, status: 'failed', error: 'err', updated_at: 1 }
}, { keep: true }), 'patch_meta merges and prunes');
let after_meta = state_store.read(p_path);
check(exists(after_meta.list_meta, 'keep') && !exists(after_meta.list_meta, 'stale'),
	'patch_meta prunes stale keys even when pre-lock update failed');

check(state_store.patch_access_reload(p_path, {
	access: { enabled: true, v4_count: 10 },
	acl_uses_direct_dns: true,
	acl_direct_dns: '223.5.5.5',
	dom_rule_sigs: { r1: 'sig' },
	replace_acl_warnings: true,
	acl_warnings: [ w_acl2 ]
}), 'patch_access_reload succeeds');
let after_acc = state_store.read(p_path);
check(after_acc.access.v4_count == 10 &&
	after_acc.effective.acl_uses_direct_dns === true &&
	after_acc.effective.acl_direct_dns == '223.5.5.5' &&
	after_acc.dom_rule_sigs.r1 == 'sig' &&
	length(after_acc.warnings) == 2 &&
	after_acc.warnings[0].code == state_store.W_CONFIG_SYNTH &&
	after_acc.warnings[1].code == state_store.W_ACL_FAKEIP_BYPASS,
	'patch_access_reload updates access state and replaces only acl-scoped warnings');

printf('test_state_store.uc: %d assertions passed\n', passed);
