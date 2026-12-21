'use strict';

import * as common from 'common';

const SCOPE_ACL = 'acl';
const SCOPE_CONFIG = 'config';
const SCOPE_FW4 = 'fw4';
const SCOPE_RUNTIME = 'runtime';

const W_LOCKDOWN_DNS = 'W_LOCKDOWN_DNS';
const W_LOCKDOWN_PROXY_LOCAL = 'W_LOCKDOWN_PROXY_LOCAL';
const W_NO_NIMBUS_GROUP = 'W_NO_NIMBUS_GROUP';
const W_STOP_LOCK_TIMEOUT = 'W_STOP_LOCK_TIMEOUT';
const W_STOP_NFT_DELETE = 'W_STOP_NFT_DELETE';
const W_STOP_DNS_RESTORE = 'W_STOP_DNS_RESTORE';
const W_LOCKDOWN_DNS_RESTORE = 'W_LOCKDOWN_DNS_RESTORE';
const W_LOCKDOWN_NFT_DELETE = 'W_LOCKDOWN_NFT_DELETE';

const W_UPSTREAM_DNS_PENDING = 'W_UPSTREAM_DNS_PENDING';
const W_CONFIG_SYNTH = 'W_CONFIG_SYNTH';
const W_COMPOSER_NODE = 'W_COMPOSER_NODE';
const W_COMPOSER_IMPORT = 'W_COMPOSER_IMPORT';

const W_ACL_DNSMASQ_NO_NFTSET = 'W_ACL_DNSMASQ_NO_NFTSET';
const W_ACL_DOMAIN_LIMIT = 'W_ACL_DOMAIN_LIMIT';
const W_ACL_NO_DIRECT_DNS = 'W_ACL_NO_DIRECT_DNS';
const W_ACL_FAKEIP_CONFLICT = 'W_ACL_FAKEIP_CONFLICT';
const W_ACL_FAKEIP_BYPASS = 'W_ACL_FAKEIP_BYPASS';

const W_FW4_DIAG = 'W_FW4_DIAG';

function make_warning(code, scope, message) {
	return {
		code: '' + (code || W_CONFIG_SYNTH),
		scope: '' + (scope || SCOPE_CONFIG),
		message: '' + (message ?? '')
	};
}

function is_warning(w) {
	return (type(w) == 'object' &&
		type(w.code) == 'string' &&
		type(w.scope) == 'string' &&
		type(w.message) == 'string');
}

function dedupe_warnings(list) {
	if (type(list) != 'array')
		return [];
	let out = [];
	let seen = {};
	for (let w in list) {
		if (!is_warning(w))
			continue;
		let key = w.code + '\x00' + w.scope + '\x00' + w.message;
		if (!exists(seen, key)) {
			seen[key] = true;
			push(out, {
				code: w.code,
				scope: w.scope,
				message: w.message
			});
		}
	}
	return out;
}

function merge_warnings(existing, added) {
	let combined = [];
	if (type(existing) == 'array') {
		for (let w in existing)
			push(combined, w);
	}
	if (type(added) == 'array') {
		for (let w in added)
			push(combined, w);
	}
	return dedupe_warnings(combined);
}

function replace_warnings_by_scope(existing, scope, fresh) {
	let kept = [];
	if (type(existing) == 'array') {
		for (let w in existing) {
			if (is_warning(w) && w.scope != scope)
				push(kept, w);
		}
	}
	return merge_warnings(kept, fresh);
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

function read(state_path) {
	return common.read_json(state_path || common.STATE_FILE);
}

function write(state_obj, state_path) {
	if (type(state_obj) != 'object')
		return false;

	let sanitized = strip_secrets_recursive(state_obj);
	if (exists(sanitized, 'warnings'))
		sanitized.warnings = dedupe_warnings(sanitized.warnings);

	return common.write_json_atomic(state_path || common.STATE_FILE, sanitized, 0600);
}

function patch(state_path, mutate_fn, opts) {
	let path = state_path || common.STATE_FILE;
	let st = read(path);
	if (type(st) != 'object') {
		if (opts?.create === true)
			st = { state: 'stopped' };
		else
			return false;
	}
	if (mutate_fn(st) === false)
		return false;
	if (opts?.touch_updated_at === true)
		st.updated_at = time();
	return write(st, path);
}

function patch_core(state_path, core_fields, opts) {
	return patch(state_path, (st) => {
		if (opts?.require_core === true && type(st.core) != 'object')
			return false;
		if (opts?.require_state === true && !exists(st, 'state'))
			return false;
		let prev_core = (type(st.core) == 'object') ? st.core : {};
		st.core = { ...prev_core, ...core_fields };
		return true;
	});
}

function patch_meta(state_path, meta_key, updates, valid_ids) {
	return patch(state_path, (st) => {
		if (!st.state)
			st.state = 'stopped';
		let merged = merge_meta_updates(st[meta_key], updates);
		if (type(valid_ids) == 'object') {
			for (let mk in keys(merged)) {
				if (!exists(valid_ids, mk))
					delete merged[mk];
			}
		}
		st[meta_key] = merged;
		return true;
	}, { create: true });
}

function patch_access_reload(state_path, patch_data) {
	return patch(state_path, (st) => {
		if (!st.state)
			st.state = 'stopped';
		st.access = patch_data.access;
		if (type(st.effective) != 'object')
			st.effective = {};
		st.effective.acl_uses_direct_dns = (patch_data.acl_uses_direct_dns === true);
		st.effective.acl_direct_dns = patch_data.acl_direct_dns ?? null;
		if (patch_data.dom_rule_sigs != null)
			st.dom_rule_sigs = patch_data.dom_rule_sigs;
		if (patch_data.replace_acl_warnings === true)
			st.warnings = replace_warnings_by_scope(st.warnings, SCOPE_ACL, patch_data.acl_warnings || []);
		return true;
	});
}

export {
	SCOPE_ACL,
	SCOPE_CONFIG,
	SCOPE_FW4,
	SCOPE_RUNTIME,
	W_LOCKDOWN_DNS,
	W_LOCKDOWN_PROXY_LOCAL,
	W_NO_NIMBUS_GROUP,
	W_STOP_LOCK_TIMEOUT,
	W_STOP_NFT_DELETE,
	W_STOP_DNS_RESTORE,
	W_LOCKDOWN_DNS_RESTORE,
	W_LOCKDOWN_NFT_DELETE,
	W_UPSTREAM_DNS_PENDING,
	W_CONFIG_SYNTH,
	W_COMPOSER_NODE,
	W_COMPOSER_IMPORT,
	W_ACL_DNSMASQ_NO_NFTSET,
	W_ACL_DOMAIN_LIMIT,
	W_ACL_NO_DIRECT_DNS,
	W_ACL_FAKEIP_CONFLICT,
	W_ACL_FAKEIP_BYPASS,
	W_FW4_DIAG,
	make_warning,
	is_warning,
	dedupe_warnings,
	merge_warnings,
	replace_warnings_by_scope,
	merge_meta_updates,
	read,
	write,
	patch,
	patch_core,
	patch_meta,
	patch_access_reload
};
