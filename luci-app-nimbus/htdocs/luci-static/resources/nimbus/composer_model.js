'use strict';
'require baseclass';
'require dom';
'require ui';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';
'require nimbus.composer_snippets as snippets';

var RULE_NON_MATCH_KEYS = [
	'invert', 'rcode', 'answer', 'ns', 'extra',
	'method', 'no_drop', 'disable_cache', 'rewrite_ttl',
	'client_subnet', 'strategy', 'override_address', 'override_port'
];

function parseCsvList(str) {
	return String(str || '')
		.split(/[\n,]+/)
		.map(function(s) { return s.trim(); })
		.filter(Boolean);
}

function parseUniqueList(str) {
	var seen = {};
	var out = [];
	parseCsvList(str).forEach(function(item) {
		if (!seen[item]) {
			seen[item] = true;
			out.push(item);
		}
	});
	return out;
}

function ensureUniqueItemIds(list, prefix, sanitizeForCsv) {
	var seen = {};
	(Array.isArray(list) ? list : []).forEach(function(item) {
		if (!item || typeof item !== 'object')
			return;
		var id = typeof item.id === 'string' ? item.id.trim() : '';
		if (sanitizeForCsv && (id === '*' || /[\s,]/.test(id)))
			id = '';
		if (!id || seen[id]) {
			do {
				id = snippets.makeId(prefix);
			} while (seen[id]);
		}
		seen[id] = true;
		item.id = id;
	});
}

function normalizeRefList(arr) {
	if (!Array.isArray(arr))
		return [];
	var out = [];
	var seen = {};
	for (var i = 0; i < arr.length; i++) {
		var ref = typeof arr[i] === 'string' ? arr[i].trim() : '';
		if (!ref)
			continue;
		if (ref === '*')
			return [ '*' ];
		if (!seen[ref]) {
			seen[ref] = true;
			out.push(ref);
		}
	}
	return out;
}

function normalizeDraft(raw) {
	var d = (raw && typeof raw === 'object' && !Array.isArray(raw))
		? snippets.deepClone(raw)
		: {};

	d.schema_version = 1;
	d.node_sets = Array.isArray(d.node_sets) ? d.node_sets : [];
	d.inbounds = Array.isArray(d.inbounds) ? d.inbounds : [];
	d.outbound_groups = Array.isArray(d.outbound_groups) ? d.outbound_groups : [];
	d.outbounds = Array.isArray(d.outbounds) ? d.outbounds : [];
	ensureUniqueItemIds(d.node_sets, 'ns', true);
	ensureUniqueItemIds(d.outbound_groups, 'grp', false);
	ensureUniqueItemIds(d.outbounds, 'out', true);
	d.outbound_groups.forEach(function(g) {
		if (g && typeof g === 'object') {
			g.standalone_proxies = normalizeRefList(g.standalone_proxies);
			g.node_sets = normalizeRefList(g.node_sets);
		}
	});

	d.dns = (d.dns && typeof d.dns === 'object' && !Array.isArray(d.dns)) ? d.dns : {};
	d.dns.final = typeof d.dns.final === 'string' ? d.dns.final : '';
	d.dns.strategy = typeof d.dns.strategy === 'string' ? d.dns.strategy : '';
	d.dns.extra = (d.dns.extra && typeof d.dns.extra === 'object' && !Array.isArray(d.dns.extra)) ? d.dns.extra : {};
	d.dns.servers = Array.isArray(d.dns.servers) ? d.dns.servers : [];
	d.dns.rules = Array.isArray(d.dns.rules) ? d.dns.rules : [];

	d.rule_sets = Array.isArray(d.rule_sets) ? d.rule_sets : [];

	d.route = (d.route && typeof d.route === 'object' && !Array.isArray(d.route)) ? d.route : {};
	d.route.final = typeof d.route.final === 'string' ? d.route.final : '';
	d.route.default_domain_resolver = typeof d.route.default_domain_resolver === 'string' ? d.route.default_domain_resolver : '';
	d.route.extra = (d.route.extra && typeof d.route.extra === 'object' && !Array.isArray(d.route.extra)) ? d.route.extra : {};
	d.route.rules = Array.isArray(d.route.rules) ? d.route.rules : [];

	d.override = (d.override && typeof d.override === 'object' && !Array.isArray(d.override)) ? d.override : {};
	return d;
}

function parseComposerFromPayload(payload) {
	if (payload && typeof payload.composer_json === 'string' && payload.composer_json.trim()) {
		try {
			var parsed = JSON.parse(payload.composer_json);
			if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
				return normalizeDraft(parsed);
		} catch (e) {
		}
	}
	return normalizeDraft(payload ? payload.composer : null);
}

function sameStringList(a, b) {
	if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length)
		return false;
	for (var i = 0; i < a.length; i++) {
		if (a[i] !== b[i])
			return false;
	}
	return true;
}

function defaultNodeSetConfig(existing, defaultExcludeTypes, defaultStripFields) {
	var s = (existing && typeof existing === 'object') ? existing : {};
	var excl = Array.isArray(defaultExcludeTypes) ? defaultExcludeTypes : [];
	var strip = Array.isArray(defaultStripFields) ? defaultStripFields : [];
	return {
		id: typeof s.id === 'string' && s.id.trim() ? s.id.trim() : snippets.makeId('ns'),
		enabled: s.enabled !== false,
		name: typeof s.name === 'string' ? s.name : '',
		profile_id: typeof s.profile_id === 'string' ? s.profile_id : '',
		tag_prefix: typeof s.tag_prefix === 'string' ? s.tag_prefix : '',
		include_regex: typeof s.include_regex === 'string' ? s.include_regex : '',
		exclude_regex: typeof s.exclude_regex === 'string' ? s.exclude_regex : '',
		exclude_types: Array.isArray(s.exclude_types) ? s.exclude_types.slice() : excl.slice(),
		strip_fields: Array.isArray(s.strip_fields) ? s.strip_fields.slice() : strip.slice(),
		node_override: (s.node_override && typeof s.node_override === 'object' && !Array.isArray(s.node_override))
			? snippets.deepClone(s.node_override)
			: {}
	};
}

function mergeOverridePatch(target, patch) {
	if (patch === null || typeof patch !== 'object' || Array.isArray(patch))
		return snippets.deepClone(patch);

	var out = (target && typeof target === 'object' && !Array.isArray(target))
		? snippets.deepClone(target)
		: {};

	Object.keys(patch).forEach(function(k) {
		var pv = patch[k];
		var tv = out[k];
		if (pv === null) {
			out[k] = null;
		} else if (Array.isArray(pv) && Array.isArray(tv)) {
			var merged = tv.map(snippets.deepClone);
			pv.forEach(function(item) {
				if (item && typeof item === 'object' && typeof item.tag === 'string' && item.tag) {
					var idx = -1;
					for (var i = 0; i < merged.length; i++) {
						if (merged[i] && typeof merged[i] === 'object' && merged[i].tag === item.tag) {
							idx = i;
							break;
						}
					}
					if (idx >= 0) {
						var nextItem = snippets.deepClone(item);
						var prevItem = merged[idx];
						if (prevItem && typeof prevItem === 'object' &&
							typeof prevItem.secret === 'string' && prevItem.secret.trim() &&
							prevItem.secret !== 'change-me' && nextItem.secret === 'change-me') {
							nextItem.secret = prevItem.secret;
						}
						merged[idx] = nextItem;
					} else {
						merged.push(snippets.deepClone(item));
					}
				} else {
					merged.push(snippets.deepClone(item));
				}
			});
			out[k] = merged;
		} else if (typeof pv === 'object' && !Array.isArray(pv)) {
			out[k] = mergeOverridePatch(tv, pv);
		} else if (k === 'secret' && pv === 'change-me' && typeof tv === 'string' && tv.trim() && tv !== 'change-me') {
			out[k] = tv;
		} else {
			out[k] = snippets.deepClone(pv);
		}
	});
	return out;
}

function ipv4ToNetworkCidr(ip, mask) {
	var m = parseInt(mask, 10);
	if (isNaN(m) || m < 0 || m > 32)
		return null;
	var parts = String(ip || '').trim().split('.');
	if (parts.length !== 4)
		return null;
	var num = 0;
	for (var i = 0; i < 4; i++) {
		if (!/^[0-9]+$/.test(parts[i]))
			return null;
		var oct = parseInt(parts[i], 10);
		if (isNaN(oct) || oct < 0 || oct > 255)
			return null;
		num = ((num << 8) | oct) >>> 0;
	}
	var maskBits = (m === 0) ? 0 : ((0xFFFFFFFF << (32 - m)) >>> 0);
	var net = (num & maskBits) >>> 0;
	return [
		(net >>> 24) & 255,
		(net >>> 16) & 255,
		(net >>> 8) & 255,
		net & 255
	].join('.') + '/' + m;
}

function isLinkLocalOrLoopbackIp(ip) {
	var s = String(ip || '').trim().toLowerCase();
	if (!s || s === '::1' || s.indexOf('127.') === 0 || s.indexOf('169.254.') === 0)
		return true;
	return /^fe[89ab][0-9a-f]:/.test(s);
}

function getProfileMap(profiles) {
	var map = {};
	(Array.isArray(profiles) ? profiles : []).forEach(function(p) {
		if (p && p.id)
			map[p.id] = p;
	});
	return map;
}

function getKnownDnsTags(draft) {
	var tags = [];
	var seen = {};
	draft.dns.servers.forEach(function(s) {
		if (s && s.tag && !seen[s.tag]) {
			seen[s.tag] = true;
			tags.push(s.tag);
		}
	});
	return tags;
}

function getKnownOutboundTags(draft) {
	var tags = [];
	var seen = {};
	function add(t) {
		if (t && !seen[t]) {
			seen[t] = true;
			tags.push(t);
		}
	}
	draft.outbound_groups.forEach(function(g) { add(g.tag); });
	draft.outbounds.forEach(function(o) { add(o.tag); });
	return tags;
}

function getDefaultDirectTag(draft) {
	var found = '';
	draft.outbounds.some(function(o) {
		if (o && o.enabled !== false && o.type === 'direct' && o.tag) {
			found = o.tag;
			return true;
		}
		return false;
	});
	if (!found) {
		draft.outbounds.some(function(o) {
			if (o && o.type === 'direct' && o.tag) {
				found = o.tag;
				return true;
			}
			return false;
		});
	}
	return found || snippets.DEFAULT_DIRECT_TAG;
}

function getDefaultProxyTag(draft) {
	var found = '';
	draft.outbound_groups.some(function(g) {
		if (g && g.enabled !== false && g.type === 'selector' && g.tag) {
			found = g.tag;
			return true;
		}
		return false;
	});
	if (!found) {
		draft.outbound_groups.some(function(g) {
			if (g && g.enabled !== false && g.tag) {
				found = g.tag;
				return true;
			}
			return false;
		});
	}
	return found || snippets.DEFAULT_PROXY_TAG;
}

function getDefaultAutoTag(draft) {
	var found = '';
	draft.outbound_groups.some(function(g) {
		if (g && g.enabled !== false && g.type === 'urltest' && g.tag) {
			found = g.tag;
			return true;
		}
		return false;
	});
	return found || snippets.DEFAULT_AUTO_TAG;
}

function resolveSnippetTags(draft, val) {
	if (typeof val === 'string') {
		if (val === snippets.DEFAULT_DIRECT_TAG)
			return getDefaultDirectTag(draft);
		if (val === snippets.DEFAULT_PROXY_TAG)
			return getDefaultProxyTag(draft);
		if (val === snippets.DEFAULT_AUTO_TAG)
			return getDefaultAutoTag(draft);
		return val;
	}
	if (Array.isArray(val))
		return val.map(function(item) { return resolveSnippetTags(draft, item); });
	if (val && typeof val === 'object') {
		var out = {};
		Object.keys(val).forEach(function(k) {
			out[k] = resolveSnippetTags(draft, val[k]);
		});
		return out;
	}
	return val;
}

function getNodeSetMap(draft) {
	var map = {};
	draft.node_sets.forEach(function(ns) {
		if (ns && ns.id)
			map[ns.id] = ns;
	});
	return map;
}

function getOutboundMap(draft) {
	var map = {};
	draft.outbounds.forEach(function(o) {
		if (o && o.id)
			map[o.id] = o;
	});
	return map;
}

function makeUniqueNodeSetId(draft) {
	var nsMap = getNodeSetMap(draft);
	var id = snippets.makeId('ns');
	while (nsMap[id])
		id = snippets.makeId('ns');
	return id;
}

function moveArrayItem(arr, idx, delta) {
	var nextIdx = idx + delta;
	if (!Array.isArray(arr) || idx < 0 || idx >= arr.length || nextIdx < 0 || nextIdx >= arr.length)
		return false;
	var tmp = arr[idx];
	arr[idx] = arr[nextIdx];
	arr[nextIdx] = tmp;
	return true;
}

function getLanIpSuggestions(networkInterfaces, hostHints) {
	var ifaces = Array.isArray(networkInterfaces) ? networkInterfaces : [];
	var hints = (hostHints && typeof hostHints === 'object') ? hostHints : {};
	var out = [];
	var seen = {};
	function add(val, label) {
		var v = String(val || '').trim();
		if (!v || seen[v])
			return;
		seen[v] = true;
		out.push({ value: v, label: label || v });
	}

	ifaces.forEach(function(iface) {
		if (!iface || !iface.interface || iface.interface === 'lo' || /^wan/i.test(iface.interface))
			return;
		(Array.isArray(iface['ipv4-address']) ? iface['ipv4-address'] : []).forEach(function(a) {
			if (!a || !a.address || isLinkLocalOrLoopbackIp(a.address))
				return;
			var cidr = ipv4ToNetworkCidr(a.address, a.mask);
			if (cidr)
				add(cidr, '%s (%s)'.format(cidr, iface.interface));
		});
		(Array.isArray(iface['ipv6-prefix-assignment']) ? iface['ipv6-prefix-assignment'] : []).forEach(function(p) {
			if (!p || !p.address || p.mask == null || isLinkLocalOrLoopbackIp(p.address))
				return;
			var cidr6 = '%s/%s'.format(p.address, p.mask);
			add(cidr6, '%s (%s)'.format(cidr6, iface.interface));
		});
	});

	Object.keys(hints).sort().forEach(function(mac) {
		var info = hints[mac] || {};
		var meta = [];
		if (info.name)
			meta.push(info.name);
		meta.push(mac.toUpperCase());
		var suffix = meta.join(' · ');

		(Array.isArray(info.ipaddrs) ? info.ipaddrs : []).forEach(function(ip) {
			if (!isLinkLocalOrLoopbackIp(ip))
				add(ip, '%s (%s)'.format(ip, suffix));
		});
		(Array.isArray(info.ip6addrs) ? info.ip6addrs : []).forEach(function(ip6) {
			if (!isLinkLocalOrLoopbackIp(ip6))
				add(ip6, '%s (%s)'.format(ip6, suffix));
		});
	});

	return out;
}

function getLanMacSuggestions(hostHints, selectedMacs) {
	var hints = (hostHints && typeof hostHints === 'object') ? hostHints : {};
	var out = [];
	var seenLower = {};
	var selectedByLower = {};
	snippets.normalizeStringList(selectedMacs).forEach(function(m) {
		var low = m.toLowerCase();
		if (!selectedByLower[low])
			selectedByLower[low] = m;
	});
	Object.keys(hints).sort().forEach(function(mac) {
		var up = String(mac || '').trim().toUpperCase();
		var low = up.toLowerCase();
		if (!up || seenLower[low])
			return;
		seenLower[low] = true;
		var val = selectedByLower[low] || up;
		var info = hints[mac] || {};
		var meta = [];
		if (info.name)
			meta.push(info.name);
		if (Array.isArray(info.ipaddrs) && info.ipaddrs.length > 0)
			meta.push(info.ipaddrs[0]);
		out.push({
			value: val,
			label: meta.length ? '%s (%s)'.format(val, meta.join(' · ')) : val
		});
	});
	return out;
}

function getRuleSetTags(draft) {
	var tags = [];
	draft.rule_sets.forEach(function(rs) {
		if (rs && rs.tag && tags.indexOf(rs.tag) < 0)
			tags.push(rs.tag);
	});
	return tags;
}

function getRuleSetSuggestions(draft, selectedTags) {
	var out = [];
	var seen = {};
	draft.rule_sets.forEach(function(rs) {
		if (!rs || !rs.tag || seen[rs.tag])
			return;
		seen[rs.tag] = true;
		var lbl = rs.remark ? '%s (%s)'.format(rs.tag, rs.remark) : rs.tag;
		out.push({ value: rs.tag, label: lbl });
	});
	snippets.normalizeStringList(selectedTags).forEach(function(tag) {
		if (!seen[tag]) {
			seen[tag] = true;
			out.push({ value: tag, label: '%s [%s]'.format(tag, _('Missing')) });
		}
	});
	return out;
}

function getInboundSuggestions(draft, selectedTags) {
	var out = [];
	var seen = {};
	draft.inbounds.forEach(function(inb) {
		if (!inb || !inb.tag || seen[inb.tag])
			return;
		seen[inb.tag] = true;
		var lbl = inb.remark ? '%s (%s)'.format(inb.tag, inb.remark) : inb.tag;
		if (inb.enabled === false)
			lbl += ' [' + _('Disabled') + ']';
		out.push({ value: inb.tag, label: lbl });
	});
	snippets.normalizeStringList(selectedTags).forEach(function(tag) {
		if (!seen[tag]) {
			seen[tag] = true;
			out.push({ value: tag, label: tag });
		}
	});
	return out;
}

function getClashModeSuggestions(draft, currentMode) {
	var out = [];
	var seen = {};
	function add(m) {
		var s = String(m || '').trim();
		if (s && !seen[s]) {
			seen[s] = true;
			out.push(s);
		}
	}
	var clashApi = draft.override && draft.override.experimental && draft.override.experimental.clash_api;
	if (clashApi && typeof clashApi.default_mode === 'string')
		add(clashApi.default_mode);
	snippets.CLASH_MODES.forEach(add);
	add(currentMode);
	return out;
}

function getRulesUsingRuleSet(draft, tag) {
	var t = String(tag || '').trim();
	if (!t)
		return [];
	var used = [];
	function scan(list, scope) {
		var prefix = (scope === 'dns') ? 'DNS' : _('Route');
		(Array.isArray(list) ? list : []).forEach(function(r, idx) {
			var refs = snippets.extractRuleSetRefs(r && r.config);
			if (refs.indexOf(t) >= 0) {
				var suffix = r.remark
					? ': %s'.format(r.remark)
					: ' #%d'.format(idx + 1);
				used.push({
					scope: scope,
					index: idx,
					prefix: prefix,
					suffix: suffix,
					label: prefix + suffix,
					enabled: r.enabled !== false
				});
			}
		});
	}
	scan(draft.dns.rules, 'dns');
	scan(draft.route.rules, 'route');
	return used;
}

function hasEmptyRuleCondition(cfg) {
	if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg))
		return true;
	if (cfg.type === 'logical') {
		return !Array.isArray(cfg.rules) || cfg.rules.length === 0 || cfg.rules.some(function(sub) {
			return hasEmptyRuleCondition(sub);
		});
	}
	return !Object.keys(cfg).some(function(k) {
		return RULE_NON_MATCH_KEYS.indexOf(k) < 0;
	});
}

function isStandaloneProxyType(o, defaultExcludeTypes) {
	var excl = Array.isArray(defaultExcludeTypes) ? defaultExcludeTypes : [];
	return Boolean(
		o &&
		typeof o.type === 'string' && o.type.trim() &&
		typeof o.tag === 'string' && o.tag.trim() &&
		excl.indexOf(o.type.trim()) < 0
	);
}

function isStandaloneProxy(o, defaultExcludeTypes) {
	return Boolean(o && o.enabled !== false && isStandaloneProxyType(o, defaultExcludeTypes));
}

function getEnabledStandaloneProxyTags(draft, defaultExcludeTypes) {
	var seen = {};
	var tags = [];
	draft.outbounds.forEach(function(o) {
		if (!isStandaloneProxy(o, defaultExcludeTypes))
			return;
		var t = o.tag.trim();
		if (!seen[t]) {
			seen[t] = true;
			tags.push(t);
		}
	});
	return tags;
}

function getGroupsUsingNodeSet(draft, nodeSetId, isSetEnabled) {
	var attached = [];
	draft.outbound_groups.forEach(function(g) {
		var refs = Array.isArray(g.node_sets) ? g.node_sets : [];
		var hasWildcard = isSetEnabled && refs.indexOf('*') >= 0;
		var hasDirect = refs.indexOf(nodeSetId) >= 0;
		if (hasDirect || hasWildcard) {
			attached.push({
				tag: g.tag || g.id,
				type: g.type || '-',
				enabled: isSetEnabled && g.enabled !== false,
				groupEnabled: g.enabled !== false,
				viaWildcard: hasWildcard && !hasDirect
			});
		}
	});
	return attached;
}

function getGroupsUsingStandalone(draft, o, defaultExcludeTypes) {
	var attached = [];
	if (!o || typeof o !== 'object')
		return attached;
	var tag = typeof o.tag === 'string' ? o.tag.trim() : '';
	var isEnabled = (o.enabled !== false);
	var isProxy = isStandaloneProxy(o, defaultExcludeTypes);
	draft.outbound_groups.forEach(function(g) {
		var explicitList = Array.isArray(g.outbounds) ? g.outbounds : [];
		var spRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
		var hasExplicit = Boolean(tag && explicitList.some(function(m) {
			return typeof m === 'string' && m.trim() === tag;
		}));
		var hasSelected = Boolean(o.id && spRefs.indexOf(o.id) >= 0);
		var hasWildcard = isProxy && spRefs.indexOf('*') >= 0;
		if (hasExplicit || hasSelected || hasWildcard) {
			var modeLabel;
			if (hasExplicit && hasSelected)
				modeLabel = '%s + %s'.format(_('Explicit Outbound'), _('Selected Proxy'));
			else if (hasExplicit)
				modeLabel = _('Explicit Outbound');
			else if (hasSelected)
				modeLabel = _('Selected Proxy');
			else
				modeLabel = _('* All proxies');

			var effectiveEnabled = hasExplicit
				? (isEnabled && g.enabled !== false)
				: (isProxy && g.enabled !== false);

			attached.push({
				tag: g.tag || g.id,
				type: g.type || '-',
				enabled: effectiveEnabled,
				groupEnabled: g.enabled !== false,
				viaWildcard: hasWildcard && !hasExplicit && !hasSelected,
				hasExplicit: hasExplicit,
				hasSelected: hasSelected,
				modeLabel: modeLabel
			});
		}
	});
	return attached;
}

function computeStats(draft) {
	var nodeSets = draft.node_sets.filter(function(ns) { return ns && ns.enabled !== false; }).length;
	var groups = draft.outbound_groups.filter(function(g) { return g.enabled !== false; }).length;
	var manualOutbounds = draft.outbounds.filter(function(o) { return o.enabled !== false; }).length;
	var rules = draft.route.rules.filter(function(r) { return r.enabled !== false; }).length;
	return {
		nodeSets: nodeSets,
		groups: groups,
		manualOutbounds: manualOutbounds,
		rules: rules
	};
}

function validateBeforeComposerSend(draft, overrideError) {
	if (overrideError)
		return { ok: false, reason: 'override_error' };
	var prettyStr = JSON.stringify(draft, null, 2) + '\n';
	if (nimbusApi.utf8ByteLength(prettyStr) > nimbusApi.MAX_DIRECT_TEXT_BYTES) {
		return {
			ok: false,
			reason: 'too_large',
			error: _('Composer configuration exceeds the 256 KiB inline transfer limit.')
		};
	}
	return { ok: true, json: JSON.stringify(draft) };
}

function buildNodesProbePayload(draft) {
	var payload = {
		schema_version: 1,
		node_sets: draft.node_sets,
		outbound_groups: draft.outbound_groups,
		outbounds: draft.outbounds
	};
	if (draft.override && Array.isArray(draft.override.endpoints) && draft.override.endpoints.length > 0)
		payload.override = { endpoints: draft.override.endpoints };
	return payload;
}

function getNodeCountKey(draft, profiles) {
	var profs = Array.isArray(profiles) ? profiles : [];
	var epTags = (draft.override && Array.isArray(draft.override.endpoints))
		? draft.override.endpoints.map(function(ep) {
			return (ep && typeof ep === 'object' && typeof ep.tag === 'string') ? ep.tag : '';
		})
		: [];
	return JSON.stringify({
		ns: draft.node_sets,
		grp: draft.outbound_groups.map(function(g) {
			return [ g.id, g.enabled !== false, g.type, g.tag, g.outbounds, g.standalone_proxies, g.node_sets ];
		}).sort(function(a, b) {
			return String(a[0] || '').localeCompare(String(b[0] || ''));
		}),
		out: draft.outbounds.map(function(o) {
			return [ o.id, o.enabled !== false, o.type, o.tag ];
		}),
		ep: epTags,
		prof: profs.map(function(p) {
			return [ p.id, Boolean(p.exists), p.filename || '', p.mtime || 0, p.size_bytes || 0 ];
		})
	});
}

function computeLocalGroupCounts(draft, defaultExcludeTypes) {
	var perGroup = {};
	var outMap = getOutboundMap(draft);
	var standaloneProxyTags = getEnabledStandaloneProxyTags(draft, defaultExcludeTypes);
	draft.outbound_groups.forEach(function(g) {
		var seen = {};
		var explicitCnt = 0;
		var nodeCnt = 0;
		(Array.isArray(g.outbounds) ? g.outbounds : []).forEach(function(tag) {
			if (typeof tag === 'string' && tag.trim() && !seen[tag]) {
				seen[tag] = true;
				explicitCnt++;
			}
		});
		var spRefs = Array.isArray(g.standalone_proxies) ? g.standalone_proxies : [];
		if (spRefs.indexOf('*') >= 0) {
			standaloneProxyTags.forEach(function(t) {
				if (!seen[t]) {
					seen[t] = true;
					nodeCnt++;
				}
			});
		} else {
			spRefs.forEach(function(oid) {
				var o = outMap[oid];
				if (isStandaloneProxy(o, defaultExcludeTypes)) {
					var t = o.tag.trim();
					if (!seen[t]) {
						seen[t] = true;
						nodeCnt++;
					}
				}
			});
		}
		perGroup[g.id] = { explicit: explicitCnt, nodes: nodeCnt, total: explicitCnt + nodeCnt };
	});
	return perGroup;
}

function renderCountPill(text, opts) {
	var o = opts || {};
	var label = o.warn ? ('⚠ ' + text) : text;
	var cls = o.warn ? 'label warning' : 'label';

	if (typeof o.onClick === 'function') {
		var linkAttrs = {
			'href': '#',
			'class': cls,
			'data-clickable': 'true',
			'click': function(ev) {
				ev.preventDefault();
				o.onClick(ev);
			}
		};
		if (o.title)
			linkAttrs.title = o.title;
		return E('a', linkAttrs, label);
	}

	var spanAttrs = { 'class': cls };
	if (o.title)
		spanAttrs.title = o.title;
	return E('span', spanAttrs, label);
}

function renderRuleMatchSummary(draft, rule) {
	var summary = snippets.summarizeRule(rule);
	var refs = snippets.extractRuleSetRefs(rule && rule.config);
	if (refs.length === 0)
		return summary;

	var definedTags = getRuleSetTags(draft);
	var missing = refs.filter(function(tag) {
		return definedTags.indexOf(tag) < 0;
	});
	if (missing.length === 0)
		return summary;

	return [
		E('span', {}, summary),
		E('br'),
		E('small', {}, E('em', {}, _('Missing rule set: %s').format(missing.join(', '))))
	];
}

function renderUsedByCell(usedBy, onShowAll) {
	if (!Array.isArray(usedBy) || usedBy.length === 0)
		return '-';
	var maxShown = 3;
	var usedByNodes = [];
	usedBy.slice(0, maxShown).forEach(function(u, uIdx) {
		if (uIdx > 0)
			usedByNodes.push(', ');
		var lbl = u.viaWildcard ? '%s (*)'.format(u.tag) : u.tag;
		usedByNodes.push(u.enabled
			? E('span', {}, lbl)
			: E('em', {}, lbl));
	});
	if (usedBy.length > maxShown) {
		var fullList = usedBy.map(function(u) {
			return u.viaWildcard ? '%s (*)'.format(u.tag) : u.tag;
		}).join(', ');
		usedByNodes.push(' ', E('a', {
			'href': '#',
			'title': fullList,
			'click': function(ev) {
				ev.preventDefault();
				if (typeof onShowAll === 'function')
					onShowAll();
			}
		}, _('(+%d more)').format(usedBy.length - maxShown)));
	}
	return E('small', {}, usedByNodes);
}

function buildSnippetTextarea(initialObj, snippetList, onApplySnippet, errBox, rows, textareaId, snippetSelectId) {
	var taAttrs = {
		'class': 'cbi-input-textarea',
		'rows': String(rows || 10),
		'spellcheck': 'false',
		'style': 'width:100%;font-family:monospace;resize:vertical;'
	};
	if (textareaId)
		taAttrs['id'] = textareaId;
	var textarea = E('textarea', taAttrs, snippets.prettyJson(initialObj));

	var snipAttrs = { 'class': 'cbi-input-select' };
	if (snippetSelectId)
		snipAttrs['id'] = snippetSelectId;
	var snipSelect = E('select', snipAttrs, [
		E('option', { 'value': '' }, _('-- Select Snippet --'))
	].concat((snippetList || []).map(function(s) {
		return E('option', { 'value': s.id }, s.label);
	})));

	var applyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': function() {
			var sid = snipSelect.value;
			if (!sid)
				return;
			var found = null;
			(snippetList || []).forEach(function(s) {
				if (s.id === sid)
					found = s;
			});
			if (!found)
				return;
			if (errBox)
				errBox.hide();
			if (onApplySnippet)
				onApplySnippet(found, textarea);
		}
	}, _('Apply Snippet'));

	var formatBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral',
		'click': function() {
			var parsed = snippets.parseJsonObject(textarea.value);
			if (!parsed.ok) {
				if (errBox)
					errBox.show(parsed.error);
				return;
			}
			if (errBox)
				errBox.hide();
			textarea.value = snippets.prettyJson(parsed.value);
		}
	}, _('Format JSON'));

	var quickFillRow = E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title', 'for': snippetSelectId || null }, _('Quick Fill')),
		E('div', { 'class': 'cbi-value-field' }, E('div', {}, E('div', { 'class': 'control-group' }, [
			snipSelect,
			applyBtn
		])))
	]);

	var wrapper = [
		textarea,
		E('div', {}, formatBtn)
	];

	return {
		el: wrapper,
		quickFillRow: quickFillRow,
		textarea: textarea,
		parse: function() {
			return snippets.parseJsonObject(textarea.value);
		}
	};
}

function createModalTabs(tabDefs, initialId) {
	var tabs = Array.isArray(tabDefs) ? tabDefs : [];
	var activeId = initialId || (tabs[0] ? tabs[0].id : '');
	var liMap = {};
	var panelMap = {};

	function applyActive(id) {
		activeId = id;
		tabs.forEach(function(t) {
			var isAct = (t.id === activeId);
			if (liMap[t.id])
				liMap[t.id].className = isAct ? 'cbi-tab' : 'cbi-tab-disabled';
			if (panelMap[t.id]) {
				panelMap[t.id].setAttribute('data-tab-active', isAct ? 'true' : 'false');
				panelMap[t.id].style.display = isAct ? '' : 'none';
			}
		});
	}

	var menuEl = E('ul', { 'class': 'cbi-tabmenu' }, tabs.map(function(t) {
		var li = E('li', { 'class': 'cbi-tab-disabled', 'data-tab': t.id }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					applyActive(t.id);
				}
			}, t.label)
		]);
		liMap[t.id] = li;
		return li;
	}));

	var containerEl = E('div', { 'class': 'cbi-section-node cbi-section-node-tabbed' }, tabs.map(function(t) {
		var panel = E('div', {
			'data-tab': t.id,
			'data-tab-title': t.label,
			'data-tab-active': 'false',
			'style': 'display:none;'
		}, t.content || []);
		panelMap[t.id] = panel;
		return panel;
	}));

	applyActive(activeId);

	return {
		menuEl: menuEl,
		containerEl: containerEl,
		setActive: function(id) {
			if (panelMap[id])
				applyActive(id);
		}
	};
}

function showComposerPreviewModal(title, previewArgs) {
	var copyErrBox = uiHelpers.createErrBox();
	var bodyBox = E('div', {}, [
		E('p', {}, E('span', { 'class': 'spinning' }, _('Synthesizing configuration and running sing-box check...')))
	]);
	var effectiveText = '';
	var composedText = '';
	var previewTab = 'effective';

	var copyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'disabled': 'disabled',
		'click': function(ev) {
			var text = (previewTab === 'composed') ? composedText : effectiveText;
			copyErrBox.hide();
			uiHelpers.copyWithFeedback(ev.currentTarget, text, copyErrBox.show);
		}
	}, _('Copy JSON'));

	ui.showModal(title || _('Preview & Check'), [
		copyErrBox.el,
		bodyBox,
		E('div', { 'class': 'right' }, [
			copyBtn,
			' ',
			E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-neutral', 'click': ui.hideModal }, _('Close'))
		])
	], 'cbi-modal');

	return nimbusApi.composerPreview(previewArgs).then(function(res) {
		if (!res || res.ok === false) {
			dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(res)));
			return;
		}

		effectiveText = res.effective_json || snippets.prettyJson(res.effective || {});
		composedText = res.composed_json || snippets.prettyJson(res.composed || {});
		copyBtn.disabled = false;

		var statusBadge;
		if (res.checked) {
			statusBadge = [
				E('span', {}, _('sing-box check:')),
				' ',
				res.check_ok
					? E('span', { 'class': 'label success' }, _('Passed'))
					: E('span', { 'class': 'label warning' }, _('Failed'))
			];
		} else {
			statusBadge = E('em', {}, _('Preview Only (sing-box binary not installed)'));
		}

		var sum = res.summary || {};
		var summaryLine = E('small', {},
			_('%d node sets · %d nodes · %d groups · %d inbounds · %d DNS · %d rules · %d rule sets').format(
				sum.node_sets || 0,
				sum.extracted_nodes || 0,
				sum.groups || 0,
				sum.inbounds || 0,
				sum.dns_servers || 0,
				sum.route_rules || 0,
				sum.rule_sets || 0
			));

		var previewTextarea = E('textarea', {
			'class': 'cbi-input-textarea',
			'rows': '17',
			'readonly': 'readonly',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;resize:vertical;'
		}, effectiveText);

		var effLi = E('li', { 'class': 'cbi-tab', 'data-tab': 'effective' }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					previewTab = 'effective';
					effLi.className = 'cbi-tab';
					compLi.className = 'cbi-tab-disabled';
					previewTextarea.value = effectiveText;
				}
			}, _('Effective Runtime JSON (Stage B)'))
		]);
		var compLi = E('li', { 'class': 'cbi-tab-disabled', 'data-tab': 'composed' }, [
			E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					previewTab = 'composed';
					effLi.className = 'cbi-tab-disabled';
					compLi.className = 'cbi-tab';
					previewTextarea.value = composedText;
				}
			}, _('Composed JSON (Stage A)'))
		]);

		var blocks = [
			E('p', {}, (Array.isArray(statusBadge) ? statusBadge : [ statusBadge ]).concat([
				' ',
				summaryLine
			]))
		];

		if (res.checked && !res.check_ok && res.check_error) {
			blocks.push(E('div', { 'class': 'alert-message error' }, [
				E('strong', {}, _('Validation Error:')),
				E('pre', { 'style': 'white-space:pre-wrap;word-break:break-word;' }, res.check_error)
			]));
		}

		if (Array.isArray(res.warnings) && res.warnings.length > 0) {
			blocks.push(E('div', { 'class': 'alert-message warning' }, [
				E('strong', {}, _('Warnings:')),
				E('ul', {}, res.warnings.map(function(w) {
					return E('li', {}, nimbusApi.formatWarning(w));
				}))
			]));
		}

		blocks.push(E('ul', { 'class': 'cbi-tabmenu' }, [ effLi, compLi ]));
		blocks.push(E('div', { 'class': 'cbi-section-node cbi-section-node-tabbed' }, previewTextarea));

		dom.content(bodyBox, blocks);
	}).catch(function(err) {
		dom.content(bodyBox, E('div', { 'class': 'alert-message error' }, nimbusApi.formatError(err)));
	});
}

return baseclass.extend({
	parseCsvList: parseCsvList,
	parseUniqueList: parseUniqueList,
	ensureUniqueItemIds: ensureUniqueItemIds,
	normalizeDraft: normalizeDraft,
	parseComposerFromPayload: parseComposerFromPayload,
	sameStringList: sameStringList,
	defaultNodeSetConfig: defaultNodeSetConfig,
	mergeOverridePatch: mergeOverridePatch,
	ipv4ToNetworkCidr: ipv4ToNetworkCidr,
	isLinkLocalOrLoopbackIp: isLinkLocalOrLoopbackIp,
	getProfileMap: getProfileMap,
	getKnownDnsTags: getKnownDnsTags,
	getKnownOutboundTags: getKnownOutboundTags,
	getDefaultDirectTag: getDefaultDirectTag,
	resolveSnippetTags: resolveSnippetTags,
	getNodeSetMap: getNodeSetMap,
	getOutboundMap: getOutboundMap,
	makeUniqueNodeSetId: makeUniqueNodeSetId,
	moveArrayItem: moveArrayItem,
	getLanIpSuggestions: getLanIpSuggestions,
	getLanMacSuggestions: getLanMacSuggestions,
	getRuleSetTags: getRuleSetTags,
	getRuleSetSuggestions: getRuleSetSuggestions,
	getInboundSuggestions: getInboundSuggestions,
	getClashModeSuggestions: getClashModeSuggestions,
	getRulesUsingRuleSet: getRulesUsingRuleSet,
	hasEmptyRuleCondition: hasEmptyRuleCondition,
	isStandaloneProxyType: isStandaloneProxyType,
	getEnabledStandaloneProxyTags: getEnabledStandaloneProxyTags,
	getGroupsUsingNodeSet: getGroupsUsingNodeSet,
	getGroupsUsingStandalone: getGroupsUsingStandalone,
	computeStats: computeStats,
	validateBeforeComposerSend: validateBeforeComposerSend,
	buildNodesProbePayload: buildNodesProbePayload,
	getNodeCountKey: getNodeCountKey,
	computeLocalGroupCounts: computeLocalGroupCounts,
	renderCountPill: renderCountPill,
	renderRuleMatchSummary: renderRuleMatchSummary,
	renderUsedByCell: renderUsedByCell,
	buildSnippetTextarea: buildSnippetTextarea,
	createModalTabs: createModalTabs,
	showComposerPreviewModal: showComposerPreviewModal
});
