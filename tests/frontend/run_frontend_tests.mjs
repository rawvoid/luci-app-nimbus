import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const NIMBUS_RES_DIR = path.join(REPO_ROOT, 'luci-app-nimbus', 'htdocs', 'luci-static', 'resources', 'nimbus');
const NIMBUS_VIEW_DIR = path.join(REPO_ROOT, 'luci-app-nimbus', 'htdocs', 'luci-static', 'resources', 'view', 'nimbus');

function formatPrintf(fmt, args) {
	let idx = 0;
	return String(fmt).replace(/%(?:\.(\d+))?([sdf%])/g, (match, prec, spec) => {
		if (spec === '%')
			return '%';
		const val = args[idx++];
		if (spec === 'd')
			return String(parseInt(val, 10));
		if (spec === 'f') {
			const num = Number(val);
			return prec != null ? num.toFixed(parseInt(prec, 10)) : String(num);
		}
		return val != null ? String(val) : '';
	});
}

function makeLuciEnv() {
	const baseclass = {
		extend(props) {
			return Object.assign({}, this, props);
		}
	};

	const stubs = {
		baseclass,
		view: {
			extend(props) { return Object.assign({}, props); }
		},
		form: {
			Map: function() {},
			NamedSection: function() {},
			Flag: function() {},
			ListValue: function() {},
			Value: function() {},
			DynamicList: function() {}
		},
		uci: {
			load() { return Promise.resolve(); },
			get() { return null; },
			set() {},
			save() { return Promise.resolve(); },
			apply() { return Promise.resolve(); }
		},
		poll: {
			add() {},
			remove() {}
		},
		dom: {
			content(el, children) {
				if (el && typeof el === 'object')
					el.children = Array.isArray(children) ? children : [ children ];
			}
		},
		ui: {
			addNotification() {},
			showModal() {},
			hideModal() {},
			uploadFile() { return Promise.resolve(); },
			Dropdown: function() {},
			Combobox: function() {}
		},
		rpc: {
			declare() {
				return function() { return Promise.resolve({}); };
			}
		}
	};

	const cache = new Map();
	const loading = [];

	const context = {
		console,
		TextEncoder,
		unescape,
		setTimeout,
		clearTimeout,
		window: { location: { hostname: '192.168.1.1' } },
		navigator: {},
		document: {
			createElement() {
				return {
					value: '',
					style: {},
					setAttribute() {},
					select() {},
					addEventListener() {}
				};
			},
			body: {
				appendChild() {},
				removeChild() {}
			},
			execCommand() { return false; }
		},
		_(s) { return s; },
		E(tag, attrs, children) {
			return { tag, attrs: attrs || {}, children, style: {} };
		}
	};

	vm.createContext(context);
	vm.runInContext(
		`if (!String.prototype.format) {
			Object.defineProperty(String.prototype, 'format', {
				value: function() { return __nimbusFormat(this, arguments); },
				configurable: true
			});
		}`,
		Object.assign(context, { __nimbusFormat: formatPrintf })
	);

	const REQUIRE_RE = /^\s*'require\s+([A-Za-z0-9._-]+)(?:\s+as\s+([A-Za-z0-9_$]+))?\s*';/gm;

	function parseRequires(code) {
		const deps = [];
		const re = new RegExp(REQUIRE_RE.source, REQUIRE_RE.flags);
		let m;
		while ((m = re.exec(code)) !== null) {
			deps.push({
				modName: m[1],
				alias: m[2] || m[1].split('.').pop()
			});
		}
		return deps;
	}

	function loadModule(modName) {
		if (Object.prototype.hasOwnProperty.call(stubs, modName))
			return stubs[modName];
		if (cache.has(modName))
			return cache.get(modName);
		if (loading.includes(modName)) {
			const cycle = loading.slice(loading.indexOf(modName)).concat(modName).join(' -> ');
			throw new Error(`Circular LuCI module dependency detected: ${cycle}`);
		}
		let filePath;
		if (modName.startsWith('nimbus.')) {
			const fileBase = modName.slice('nimbus.'.length);
			filePath = path.join(NIMBUS_RES_DIR, `${fileBase}.js`);
		} else if (modName.startsWith('view.nimbus.')) {
			const fileBase = modName.slice('view.nimbus.'.length);
			filePath = path.join(NIMBUS_VIEW_DIR, `${fileBase}.js`);
		} else {
			throw new Error(`Unsupported test require: ${modName}`);
		}
		const source = fs.readFileSync(filePath, 'utf8');
		const deps = parseRequires(source);

		loading.push(modName);
		const argNames = [];
		const argValues = [];
		try {
			for (const dep of deps) {
				argNames.push(dep.alias);
				argValues.push(loadModule(dep.modName));
			}
		} finally {
			loading.pop();
		}

		// Strip LuCI 'require ...'; directives before wrapping in a module factory.
		const stripped = source.replace(new RegExp(REQUIRE_RE.source, REQUIRE_RE.flags), '');
		const wrapped = `(function(${argNames.join(', ')}) {\n${stripped}\n})`;
		const factory = vm.runInContext(wrapped, context, { filename: filePath });
		const exported = factory(...argValues);
		assert.ok(exported && typeof exported === 'object', `${modName} must export a baseclass object`);
		cache.set(modName, exported);
		return exported;
	}

	return { loadModule, parseRequires };
}

let assertions = 0;
function check(fn) {
	fn();
	assertions++;
}

// Clone VM-realm values into the host realm while preserving undefined keys, NaN, +/-Infinity, and -0.
function toHostRealm(val) {
	if (val === null || typeof val !== 'object')
		return val;
	if (Array.isArray(val))
		return Array.from(val, (item, i) => (i in val ? toHostRealm(item) : undefined));
	const out = {};
	for (const k of Object.keys(val))
		out[k] = toHostRealm(val[k]);
	return out;
}

function deepEq(actual, expected) {
	assert.deepEqual(toHostRealm(actual), toHostRealm(expected));
}

const env = makeLuciEnv();

// 1. Automatic DAG & load verification across all nimbus/*.js modules.
const nimbusFiles = fs.readdirSync(NIMBUS_RES_DIR)
	.filter((f) => f.endsWith('.js'))
	.sort();
assert.ok(nimbusFiles.length > 0, 'expected nimbus/*.js modules');

const loaded = {};
for (const file of nimbusFiles) {
	const modName = `nimbus.${file.slice(0, -3)}`;
	check(() => {
		loaded[modName] = env.loadModule(modName);
	});
}

// 1b. Verify all view/nimbus/*.js files load and their 'require ...' directives resolve cleanly.
const viewFiles = fs.readdirSync(NIMBUS_VIEW_DIR)
	.filter((f) => f.endsWith('.js'))
	.sort();
assert.ok(viewFiles.length > 0, 'expected view/nimbus/*.js views');

for (const file of viewFiles) {
	const modName = `view.nimbus.${file.slice(0, -3)}`;
	check(() => {
		env.loadModule(modName);
	});
}

// 1c. Verify dynamic L.require('nimbus.*') targets exist on disk.
const dynamicRequireRe = /L\.require\(\s*['"](nimbus\.[A-Za-z0-9_]+)['"]\s*\)/g;
for (const [ dir, files ] of [ [ NIMBUS_RES_DIR, nimbusFiles ], [ NIMBUS_VIEW_DIR, viewFiles ] ]) {
	for (const file of files) {
		const src = fs.readFileSync(path.join(dir, file), 'utf8');
		let m;
		while ((m = dynamicRequireRe.exec(src)) !== null) {
			const targetFile = path.join(NIMBUS_RES_DIR, `${m[1].slice('nimbus.'.length)}.js`);
			check(() => assert.ok(fs.existsSync(targetFile), `dynamic L.require('${m[1]}') missing in ${file}`));
		}
	}
}

const api = loaded['nimbus.api'];
const uiHelpers = loaded['nimbus.ui_helpers'];
const accessShared = loaded['nimbus.access_shared'];
const snippets = loaded['nimbus.composer_snippets'];
const model = loaded['nimbus.composer_model'];

// 2. nimbus/api.js
check(() => assert.equal(api.formatBytes(0), '0 B'));
check(() => assert.equal(api.formatBytes(-5), '0 B'));
check(() => assert.equal(api.formatBytes(512), '512 B'));
check(() => assert.equal(api.formatBytes(1024), '1.00 KiB'));
check(() => assert.equal(api.formatBytes(1536), '1.50 KiB'));
check(() => assert.equal(api.formatBytes(1024 * 1024), '1.00 MiB'));

check(() => assert.equal(api.utf8ByteLength(''), 0));
check(() => assert.equal(api.utf8ByteLength('abc'), 3));
check(() => assert.equal(api.utf8ByteLength('中文'), 6));
check(() => assert.equal(api.utf8ByteLength(null), 0));

check(() => assert.equal(api.formatError(null), 'Unknown error'));
check(() => assert.equal(api.formatError('boom'), 'boom'));
check(() => assert.equal(api.formatError({ code: 'E_LOCKED', error: 'busy' }), 'Another operation is in progress: busy'));
check(() => assert.equal(api.formatError({ code: 'E_NOT_FOUND' }), 'Resource not found'));
check(() => assert.equal(api.formatError({ message: 'bad input' }), 'bad input'));
check(() => assert.equal(api.formatError({}), 'Operation failed'));

check(() => assert.equal(api.formatWarning({ code: 'W_TEST', message: 'Heads up' }), 'Heads up'));
check(() => assert.equal(api.formatWarning({ code: 'W_ONLY_CODE' }), 'W_ONLY_CODE'));
check(() => assert.equal(api.formatWarning('plain text'), 'plain text'));

check(() => assert.equal(api.buildApiUrl({ detected: false, port: 9090 }, '/ui/'), null));
check(() => assert.equal(api.buildApiUrl({ detected: true, listen: '0.0.0.0', port: 9090 }, '/ui/'), 'http://192.168.1.1:9090/ui/'));
check(() => assert.equal(api.buildApiUrl({ detected: true, listen: '::', port: 9090, scheme: 'https' }, '/api'), 'https://192.168.1.1:9090/api'));
check(() => assert.equal(api.buildApiUrl({ detected: true, listen: 'fd00::1', port: 9090 }, '/'), 'http://[fd00::1]:9090/'));
check(() => assert.equal(api.buildApiUrl({ detected: true, listen: '127.0.0.1', port: 9090 }), 'http://127.0.0.1:9090/'));

check(() => assert.equal(api.formatLanInterfaces([ 'lan' ], [ 'br-lan' ]), 'lan (br-lan)'));
check(() => assert.equal(api.formatLanInterfaces([ 'lan', 'guest' ], []), 'lan, guest'));
check(() => assert.equal(api.formatLanInterfaces([], [ 'br-lan' ]), 'br-lan'));
check(() => assert.equal(api.formatLanInterfaces([], []), ''));

check(() => assert.equal(api.isUploadCancelled(new Error('Upload cancelled by user')), true));
check(() => assert.equal(api.isUploadCancelled(new Error('Request aborted')), true));
check(() => assert.equal(api.isUploadCancelled(new Error('HTTP 500')), false));

// 3. nimbus/ui_helpers.js
check(() => assert.equal(uiHelpers.isValidJsonFilename('main.json'), true));
check(() => assert.equal(uiHelpers.isValidJsonFilename('my_sub-1.json'), true));
check(() => assert.equal(uiHelpers.isValidJsonFilename('.json'), false));
check(() => assert.equal(uiHelpers.isValidJsonFilename('../evil.json'), false));
check(() => assert.equal(uiHelpers.isValidJsonFilename('a/b.json'), false));
check(() => assert.equal(uiHelpers.isValidJsonFilename('a..b.json'), false));
check(() => assert.equal(uiHelpers.isValidJsonFilename('list.txt'), false));

check(() => assert.equal(uiHelpers.isValidListFilename('direct.txt'), true));
check(() => assert.equal(uiHelpers.isValidListFilename('cn_ipv4-2.txt'), true));
check(() => assert.equal(uiHelpers.isValidListFilename('.txt'), false));
check(() => assert.equal(uiHelpers.isValidListFilename('../bad.txt'), false));
check(() => assert.equal(uiHelpers.isValidListFilename('sub/bad.txt'), false));
check(() => assert.equal(uiHelpers.isValidListFilename('cfg.json'), false));

check(() => assert.equal(uiHelpers.isHttpUrl('https://example.com/list.txt'), true));
check(() => assert.equal(uiHelpers.isHttpUrl('  http://10.0.0.1:8080/a  '), true));
check(() => assert.equal(uiHelpers.isHttpUrl('ftp://example.com/a'), false));
check(() => assert.equal(uiHelpers.isHttpUrl('https://bad url.com'), false));
check(() => assert.equal(uiHelpers.isHttpUrl(''), false));

check(() => assert.equal(uiHelpers.prettyJson(null), '{}'));
check(() => assert.equal(uiHelpers.prettyJson(undefined), '{}'));
check(() => assert.equal(uiHelpers.prettyJson(0), '0'));
check(() => assert.equal(uiHelpers.prettyJson({ a: 1 }), '{\n  "a": 1\n}'));

check(() => deepEq(uiHelpers.parseJsonObject('   '), { ok: true, value: {} }));
check(() => deepEq(uiHelpers.parseJsonObject('{"x":2}'), { ok: true, value: { x: 2 } }));
check(() => deepEq(uiHelpers.parseJsonObject('[1,2]'), { ok: false, error: 'Value must be a JSON object.' }));
check(() => deepEq(uiHelpers.parseJsonObject('42'), { ok: false, error: 'Value must be a JSON object.' }));
check(() => {
	const bad = uiHelpers.parseJsonObject('{oops');
	assert.equal(bad.ok, false);
	assert.ok(String(bad.error).startsWith('Invalid JSON syntax: '));
});

check(() => {
	const box = uiHelpers.createErrBox();
	let scrolledWith = null;
	box.el.scrollIntoView = (arg) => { scrolledWith = arg; };
	const detached = box.showAndScroll;
	detached('boom');
	assert.equal(box.el.style.display, '');
	deepEq(scrolledWith, { block: 'nearest' });

	const boxNoScroll = uiHelpers.createErrBox();
	boxNoScroll.showAndScroll('no-scroll');
	assert.equal(boxNoScroll.el.style.display, '');
});

// 4. nimbus/access_shared.js
check(() => deepEq(accessShared.splitTokens('1.1.1.1, 2.2.2.2\n3.3.3.3; 4.4.4.4\t5.5.5.5'), [
	'1.1.1.1', '2.2.2.2', '3.3.3.3', '4.4.4.4', '5.5.5.5'
]));
check(() => deepEq(accessShared.splitTokens([ ' a ', '', 'b' ]), [ 'a', 'b' ]));
check(() => assert.equal(accessShared.formatMatchType('ip_port'), 'IP + Port'));
check(() => assert.equal(accessShared.formatMatchType('unknown_x'), 'unknown_x'));
check(() => assert.equal(accessShared.formatMatchType(''), '-'));
check(() => assert.equal(accessShared.formatProtoLabel('tcp_udp'), 'TCP + UDP'));
check(() => assert.equal(accessShared.formatProtoLabel(''), 'All'));
check(() => assert.equal(accessShared.summarizeArrayPreview([], 3), '-'));
check(() => assert.equal(accessShared.summarizeArrayPreview([ 'a', 'b' ], 3), 'a, b'));
check(() => assert.equal(accessShared.summarizeArrayPreview([ 'a', 'b', 'c', 'd' ], 2), 'a, b (+2 more)'));

// 5. nimbus/composer_snippets.js
check(() => deepEq(snippets.normalizeStringList([ ' a ', 'b', 'a', '', null ]), [ 'a', 'b' ]));
check(() => deepEq(snippets.normalizeStringList('  solo  '), [ 'solo' ]));

check(() => assert.equal(snippets.ruleActionNeedsTarget('dns', 'route'), true));
check(() => assert.equal(snippets.ruleActionNeedsTarget('dns', 'predefined'), false));
check(() => assert.equal(snippets.ruleActionNeedsTarget('route', 'route'), true));
check(() => assert.equal(snippets.ruleActionNeedsTarget('route', 'sniff'), false));
check(() => assert.equal(snippets.ruleActionNeedsTarget('route', 'reject'), false));
check(() => assert.equal(snippets.ruleActionNeedsTarget('route', ''), true));

check(() => {
	const split = snippets.splitRuleConfig({
		domain_suffix: [ 'example.com', 'example.org' ],
		port: [ '80', '443', 'bad' ],
		invert: true,
		custom_flag: 'keep'
	}, 'route');
	assert.equal(split.isLogical, false);
	deepEq(split.values.domain_suffix, [ 'example.com', 'example.org' ]);
	deepEq(split.values.port, [ 80, 443 ]);
	deepEq(split.extra, { invert: true, custom_flag: 'keep' });
});

check(() => {
	const split = snippets.splitRuleConfig({ type: 'logical', mode: 'or', rules: [] }, 'route');
	assert.equal(split.isLogical, true);
	deepEq(split.values, {});
	deepEq(split.extra, { type: 'logical', mode: 'or', rules: [] });
});

check(() => {
	const merged = snippets.mergeRuleConfig({ domain_suffix: [ 'a.com', 'a.com' ] }, { invert: true }, 'dns', false);
	assert.equal(merged.ok, true);
	deepEq(merged.value, { domain_suffix: [ 'a.com' ], invert: true });
});

check(() => {
	const bad = snippets.mergeRuleConfig({ domain_suffix: [ 'a.com' ] }, { domain_suffix: [ 'b.com' ] }, 'dns', false);
	assert.equal(bad.ok, false);
});

check(() => {
	const badLogical = snippets.mergeRuleConfig({ domain_suffix: [ 'a.com' ] }, { type: 'logical', mode: 'and', rules: [] }, 'dns', false);
	assert.equal(badLogical.ok, false);
});

check(() => {
	const cfg = {
		type: 'logical',
		mode: 'or',
		rules: [
			{ rule_set: [ 'geosite-cn', 'custom-rs' ] },
			{ rule_set: 'geosite-cn' }
		]
	};
	deepEq(snippets.extractRuleSetRefs(cfg), [ 'geosite-cn', 'custom-rs' ]);
	const res = snippets.removeRuleSetRef(cfg, 'geosite-cn');
	assert.equal(res.changed, true);
	deepEq(res.config, {
		type: 'logical',
		mode: 'or',
		rules: [ { rule_set: [ 'custom-rs' ] }, {} ]
	});
	// Original input must remain untouched.
	deepEq(snippets.extractRuleSetRefs(cfg), [ 'geosite-cn', 'custom-rs' ]);
});

check(() => {
	const resolved = snippets.resolveRuleSetSnippetConfig(
		{
			rule_set: [ 'geosite-cn', 'missing-rs' ],
			rules: [ { rule_set: [ 'missing-rs' ] } ]
		},
		[ 'geosite-cn', 'geoip-cn' ]
	);
	deepEq(resolved, {
		rule_set: [ 'geosite-cn' ],
		rules: [ { rule_set: [ 'missing-rs' ] } ]
	});
	const stripped = snippets.resolveRuleSetSnippetConfig({ rule_set: [ 'missing-rs' ], invert: true }, [ 'geosite-cn' ]);
	deepEq(stripped, { invert: true });
});

// 6. nimbus/composer_model.js
check(() => assert.equal(model.ipv4ToNetworkCidr('192.168.10.42', 24), '192.168.10.0/24'));
check(() => assert.equal(model.ipv4ToNetworkCidr('10.20.30.40', 16), '10.20.0.0/16'));
check(() => assert.equal(model.ipv4ToNetworkCidr('172.16.5.9', 32), '172.16.5.9/32'));
check(() => assert.equal(model.ipv4ToNetworkCidr('192.168.1.1', 0), '0.0.0.0/0'));
check(() => assert.equal(model.ipv4ToNetworkCidr('bad.ip', 24), null));

check(() => assert.equal(model.isLinkLocalOrLoopbackIp('127.0.0.1'), true));
check(() => assert.equal(model.isLinkLocalOrLoopbackIp('169.254.1.2'), true));
check(() => assert.equal(model.isLinkLocalOrLoopbackIp('::1'), true));
check(() => assert.equal(model.isLinkLocalOrLoopbackIp('fe80::1'), true));
check(() => assert.equal(model.isLinkLocalOrLoopbackIp('192.168.1.1'), false));
check(() => assert.equal(model.isLinkLocalOrLoopbackIp('fd00::1'), false));

check(() => {
	const merged = model.mergeOverridePatch(
		{
			services: [ { tag: 'api', listen: '127.0.0.1', secret: 'keep-real-secret' } ],
			log: { level: 'info' },
			secret: 'top-secret'
		},
		{
			services: [ { tag: 'api', listen: '0.0.0.0', secret: 'change-me' } ],
			log: { timestamp: true },
			secret: 'change-me'
		}
	);
	deepEq(merged, {
		services: [ { tag: 'api', listen: '0.0.0.0', secret: 'keep-real-secret' } ],
		log: { level: 'info', timestamp: true },
		secret: 'top-secret'
	});
});

check(() => {
	const items = [ { id: 'dup' }, { id: 'dup' }, { id: 'has,comma' }, { id: '*' }, { id: '' } ];
	model.ensureUniqueItemIds(items, 'ns', true);
	const ids = items.map((x) => x.id);
	assert.equal(new Set(ids).size, 5);
	assert.equal(ids[0], 'dup');
	assert.ok(ids.every((id) => id && id !== '*' && !/[\s,]/.test(id)));
});

check(() => {
	const d = model.normalizeDraft({
		outbound_groups: [
			{ id: 'g1', tag: 'Proxy', standalone_proxies: [ 'a', '*', 'b' ], node_sets: [ 'ns1', 'ns1', '' ] }
		]
	});
	assert.equal(d.schema_version, 1);
	deepEq(d.outbound_groups[0].standalone_proxies, [ '*' ]);
	deepEq(d.outbound_groups[0].node_sets, [ 'ns1' ]);
	deepEq(d.node_sets, []);
	deepEq(d.dns.rules, []);
	deepEq(d.route.rules, []);
});

check(() => {
	const draft = model.normalizeDraft({
		node_sets: [ { id: 'ns1', enabled: true } ],
		outbounds: [
			{ id: 'o1', enabled: true, type: 'ss', tag: 'Home-SS' },
			{ id: 'o2', enabled: true, type: 'direct', tag: 'Direct' },
			{ id: 'o3', enabled: false, type: 'vmess', tag: 'Disabled-VM' }
		],
		outbound_groups: [
			{ id: 'g_all', type: 'selector', tag: 'All', outbounds: [ 'Direct', 'Home-SS' ], standalone_proxies: [ '*' ], node_sets: [] },
			{ id: 'g_pick', type: 'urltest', tag: 'Pick', outbounds: [], standalone_proxies: [ 'o1', 'o3' ], node_sets: [ 'ns1' ] }
		]
	});
	const counts = model.computeLocalGroupCounts(draft, [ 'direct', 'block' ]);
	// Home-SS is already counted explicitly in g_all so it must not double-count as a node.
	deepEq(counts.g_all, { explicit: 2, nodes: 0, total: 2 });
	deepEq(counts.g_pick, { explicit: 0, nodes: 1, total: 1 });
});

check(() => {
	const makeDraft = (groups) => model.normalizeDraft({
		node_sets: [ { id: 'ns1', enabled: true } ],
		outbounds: [ { id: 'o1', enabled: true, type: 'ss', tag: 'Node1' } ],
		outbound_groups: groups
	});
	const gA = { id: 'g_a', type: 'selector', tag: 'A', outbounds: [ 'Node1' ], standalone_proxies: [], node_sets: [ 'ns1' ] };
	const gB = { id: 'g_b', type: 'urltest', tag: 'B', outbounds: [], standalone_proxies: [ '*' ], node_sets: [] };
	const d1 = makeDraft([ gA, gB ]);
	const d2 = makeDraft([ gB, gA ]);
	const profs = [ { id: 'p1', exists: true, filename: 'sub.json', mtime: 100, size_bytes: 2048 } ];
	const orderBefore = d2.outbound_groups.map((g) => g.id);
	const key1 = model.getNodeCountKey(d1, profs);
	const key2 = model.getNodeCountKey(d2, profs);
	assert.equal(key1, key2);
	// Must not mutate unsorted input outbound_groups order.
	deepEq(d2.outbound_groups.map((g) => g.id), orderBefore);
});

check(() => {
	// parseComposerFromPayload prefers composer_json string to preserve RFC 7396 null patch keys
	const parsed = model.parseComposerFromPayload({
		composer_json: JSON.stringify({ override: { dns: { disable_cache: null } } }),
		composer: { override: { dns: {} } }
	});
	assert.equal(parsed.override.dns.disable_cache, null);
});

check(() => {
	assert.equal(model.hasEmptyRuleCondition({}), true);
	assert.equal(model.hasEmptyRuleCondition({ type: 'logical', mode: 'and', rules: [] }), true);
	assert.equal(model.hasEmptyRuleCondition({ type: 'logical', mode: 'and', rules: [ { domain: [ 'a.com' ] }, {} ] }), true);
	assert.equal(model.hasEmptyRuleCondition({ domain: [ 'a.com' ] }), false);
	assert.equal(model.hasEmptyRuleCondition({ type: 'logical', mode: 'and', rules: [ { domain: [ 'a.com' ] } ] }), false);
});

check(() => {
	const draft = model.normalizeDraft({
		node_sets: [
			{ id: 'ns1', enabled: true },
			{ id: 'ns2', enabled: false }
		],
		outbounds: [
			{ id: 'o1', enabled: true, type: 'ss', tag: 'Home-SS' },
			{ id: 'o2', enabled: true, type: 'direct', tag: 'Direct' }
		],
		outbound_groups: [
			{ id: 'g1', type: 'selector', tag: 'Proxy', outbounds: [], standalone_proxies: [ '*' ], node_sets: [ '*' ] },
			{ id: 'g2', type: 'urltest', tag: 'Auto', outbounds: [ 'Home-SS' ], standalone_proxies: [], node_sets: [ 'ns2' ] }
		]
	});
	const ns1Refs = model.getGroupsUsingNodeSet(draft, 'ns1', true).map((x) => x.tag);
	const ns2Refs = model.getGroupsUsingNodeSet(draft, 'ns2', false).map((x) => x.tag);
	deepEq(ns1Refs, [ 'Proxy' ]);
	deepEq(ns2Refs, [ 'Auto' ]);
	const o1Refs = model.getGroupsUsingStandalone(draft, draft.outbounds[0], [ 'direct', 'block' ]).map((x) => x.tag);
	const o2Refs = model.getGroupsUsingStandalone(draft, draft.outbounds[1], [ 'direct', 'block' ]).map((x) => x.tag);
	deepEq(o1Refs, [ 'Proxy', 'Auto' ]);
	deepEq(o2Refs, []);
});

check(() => {
	const draft = model.normalizeDraft({});
	assert.equal(model.validateBeforeComposerSend(draft, 'bad override').ok, false);
	assert.equal(model.validateBeforeComposerSend(draft, null).ok, true);
	const huge = model.normalizeDraft({ override: { note: 'x'.repeat(300000) } });
	assert.equal(model.validateBeforeComposerSend(huge, null).reason, 'too_large');
});

console.log(`frontend tests passed (${nimbusFiles.length} modules + ${viewFiles.length} views loaded in DAG, ${assertions} assertions)`);
