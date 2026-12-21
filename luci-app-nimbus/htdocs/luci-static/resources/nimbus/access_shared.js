'use strict';
'require baseclass';
'require nimbus.api as nimbusApi';
'require nimbus.ui_helpers as uiHelpers';

function splitTokens(raw) {
	if (Array.isArray(raw))
		return raw.map(function(v) { return String(v || '').trim(); }).filter(Boolean);
	return String(raw || '')
		.split(/[\r\n,;\t ]+/)
		.map(function(s) { return s.trim(); })
		.filter(Boolean);
}

function renderPolicyBadge(policy, isDevice) {
	if (policy === 'bypass')
		return E('span', { 'class': 'label' }, _('Bypass (Direct)'));
	if (policy === 'block')
		return E('span', { 'class': 'label warning' }, isDevice ? _('Block WAN') : _('Block (Reject)'));
	return E('span', { 'class': 'label notice' }, _('Proxy'));
}

function formatMatchType(mtype) {
	var map = {
		'ip': _('IP / CIDR'),
		'port': _('Port / Range'),
		'ip_port': _('IP + Port'),
		'domain': _('Domain Suffix'),
		'list': _('IP / Domain List')
	};
	return map[mtype] || mtype || '-';
}

function formatProtoLabel(proto) {
	var map = {
		'all': _('All'),
		'tcp': 'TCP',
		'udp': 'UDP',
		'tcp_udp': 'TCP + UDP'
	};
	return map[proto] || proto || _('All');
}

function summarizeArrayPreview(items, maxShown) {
	var arr = Array.isArray(items) ? items : [];
	if (arr.length === 0)
		return '-';
	var cap = maxShown || 3;
	var head = arr.slice(0, cap).join(', ');
	if (arr.length > cap)
		return _('%s (+%d more)').format(head, arr.length - cap);
	return head;
}

function renderInvalidLinesContent(res) {
	var items = (res && Array.isArray(res.invalid_lines)) ? res.invalid_lines : [];
	if (items.length === 0)
		return nimbusApi.formatError(res);

	return [
		E('strong', {}, nimbusApi.formatError(res)),
		E('ul', {}, items.map(function(item) {
			return E('li', {}, _('Line %d: "%s" — %s').format(item.line || 0, item.text || '', item.reason || _('invalid entry')));
		}))
	];
}

function renderInvalidLinesBox(res) {
	return E('div', { 'class': 'alert-message error' }, renderInvalidLinesContent(res));
}

function notifyReloadWarnings(res) {
	if (res && Array.isArray(res.warnings) && res.warnings.length > 0)
		uiHelpers.notifyWarnings(_('Access Control Warnings:'), res.warnings);
}

return baseclass.extend({
	splitTokens: splitTokens,
	renderPolicyBadge: renderPolicyBadge,
	formatMatchType: formatMatchType,
	formatProtoLabel: formatProtoLabel,
	summarizeArrayPreview: summarizeArrayPreview,
	renderInvalidLinesContent: renderInvalidLinesContent,
	renderInvalidLinesBox: renderInvalidLinesBox,
	notifyReloadWarnings: notifyReloadWarnings
});
