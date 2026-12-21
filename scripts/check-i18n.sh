#!/bin/sh
# Validate LuCI .po syntax (msgfmt), .pot/.po msgid parity, and canonical whitespace.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PO_ROOT="${1:-${SCRIPT_DIR}/../luci-app-nimbus/po}"

[ -d "$PO_ROOT" ] || {
    printf 'Error: PO directory not found: %s\n' "$PO_ROOT" >&2
    exit 1
}

if command -v msgfmt >/dev/null 2>&1; then
    find "$PO_ROOT" -type f -name '*.po' | sort | while IFS= read -r f; do
        [ -n "$f" ] || continue
        msgfmt --check -o /dev/null "$f" </dev/null
    done
else
    printf 'Warning: msgfmt not found, skipping .po syntax check\n' >&2
fi

if command -v python3 >/dev/null 2>&1; then
    python3 - "$PO_ROOT" <<'PY'
import json
import pathlib
import re
import sys


def parse_entries(path: pathlib.Path) -> list:
    entries = []
    cur_id = None
    cur_str = None
    mode = None

    def flush():
        nonlocal cur_id, cur_str, mode
        if cur_id is not None:
            entries.append((cur_id, cur_str if cur_str is not None else ''))
        cur_id = None
        cur_str = None
        mode = None

    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('msgid "') and line.endswith('"'):
            flush()
            cur_id = line[7:-1]
            mode = 'id'
        elif line.startswith('msgstr "') and line.endswith('"'):
            cur_str = line[8:-1]
            mode = 'str'
        elif re.match(r'^msgstr\[\d+\] ".*"$', line):
            part = line[line.index('"') + 1:-1]
            cur_str = (cur_str or '') + part
            mode = 'str'
        elif line.startswith('msgid_plural "'):
            mode = None
        elif mode and line.startswith('"') and line.endswith('"'):
            part = line[1:-1]
            if mode == 'id':
                cur_id += part
            else:
                cur_str += part
        elif not line or line.startswith('#'):
            flush()
    flush()
    return entries


def check_ws(ids: list, label: str) -> None:
    for s in ids:
        if s != re.sub(r'[ \t]+', ' ', s.strip()) or re.search(r'\\[ntr]', s.replace('\\\\', '')):
            sys.exit(f'Non-canonical whitespace in {label} msgid: {s!r}')


def unescape_po(s: str) -> str:
    return s.replace('\\"', '"').replace('\\\\', '\\')


def collect_source_msgids(pkg_root: pathlib.Path):
    htdocs = pkg_root / 'htdocs'
    if not htdocs.is_dir():
        return None
    src_ids = set()
    pat = re.compile(r"""(?<![A-Za-z0-9_$])_\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*\)""")
    for js in sorted(htdocs.rglob('*.js')):
        txt = js.read_text(encoding='utf-8')
        for m in pat.finditer(txt):
            s = m.group(2).replace("\\'", "'").replace('\\"', '"').replace('\\\\', '\\')
            if s:
                src_ids.add(s)
    menu_dir = pkg_root / 'root' / 'usr' / 'share' / 'luci' / 'menu.d'
    if menu_dir.is_dir():
        for jf in sorted(menu_dir.glob('*.json')):
            data = json.loads(jf.read_text(encoding='utf-8'))
            for v in data.values():
                if isinstance(v, dict) and isinstance(v.get('title'), str) and v['title']:
                    src_ids.add(v['title'])
    acl_dir = pkg_root / 'root' / 'usr' / 'share' / 'rpcd' / 'acl.d'
    if acl_dir.is_dir():
        for jf in sorted(acl_dir.glob('*.json')):
            data = json.loads(jf.read_text(encoding='utf-8'))
            for v in data.values():
                if isinstance(v, dict) and isinstance(v.get('description'), str) and v['description']:
                    src_ids.add(v['description'])
    return src_ids


po_root = pathlib.Path(sys.argv[1])
src_ids = collect_source_msgids(po_root.parent)

for pot in sorted((po_root / 'templates').glob('*.pot')):
    pot_entries = parse_entries(pot)
    pot_ids = [mid for mid, _ in pot_entries if mid]
    check_ws(pot_ids, pot.name)
    seen = set()
    dups = []
    for mid in pot_ids:
        if mid in seen:
            dups.append(mid)
        seen.add(mid)
    if dups:
        sys.exit(f'Duplicate msgid(s) in {pot.name}: {dups[:5]}')
    pot_set = seen
    if src_ids is not None and pot.stem == 'nimbus':
        pot_unesc = {unescape_po(s) for s in pot_set}
        missing_in_pot = sorted(src_ids - pot_unesc)
        orphan_in_pot = sorted(pot_unesc - src_ids)
        if missing_in_pot or orphan_in_pot:
            sys.exit(f'Source/POT mismatch for {pot.name}: missing_in_pot={missing_in_pot[:5]}, orphan_in_pot={orphan_in_pot[:5]}')
    for po in sorted(po_root.glob(f'*/{pot.stem}.po')):
        if po.parent.name == 'templates':
            continue
        po_entries = parse_entries(po)
        rel = str(po.relative_to(po_root))
        po_ids = [mid for mid, _ in po_entries if mid]
        check_ws(po_ids, rel)
        po_set = set(po_ids)
        if po_set != pot_set:
            missing = sorted(pot_set - po_set)[:5]
            extra = sorted(po_set - pot_set)[:5]
            sys.exit(f'msgid mismatch between {pot.name} and {rel}: missing={missing}, extra={extra}')
        empty_tr = [mid for mid, mstr in po_entries if mid and not mstr]
        if empty_tr:
            sys.exit(f'Empty msgstr translation(s) in {rel}: {empty_tr[:5]}')
PY
else
    printf 'Warning: python3 not found, skipping .pot/.po parity and whitespace check\n' >&2
fi
