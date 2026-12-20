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
import pathlib
import re
import sys


def parse_msgids(path: pathlib.Path) -> list:
    ids, cur = [], None
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('msgid "'):
            if cur is not None:
                ids.append(cur)
            cur = line[7:-1]
        elif cur is not None and line.startswith('"') and line.endswith('"'):
            cur += line[1:-1]
        elif cur is not None and (not line or line.startswith(('msgstr', 'msgid_plural', '#'))):
            ids.append(cur)
            cur = None
    if cur is not None:
        ids.append(cur)
    return [s for s in ids if s]


def check_ws(ids: list, label: str) -> None:
    for s in ids:
        if s != re.sub(r'[ \t]+', ' ', s.strip()) or re.search(r'\\[ntr]', s.replace('\\\\', '')):
            sys.exit(f'Non-canonical whitespace in {label} msgid: {s!r}')


po_root = pathlib.Path(sys.argv[1])
for pot in sorted((po_root / 'templates').glob('*.pot')):
    pot_ids = parse_msgids(pot)
    check_ws(pot_ids, pot.name)
    pot_set = set(pot_ids)
    for po in sorted(po_root.glob(f'*/{pot.stem}.po')):
        if po.parent.name == 'templates':
            continue
        po_ids = parse_msgids(po)
        rel = str(po.relative_to(po_root))
        check_ws(po_ids, rel)
        po_set = set(po_ids)
        if po_set != pot_set:
            missing = sorted(pot_set - po_set)[:5]
            extra = sorted(po_set - pot_set)[:5]
            sys.exit(f'msgid mismatch between {pot.name} and {rel}: missing={missing}, extra={extra}')
PY
else
    printf 'Warning: python3 not found, skipping .pot/.po parity and whitespace check\n' >&2
fi
