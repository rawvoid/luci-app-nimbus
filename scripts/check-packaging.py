#!/usr/bin/env python3
"""Validate OpenWrt packaging scripts (bare '$', shellcheck) and install manifest parity."""

import os
import pathlib
import re
import shutil
import subprocess
import sys


def extract_block(text: str, name: str) -> tuple[str, int]:
    pat = re.compile(rf'^define {re.escape(name)}\n(.*?)\nendef$', re.MULTILINE | re.DOTALL)
    matches = list(pat.finditer(text))
    if len(matches) == 0:
        sys.exit(f'Error: missing block "define {name}" in nimbus/Makefile')
    if len(matches) > 1:
        sys.exit(f'Error: duplicate block "define {name}" in nimbus/Makefile')
    m = matches[0]
    body_start_line = text[:m.start(1)].count('\n') + 1
    return m.group(1), body_start_line


def check_scriptlets(text: str) -> None:
    for scriptlet in ('prerm', 'postinst'):
        body, start_line = extract_block(text, f'Package/nimbus/{scriptlet}')
        lines = body.splitlines()
        if not lines or lines[0] != '#!/bin/sh':
            first = lines[0] if lines else '<empty>'
            sys.exit(
                f'Error: Package/nimbus/{scriptlet} first line must be "#!/bin/sh", got {first!r}'
            )
        for offset, line in enumerate(lines):
            if '$' in line.replace('$$', ''):
                lineno = start_line + offset
                sys.exit(
                    f'Error: unescaped bare "$" in nimbus/Makefile:{lineno} ({scriptlet}): {line}'
                )
        unescaped = body.replace('$$', '$') + '\n'
        res = subprocess.run(
            ['shellcheck', '-s', 'sh', '-'],
            input=unescaped,
            text=True,
            encoding='utf-8',
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            sys.stderr.write(
                f'Error: shellcheck failed for Package/nimbus/{scriptlet} '
                f'(nimbus/Makefile:{start_line}+):\n'
            )
            if res.stdout:
                sys.stderr.write(res.stdout)
            if res.stderr:
                sys.stderr.write(res.stderr)
            sys.exit(1)


def check_install_manifest(text: str, files_dir: pathlib.Path) -> int:
    install_body, install_start_line = extract_block(text, 'Package/nimbus/install')
    install_line_re = re.compile(
        r'^\t\$\(INSTALL_(?:CONF|BIN|DATA)\)\s+\./files/(\S+)\s+\$\(1\)/(\S+)\s*$'
    )
    install_dir_re = re.compile(r'^\t\$\(INSTALL_DIR\)\s+\$\(1\)/(\S+)\s*$')
    file_ref_re = re.compile(r'\./files/(\S+)')

    created_dirs: set[str] = set()
    seen: set[str] = set()
    dups: list[str] = []

    for offset, line in enumerate(install_body.splitlines()):
        lineno = install_start_line + offset
        m_dir = install_dir_re.match(line)
        if m_dir:
            created_dirs.add(m_dir.group(1).rstrip('/'))
            continue
        if '$(INSTALL_DIR)' in line:
            sys.exit(
                f'Error: malformed $(INSTALL_DIR) line in nimbus/Makefile:{lineno}: {line}'
            )
        if not file_ref_re.search(line):
            continue
        m = install_line_re.match(line)
        if not m:
            sys.exit(
                f'Error: malformed install line in nimbus/Makefile:{lineno}: {line}'
            )
        src_rel, dst_rel = m.group(1), m.group(2)
        if src_rel != dst_rel:
            sys.exit(
                f'Error: install src/dst mismatch in nimbus/Makefile:{lineno}: '
                f'src={src_rel!r} dst={dst_rel!r}'
            )
        parent = pathlib.PurePosixPath(dst_rel).parent.as_posix()
        if parent != '.' and parent not in created_dirs:
            sys.exit(
                f'Error: missing $(INSTALL_DIR) $(1)/{parent} before nimbus/Makefile:{lineno}'
            )
        if src_rel in seen:
            dups.append(src_rel)
        seen.add(src_rel)

    if dups:
        sys.exit(f'Error: duplicate install entries in nimbus/Makefile: {sorted(set(dups))}')

    actual: set[str] = set()
    for root, _, filenames in os.walk(files_dir):
        for fname in filenames:
            if fname == '.DS_Store':
                continue
            full = pathlib.Path(root) / fname
            if full.is_file():
                actual.add(full.relative_to(files_dir).as_posix())

    missing_in_makefile = sorted(actual - seen)
    stale_in_makefile = sorted(seen - actual)

    if missing_in_makefile or stale_in_makefile:
        parts = []
        if missing_in_makefile:
            parts.append(f'missing_in_makefile={missing_in_makefile}')
        if stale_in_makefile:
            parts.append(f'stale_in_makefile={stale_in_makefile}')
        sys.exit(f'Error: nimbus/Makefile install manifest mismatch: {", ".join(parts)}')

    return len(seen)


def main() -> None:
    if len(sys.argv) > 1:
        repo_root = pathlib.Path(sys.argv[1])
    else:
        repo_root = pathlib.Path(__file__).resolve().parent.parent

    if not repo_root.is_dir():
        sys.exit(f'Error: repository root not found: {repo_root}')
    if shutil.which('shellcheck') is None:
        sys.exit('Error: required command not found: shellcheck')

    makefile = repo_root / 'nimbus' / 'Makefile'
    files_dir = repo_root / 'nimbus' / 'files'

    if not makefile.is_file():
        sys.exit(f'Error: Makefile not found: {makefile}')
    if not files_dir.is_dir():
        sys.exit(f'Error: files directory not found: {files_dir}')

    text = makefile.read_text(encoding='utf-8')
    check_scriptlets(text)
    count = check_install_manifest(text, files_dir)
    print(f'[packaging] verified prerm/postinst (shellcheck + bare "$") and {count} install entries')


if __name__ == '__main__':
    main()
