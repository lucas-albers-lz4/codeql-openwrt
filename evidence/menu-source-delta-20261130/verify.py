#!/usr/bin/env python3
"""Verify a retained six-file source inventory against pinned LuCI Git objects."""
import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess

OLD = 'b2e0be4b46ec0fd43394c081fa7c50657af14011'
NEW = '688b22fbc420365fe9d24d87db1767d83b49a257'
PATHS = (
    'applications/luci-app-firewall/root/usr/share/luci/menu.d/luci-app-firewall.json',
    'applications/luci-app-package-manager/root/usr/share/luci/menu.d/luci-app-package-manager.json',
    'modules/luci-base/root/usr/share/luci/menu.d/luci-base.json',
    'modules/luci-mod-network/root/usr/share/luci/menu.d/luci-mod-network.json',
    'modules/luci-mod-status/root/usr/share/luci/menu.d/luci-mod-status.json',
    'modules/luci-mod-system/root/usr/share/luci/menu.d/luci-mod-system.json',
)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError('nonfinite JSON constant: ' + value)
    def finite_float(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError('nonfinite JSON number: ' + value)
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant,
                      parse_float=finite_float)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def git(repo, *args):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                          check=True, capture_output=True, timeout=30,
                          env={key: value for key, value in os.environ.items()
                               if not key.startswith('GIT_')}).stdout


def observe(repo, revision):
    if git(repo, 'rev-parse', revision + '^{commit}').decode().strip() != revision:
        raise ValueError('commit identity mismatch')
    files, rows = [], []
    for path in PATHS:
        entry = git(repo, 'ls-tree', '--full-tree', '-z', revision, '--', path)
        header, name = entry.rstrip(b'\0').split(b'\t', 1)
        mode, kind, blob = header.decode('ascii').split()
        if name.decode('utf-8') != path or mode != '100644' or kind != 'blob':
            raise ValueError('source path or blob type mismatch: ' + path)
        raw = git(repo, 'cat-file', 'blob', blob)
        document = strict_json(raw)
        if not isinstance(document, dict):
            raise ValueError('menu document must be an object: ' + path)
        files.append({'source': path, 'blob': blob, 'sha256': hashlib.sha256(raw).hexdigest(),
                      'size': len(raw), 'declaration_count': len(document)})
        for route, spec in sorted(document.items()):
            if not isinstance(spec, dict):
                raise ValueError('menu declaration must be an object: ' + path)
            rows.append({'source': path, 'route': route,
                         'json_pointer': '/' + route.replace('~', '~0').replace('/', '~1'),
                         'spec': spec, 'source_blob': blob})
    counts = Counter(row['route'] for row in rows)
    return {'files': files, 'declarations': rows,
            'duplicate_literal_routes': sorted(route for route, count in counts.items() if count > 1)}


def verify_version(actual, expected):
    # Canonical JSON retains booleans versus numbers, unlike Python equality.
    for field in ('files', 'declarations', 'duplicate_literal_routes'):
        if canonical(actual[field]) != canonical(expected[field]):
            raise ValueError(field + ' mismatch')


def compare(old, new):
    def index(version):
        result = {}
        for row in version['declarations']:
            key = (row['source'], row['route'])
            if key in result:
                raise ValueError('duplicate source and route')
            result[key] = row
        return result
    before, after = index(old), index(new)
    changes = []
    for key in sorted(before.keys() | after.keys()):
        a, b = before.get(key), after.get(key)
        if a is None or b is None or canonical(a['spec']) != canonical(b['spec']):
            changes.append({'source': key[0], 'route': key[1],
                            'old_spec': a['spec'] if a else None,
                            'new_spec': b['spec'] if b else None,
                            'disposition': 'added' if a is None else 'removed' if b is None else 'changed'})
    return changes


def verify_metadata(oracle):
    metadata = {'consumer_revision': '5c1cc3610ab4076509e382b07117f409e454d299',
                'scope': 'exact six historical source paths; not newer profile admission',
                'report_kind': 'menu_route_source_inventory', 'report_version': 1,
                'old_report_rows_reconciled': 60}
    for key, expected in metadata.items():
        if canonical(oracle[key]) != canonical(expected):
            raise ValueError('oracle metadata mismatch: ' + key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('luci_repo', type=Path, help='Git repository containing both pinned commits')
    args = parser.parse_args()
    oracle = strict_json((Path(__file__).parent / 'oracle.json').read_bytes())
    verify_metadata(oracle)
    observed = {}
    for revision in (OLD, NEW):
        observed[revision] = observe(args.luci_repo, revision)
        verify_version(observed[revision], oracle['versions'][revision])
    if canonical(compare(observed[OLD], observed[NEW])) != canonical(oracle['changes']):
        raise ValueError('changes mismatch')
    print('Verified 60 and 63 declarations in six pinned source files.')


if __name__ == '__main__':
    main()
