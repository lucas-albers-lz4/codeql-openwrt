import copy
import importlib.util
import json
import os
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('menu_delta_verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.expected = v.strict_json((HERE / 'oracle.json').read_bytes())['versions'][v.OLD]

    def reject_mutation(self, field, mutate):
        changed = copy.deepcopy(self.expected)
        mutate(changed)
        with self.assertRaisesRegex(ValueError, field + ' mismatch'):
            v.verify_version(changed, self.expected)

    def test_pinned_inventory_matches(self):
        v.verify_version(copy.deepcopy(self.expected), self.expected)

    def test_identity_and_multiplicity_mutations(self):
        for field, mutation in (
            ('files', lambda x: x['files'][0].update(source='wrong')),
            ('files', lambda x: x['files'][0].update(blob='0' * 40)),
            ('declarations', lambda x: x['declarations'].pop()),
            ('declarations', lambda x: x['declarations'].append(copy.deepcopy(x['declarations'][0]))),
            ('declarations', lambda x: x['declarations'][0].update(json_pointer='/wrong')),
            ('declarations', lambda x: x['declarations'][0]['spec'].update(order=-1)),
        ):
            with self.subTest(field=field, mutation=mutation):
                self.reject_mutation(field, mutation)

    def test_delta_and_order_mutation(self):
        oracle = v.strict_json((HERE / 'oracle.json').read_bytes())
        old, new = oracle['versions'][v.OLD], oracle['versions'][v.NEW]
        changes = v.compare(old, new)
        self.assertEqual(v.canonical(changes), v.canonical(oracle['changes']))
        self.assertEqual(sum(x['disposition'] == 'added' for x in changes), 3)
        self.assertEqual(sum(x['disposition'] == 'changed' for x in changes), 4)
        for change in changes:
            if change['disposition'] == 'changed':
                a, b = copy.deepcopy(change['old_spec']), copy.deepcopy(change['new_spec'])
                self.assertNotEqual(a.pop('order'), b.pop('order'))
                self.assertEqual(v.canonical(a), v.canonical(b))
        changed = copy.deepcopy(new)
        changed['declarations'][0]['spec']['order'] = -1
        self.assertNotEqual(v.canonical(v.compare(old, changed)), v.canonical(changes))

    def test_boolean_number_mutation_rejected(self):
        expected = {'files': [], 'declarations': [{'spec': {'value': False}}], 'duplicate_literal_routes': []}
        changed = copy.deepcopy(expected)
        changed['declarations'][0]['spec']['value'] = 0
        with self.assertRaisesRegex(ValueError, 'declarations mismatch'):
            v.verify_version(changed, expected)

    def test_types_and_strict_parsing(self):
        self.assertNotEqual(v.canonical({'x': False}), v.canonical({'x': 0}))
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            v.strict_json(b'{"x": 1, "x": 2}')
        for constant in (b'NaN', b'Infinity', b'-Infinity'):
            with self.assertRaisesRegex(ValueError, 'nonfinite JSON constant'):
                v.strict_json(b'{"x": ' + constant + b'}')
        for raw in (b'{"extra": 1e999}', b'{"nested": [0, {"x": -1e999}]}'):
            with self.assertRaisesRegex(ValueError, 'nonfinite JSON number'):
                v.strict_json(raw)
        with self.assertRaises(json.JSONDecodeError):
            v.strict_json(b'{')

    def test_repeated_route_from_distinct_source_is_not_collapsed(self):
        row = copy.deepcopy(self.expected['declarations'][0])
        changed = copy.deepcopy(self.expected)
        row['source'] = changed['files'][1]['source']
        changed['declarations'].append(row)
        with self.assertRaisesRegex(ValueError, 'declarations mismatch'):
            v.verify_version(changed, self.expected)

    def test_oracle_metadata_mutations_rejected(self):
        oracle = v.strict_json((HERE / 'oracle.json').read_bytes())
        v.verify_metadata(oracle)
        for key in ('consumer_revision', 'scope', 'report_kind', 'report_version', 'old_report_rows_reconciled'):
            changed = copy.deepcopy(oracle)
            changed[key] = False
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'oracle metadata mismatch: ' + key):
                v.verify_metadata(changed)

    def test_git_environment_does_not_redirect_repository(self):
        with tempfile.TemporaryDirectory() as root:
            repo = Path(root) / 'repo'
            repo.mkdir()
            subprocess.run(['git', 'init', '-q', str(repo)], check=True)
            outside = Path(root) / 'outside'
            outside.mkdir()
            with patch.dict(os.environ, {'GIT_DIR': str(repo / '.git')}):
                with self.assertRaises(subprocess.CalledProcessError):
                    v.git(outside, 'rev-parse', '--git-dir')

    def test_wrong_commit_is_rejected(self):
        with patch.object(v, 'git', return_value=b'0' * 40):
            with self.assertRaisesRegex(ValueError, 'commit identity mismatch'):
                v.observe('.', v.OLD)

    def test_wrong_path_or_blob_kind_is_rejected(self):
        for entry in (b'100644 blob ' + b'a' * 40 + b'\twrong\0',
                      b'120000 blob ' + b'a' * 40 + b'\t' + v.PATHS[0].encode() + b'\0'):
            with self.subTest(entry=entry), patch.object(v, 'git', side_effect=[v.OLD.encode(), entry]):
                with self.assertRaisesRegex(ValueError, 'source path or blob type mismatch'):
                    v.observe('.', v.OLD)


if __name__ == '__main__':
    unittest.main()
