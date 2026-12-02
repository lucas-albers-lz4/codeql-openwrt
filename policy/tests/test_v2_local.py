import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from policy.tests.test_v2_setblock_envelope import ArchivedEnvelopeTests
from policy.tests.test_v2_adapter import raw
from policy import v2_local


class LocalTests(ArchivedEnvelopeTests):
    def kwargs(self):
        return dict(selection=self.selected, envelope_raw=raw(self.submitted), policy_raw=self.policy,
                    corpus_raw=self.corpus, profile_raw=self.profile, inputs=self.inputs)

    def test_real_adapter_and_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            outcome = v2_local.write(temp, **self.kwargs())
            target = Path(temp) / v2_local.FILENAME
            if sys.platform == 'linux':
                self.assertEqual(outcome, 'written')
                self.assertEqual(v2_local.verify(target, **self.kwargs()), 'verified')
                self.inputs.pop('effects')
                self.assertEqual(v2_local.verify(target, **self.kwargs()), 'unknown')
                target.unlink()
            else:
                self.assertEqual(outcome, 'unknown')
            self.assertFalse(target.exists())
            self.inputs.pop('errors', None)
            self.assertEqual(v2_local.write(temp, **self.kwargs()), 'unknown')
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_file_contract_with_recomputed_results(self):
        # Exercise file behavior on every platform; this mock is not Linux evidence.
        result = {'observation': copy.deepcopy(self.selected['observation']), 'claim': {
            'observation': 'archived-neutral-observation', 'gate': 'allow',
            'policy': {'status': 'assessed', 'reference': copy.deepcopy(self.chosen['reference']), 'verdict': 'intended_access'}, 'modeled_gate': 'allow', 'limits': ['synthetic test'], 'typed_unknowns': [], 'typed_assumptions': []}}
        with tempfile.TemporaryDirectory() as temp, patch('policy.v2_local.assess_setblock_envelope', return_value=result):
            target = Path(temp) / v2_local.FILENAME
            self.assertEqual(v2_local.write(temp, **self.kwargs()), 'written')
            original = target.read_bytes()
            self.assertEqual(v2_local.write(temp, **self.kwargs()), 'unchanged')
            self.assertEqual(v2_local.verify(target, **self.kwargs()), 'verified')
            kwargs = self.kwargs()
            kwargs['envelope_raw'] += b' '
            with self.assertRaisesRegex(ValueError, 'expected envelope'):
                v2_local.verify(target, **kwargs)
            altered = json.loads(original)
            altered['result']['claim']['limits'] = ['forged']
            target.write_bytes(v2_local._encode(altered))
            with self.assertRaisesRegex(ValueError, 'differs from recomputed'):
                v2_local.verify(target, **self.kwargs())
            with self.assertRaisesRegex(ValueError, 'existing artifact differs'):
                v2_local.write(temp, **self.kwargs())
            target.unlink()
            target.symlink_to(Path(temp) / 'elsewhere')
            with self.assertRaises(OSError):
                v2_local.write(temp, **self.kwargs())
            target.unlink()
            os.mkfifo(target)
            with self.assertRaisesRegex(ValueError, 'regular'):
                v2_local.write(temp, **self.kwargs())
            target.unlink()
            target.mkdir()
            with self.assertRaisesRegex(ValueError, 'regular'):
                v2_local.write(temp, **self.kwargs())
            self.assertEqual(sorted(p.name for p in Path(temp).iterdir()), [v2_local.FILENAME])

    def test_reference_mode_bound_even_if_each_is_valid(self):
        with tempfile.TemporaryDirectory() as temp:
            result = {'observation': self.selected['observation'], 'claim': {
                'observation': 'archived-neutral-observation', 'gate': 'allow', 'policy': {'status': 'assessed', 'reference': copy.deepcopy(self.chosen['reference']), 'verdict': 'intended_access'}, 'modeled_gate': 'allow', 'limits': [], 'typed_unknowns': [], 'typed_assumptions': []}}
            with patch('policy.v2_local.assess_setblock_envelope', return_value=result):
                self.assertEqual(v2_local.write(temp, **self.kwargs()), 'written')
                target = Path(temp) / v2_local.FILENAME
                assessed = self.kwargs()
                self.submitted['claim'].update(reference=None, verdict=None)
                unassessed = self.kwargs()
                with self.assertRaisesRegex(ValueError, 'expected envelope'):
                    v2_local.verify(target, **unassessed)
                target.unlink()
                result['claim']['policy'] = {'status': 'unassessed'}
                self.assertEqual(v2_local.write(temp, **unassessed), 'written')
                with self.assertRaisesRegex(ValueError, 'expected envelope'):
                    v2_local.verify(target, **assessed)

    def test_real_invalid_inputs_fail_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            for field in ('policy_raw', 'corpus_raw', 'profile_raw'):
                kwargs = self.kwargs()
                kwargs[field] += b'changed'
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'identity'):
                    v2_local.write(temp, **kwargs)
            self.inputs['effects'] += b'changed'
            with self.assertRaisesRegex(ValueError, 'evidence byte identity'):
                v2_local.write(temp, **self.kwargs())
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_malformed_artifacts_and_link_failure(self):
        result = {'observation': self.selected['observation'], 'claim': {
            'observation': 'archived-neutral-observation', 'gate': 'allow', 'policy': {'status': 'assessed', 'reference': copy.deepcopy(self.chosen['reference']), 'verdict': 'intended_access'}, 'modeled_gate': 'allow', 'limits': [], 'typed_unknowns': [], 'typed_assumptions': []}}
        with tempfile.TemporaryDirectory() as temp, patch('policy.v2_local.assess_setblock_envelope', return_value=result):
            target = Path(temp) / v2_local.FILENAME
            with patch('policy.v2_local.os.link', side_effect=OSError('link failure')):
                with self.assertRaisesRegex(OSError, 'link failure'):
                    v2_local.write(temp, **self.kwargs())
            self.assertEqual(list(Path(temp).iterdir()), [])
            for data in (b'{', b'{"kind":1,"kind":2}', b'{"x":NaN}'):
                target.write_bytes(data)
                with self.subTest(data=data), self.assertRaises(ValueError):
                    v2_local.verify(target, **self.kwargs())

    def test_cli_unknown_and_invalid_evidence(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            values = {'selection': raw(self.selected), 'envelope': raw(self.submitted),
                      'policy': self.policy, 'corpus': self.corpus, 'profile': self.profile}
            command = [sys.executable, '-B', '-m', 'policy.v2_local', 'write', '--output-dir', temp]
            for name, value in values.items():
                path = base / name
                path.write_bytes(value)
                command.extend(['--' + name, str(path)])
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (3, 'unknown\n'))
            self.assertFalse((base / v2_local.FILENAME).exists())
            path = base / 'bad'
            path.write_bytes(b'bad')
            result = subprocess.run(command + ['--evidence', 'effects=' + str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('evidence byte identity', result.stderr)
            self.assertFalse((base / v2_local.FILENAME).exists())

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux libc evaluator')
    def test_real_assessed_and_unassessed_cross_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / v2_local.FILENAME
            assessed = self.kwargs()
            self.assertEqual(v2_local.write(temp, **assessed), 'written')
            self.assertEqual(v2_local.verify(target, **assessed), 'verified')
            self.submitted['claim'].update(reference=None, verdict=None)
            unassessed = self.kwargs()
            with self.assertRaisesRegex(ValueError, 'expected envelope'):
                v2_local.verify(target, **unassessed)
            target.unlink()
            self.assertEqual(v2_local.write(temp, **unassessed), 'written')
            self.assertEqual(v2_local.verify(target, **unassessed), 'verified')
            with self.assertRaisesRegex(ValueError, 'expected envelope'):
                v2_local.verify(target, **assessed)

    def test_unknown_still_rejects_policy_and_list_tampering(self):
        result = {'observation': self.selected['observation'], 'claim': {
            'observation': 'archived-neutral-observation', 'gate': 'allow', 'modeled_gate': 'allow',
            'policy': {'status': 'assessed', 'reference': copy.deepcopy(self.chosen['reference']),
                       'verdict': 'intended_access'},
            'limits': [], 'typed_unknowns': [], 'typed_assumptions': []}}
        with tempfile.TemporaryDirectory() as temp, patch('policy.v2_local.assess_setblock_envelope', return_value=result) as adapter:
            v2_local.write(temp, **self.kwargs())
            target = Path(temp) / v2_local.FILENAME
            original = json.loads(target.read_bytes())
            adapter.return_value = {'claim': {'observation': 'unknown', 'gate': 'unknown'}}
            self.assertEqual(v2_local.verify(target, **self.kwargs()), 'unknown')
            for key, value in (('policy', {'status': 'unassessed'}),
                               ('policy', {'status': 'assessed', 'reference': {'id': 'wrong'}, 'verdict': 'intended_access'}),
                               ('policy', {'status': 'assessed', 'reference': self.chosen['reference'], 'verdict': 'wrong'}),
                               ('limits', [None])):
                altered = copy.deepcopy(original)
                altered['result']['claim'][key] = value
                target.write_bytes(v2_local._encode(altered))
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, 'result framing'):
                    v2_local.verify(target, **self.kwargs())

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux libc evaluator')
    def test_linux_cli_round_trip_and_legacy_readers(self):
        import subprocess
        from policy import interchange_contract
        from policy.tests.test_v2_adapter import retained_inventory
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            out = base / 'out'
            out.mkdir()
            values = {'selection': raw(self.selected), 'envelope': raw(self.submitted),
                      'policy': self.policy, 'corpus': self.corpus, 'profile': self.profile}
            common = []
            for name, value in values.items():
                path = base / name
                path.write_bytes(value)
                common.extend(['--' + name, str(path)])
            for name, value in self.inputs.items():
                path = base / ('evidence-' + name)
                path.write_bytes(value)
                common.extend(['--evidence', name + '=' + str(path)])
            before = retained_inventory()
            command = [sys.executable, '-B', '-m', 'policy.v2_local']
            write = subprocess.run(command + ['write', '--output-dir', str(out)] + common, capture_output=True, text=True)
            self.assertEqual((write.returncode, write.stdout), (0, 'written\n'), write.stderr)
            target = out / v2_local.FILENAME
            document = json.loads(target.read_bytes())
            self.assertEqual(document['envelope'], self.submitted)
            self.assertEqual(document['result']['observation'], self.selected['observation'])
            claim = document['result']['claim']
            self.assertEqual(claim['policy'], {'status': 'assessed', 'reference': self.chosen['reference'],
                                              'verdict': 'intended_access'})
            typed = json.loads(self.inputs['typed'])[0]
            self.assertEqual(claim['typed_assumptions'], typed['assumptions'])
            self.assertEqual(claim['typed_unknowns'], typed['unknowns'])
            verify = subprocess.run(command + ['verify', '--artifact', str(target)] + common, capture_output=True, text=True)
            self.assertEqual((verify.returncode, verify.stdout), (0, 'verified\n'), verify.stderr)
            docs = base / 'docs'
            docs.mkdir()
            (docs / sorted(interchange_contract.TYPED_ARRAY_NAMES)[0]).write_bytes(target.read_bytes())
            with self.assertRaises(interchange_contract.ContractError):
                interchange_contract._typed_arrays(base)
            legacy = subprocess.run([sys.executable, '-B', '-m', 'policy.setblock_table',
                                     '--typed-json', str(target), '--source-root',
                                     str(Path(__file__).resolve().parents[2] / 'policy/fixtures/getblock-source')],
                                    capture_output=True, text=True)
            self.assertNotEqual(legacy.returncode, 0)
            self.assertIn('expected exactly one typed setBlockDetect record', legacy.stderr)
            self.assertEqual(retained_inventory(), before)
