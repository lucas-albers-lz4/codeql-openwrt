import copy
import json
import sys
import unittest

from policy.tests.test_v2_adapter import SetblockFixture, raw, digest, retained_inventory
from policy.v2_adapter import _ARCHIVED_OBSERVATION, assess_setblock_envelope
from policy.v2_resolver import ResolutionError


class ArchivedEnvelopeTests(SetblockFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        from pathlib import Path
        self.policy = (Path(__file__).resolve().parents[2] / 'corpus/profiles/luci-ssl-25.12/expected-capabilities.json').read_bytes()
        self.context['policy'] = digest(self.policy)
        self.envelope['context'] = copy.deepcopy(self.context)
        self.chosen = dict(self.selection, reference={'authority': 'openwrt-consumer:luci-ssl-25.12',
                                                      'id': 'luci-mod-system-mounts'},
                           verdict='intended_access')
        self.selected = {'observation': {'id': 'm4:effect:luci-setBlockDetect-system', 'source': 'usr/share/rpcd/ucode/luci',
                          'start': {'line': 532, 'column': 21}, 'end': {'line': 532, 'column': 68}}, 'claim': self.chosen}
        self.submitted = {'kind': 'archived-setblock-caller-assessment', 'version': 2,
                          'observation': {'id': 'm4:effect:luci-setBlockDetect-system', 'source': 'usr/share/rpcd/ucode/luci',
                          'start': {'line': 532, 'column': 21}, 'end': {'line': 532, 'column': 68}},
                          'claim': copy.deepcopy(self.chosen)}

    def assess(self):
        return assess_setblock_envelope(selection=self.selected, envelope_raw=raw(self.submitted),
                                        policy_raw=self.policy, corpus_raw=self.corpus,
                                        profile_raw=self.profile, inputs=self.inputs)

    def test_assessment_and_unassessed(self):
        result = self.assess()['claim']
        self.assertEqual(result['observation'], 'archived-neutral-observation')
        self.assertEqual(result['policy']['status'], 'assessed' if sys.platform == 'linux' else 'unassessed')
        self.submitted['claim'].update(reference=None, verdict=None)
        self.assertEqual(self.assess()['claim']['policy']['status'], 'unassessed')
        self.inputs.pop('effects')
        self.assertEqual(self.assess()['claim']['gate'], 'unknown')

    def test_identity_and_selection_boundaries(self):
        for key in ('id', 'source', 'start', 'end'):
            with self.subTest(key=key):
                old = self.submitted['observation'][key]
                self.submitted['observation'][key] = 'wrong'
                with self.assertRaises(ResolutionError): self.assess()
                self.submitted['observation'][key] = old
        for key in ('context', 'scope', 'pairs', 'reference', 'verdict'):
            with self.subTest(key=key):
                old = self.submitted['claim'][key]
                self.submitted['claim'][key] = 'wrong'
                with self.assertRaises(ResolutionError): self.assess()
                self.submitted['claim'][key] = old
        self.submitted['version'] = True
        with self.assertRaises(ResolutionError): self.assess()

    def test_selected_reference_validated_when_omitted(self):
        self.submitted['claim'].update(reference=None, verdict=None)
        self.chosen['reference']['id'] = 'wrong'
        with self.assertRaises(ResolutionError): self.assess()

    def test_legacy_readers_reject_same_bytes(self):
        import subprocess
        import tempfile
        from pathlib import Path
        from policy import interchange_contract
        payload = raw(self.submitted)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            docs = root / 'docs'
            docs.mkdir()
            (docs / sorted(interchange_contract.TYPED_ARRAY_NAMES)[0]).write_bytes(payload)
            with self.assertRaises(interchange_contract.ContractError):
                interchange_contract._typed_arrays(root)
            path = root / 'envelope.json'
            path.write_bytes(payload)
            result = subprocess.run([sys.executable, '-B', '-m', 'policy.setblock_table',
                                     '--typed-json', str(path), '--source-root',
                                     str(Path(__file__).resolve().parents[2] / 'policy/fixtures/getblock-source')],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('expected exactly one typed setBlockDetect record', result.stderr)

    def test_result_identity_is_detached(self):
        result = self.assess()
        result['observation']['start']['line'] = 1
        self.assertEqual(self.assess()['observation']['start']['line'], 532)
        self.submitted['observation']['start']['line'] = 1
        self.selected['observation']['start']['line'] = 1
        with self.assertRaises(ResolutionError): self.assess()

    def test_selected_authority_cannot_be_unreviewed(self):
        self.submitted['claim'].update(reference=None, verdict=None)
        for reference in (None, {'authority': 'other', 'id': 'luci-mod-system-mounts'}):
            with self.subTest(reference=reference):
                self.chosen['reference'] = reference
                self.chosen['verdict'] = None if reference is None else 'intended_access'
                with self.assertRaises(ResolutionError): self.assess()
        self.chosen['reference'] = {'authority': 'openwrt-consumer:luci-ssl-25.12',
                                    'id': 'luci-mod-system-mounts'}
        self.chosen['verdict'] = 'intended_access'
        self.policy = raw({'other': []})
        self.chosen['context']['policy'] = digest(self.policy)
        self.submitted['claim']['context']['policy'] = digest(self.policy)
        with self.assertRaisesRegex(ResolutionError, 'unsupported real assessed policy'): self.assess()

    def test_unavailable_evaluator_and_unassessed_gate(self):
        from unittest.mock import patch
        self.submitted['claim'].update(reference=None, verdict=None)
        result = self.assess()['claim']
        self.assertEqual(result['gate'], 'allow' if sys.platform == 'linux' else 'unknown')
        self.assertEqual(result['policy']['status'], 'unassessed')
        with patch('sys.platform', 'darwin'):
            result = self.assess()['claim']
        self.assertEqual((result['gate'], result['modeled_gate'], result['policy']['status']),
                         ('unknown', 'unknown', 'unassessed'))

    def test_linux_evaluator_availability_failures_only(self):
        from unittest.mock import patch
        for error in (OSError('libc unavailable'), OSError(12, 'newlocale failed'),
                      RuntimeError('C-locale fnmatch requires POSIX locale APIs')):
            with self.subTest(error=error), patch('sys.platform', 'linux'), \
                 patch('policy.oracle.evaluate_call', side_effect=error):
                result = self.assess()['claim']
                self.assertEqual((result['gate'], result['modeled_gate'], result['policy']['status']),
                                 ('unknown', 'unknown', 'unassessed'))
                self.assertIn('Linux libc evaluator unavailable', result['limits'])
                with self.assertRaises(type(error)):
                    self.run_adapter()
        with patch('sys.platform', 'linux'), patch('policy.oracle.evaluate_call',
                                                   side_effect=RuntimeError('unexpected evaluator defect')):
            with self.assertRaisesRegex(RuntimeError, 'unexpected evaluator defect'): self.assess()
        self.inputs['typed'] += b'changed'
        with patch('sys.platform', 'linux'), patch('policy.oracle.evaluate_call', side_effect=OSError('unavailable')):
            with self.assertRaisesRegex(ResolutionError, 'evidence byte identity'): self.assess()

    def test_session_acl_first_libc_failure_is_unknown(self):
        from unittest.mock import patch
        # On Linux the first fnmatch may occur in session_acls, before evaluate_call.
        # Force that real path independently of any prior cached libc handle.
        with patch('sys.platform', 'linux'), patch('policy.oracle._LIBC', None), \
             patch('policy.oracle._libc', side_effect=OSError('libc unavailable')) as load:
            result = self.assess()['claim']
            self.assertTrue(load.called)
            self.assertEqual((result['gate'], result['modeled_gate'], result['policy']['status']),
                             ('unknown', 'unknown', 'unassessed'))
            with self.assertRaisesRegex(OSError, 'libc unavailable'):
                self.run_adapter()

    def test_api_and_cli_read_only(self):
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        self.assess()  # Initialize any platform evaluator before forbidding opens.
        before = retained_inventory()
        with patch('builtins.open', side_effect=AssertionError('unexpected open')), \
             patch('os.open', side_effect=AssertionError('unexpected os.open')):
            self.assess()
        self.assertEqual(before, retained_inventory())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            values = {'selection': raw(self.selected), 'envelope': raw(self.submitted),
                      'policy': self.policy, 'corpus': self.corpus, 'profile': self.profile}
            for key, value in values.items(): (root / key).write_bytes(value)
            for key, value in self.inputs.items(): (root / ('evidence-' + key)).write_bytes(value)
            command = [sys.executable, '-B', '-m', 'policy.v2_adapter', '--family', 'setblock-envelope']
            for key in values: command.extend(['--' + key, str(root / key)])
            for key in self.inputs: command.extend(['--evidence', key + '=' + str(root / ('evidence-' + key))])
            inventory = lambda: {p.name: digest(p.read_bytes()) for p in root.iterdir()}
            original = inventory()
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['observation'], self.selected['observation'])
            self.assertEqual(inventory(), original)
            self.assertEqual(retained_inventory(), before)
            self.submitted['claim']['reference']['id'] = 'wrong'
            (root / 'envelope').write_bytes(raw(self.submitted))
            original = inventory()
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(inventory(), original)
            self.assertEqual(retained_inventory(), before)

    def test_legacy_snapshot_unchanged_and_rejects_envelope(self):
        import shutil
        import tempfile
        from pathlib import Path
        from policy import interchange_contract
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'snapshot'
            shutil.copytree(Path(__file__).parent / 'fixtures/ucode-snapshot', root)
            self.assertEqual(interchange_contract.validate_ucode_snapshot(root), (5, 19))
            (root / 'docs/m3-findings.json').write_bytes(raw(self.submitted))
            with self.assertRaisesRegex(interchange_contract.ContractError, 'expected typed record array'):
                interchange_contract.validate_ucode_snapshot(root)

    def test_modified_evidence_rejected(self):
        self.inputs['typed'] += b' '
        with self.assertRaisesRegex(ResolutionError, 'evidence byte identity'): self.assess()


if __name__ == '__main__': unittest.main()
