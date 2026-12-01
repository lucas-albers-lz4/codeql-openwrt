import copy
import json
import sys
import unittest

from policy.tests.test_v2_adapter import AssessedSetblockTests, raw
from policy.v2_adapter import _ARCHIVED_OBSERVATION, assess_setblock_envelope
from policy.v2_resolver import ResolutionError


class ArchivedEnvelopeTests(AssessedSetblockTests):
    def setUp(self):
        super().setUp()
        self.chosen = dict(self.selection, reference=copy.deepcopy(self.envelope['reference']),
                           verdict=self.envelope['verdict'])
        self.selected = {'observation': copy.deepcopy(_ARCHIVED_OBSERVATION), 'claim': self.chosen}
        self.submitted = {'kind': 'archived-setblock-caller-assessment', 'version': 2,
                          'observation': copy.deepcopy(_ARCHIVED_OBSERVATION),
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

    def test_modified_evidence_rejected(self):
        self.inputs['typed'] += b' '
        with self.assertRaisesRegex(ResolutionError, 'evidence byte identity'): self.assess()


if __name__ == '__main__': unittest.main()
