import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from policy.v2_getblock import selection, assess_getblock
from policy.v2_resolver import ResolutionError

ROOT = Path(__file__).resolve().parents[2]


class GetblockTests(unittest.TestCase):
    def setUp(self):
        self.selection = selection()
        self.envelope = {'kind': 'archived-getblock-caller-assessment', 'version': 2,
                         'observation': copy.deepcopy(self.selection['observation']),
                         'claim': copy.deepcopy(self.selection['claim'])}
        self.inputs = {name: (ROOT / path).read_bytes() for name, path in {
            'observation': 'policy/fixtures/getblock-observation.csv',
            'source': 'policy/fixtures/getblock-source/usr/share/rpcd/ucode/luci',
            'login': 'policy/fixtures/rpcd.config', 'acl': 'policy/fixtures/luci-mod-system.json',
            'grants': 'policy/grants.json'}.items()}
        self.policy = (ROOT / 'corpus/profiles/luci-ssl-25.12/expected-capabilities.json').read_bytes()
        self.profile = (ROOT / 'corpus/profiles/luci-ssl-25.12/profile.json').read_bytes()
        self.corpus = (ROOT / 'corpus/lock.json').read_bytes()

    def run_case(self):
        return assess_getblock(selection=self.selection, envelope_raw=json.dumps(self.envelope).encode(),
                               policy_raw=self.policy, corpus_raw=self.corpus, profile_raw=self.profile,
                               inputs=self.inputs)['claim']

    def test_positive_and_unassessed(self):
        result = self.run_case()
        self.assertEqual(result['observation'], 'pinned-source-observation')
        self.assertEqual(result['gate'], 'allow' if sys.platform == 'linux' else 'unknown')
        self.assertEqual(result['policy']['status'], 'assessed' if sys.platform == 'linux' else 'unassessed')
        self.envelope['claim']['reference'] = self.envelope['claim']['verdict'] = None
        self.assertEqual(self.run_case()['policy']['status'], 'unassessed')

    def test_missing_each_input_is_unknown(self):
        for name in list(self.inputs):
            with self.subTest(name=name):
                saved = self.inputs.pop(name)
                result = self.run_case()
                self.assertEqual((result['gate'], result['policy']['status']), ('unknown', 'unassessed'))
                self.inputs[name] = saved
        for attr in ('policy', 'corpus', 'profile'):
            saved = getattr(self, attr)
            setattr(self, attr, None)
            self.assertEqual(self.run_case()['policy']['status'], 'unassessed')
            setattr(self, attr, saved)

    def test_invalid_evidence_and_caller_rejected(self):
        for name in self.inputs:
            with self.subTest(name=name):
                saved = self.inputs[name]
                self.inputs[name] += b'!'
                with self.assertRaises(ResolutionError): self.run_case()
                self.inputs[name] = saved
        self.selection['claim']['scope']['caller'] = 'root'
        with self.assertRaises(ResolutionError): self.run_case()

    def test_reference_and_context_rejected(self):
        self.envelope['claim']['reference']['id'] = 'root-administration'
        with self.assertRaises(ResolutionError): self.run_case()
        self.envelope['claim']['reference'] = copy.deepcopy(self.selection['claim']['reference'])
        self.envelope['claim']['context']['profile'] = 'other'
        with self.assertRaises(ResolutionError): self.run_case()

    def test_read_gate_controls_and_unasserted_allow(self):
        from types import SimpleNamespace
        matched = SimpleNamespace(group='luci-mod-system-mounts', perm='read', object='luci',
                                  function='getBlockDevices')
        evaluated = SimpleNamespace(outcome='allow', matched=matched)
        with patch('policy.v2_getblock.sys.platform', 'linux'), \
             patch('policy.oracle.session_acls', return_value=[]), \
             patch('policy.oracle.evaluate_call', return_value=evaluated):
            self.assertEqual(self.run_case()['policy']['status'], 'assessed')
            self.envelope['claim']['reference'] = self.envelope['claim']['verdict'] = None
            unassessed = self.run_case()
            self.assertEqual((unassessed['gate'], unassessed['policy']['status']),
                             ('allow', 'unassessed'))
            self.envelope['claim']['reference'], self.envelope['claim']['verdict'] = copy.deepcopy(self.selection['claim']['reference']), 'intended_access'
            for field, bad in (('perm', 'write'), ('function', 'setBlockDetect'),
                               ('group', 'root'), ('object', 'other')):
                original = getattr(matched, field)
                setattr(matched, field, bad)
                result = self.run_case()
                self.assertEqual((result['gate'], result['policy']['status']), ('unknown', 'unassessed'))
                setattr(matched, field, original)

    def test_omitted_reference_or_verdict_is_rejected(self):
        for field in ('reference', 'verdict'):
            with self.subTest(field=field):
                claim = self.envelope['claim']
                saved = claim.pop(field)
                with self.assertRaises(ResolutionError):
                    self.run_case()
                claim[field] = saved

    def test_caller_input_mapping_is_snapshotted_before_hashing(self):
        from policy.v2_adapter import _digest
        observation = self.inputs['observation']

        def mutate_after_check(raw):
            digest = _digest(raw)
            if raw == observation:
                self.inputs['source'] = b'replaced after pin check began'
            return digest

        with patch('policy.v2_getblock._digest', side_effect=mutate_after_check):
            result = self.run_case()
        self.assertEqual(result['observation'], 'pinned-source-observation')
        self.assertEqual(self.inputs['source'], b'replaced after pin check began')

    def test_selection_is_detached(self):
        first = selection()
        first['claim']['scope']['caller'] = 'root'
        first['claim']['scope']['packages']['caller'] = 'other'
        first['observation']['start']['line'] = 1
        second = selection()
        self.assertEqual(second['claim']['scope']['caller'], 'luci-mod-system-mounts')
        self.assertEqual(second['observation']['start']['line'], 481)
        self.selection = first
        with self.assertRaises(ResolutionError): self.run_case()

    def test_unavailable_evaluator_is_unknown(self):
        with patch('policy.v2_getblock.sys.platform', 'linux'), patch('policy.oracle.session_acls', side_effect=OSError('missing')):
            result = self.run_case()
        self.assertEqual((result['gate'], result['policy']['status']), ('unknown', 'unassessed'))


if __name__ == '__main__':
    unittest.main()
