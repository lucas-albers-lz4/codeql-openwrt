"""Fixture expectations: A and B assess independently; omitted intent is an
allow with unassessed judgment; missing evidence is unknown. Invalid asserted
references error even under conflict. Structural errors reject the submission.
"""
import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from policy import interchange_contract, v2_envelope
from policy.v2_resolver import ResolutionError


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return 'sha256:' + hashlib.sha256(value).hexdigest()


OBS = {'id': 'shared', 'source': 'fixture.uc', 'start': 1, 'end': 2}


def fixture(key, caller):
    corpus, profile = raw({'corpus': 'fixture'}), raw({'profile': 'fixture'})
    scope = {'caller': caller, 'profile': digest(profile), 'ingress': 'fixture',
             'entrypoint': 'fixture.read', 'packages': {
                 'caller': 'feed/' + caller + '/1@' + digest(raw(caller)),
                 'provider': 'feed/provider/1@' + digest(raw('provider'))}}
    pairs = [{'target': 'fixture:resource', 'operation': 'read'}]
    reference = {'authority': 'fixture:' + caller, 'id': 'intent:' + caller}
    policy = raw({reference['authority']: [{'id': reference['id'], 'scope': scope, 'pairs': pairs}]})
    context = {'corpus': digest(corpus), 'profile': digest(profile), 'policy': digest(policy)}
    binding = {'key': key, 'observation': OBS, 'scope': scope, 'context': context, 'pairs': pairs}
    gate = raw(dict(binding, allowed=True))
    effect = raw(dict(binding, available=True))
    context = dict(context, inputs={'gate': digest(gate), 'effect': digest(effect)})
    claim = {'key': key, 'scope': scope, 'pairs': pairs, 'context': context,
             'reference': reference, 'verdict': 'intended_access',
             'gate': digest(gate), 'effect': digest(effect)}
    return claim, dict(corpus=corpus, profile=profile, policy=policy, gate=gate, effect=effect)


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        a, ai = fixture('a', 'alice')
        b, bi = fixture('b', 'bob')
        self.selection = {'observation': copy.deepcopy(OBS), 'claims': [a, b]}
        self.envelope = {'kind': 'fixture-caller-assessment', 'version': 2,
                         'observation': copy.deepcopy(OBS), 'claims': copy.deepcopy([a, b])}
        self.inputs = {'a': ai, 'b': bi}

    def assess(self):
        return v2_envelope.assess(raw(self.envelope), selection=self.selection, inputs=self.inputs)

    def test_independent_assessment_and_unassessed(self):
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'assessed'])
        self.envelope['claims'][1].update(reference=None, verdict=None)
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'allow_unassessed'])

    def test_peer_reference_and_missing_evidence(self):
        self.envelope['claims'][1]['reference'] = self.envelope['claims'][0]['reference']
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'contract_error'])
        self.envelope['claims'][1]['reference'] = self.selection['claims'][1]['reference']
        self.inputs['b']['effect'] = None
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'unknown'])

    def test_semantic_duplicate_ignores_evidence_digests(self):
        a = self.selection['claims'][0]
        b = copy.deepcopy(a)
        b['key'] = 'b'
        context = {k: b['context'][k] for k in ('corpus', 'profile', 'policy')}
        binding = {'key': 'b', 'observation': OBS, 'scope': b['scope'],
                   'context': context, 'pairs': b['pairs']}
        gate, effect = raw(dict(binding, allowed=True)), raw(dict(binding, available=True))
        b['context']['inputs'] = {'gate': digest(gate), 'effect': digest(effect)}
        b['gate'], b['effect'] = digest(gate), digest(effect)
        self.selection['claims'][1] = b
        self.envelope['claims'][1] = copy.deepcopy(b)
        self.inputs['b'] = dict(self.inputs['a'], gate=gate, effect=effect)
        with self.assertRaisesRegex(ResolutionError, 'duplicate semantic'):
            self.assess()

    def test_missing_keyed_inputs_are_claim_local(self):
        del self.inputs['b']
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'contract_error'])

    def test_selected_reference_is_validated_even_when_unasserted(self):
        self.envelope['claims'][1].update(reference=None, verdict=None)
        self.selection['claims'][1]['reference']['id'] = 'missing'
        self.assertEqual([r['state'] for r in self.assess()], ['assessed', 'contract_error'])

    def test_context_identity_role_and_evidence_substitution(self):
        for field in ('corpus', 'profile', 'policy', 'gate', 'effect'):
            with self.subTest(field=field):
                old = self.inputs['b'][field]
                self.inputs['b'][field] = b'wrong'
                self.assertEqual(self.assess()[1]['state'], 'contract_error')
                self.inputs['b'][field] = old
        for field in ('scope', 'pairs', 'context'):
            with self.subTest(field=field):
                original = copy.deepcopy(self.envelope['claims'][1][field])
                self.envelope['claims'][1][field] = {}
                self.assertEqual(self.assess()[1]['state'], 'contract_error')
                self.envelope['claims'][1][field] = original

    def rebind(self, key):
        selected = next(c for c in self.selection['claims'] if c['key'] == key)
        submitted = next(c for c in self.envelope['claims'] if c['key'] == key)
        context = selected['context']
        binding = {'key': key, 'observation': OBS, 'scope': selected['scope'],
                   'context': {k: context[k] for k in ('corpus', 'profile', 'policy')},
                   'pairs': selected['pairs']}
        for field, name in (('gate', 'allowed'), ('effect', 'available')):
            value = raw(dict(binding, **{name: True}))
            self.inputs[key][field] = value
            context['inputs'][field] = digest(value)
            selected[field] = digest(value)
        submitted.update(context=copy.deepcopy(context), gate=selected['gate'], effect=selected['effect'])

    def test_rebound_evidence_with_wrong_binding_is_unknown(self):
        for field in ('gate', 'effect'):
            with self.subTest(field=field):
                self.setUp()
                record = json.loads(self.inputs['b'][field])
                record['scope']['packages']['caller'] = self.selection['claims'][0]['scope']['packages']['caller']
                altered = raw(record)
                self.inputs['b'][field] = altered
                self.selection['claims'][1]['context']['inputs'][field] = digest(altered)
                self.selection['claims'][1][field] = digest(altered)
                self.envelope['claims'][1]['context']['inputs'][field] = digest(altered)
                self.envelope['claims'][1][field] = digest(altered)
                result = self.assess()
                self.assertEqual(result[0]['state'], 'assessed')
                self.assertEqual(result[1]['state'], 'unknown')
                self.assertEqual(result[1][field], 'unknown')
                other = 'effect' if field == 'gate' else 'gate'
                self.assertEqual(result[1][other], 'available' if other == 'effect' else 'allow')

    def test_conflict_and_invalid_reference_precedence(self):
        claim = self.selection['claims'][1]
        policies = json.loads(self.inputs['b']['policy'])
        policies['fixture:other'] = []
        policies[claim['reference']['authority']][0]['scope']['caller'] = 'other'
        policy = raw(policies)
        self.inputs['b']['policy'] = policy
        claim['context']['policy'] = digest(policy)
        self.envelope['claims'][1]['context']['policy'] = digest(policy)
        self.inputs['b']['gate'] = None
        result = self.assess()
        self.assertEqual(result[0]['state'], 'assessed')
        self.assertEqual(result[1]['state'], 'contract_error')
        self.assertIn('inapplicable reference', result[1]['error'])
        policies[claim['reference']['authority']][0]['scope']['caller'] = 'bob'
        policy = raw(policies)
        self.inputs['b']['policy'] = policy
        claim['context']['policy'] = digest(policy)
        self.envelope['claims'][1]['context']['policy'] = digest(policy)
        self.assertEqual(self.assess()[1]['policy'], 'conflict')
        self.assertEqual(self.assess()[1]['state'], 'unknown')
        self.rebind('b')
        self.assertEqual(self.assess()[1], {'key': 'b', 'state': 'conflict', 'gate': 'allow',
                                          'effect': 'available', 'policy': 'conflict'})

    def test_real_v1_snapshot_and_cli_isolation(self):
        source = Path(__file__).parent / 'fixtures' / 'ucode-snapshot'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'snapshot'
            shutil.copytree(source, root)
            outside = Path(tmp) / 'v2-fixture.json'
            outside.write_bytes(raw(self.envelope))
            self.assertEqual(interchange_contract.validate_ucode_snapshot(root), (5, 19))
            command = [sys.executable, '-B', '-m', 'policy.interchange_contract', '--ucode-root', str(root), '--snapshot']
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            target = root / 'docs' / 'm3-findings.json'
            target.write_bytes(outside.read_bytes())
            with self.assertRaisesRegex(interchange_contract.ContractError, 'expected typed record array'):
                interchange_contract.validate_ucode_snapshot(root)
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('expected typed record array', result.stderr)

    def test_setblock_direct_reader_rejects_before_writes(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / 'repo'
            for item in ('policy', 'corpus', 'reports'):
                shutil.copytree(root / item, repo / item, ignore=shutil.ignore_patterns('__pycache__'))
            payload = Path(tmp) / 'fixture.json'
            payload.write_bytes(raw(self.envelope))
            reports = [repo / 'reports/m4-block-device-exec.json', repo / 'reports/handler_effects.json']
            before = [p.read_bytes() for p in reports]
            result = subprocess.run([sys.executable, '-B', '-m', 'policy.setblock_table',
                                     '--typed-json', str(payload), '--source-root',
                                     str(root / 'policy/fixtures/getblock-source')],
                                    cwd=repo, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('expected exactly one typed setBlockDetect record', result.stderr)
            self.assertEqual(before, [p.read_bytes() for p in reports])

    def test_structure_and_raw_json_rejected(self):
        for version in (1, True, '2'):
            self.envelope['version'] = version
            with self.assertRaises(ResolutionError): self.assess()
        self.envelope['version'] = 2
        self.envelope['claims'].append(copy.deepcopy(self.envelope['claims'][0]))
        with self.assertRaises(ResolutionError): self.assess()
        with self.assertRaises(ValueError):
            v2_envelope.assess(b'{"kind":1,"kind":2}', selection=self.selection, inputs=self.inputs)

    def test_old_interchange_discovery_and_direct_rejection(self):
        with tempfile.TemporaryDirectory() as root:
            docs = Path(root) / 'docs'
            docs.mkdir()
            typed = docs / sorted(interchange_contract.TYPED_ARRAY_NAMES)[0]
            typed.write_bytes(raw([{'record_type': 'fixture'}]))
            before = interchange_contract._typed_arrays(Path(root))
            outside = Path(root) / 'v2-fixture.json'
            outside.write_bytes(raw(self.envelope))
            self.assertEqual(before, interchange_contract._typed_arrays(Path(root)))
            typed.write_bytes(outside.read_bytes())
            with self.assertRaises(interchange_contract.ContractError):
                interchange_contract._typed_arrays(Path(root))
            typed.write_bytes(raw([{'record_type': 'fixture'}]))
            (docs / 'v2-fixture.json').write_bytes(outside.read_bytes())
            with self.assertRaises(interchange_contract.ContractError):
                interchange_contract._typed_arrays(Path(root))


if __name__ == '__main__': unittest.main()
