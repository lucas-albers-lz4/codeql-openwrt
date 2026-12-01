"""Fixture-only, explicitly selected raw JSON assessment envelope.

All bytes and the selection are supplied independently by the caller. Digests
bind bytes; they do not authenticate their origin or establish execution.
There is no writer, discovery, production policy adapter, or persistent format.
"""
import hashlib
import re

from .v2_json import InputError, parse_json
from .v2_resolver import ResolutionError, resolve
from .setblock_table import same_json

_DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')


def _digest(raw):
    if not isinstance(raw, bytes):
        raise ResolutionError('expected selected bytes')
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _keys(rows, label):
    if not isinstance(rows, list):
        raise ResolutionError(f'{label} must be a list')
    result = {}
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('key'), str)
                or not row['key'].strip() or row['key'] != row['key'].strip()):
            raise ResolutionError(f'{label} key unavailable')
        if row['key'] in result:
            raise ResolutionError(f'duplicate {label} key')
        result[row['key']] = row
    return result


def assess(raw, *, selection, inputs):
    """Assess synthetic fixture claims using independently selected bytes.

    Selection contains observation and claims; each selected claim has key,
    scope, pairs, context, reference and verdict. Context has corpus, profile,
    policy and inputs (gate/effect) SHA-256 identities. Inputs maps each claim
    key to corpus, profile, policy, gate and effect raw bytes; evidence may be
    absent. The envelope repeats selection fields, but cannot select them.
    """
    envelope = parse_json(raw)
    if (not isinstance(selection, dict) or set(selection) != {'observation', 'claims'}
            or not isinstance(envelope, dict)
            or set(envelope) != {'kind', 'version', 'observation', 'claims'}
            or envelope['kind'] != 'fixture-caller-assessment'
            or type(envelope['version']) is not int or envelope['version'] != 2):
        raise ResolutionError('invalid fixture envelope or selection')
    observation = envelope['observation']
    if (not isinstance(observation, dict) or set(observation) != {'id', 'source', 'start', 'end'}
            or any(not isinstance(observation[k], str) or not observation[k].strip()
                   or observation[k] != observation[k].strip() for k in ('id', 'source'))
            or type(observation['start']) is not int or type(observation['end']) is not int
            or observation['start'] < 0 or observation['end'] < observation['start']
            or not same_json(observation, selection['observation'])):
        raise ResolutionError('invalid or mismatched shared observation')
    selected = _keys(selection['claims'], 'selection')
    claims = _keys(envelope['claims'], 'claim')
    if (not isinstance(inputs, dict) or any(not isinstance(k, str) or not k.strip()
                                           or k != k.strip() for k in inputs)
            or set(inputs) - set(selected)):
        raise ResolutionError('invalid selected input keys')
    results = []
    semantics = []
    for key, claim in claims.items():
        try:
            chosen = selected.get(key)
            fields = {'key', 'scope', 'pairs', 'context', 'reference', 'verdict', 'gate', 'effect'}
            if not isinstance(chosen, dict) or set(chosen) != fields or set(claim) != fields:
                raise ResolutionError('invalid claim or missing selection')
            # Claims may omit asserted reference or evidence, but may not replace them.
            for field in ('key', 'scope', 'pairs', 'context'):
                if not same_json(claim[field], chosen[field]):
                    raise ResolutionError('claim differs from independent selection')
            for field in ('reference', 'verdict', 'gate', 'effect'):
                if claim[field] is not None and not same_json(claim[field], chosen[field]):
                    raise ResolutionError('claim differs from independently selected value')
            if (claim['reference'] is None) != (claim['verdict'] is None):
                raise ResolutionError('reference and verdict required together')
            if (chosen['reference'] is None) != (chosen['verdict'] is None):
                raise ResolutionError('selected reference and verdict required together')
            context = chosen['context']
            if (not isinstance(context, dict) or set(context) != {'corpus', 'profile', 'policy', 'inputs'}
                    or not isinstance(context['inputs'], dict) or set(context['inputs']) != {'gate', 'effect'}
                    or any(not isinstance(v, str) or not _DIGEST.fullmatch(v)
                           for v in [context['corpus'], context['profile'], context['policy'],
                                     *context['inputs'].values()])):
                raise ResolutionError('invalid selected context')
            scope = chosen['scope']
            if (not isinstance(scope, dict) or scope.get('profile') != context['profile']
                    or not isinstance(scope.get('packages'), dict)
                    or set(scope['packages']) != {'caller', 'provider'}):
                raise ResolutionError('invalid selected role scope')
            supplied = inputs.get(key)
            if not isinstance(supplied, dict) or set(supplied) != {'corpus', 'profile', 'policy', 'gate', 'effect'}:
                raise ResolutionError('invalid selected inputs')
            for field in ('corpus', 'profile', 'policy'):
                if _digest(supplied[field]) != context[field]:
                    raise ResolutionError('selected byte identity mismatch')
            authorities = parse_json(supplied['policy'])
            # Validate an asserted reference before examining evidence or reporting conflict.
            if chosen['reference'] is not None:
                resolve(scope=scope, pairs=chosen['pairs'], authorities=authorities,
                        reference=chosen['reference'], verdict=chosen['verdict'])
            policy = resolve(scope=scope, pairs=chosen['pairs'], authorities=authorities,
                             reference=claim['reference'], verdict=claim['verdict'])
            binding = {'key': key, 'observation': observation, 'scope': scope,
                       'context': {k: context[k] for k in ('corpus', 'profile', 'policy')},
                       'pairs': chosen['pairs']}
            valid = {}
            for field, property_name in (('gate', 'allowed'), ('effect', 'available')):
                value = supplied[field]
                if value is not None and _digest(value) != context['inputs'][field]:
                    raise ResolutionError('selected evidence identity mismatch')
                if chosen[field] != context['inputs'][field]:
                    raise ResolutionError('selected evidence reference mismatch')
                expected = dict(binding, **{property_name: True})
                valid[field] = (claim[field] is not None and value is not None
                                and same_json(parse_json(value), expected))
            if valid['gate'] and valid['effect']:
                state = {'matched': 'assessed', 'unassessed': 'allow_unassessed',
                         'conflict': 'conflict'}[policy['status']]
            else:
                state = 'unknown'
            results.append({'key': key, 'state': state,
                            'gate': 'allow' if valid['gate'] else 'unknown',
                            'effect': 'available' if valid['effect'] else 'unknown',
                            'policy': policy['status']})
            # Evidence digests include the claim key and cannot define question identity.
            semantics.append([scope, sorted((p['target'], p['operation']) for p in chosen['pairs']),
                              {k: context[k] for k in ('corpus', 'profile', 'policy')}])
        except (ResolutionError, InputError) as exc:
            results.append({'key': key, 'state': 'contract_error', 'gate': 'unknown',
                            'effect': 'unknown', 'error': str(exc)})
    for index, semantic in enumerate(semantics):
        if any(same_json(semantic, other) for other in semantics[:index]):
            raise ResolutionError('duplicate semantic primary claim')
    return results
