"""Read-only replay of the pinned getBlockDevices observation.

Input identities are consistency pins, not authentication or runtime evidence.
"""
import copy
import csv
import io
import sys

from . import getblock_table as table, oracle
from .v2_adapter import (_digest, _REAL_AUTHORITY, _REAL_CORPUS, _REAL_PACKAGES,
                         _REAL_POLICY, _REAL_PROFILE)
from .v2_json import parse_json
from .v2_resolver import ResolutionError, resolve, validate_context

_PINS = {
    'observation': 'sha256:8ba3a5dc591c4672f5c91ac4da4060bddd2bc5e44aba0f2f8ed43cf6ad735579',
    'source': 'sha256:' + table.SOURCE_SHA256,
    'login': 'sha256:87870ce2884e31bddf9744b6bbe201e11b5f62991dc2169f6afe810372cd8ac2',
    'acl': 'sha256:16a24f388ca457758afbea4ff2283ad5984b0146d01697a6955ea84f42cb7924',
    'grants': 'sha256:b34cdc9b9403c0ca21761ca340d6840e2b23f522486c4d6f7e139a4fa77b12bc',
}
_SCOPE = {'caller': 'luci-mod-system-mounts', 'profile': _REAL_PROFILE,
         'ingress': 'ubus_http', 'entrypoint': 'ubus_http:luci.getBlockDevices',
         'packages': copy.deepcopy(_REAL_PACKAGES)}
_PAIRS = [{'target': 'ubus:luci.getBlockDevices', 'operation': 'invoke'}]
_CONTEXT = {'corpus': _REAL_CORPUS, 'profile': _REAL_PROFILE, 'policy': _REAL_POLICY, 'inputs': _PINS}
_REFERENCE = {'authority': _REAL_AUTHORITY, 'id': 'luci-mod-system-mounts'}


def _assess_claim(*, selection, envelope_raw, policy_raw, corpus_raw, profile_raw, inputs):
    """Evaluate one selected caller; missing evidence or libc leaves it unknown."""
    if selection != {'context': _CONTEXT, 'scope': _SCOPE, 'pairs': _PAIRS,
                     'reference': _REFERENCE, 'verdict': 'intended_access'}:
        raise ResolutionError('unsupported selected getblock scope or context')
    envelope = parse_json(envelope_raw)
    if not isinstance(envelope, dict) or set(envelope) != {'kind', 'version', 'context', 'reference', 'verdict'}:
        raise ResolutionError('invalid v2 envelope')
    validate_context(_CONTEXT, {k: envelope[k] for k in ('kind', 'version', 'context')})
    if envelope['reference'] not in (None, _REFERENCE):
        raise ResolutionError('unsupported selected reference')
    # Policy is independently selected and validated before reference resolution.
    for raw, pin in ((policy_raw, _REAL_POLICY), (corpus_raw, _REAL_CORPUS), (profile_raw, _REAL_PROFILE)):
        if raw is not None and (not isinstance(raw, bytes) or _digest(raw) != pin):
            raise ResolutionError('selected byte identity mismatch')
    if not isinstance(inputs, dict):
        raise ResolutionError('invalid evidence inputs')
    # Freeze the caller's mapping before checking and consuming its byte values.
    inputs = dict(inputs)
    if set(inputs) - set(_PINS):
        raise ResolutionError('invalid evidence inputs')
    if any(not isinstance(v, bytes) or _digest(v) != _PINS[k] for k, v in inputs.items()):
        raise ResolutionError('evidence byte identity mismatch')
    # The exact policy pin is the reviewed consumer snapshot; validate its clauses.
    if policy_raw is not None:
        registry = parse_json(policy_raw)
        entries = registry.get('expectations', []) if isinstance(registry, dict) else []
        ids = [e.get('expectation_id') if isinstance(e, dict) else None for e in entries]
        if (registry.get('profile') != table.PROFILE or len(ids) != len(set(ids))
                or ids.count('luci-mod-system-mounts') != 1):
            raise ResolutionError('invalid selected registry')
        entry = entries[ids.index('luci-mod-system-mounts')]
        if (entry.get('session_class') != 'luci-mod-system-mounts' or entry.get('synthetic') is not True
                or entry.get('ingress') != 'ubus_http' or 'entrypoint_id' in entry
                or {'target_id': 'ubus:luci.getBlockDevices', 'op': 'invoke'} not in entry.get('intended_access', [])
                or not any(h.get('sink_kind') == 'popen' and h.get('constraint') == 'fixed_command'
                           and '/sbin/block info' in h.get('examples', [])
                           for h in entry.get('allowed_helper_effects', []))):
            raise ResolutionError('unsupported selected registry definition')
    policy = resolve(scope=_SCOPE, pairs=_PAIRS,
                     authorities={_REAL_AUTHORITY: [{'id': _REFERENCE['id'], 'scope': _SCOPE, 'pairs': _PAIRS}]},
                     reference=envelope['reference'], verdict=envelope['verdict'])
    result = {'observation': 'unknown', 'gate': 'unknown', 'policy': {'status': 'unassessed'},
              'limits': ['CSV bytes do not authenticate a producer or establish complete extraction',
                         'source model does not establish package installation, registration or live execution',
                         'gate assumes the ubus HTTP route and luci object exist',
                         'fixed string-form popen uses a shell; policy and helper evidence are separate',
                         'supplementary root evidence does not establish the delegated caller',
                         'lexical shadowing and unmodeled call shapes are not resolved by the table']}
    if corpus_raw is not None:
        lock = parse_json(corpus_raw)
        if (lock.get('repos', {}).get('luci', {}).get('sha') != oracle.LUCI_SHA
                or lock.get('packages', {}).get('rpcd', {}).get('PKG_SOURCE_VERSION') != oracle.RPCD_SHA
                or lock.get('packages', {}).get('uhttpd', {}).get('PKG_SOURCE_VERSION') != oracle.UHTTPD_SHA):
            raise ResolutionError('unsupported gate revisions')
    if profile_raw is not None:
        profile = parse_json(profile_raw)
        if profile.get('profile') != table.PROFILE or profile.get('uhttpd', {}).get('no_ubusauth') != 0:
            raise ResolutionError('unsupported profile')
    if 'observation' in inputs:
        try:
            rows = list(csv.reader(io.StringIO(inputs['observation'].decode('utf-8'), newline=''), strict=True))
        except (UnicodeDecodeError, csv.Error) as exc:
            raise ResolutionError('invalid observation') from exc
        if rows != [list(table.COLUMNS), list(table.EXPECTED)]:
            raise ResolutionError('unexpected observation')
    if 'source' in inputs and inputs['source'].decode('utf-8').splitlines()[478:481] != [
            '\tgetBlockDevices: {', '\t\tcall: function() {',
            "\t\t\tconst block = popen('/sbin/block info 2>/dev/null');"]:
        raise ResolutionError('unexpected source command')
    if 'grants' in inputs:
        grants = parse_json(inputs['grants'])
        for session, record_id in table.GRANT_IDS.items():
            matches = [g for g in grants if g.get('record_id') == record_id]
            expected = {'session_class': session, 'profile': table.PROFILE, 'ingress': 'ubus_http',
                        'entrypoint_id': _SCOPE['entrypoint'], 'target_id': _PAIRS[0]['target'], 'op': 'invoke',
                        'record_type': 'policy_grant', 'producer': 'policy_facts', 'evidence_status': 'fact',
                        'corpus_revision': _REAL_CORPUS, 'ubus_object': 'luci', 'method': 'getBlockDevices',
                        'assessment': 'intended_access',
                        'expectation_id': 'root-administration' if session == 'root' else 'luci-mod-system-mounts'}
            if len(matches) != 1 or any(matches[0].get(k) != v for k, v in expected.items()):
                raise ResolutionError('unexpected grant evidence')
    if {'observation', 'source'} <= inputs.keys():
        result['observation'] = 'pinned-source-observation'
    if any(x is None for x in (policy_raw, corpus_raw, profile_raw)) or set(inputs) != set(_PINS):
        return result
    if sys.platform != 'linux':
        result['limits'].append('Linux libc evaluator unavailable on this platform')
        return result
    logins = {x.username: x for x in oracle.parse_rpcd_logins(inputs['login'].decode('utf-8'))}
    acl = parse_json(inputs['acl'])
    entries = []
    for group, body in acl.items():
        for perm in ('read', 'write'):
            for name, value in body.get(perm, {}).items():
                entries.extend(oracle._iter_scope_grants(group, perm, name, value, 'luci-mod-system.json'))
    try:
        login = logins['luci-mod-system-mounts']
        session = oracle.Session(session_class='luci-mod-system-mounts', sid=oracle.MOUNTS_FIXTURE_SID,
                                 login=login, acls=oracle.session_acls(login, entries))
        evaluated = oracle.evaluate_call(session_class='luci-mod-system-mounts', sid=oracle.MOUNTS_FIXTURE_SID,
                                         object='luci', function='getBlockDevices', data={}, no_ubusauth=0,
                                         sessions={oracle.MOUNTS_FIXTURE_SID: session}, object_exists=True)
    except OSError:
        result['limits'].append('Linux libc evaluator unavailable')
        return result
    except RuntimeError as exc:
        if str(exc) not in {'C-locale fnmatch requires Linux glibc or musl', 'C-locale fnmatch requires POSIX locale APIs'}:
            raise
        result['limits'].append('Linux libc evaluator unavailable')
        return result
    if (evaluated.outcome == 'allow' and evaluated.matched is not None
            and evaluated.matched.group == 'luci-mod-system-mounts' and evaluated.matched.perm == 'read'
            and evaluated.matched.object == 'luci' and evaluated.matched.function == 'getBlockDevices'):
        result['gate'] = 'allow'
        if policy['status'] == 'matched':
            result['policy'] = dict(policy, status='assessed')
    return result


_OBSERVATION = {'id': table.EFFECT_ID, 'source': table.SOURCE_PATH,
               'start': {'line': 481, 'column': 18}, 'end': {'line': 481, 'column': 54}}


def assess_getblock(*, selection, envelope_raw, policy_raw, corpus_raw, profile_raw, inputs):
    """Replay the exact selected observation for an independently selected caller."""
    import json
    from .setblock_table import same_json
    fields = {'context', 'scope', 'pairs', 'reference', 'verdict'}
    if (not isinstance(selection, dict) or set(selection) != {'observation', 'claim'}
            or not same_json(selection['observation'], _OBSERVATION)
            or not isinstance(selection['claim'], dict) or set(selection['claim']) != fields):
        raise ResolutionError('invalid selected observation or claim')
    chosen = selection['claim']
    envelope = parse_json(envelope_raw)
    if (not isinstance(envelope, dict) or set(envelope) != {'kind', 'version', 'observation', 'claim'}
            or envelope['kind'] != 'archived-getblock-caller-assessment'
            or type(envelope['version']) is not int or envelope['version'] != 2
            or not same_json(envelope['observation'], _OBSERVATION)
            or not isinstance(envelope['claim'], dict) or set(envelope['claim']) != fields):
        raise ResolutionError('invalid archived envelope or observation')
    claim = envelope['claim']
    if any(not same_json(claim[k], chosen[k]) for k in ('context', 'scope', 'pairs')):
        raise ResolutionError('claim differs from independent selection')
    if any(claim[k] is not None and not same_json(claim[k], chosen[k]) for k in ('reference', 'verdict')):
        raise ResolutionError('claim differs from independently selected value')
    if (claim['reference'] is None) != (claim['verdict'] is None):
        raise ResolutionError('reference and verdict required together')
    inner = {'kind': 'readonly-assessment', 'version': 2, 'context': claim['context'],
             'reference': claim['reference'], 'verdict': claim['verdict']}
    result = _assess_claim(selection=chosen, envelope_raw=json.dumps(inner).encode('utf-8'),
                           policy_raw=policy_raw, corpus_raw=corpus_raw, profile_raw=profile_raw, inputs=inputs)
    return {'observation': json.loads(json.dumps(_OBSERVATION)), 'claim': result}


def selection():
    """Return a detached example of the sole supported independent selection."""
    return copy.deepcopy({'observation': _OBSERVATION,
                          'claim': {'context': _CONTEXT, 'scope': _SCOPE, 'pairs': _PAIRS,
                                    'reference': _REFERENCE, 'verdict': 'intended_access'}})
