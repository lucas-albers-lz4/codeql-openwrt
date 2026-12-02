"""Opt-in local artifact for the archived setBlock synthetic-caller assessment.

The expected envelope and all adapter inputs must be selected independently of
an artifact. Hashes are byte identities, not authentication or trusted execution.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .v2_adapter import assess_setblock_envelope
from .v2_json import parse_json
from .setblock_table import same_json

FILENAME = 'setblock-assessment.v2.json'


def _encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                       allow_nan=False) + '\n').encode('ascii')


def _artifact(*, selection, envelope_raw, policy_raw, corpus_raw, profile_raw, inputs):
    result = assess_setblock_envelope(selection=selection, envelope_raw=envelope_raw,
                                     policy_raw=policy_raw, corpus_raw=corpus_raw,
                                     profile_raw=profile_raw, inputs=inputs)
    claim = result['claim']
    if claim['observation'] == 'unknown' or claim['gate'] == 'unknown':
        return None
    return _encode({'kind': 'local-archived-setblock-assessment', 'version': 2,
                    'expected_envelope_sha256': 'sha256:' + hashlib.sha256(envelope_raw).hexdigest(),
                    'envelope': parse_json(envelope_raw), 'result': result})


def _read_regular(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('artifact must be a regular file')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            return stream.read()
    finally:
        if fd != -1:
            os.close(fd)


def write(output_dir, **inputs):
    """Write once or accept identical bytes; return 'written', 'unchanged', or 'unknown'."""
    data = _artifact(**inputs)
    if data is None:
        return 'unknown'
    directory = Path(output_dir)
    if not directory.is_dir():
        raise ValueError('output directory must already exist')
    target = directory / FILENAME
    fd, temporary = tempfile.mkstemp(prefix='.setblock-v2-', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            if _read_regular(target) != data:
                raise ValueError('existing artifact differs')
            return 'unchanged'
        return 'written'
    finally:
        os.unlink(temporary)


def verify(artifact_path, **inputs):
    """Recompute using independently supplied inputs; return 'verified' or 'unknown'."""
    actual = _read_regular(artifact_path)
    document = parse_json(actual)
    envelope_raw = inputs['envelope_raw']
    if (not isinstance(document, dict)
            or set(document) != {'kind', 'version', 'expected_envelope_sha256', 'envelope', 'result'}
            or document['kind'] != 'local-archived-setblock-assessment'
            or type(document['version']) is not int or document['version'] != 2
            or document['expected_envelope_sha256'] != 'sha256:' + hashlib.sha256(envelope_raw).hexdigest()
            or not same_json(document['envelope'], parse_json(envelope_raw))):
        raise ValueError('artifact framing or expected envelope mismatch')
    # Validate the independently supplied selection and reference even if the
    # current platform cannot rederive the persisted result.
    expected = _artifact(**inputs)
    selected_claim = parse_json(envelope_raw)['claim']
    expected_policy = ({'status': 'unassessed'} if selected_claim['reference'] is None
                       else {'status': 'assessed', 'reference': selected_claim['reference'],
                             'verdict': selected_claim['verdict']})
    result = document['result']
    if (not isinstance(result, dict) or set(result) != {'observation', 'claim'}
            or not isinstance(inputs['selection'], dict)
            or not same_json(result['observation'], inputs['selection'].get('observation'))
            or not isinstance(result['claim'], dict)
            or set(result['claim']) != {'gate', 'policy', 'observation', 'modeled_gate', 'limits',
                                       'typed_unknowns', 'typed_assumptions'}
            or result['claim']['gate'] != 'allow' or result['claim']['modeled_gate'] != 'allow'
            or result['claim']['observation'] != 'archived-neutral-observation'
            or not same_json(result['claim']['policy'], expected_policy)
            or any(not isinstance(result['claim'][key], list)
                   or any(not isinstance(item, str) for item in result['claim'][key])
                   for key in ('limits', 'typed_unknowns', 'typed_assumptions'))):
        raise ValueError('invalid artifact result framing')
    if expected is None:
        return 'unknown'
    if actual != expected:
        raise ValueError('artifact differs from recomputed assessment')
    return 'verified'


def main(argv=None):
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('write', 'verify'))
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--artifact', type=Path)
    for name in ('selection', 'envelope', 'policy', 'corpus', 'profile'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--evidence', action='append', default=[], metavar='NAME=PATH')
    args = parser.parse_args(argv)
    try:
        if (args.action == 'write' and (args.output_dir is None or args.artifact is not None)
                or args.action == 'verify' and (args.artifact is None or args.output_dir is not None)):
            raise ValueError('write requires --output-dir; verify requires --artifact')
        evidence = {}
        for item in args.evidence:
            name, separator, path = item.partition('=')
            if not separator or not name or not path or name in evidence:
                raise ValueError('invalid or duplicate evidence argument')
            evidence[name] = Path(path).read_bytes()
        inputs = dict(selection=parse_json(args.selection.read_bytes()), envelope_raw=args.envelope.read_bytes(),
                      policy_raw=args.policy.read_bytes(), corpus_raw=args.corpus.read_bytes(),
                      profile_raw=args.profile.read_bytes(), inputs=evidence)
        status = write(args.output_dir, **inputs) if args.action == 'write' else verify(args.artifact, **inputs)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(status)
    return 3 if status == 'unknown' else 0


if __name__ == '__main__':
    raise SystemExit(main())
