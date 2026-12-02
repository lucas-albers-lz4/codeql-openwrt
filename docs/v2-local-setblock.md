# Local archived setBlock assessment

`python3 -B -m policy.v2_local write --help` and `verify --help` describe the
explicit interface. Supply the independently selected `setblock-envelope`
selection, the exact expected envelope bytes, policy, corpus, profile and named
evidence files as described in [the read-only pilot](v2-readonly-pilot.md).
Write also requires an existing caller-selected `--output-dir`; verify requires
`--artifact`. The exact envelope is separately supplied again for verification:
even a semantically equivalent differently encoded envelope is a different
expected claim binding. The artifact cannot select its own authority or inputs.

The writer re-evaluates through the adapter and writes deterministic JSON to
`setblock-assessment.v2.json` using a same-directory temporary file and atomic
no-clobber link. Identical regular files are accepted; conflicting files and
links are rejected. The verifier reads a regular file, checks framing and the
independently supplied envelope, then re-evaluates with the supplied inputs and
compares all canonical bytes. It never accepts the artifact's digest or result
as authority. An unavailable gate/effect or evaluator reports `unknown`; the
writer creates no artifact and the verifier cannot report verification. The CLI exits 3 for unknown, 2 for errors, and 0 for written, unchanged, or verified. Invalid
assertions and mismatched inputs are errors. Linux is required for a verified
assessment; a non-Linux host returns unknown even with complete evidence.

The observation is the retained historical producer output, while the caller
and policy are the separately selected synthetic consumer context. The adapter's
full limitations remain in the artifact. Neither hashes nor this local file
authenticate provenance, establish runtime registration or installed-device
behavior, or create a new security coverage claim. This is opt-in: no v1
record, reader, default discovery path, tracked publication, or migration changes.
