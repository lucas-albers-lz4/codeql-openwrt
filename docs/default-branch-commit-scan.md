# Linked default-branch commit scan

The manual `default-branch-commit-scan.yml` workflow runs only from consumer
`main`. Its linked predecessor and successor may be successful
`workflow_dispatch` or scheduled discovery runs. It accepts exact run IDs, attempts,
checkpoint digests, a gap digest, one first-parent commit SHA and a distinct
canonical control SHA. It checks the run metadata, downloads both named
artifacts, verifies their digests, replays the gap and resolves the selected
commit against canonical Git objects. A commit outside the bounded linked
interval fails before source selection or CodeQL. Pull requests run only the
contract tests; their checkout cannot produce a released scan receipt. The
CI-first scheduled-tip dispatcher can request this workflow for the latest
changed upstream tip after a successful linked discovery pair. It does not
select every commit in the gap or maintain a durable backlog.

The manual inputs also accept an optional all-or-none `queue_id`,
`reservation_sequence`, and `reservation_sha256` triplet. After linked-gap replay,
canonical commit resolution, and source-first manifest construction, the job
retains `reservation-claim.json` in its always-upload scan artifact. On claim
validation failure, the tool attempts to write `reservation-claim-failure.json`
to that artifact with `status: claim_failed` and no asserted reservation
values; if that write fails, the workflow still fails and reports the error in
its logs. A generated claim record is either `absent` or
`claimed_unverified` and binds any caller-asserted triplet to the exact
repository/ref/commit/tree/first-parent/ordinal, predecessor and successor
checkpoint and gap digests, discovery run IDs and attempts, workflow run and
attempt, consumer head, identity receipt, and manifest bytes. Malformed or
partial triplets fail the job before the scan.

After a successful claim, the job uploads a separate
`default-branch-start-<run>-<attempt>` artifact **only** when the claim status
is `claimed_unverified`. It is prepared and uploaded before the R3 handoff and
corpus scan. The artifact contains the exact `reservation-claim.json`,
`identity.json`, `manifest.json`, `inventory.json`, `previous/decisions.json`,
`current/decisions.json`, `current/gap/gap.json`, and the fetched
`previous-run-api.json` and `current-run-api.json`, plus `receipt.json` with
the byte count and SHA-256 for every payload file. The writer reads bounded
regular files without following their final symlink, requires private run
inputs and exclusive private outputs, enforces a 64 MiB per-file and 128 MiB
aggregate bound (the linked discovery checkpoint pair measured about 95 MiB
in run 45868959396), checks the claim-bound identity,
manifest, checkpoint and gap digests, checks the inventory bytes against the
manifest digest, verifies the linked discovery run API identities, and reads
the frozen copies back to compare them with the captured source bytes. The
decision and gap paths match the final artifact's relative layout. The final
`default-branch-scan-<run>-<attempt>` artifact remains an independent
always-uploaded artifact.

This early artifact is an observation and has no signer or queue mutation. Its
name does not attest that the job was live when an operator fetched it, that
R3 started, that the scan completed, or that the asserted triplet matches the
private backlog. It does not authorize a start or establish queue state. A
`claimed_unverified` status remains an unverified caller assertion.

The hosted job does not read the private backlog, match a queue row or action,
or compare this triplet with the private intake receipt or artifact origin. A
well-formed forged triplet therefore remains
`claimed_unverified`; it does not authorize a scan, record a start or completion,
or establish queue state. The claim is retained before the scan. The scan receipt
links the same manifest to its SARIF digest, but this increment adds no separate
postscan link receipt and does not authenticate execution or artifact custody.
The replayed linked discovery run/checkpoint/gap values are the supplied scan
inputs; they are not a verified private queue origin.

An operator can compare a retained run-bound scan artifact with the local
reservation and retained intake archives using the read-only
[reservation claim reconciliation](default-branch-reservation-reconciliation.md).
That step validates the claim and input identities only. GitHub artifact
metadata is run-bound rather than job-bound, and the local action, policy and
operator fields remain unkeyed claims; reconciliation does not write a start,
completion, scan outcome or coverage state.

`tools/default_branch_corpus_manifest.py` selects an exact repository-scoped
policy for the first-parent-to-commit interval: OpenWrt remains on frozen v0.6,
while LuCI uses the independently pinned v0.8 source migration. It stages the
full selected corpus at the commit and retains the other repositories at their
policy pins. It compares the source-first manifest with fresh Git objects,
routes and selected/excluded identities, including relevant recipe drift
from the policy pin. The distinct `mvp-default-branch-commit-corpus-v1`
schema includes linked checkpoint/gap digests and contains no PR number.
A new candidate, changed excluded source or unreviewed recipe drift fails
closed for policy review. LuCI source-stage projections still do not establish
installed package bytes; the existing private `default_branch_source_truth`
replay remains v0.6-only and cannot independently verify a v0.8 LuCI manifest.

After a same-job immutable R3 handoff, `tools/default_branch_corpus_linux.py`
rebuilds that input oracle, snapshots its bytes in a run-owned directory and
runs the released extractor and default suite. It requires exact successful
file identities, zero extraction errors and matching routes before passing
the actual SARIF to the triage consumer. Its directory, coverage and receipt
schemas are separate from PR and historical OpenVPN runs. A clean result is
only a bounded result for the selected source-staged files; the control SHA
is an identity reference and is not asserted as a clean or fixed scan.

The CI-first dispatcher requests scans only for the latest observed upstream
tip per changed repository when the linked discovery pair is valid. Each gap
is tied to one predecessor/successor pair; if a later discovery advances the
checkpoint, unscanned commits from the older gap are not carried into the next
gap. This is latest-tip dispatch, not per-commit scan coverage. A durable
one-item-per-cycle scan needs a bounded backlog with completion and retry
receipts before it can advance across gaps. GitHub discovery artifacts expire
after 30 days. Source paths are projected to reviewed installed paths; actual
installed package bytes remain unverified. This pilot does not satisfy Gate 8
without a predeclared incoming known alert and control.

## Private terminal capture

The in-process `tools.default_branch_private_final_capture.capture` stage
accepts a durable operator root, exact canonical sequence-one document
bytes, run ID and attempt. It reads the fixed private start observation
directory, rehashes all six retained bodies and the receipt, and checks the
expected live run, scan job and early artifact before calling GitHub. The
supplied document's MAC is only checked for format. Production orchestration
must verify the signed head, policy, and queue state before treating the
receipt as evidence for an issuer action.

Run the capture on the private operator host with a dedicated Actions-read
`GH_TOKEN` and trusted system `curl`. The collector fixes the
GitHub repository and workflow IDs and takes two run, attempt-jobs, and
run-artifacts observations. Metadata requests require direct HTTP 200
responses without a redirect. The token is passed to curl through stdin
on the fixed GitHub API requests. Listings are bounded to one full page of 100
unique IDs. Both observations must identify the same successful terminal
run and the expected scan job, an unexpired early artifact matching the
retained bytes and a distinct unexpired final artifact matching the
download. The ZIP download uses the canonical artifact ID and allows one
HTTPS redirect to GitHub's `productionresultssa*.blob.core.windows.net`
artifact storage. The download request receives no GitHub auth header.
Alternate storage origins fail closed. A read-only transport check on
2026-11-26 used the private collector's download helper against retained
final artifact `15144917516` from completed run `45875169837`. It observed
one redirect to `productionresultssa8.blob.core.windows.net` and received
14,906,724 bytes with SHA-256
`44ef942823a2a460c9b20dd57730965ca8ae124c5da8407ced4fdebfd195bc1e`,
matching the retained final artifact. That check exercised this one artifact
download path; it did not launch the full private collector or authenticate a
signed start. Future storage origins outside the allowlist fail closed.
GitHub documents the 302 endpoint and lists Azure Blob Storage among its
Actions artifact network destinations.
[Artifact download API](https://docs.github.com/en/rest/actions/artifacts#download-an-artifact)
[Actions artifact destinations](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#communication-requirements-for-github-hosted-runners)

The maximum raw retention is 160 MiB across six 16 MiB API bodies and one
64 MiB ZIP. Live requests use 30-second metadata and redirect bounds and a
60-second ZIP transfer bound. The private custody directory under
`terminal-captures/default-branch-final-RUN-ATTEMPT` is exclusive. It
contains the exact raw bodies and a digest inventory, with a create-only
receipt published atomically after the second observation, raw digest
readback and directory revalidation. Files and directory entries are
synced. The pending receipt is never a completed capture. A crash during
final publication requires manual reconciliation of the receipt, its full
raw inventory and the failed invocation. A rejected or interrupted
capture may leave partial raw custody without a receipt. Leave the queue
unchanged. The operator must reconcile the preserved bytes and move the
entire incomplete directory to private archival custody before explicitly
retrying the same run and attempt. A subsequent invocation cannot overwrite
the existing capture or infer an outcome from the incomplete directory.
Keep the capture and early start directories under the operator's private
account.

A successful receipt has status `captured_bytes_only`. ZIP structure,
frozen member consistency, released scan outputs, canonical source truth,
consumer replay and terminal queue issuance remain separate checks. The
two API observations narrow the observation window while GitHub can
still change state afterward. The `contract` job exercises in-process
fixtures without a GitHub credential, including a later attempt, same-name
job substitution, listing truncation, post-download artifact drift, and
private-path aliases.
