# Experimental read-only v2 boundary

`python3 -B -m policy.v2_adapter --help` shows the explicit family and input
arguments. The caller must independently choose the selection document, policy,
corpus, profile, and evidence bytes. The v2 envelope repeats the selected
context; it cannot select or authenticate policy. All JSON enters as raw UTF-8,
with duplicate keys and non-finite numbers rejected. A matching digest binds
bytes to the selection, but is not authentication of their origin.

For a local demonstration, run `python3 -B -m unittest policy.tests.test_v2_adapter -v`.
Its status tests use synthetic package,
permission, and resource fixtures; its setBlockDetect test reads the archived
neutral observation and pinned source evidence. On Linux the modeled mounts
gate is `allow`; on Darwin and other non-Linux platforms it is `unknown`
because the evaluator depends on Linux libc behavior. An assessed result requires
the independently selected policy and every pinned input, as described below.
This is a unit test, not a new runtime or CodeQL run. The separate historical typed handoff evidence is archived in [the issue
#89 evidence record](../evidence/issue89-typed-ae946190-7f532ac/README.md); its
scope and limitations are recorded there and in its reproduction guide.

The status family is entirely synthetic. Its only supported target/operation
pairs are `status`/`read` and `status-metadata`/`inspect`; the read pair is
required. Selected caller and provider manifests have distinct roles, feed,
name, version and content hash. The caller permission
and provider resource records are separately bound inputs; missing or nonmatching
records leave the gate unknown. This tests policy resolution without claiming
that a real feed or provider has been authenticated. A selected valid fixture
can produce an assessed synthetic result; multiple selected authorities remain
an explicit conflict, and an invalid asserted reference is an error.

The setBlockDetect family accepts the separately pinned historical neutral
observation, source, extraction rows, diagnostics and routing, and validates
the actual tracked profile and selected corpus lock. Its source, ACL and fixture
login evidence is bounded to the historical LuCI, uhttpd and rpcd revisions.
On Linux it runs the existing libc-dependent evaluator for the pinned mounts
fixture; on other platforms the modeled gate remains unknown. Pinned source
recipes and feed configuration bind the modeled LuCI package names and profile
dependency chain. The route model additionally assumes the `uhttpd-mod-ubus`
default ran with no prior prefix and that its plugin is present; pinned recipe,
default, init and config bytes support that conditional model. On Linux, the
bounded gate is allow only when the exact pinned
mounts fixture matches the evaluator. The evaluator assumes the `luci` object
exists; live registration is not established. This is a source-model result,
not proof of a package build, installation, or live runtime. Missing evidence stays unknown, and a matched reference remains unassessed unless
all evidence and the modeled gate support it.

The independently reviewed selection binds the full original consumer profile
expectations file by SHA-256
`8192803552814c47cb39b99712c033d0aa5a6631a6d32e05315bd9666630881c`,
under the pilot namespace `openwrt-consumer:luci-ssl-25.12` and ID
`luci-mod-system-mounts`. The adapter checks the original registry's profile
and unique IDs before projecting only the synthetic mounts caller,
`ubus_http:luci.setBlockDetect` entrypoint and `ubus:luci.setBlockDetect` /
`invoke` pair. The separately checked helper is the literal string-form
`system('/sbin/block detect > /etc/config/fstab')`, which runs through a shell.
The other registry permission is not required. The selected snapshot is consumer
policy intent, not an ACL-derived grant or authenticated producer identity.
An assessed reference must name that exact namespace and ID and use the supported
`intended_access` verdict. Without a reference the result remains unassessed;
an invalid asserted reference is an error. On a supported Linux modeled allow
with all pinned evidence, that reference produces a bounded assessed result.

The result carries the archived typed observation's unknowns and assumptions,
including its historical wording, and separately states the shell and model
limits. Archived hashes and diagnostics do not authenticate producer origin,
prove live registration or execution, or establish complete extraction.

The API returns results in memory and the CLI prints JSON. Neither calls the
legacy writer or changes historical reports. The old typed and CSV entry points
remain separate. This is an experimental boundary; it does not establish an
authorization violation or general security coverage.

## Fixture-only caller envelope

`policy.v2_envelope.assess` is a separate in-memory experiment accepting raw
UTF-8 JSON bytes. Its `fixture-caller-assessment` version 2 object contains a
shared observation and independently keyed caller claims. The API requires a
separately supplied selection and bytes per claim; the submitted envelope
cannot select a policy, identity, scope, reference or evidence. The selection
binds corpus, profile, policy, gate and effect bytes by SHA-256. These hashes
are byte identities, not proof of provenance or execution. The only assessed
verdict is `intended_access`; source and policy are synthetic fixtures.

A null gate or effect, or missing selected evidence bytes, yields unknown; an
omitted required claim field is a contract error. A supported allow without a
submitted reference is unassessed. Invalid asserted references are errors before an
authority conflict is returned; multiple selected authorities remain a
conflict even if one has no applicable definition. Assignable claim errors are
isolated; malformed shared observations, duplicate or unassignable keys, and
duplicate successful semantic claims reject the submission. Gate and effect
records each bind the selected observation, caller and provider roles, scope,
operation pairs and context. Supplementary evidence cannot fill either role.

The experiment has no writer, discovery path, production catalog, migration or
new policy. Tests place fixture bytes outside `docs`, validate the retained v1
snapshot, and show that the interchange typed reader and setBlockDetect typed
reader reject the v2 object directly. These checks do not establish behavior
for every legacy importer or authorize publication.

## Archived single-caller envelope

The explicit `setblock-envelope` family accepts a single caller claim in a
`archived-setblock-caller-assessment` version 2 envelope. Its independently
supplied selection has `observation` and `claim` fields. The observation is
exactly the archived effect `m4:effect:luci-setBlockDetect-system` at
`usr/share/rpcd/ucode/luci`, 532:21–532:68. The claim has `context`, `scope`,
`pairs`, `reference` and `verdict`; its first three fields repeat the selected
adapter inputs. The selection must name the reviewed mounts reference and `intended_access`;
a submitted claim may omit both, leaving the judgment unassessed. The caller independently
selects the previously reviewed mounts authority and the existing exact context,
synthetic caller and package roles. The adapter validates the selected reference
even when omitted from the submission. It uses the archived evidence and the
existing setBlock evaluator, not synthetic fixture gate or effect assertions.
The selection, policy, corpus, profile and evidence remain explicit CLI files,
as with `setblock`; API callers use `assess_setblock_envelope`. This boundary
makes no installed-device or runtime claim and does not change v1 readers.

If the Linux libc evaluator cannot load or its locale APIs are unavailable, the
envelope reports an unknown gate and an unassessed judgment. Evidence and
contract validation errors remain errors. The existing `setblock` entry point
retains its previous error behavior.

## getBlockDevices source-table replay

The explicit `getblock` family replays the existing neutral CSV and source
observation at `usr/share/rpcd/ucode/luci` 481:18–481:54. Its independently
selected document contains an exact `observation` and a `claim` with `context`,
`scope`, `pairs`, `reference`, and `verdict`. `policy.v2_getblock.selection()`
returns a detached example of the sole supported selection. The submitted
`archived-getblock-caller-assessment` v2 envelope repeats the observation and
claim; set both `reference` and `verdict` to JSON `null` to leave the caller
unassessed. Both fields are required. Neither the CSV nor
historical grant assessments select the caller or authority. The consumer
projects only the independently selected mounts definition onto the exact
`ubus_http:luci.getBlockDevices` entrypoint and
`ubus:luci.getBlockDevices`/`invoke` pair; an omitted entrypoint in the registry
is not a wildcard.

The selected registry's fixed-popen example is `/sbin/block info`. Separately,
the exact pinned source command is `popen('/sbin/block info 2>/dev/null')`;
the shell redirection is part of the observed literal and is not inferred from
the example. The modeled delegated gate checks the mounts fixture's ACL
**read** match for that method, independently of the invoke expectation and
helper. The root grant is supplementary and cannot supply the delegated caller.
Missing input or unavailable Linux libc leaves the assessment unknown or
unassessed; invalid supplied bytes and references are errors. On non-Linux
hosts the gate remains unknown. The input hashes bind bytes to the selected
context, not producer provenance. This source model assumes the HTTP route and
object exist; it establishes neither live registration nor execution. The table does not resolve
lexical shadowing or unmodeled call shapes. The API
returns an in-memory result and the CLI prints it; neither changes v1 grants or
reports. No new extraction or typed producer run is asserted.
