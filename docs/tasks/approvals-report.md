# Persistent exact-request approvals worker report

Status: implementation and local verification complete; coordinator review,
integration, combined Docker/MAIN verification and PR remain outstanding.
This is an experimental standalone approval store, not a finished security product
and not gateway execution authorization.

Implementation commit: `8e3b4d56b85747365d665da845662e2374f3d2cf`
(`feat: persist exact-request approval lifecycle`). This report follows in a
documentation-only commit so it can name the immutable implementation SHA.

Both author and committer were checked as
`Rishi Bhansali <169895547+rishibhansali@users.noreply.github.com>`;
the implementation commit has no coauthor trailer. No push, PR, merge, cleanup,
subagent or live external tool was used.

## Files changed

- `src/quarantine_ifc/approvals.py`
- `tests/integration/test_approval.py`
- `tests/security/test_approval_integrity.py`
- `docs/tasks/approvals-report.md`

No other tracked file was changed. Initial `git status --porcelain` was empty.
The synchronized public `StateTransaction.invalidate()` was consumed unchanged.

## Exact public API

All types below are imported from `quarantine_ifc.approvals`. `NamedArgument`
is the existing gateway type. Data contracts are frozen slots dataclasses with
no content-bearing repr. Constructors validate, and store methods revalidate
the exact types and immutable nested argument/reference records.

```python
class ApprovalError(ValueError): ...

ApprovalBinding(
    run_id: str, subject: str, node_id: str, tool: str, operation: str,
    schema_digest: str, policy_digest: str, request_hash: str,
    capability_id: str, resource_version: str, destination: str,
    arguments: tuple[NamedArgument, ...],
)

ApprovalRecord(
    format: Literal[1], approval_id: str, binding: ApprovalBinding, actor: str,
    created_at: datetime, expires_at: datetime, last_checked_at: datetime,
    state: Literal["pending", "approved", "rejected", "consumed"],
    preview_digest: str, decided_at: datetime | None,
    consumed_at: datetime | None, version: int,
)

ApprovalPreview(
    approval_id: str, request_hash: str, preview_digest: str,
    expires_at: datetime, payload: bytes,
)

ApprovalStore(provenance: ProvenanceStore)

create(tx: StateTransaction, *, binding: ApprovalBinding, actor: str,
       now: datetime, expires_at: datetime | None = None) -> ApprovalPreview
preview(tx: StateTransaction, approval_id: str, *, actor: str,
        now: datetime) -> ApprovalPreview
decide(tx: StateTransaction, approval_id: str, *, actor: str,
       request_hash: str, preview_digest: str, approve: bool,
       now: datetime) -> ApprovalRecord
consume(tx: StateTransaction, approval_id: str, *, actor: str,
        binding: ApprovalBinding, now: datetime) -> ApprovalRecord
```

Every operation requires an existing caller-owned transaction; none opens a
nested transaction or commits. Every domain failure invalidates before raising
sanitized `ApprovalError`; `PersistenceError` (including `ConflictError`) and
non-Exception `BaseException` signals propagate unchanged. A secondary
invalidation error cannot replace the original failure. Returned objects are
tentative until successful transaction exit. Constructor failures occur before
method entry, so a host catching one inside a transaction must invalidate it.

The namespace is `approvals-v1`, keyed by the 64-character lowercase hex nonce
generated from 32 random bytes. Creation is insert-only and updates use CAS.
Only the enclosing `StoredRecord.version` is trusted: JSON has `format: 1`
and no `version` member. Terminal rows are never deleted or reused.

Bindings require 1–128 lexicographically ordered, uniquely named arguments.
Actor/run/ref/destination use the existing canonical 256-character grammar;
gateway names/subject/node and opaque schema/resource-version tokens use the
4096-character gateway bound with valid UTF-8. Request/policy/capability IDs
are exact lowercase 64-hex digests. Capability identity is the snapshot ID,
never the bearer handle. Resource version is mandatory trusted host metadata.

The constructor creates one `DisclosureMediator` on the exact supplied
provenance store. Every preview reconstruction authorizes and serializes all
argument refs, including controls, to the authenticated actor. Named arguments
are built from those checked serialized bytes only. No second unchecked read
provides preview content. Current gateway canonicalization is recomputed with
ASCII escaping, sorted JSON keys and compact separators; the full binding is
retained separately because destination/capability/version/ref identity can
change without changing that gateway hash.

Preview bytes are deterministic compact UTF-8 JSON with keys `format`,
`approval_id`, `actor`, `expires_at`, `binding`, and `arguments`. `binding`
contains every binding field, with ordered `arguments` entries shaped as
`{"name": ..., "ref": ...}`. The separate named `arguments` object contains
checked exact values, including resource and recipient when present. Values
are data, never HTML, and arrays preserve their value order. Expiry is integer
epoch microseconds. `preview_digest` is SHA-256 of the exact envelope bytes.
Neither preview authorization nor the boolean proves a human viewed content;
trusted UI authentication and delivery are host responsibilities.

All input times must be exact aware datetimes, normalized to UTC. Storage uses
integer microseconds without floats. TTL defaults to 600 seconds and must be
positive and at most 600 seconds. `now >= expires_at` and backward clocks fail;
successful timed operations persist `last_checked_at`, including preview reads.
State and timestamp consistency are validated on every decode.

Records are capped at 1 MiB, previews at 512 KiB, and canonical arguments at
256 KiB. Raw record size and nesting (at most eight containers) are checked
before recursive JSON decoding. Duplicate/missing/unknown keys, invalid UTF-8
and surrogate escapes, nonfinite/overflowing floats, malformed types and
contradictory state/timestamps fail closed. The shared 4096-record storage cap
includes terminal rows and every other namespace; no compaction is added.

## Observed verification

Environment was recreated locally using the exact requested commands:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

All completed successfully using Python 3.14.0. No dependencies were added and
nothing was installed globally.

Before implementation, the following command produced **1 failed, 85 setup
errors in 1.15s**. The direct lifecycle test failed on the explicit assertion
`approval API is not implemented`; the other cases reached that same assertion
from their common fixture. No unrelated import typo caused the failure.

```sh
.venv/bin/python -m pytest tests/integration/test_approval.py tests/security/test_approval_integrity.py -q
```

After implementation the initial 86 cases passed in 0.73s. Additional boundary
and failure-path cases brought the final focused result to **105 passed in
0.74s**, using that same command.

Final ordinary suite/build/real-file restart commands and observed results:

```sh
.venv/bin/python -m pytest
# 727 passed, 7 skipped in 11.70s (734 collected)
.venv/bin/python -m build --no-isolation
# Built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
.venv/bin/python -m pytest tests/integration/test_approval.py::test_real_file_fresh_process_restart_restores_provenance -q
# 1 passed in 0.28s
.venv/bin/python -m pip check
# No broken requirements found.
git diff --cached --check
# Passed before implementation commit.
```

The seven explicit skips are the existing opt-in Docker tests in
`tests/security/test_worker_container.py` (lines 61, 69, 85, and four cases at
116). No ordinary test failed. These are worktree checks, not MAIN checks.

The restart smoke is a real subprocess with a real owner-private SQLite file.
It restores provenance through `CheckpointCodec`, re-previews a persisted
pending approval, approves and consumes it in committed transactions, then
reopens from the parent and rejects consumption replay. All keys and values
are synthetic; this is a non-mocked storage/configuration smoke, not an effect
execution or UI test.

Other covered boundaries include the real gateway Unicode hash golden; all
binding field mutations; identical gateway hashes with changed destination or
ref identity; payload/name remapping; actor/nonce mismatch; reader denial for
controls and payloads; authorization-to-serialization reader changes; later
payload/reader changes; expiry equality, backward/naive clocks and exact
microseconds; constructor bypass and nested ref forgery; double decisions and
consumption replay; independent-connection final-consumption race; authenticated
malformed/oversized/deep records; preview digest tampering; storage nonce
collision; shared capacity rollback; prior writes rolled back after caught
domain errors or cancellation; preserved storage errors despite failed secondary
invalidation; hidden repr/error canaries; and exact canonical-argument byte
limits. Tests establish these specific boundaries, not formal security.

## Setup, limitations and deviations

No scope or API deviation and no concrete contract conflict was identified.
The deterministic preview/record wire shapes above fill the proposal's
unspecified serialization details. No persistence, gateway, disclosure, shared
docs or dependency files were edited. The final report is a separate commit to
allow a real implementation SHA reference.

All deployment prerequisites, including existing ones, are:

1. Project-local Python 3.14 environment and the existing declared dependencies;
   initial installation needs package-index access.
2. Existing owner-only directory (0700), SQLite database path, owner-only database
   (0600), and protected retained 32-byte state key kept outside that database.
   Never generate a replacement key or reset state when reopening fails.
3. Restored matching provenance with the original value IDs. If using the
   existing checkpoint codec, retain its protected 32-byte key and trusted
   expected run/checkpoint/sequence metadata too.
4. Trusted aware host clock, authenticated actor, and trusted current run,
   subject, node, schema/policy, adapter destination, capability snapshot ID and
   resource precondition version. No actor identity is authenticated by the
   string itself.
5. A host UI that delivers the committed checked preview as data and submits
   the nonce, actor, request hash and preview digest for the decision. No UI or
   provider resource-version resolver is included here.
6. Caller-owned transaction boundaries: no external delivery/effect/await until
   commit succeeds; invalidate constructor failures caught inside a transaction.

Synthetic tests create their own private files/keys and need no manual key,
environment variable, database server, API credential, Docker or live service.
The coordinator owns opt-in Docker checks and MAIN-tree verification.

Approval storage alone does not restore capabilities, authorize gateway
execution, durably spend capability uses, execute effects, resume a runtime or
provide exactly-once recovery. The gateway still uses `approval_valid=False`.
Later integration must freshly validate policy/schema, capability scope,
expiry/revocation, recipient flow, live resource version and budgets. A consumed
approval is not evidence an effect occurred, and lost responses cannot be
retried as implicit approval replay.

HMAC authenticates plaintext; it does not encrypt the DB or detect replay of an
entire old valid DB snapshot. Clock high-water marks do not defeat hostile host
clock control or snapshot rollback. Arbitrary malicious host Python is outside
the boundary. Store capacity and preview bounds can reject requests otherwise
accepted by gateway schema/canonical-argument limits; the complete-envelope
test demonstrates this intentionally stricter preview bound without truncation.
Terminal-row retention can exhaust the shared cap; compaction remains later work.

## Learning walkthrough

In `approvals.py`, `_preview` ties disclosure-checked bytes to both the current
gateway hash and the stronger named preview. `_load`/`_decode` validate stored
identity, clocks and state before transition; `_operation` makes denials roll
back earlier writes even when the host catches the error. The integration
lifecycle test demonstrates pending -> approved -> consumed and verifies that
no gateway effect ran. Its caught-domain-failure test demonstrates an actor
mismatch removing an earlier unrelated write on transaction exit.

Small exercise for later review: change only `destination` in a host binding,
predict which hash stays equal, and explain why `consume` must still deny.
The security test for equal gateway hashes provides the executable answer.
