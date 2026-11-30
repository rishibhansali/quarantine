# Scoped capability implementation report

Status: implemented and verified in the assigned isolated worker tree. Coordinator
must integrate and run the full suite/build from MAIN before milestone completion.

Files changed:
- `src/quarantine_ifc/capabilities.py`
- `tests/unit/test_capabilities.py`
- `docs/tasks/capabilities-report.md`

Implementation commit: `78548d9c1e79c223db14e29d507f5b6f4071fda1`.
This report is a subsequent documentation commit on the same branch.

## Public API

Import directly from `quarantine_ifc.capabilities` (no other module dependency):

```python
CapabilityScope(subject: str, run_id: str, tool: str, operation: str,
                resource: str, destination: str | None = None)
CapabilityStore()
store.issue(*, subject: str, run_id: str, tool: str, operation: str,
            resource: str, destination: str | None = None,
            expires_at: datetime, max_uses: int, now: datetime) -> str
store.validate(handle: str, *, scope: CapabilityScope,
               now: datetime) -> CapabilitySnapshot
store.consume(handle: str, *, scope: CapabilityScope,
              now: datetime) -> CapabilitySnapshot
store.revoke(handle: str) -> None
```

`CapabilityError(ValueError)` covers malformed and denied calls with fixed,
secret-free messages. Missing/unknown Python arguments produce ordinary Python
signature errors. Scope and snapshot are frozen slotted dataclasses. Snapshot
fields: `capability_id` (SHA-256 hex digest), `scope`, `expires_at` (UTC aware),
`remaining_uses` (post-consumption for consume), `revoked` (false for successful
validation/consumption). No raw handle is retained in store state or snapshots.
Store repr is the ordinary object repr and does not expose state.

The host, not a model, supplies scope and aware timestamps. Identifiers are strict
strings, nonblank, at most 4096 characters; no stripping or normalization occurs.
Destination None matches only None. Every component matches exactly; a literal
asterisk is just an exact identifier, never a wildcard. Use limits are strict
positive integers (bool rejected). Expiry must be strictly later than issuance
now, and now >= expiry denies. Datetimes normalize to UTC. Revocation is
idempotent for known handles and denies unknown handles. Generated handles are
`secrets.token_urlsafe(32)`; only SHA-256 hashes index internal immutable grants
and mutable usage records. All store state access is under one RLock.

Gateway must retain the handle privately and call consume at execution, supplying
a trusted fresh clock and exact scope. Validate is informational: its snapshot
reserves nothing and does not authorize a later effect. Denied consumption never
increments usage; consumption of the last use returns zero, and subsequent
validation/consumption denies. Revocation blocks calls after it takes the lock;
it cannot undo an already-completed consumption or external effect.

## Verification evidence

Test-first run: `.venv/bin/python -m pytest tests/unit/test_capabilities.py`
failed collection with ModuleNotFoundError for the not-yet-implemented capability
module. This was the expected missing-module failure, not a behavioral assertion
failure. After implementing:

- `.venv/bin/python -m pytest tests/unit/test_capabilities.py`: 73 passed.
- `.venv/bin/python -m pytest`: 74 passed, including the existing scaffold test.
- `.venv/bin/python -m build --no-isolation`: built sdist and wheel successfully.
- `git diff --check`: clean.

Capability tests exercise exact scope matching, every scope mismatch, destination
None versus explicit, literal wildcard nonmatching, expiry equality/past,
revocation, last-use exhaustion, strict malformed inputs, no spending on denial,
32 concurrent consumers competing for one use (exactly one success), immutable
snapshots and nested scopes, and absence of tokens from repr/errors. These are
synthetic component tests, not evidence of end-to-end security or measured
improvement. No live workspace, external service, config or integration changed.

## Setup and limits

No new setup steps or dependencies. Worker environment was created using the
existing documented commands:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

Existing prerequisites: Python 3.14, package-index access for initial dependency
installation; no API keys, environment variables, database, Docker or external
services. Only assigned files changed; no deviations in implementation scope.

This is process-local bookkeeping, not atomic external effects or durable crash
recovery. A failure after consumption may conservatively burn a use. No refund
API exists. A fresh store after restart contains no grants, so previous handles
fail closed; the host must not silently recreate/regrant them. Python object
immutability is an API contract, not isolation from malicious in-process code.
Issuance remains a trusted-host API and does not authenticate arbitrary callers.

## Review follow-up: isolated wildcard and fresh-store checks

Strengthened `test_literal_asterisk_is_not_wildcard` so issued and requested
scope both use destination `person`, and only resource changes from `*` to
`record`. The denied consumption leaves one use, which a subsequent exact-scope
consumption spends successfully. Destination None rejection remains covered by
a separate test.

Added `test_fresh_store_rejects_valid_handle_from_another_store`: store A issues
and validates a real handle, then fresh store B rejects validate, consume and
revoke for that handle. Store A can still consume its grant afterwards. This
covers unknown hash lookup and the fresh-store behavior relevant after restart,
rather than malformed handle rejection alone.

Current verification (supersedes the earlier counts):
- `.venv/bin/python -m pytest tests/unit/test_capabilities.py`: 75 passed.
- `.venv/bin/python -m pytest`: 76 passed.
- `.venv/bin/python -m build --no-isolation`: sdist and wheel built successfully.
- `git diff --check`: clean.

Both strengthened tests pass against the existing implementation; no defect or
implementation change was needed. Only the assigned test and report files changed
in this follow-up. No new setup requirements or dependencies. Follow-up commit
SHA is returned with worker_done; main-tree integration verification remains the
coordinator's responsibility.
