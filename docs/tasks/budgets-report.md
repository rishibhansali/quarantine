# Budget reservations implementation report

## F1 independent-review correction

Implemented in `2da090547a6a917efccec106149130bacf45409a`; author and
committer were verified as Rishi Bhansali
<169895547+rishibhansali@users.noreply.github.com>, without coauthor trailers.
This section supersedes the initial verification totals below.

The review correctly identified an authenticated domain inconsistency: a
reservation whose token/cost amount was lowered could start when its run hold
had no other steps, although later settlement would leave an impossible
zero-step, nonzero-unit residual. This was a validation gap, not demonstrated
overspending or an expansion to a hostile-key threat model.

Before any reserved/in_flight row transition, the store now subtracts that
reservation from the run hold and validates the residual using the same
zero-step aggregate invariant as BudgetRecord. Checked subtraction still
rejects any component exceeding the hold. The invariant is shared in a helper;
no historical scan, persistence API, public signature, or record format changed.

Changed only the four assigned paths: `src/quarantine_ifc/budgets.py`,
`tests/integration/test_budget.py`, `tests/security/test_budget_integrity.py`,
and this report. Initial status was clean and status after the fix commit was
clean. The final report commit/status are returned in worker_done.

Regression command before the fix:

```sh
.venv/bin/python -m pytest tests/security/test_budget_integrity.py::test_active_transition_rejects_impossible_residual_and_poisons tests/integration/test_budget.py::test_active_transitions_allow_legitimate_multi_reservation_residuals -q
```

Observed **3 failed, 21 passed in 0.25s**: start failed to raise BudgetError for
each of input_tokens, output_tokens and cost_micro_usd. Release and settlement
already rejected this malformed residual later in their updates.

After the fix:

```sh
.venv/bin/python -m pytest tests/integration/test_budget.py tests/security/test_budget_integrity.py -q
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
git diff --check
git diff --cached --check
```

Observed **110 focused tests passed in 0.56s**; **715 full-suite tests passed,
7 skipped in 12.18s** (722 collected); source archive and wheel build succeeded;
both whitespace checks exited 0. The seven skips remain the explicit optional
Docker checks. The real-file restart/process-crash tests passed in both focused
and full runs.

The nine malformed-residual cases cover all three transitions and all token/cost
dimensions, catch BudgetError inside a transaction after a prior write, verify
transaction poisoning and rollback, and compare exact persisted payloads and
versions before/after. Fifteen valid multi-reservation cases exercise all three
transitions with step-only, individual token/cost, and mixed residuals; the
remaining reservation can still start and settle fully.

Existing local `.venv` was reused; no setup changes, new dependencies, services,
environment variables, or scope deviations. The inherited private directory,
database/key, trusted bounds/clock, and plaintext/snapshot-replay limitations
listed below remain unchanged. No persistence edits/merges, subagents, pushes,
or PRs were performed. Independent re-review and integration with the approved
persistence fix, followed by MAIN verification, remain coordinator work.

## Initial implementation report

Status: implemented and locally verified in the assigned isolated worktree.
Implementation/test commit: `1a178b651b08155a8f4e9a8148c4a2ee22219065`.
The report is a separate documentation commit so it can name the implementation
commit exactly. Author and committer metadata were inspected and both are Rishi
Bhansali <169895547+rishibhansali@users.noreply.github.com>; no coauthor trailer.

## Scope and files

- `src/quarantine_ifc/budgets.py`
- `tests/integration/test_budget.py`
- `tests/security/test_budget_integrity.py`
- `docs/tasks/budgets-report.md`

Only these assigned files changed. No persistence, gateway, provider, dependency,
shared documentation, or configuration changes; no subagents, pushes, PRs, merges
or worktree cleanup. Initial `git status --porcelain` was empty, and was empty
again after the implementation/test commit. Final status is checked after the
report commit and returned to the coordinator.

Read the budgets brief and full proposal using `git show 74beed6:...`.
The referenced transaction-invalidation brief was absent from this checkout's
working files; it was read with
`git show 74beed6:docs/tasks/transaction-invalidation.md`.
This is the only source-access deviation. The existing public
`StateTransaction` and `invalidate()` implementation was used unchanged.

## Public API and storage contract

All imports are from `quarantine_ifc.budgets`:

- `BudgetError(ValueError)`.
- Frozen, slotted `BudgetAmount(steps, input_tokens, output_tokens, cost_micro_usd)`.
- Frozen, slotted `BudgetLimits(max_steps, max_wall_seconds, max_input_tokens,
  max_output_tokens, max_cost_micro_usd)`.
- Frozen, slotted `BudgetRecord(format, run_id, limits, created_at, deadline,
  last_checked_at, spent, reserved, version)`.
- Frozen, slotted `ReservationRecord(format, reservation_id, run_id,
  request_hash, amount, state, created_at, started_at, finished_at, accounted,
  version)`.
- `BudgetStore()` has exactly the selected public methods:
  `create(tx, *, run_id, limits, now)`,
  `get(tx, *, run_id)`,
  `reserve(tx, *, run_id, reservation_id, request_hash, amount, now)`,
  `start(tx, *, run_id, reservation_id, request_hash, now)`,
  `release(tx, *, run_id, reservation_id, request_hash, now)`,
  `settle(tx, *, run_id, reservation_id, request_hash, accounted, now)`.
  Creation/get return BudgetRecord; other operations return ReservationRecord.

The caller owns the transaction. A return is tentative until successful context
exit; do not execute effects, transport authorization, await, or perform external
I/O inside it. Commit start before any later external attempt. All domain failures
invalidate the transaction even if caught; domain errors are sanitized, storage
errors retain their type, and cancellation/system exceptions are re-raised after
best-effort invalidation. Secondary invalidation errors cannot mask them.
Invalid records constructed outside a domain call are the host's responsibility
to handle with explicit invalidation if caught after earlier transaction writes.

Strict exact integers in [0, 2**63-1], immutable records, exact datetime inputs,
UTC normalization, checked datetime arithmetic, and integer epoch microseconds
apply. Unknown bounds, bools, floats, negative values, overflow, noncanonical IDs,
non-lowercase-64-hex request hashes, naive/backward clocks, and constructor bypass
are rejected. Every timed successful operation advances the run high-water mark
atomically; observational get never updates it. Zero wall time is a valid limit
but admits no attempt. Reserve/start deny at deadline equality; release/settle
may finish after deadline.

Run rows use `budgets-v1/run_id`; reservation rows use `reservations-v1/`
SHA-256 of ASCII canonical JSON `[run_id,reservation_id]` with compact separators.
Payloads contain explicit integer format=1; the enclosing authenticated
StoredRecord owns version, so a JSON version member is rejected. Codecs enforce
16 KiB and lexical nesting depth <=4 before recursive decode, exact field sets,
duplicate-key rejection, strict primitives, and record/key binding.
Versioned JSON, never pickle, is written with sorted keys and compact separators.

State edges are reserved -> in_flight -> settled and reserved -> released.
Every reservation has at least one step. Steps cannot be refunded on settlement;
other known usage may be lower, releasing unused ceiling. In-flight attempts
cannot release; unknown/timeout/cancel/crash usage remains held. Duplicate IDs
remain unusable after terminal transitions. All updates use CAS, with the run
and reservation changed in one caller-owned transaction; insert-only creation
cannot reset budgets. Aggregate sums are bounded componentwise, active touched
reservations cannot exceed the run hold, and zero-step aggregates cannot carry
tokens/cost. Terminal rows are retained within the existing shared 4096-row cap.

## Observed verification

Environment commands (all successful, project-local only):

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

Red/green evidence:

1. Wrote both test files before creating the production module. The focused
   command produced **73 setup errors** because `quarantine_ifc.budgets` did not
   exist (ModuleNotFoundError); these were missing-module errors, not claimed
   behavioral assertion failures.
2. Implemented the selected contract: the focused command produced **73 passed
   in 0.40s**.
3. Added adversarial checks. Authenticated nonzero token balances with zero steps
   produced **2 failed, 84 passed in 0.53s**: both
   `test_aggregate_without_attempts_cannot_hold_or_spend_tokens[spent/reserved]`
   failed with DID NOT RAISE BudgetError.
4. Added the aggregate consistency guard and reran the focused command:
   **86 passed in 0.46s**.

```sh
.venv/bin/python -m pytest tests/integration/test_budget.py tests/security/test_budget_integrity.py -q
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
git diff --cached --check
```

Full ordinary suite: **691 passed, 7 skipped in 12.65s** (698 collected).
All skips are explicit Docker isolation checks requiring
`QUARANTINE_DOCKER_TESTS=1`; no test failures were omitted.
Build: **success**, producing the source archive and wheel for
`quarantine_ifc-0.0.0`. Staged whitespace check: exit 0.

Real-file integration/security coverage includes separate-connection final
allowance races, all illegal state edges, release/settlement after deadline,
exact quantity/deadline boundaries, partial usage, full step accounting,
over-ceiling hold preservation, terminal replay, cross-run IDs and binding,
caught failures in every public method rolling back prior writes, reservation
CAS failure rolling back the aggregate, catalog-capacity rollback, malformed/
oversized/deep/duplicate-key authenticated rows, state consistency, primitive
types, record field mutations, constructor bypass, and exception/repr canaries.
Fault injection replaces storage methods only to force a CAS conflict or system/
storage exception; accounting, SQL writes and rollback otherwise use real files.

The process-crash test starts known and unknown attempts, commits their holds,
then a separate Python process tentatively settles the unknown attempt and exits
with code 23 inside the transaction. Reopening verifies spent, full hold,
deadline and version are unchanged.

A separate `.venv/bin/python -c '<script below>'` real-file close/reopen smoke
also exited 0 and printed:

```text
restart smoke: spent and full in-flight hold retained; deadline unchanged; release denied
```

## Setup, limits, and coordinator follow-up

No new dependencies, services, keys, or environment variables are added.
Reproduction requires Python 3.14, the three project-local setup commands above,
and initial package-index access. Tests and smoke create temporary owner-private
directories and synthetic retained 32-byte keys automatically.

Application hosts still must provide an existing owner-only (0700) directory,
database path, protected 32-byte state key outside the database, and the same
retained key on reopen. SQLiteState uses 0600 plaintext database files; no
database server is required. Hosts supply explicit limits, trusted worst-case
token/cost ceilings, trusted run/attempt IDs and request hashes, a trusted aware
clock, and trusted accounted usage. Missing/corrupt state must not be recreated
silently. The clock high-water mark and HMAC cannot detect restoration of a whole
previous authenticated database snapshot or hostile host clock control.

This remains experimental accounting infrastructure, not a finished security
product, provider billing enforcement, durable effect execution, or gateway
authorization. The aggregate is maintained transactionally; the API does not
enumerate and reconcile every historical reservation. No auto-refund, retry,
reconciliation adapter or terminal-record compaction exists. Capacity exhaustion
fails closed across all namespaces. An over-ceiling settlement keeps the hold;
later integration must halt activity for that metering breach.

The coordinator reported an independent foreign-thread invalidation/commit race
in the prerequisite and is integrating its owner's synchronization fix. No
persistence changes were made here, and local tests use the dispatched base.
The coordinator must integrate that fix and rerun combined/domain tests plus the
full suite and build from MAIN before declaring the milestone complete.
Cross-domain approval composition, gateway/effect ledger integration, and
Docker verification remain outside this worker's budget-only assignment.

A learning exercise: reserve two steps, start the attempt, and try to settle
with one step. Observe the denial and unchanged hold; then settle in a fresh
transaction with two steps and lower known token/cost usage.

## Standalone restart smoke script

```python
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from quarantine_ifc.budgets import BudgetStore, BudgetLimits, BudgetAmount, BudgetError
from quarantine_ifc.persistence import SQLiteState
with TemporaryDirectory() as directory:
    path = Path(directory) / "budget.db"
    key = b"s" * 32
    now = datetime(2026, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)
    store = BudgetStore()
    with SQLiteState(path, key=key, create=True) as state:
        with state.transaction() as tx:
            store.create(tx, run_id="smoke", limits=BudgetLimits(2, 10, 100, 100, 100), now=now)
            store.reserve(tx, run_id="smoke", reservation_id="known", request_hash="a"*64, amount=BudgetAmount(1,40,30,20), now=now)
            store.start(tx, run_id="smoke", reservation_id="known", request_hash="a"*64, now=now)
            store.settle(tx, run_id="smoke", reservation_id="known", request_hash="a"*64, accounted=BudgetAmount(1,5,4,3), now=now)
            store.reserve(tx, run_id="smoke", reservation_id="unknown", request_hash="b"*64, amount=BudgetAmount(1,40,30,20), now=now)
            store.start(tx, run_id="smoke", reservation_id="unknown", request_hash="b"*64, now=now)
    with SQLiteState(path, key=key) as state:
        with state.transaction() as tx:
            row = store.get(tx, run_id="smoke")
            assert row.spent == BudgetAmount(1,5,4,3)
            assert row.reserved == BudgetAmount(1,40,30,20)
            assert row.deadline == now + timedelta(seconds=10)
        try:
            with state.transaction() as tx:
                store.release(tx, run_id="smoke", reservation_id="unknown", request_hash="b"*64, now=now)
        except BudgetError:
            pass
        else:
            raise AssertionError("in-flight release accepted")
        with state.transaction() as tx:
            assert store.get(tx, run_id="smoke") == row
    print("restart smoke: spent and full in-flight hold retained; deadline unchanged; release denied")
```
