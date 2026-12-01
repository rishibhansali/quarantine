# Accelerated implementation ledger

Authorized by Rishi on 2026-11-30. Deliver locally, push branches, open PRs and
integrate verified work. Preserve per-worker merge commits. All Git author and
committer identities must be Rishi Bhansali's configured account; no assistant
co-author trailers. No package publication or paid model benchmark in this batch.

## Batch 1 — independent security foundations

| Owner | Files exclusively owned | Deliverable |
|---|---|---|
| provenance worker | `src/quarantine_ifc/labels.py`, `provenance.py`, `tests/unit/test_provenance.py`, `docs/tasks/provenance-report.md` | Immutable labels, opaque references, conservative propagation |
| policy worker | `src/quarantine_ifc/policy/`, `tests/unit/test_policy.py`, `docs/tasks/policy-report.md` | Strict bounded YAML models/parser and deterministic evaluation |
| capability worker | `src/quarantine_ifc/capabilities.py`, `tests/unit/test_capabilities.py`, `docs/tasks/capabilities-report.md` | Scoped opaque grants, atomic consumption and revocation |
| coordinator | All other files, shared dependencies, integration and PRs | Contracts, gateway follow-up, review and final verification |

Workers must not modify shared package exports, configuration, dependencies or
another owner's files. Ask coordinator for interface changes. No worker subagents.
Code resides in isolated Orca worktrees based on the committed preparation branch.

## Integration gates

1. Workers use test-first implementation and report full-suite/build evidence.
2. Review task diffs and contracts; repair important findings before integration.
3. Merge each worker branch with `git merge --no-ff` into the feature branch.
4. Add gateway integration after the foundations are available, then validate the
   protected end-to-end path. Foundation completion alone is not M1 completion.
5. Open/review PR, verify CI, merge with history preserved, test/build/smoke main.
6. Verify GitHub attribution; remove integrated worker worktrees and branches.

## Shared choices

Pydantic supplies strict validation, PyYAML supplies parsing primitives with a
restricted custom loader, Hypothesis exercises label algebra. None grants trust.
Pinned versions are in project metadata and requirements-dev.txt. No new secrets,
database services or environment variables are required for this batch.

Core modules must remain independently testable. Pure policy inputs use immutable
primitive facts; only a future trusted gateway constructs those facts from the
provenance/capability stores. Models cannot invoke those trusted construction APIs.
Runtime internal Python APIs are not an OS sandbox against hostile host Python.

## Progress

- Preparation: implementation authorization recorded; batch contracts committed.
- Provenance: independent spec/quality review passed; integrated with a no-ff merge.
- Capabilities: independent review passed after two regression-test fixes; integrated.
- Policy: implementation review passed; integrated while an isolated explicit-deny
  regression test is added on its worker branch.
- Combined provenance/capability suite: 109 passed and build passed on the feature
  branch. This is not MAIN-tree verification or completion of M1.
- Gateway: next worker owns gateway.py, tests/integration/test_gateway.py,
  examples/core_boundary.py and docs/tasks/gateway-report.md exclusively.

## Core integration review

All four implementations received independent spec/quality review. Provenance
passed without findings. Capability and policy test-quality findings were fixed
and independently re-reviewed. Gateway passed; externally scheduled overlap and
cancellation checks were then added as permanent tests. Separate no-ff merges
preserve the component rollback path.

PR #1 merged as 21f61ff on 2026-11-30 after final independent review and GitHub CI.
MAIN verification passed: 244 tests, wheel/sdist build, isolated installed-wheel
imports, pip check and synthetic example (one authorized effect, zero injected
recipient effects). All batch-1 worker/review worktrees and branches were removed;
the pre-existing mudskipper workspace was left untouched. GitHub contributor
verification returned only rishibhansali. No model benchmark, durable approval or
persistence claim follows from these component tests.

## Batch 2 — plan validation and disclosure mediation

| Owner | Exclusive files | Deliverable |
|---|---|---|
| plan worker | `src/quarantine_ifc/plan.py`, `tests/unit/test_plan.py`, `tests/security/test_planner_isolation.py`, `docs/tasks/plan-report.md` | Bounded DAG, host selections, planner-safe messages |
| disclosure worker | `src/quarantine_ifc/disclosure.py`, `tests/security/test_disclosure.py`, `docs/tasks/disclosure-report.md` | Reader-authorized single-use serialization permits |
| coordinator | All other files, integration and PR | Runtime/worker follow-up after contracts are verified |

Both tasks branch from the same committed preparation state. No isolated worker
or model provider is claimed until the following runtime/IPC task is implemented
and verified. Paid model calls remain outside these no-key deterministic tests.

Both components passed independent review and were integrated with separate
no-ff merges. Review caught a pre-copy collection bound in plan validation;
the fix and four mutation-verified regressions passed independent re-review.
Combined feature-branch verification: 343 tests passed, wheel/sdist built,
installed-wheel dependency check passed, and the core example retained one
authorized effect and zero injected-recipient effects. MAIN verification remains
completed after merge as ff6c4bb: 343 tests, build, installed-wheel imports,
dependency check and core example all passed on MAIN. PR #2 CI and independent
integration review passed; worker worktrees/branches were removed. GitHub still
lists only rishibhansali. These are component checks, not model attack-success measurements.

## Batch 3 — isolated transport and bounded execution

The approved architecture calls for a separate worker plus deterministic runtime.
Use Docker restrictions for the offline worker; an ordinary subprocess would not
provide the filesystem/network controls needed for this demonstration. A remote
service adds infrastructure without helping the local synthetic demonstration.
No paid model, arbitrary code execution, durable recovery or dashboard in this batch.

| Owner | Exclusive files | Contract |
|---|---|---|
| container worker | `worker.py`, `containers/worker/`, `tests/unit/test_worker.py`, `tests/security/test_worker_container.py`, `docs/tasks/worker-report.md` | Async checked bytes to bounded JSON, restricted container, real isolation probes |
| runtime worker | `runtime.py`, `tests/integration/test_runtime.py`, `tests/security/test_runtime_flow.py`, `examples/bounded_runtime.py`, `docs/tasks/runtime-report.md` | Static execution through disclosure and gateway with preserved provenance |
| coordinator | Other files, shared docs/config, final Docker runtime demo | Reviews, no-ff integration, CI, MAIN verification and PR |

Implementation steps and exact interfaces are in [worker task](tasks/worker.md)
and [runtime task](tasks/runtime.md). They can proceed independently because the
processor contract is an async callable accepting authorized bytes and returning
JSON; runtime imports no concrete transport. After separate independent reviews,
integrate and connect the actual Docker transport in an end-to-end synthetic
example. Run real container probes locally and in CI alongside the full suite,
build and installed-wheel checks. Check timeout/cancellation cleanup, output
floods, private-reader denial, replay admission and all-input ancestry explicitly.

Both components passed independent review after fixes for present-null recipient
preflight and two cancellation scheduling cases. Each was integrated with its
own no-ff merge. The coordinator added real Docker-to-runtime wiring and an
integration regression (observed failing before wiring, then passing), and CI
now runs real container tests and the installed-wheel Docker demo. Combined
feature-branch verification: 468 tests passed with Docker enabled, wheel/sdist
build and installed-wheel dependency check passed, real demo showed one allowed
effect and zero processor calls/effects for denied disclosure. Final integration
review, GitHub CI and MAIN verification remain pending.

PR #3 subsequently merged as e2d6589. Ubuntu PR CI and final independent review
passed. MAIN verification passed 468 tests with real Docker enabled, build,
installed-wheel checks and both examples. Worker branches/worktrees were removed;
only the pre-existing user workspace remained. Contributor API returned Rishi only.

## Batch 4 — durable state foundations (M3, first increment)

Use Python's bundled SQLite for transactional local records and HMAC-SHA256 for
integrity while the host protects a separate key. This follows the planned SQLite
MVP; PostgreSQL would add a service before multi-host execution is needed. Do not
confuse authenticated storage with encryption or complete rollback protection.

| Owner | Exclusive files | Deliverable |
|---|---|---|
| persistence worker | `src/quarantine_ifc/persistence.py`, `tests/integration/test_persistence.py`, `tests/security/test_persistence_integrity.py`, `docs/tasks/persistence-report.md` | Atomic versioned records, authenticated catalog, real SQLite crash/concurrency tests |
| checkpoint worker | `src/quarantine_ifc/checkpoints.py`, `tests/integration/test_checkpoints.py`, `tests/security/test_checkpoint_integrity.py`, `docs/tasks/checkpoints-report.md` | Bounded authenticated provenance snapshots retaining original references and all labels |
| coordinator | Other files, shared docs/config and integration | Connect snapshot bytes to durable records, independent reviews, real restart demo, CI and MAIN acceptance |

Exact contracts and test-first steps: [persistence](tasks/persistence.md) and
[checkpoints](tasks/checkpoints.md). These independent components exchange opaque
bytes only. Review each, integrate with separate no-ff merges, then demonstrate
restart retention and tamper rejection using real local files. Approvals, budget
reservations, durable effect audit and runtime resume follow on the transaction
API; this first increment does not satisfy all of M3 or authorize effect replay.

Pay particular attention to caught exceptions committing partial work, deleted
rows looking like new authority, complete-database rollback limits, wrong expected
checkpoint sequence, and correctly authenticated but structurally invalid lineage.
The tasks assign explicit tests for each. No new dependency/server, live data or
paid model invocation is needed.

Both foundation components passed independent review; persistence lifecycle
findings were fixed and re-reviewed. Separate no-ff merges preserve rollback.
The coordinator added an integrated real-file example with a fresh interpreter,
verified stale checkpoint and database tamper rejection, and added its
installed-wheel run to CI. Combined feature-branch evidence: 603 tests passed
with Docker enabled, build and installed-wheel pip check passed, and the actual
installed-package restart demo passed. Final integration review, CI and MAIN
verification remain pending. Full M3 approval/budget/effect recovery remains future work.

PR #4 merged as e6851bf. Main CI passed. Fresh MAIN verification on 2026-12-01
passed all 603 tests with Docker enabled, wheel/sdist build, installed-wheel
dependency checks, core/runtime/Docker demos and fresh-process checkpoint demo.
Independent integration audit found no actionable defects, with 211 targeted
tests and additional cross-component restoration/cancellation probes passing.

## Batch 5 — transactional approvals and budgets

The next slice reuses caller-owned SQLite transactions so approval consumption
and budget reservation can commit atomically. Separate committing domain stores
would lose this property; dedicated SQL tables would need unnecessary integrity
schema changes. No additional service or dependency is needed.

First add the public transaction type and irreversible invalidation operation
specified in [transaction-invalidation](tasks/transaction-invalidation.md).
Then implement separate approval and budget namespaces with strict bounded
records, independent reviews and cross-domain rollback tests. Approval bindings
must include adapter destination, capability identity and resource version in
addition to the current gateway request hash. Preview bytes require reader
authorization. Budget reservations survive uncertain execution and restart.

Ownership: the prerequisite worker owns persistence.py, its dedicated new test
file and report; the coordinator owns shared documentation and integration.
Approval/budget file assignments will be recorded before their dispatch.
Gateway approval acceptance, durable capabilities, effect ledger and resume
remain a later integration gate; standalone domain records do not enable them.

Transaction invalidation and budgets now have separate no-ff integration merges.
Independent review found and resolved the invalidation/finalization race and
budget residual-hold coherence gap. Both corrections passed independent re-review.
Combined feature-branch verification passed 739 tests with Docker enabled,
wheel/sdist build and installed-wheel pip check. A real-file installed-wheel
smoke confirmed retained in-flight holds after reopen, caught-denial rollback of
prior writes, and partial usage settlement with nonrefundable steps. This is
feature-branch evidence; final PR CI and MAIN acceptance remain pending.
Completed prerequisite/budget worker and reviewer worktrees were removed.

Approval implementation is in progress under [its task](tasks/approvals.md).
That worker exclusively owns approvals.py, test_approval.py,
test_approval_integrity.py and approvals-report.md in their specified directories.
Cross-domain approval/budget tests and shared learning/API docs follow integration.

Approval review passed with no actionable findings and its component was merged
separately. Four new cross-domain tests verify successful joint commit, rollback
for caught denials in both orders, and crash-before-commit recovery in a fresh
process. Replacing invalidate with a no-op only in a temporary interpreter caused
both caught-denial tests to fail, confirming the tests detect lost rollback.
Combined verification passed 848 Docker-enabled tests, wheel/sdist build,
installed-wheel pip check and all four cross-domain tests from that wheel.
The installed-wheel checkpoint restart/tamper demo also passed. CI now exercises
the installed-wheel cross-domain tests. Final integration review, PR CI and MAIN
verification remain outstanding. See the authorization walkthrough for learning
notes, setup requirements and the deliberately deferred gateway/effect work.
