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
pending. These are component checks, not model attack-success measurements.
