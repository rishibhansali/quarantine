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

The core walkthrough and CI now run an actual installed-wheel synthetic example,
with one authorized effect and zero injected-recipient effects. Full branch
review, GitHub CI, PR merge and MAIN verification are the remaining release gates
for this batch. No model/security benchmark, durable approval or persistence
claim follows from these component tests.
