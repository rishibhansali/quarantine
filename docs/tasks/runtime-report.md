# Bounded runtime worker report

## Independent-review follow-up: present null recipient

Fixed P2 preflight drift in `fab5aec29b63147b1e773ec341416638282c1abe`.
Only `src/quarantine_ifc/runtime.py`, `tests/integration/test_runtime.py` and
this report changed. Author/committer were verified as Rishi Bhansali with the
prescribed email and no co-author trailers. No new setup steps or dependencies.

CapabilityScope permits destination=None for operations without a recipient,
while Gateway rejects a present recipient whose resolved value is null. Runtime
previously collapsed these cases with dict.get. Preflight now validates required
resource_id and present recipient as exact strings, nonblank after stripping,
with length at most 4096, matching Gateway's actual identifier checks. It does
not strip or normalize their values. Absent recipient remains legitimate and
continues to map to destination=None. Capability and execution checks remain.

The regression uses two real request_effect nodes with a shared host body: a
normal send followed by a null-recipient send with a valid destination=None
capability. Before the fix, the test failed with DID NOT RAISE
RuntimeExecutionError, reproducing the reported late failure. After the fix it
asserts PREFLIGHT_FAILED and empty tool/processor ledgers. Parameterized coverage
also checks recipient and resource_id values null, bool, int, float, list, object,
empty string, whitespace and a 4097-character string. Those other cases already
rejected through CapabilityScope before the fix; inspection found no analogous
resource gap because resource is required and always validated by that class.
A separate real read test proves absent recipient still succeeds with a None
destination capability. No other control fields received string restrictions.

Observed verification after the fix:

```text
.venv/bin/python -m pytest tests/integration/test_runtime.py -k 'invalid_later_tool_control or absent_recipient' -q
Before fix: 1 failed, 18 passed, 29 deselected
.venv/bin/python -m pytest tests/integration/test_runtime.py tests/security/test_runtime_flow.py -q
61 passed in 0.37s
.venv/bin/python -m pytest
404 passed in 1.13s
.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
.venv/bin/python examples/bounded_runtime.py
authorized status: completed; authorized processor calls: 1; authorized effects: 1
denied disclosure status: denied; denied disclosure processor calls: 0; denied disclosure effects: 0
git diff --check
passed
```

The example still labels its processor a test double and disclaims OS isolation
and durable exactly-once/resume. Public interfaces and earlier limitations are
unchanged. Identifier checks duplicate Gateway's current private implementation;
future Gateway constraint changes require keeping this preflight check aligned.
No public API refactor was introduced. Independent re-review, integration and
MAIN-tree verification remain with the coordinator.

## Original implementation record

Status: implemented and verified in the assigned isolated worktree. Integration,
independent review, and full tests/build from MAIN remain coordinator acceptance
work. No subagents, push, merge, live workspace tools, provider calls or new
dependencies were used. Implementation commit:
`1444f85d4bbd77e0053cb423a504547f9f154139`.
Author and committer were verified as Rishi Bhansali
`169895547+rishibhansali@users.noreply.github.com`, with no co-author trailers.
This report follows in a separate documentation commit.

## Assigned files

- `src/quarantine_ifc/runtime.py`
- `tests/integration/test_runtime.py`
- `tests/security/test_runtime_flow.py`
- `examples/bounded_runtime.py`
- `docs/tasks/runtime-report.md`

No other project files changed.

## Public interface

Import directly from `quarantine_ifc.runtime`; constructors are keyword-only.

```python
ProcessorBinding(target: str, destination: str,
                 process: Callable[[bytes], Awaitable[JsonValue]])
NodeCredential(node_id: str, context: gateway.ExecutionContext)
NodeReceipt(node_id: str, status: Status, reason_codes: tuple[str, ...],
            output: ValueRef | None = None)
RunReceipt(run_id: str, status: Status, reason_codes: tuple[str, ...],
           nodes: tuple[NodeReceipt, ...])
Runtime(*, provenance: ProvenanceStore, disclosure: DisclosureMediator,
        gateway: Gateway, processors: tuple[ProcessorBinding, ...],
        timeout_seconds: float = 10, max_runs: int = 128)
await runtime.run(proposal: PlanProposal | dict, *,
                  selections: tuple[HostSelection, ...],
                  values: tuple[HostValue, ...], run_id: str,
                  credentials: tuple[NodeCredential, ...]) -> RunReceipt
```

Bindings, credentials and receipts are strict frozen slotted host records;
callables and credential context are hidden from repr. Registration accepts async
functions, bound async methods, and objects with async `__call__`; registration
is trusted host code and is never parsed from wire data. Processors must be an
exact tuple of at most 128 unique-target bindings. Timeout must be finite and
positive, and max_runs a positive integer (booleans reject).

Statuses are `completed`, `denied`, `require_approval`, `unknown_effect`, and
`failed`. Run/node receipts contain only identifiers, status/reason codes and
opaque output refs. Noncompleted nodes never carry an output. A failure receipt
contains the completed prefix followed by the stopping node; later nodes are
never run. RuntimeExecutionError subclasses built-in RuntimeError and reports
sanitized codes for invalid host construction, admission or preflight. Execution
failures return sanitized receipts; external cancellation propagates.

The runtime always invokes `validate_plan`; a ValidatedPlan is not accepted as a
shortcut. Before any call it checks all plan targets, schemas/field sets, all host
references through validation, exact tool-node credential mapping, run bindings,
and capability scope/validity. Capabilities are checked without consumption;
Gateway revalidates and consumes at actual execution. All reads and effects go
through Gateway, irrespective of the plan node kind's name.

Processor bytes are exactly the mediator's JSON array: all original selected
host controls in host order, followed by payload values in declared
`HostSelection.payload_fields` order. Proposal input ordering cannot rearrange
this convention. No refs, store, labels, capability handles, raw errors or field
metadata are supplied. A host transport adapter must understand this fixed order.
Every exposed reference is authorized for the registered destination and run
before serialization/callback. Payload fields named integrity/readers/etc remain
ordinary untrusted output data, with no authority to change metadata.

Model outputs are derived using MODEL and every exposed payload/control plus
direct dependency outputs as control ancestry. The only pure transform is
`collect`, which emits payload values in declared field order and uses TRANSFORM
with the same ancestry. Both require at least one input or host control. Tool
outputs are wrapped through derivation with the gateway output as input and
original host controls plus direct dependency outputs as controls. This retains
transitive lineage and reader intersections while passing original trusted
recipient controls unchanged to Gateway. No plaintext final-output API exists;
the caller separately authorizes receipt refs with DisclosureMediator.

Admission is a short synchronous locked set update, with no await while locked.
Every valid run ID is consumed before preflight, including failed preflight,
worker failure and cancellation. Concurrent/replayed IDs reject; the configured
capacity rejects new IDs without eviction. No retries, rollback or resumption
exist; a successful prefix may already have effects.

## Observed evidence

Initial test-first runs recorded 21 integration and 9 security setup errors
explicitly reporting the absent runtime module. These were missing-module
failures, not behavioral assertion failures. The first implementation passed
those 30 cases. Three subsequent behavioral tests failed with DID NOT RAISE:
unknown, wrong-scope and revoked credentials for a later tool were detected only
when that tool executed, after an earlier read. Whole-plan capability validation
fixed those failures, and all 35 tests then passed. The offline-example test also
failed on its absent file before the example was implemented. Additional boundary
coverage passed against the existing implementation without new production fixes.

Final isolated-worktree verification on Python 3.14.0:

```text
.venv/bin/python -m pytest
385 passed in 1.21s
.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl
.venv/bin/python examples/bounded_runtime.py
In-process processor TEST DOUBLE; no OS isolation claim.
authorized status: completed
authorized processor calls: 1
authorized effects: 1
denied disclosure status: denied
denied disclosure processor calls: 0
denied disclosure effects: 0
Local single-attempt execution; no durable exactly-once or resume.
git diff --check
passed
```

Focused tests passed 40 cases before two final preflight cases were added; the
final full suite includes all 42 runtime cases. Tests use real store, mediator,
policy, capabilities and gateway with synthetic local tool ledgers and processor
test doubles. Coverage includes read/process/effect success, original trusted
recipient controls despite injected output, forged model label claims, private
controls/payloads yielding zero callback invocations, stable disclosure order,
multi-input intersections including empty sets surviving later process/tool
boundaries, transitive data/control ancestry, denials/approval/uncertain-effect
halting, invalid/oversized/nonfinite outputs, timeout, exception sanitation,
external cancellation, concurrent admission, success replay, failed-preflight
replay/capacity, unknown target/tool/transform/schema fields/digest, foreign run
references, missing/duplicate/wrong-run/unknown/wrong-scope/revoked credentials,
post-preflight capability revocation, immutable metadata and example execution.

The cancellation test uses Events to hold the first processor after its read,
reject a concurrent same-run invocation, cancel externally, and reject replay;
the read ledger stays at one and effects at zero. The 5-second watchdog does not
establish ordering. Existing scaffold coverage remains packaging coverage;
synthetic boundary tests do not establish formal security or measured gains.

## Interface gaps and limits

- Gateway has no public read-only schema/capability preflight or store identity
  API. To satisfy preflight before prefix effects without editing another owner's
  files, Runtime reads `Gateway._bindings`, `_store`, `_capabilities`, `_clock`
  and `DisclosureMediator._provenance`. This private coupling is explicit and
  should be replaced with a reviewed public interface in coordinator-owned work.
  It never invokes an adapter or consumes capability during preflight.
- No Gateway changes or additional disclosure wrapper were introduced. Tool
  authorization/disclosure remains Gateway's existing policy boundary; processor
  disclosure uses the supplied mediator directly.
- Async timeouts require cooperative host callbacks; arbitrary Python that blocks
  the event loop or suppresses cancellation is not contained. The offline example
  deliberately labels its processor an in-process test double. Coordinator must
  connect the real worker transport; no worker.py dependency or OS isolation claim
  exists here. Tool-call timeouts remain Gateway/adapter responsibilities.
- All boundaries must share one store and trusted host registrations. Runtime is
  intended for one event loop, matching Gateway's asyncio lock. Frozen records do
  not defend against hostile host Python manipulating private state.
- Run IDs are local, in-memory, single-attempt state; a new Runtime/restart loses
  deduplication. Changing run IDs can express a new attempt. No durable exactly-once,
  persistence, approval lifecycle, token/cost accounting, planner/provider calls,
  dynamic conditions/imports/code, or recovery is implemented.

## Setup and learning walkthrough

No new setup requirements. Existing prerequisites: Python 3.14 and package-index
access for initial project-local dependency installation. Commands used:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

No keys, environment variables, database, Docker or external service is needed
for these tests/example. The example's public document is disclosed to the
processor and sent to the host-selected recipient; a private document stops
before processor invocation. Runtime receipts report only safe metadata.
Suggested exercise: allow the processor to read the private document while
excluding `adapter`/`person`, then observe processing succeed but the gateway deny
the send. This separates permission to process from permission to release.
