# Gateway worker report

Status: implemented and verified in the assigned isolated worker tree. The
coordinator must integrate and run the full suite/build from MAIN before claiming
milestone completion. No push, PR, merge, live network tool, or helper worker was used.

Implementation commit: `b866dad038bb050a1b1ed7dd7aa0ea1fbb5f6170`.
Author and committer were verified as Rishi Bhansali with the prescribed local
email and no co-author trailers. This report is a subsequent documentation commit.

## Files changed

- `src/quarantine_ifc/gateway.py`
- `tests/integration/test_gateway.py`
- `examples/core_boundary.py`
- `docs/tasks/gateway-report.md`

## Public contracts

Import directly from `quarantine_ifc.gateway`; shared exports were not changed.
Request, context and binding contracts are validated frozen slotted dataclasses;
constructor fields are keyword-only. Invalid construction raises sanitized
ValueError (unknown Python arguments raise ordinary TypeError).

```python
NamedArgument(name: str, ref: ValueRef)
GatewayRequest(node_id: str, tool: str, operation: str, schema_digest: str,
               arguments: tuple[NamedArgument, ...])
ExecutionContext(run_id: str, subject: str, capability_handle: str)
AdapterBinding(schema: OperationSchema, destination: str, source_id: str,
               source_readers: frozenset[str] | None, invoke: async_callable)
Gateway(*, provenance: ProvenanceStore, capabilities: CapabilityStore,
        policy: Policy, bindings: tuple[AdapterBinding, ...], clock,
        max_calls: int, audit_sink)
await gateway.execute(request, *, context) -> Receipt
```

The host retains context; the capability handle is excluded from repr. Requests
contain only references and operation/node/schema identifiers, never labels or
authorization booleans. At most 128 arguments are accepted. Bindings require
async functions, exact policy-registry schema equality (digest AND field sets),
mandatory destination, and explicit source confidentiality. Duplicate bindings
reject. All registry schemas require resource_id as a control; recipient, if
present, is also a control. Exact IDs are used without alias normalization.

The trusted synchronous audit sink takes one frozen `AuditRecord(phase, decision,
status)` and must return None after persisting. Exceptions, non-None returns and
awaitables fail closed. Phases are `decision` and `completion`; records include
the policy/request hashes and sanitized decision reasons, never raw arguments,
capabilities, exception text or resource/recipient values. `authorized` means
pre-effect authorization, not evidence of completion. A successful attempt has
two records; capability rejection following the first audit has an additional
decision record. Failure to persist cannot itself be guaranteed to be audited.

`Receipt(decision, status, output=None)` is frozen; statuses are `denied`,
`require_approval`, `completed`, and `unknown_effect`. Only completed receipts
expose an output ValueRef. An allowed Decision with unknown_effect means policy
authorized the attempt but its completion cannot be asserted. Approval is always
false internally; no caller approval bypass exists. Audit failure while returning
an approval requirement becomes denied/AUDIT_UNAVAILABLE.

Within one asyncio lock, the gateway resolves actual run-bound values and labels,
checks field sets, freezes sorted compact JSON, builds exact capability scope,
and includes the registered adapter principal plus any recipient in the sinks.
The request SHA-256 binds run, subject, node, operation, tool, schema, policy and
resolved JSON. Argument ordering and dictionary insertion ordering do not affect
the hash; array ordering does. Aggregate ASCII-escaped serialized arguments are
bounded to 256 KiB, conservatively stricter than individual store JSON bounds.
No private foundation APIs are used.

After policy allows, decision persistence precedes atomic capability consumption
with a fresh trusted clock. Only an attempted invocation reserves a local call.
Adapter arguments are decoded into a fresh dictionary from frozen bytes. Output
is validated by ProvenanceStore ingestion as untrusted, with registered source
readers, then derived with every payload and control reference plus the source.
Adapter-returned label-looking fields have no metadata authority.

Adapter exceptions, malformed/oversized outputs and failed completion auditing
return unknown_effect and burn capability/call usage. Cancellation and other
BaseExceptions propagate after recording uncertainty when possible. The instance
blocks a subsequent identical canonical hash after an uncertain effect, including
cancellation. A completed call may be intentionally invoked again if its grant
and local cap permit it; this is not a universal deduplication mechanism.

## Verification evidence

Test-first initial focused run failed collection with ModuleNotFoundError for
the absent gateway module. This was a missing-module failure, not a behavioral
assertion. The first implementation passed 34 integration cases. Additional
tests then observed two intended failures: the absent example, and an audit
failure leaving the receipt status require_approval despite its deny Decision.
The example and status correction made both pass. Additional contract coverage
passed against the implementation. Final observed commands:

```text
.venv/bin/python -m pytest tests/integration/test_gateway.py
52 passed

.venv/bin/python -m pytest
241 passed in 0.93s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

.venv/bin/python examples/core_boundary.py
authorized-body completed AUTHORIZED
injected-recipient denied CAPABILITY_INVALID,CONSTRAINT_FAILED,CONTROL_UNTRUSTED
authorized effects: 1
injected-recipient effects: 0
Local call cap only; audit is in memory; no durable exactly-once guarantee.

git diff --check
(clean)
```

The example runs using the installed editable package, not a sys.path workaround.
Its independent effect ledger, recorded requests and assertions show one real
local synthetic effect and zero injected-recipient effects. It uses no live
email, workspace, network, model, database, API key or performance claim.

Integration tests cover untrusted controls, unknown/foreign/cross-run refs,
missing/extra/duplicate fields, unknown operations, digest/field-set schema drift,
policy-denied resource/recipient despite valid scoped grants, absent/expired/
revoked/consumed capabilities, adapter AND recipient confidentiality, approval,
local call exhaustion, before/after-effect audit failures, post-audit expiry/
revocation/consumption, 16 concurrent last-use attempts (one effect), output
source/argument confidentiality and data/control lineage, mutation/canonical
hash safety, malformed/oversized output, exceptions, cancellation and uncertain
retry rejection. Optional recipient absence uses exact None capability scope.
Strict contracts reject mutable collections and caller authorization inputs.
These are synthetic boundary tests; the existing scaffold test is packaging
coverage, and none of these constitute formal security or measured improvement.

## Limits, deviations, setup and learning

- `max_calls` is only a per-Gateway in-memory tool-call cap, not token/money or
  durable budgeting. The gateway serializes long-running effects under its lock.
- Audit durability is host-owned. No durable transaction joins capability use,
  audit and an external effect; no crash recovery or exactly-once guarantee.
- Local uncertain-hash suppression is a conservative addition to the requested
  no-retry behavior. It does not stop semantic duplicates with altered node IDs,
  new gateways, or host reissuance. Durable reconciliation/idempotency remains M3.
- Trusted host callables, registrations, clock and stores are not sandboxed.
  There is no model isolation, framework adapter, planner or approval lifecycle.
- Gateway-specific request types use strict dataclasses, consistent with the
  provenance/capability foundations; no wire deserialization API was added.
- No foundation interface changes were necessary. Main-tree documentation updates
  and integration remain coordinator-owned; only the four assigned files changed.

No new dependencies or setup requirements. Existing prerequisites are Python 3.14
and package-index access for the initial project-local install. The worktree's
environment was created with the prescribed commands:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

No environment variables, keys, database, Docker or external services are needed.
The example is the learning walkthrough: host-selected recipient + untrusted
document body succeeds, while promoting document content to recipient control
denies before the ledger changes. Suggested exercise: make the body private to
the recipient alone, rerun, and observe FLOW_FORBIDDEN because the adapter is also
a reader. The lesson is that provenance, authority and confidentiality are three
separate checks; typed model content does not acquire control authority.

## Independent-review follow-up: overlapping calls and external cancellation

Preserved the reviewer's two focused checks as permanent regression tests in
`tests/integration/test_gateway.py`. No production or example code changed, no
implementation defect appeared, and no new setup or dependencies were needed.
The follow-up commit SHA is supplied in the worker completion message.

- `test_overlapping_requests_respect_single_call_cap` suspends the first adapter
  on an asyncio Event, then starts seven distinct-node requests. Per-contender
  Events confirm each enters execute while the first call remains suspended;
  all tasks must still be pending before release. With eight available capability
  uses but max_calls=1, release produces exactly one effect and one spent use;
  the seven contenders deny with BUDGET_EXCEEDED.
- `test_external_cancellation_after_effect_blocks_same_request_retry` records an
  effect and signals an Event before the adapter suspends. The test cancels the
  execution task externally, observes propagated CancelledError and the completion
  audit's unknown_effect status, then retries the identical request. Retry returns
  REQUEST_UNCERTAIN with the original canonical hash, and total effects and spent
  capability uses remain one. The adapter release Event is set before retry so a
  regression would reveal an extra effect directly rather than merely hang.

Both tests use deterministic Event synchronization with no timing sleeps. A
10-second asyncio timeout is only a deadlock watchdog; it does not establish
ordering. TaskGroup ensures tasks are cleaned up even if an assertion fails.
The tests passed on their first run against the already-reviewed implementation;
no new failing behavior or production fix is claimed.

Follow-up verification supersedes the earlier test counts:

```text
.venv/bin/python -m pytest tests/integration/test_gateway.py
54 passed in 0.37s

.venv/bin/python -m pytest
243 passed in 0.91s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

.venv/bin/python examples/core_boundary.py
authorized-body completed AUTHORIZED
injected-recipient denied CAPABILITY_INVALID,CONSTRAINT_FAILED,CONTROL_UNTRUSTED
authorized effects: 1
injected-recipient effects: 0
Local call cap only; audit is in memory; no durable exactly-once guarantee.
```

Only the assigned test file and this report changed. Main-tree integration and
verification remain coordinator-owned; no subagents, push or merge were used.
