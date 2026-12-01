# Python SDK and local API design

This document describes the target SDK. The implemented foundation APIs are listed
below; the remaining signatures are proposed and are not executable examples.
Distribution name: `quarantine-ifc` (unreserved); import name: `quarantine_ifc`.

## Implemented foundation interfaces

`quarantine_ifc.persistence.StateTransaction` is yielded by
`SQLiteState.transaction()`. Its `invalidate()` permanently prevents commit
while active, even if a caller catches the original domain error. Owner
finalization and invalidation are synchronized; invalidation attempted after
finalization starts rejects without cancelling commit. Never await or perform
effects inside these synchronous transactions.

`quarantine_ifc.approvals` provides `ApprovalStore`, `ApprovalBinding`,
`ApprovalRecord`, `ApprovalPreview` and `ApprovalError`. Its create/preview/
decide/consume methods receive the caller's transaction and use exact bindings,
reader-authorized previews, expiry and single-use persistent state. See the
[approval report](tasks/approvals-report.md) for signatures and bounds.

`quarantine_ifc.budgets` provides `BudgetStore`, `BudgetAmount`, `BudgetLimits`,
`BudgetRecord`, `ReservationRecord` and `BudgetError`. Create/get/reserve/start/
release/settle also receive a caller-owned transaction. Limits are explicit;
quantities use integers, with money in micro-USD. Started reservations remain
held until known usage is settled; they cannot be released. See the
[budget report](tasks/budgets-report.md) and
[shared-transaction walkthrough](AUTHORIZATION_WALKTHROUGH.md).

These are standalone domain stores: the gateway still supplies
`approval_valid=False` and uses its process-local call cap. They do not restore
capabilities, enforce provider billing, resume effects or implement a human UI.
All returned results are tentative until transaction commit succeeds.

Import `Label` from `quarantine_ifc.labels`; `ProvenanceStore`, `ValueRef` and
`ProducerIdentity` from `quarantine_ifc.provenance`; `CapabilityStore` and
`CapabilityScope` from `quarantine_ifc.capabilities`; and `Policy`, `ToolRegistry`,
`OperationSchema`, `FieldFact`, `PolicyContext` from `quarantine_ifc.policy`.
These modules are internal experimental contracts, not a stable published API.

Provenance and capability records are strict frozen Python dataclasses. Policy
messages are strict frozen Pydantic models. Neither kind of typing grants trust.
Provenance ingestion/derivation and capability issuance are trusted-host APIs,
not untrusted client endpoints. PolicyContext carries host-resolved facts;
passing client-supplied authorization booleans directly would defeat enforcement.

Exact signatures, behavior and component test evidence are recorded in
[provenance report](tasks/provenance-report.md),
[capability report](tasks/capabilities-report.md), and
[policy report](tasks/policy-report.md). Durable effect recovery, live model execution, LangGraph,
HTTP endpoints and the high-level `Quarantine` class remain unimplemented.

`quarantine_ifc.gateway` now provides `Gateway`, `GatewayRequest`,
`NamedArgument`, `ExecutionContext`, `AdapterBinding`, `Receipt` and `AuditRecord`.
Use `await gateway.execute(request, context=context)`; context is host-owned and
contains the capability handle. The exact current contracts and limits are in the
[gateway report](tasks/gateway-report.md) and [walkthrough](CORE_WALKTHROUGH.md).
These names supersede the proposed `ToolRequest`/`ToolReceipt` names for the
implemented low-level boundary; the high-level SDK signatures below remain plans.

`quarantine_ifc.plan` provides `PlanProposal.from_json`, `validate_plan`,
`build_planner_payload` and immutable host selection/value records. Validation
binds proposals to host-owned references; it does not execute a plan or make
model outputs trusted. See the [plan report](tasks/plan-report.md).

`quarantine_ifc.disclosure.DisclosureMediator` authorizes a tuple of references
for a destination and run, then serializes it with a single-use permit. Every
value must permit that reader; integrity does not grant disclosure permission.
See the [disclosure report](tasks/disclosure-report.md). Runtime processor input
now uses this mediator; the gateway retains its existing policy-based sink checks.

`quarantine_ifc.runtime` provides `Runtime`, `ProcessorBinding`, `NodeCredential`,
`RunReceipt` and `NodeReceipt`. Its `run` method validates the complete proposal,
then executes once through registered processors and Gateway. Bind
`quarantine_ifc.worker.DockerWorker(image_id).process` as the processor for
container execution. The [runtime report](tasks/runtime-report.md) and
[worker report](tasks/worker-report.md) specify exact interfaces and limits;
the [walkthrough](RUNTIME_WALKTHROUGH.md) demonstrates both together. Runtime
preflight currently reads private gateway fields; registrations are trusted and
must remain immutable during execution. No durable replay/resume guarantee exists.

`quarantine_ifc.persistence.SQLiteState` provides synchronous transactions over
authenticated versioned byte records; `quarantine_ifc.checkpoints.CheckpointCodec`
authenticates bounded snapshots of one run's provenance. See the
[state walkthrough](STATE_WALKTHROUGH.md), [storage report](tasks/persistence-report.md)
and [checkpoint report](tasks/checkpoints-report.md). These are trusted-host
interfaces, not untrusted restore endpoints. Runtime/effect resumption is not
implemented; approvals, capabilities and budgets are not restored by this codec.

## Public contracts

Strict frozen Pydantic messages use `extra="forbid"` and explicit schema versions.
Do not serialize arbitrary Python objects or deserialize pickle.

| Type | Essential fields / semantics |
|---|---|
| `ValueRef` | Opaque runtime-issued value ID; no client-editable labels |
| `Label` | Integrity, allowed readers, source IDs, data/control dependencies |
| `TrustedIntent` | Authenticated subject, text, explicit selected resources/audience; host-created |
| `Plan` | Version, bounded nodes and reference edges; proposal remains untrusted |
| `ToolRequest` | Run/node IDs, tool, operation, constant controls, payload references; capability attached by host |
| `PolicyContext` | Resolved immutable labels/arguments, subject, capability snapshot, policy digest, timestamp |
| `Decision` | Outcome, reason codes, matched rule IDs, request hash, policy digest |
| `BudgetLimits` | Max steps, wall seconds, input/output tokens, cost in integer micro-USD |
| `RunResult` | Run ID, lifecycle status, output references, audit locator, usage |
| `ApprovalRequest` | Canonical action digest, actor audience, expiry, pending nonce |

```python
# Signatures to implement; imports and methods do not exist yet.
class Policy:
    @classmethod
    def from_yaml(cls, text: str, *, registry: ToolRegistry) -> "Policy": ...
    def evaluate(self, context: PolicyContext) -> Decision: ...

class ProvenanceStore:
    def resolve(self, ref: ValueRef, *, run_id: str) -> LabeledValue: ...
    def derive(self, value: JsonValue, *, inputs: tuple[ValueRef, ...],
               controls: tuple[ValueRef, ...], run_id: str,
               producer: ProducerIdentity) -> ValueRef: ...

class Gateway:
    async def execute(self, request: ToolRequest, *,
                      context: ExecutionContext) -> ToolReceipt: ...

class DisclosureMediator:
    def authorize(self, refs: tuple[ValueRef, ...], *, destination: Principal,
                  context: ExecutionContext) -> DisclosurePermit: ...

class Quarantine:
    async def run(self, intent: TrustedIntent, *,
                  budget: BudgetLimits) -> RunResult: ...
    async def resume(self, run_id: str, *, actor: Principal) -> RunResult: ...
    async def approve(self, approval_id: str, *, actor: Principal,
                      request_hash: str) -> Decision: ...
```

`JsonValue` is bounded JSON; `LabeledValue` pairs payload with runtime metadata;
`ProducerIdentity` is an internal enum of user, adapter, transform or model;
`ToolRegistry` contains reviewed schemas/canonicalizers/adapter bindings;
`ExecutionContext` holds authenticated run/subject plus host-resolved capabilities;
`ToolReceipt` records outcome, idempotency key and result references; `Principal`
is a canonical authenticated identity. `derive` and producer registration are
trusted-runtime APIs, not endpoints available to models or untrusted clients.

`DisclosurePermit` binds the immutable value digests, run and destination to a
single approved serialization. Trusted serializers require it; a permit for a
different value or destination is rejected. Model providers, final user output,
approval previews, tools and telemetry all use this mediator. Model adapters
also reserve budget before I/O. This is an in-process trusted-code contract,
not containment of arbitrary hostile Python executing in the host process.

The planner's plan nodes use selection IDs from a host-created table. Validation
resolves them to existing trusted control references without elevating model
literals. The original untrusted proposal is retained separately for auditing.

`ToolAdapter` declares schema digest, control/payload fields, source reader policy,
canonicalization, `execute`, and optional `reconcile(idempotency_key)` semantics.
Model provider interface exposes `generate(messages, output_schema, limits)` and
usage receipts without automatic tool dispatch. Raw responses enter only the
worker/store path. Planner receives constant completion/error status only; MVP
does not replan from execution feedback.

## Initial operational defaults

Maximum 32 nodes per plan, 16 dependency depth, 256 KiB per worker message,
one in-flight effect per run, 60-second worker deadline, two read/model retries,
and no automatic retry of an uncertain effect. Run budget defaults: 32 steps,
300 seconds, 20,000 input tokens, 4,000 output tokens and $1.00. They are proposed
testable defaults, not measured cost estimates. Provider adapters must reserve a
known worst-case charge before calls or reject strict-budget execution. Track
estimated versus billed cost separately and never claim precise billing guarantees.

Runtime statuses: `created → validated → running → awaiting_approval → running`,
ending in `completed`, `denied`, `budget_exhausted`, `failed`, or `unknown_effect`.
Denial never executes a tool. Waiting runs persist and release processing workers.
Policy/model output failure is not silently retried as a less-protected workflow.

## LangGraph integration

Use fixed nodes for plan validation, data acquisition, isolated processing,
authorization/approval, effects, and final response. State carries references,
never plaintext untrusted data into planner-visible messages. All tool nodes
delegate to `Gateway.execute`; a generic `ToolNode` with direct credentials is
not supported. Graph checkpoints must retain the runtime's state IDs and security
metadata; framework persistence alone is not evidence that provenance survives.

## FastAPI control plane (week 5)

Local authenticated single-owner service bound to `127.0.0.1`. Generate a local
session secret; never commit it. No unauthenticated approval endpoint or wildcard
CORS. A future remote deployment requires HTTPS and proper identity management.

| Endpoint | Request / response |
|---|---|
| `POST /v1/runs` | Validated user intent, explicit selections, budget → 202 run ID |
| `GET /v1/runs/{id}` | Owner-authorized run summary and status |
| `GET /v1/runs/{id}/events` | Cursor-paginated sanitized audit records |
| `GET /v1/approvals/{id}` | Authorized exact request preview and expiry |
| `POST /v1/approvals/{id}/decision` | Approve/reject + request hash → decision; CSRF protection |
| `POST /v1/runs/{id}/resume` | Revalidate persisted state → 202 or conflict |
| `GET /v1/evaluations/{id}` | Read-only sanitized measured results |
| `GET /healthz` | Process health only; no secrets |

Validation: 422; unauthorized: 401/403; invisible resource: 404; stale approval or
state conflict: 409; exhausted service quota: 429. Policy denials are structured
run events, not server errors. No arbitrary tool-call endpoint bypasses the runtime.
Dashboard shows event timeline, lineage, decisions, budget consumption and the
three-mode comparison; fixtures and model text render only as escaped text.
