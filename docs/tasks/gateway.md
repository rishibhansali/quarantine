# Integrate a fail-closed tool gateway and local core-boundary example

Read docs/tasks/WORKER_RULES.md. Implementation is authorized; use the same isolated
worktree, Git identity, test-first, no-subagents and report rules. Own ONLY
src/quarantine_ifc/gateway.py, tests/integration/test_gateway.py,
examples/core_boundary.py and docs/tasks/gateway-report.md. Do not change core
modules, dependencies, shared exports or docs; report interface issues instead.
Read the three foundation reports for exact existing APIs. Read ROADMAP T2,
ARCHITECTURE and docs/POLICY_SPEC.md for security semantics.

## Scope and contracts

Implement an async Gateway.execute(request, *, context) which is the sole adapter
execution path in a synthetic example. Use strict immutable request/context/binding
types, sanitized errors and receipt containing Decision plus optional output
ValueRef/status. No unvalidated boolean authorization inputs. The context is a
trusted-host object containing run_id, subject and a repr-hidden capability handle;
models receive none of these credentials. Requests contain node/tool/operation,
schema_digest and tuple of named ValueRef arguments (no editable labels, raw
arguments, approval_valid, capability_valid or budget_available).

Gateway is constructed with the actual ProvenanceStore, CapabilityStore, Policy,
immutable reviewed adapter bindings, trusted clock, explicit positive max_calls
and mandatory audit sink. Each binding specifies reviewed OperationSchema,
adapter destination principal, source_id, source readers and an async callable
that takes a defensively copied JSON argument dictionary and returns bounded JSON.
Only trusted host code registers callables. This is not a sandbox for malicious
host Python. Require binding schema to equal the policy registry schema, including
digest and field sets. Duplicate bindings fail. Adapter destination is mandatory
and not caller-supplied; actual sinks include it and any recipient.

For this first gateway, all registered operation schemas MUST include a trusted
resource_id control. If recipient is present it MUST be a control field. Resolve
all named references with context.run_id and require exact field-name set, no
duplicates. resource_id and optional recipient values must be valid nonempty
strings. Derive CapabilityScope from host subject/run, registered tool/operation,
resolved resource_id and recipient (None if absent). No normalization or alternate
path/URL aliases in this component: the demo uses exact synthetic IDs only.

Under an asyncio lock covering check-through-execution, resolve and freeze all
values, build PolicyContext from actual labels and all actual sinks, validate
capability with the trusted clock, compute a canonical request hash bound to run,
subject,node,tool,operation,schema,policy and resolved JSON, and evaluate policy.
No calls left => budget_available false. No human approval support yet:
approval_valid is ALWAYS false, so approval-required requests return
require_approval with zero effects/uses/calls consumed. Approval lifecycle arrives
in M3; do not add a caller bypass. A max_calls limit is only a local tool-call cap,
not token/money/durable budgeting; explicitly document this limitation.

Every attempt generates a sanitized decision record (IDs/digests/reason codes,
no payloads or raw errors). Persist via the supplied trusted synchronous audit
sink before effects. Audit failure => deny AUDIT_UNAVAILABLE and zero adapter calls.
Immediately before adapter invocation revalidate current time and atomically
consume capability; a changed/expired grant denies with a sanitized decision and
no effect. Reserve a call only on execution. Failed/uncertain adapter invocation
burns the reservation/use and returns an unknown_effect receipt without retry.
Record completion when possible. If completion audit fails after effect, report
unknown_effect, NEVER falsely claim no effect. This in-memory gateway does not
provide durable exactly-once execution; audit sink durability remains host-owned.
Do not swallow cancellation in a way that permits retry of uncertain effects.

Adapter output enters the store as untrusted with the registered source readers,
then joins ALL argument data/control lineage and confidentiality. Adapter-provided
labels are just data, never metadata authority. A malformed/oversized output is
an execution failure after an attempted effect; never relabel it trusted.

## Verification

Tests must use a real in-memory adapter effect ledger and verify zero calls on
untrusted controls, foreign/forged refs, absent/extra/duplicate fields, schema
drift, denied resource/recipient, missing/expired/revoked/consumed capabilities,
forbidden private-reader flow to adapter or recipient, depleted local call cap,
required approval and audit failure. Test valid untrusted public body succeeds,
capability last-use race through gateway, returned provenance joins arguments,
mutations cannot change canonical request, adapter exception never retries,
completion-audit failure cannot masquerade as pre-effect deny. Record requests
to demonstrate one authorized effect and zero injected-recipient effects.

examples/core_boundary.py is a runnable offline teaching example using only
synthetic document/email values and an in-memory adapter. It must demonstrate
allowed untrusted body vs denied untrusted recipient, print safe decision reasons
and effect counts, and fail assertions if enforcement regresses. No live network,
database, model, API keys or mock performance claims. Test it with actual installed
package using .venv/bin/python examples/core_boundary.py. Keep code readable with
docstrings explaining the data path; no framework integration yet.

Run full suite, build and example. Report public contracts, verification evidence,
limitations and any plan deviation in docs/tasks/gateway-report.md; commit using
Rishi's identity and report via worker_done. No push/PR/merge from worker.

Placement: this machine (local), the user named it.
