# Implement bounded plans, host-owned selections and planner-safe input

Read docs/tasks/WORKER_RULES.md; its worktree, Git, test-first, no-subagent and
report rules apply. Own ONLY src/quarantine_ifc/plan.py,
tests/unit/test_plan.py, tests/security/test_planner_isolation.py,
docs/tasks/plan-report.md. Existing foundations must not change. Read
ARCHITECTURE.md control-flow/binding sections, ROADMAP T3 and current store APIs.

## Public contracts and scope

Define strict frozen typed proposal messages with version='0.1', nodes, and
explicit source references. No code/eval/expressions/conditions/loops, raw control
values, free-form instructions, metadata labels or model-created permissions.
Kinds: read, process, transform, request_effect. A node has id, kind,
selection_id and named payload inputs. An input source is exactly a host value
selection ID or an earlier node ID (whole output only; no dynamic field access).
Use strict Pydantic wire models, extra='forbid', explicit version. Provide a
bounded from_json method with maximum 64 KiB UTF-8 and nesting <=16 before deep
construction; reject duplicates, nonfinite values and extra documents. Collections
must become immutable tuples/frozensets. Programmatic proposals must be validated
at the same boundary, including instances made with model_construct.

HostSelection is a strict immutable trusted-host record: selection_id, kind,
target (reviewed operation/processor/transform identifier), optional tool,
operation and schema_digest for tool kinds, tuple of named trusted control
ValueRefs, and payload field names. Only a host can register these; model input
cannot contain such records. HostValue binds a public selection ID to a ValueRef
for a payload the host permits this run to use. Exact field collections and all
identifiers are bounded; reject duplicate selection/value IDs, overlapping control
and payload fields, inconsistent kind/target/tool metadata. There are no Python
callables in a proposal or validated plan.

validate_plan(proposal, *, selections, values, store, run_id) -> ValidatedPlan:
resolve only IDs in supplied immutable host tables; no model literal becomes a
control. Resolve controls and selected host payload refs in run_id to reject
foreign/missing refs; every control label must already be trusted. Retain the
original host ValueRef for controls. Do not relabel proposal-derived content.
Bind each validated node to its HostSelection and resolved data source descriptors
(ValueRef or validated node ID). Preserve explicit node dependency edges for
runtime data/control ancestry. Enforce exact input field sets for each selection,
unknown node refs, duplicate node/input IDs, kind mismatch and self edges fail.

Maximum 32 nodes, dependency depth 16 (root depth 1). Accept only topological order
with upstream references; cycles/forward refs reject instead of being silently
reordered. No data-driven branches/replanning, no automatic new selections. Plan
must be nonempty. ValidatedPlan includes canonical proposal digest for audit
without making that digest control authority. Make controls, arguments and output
records deeply immutable, and document the concrete signatures in your report.

build_planner_payload(intent: str, *, selections) -> bounded JSON-compatible dict:
only authenticated host intent and reviewed static selection metadata (selection
ID, kind, target/tool/operation/schema digest, field names) appear. Never resolve
or include ValueRef IDs, stored data, labels, source IDs, payload values, raw tool
errors or prior model content. This function must have no store/state/history
parameter. Bound intent to 16 KiB. Host is responsible for separating quoted
attachments from trusted intent; no heuristic injection classifier here. A real
planner provider or runtime is not part of this task.

## Tests

Test 32/33 nodes, depth16/17, unknown/duplicate/forward/cyclic refs, duplicate JSON
keys, oversized/deep/invalid proposal, model literal/label extra fields rejected,
forged or cross-run host refs, selection kind/operation mismatch, exact payload
fields, untrusted controls rejected, unchanged trusted host controls preserved,
model-derived ValueRef still untrusted even if typed, and stable proposal digest.
Capture built planner payload with secret/injection canaries in control values,
untrusted payloads and lineage; assert none of those or reference IDs appear while
reviewed schema metadata and trusted intent do. Show field names are schema
metadata, not parsed from tool descriptions. No model call, network or paid usage.

Use actual store APIs and immutable records; do not mock away validation. Run
focused tests, full suite and build. Report evidence, interfaces and limitations,
commit with Rishi identity and worker_done. No push/merge.

Placement: this machine (local), the user named it.
