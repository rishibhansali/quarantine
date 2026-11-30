# Execute bounded plans through disclosure and gateway boundaries

Read docs/tasks/WORKER_RULES.md, ARCHITECTURE.md and plan/disclosure/gateway reports.
You are in an isolated git worktree. Your current working directory IS the project
root. Never cd to, read as authoritative, or edit files under the main checkout.
Own ONLY src/quarantine_ifc/runtime.py, tests/integration/test_runtime.py,
tests/security/test_runtime_flow.py, examples/bounded_runtime.py and
docs/tasks/runtime-report.md. All other files do-not-touch. No subagents/push/merge.
Dependency directories are not present — recreate locally; never install globally
or system-wide. Commands:
```
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

## Contract

Implement Runtime with host-provided ProvenanceStore, DisclosureMediator, Gateway,
immutable tuple of ProcessorBinding(target,destination,process async callable),
and finite positive per-process timeout_seconds (default10). process accepts
bytes and returns JsonValue. No dependency on worker.py: coordinator connects
DockerWorker.process later. Callable registrations are trusted host code, never
wire data. Reject duplicate/invalid registrations. RuntimeError subtype must be
sanitized (avoid shadowing builtin if useful: RuntimeExecutionError).

async run(proposal, *, selections, values, run_id, credentials: tuple[NodeCredential,...])
-> RunReceipt. NodeCredential(node_id, context: gateway.ExecutionContext) is
strict immutable host data, handle hidden from repr. Validate proposal via existing
validate_plan; no model-provided ValidatedPlan shortcut. Preflight all targets,
fields, host references, credential exact tool-node mapping and run bindings
before any call. Only supported transform target is 'collect', a fixed pure
transform returning a list of payload values in declared payload field order.
All process/transform nodes need at least one input or host control so provenance
cannot be invented. No dynamic code/imports/conditions/replanning/provider calls.
No planner invocation in runtime; it cannot receive feedback.

Run nodes once in topological order. Resolve payload source refs using host table
or prior successful output, carry original selected control refs, and reject
missing/cross-run refs. For read/request_effect nodes build GatewayRequest with
exact controls+payload fields and only their matching host credential. Every
tool call goes through Gateway. Do not infer read-only authority from node kind:
policy/capability enforce operation; do not bypass them for reads.

Before process invocation gather ALL exposed controls and payload refs in stable
order, authorize and serialize using DisclosureMediator for registered destination
and run. Zero callback invocations when denied. Never give callable a store,
refs, credentials, labels or raw errors. Apply bounded timeout and propagate
external cancellation. Validate returned JSON using store bounds and derive with
ProducerIdentity.MODEL (always untrusted), inputs ALL exposed payload refs,
controls ALL exposed host controls plus direct dependency output refs. Thus all
transitive data/control lineage and reader intersections survive. Returned data
cannot declare its own label/dependencies or mint refs.

For collect use ProducerIdentity.TRANSFORM and same conservative ancestry. For
tool output preserve gateway output as an input and explicitly record original
controls plus direct dependency outputs as control ancestry in a derived result.
Never taint/relabel host-selected recipient controls merely because an unrelated
payload is untrusted. Dependency values do taint outputs. Empty reader
intersection must remain empty, including later disclosures/tool sends.

RunReceipt and per-node receipts are immutable, contain only IDs/status/reason
codes/output ValueRefs, no raw values/credentials/errors. Stop immediately on
gateway deny/require_approval/unknown_effect or worker failure; no downstream
effects. Successful prefix may already have effects; do not roll back or retry.
Track attempted run IDs on this Runtime instance and reject replay/concurrent
same-run invocation before effects (including after failure/cancellation); bounded
host-configurable max_runs default128, no eviction that silently permits replay.
Use lock only as required for atomic admission; do not deadlock cancellation.
Document this is local single-attempt execution, not durable exactly-once/resume.
No raw plaintext final output API: caller must use DisclosureMediator separately.

## Steps and acceptance

1. Add failing behavioral tests for real store/gateway/capabilities + mock tool
   effect ledgers; record initial failures. Processor test doubles alone are okay.
2. Implement strict bindings/preflight, sequential runtime, conservative provenance,
   single-attempt admission and sanitized receipts/errors.
3. Test allowed read -> process -> effect, injected recipient selection rejected,
   model-produced data stays untrusted, confidential input yields zero processor
   calls for wrong reader, all controls disclosed only to authorized processor,
   multi-input reader intersection, transitive data AND control ancestry, denial
   halts subsequent tools, malformed/oversized output, timeout/cancellation, no
   repeated effects under concurrent same-run or replay, max_runs admission cap,
   unknown target/credential failures occur before effects, immutable metadata.
4. Add deterministic offline example with authorized effect and denied disclosure
   ledger evidence. Clearly label in-process processor as a test double; no claim
   of OS isolation until coordinator wires real transport.
5. Run focused and full tests/build/example, commit with Rishi identity/no AI
   trailers, write report with API, real results, failure cases and limitations.

Do not implement approvals, durable state, token/cost budgets, gateway changes or
new dependencies. Report interface gaps instead of changing other owners' files.
Placement: this machine (local), the user named it.
