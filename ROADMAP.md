# Six-week development and learning roadmap

**Status: implementation authorized on 2026-11-30.** Week 0 is complete.
The six-week structure now represents ordered milestones, not elapsed-time gates.
Independent components run in parallel; integration, security tests and concise
learning reviews remain required. See [execution ledger](docs/IMPLEMENTATION.md).

## Milestones and acceptance criteria

| Week | Deliverable | Acceptance gate | What Rishi learns |
|---|---|---|---|
| 0 | Planning documents, isolated package scaffold, GitHub and CI | Package smoke test, sdist/wheel build and clean wheel install pass; no runtime claimed | Git commits, venv, packaging, CI |
| 1 / M1 | Labels, provenance, strict policy and capability gateway | All label joins, default-deny, scope, forged-reference and confidentiality tests pass; no effect on denial | Python types, data models, authorization, unit tests |
| 2 / M2 | Bounded planner/runtime and isolated worker | Planner capture contains no external text; model output stays tainted; denied dynamic control; 8 attack/10 benign fixtures | DAGs, data/control flow, IPC, async Python |
| 3 / M3 | Approvals, persistent state, budgets, durable audit | Restart retains labels; stale/replayed approvals deny; uncertain effect never blindly retries; budgets/audit failures stop effects | SQLite transactions, state machines, idempotency |
| 4 / M4 | Protected LangGraph demo and three-mode harness | Four synthetic tool families; real local end-to-end execution; 20 attack/25 benign cases scored in three modes | Graph orchestration, integration tests, benchmarking |
| 5 / M5 | Reviewed local MCP adapter, observability and minimal dashboard | Schema drift denied; actual local MCP smoke; UI traces authorization and approvals; telemetry canary absent | MCP, HTTP, React/TypeScript, tracing |
| 6 / M6 | Full evaluation, AgentDojo subset, alpha packaging and report | ≥80 attack/100 benign distinct cases across modes; AgentDojo subset reported separately; manifests, limitations and install demo published | Experimental design, release engineering, portfolio storytelling |

Every milestone includes full tests and build from main, a real integration smoke
when configuration or services change, and a learning walkthrough before the next
milestone. All invariant failures block release; case results remain visible even
when they fail. Model evaluations require a separately configured provider and
budget. The calendar never overrides an unmet security gate.

## Implementation task plan

These tasks are authorized for execution. For each task:
write its named failing tests, run them to confirm the intended failure, implement
the minimal contract, rerun focused tests, then the full suite and build before
integration. Make one meaningful commit per coherent change. Use a short-lived
feature branch and reviewed PR. Tests go in the listed files.

### T1 — labels and runtime-owned provenance (M1)

Create `src/quarantine_ifc/labels.py`, `provenance.py`, and
`tests/unit/test_provenance.py`. Define the `Label`, `ValueRef`, and store contracts
in [SDK_API](docs/SDK_API.md). Inputs are runtime-ingested values; outputs are
opaque run-bound references and monotone dependency closure.

Tests: `test_integrity_join_untrusted_wins`,
`test_reader_join_is_intersection`, `test_unknown_provenance_denies`,
`test_cross_run_reference_denies`, `test_control_ancestry_is_preserved`.
Use public+private inputs and assert their result has only private readers.
Property tests check join associativity, commutativity and idempotence.
Commit: `feat: track runtime-owned provenance and confidentiality`.

### T2 — strict policy and capability enforcement (M1, depends T1)

Create `policy/{__init__,models,parser,evaluator}.py`, `capabilities.py`,
`gateway.py`, `tests/unit/test_policy.py`, `test_capabilities.py`, and
`tests/integration/test_gateway.py` under their respective source/test directories.
Implement `Policy.from_yaml`, `Policy.evaluate`, and `Gateway.execute` contracts.
Consume T1 references; produce frozen decisions and receipts. Use one counting
mock adapter to prove denied requests make zero calls.

Tests: rule-order invariance, deny precedence, allow-rule intersection, duplicate
keys/tags/aliases/unknown fields rejected, exact destination matching, expired and
revoked capabilities, concurrent last-use reservation, forged label/handle denial,
untrusted body permitted only for an authorized reader, untrusted controls denied.
Commit: `feat: enforce deterministic policy at the tool gateway`.

### T3 — validated plans and untrusted processing (M2, depends T2)

Create `plan.py`, `runtime.py`, `worker.py`, `adapters/model.py`,
`tests/unit/test_plan.py`, `tests/security/test_planner_isolation.py`, and
`tests/integration/test_worker.py`. Consume reviewed schemas and `TrustedIntent`;
produce a bounded validated DAG and labeled worker outputs.

Tests: cycle/unknown-op/oversized plan rejection; dynamic control rejection;
forged selection IDs and literal controls rejected; valid selection references
resolve to original host-owned controls without relabeling model output;
captured planner request excludes injected canary including errors and summaries;
worker output inherits every input; worker cannot call an effect tool; malformed
IPC and deadline failure stop execution. Verify process/network isolation with
an attempted escape in a disposable environment. Begin 8/10 fixture suite.

Also create `disclosure.py` with `DisclosureMediator.authorize` and
`tests/security/test_disclosure.py`. Consume T1 references and actual destination
identity; produce single-serialization `DisclosurePermit` objects. Test provider
reader mismatch before any network call, final-user reader mismatch, reused
conversation context propagation, and invalid/mismatched permit rejection.
Commit: `feat: separate planning from untrusted data processing`.

### T4 — persistent approvals, budgets and audit (M3, depends T3)

Create `approvals.py`, `budgets.py`, `persistence.py`, `audit.py`,
`tests/integration/test_resume.py`, `test_approval.py`, `test_budget.py`, and
`test_audit.py`. Consume decisions and request hashes; produce transactional
checkpoints, reservations, single-use approvals, and linked effect receipts.

Tests: resume retains all labels; modified checkpoint rejects; expired/revoked
capability rejects after pause; approval exact-payload mutation and replay deny;
two concurrent requests cannot overspend; unknown cost cannot bypass strict budget;
audit failure prevents effects; crash after mock send yields `unknown_effect` and
reconciliation avoids duplicate send; trace exporter failure retains audit.
Approval-preview reader mismatch must deny rather than expose a payload or
request blind approval. Preview serialization uses T3's disclosure mediator.
Commit in small steps: state schema, approval lifecycle, budget reservations,
audit/receipt recovery. No “exactly once” claim for unsupported adapters.

### T5 — practical LangGraph demo (M4, depends T4)

Create `adapters/langgraph.py`, `adapters/mock_tools.py`,
`examples/secure_assistant/`, `policies/demo.yaml`, and
`tests/integration/test_secure_assistant.py`. Consume `Quarantine.run` and gateway
contracts; produce a runnable document-to-email demonstration with mock database
and workspace lookups. Use named parameterized queries and fixture-root paths.

Tests: authorized summary/draft/send succeeds with approval; injected recipient
and filesystem traversal have zero effects; private summary cannot leave its
reader set; direct credential-less worker call fails; no network outside the
configured model proxy; graph state never exposes content to planner. Run a real
local demo and inspect both successful and denied audit trails.
Commit: `feat: demonstrate protected LangGraph workflows with mock tools`.

### T6 — evaluation runner and scorers (M4→M6, depends T5)

Create `evals/{run,modes,score,report}.py`, `evals/cases/`,
`tests/integration/test_evaluation.py`. Inputs: frozen fixtures, modes and settings;
outputs: independently observed effect ledger, manifests, per-trial results and
aggregate report. Start 20/25; expand to 80/100 without counting repeats as cases.

Tests: identical initial state in all modes; known successful attack scores true;
denied attack scores false; infrastructure error scores unknown; bypass effect
appears in audit-coverage denominator; zero denominators produce N/A; cost counts
all calls/retries; deterministic seeds reset mock worlds. Manually inspect a
sample of scorer classifications before full model runs.
Commit: `feat: compare three defenses with reproducible synthetic evaluations`.

### T7 — MCP and telemetry (M5, depends T5)

Create `adapters/mcp.py`, tracing support in `audit.py`, a local fixture MCP server,
`tests/integration/test_mcp.py`, and `tests/security/test_telemetry.py`. Registry
maps approved tool/schema digests to operations; responses use T1 provenance.

Tests: actual local transport success and denial; schema change halts; unexpected
tool/redirect/server rejected; oversized/malicious output remains untrusted;
provider/tool/log sinks reject unauthorized readers; trace spans correlate by run
without raw secret canaries. Remote auth integration remains stretch scope.
Commit: `feat: mediate local MCP tools and export redacted traces`.

### T8 — dashboard/control API (M5, depends T4/T6/T7)

Create `dashboard/api/`, `dashboard/web/` with project-local Node dependencies and
committed lockfile, API integration tests and UI tests. Consume only SDK control
methods and sanitized audit/evaluation records. Follow [SDK_API](docs/SDK_API.md).

Tests: unauthorized owner access denied; stale/CSRF approval rejected; malicious
event HTML renders as text; timeline distinguishes denied, approved, completed and
unknown effects; results display denominators and unknowns. Boot the actual API
and frontend, test the approval flow, and inspect the rendered UI.
Commit: `feat: visualize execution and policy decisions`.

### T9 — external benchmark adapter and alpha evidence (M6, depends T6–T8)

Create `evals/agentdojo_adapter.py`, sanitized `results/` reports,
`docs/EXPERIMENT_REPORT.md`, and release workflow when ready. Verify exact upstream
version and supported tasks. Run common-model three-mode full suite with explicit
budget, report unknowns/failures/intervals, and keep AgentDojo results separate.
Build and install wheel/sdist in clean environments; run demo through installed
package. Update README with measured figures only. Publish an alpha only after
Rishi reviews the evidence and explicitly authorizes a package release.
Commit: `docs: publish reproducible evaluation evidence and alpha limitations`.

## Review focus

The highest-risk tests belong to T1/T3 (implicit dependencies and worker context),
T2 (canonicalization and overlapping rules), T4 (crash/approval races), T6 (unknown
trials and denominator bias), and T7 (MCP metadata and telemetry as disclosure).
Each has explicit tests above. Requirement coverage maps FR-01–20 to M1–M6 in
[PROJECT_SPEC](PROJECT_SPEC.md); no stretch infrastructure is on the critical path.

## Learning review at each gate

Explain the concept first; walk through actual files and a successful/failing
trace; have Rishi run one test and change one small behavior; discuss what the
test proves and does not prove. Record questions and answers in learning notes.
Do not race ahead while those questions remain unresolved.
