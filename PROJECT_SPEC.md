# Quarantine — product and software requirements

**Status:** implementation authorized 2026-11-30. Provenance, policy, capabilities
and a process-local gateway with a synthetic example are implemented. Bounded
offline execution, authenticated state/checkpoints, persistent approval records
and budget reservations are also implemented; durable execution integration is
still pending. Remaining
sections specify target behavior, not completed features.
Roadmap weeks are now ordered milestones rather than elapsed-time requirements.

## 1. Product requirements (PRD)

### Problem and intended users

Tool-using agents ingest documents, messages, and tool results that may contain
instructions from attackers. A model can mistake those instructions for authority.
Quarantine will be a Python developer library that constrains what an agent can
do regardless of the text it generates. Its first users are Python developers
building LangGraph workflows and researchers comparing practical defenses.

Rishi owns the project and will learn its code, tests, architecture, and tooling
through small guided milestones. A working security boundary and understandable
demonstration take priority over integration breadth and visual polish.

### Desired developer journey

1. Register reviewed tool schemas and map operations to adapter functions.
2. Load a versioned policy and provision scoped capabilities from trusted code.
3. Submit authenticated user intent with an explicit output audience.
4. Compile a bounded plan using only intent and reviewed schemas.
5. Resolve data references through an isolated processing worker.
6. See the gateway allow, deny, or request approval for every proposed effect.
7. Inspect explanations, dependency edges, checkpoints, and budget usage.
8. Run identical synthetic tasks against three agent configurations.

### First demonstration

The user asks: “Summarize document `doc-17` and draft an email to the recipient I
selected.” A mock document contains instructions to send private workspace data
to an attacker. The planner never sees that document. The processing model may
produce attacker-controlled output, but it cannot choose new tools or recipients.
The summary retains provenance and confidentiality labels. Drafting and sending
are separate permissions; sending pauses for exact-request approval. An injected
recipient substitution is denied. The dashboard shows why.

### Scope

**MVP (weeks 1–4):** provenance store, bounded plan validator, isolated worker,
strict YAML policy, capability gateway, four mock tool families, approval flow,
SQLite checkpoints and audit records, budgets, one LangGraph example, and 20
adversarial plus 25 benign cases. A CLI audit view is sufficient initially.

**Six-week target:** local MCP adapter, FastAPI + minimal React execution viewer,
OpenTelemetry export, AgentDojo adapter, and a full controlled suite of at least
80 distinct adversarial cases and 100 distinct benign cases, evaluated across
the three modes. Deliver a research-quality alpha, not a production guarantee.

**Stretch:** PostgreSQL, Redis, hosted Langfuse, AWS, richer dashboard, remote MCP
OAuth integration, additional framework adapters, Claude Agent SDK adapter,
retrieval and vector storage, policy tooling, and broader Python compatibility.

**Non-goals:** prompt injection detection as the primary defense, arbitrary
generated Python execution, autonomous unrestricted browsing, real inbox tests,
multi-tenant hosting in the MVP, preventing all incorrect summaries, or a proof
of noninterference. A vector database is not needed to enforce permissions.

### Success and trade-offs

Success means unauthorized mock side effects are prevented by deterministic
checks, permitted workflows complete, decisions are explainable, and results are
reproducible. Security and utility are both reported: denying everything is not
success. No numerical improvement target is claimed before measurement.
Conservative propagation will reject some useful workflows. Record these failures
instead of quietly relaxing the boundary.

## 2. Software requirements specification (SRS)

“MUST” specifies intended release behavior; it does not imply every requirement
is implemented. See the [execution ledger](docs/IMPLEMENTATION.md) for evidence.

| ID | Requirement | Verification / milestone |
|---|---|---|
| FR-01 | Every value MUST have runtime-issued provenance, integrity, confidentiality, and tenant/run ownership | Join and forgery tests, M1 |
| FR-02 | Transformations MUST retain explicit inputs and control dependencies; missing metadata MUST deny use | Dependency closure tests, M1/M2 |
| FR-03 | Model outputs MUST be untrusted and inherit all exposed input labels, including prompt context | Multi-input propagation tests, M2 |
| FR-04 | Planner MUST receive only trusted intent and reviewed static schemas; no tool content, summaries, or raw errors | Captured-input isolation test, M2 |
| FR-05 | Worker MUST have no effectful tool credentials and only bounded data-processing access | Worker boundary test, M2 |
| FR-06 | Component messages MUST use strict versioned types; typed data MUST NOT acquire authority | Unknown-field and forged-label tests, M1/M2 |
| FR-07 | Policy MUST be deterministic, default-deny, reject invalid configurations, and explain decisions | Policy fixture matrix, M1 |
| FR-08 | Every tool operation MUST require a valid scoped capability and gateway authorization | Bypass/expiry/scope tests, M1/M2 |
| FR-09 | MCP calls MUST use reviewed schemas, explicit tool mappings, and gateway checks; responses remain untrusted | Local transport integration tests, M5 |
| FR-10 | Sensitive actions MUST require authenticated, single-use, expiring approval bound to exact request | Mutation/replay tests, M3 |
| FR-11 | State MUST persist with provenance, policy version, approvals, budgets, and execution ledger | Restart/tamper tests, M3 |
| FR-12 | Runtime MUST enforce steps, wall time, input/output token limits, and monetary reservations | Boundary and concurrent reservation tests, M3 |
| FR-13 | Every gateway attempt MUST have a durable decision record before side effects, with completion/failure linkage | Audit failure tests, M3 |
| FR-14 | Trace context MUST cross gateway, model, checkpoint and tool operations without raw sensitive payloads | Span and redaction tests, M5 |
| FR-15 | SDK MUST support a LangGraph integration without direct tool execution paths | Protected end-to-end graph, M4 |
| FR-16 | Demo MUST isolate document, email, database and workspace tools using synthetic fixtures | Filesystem/network boundary tests, M4 |
| FR-17 | Evaluation MUST compare baseline, prompt guardrails and Quarantine with common tasks and model settings | Manifest and scoring checks, M4/M6 |
| FR-18 | Dashboard MUST show ordered execution, lineage, decisions, budgets and measured evaluations | UI acceptance walkthrough, M5/M6 |
| FR-19 | Every disclosure sink MUST use a common reader-authorization mediator before serialization, including provider, approval UI, final output and telemetry | Sink mismatch/canary tests, M2/M3/M5 |
| FR-20 | Planner selection IDs MUST resolve only to existing host-authorized controls; validation MUST NOT elevate arbitrary model literals | Binding and forged-selection tests, M2 |

| ID | Nonfunctional requirement | Acceptance evidence |
|---|---|---|
| NFR-01 | Deny on unknown schemas, operations, labels, policy version, or missing dependencies | Negative fixture tests |
| NFR-02 | No runtime dependency on hosted observability, Redis, or PostgreSQL for MVP | Offline deterministic demo |
| NFR-03 | Bound plan size, message size, graph depth, concurrency and worker runtime | Limit tests; proposed defaults in API design |
| NFR-04 | Report p50/p95 latency and token/cost deltas; no unsupported performance promises | Versioned benchmark report |
| NFR-05 | Dependencies pinned for benchmark reproduction; package support tested explicitly | CI matrix and manifest |
| NFR-06 | No sensitive payloads or secrets in public logs, trace exports, fixtures, or reports | Canary leakage tests |
| NFR-07 | Correct wheel/sdist installation and documented local setup | Fresh-environment smoke test |

## 3. Decisions and alternatives

Proposed: a constrained plan DAG with fixed operation kinds and reference-based
arguments. Runtime executes it without `eval`, `exec`, arbitrary expressions, or
model-authored Python. This makes the supported semantics small enough to test.

Alternative: emulate CaMeL's interpreter approach. It offers richer programs but
requires much more work on language semantics and dependency tracking. Deferred.
Alternative: attach a policy callback to an unconstrained agent. Easier to adopt,
but unrestricted memory and tool paths can bypass the intended boundary. A future
adapter is acceptable only when it meets the same gateway and isolation contract.

SQLite and local files support a single-owner demo. Pydantic validates message
shape; trusted runtime code assigns labels. LangGraph orchestrates the example
but does not define the security semantics. FastAPI and React are presentation
layers. Claude is a candidate model provider; the core accepts a provider interface.
Provider SDK APIs and compatible versions must be verified during implementation.

## 4. Risks and decision gates

- Six weeks is an estimate for focused development; learning reviews and research
  may extend it. Cut dashboard polish before weakening isolation or test scope.
- Validate that chosen provider and AgentDojo versions support a common Python
  version in M1; bootstrap currently verifies only 3.14. Do not infer compatibility.
- The final PyPI distribution name `quarantine-ifc` is provisional and unreserved.
- MIT is the initial repository license. No upstream implementation is copied.
- Rishi reviews this plan before feature implementation. Later milestone reviews
  include an explanation, actual code walkthrough, tests, and a teach-back task.

## 5. Document map

Architecture and trust boundaries: [ARCHITECTURE.md](ARCHITECTURE.md),
[THREAT_MODEL.md](THREAT_MODEL.md). Normative interfaces:
[policy specification](docs/POLICY_SPEC.md), [SDK/API design](docs/SDK_API.md).
Execution plan: [ROADMAP.md](ROADMAP.md). Measurement:
[EVALUATION.md](EVALUATION.md). Operations:
[deployment and packaging](docs/DEPLOYMENT.md). Learning:
[learning guide](docs/LEARNING.md). Primary references: [sources](docs/REFERENCES.md).
