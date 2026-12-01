# System architecture and information flow

Target architecture. Labels, provenance, pure policy evaluation, capabilities and
the process-local tool gateway are implemented. Bounded plan validation, disclosure
serialization, single-attempt runtime and an offline Docker worker are also
implemented. Authenticated SQLite records and provenance checkpoints now support
state-only restart. Persistent approval lifecycle and budget reservations now
share caller-owned transactions; gateway integration remains pending. The
planner/model provider, durable effect ledger and UI remain unimplemented. See the
[core walkthrough](docs/CORE_WALKTHROUGH.md) for current execution and limits.
Inspired by [CaMeL](https://arxiv.org/abs/2503.18813), but not a reproduction or
an inheritance of its security claims.

## Components and trust boundaries

```mermaid
flowchart TB
  U[Authenticated user intent] --> P[Privileged planner model]
  S[Reviewed static tool schemas] --> P
  P --> V[Strict plan validator]
  V --> R[Bounded deterministic runtime]
  R --> G[Tool gateway]
  C[Trusted capability issuer] --> G
  Y[Versioned policy] --> G
  H[Authenticated approval UI] --> G
  G --> T[Isolated mock tools / reviewed MCP adapter]
  T --> D[Runtime provenance store]
  D --> W[Untrusted-data worker model]
  W --> D
  D --> G
  R --> K[Checkpoints and execution ledger]
  G --> A[Durable audit log]
  A --> O[Redacted traces and dashboard]
```

There is deliberately no data-store/worker/tool-result edge to the planner.
Planner model output is itself untrusted: only a validated bounded DAG becomes
an executable plan. Its authority is capped by user-selected intent, policy, and
capabilities. External tool descriptions are not automatically trusted schemas.

**Trusted computing base:** policy parser/evaluator, plan validator, provenance
store, gateway, capability issuer, approval authenticator, persistence integrity,
budget ledger, adapter canonicalization, and host/process controls. Models,
external documents, and tool payloads are outside this base.

## Information-flow semantics

Each stored value contains `value_id`, `run_id`, `integrity`, `readers`,
`source_ids`, `data_dependencies`, and `control_dependencies`.

- Integrity is `trusted` or `untrusted`; joins choose untrusted if any input is
  untrusted. All model outputs are untrusted even with exclusively trusted inputs.
- Confidentiality is a set of allowed reader principals; joining values takes
  the intersection. Empty means no external release; the explicit public label
  is the universal reader set. Integrity and confidentiality are independent.
- Provenance/dependency sets grow monotonically. Unknown lineage is not public
  or trusted: it is an error that prevents execution.
- Worker output inherits every value and instruction exposed in that worker
  invocation. No model may self-report a smaller dependency set.
- The runtime issues opaque references and binds them to a run. Labels supplied
  by models, clients, or tool payloads are rejected rather than accepted.
- A tool result is conservatively untrusted with all call argument/control labels
  joined with the adapter's reviewed source confidentiality policy. Selection by
  an untrusted query also taints the result.
- Initial user intent is a trusted control input only when authenticated; quoted
  attachments remain separately labeled untrusted. Trusted intent is not blanket
  authorization to every resource or recipient.

## Restrict control flow before adding expressiveness

MVP plans use `read`, `process`, `transform`, and `request_effect` nodes in a
topologically validated DAG. Tool identity, operation, destination and resource
scope come from trusted selections or exact policy-approved constants. Untrusted
values may populate permitted payload fields such as an email body, never select
the recipient, operation, path, SQL statement, or new plan node.

Only reviewed pure transforms are registered. No dynamic imports, arbitrary
code, data-driven loops, conditions, or replanning based on tool text in the MVP.
Control dependency edges still record the static plan ancestry. Future branching
must label everything influenced by a predicate and pass adversarial tests before
being enabled. “Control flow unsupported” is an explicit rejection, not silent
loss of lineage.

### Binding a proposal without trusting model-generated controls

Before planning, the authenticated host creates a selection table containing the
allowed operation IDs, resource IDs, destinations and their control references.
The planner can propose only references to entries in this table. The validator
resolves those references and checks the proposed operation against the selected
intent and capability; it never relabels a model-produced literal as trusted.
An unknown selection ID or a literal recipient/path/tool name is rejected.

The validated runtime node uses the original host-owned control references. Keep
the model proposal and its lineage separately as audit evidence, not as a source
of control authority. Static execution dependencies are tracked; this binding
does not waive tracking of payload or predicate influence. Dynamic predicates
remain forbidden. A trusted host may register exact policy-approved constants
in the selection table before planning, but the model cannot add them.

### Disclosure mediation beyond effectful tools

A trusted `DisclosureMediator` checks reader sets against the actual destination
principal before serializing any value for a model provider, final user response,
approval preview, or telemetry exporter. The tool gateway uses the same mediator
for outbound tool arguments. A provider invocation checks the entire assembled
prompt context, including reused conversation state, and reserves model budget
before sending it. The processing worker receives content only after this check.

Sanitization is a reviewed projection of allowed audit metadata, not a generic
declassification function. If content cannot be shown to the approval actor, deny
the operation rather than solicit blind approval. User output is authorized for
the authenticated reader just like any other sink. No model adapter or exporter
has a parallel unchecked serialization path.

## One request from intent to effect

```mermaid
sequenceDiagram
  participant User
  participant Planner
  participant Runtime
  participant Worker
  participant Gateway
  participant Tool
  User->>Planner: Trusted intent + selected recipient
  Planner->>Runtime: Untrusted typed plan proposal
  Runtime->>Runtime: Validate DAG and bind fixed controls
  Runtime->>Gateway: Request approved document read
  Gateway->>Tool: Authorized read
  Tool-->>Runtime: Untrusted labeled result
  Runtime->>Worker: Bounded content, no effect credentials
  Worker-->>Runtime: Typed untrusted summary
  Runtime->>Gateway: Send request with opaque body reference
  Gateway->>Gateway: Resolve labels, scope, audience, budget, policy
  Gateway-->>User: Exact canonical request for approval
  User->>Gateway: Authenticated one-shot approval
  Gateway->>Gateway: Revalidate, reserve, persist decision
  Gateway->>Tool: Idempotent authorized mock send
  Tool-->>Gateway: Receipt
```

An approval is not declassification. If a recipient is outside the body's reader
set, the request is denied before approval. There is no generic “trust this output”
button. Future declassification would be a separately specified trusted workflow.

## Isolation, effects, and recovery

Worker is a separate process with a bounded typed IPC protocol, no registered
tools, no effectful credentials, and controlled filesystem/network access. A
provider credential may be supplied only through the trusted model proxy. Process
separation alone is not an OS sandbox: Docker/network controls and malicious
worker tests must substantiate the demonstration's isolation claim.

Only the gateway/adapter holds tool credentials. The supported LangGraph adapter
routes every effect through this boundary; arbitrary application Python with
direct tool credentials is outside the guarantee. Provider-side automatic tool
execution must be disabled. Agent SDK integration is deferred until mediation
can be established for every supported effect.

The gateway canonicalizes and freezes arguments, checks current capability,
policy, labels, audience, approval and budget, then persists a decision and
reservation before execution. SQLite transactions protect single-host state.
Use a durable idempotency key for each operation. A crash after effect but before
receipt becomes `unknown_effect`; reconcile with the adapter or require human
intervention, never blindly retry. Do not claim distributed exactly-once behavior.
Resumption revalidates policy version and capability expiry; it cannot erase
provenance, repeat approvals, or refund costs known to have been incurred.

## Persistence and observability

SQLite stores runs, immutable value records, dependency edges, checkpoints,
capabilities, pending approvals, reservations, decisions, and tool receipts.
Restrict file permissions; do not load user-supplied pickle checkpoints. Check
schema/version and record integrity on resume. A keyed integrity check can detect
offline edits while the key is protected; it cannot defeat a compromised host.

Audit records contain IDs, reason codes, policy/capability versions, label
summaries and hashes, not raw secrets. OpenTelemetry spans link runtime/model/tool
events using trace and run IDs. Public export redacts even sensitive resource
identifiers. External telemetry is opt-in; local audit persistence is required.
Audit write failure prevents new effects; telemetry exporter failure does not.

## Repository structure

Existing: root planning documents, `docs/`, `src/quarantine_ifc/__init__.py`,
`tests/test_scaffold.py`, `pyproject.toml`, pinned development requirements, CI.

Planned (created only when its milestone starts):

```text
src/quarantine_ifc/
  labels.py               # Integrity, readers, lineage contracts
  provenance.py           # Runtime-owned values and dependency closure
  policy/                 # Strict parser, evaluator, canonicalization
  capabilities.py         # Issuance, scope, expiry and revocation
  gateway.py              # Sole tool authorization boundary
  plan.py                 # Bounded DAG and validator
  runtime.py              # Node execution and lifecycle
  worker.py               # Typed isolated processing protocol
  approvals.py            # Exact-request approval lifecycle
  budgets.py              # Reservations and metering
  persistence.py          # SQLite store and migrations
  audit.py                # Durable decisions and trace linkage
  adapters/               # LangGraph, mock tools, MCP, model provider
examples/secure_assistant/ # Synthetic documents/email/database/workspace
policies/                 # Versioned examples and policy fixtures
evals/                    # Cases, three modes, scorers, manifests
dashboard/                # FastAPI service + React/TypeScript viewer
tests/{unit,integration,security}/
results/                  # Sanitized manifests and measured summaries
docs/decisions/           # Short architecture decisions
```
