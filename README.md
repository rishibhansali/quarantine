<div align="center">

# Quarantine

### Security boundaries for tool-using AI agents

Information-flow control · Scoped capabilities · Deterministic authorization

[![CI](https://github.com/rishibhansali/quarantine/actions/workflows/ci.yml/badge.svg)](https://github.com/rishibhansali/quarantine/actions/workflows/ci.yml)
[![Status: experimental core](https://img.shields.io/badge/status-experimental_core-blue)](PROJECT_SPEC.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Project specification](PROJECT_SPEC.md) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md) · [Learning guide](docs/LEARNING.md)

</div>

> **Experimental security core.** Provenance, strict policy evaluation, scoped
> capabilities, a process-local tool gateway, bounded plan validation and
> reader-authorized disclosure serialization are implemented. A bounded runtime
> connects these boundaries to an offline Docker processor with real isolation
> probes. Authenticated SQLite records and provenance checkpoints support
> state-only restart. Persistent exact-request approvals and budget reservations
> share atomic transactions; their gateway integration remains pending.
> Live model integration, durable effect recovery, framework
> integrations, dashboard and benchmarks remain
> planned. This is not a production security product.

See the [runtime walkthrough](docs/RUNTIME_WALKTHROUGH.md) for setup, actual
container execution, a disclosure denial, and the limits of this demonstration.
The [state walkthrough](docs/STATE_WALKTHROUGH.md) covers restart, transactions,
key handling and tamper rejection.
The [authorization walkthrough](docs/AUTHORIZATION_WALKTHROUGH.md) explains
approval previews, budget holds, shared rollback and the execution work still needed.

## Why Quarantine?

Agents read information they should not obey: web pages, emails, documents and
external tool results. A malicious instruction in that data can influence the
next action. Quarantine aims to enforce explicit permissions outside the model,
so generated text cannot grant itself authority.

The project is a Python developer library under development, inspired by
[Google DeepMind and collaborators' CaMeL research](https://arxiv.org/abs/2503.18813).
Its core combines provenance tracking with an enforced tool gateway. It is
not a reproduction of CaMeL, and no published CaMeL result is a Quarantine result.

## The proposed boundary

```mermaid
flowchart LR
  U[Trusted user intent] --> P[Planner]
  P --> V[Validated bounded plan]
  V --> G[Policy + capability gateway]
  G --> T[Isolated tools]
  T --> D[Untrusted labeled data]
  D --> W[Isolated processing model]
  W --> D
  D --> G
  H[Exact-action human approval] --> G
  G --> A[Audit trail]
```

The planner never receives untrusted content. Processing outputs remain untrusted
even when they are valid typed JSON. Every tool operation must satisfy policy,
capability scope, confidentiality constraints and any required human approval.

For example, an injected document may tell an agent to email private data to an
attacker. The proposed runtime fixes the recipient from trusted intent, carries
the document's labels into its summary, and rejects unauthorized data flows at
the tool boundary. The first demo will make that decision visible in an audit log.

## Planned capabilities

| Area | Intended behavior |
|---|---|
| Information flow | Runtime-owned provenance; conservative data/control dependencies; separate integrity and confidentiality |
| Authorization | Default-deny YAML policy; scoped expiring capabilities; per-tool/operation controls |
| Model isolation | Privileged planning separated from untrusted processing; strict typed communication |
| Human control | Exact-request approval with expiry and replay protection |
| Runtime | Checkpoints, durable audit, execution/token/cost limits and safe recovery |
| Integrations | Python SDK and LangGraph first; reviewed local MCP adapter next |
| Visibility | OpenTelemetry traces and a small execution/evaluation dashboard |
| Evidence | Synthetic three-mode evaluations and a separately reported AgentDojo subset |

## Run the core example

The example runs a real local in-memory adapter with synthetic values. It does
not call a model or email service and requires no API keys. Use Python 3.14;
broader SDK compatibility will be tested before adding framework integrations.

```sh
git clone https://github.com/rishibhansali/quarantine.git
cd quarantine
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
.venv/bin/python examples/core_boundary.py
```

The example asserts and prints:

```text
authorized-body completed AUTHORIZED
injected-recipient denied CAPABILITY_INVALID,CONSTRAINT_FAILED,CONTROL_UNTRUSTED
authorized effects: 1
injected-recipient effects: 0
```

Read the [core walkthrough](docs/CORE_WALKTHROUGH.md) to follow the code. The audit
sink and call cap in this example are in memory. Human-approval policies pause
with `require_approval`; there is no approval bypass or implemented resume flow.

See [AGENTS.md](AGENTS.md) for clean wheel-install verification and working rules.
The provisional package name `quarantine-ifc` has not been reserved or published
on PyPI. Install this checkout, not an unrelated similarly named package.

## The complete plan

| Document | What it explains |
|---|---|
| [PROJECT_SPEC.md](PROJECT_SPEC.md) | PRD, SRS, scope, requirement IDs and acceptance evidence |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, diagrams, propagation semantics, recovery and repository layout |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Adversary, trust boundaries, assumptions and remaining limitations |
| [Policy specification](docs/POLICY_SPEC.md) | YAML syntax, deterministic matching, capabilities and approvals |
| [SDK and API design](docs/SDK_API.md) | Typed interfaces, LangGraph contract and proposed HTTP endpoints |
| [ROADMAP.md](ROADMAP.md) | Six weeks, ordered implementation tasks and milestone acceptance criteria |
| [EVALUATION.md](EVALUATION.md) | Three comparison modes, case counts, metric formulas and reproducibility |
| [Deployment and packaging](docs/DEPLOYMENT.md) | Local-first setup, CI/CD, packaging and eventual release gates |
| [Learning guide](docs/LEARNING.md) | Concept lessons, code walkthroughs, exercises and primary documentation |
| [References](docs/REFERENCES.md) | Research and official implementation references |

## Six-week path

1. **Core boundary:** provenance, labels, policy and capabilities.
2. **Model separation:** bounded plans and isolated untrusted processing.
3. **Reliable execution:** approvals, persistence, budgets and audit records.
4. **Working MVP:** LangGraph demo and small three-mode evaluation suite.
5. **Integration and visibility:** local MCP, traces and a minimal dashboard.
6. **Evidence and alpha:** full controlled evaluation, AgentDojo subset and release preparation.

Implementation is authorized and proceeds by dependencies rather than calendar
weeks. Python and Pydantic support the current core; SQLite, LangGraph, FastAPI,
MCP, React and OpenTelemetry arrive in later milestones as needed.
PostgreSQL, Redis, Langfuse, AWS, vector retrieval and Claude Agent SDK integration
are deferred until there is a demonstrated need and a tested security boundary.

## Evidence, not promises

| Evidence | Current status |
|---|---|
| Component and integration tests | Run `python -m pytest` in the project venv; CI executes the full suite |
| Source archive and wheel | Build and isolated installed-package checks are part of CI |
| Offline synthetic example | One authorized effect; injected recipient has zero effects |
| Comparative security evaluation / performance | **Not run — no attack-success-rate or performance metrics available** |
| Full-project controlled-suite goal | ≥80 distinct adversarial + ≥100 benign cases, not current coverage |
| Comparison modes | Baseline, prompt guardrails and Quarantine — planned |

Unit and integration test counts are not adversarial benchmark case counts.
The final report will measure attack success, benign completion, false positives,
utility loss, policy coverage, latency, cost and audit coverage. Results will link
to experiment manifests, exact revisions and documented failures. Neither typed
outputs nor a successful demo establishes absolute security or a formal guarantee.

## Learning and ownership

Created and maintained by [Rishi Bhansali](https://github.com/rishibhansali).
Development will pair assistant-supported implementation with explanations of the
actual code, tests and decisions. Each milestone includes a learning review.
Repository commits use Rishi's identity without assistant co-author trailers.

Licensed under [MIT](LICENSE). This is an early research/developer project, not a
production security product. See the [threat model](THREAT_MODEL.md) before making
claims about what it protects.
