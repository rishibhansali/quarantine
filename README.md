<div align="center">

# Quarantine

### Security boundaries for tool-using AI agents

Information-flow control · Scoped capabilities · Deterministic authorization

[![CI](https://github.com/rishibhansali/quarantine/actions/workflows/ci.yml/badge.svg)](https://github.com/rishibhansali/quarantine/actions/workflows/ci.yml)
[![Status: planning](https://img.shields.io/badge/status-planning-blue)](PROJECT_SPEC.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Project specification](PROJECT_SPEC.md) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md) · [Learning guide](docs/LEARNING.md)

</div>

> **Planning-stage project.** Repository setup and an installable empty package
> scaffold exist. The security runtime, integrations, dashboard and benchmarks
> are not implemented. Do not use this scaffold to protect an application.

## Why Quarantine?

Agents read information they should not obey: web pages, emails, documents and
external tool results. A malicious instruction in that data can influence the
next action. Quarantine aims to enforce explicit permissions outside the model,
so generated text cannot grant itself authority.

The project is a planned Python developer library inspired by
[Google DeepMind and collaborators' CaMeL research](https://arxiv.org/abs/2503.18813).
It will combine provenance tracking with a single enforced tool gateway. It is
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

## Start here

This setup verifies packaging only. It does not start an agent or require API keys.
Use Python 3.14 for the current scaffold; final SDK compatibility is an M1 decision.

```sh
git clone https://github.com/rishibhansali/quarantine.git
cd quarantine
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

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

Weeks begin after plan review. Python, Pydantic and SQLite form the proposed
initial core; LangGraph, FastAPI, MCP, React and OpenTelemetry arrive as needed.
PostgreSQL, Redis, Langfuse, AWS, vector retrieval and Claude Agent SDK integration
are deferred until there is a demonstrated need and a tested security boundary.

## Evidence, not promises

| Evidence | Current status |
|---|---|
| Local package smoke test | 1 passed during bootstrap |
| Source archive and wheel | Built and clean wheel import verified |
| Security evaluation / performance | **Not run — no security or performance metrics available** |
| Full-project controlled-suite goal | ≥80 distinct adversarial + ≥100 benign cases, not current coverage |
| Comparison modes | Baseline, prompt guardrails and Quarantine — planned |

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
