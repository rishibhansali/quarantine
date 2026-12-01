# Working on Quarantine

## Current authorization

Rishi authorized implementation on 2026-11-30, including parallel isolated agents,
local development, remote branches and pull requests. Follow milestone dependencies
as quickly as verified work allows; the original six weeks are not a waiting period.
The package is experimental and must not be described as a finished security product.

## Dev Environment

Verified local interpreter: Python 3.14.0. Core CI targets Python 3.14.
The project interpreter includes SQLite 3.50.4, verified with
`.venv/bin/python -c 'import sqlite3; print(sqlite3.sqlite_version)'`.
Use the standard-library sqlite3 module; no database server or new dependency
is required for the durable-state foundation.
The state-only restart smoke is `.venv-wheel/bin/python examples/durable_checkpoint.py`
after building/installing the wheel below. It creates disposable owner-private
files and synthetic keys automatically; no manual key or environment setup is
needed for the demo. Applications using SQLiteState must provide an existing
owner-only directory (0700), a database path, and a protected 32-byte state key
kept outside the database. CheckpointCodec needs a protected 32-byte key and
trusted expected run/checkpoint/sequence metadata. Retain keys for reopening;
never silently create new state or keys when reopening fails. Database files
are 0600 plaintext, not encrypted. No server is required.
The eventual SDK compatibility range must be tested against selected integrations
before being broadened. No Node environment exists because no dashboard exists yet.
The global bootstrap template was absent; this file records the actual environment.

Run from the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
python3 -m venv .venv-wheel
.venv-wheel/bin/python -m pip install -r requirements-dev.txt
.venv-wheel/bin/python -m pip install --force-reinstall --no-deps dist/*.whl
.venv-wheel/bin/python -m pip check
.venv-wheel/bin/python -c 'from quarantine_ifc.provenance import ProvenanceStore; from quarantine_ifc.policy import Policy; from quarantine_ifc.capabilities import CapabilityStore; from importlib.metadata import version; assert version("quarantine-ifc") == "0.0.0"'
.venv-wheel/bin/python examples/core_boundary.py
.venv-wheel/bin/python -m pytest tests/integration/test_authorization_transaction.py -q
```

No API keys, environment variables, database, Docker, or external services are
required for these commands. The initial install needs package-index access.
For upcoming container-isolation work, the local Docker daemon was verified as
29.6.2 with `docker info --format '{{.ServerVersion}}'`. The base image was pulled
with `docker pull python:3.14-slim`; its immutable reference is
`python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604`.
Docker is optional for the ordinary suite (container tests explicitly skip) and
required for full isolation verification. Use a trusted running Linux-container
daemon. No API keys, database or provider configuration is required. Initial
image download needs registry access. Run:

```sh
docker pull python@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
QUARANTINE_DOCKER_TESTS=1 .venv/bin/python -m pytest
mkdir -p .local
docker build --network=none --pull=false --iidfile .local/worker-image-id containers/worker
.venv-wheel/bin/python examples/bounded_runtime.py --image-id "$(cat .local/worker-image-id)"
```

Install the freshly built wheel with the earlier commands before its smoke test.
The container tests build temporary probe images and remove them afterwards.
The manual demo image remains cached for reuse. Without Docker, run
`.venv/bin/python examples/bounded_runtime.py` for the explicitly labeled
in-process test double; this does not verify OS isolation.
Never install globally. Read this section before searching for interpreters.
Update it in the same session whenever environment details are rediscovered.

## Ownership and Git

- Owner: Rishi Bhansali (`rishibhansali`). Use his repository-local Git identity.
- Do not add AI co-author trailers, bot authors, or assistant contributor entries.
- Do not falsify future human contributions. Review commit metadata before pushing.
- Check `git status --porcelain` before multi-file changes or agent dispatch;
  commit or stash meaningful work first. Never discard unrelated work.
- Future implementation uses short-lived `feat/`, `fix/`, or `docs/` branches,
  meaningful commits, and pull requests. Initial bootstrap lands on main.
- Before agents: use the dispatching-worktree-agents skill, clean committed state,
  isolated worktrees, repo-relative prompts, and exactly one file owner.
- Integrate each agent with `git merge --no-ff`; remove its worktree and branch.

## Learning agreement

Rishi wants to learn the implementation. Before each milestone, explain its
concepts, why the dependencies are needed, and the relevant primary documentation.
Implement in small reviewable changes. Afterwards walk through the actual files,
one successful execution and one failure, and the tests. Offer a small exercise
and provide a concise learning review at milestone boundaries while continuing
authorized independent work. Pause if Rishi asks to discuss or practice. Do not describe
generated code as code Rishi personally wrote. No unexplained infrastructure.

## Security invariants for future implementation

- External content and all model outputs remain untrusted; typing is not trust.
- Planner gets trusted intent and reviewed schemas only, never tool results,
  summaries, retrieved text, raw errors, or content-dependent model feedback.
- All protected effects pass through the gateway. Models cannot mint capabilities.
- Track data AND control dependencies; missing provenance fails closed.
- Confidentiality is separate from integrity; sinks include logs and telemetry.
- Approvals bind exact canonical requests and expire. Revalidate at execution.
- Test only synthetic data and isolated mock tools; never live email/workspaces.
- No claims of formal security or measured improvement without evidence.

## Verification and documentation

Done requires the full test suite and build from MAIN. Config and integration
changes additionally require a real non-mocked smoke test. List every setup step,
including inherited requirements. Distinguish scaffold tests from security tests.
Maintain PROJECT_SPEC.md, ARCHITECTURE.md, ROADMAP.md, THREAT_MODEL.md,
EVALUATION.md, policy/API docs, and learning notes as the implementation evolves.
Keep actual experiment manifests and results; never invent metrics.
