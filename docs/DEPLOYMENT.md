# Deployment, packaging, and CI/CD strategy

## Current bootstrap

Python 3.14.0 was available locally; bootstrap uses 3.14 in CI. The current
`requires-python >=3.14` is a scaffold constraint, not a final SDK compatibility
promise. At M1, test candidate integration versions and choose a common supported
range, ideally including widely used older Python versions when verified.

Use a `src/` layout, `pyproject.toml`, Hatchling, wheel and source distributions.
Pin the development environment in `requirements-dev.txt`; refresh deliberately,
test, and review diffs. CI runs with read-only repository permissions and no
provider secrets. It builds artifacts but does not deploy or publish them.

Current prerequisites: Python 3.14, Git, package-index access for first install.
Core runtime dependencies Pydantic and PyYAML are declared in package metadata;
the verification environment also locks their transitive dependencies. Clean
wheel verification installs those locked dependencies before importing core APIs,
and runs `pip check` to detect missing/incompatible requirements. GitHub Actions
checkout/setup-python are now pinned to verified v6 commit SHAs.
GitHub CLI authentication is only needed for repository administration. Exact
commands are in [AGENTS.md](../AGENTS.md). No database, Docker, Node, API keys,
AWS account, or environment variables are required for bootstrap verification.

## MVP runtime

Single-owner local process with SQLite in ignored `.local/`, synthetic fixtures,
and a credential-free deterministic model stub for tests. Add Docker for worker
isolation when implemented, with non-root user, bounded resources, read-only
filesystem except explicit scratch storage, and restricted network. Docker alone
is not a proof of isolation. Test actual attempted access to forbidden resources.

Live model runs additionally need a selected provider account, its API credential
in an ignored local environment/secret store, configured model ID, explicit
reader authorization for that provider, price table and budget. Document exact
variable names when the provider adapter exists; no unused `.env` placeholders
are required today. Paid calls never run automatically in fork pull requests.

Week 5 adds project-local Node dependencies with a lockfile for React/TypeScript,
FastAPI bound to loopback, and local owner authentication. CI must then run full
Python and frontend tests/builds and a real local service smoke test. The local
MCP fixture server requires no external OAuth credentials. Remote MCP is deferred.

## Release strategy

1. Keep `0.0.0` scaffold local/GitHub only. PyPI name `quarantine-ifc` is provisional.
2. Define tested core dependencies and optional extras for `langgraph`, `mcp`,
   `observability`, and `demo`; keep evaluation dependencies separate from SDK users.
3. Run compatibility matrix, build wheel/sdist, install each in clean environments,
   and run the installed-package end-to-end example. Include type marker/docs.
4. Pin GitHub Actions to verified commit SHAs before release; generate an SBOM,
   dependency scan and provenance attestation; retain checksums and release notes.
5. Use a protected manual release environment and PyPI Trusted Publishing (OIDC),
   first TestPyPI then production after explicit owner release authorization.
   Do not store a long-lived publishing token in the repository.
6. Start `0.1.0a1` with explicit experimental API and migration notes. Tag the
   reviewed Git revision and attach matching evaluation manifests. Never silently
   ship a changed policy semantics version.

GitHub setup does not create a publishing identity or authorize release. Branch
protection/rulesets should require CI and review before the first feature merge;
verify account support rather than claiming an unenforced setting exists.

## Deferred services and criteria for adoption

| Service | Add only when | Additional setup to document |
|---|---|---|
| PostgreSQL | Concurrent/multi-host persistence exceeds SQLite constraints | DB role, schema migrations, TLS, backups, restore test |
| Redis | A measured queue/rate-limit need exists | ACLs, persistence policy, eviction semantics; never sole authorization source |
| Langfuse | Hosted trace exploration provides value | Explicit data export consent, credentials, redaction, retention |
| AWS | Owner requests hosted demo after local validation | IAM, secrets, network, cost limits, HTTPS, authentication and teardown |
| Vector index | Retrieval is needed beyond fixed fixtures | Embedding model, indexing pipeline, audience filtering and provenance |

No cloud resources or paid services are created during setup. Backups and hosted
state must preserve provenance and audit associations; rollback includes schema
compatibility, not just reverting application code.
