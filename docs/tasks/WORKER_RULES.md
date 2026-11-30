# Batch 1 worker rules

Implementation is authorized. You are in an isolated git worktree. Your current
working directory IS the project root. Never cd to, read as authoritative, or edit
files under the main checkout. Use only repo-relative paths. Do not spawn agents.
Implement only files assigned in your brief; all other files are do-not-touch.
Read the relevant specification plus this brief; do not implement later milestones.

Dependency directories (`.venv`, `node_modules`, `vendor/`, or this stack's
equivalent) are not present in your worktree — recreate them locally if needed;
never install globally or system-wide. Use these commands verbatim:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

Pydantic, PyYAML and Hypothesis are already declared. Do not edit dependencies.
Use test-driven development: demonstrate intended failures before implementation,
then focused tests, full suite and build. Validate real behavior, mutation safety,
malformed input, confidentiality, and boundary conditions rather than internals.
Use strict immutable typed contracts, bounded inputs and fail-closed exceptions.
Document public interfaces concisely so the gateway can consume them.

Before committing set local Git author/committer to Rishi Bhansali with email
169895547+rishibhansali@users.noreply.github.com. Never add assistant/bot identities
or Co-authored-by trailers. Check actual metadata. Commit your coherent change;
do not push, open PRs, merge, or clean up your worktree (coordinator handles those).

Write the assigned report file with: status, relative files changed, public API,
tests observed failing and passing, full test/build commands and results, commit
SHA, deviations/concerns, and all new setup steps (none expected). Return a concise
summary and report path using Orca worker_done. If blocked, ask the coordinator.
