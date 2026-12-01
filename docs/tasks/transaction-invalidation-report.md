# Public transaction invalidation report

Status: implemented and verified in the assigned isolated worktree; coordinator
review and combined MAIN/Docker verification remain outstanding.

Implementation commit: `da8500161a0b7dbf166487e58899a837f64e7494`.
Author and committer both verified as Rishi Bhansali
`169895547+rishibhansali@users.noreply.github.com`; no coauthor trailers.
This report is committed separately so it can name the implementation commit.

## Files changed

- `src/quarantine_ifc/persistence.py`
- `tests/integration/test_transaction_invalidation.py`
- `docs/tasks/transaction-invalidation-report.md`

No other tracked files changed. Initial `git status --porcelain` was empty.
No subagents, pushes, merges, PRs or worktree cleanup occurred.

## Public API and behavior

Import `StateTransaction` from `quarantine_ifc.persistence`. It replaces the
private transaction class and is the type yielded by `SQLiteState.transaction()`.
Acquire transactions only through that context manager; the constructor is not a
supported host acquisition path. Existing `get` and `put` signatures, SQL schema,
authentication, capacity limits and dependency requirements are unchanged.

`StateTransaction.invalidate() -> None` irreversibly marks an active transaction
failed without rolling back, closing the connection or releasing the lock.
Repeated owner-thread calls return `None`, including after a failed get/put.
Subsequent get/put calls reject; normal owner context exit rolls back all writes
and raises a sanitized `PersistenceError`. An exception already propagating out
of the context retains the existing context-manager behavior.

Foreign-thread invalidation poisons the transaction and raises
`PersistenceError`, preserving the owner's rollback and cleanup path. Ended
instances reject without affecting newer transactions. Ownership checks now use
actual `Thread` object identity consistently with the existing context wrapper,
instead of potentially recycled numeric thread IDs.

Domain operations should invalidate before re-raising their failure. Catching
that domain error inside the transaction then cannot commit earlier writes:

```python
with state.transaction() as tx:
    tx.put("budget", "held", b"reservation", expected_version=None)
    try:
        try:
            raise ValueError("domain validation failed")
        except ValueError:
            tx.invalidate()
            raise
    except ValueError:
        pass
# Context exit raises PersistenceError; budget/held was not committed.
```

Returned records remain tentative until successful context exit. Domain code
must preserve storage errors and cancellation/system exceptions while sanitizing
its own errors. No effects, network I/O or await belong inside a transaction.

## Test-first evidence

Before implementation:

```text
.venv/bin/python -m pytest tests/integration/test_transaction_invalidation.py -q
9 failed in 0.14s
```

The import test failed because `StateTransaction` did not exist; the remaining
cases failed because `_Transaction` had no `invalidate` method. Production code
was changed only after observing these failures.

After implementation:

```text
.venv/bin/python -m pytest tests/integration/test_transaction_invalidation.py tests/integration/test_persistence.py tests/security/test_persistence_integrity.py -q
72 passed in 4.93s

.venv/bin/python -m pytest
605 passed, 7 skipped in 12.35s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

git diff --check
exit 0, no output
```

The seven ordinary-suite skips are the explicitly gated real Docker tests in
`tests/security/test_worker_container.py`. The coordinator owns that run.

The nine new real-file cases cover public acquisition and ordinary successful
commit; explicit invalidation after a write; caught domain failure; repeated
invalidation; rejected reads/writes; invalidation after failed get and put;
foreign-thread rejection and subsequent owner rollback/other-thread reuse; and
ended committed/rolled-back instances unable to poison newer transactions.
Reopening real SQLite files verifies discarded writes remain absent and later
successful writes persist. A competing raw SQLite writer remains locked out
after invalidation and before owner exit, proving invalidation does not perform
early rollback. These are transaction-boundary tests, not proof of durable
external effects or OS isolation.

## Setup, deviations and limitations

No new dependencies or configuration. The existing project-local `.venv` from
the earlier review was reused; no install commands were needed for this task.
For a fresh worktree, the established setup remains:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

Runtime setup remains an existing owner-private directory (0700), a database
path and a protected retained 32-byte state key outside the database. Database
files are 0600 plaintext. No API keys, server, Docker or environment variables
are required for ordinary tests/build; initial dependency installation needs
package-index access. Tests use disposable private files and synthetic keys.

No scope deviations. Approvals, budgets, gateway integration and durable effect
execution are not implemented by this prerequisite. Direct hostile Python,
owner-thread abandonment and automatic lock recovery remain unsupported. The
owner must finalize its context even after foreign-thread rejection. The
existing authenticated-state limitations, including whole-snapshot replay
without an external monotonic anchor, remain unchanged.
