# Public transaction invalidation report

Status: concurrent-finalization review fix implemented and verified in the
assigned isolated worktree; independent re-review and combined MAIN/Docker
verification remain outstanding. Latest ordinary suite: 622 passed, 7 Docker
skips; focused persistence suite: 89 passed; sdist/wheel build passed.

Initial implementation commit: `da8500161a0b7dbf166487e58899a837f64e7494`.
Concurrent-finalization fix: `ae2514f7e50838533aa3fc405edc37c9ff5e0369`.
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

Foreign-thread invalidation admitted while active poisons the transaction and
raises `PersistenceError`, preserving the owner's rollback and cleanup path.
Owner finalization atomically moves the transaction from active to finalizing;
subsequent invalidation attempts reject as unavailable without poisoning or
promising cancellation of COMMIT. Ended instances reject without affecting newer
transactions. Ownership checks use actual `Thread` object identity consistently
with the context wrapper, instead of potentially recycled numeric thread IDs.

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

## Initial test-first evidence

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

## Concurrent-finalization review fix

Independent review identified a real race: the original owner checked `_failed`
once, then a foreign invalidation could set it while metadata update or COMMIT
was underway; the owner nevertheless committed. Foreign context exit and failed
get/put had the same unguarded poison writes. The original sequential tests did
not cover this overlap.

The fix adds a per-transaction lifecycle lock and phases
`active -> finalizing -> ended`. The owner context exit acquires this lock and
transitions to finalizing before resuming the transaction generator. Every
failure-flag mutation after initialization goes through `_poison()`, under the
same lock, and is admitted only while active. Consequently the flag cannot
change after the owner chooses finalization:

- An admitted poison before that transition forces rollback, even if the caller
  catches its exception; normal exit raises `PersistenceError`.
- Invalidation after that transition raises `transaction unavailable`, leaves
  the flag unchanged, and makes no cancellation promise. The previously chosen
  commit may still succeed or fail because of SQLite I/O.
- Foreign context exit routes through `invalidate()`. Failed get/put attempts
  retain their sanitized errors but cannot poison after finalization starts.
- The owner alone resumes/finalizes the generator. Lifecycle synchronization
  does not release the existing state lock or move cleanup to another thread.

Lifecycle acquisition waits at most one second. Its critical sections contain
only phase/failure/ownership checks and updates; the lock is released before
SQLite work, callbacks, rollback, close or commit. No new unbounded wait or SQL
schema/dependency change was introduced. If lifecycle admission itself reports
busy, it has not promised invalidation or finalization; the owner remains
responsible for cleanup. Arbitrary host interference and abandoned owners remain
outside the contract.

Seventeen additional deterministic cases cover four poison paths before
finalization, each path during paused metadata-update and COMMIT trace callbacks,
owner-thread reentrant invalidation during COMMIT, and all four paths during a
real reader-delayed COMMIT. The latter retains a SQLite SHARED read lock and
waits until a new reader gets `SQLITE_BUSY`, proving the writer reached PENDING
and was actually blocked in commit rather than only reaching its trace callback.
The reader is released in `finally`; futures and events have bounded watchdogs.
Successful reopen verifies that rejection of a late poison leaves the committed
row intact. Tests also inspect the failure flag to detect the specific invalid
state of claiming poison while a commit succeeds.

Before changing production code, the expanded test file failed:

```text
.venv/bin/python -m pytest tests/integration/test_transaction_invalidation.py -q
13 failed, 13 passed in 0.25s

.venv/bin/python -m pytest tests/integration/test_transaction_invalidation.py -q --tb=short
13 failed, 13 passed in 0.21s
```

The failures were eight late foreign-operation cases, the reentrant owner case,
and four real reader-delayed COMMIT cases. Foreign invalidate/exit reported
`transaction owner required` while poisoning after the commit decision; get/put
set `_failed=True`; owner invalidate incorrectly returned `None` during COMMIT.
The four before-finalization cases and nine earlier cases passed.

After the fix:

```text
.venv/bin/python -m pytest tests/integration/test_transaction_invalidation.py tests/integration/test_persistence.py tests/security/test_persistence_integrity.py -q
89 passed in 5.09s

.venv/bin/python -m pytest
622 passed, 7 skipped in 11.43s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

git diff --check
exit 0, no output
```

The skipped tests remain the seven explicitly gated Docker checks; coordinator
verification is still required. The new tests use real SQLite and test-only
scheduling hooks, with no production test hook or mocked commit.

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
