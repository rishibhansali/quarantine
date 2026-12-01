# Public transaction invalidation prerequisite

Part of authorized M3 approvals and budgets. Read WORKER_RULES.md. This is a
composition prerequisite, not an existing byte-storage authorization defect.

Expose an importable `StateTransaction` type for transactions yielded by
SQLiteState. Keep get/put and storage schema unchanged. Prefer renaming the
private class and internal annotations; callers must obtain instances through
SQLiteState.transaction(), never construct their own.

Add `invalidate() -> None`: irreversibly mark an active transaction failed,
without early rollback or lock release. Repeated owner calls are idempotent,
including after a get/put failure. Subsequent get/put reject, and normal context
exit rolls back and raises sanitized PersistenceError. Foreign-thread calls
poison and reject, preserving owner-thread finalization. Ended instances reject
without changing a new transaction. Use actual thread identity consistently
where needed; do not expand to hostile host-Python or abandoned-owner recovery.

Finalization and invalidation must have a synchronized ordering boundary.
Invalidation admitted before finalization must force rollback. Once owner
finalization begins atomically, new invalidation attempts reject as unavailable
without marking the transaction failed or promising rollback. This is not an
asynchronous cancellation API for SQLite COMMIT. Apply the same ordering to
foreign context exit and failure paths that poison state; no unguarded failure
flag writes may claim to invalidate a transaction after the commit decision.
Do not hold a new lifecycle lock across potentially blocking SQLite I/O.
Add deterministic overlap tests, including a real SQLite reader delaying COMMIT,
plus before-finalization rollback and after-finalization rejection cases.

Tests first: successful write then explicit invalidation; caught domain exception
followed by invalidation; repeated invalidation; get/put rejection; previously
poisoned transaction; foreign-thread rejection plus owner rollback/lock reuse;
ended transaction cannot affect a newer transaction; real-file reopen confirms
absence of rolled-back writes. Show regression failure before implementation.

Own only src/quarantine_ifc/persistence.py,
tests/integration/test_transaction_invalidation.py,
docs/tasks/transaction-invalidation-report.md. Other files are do-not-touch.
Run focused tests, full ordinary suite and build in the local venv. No new
dependencies, schema changes, approvals/budgets, gateway changes, push or merge.
Report API, failing/passing evidence, setup, limitations and commit metadata.

Later domain operations invalidate on any failure before re-raising a sanitized
domain error (preserving storage errors and cancellation/system exceptions).
Returned values remain tentative until commit; no I/O or await in transactions.
