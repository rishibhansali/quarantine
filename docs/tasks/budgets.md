# Persistent budget reservations

Implement the budget portion of m3-contract-proposal.md only. That document is
a reviewed proposal; this brief selects its budget contract for implementation.
Read WORKER_RULES.md and transaction-invalidation.md. Use StateTransaction from
the prerequisite branch; never implement a substitute or change persistence.

Own src/quarantine_ifc/budgets.py, tests/integration/test_budget.py,
tests/security/test_budget_integrity.py, docs/tasks/budgets-report.md only.
Implement the exact BudgetAmount, BudgetLimits, BudgetRecord,
ReservationRecord and BudgetStore methods listed in the proposal. No optional
defaults needed: host supplies limits explicitly. No new dependencies/services.

All domain methods use caller-owned transactions. Catch domain validation,
lookup, decoding and transition failures, invalidate and raise sanitized
BudgetError. Preserve storage exceptions and BaseException cancellation/system
signals after best-effort invalidation; a secondary invalidation error must not
mask the original storage/system error. Typed inputs are revalidated. Authenticated
bytes can still be invalid domain data; bound bytes/depth before recursive decode.

Time inputs must be exact datetime instances with aware UTC normalization;
store integer microseconds without floating point. Reject time regression;
get has no now parameter and is observational only. On each timed operation
atomically update run last_checked_at. Reject overflow in all numeric/time math.
Persist aggregate/reservation coherence, rejecting state that cannot satisfy
componentwise spent+reserved <= limits. Unknown metering remains fully held.

Settlement requires accounted.steps == reserved amount.steps (attempts cannot be
refunded); accounted tokens/cost may be lower but cannot exceed reservation.
Reservation steps must be >=1. Release is allowed only before start. Reserve
and start deny at deadline, release/settle can complete after deadline. Duplicate
IDs, including terminal rows, never confer reusable authority. Namespace/key
binding, format/state consistency and complete immutable field validation are
mandatory. No silent budget reset or cleanup of terminal records.

Test first with real temporary SQLite files and separate connections for races.
Cover all adversarial budget cases in the proposal, including caught domain
failure rollback of prior writes, cross-run key confusion, crash/reopen holds,
malformed authenticated rows, limits/deadline equality, oversize/deep JSON,
invalid constructor bypass, and no sensitive payloads in errors. Demonstrate
intended failures, then focused tests, full ordinary suite, build and a real-file
restart smoke. Record exact API/evidence/setup/limitations in the report.

This component does not enforce provider billing or enable gateway execution.
Reservations assume trustworthy worst-case bounds; unknown bounds deny. No I/O
inside transactions. Gateway/effect ledger integration and compaction are later.
