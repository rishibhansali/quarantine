# Persistent approvals and budget reservations

This increment adds durable domain records, not a durable executor. The gateway
still refuses requests requiring approval. Connecting these stores to execution
requires persistent capability accounting, audit/effect records, fresh policy
checks and recovery rules in the next M3 slice.

## What to read

- `src/quarantine_ifc/persistence.py`: `StateTransaction.invalidate` and the
  active/finalizing/ended lifecycle. A caught error must not commit earlier work.
- `src/quarantine_ifc/approvals.py`: `_preview` builds named request data from
  reader-authorized serialized bytes; `consume` matches the complete binding.
- `src/quarantine_ifc/budgets.py`: `_transition` changes both reservation and
  aggregate balances within the caller's transaction.
- `tests/integration/test_authorization_transaction.py`: real-file tests combine
  the two domains, including a child process exiting before commit.

An approval binds actor, run, node, arguments and their references, policy/schema,
adapter destination, capability identity and resource version. The gateway hash
alone does not bind all of these, so consumption also compares the full binding.
The host must authenticate the actor and construct fresh binding metadata.
Checked preview bytes must be delivered as data only after commit; creation is
not evidence that a human has seen them. Approval never makes content trusted.

A reservation records a known upper bound for steps, input/output tokens and
cost. `reserved -> in_flight -> settled` accounts an attempted operation;
`reserved -> released` applies only before it starts. Unknown usage after start
retains the full hold, including after restart. Settlement can return unused
token/cost headroom but cannot refund attempted steps. Unknown cost bounds deny
admission; this store neither estimates provider prices nor verifies billing.

## Success and failure

The successful test consumes an already approved request and reserves budget in
one transaction. Only successful context exit commits both. There are no tool
effects in this test; it proves local state atomicity.

The failure tests exercise both orders. An over-budget request after approval
consumption rolls consumption back. A changed adapter destination after budget
reservation rolls the reservation back. Both tests deliberately catch the domain
exception inside the transaction: invalidation still causes context exit to
raise PersistenceError and discard all writes. A fresh valid attempt then succeeds.

The crash test exits a fresh interpreter after both domain writes, before COMMIT.
Reopening finds both original records unchanged. This proves transaction recovery
for local records, not atomicity between SQLite and an email/API side effect.

## Run and practice

Use the project-local setup in AGENTS.md: Python 3.14, `.venv`, locked requirements
and editable package installation. Then run:

```sh
.venv/bin/python -m pytest tests/integration/test_authorization_transaction.py -q
```

These tests generate disposable private directories, synthetic keys and mock
requests. No manual environment variables, live accounts, server, API keys or
Docker are needed. Fresh dependency setup requires package-index access.

Exercise: change the valid reservation from one step to two while the run limit
is one. Predict which exception is raised and whether the approval is consumed,
then run the test. Restore the fixture afterward. Explain why catching the
BudgetError cannot safely authorize a later effect.

Applications need an existing 0700 directory, 0600 SQLite file, protected retained
32-byte state key, matching restored provenance and original reference IDs,
trusted aware clock, authenticated actor and fresh host-owned binding metadata.
Checkpoint restoration also needs its retained key and trusted expected
run/checkpoint/sequence. Deliver previews after commit; do not await inside it.
Database contents are plaintext. Whole valid database rollback, hostile host/key
control, abandoned-owner cleanup and durable external-effect recovery remain
outside these guarantees. Terminal records consume the shared 4096-row capacity;
compaction is not implemented. No new dependency or service was added.
