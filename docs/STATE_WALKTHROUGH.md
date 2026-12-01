# Learning durable state and provenance checkpoints

Two different boundaries protect recovery. SQLite commits related records
together or rolls them back together. Checkpoint authentication and validation
ensure that restoring values cannot silently change their labels or ancestry.
Neither boundary makes an external tool action atomic with a database commit.

## Run the real-file example

Use the Python 3.14 project-local setup in [AGENTS.md](../AGENTS.md), then:

```sh
.venv/bin/python examples/durable_checkpoint.py
```

After building and installing the wheel in `.venv-wheel`, the same example works
with `.venv-wheel/bin/python`. It creates a private temporary directory, generates
two synthetic 32-byte keys, and removes its files on completion. No API keys,
environment variables, database server or Docker are required for this example.
Initial dependency installation requires package-index access.

Observed output:

```text
fresh-process restore: labels and references preserved
stale checkpoint: rejected
modified database: rejected
State-only recovery; no effect resume, encryption or whole-snapshot rollback guarantee.
```

## Read the implementation

1. [SQLiteState](../src/quarantine_ifc/persistence.py) uses `BEGIN IMMEDIATE` to
   acquire a write transaction before verifying the database. A catalog
   authenticates the complete set of keys, versions and row authentication codes.
   This detects a deleted row instead of confusing it with a new empty record.
2. `tx.put(..., expected_version=None)` is insert-only. An update must name the
   exact current version. Competing writers cannot both update that version.
   Any failed read/write poisons the transaction, even when its caller catches
   the exception, so earlier writes cannot accidentally commit afterward.
3. [CheckpointCodec](../src/quarantine_ifc/checkpoints.py) authenticates bounded
   bytes before parsing, then validates record structure, dependency closure,
   cycles and conservative labels. It restores a new store with original IDs.
   Trusted host code supplies the expected run, checkpoint ID and sequence.
4. [The example](../examples/durable_checkpoint.py) commits checkpoint bytes and
   reference metadata in one transaction, closes the database, and launches a
   fresh interpreter. That process restores and checks references, confidentiality,
   integrity and both data/control ancestry. Future model derivation stays untrusted.
5. The example writes old checkpoint bytes at a newer authenticated record version.
   The codec rejects the sequence mismatch. It then deliberately corrupts only
   its disposable test database; storage authentication rejects it before use.

## Host responsibilities and limits

Real applications must create an owner-private directory (0700 on POSIX), protect
the database (0600), and retain secret keys separately. These components do not
provision production key management. The demo's adjacent temporary key files are
only a synthetic host facility. Losing a key does not justify resetting existing
state. HMAC authenticates plaintext; it does not encrypt it.

The host must quiesce provenance mutations during export and retain trusted
expected checkpoint metadata. Restoration of an entire old valid database and
its expected sequence is not detectable without an external monotonic anchor.
The host, private directory, SQLite implementation and key are trusted. Active
same-user filesystem races and malicious host Python are outside this contract.

Transactions are synchronous and thread-owned. Never await or perform network or
tool effects inside one. Wrong-thread exit is rejected and poisons the transaction;
the owner must still finalize it to roll back and release locks. Thread abandonment
is unsupported. Lock acquisition is bounded, but verifying a large allowed
database can take substantial time: 4096 records, up to16MiB each, is a capacity
limit rather than a small aggregate quota.

This checkpoint restores provenance only. It does not restore capabilities,
approvals, budgets, runtime admission or an interrupted effect. Those state
machines must be integrated transactionally before automatic resume is supported.

Exercise: write two records, intentionally cause a version conflict, catch it
inside the transaction, then attempt to exit normally. Verify that neither new
write survives. This demonstrates why catching an error cannot authorize a partial
security transition.

Primary references: [SQLite transactions](https://www.sqlite.org/lang_transaction.html)
and [Python sqlite3](https://docs.python.org/3.14/library/sqlite3.html).
