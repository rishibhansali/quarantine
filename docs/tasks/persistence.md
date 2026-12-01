# Transactional authenticated local state

Read docs/tasks/WORKER_RULES.md and ARCHITECTURE.md persistence/recovery sections.
You are in an isolated git worktree. Your current working directory IS the project
root. Never cd to, read as authoritative, or edit files under the main checkout.
Own ONLY src/quarantine_ifc/persistence.py, tests/integration/test_persistence.py,
tests/security/test_persistence_integrity.py and docs/tasks/persistence-report.md.
All other files do-not-touch. No subagents, push or merge.
Dependency directories are absent — recreate locally; never install globally or
system-wide. Commands:
```
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m pytest
.venv/bin/python -m build --no-isolation
```

## Interface and scope

Implement SQLiteState(path: pathlib.Path, *, key: bytes, create: bool=False).
Exactly 32-byte caller-owned secret key, hidden from repr/errors, never stored.
create=True exclusively creates a new file (existing file fails); create=False
requires existing initialized DB and never recreates missing state. Path is
trusted host config in a private directory; reject symlink DB paths and URI/
memory DB forms. New DB mode0600; no global umask change. Existing DB must have
no group/other permission bits. Require existing private parent directory on
POSIX (owner-only permissions); do not chmod unrelated existing directories.
No encryption claim: database contains plaintext payloads protected by file
permissions. Caller retains key outside DB. Missing/wrong key fails closed.

with state.transaction() as tx:
  tx.get(namespace: str, record_id: str) -> StoredRecord | None
  tx.put(namespace: str, record_id: str, payload: bytes,
         *, expected_version: int | None) -> StoredRecord
StoredRecord is strict frozen with version:int and repr-hidden payload:bytes.
expected_version=None means insert-only; update requires exact current positive
version, increments by1. No delete/upsert/reset operation. Namespace/ID obey
existing validate_identifier. Exact bytes payload <=16MiB, versions1..2**63-1,
no bool-as-int. Maximum4096 records per DB. Transaction is synchronous trusted
host API; no awaits/network/effects inside it. Multiple put calls commit together
or all roll back on exception, conflict or database error. A failed get/put poisons
transaction even if caller catches error. No nested transaction on same instance,
no escaped tx use after exit, no cross-thread tx use. close/context management
must release resources; subsequent use fails. Errors sanitized, no paths/SQL/data.

Use standard-library sqlite3 only, parameterized SQL, explicit BEGIN IMMEDIATE
and COMMIT/ROLLBACK, FULL synchronous, foreign_keys ON, trusted_schema OFF,
fixed schema/application/user versions and bounded busy timeout (1second).
Choose rollback journal mode DELETE for this small single-host store and explain
choice. Transactions on independent instances/connections must serialize; guard
one instance appropriately. Fail safely on lock timeout. Do not expose raw SQL
or connections as public API. No sqlite extensions or pickle.

Authenticate each row with HMAC-SHA256 binding a domain/version, random DB
identity, namespace, ID, version and exact payload with unambiguous framing.
Constant-time comparisons. Also maintain authenticated catalog/manifest over the
complete bounded set of keys, versions and row MACs, updated in the same commit.
Verify it before reads/writes so deletion, row transplant or individual rollback
cannot silently look like missing/new state. DB identity/format metadata must
also be authenticated; wrong key fails even on empty initialized DB. Exact schema
validation on open rejects unknown versions/tables/triggers/views or malformed
metadata; never quietly reset/migrate an unknown/corrupt DB. Bound metadata/row
counts and length checks BEFORE pulling arbitrary-sized fields into Python.
Do not deserialize payload bytes here; checkpoint codec is independent.

Clearly limit integrity claim: HMAC detects edits without key, but replay of an
entire valid DB snapshot cannot be detected without an external trusted monotonic
anchor. Host/kernel/SQLite/private directory/key are trusted; no defense against
hostile Python or active same-user filesystem races. Existing legitimate rows
must not be reset after corruption. No effects, approval lifecycle or automatic
runtime resume in this task. Future domain state machines will share this tx API
so approval/capability/budget/audit transitions can be atomic.

## Test-first steps and acceptance

1. Add failing tests for create/open/reopen, wrong key, multi-record commit/rollback,
   insert/update conflicts, caught-error rollback, closed/escaped/nested tx misuse.
2. Implement strict records, schema initialization and explicit atomic transactions.
3. Add authenticated rows/catalog, verify schema and pre-allocation limits.
4. Real temporary-file tests: two independent connections race same expected
   version and exactly one succeeds; subprocess exits abruptly after write before
   commit and reopen retains old state; committed data survives fresh-process
   reopen. Synchronize races with barriers/events, not sleeps as proof.
5. Tamper via separate sqlite connection: payload, MAC, version, key swap, row
   deletion, per-row replay and catalog edits all reject; wrong schema and missing
   metadata reject. Test whole-snapshot replay explicitly documents remaining
   limitation instead of claiming prevention. Test bounds, permissions and lock
   contention fail closed. No production fault-injection backdoors.
6. Run focused/full tests, build, real DB smoke; report exact commands/results,
   new setup requirements, API and limitations; commit verified Rishi metadata
   without coauthors. Coordinator owns docs/config and integration.

References: https://www.sqlite.org/lang_transaction.html and
https://docs.python.org/3.14/library/sqlite3.html.
Placement: this machine (local), the user named it.
