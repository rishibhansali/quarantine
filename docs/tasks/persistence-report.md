# Transactional authenticated local state — worker report

Status: implementation verified in the isolated worker tree; integration and
required MAIN-tree verification remain coordinator responsibilities. No push,
merge, other-file edits, helper workers, or global package installation occurred.

Implementation commit: `a32dc20bab8685b1c44f7dc7f6822b7b53b542c8`.
Author and committer were inspected with `git log -1 --format=fuller`: Rishi
Bhansali, `169895547+rishibhansali@users.noreply.github.com`, no coauthors.
This report is a subsequent documentation-only commit.

## Files

- `src/quarantine_ifc/persistence.py`
- `tests/integration/test_persistence.py`
- `tests/security/test_persistence_integrity.py`
- `docs/tasks/persistence-report.md`

## Public contract

`SQLiteState(path: pathlib.Path, *, key: bytes, create: bool=False)` opens an
initialized database; `create=True` exclusively creates a new file. Missing,
uninitialized, corrupted, incompatible, wrongly keyed, non-private, or symlink
database paths fail closed with sanitized `PersistenceError` messages. Exactly
32 bytes of caller-owned key are required, never persisted or included in repr.
`close()` is idempotent; state supports context management. An active transaction
cannot close itself; another thread's close waits at most one second for the
instance lock. Further use after closing fails.

`with state.transaction() as tx:` provides:

- `tx.get(namespace, record_id) -> StoredRecord | None`
- `tx.put(namespace, record_id, payload, *, expected_version) -> StoredRecord`
- `StoredRecord(version: int, payload: bytes)` is strict, frozen, slotted, with
  payload omitted from repr. Payload must be exact bytes, at most 16 MiB; version
  must be an exact integer in 1 through 2**63-1 (not bool).
- `expected_version=None` means insert only; a positive exact version updates
  only that version and increments it. Conflicts raise `ConflictError`, a
  `PersistenceError` subclass. No delete, reset, migration, or upsert API exists.
- Existing identifier validation applies to namespace and record ID. There is
  a 4096-record maximum. Failed get/put poisons the transaction even if caught;
  all writes roll back. Escaped and cross-thread transaction use fail. Nested
  transactions on one instance are rejected. Never await, call networks, or
  perform effects within this synchronous trusted-host API.

## Integrity and transaction design

SQLite `BEGIN IMMEDIATE` serializes independent instances and processes; an
instance RLock serializes its own connection. The bounded timeout is one second.
Explicit COMMIT/ROLLBACK and FULL synchronous protect atomic changes. Foreign
keys are enabled; trusted_schema is disabled. DELETE rollback journaling keeps
this small single-host store free of persistent WAL/SHM sidecars. Existing WAL
mode is rejected rather than silently migrated. No SQL or connection is public.

On open and at every transaction entry, exact schema/application/format checks
and length/count probes precede fetching variable-length fields. Metadata binds
the random 32-byte database identity and format with HMAC-SHA256. Row MACs bind
that identity, namespace, record ID, version, and exact payload with length-prefix
framing and separate domains. Constant-time comparisons verify MACs. The catalog
MAC binds the complete sorted set of keys, versions, and row MACs, detecting
deletion, row transplant, and individual row replay.

The authenticated snapshot stays under SQLite's write lock for the transaction.
Reads and writes therefore use the verified snapshot without repeatedly hashing
all records. Writes maintain its catalog in memory; the catalog MAC and all rows
commit atomically. Verification streams payloads one row at a time, although a
maximum-size database can still take substantial time to scan. The payload cap
is per row, not a smaller aggregate database quota.

Payloads are plaintext. Permissions provide the confidentiality boundary; this
is not encryption. Whole-valid-snapshot replay is accepted and explicitly tested:
preventing that requires an external trusted monotonic anchor. Host, kernel,
SQLite, private directory and key are trusted. Hostile Python and active same-user
filesystem races are outside the claim. Failed creation may leave an unusable
new file; open never resets it. No effects, approval lifecycle, payload codec,
automatic runtime resume, or production fault-injection hooks were added.

## Verification evidence

Initial focused integration and security runs failed collection because the new
module did not exist (`ModuleNotFoundError`). Later genuine regression failures
were observed before fixes: close did not raise while another thread held a
transaction; a restrictive umask prevented new-file initialization; and existing
WAL mode was silently changed instead of rejected. All now pass. Several later
boundary tests passed immediately against the already implemented contract;
there is no claim that every test had its own failing implementation run.

Final commands and results:

```text
.venv/bin/python -m pytest tests/integration/test_persistence.py tests/security/test_persistence_integrity.py -q
58 passed in 3.83s

.venv/bin/python -m pytest
519 passed, 7 skipped in 5.20s

.venv/bin/python -m build --no-isolation
Successfully built quarantine_ifc-0.0.0.tar.gz and quarantine_ifc-0.0.0-py3-none-any.whl

git diff --check
exit 0
```

The seven skips are pre-existing optional Docker isolation tests in
`tests/security/test_worker_container.py`, requiring `QUARANTINE_DOCKER_TESTS=1`.
No Docker verification was performed for this standard-library storage change.

Real-file coverage includes independent-connection version races synchronized by
a barrier, same-instance concurrent access, cross-thread misuse, commit and begin
lock failure, caught-error rollback, a subprocess exiting after a 4 MiB write
before COMMIT, and committed-state reopening in a fresh process. Security cases
cover payload/MAC/version/key changes, namespace changes, deletion, catalog and
identity edits, schema/views/triggers/version mismatch, missing metadata,
oversized disk fields, capacity, maximum version/payload, permissions, symlinks,
and whole-snapshot replay. Existing open instances revalidate before reads.

A separate real temporary-file smoke used this exact Python body through
`.venv/bin/python -c '<body>'` and exited zero:

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from quarantine_ifc.persistence import SQLiteState, PersistenceError
with TemporaryDirectory() as directory:
    path = Path(directory) / "smoke.db"
    key = b"s" * 32
    with SQLiteState(path, key=key, create=True) as state:
        with state.transaction() as tx:
            tx.put("runs", "smoke", b"committed", expected_version=None)
    with SQLiteState(path, key=key) as state:
        with state.transaction() as tx:
            assert tx.get("runs", "smoke").payload == b"committed"
    try:
        SQLiteState(path, key=b"x" * 32)
    except PersistenceError:
        print("real DB smoke: commit/reopen verified; wrong key rejected")
    else:
        raise AssertionError("wrong key accepted")
```

## Setup and learning handoff

Environment setup used the supplied commands verbatim:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
```

Use Python 3.14 and its standard sqlite3 module. Initial installation needs package
index access; no new package, server, API key, environment variable or Docker is
needed for storage. At runtime the host must supply an existing owner-only parent
directory (0700 is suitable on POSIX), a trusted pathlib path, and an exact 32-byte
secret retained outside the database. New files are explicitly 0600 without
changing umask; existing files must have no group/other permission bits and be
owned by the current POSIX user. Existing directories are never chmodded. Choose
create only once and retain both database and key for subsequent opens. Losing
the key cannot be repaired by resetting existing state.

Walkthrough: `_verify` authenticates the locked snapshot, `put` enforces version
preconditions, and `transaction` commits the catalog with the records. The smoke
above demonstrates success and a wrong-key failure. For an exercise, catch an
insert conflict inside a transaction after writing a second record, then confirm
the second record is absent after exit. This shows why a caught error cannot
legitimize partially applied domain transitions.

Primary references consulted:
[SQLite transaction semantics](https://www.sqlite.org/lang_transaction.html) and
[Python 3.14 sqlite3](https://docs.python.org/3.14/library/sqlite3.html).
Coordinator still owns integration, MAIN tests/build, broader architecture/API
documentation, and future domain state machines sharing this transaction API.
