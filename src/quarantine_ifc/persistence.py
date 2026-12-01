"""Authenticated plaintext SQLite state for a trusted, synchronous host.

The caller owns the 32-byte key and private directory. HMAC detects offline
edits, including missing rows, but cannot detect replay of an entire valid
snapshot without an external monotonic anchor. Host, SQLite, kernel, key and
directory are trusted; hostile Python and active same-user races are excluded.
No encryption, effects, payload deserialization, or automatic resume occurs.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
from typing import Iterator

from .labels import validate_identifier

_MAX_PAYLOAD = 16 * 1024 * 1024
_MAX_VERSION = 2**63 - 1
_MAX_RECORDS = 4096
_APPLICATION = 0x51494643
_FORMAT = 1
_SCHEMA = {
    "metadata": "CREATE TABLE metadata (singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity BLOB NOT NULL, format INTEGER NOT NULL, mac BLOB NOT NULL, catalog BLOB NOT NULL) WITHOUT ROWID, STRICT",
    "records": "CREATE TABLE records (namespace TEXT NOT NULL, record_id TEXT NOT NULL, version INTEGER NOT NULL, payload BLOB NOT NULL, mac BLOB NOT NULL, PRIMARY KEY(namespace, record_id)) WITHOUT ROWID, STRICT",
}


class PersistenceError(ValueError):
    """Sanitized failure; no state from the failed transaction may be used."""


class ConflictError(PersistenceError):
    """Insert-only or expected-version precondition failed."""


def _version(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_VERSION


@dataclass(frozen=True, slots=True)
class StoredRecord:
    version: int
    payload: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not _version(self.version) or type(self.payload) is not bytes or len(self.payload) > _MAX_PAYLOAD:
            raise PersistenceError("invalid record")


def _frame(*parts: bytes) -> bytes:
    return b"".join(len(part).to_bytes(8, "big") + part for part in parts)


class SQLiteState:
    """Open initialized state, or exclusively create it with ``create=True``.

    Transactions serialize on this instance and independent connections, with
    a one-second lock timeout. Never await, perform effects, or do network I/O
    inside a transaction. DELETE journaling avoids persistent WAL/SHM sidecars
    for this small single-host store; FULL synchronization protects commits.
    """

    def __init__(self, path: Path, *, key: bytes, create: bool = False):
        self._lock = threading.RLock()
        self._connection = None
        self._active = None
        self._key = b""
        if type(key) is not bytes or len(key) != 32 or type(create) is not bool:
            raise PersistenceError("invalid state configuration")
        try:
            if not isinstance(path, Path) or path.name == ":memory:" or str(path).startswith("file:"):
                raise PersistenceError("invalid state configuration")
            if path.is_symlink():
                raise PersistenceError("invalid state file")
            parent = path.parent.stat()
            if not stat.S_ISDIR(parent.st_mode) or (os.name == "posix" and (parent.st_mode & 0o077 or parent.st_uid != os.getuid())):
                raise PersistenceError("invalid state directory")
            if create:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.getuid())):
                raise PersistenceError("invalid state file")
            # A generated, escaped file URI only: rw cannot recreate lost state.
            self._connection = sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=1.0, isolation_level=None, check_same_thread=False)
            self._key = key
            db = self._connection
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_PAYLOAD + 4096)
            db.execute("PRAGMA busy_timeout=1000")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            journal_pragma = "PRAGMA journal_mode=DELETE" if create else "PRAGMA journal_mode"
            if db.execute(journal_pragma).fetchone() != ("delete",):
                raise PersistenceError("invalid journal configuration")
            db.execute("BEGIN IMMEDIATE")
            if create:
                self._initialize()
            self._verify()
            db.execute("COMMIT")
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            if self._connection is not None:
                self._connection.close()
            self._connection = None
            self._key = b""
            raise PersistenceError("state open failed") from None

    def _mac(self, domain: bytes, *parts: bytes) -> bytes:
        return hmac.digest(self._key, _frame(b"quarantine-state-v1", domain, *parts), "sha256")

    def _row_mac(self, identity: bytes, namespace: str, record_id: str, version: int, payload: bytes) -> bytes:
        # Stream the payload into HMAC to avoid another payload-sized framing copy.
        digest = hmac.new(self._key, digestmod=hashlib.sha256)
        digest.update(_frame(b"quarantine-state-v1", b"row", identity, namespace.encode("ascii"), record_id.encode("ascii"), version.to_bytes(8, "big")))
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
        return digest.digest()

    def _catalog_mac(self, identity: bytes, catalog: dict) -> bytes:
        digest = hmac.new(self._key, _frame(b"quarantine-state-v1", b"catalog", identity, len(catalog).to_bytes(8, "big")), hashlib.sha256)
        for (namespace, record_id), (version, mac) in sorted(catalog.items()):
            digest.update(_frame(namespace.encode("ascii"), record_id.encode("ascii"), version.to_bytes(8, "big"), mac))
        return digest.digest()

    def _initialize(self) -> None:
        db = self._connection
        db.execute(f"PRAGMA application_id={_APPLICATION}")
        db.execute(f"PRAGMA user_version={_FORMAT}")
        for sql in _SCHEMA.values():
            db.execute(sql)
        identity = secrets.token_bytes(32)
        db.execute("INSERT INTO metadata VALUES (1, ?, ?, ?, ?)", (identity, _FORMAT, self._mac(b"metadata", identity, _FORMAT.to_bytes(8, "big")), self._catalog_mac(identity, {})))

    def _verify(self) -> tuple[bytes, dict]:
        """Authenticate a locked snapshot before exposing any record or absence.

        SQL length/count probes precede fetching variable-length fields. Payloads
        are authenticated one at a time, never accumulated for the whole DB.
        """
        db = self._connection
        if db.execute("PRAGMA application_id").fetchone() != (_APPLICATION,) or db.execute("PRAGMA user_version").fetchone() != (_FORMAT,):
            raise PersistenceError("invalid state format")
        if db.execute("SELECT count(*) FROM (SELECT 1 FROM sqlite_schema LIMIT 3)").fetchone()[0] != 2:
            raise PersistenceError("invalid state schema")
        if db.execute("SELECT 1 FROM sqlite_schema WHERE length(CAST(type AS BLOB)) > 16 OR length(CAST(name AS BLOB)) > 32 OR length(CAST(tbl_name AS BLOB)) > 32 OR length(CAST(sql AS BLOB)) > 1024 LIMIT 1").fetchone():
            raise PersistenceError("invalid state schema")
        schema = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema").fetchall()
        if sorted(schema) != sorted(("table", name, name, sql) for name, sql in _SCHEMA.items()):
            raise PersistenceError("invalid state schema")
        if db.execute("SELECT count(*) FROM (SELECT 1 FROM metadata LIMIT 2)").fetchone()[0] != 1:
            raise PersistenceError("invalid state metadata")
        if db.execute("SELECT 1 FROM metadata WHERE singleton != 1 OR format != 1 OR typeof(identity) != 'blob' OR length(identity) != 32 OR typeof(mac) != 'blob' OR length(mac) != 32 OR typeof(catalog) != 'blob' OR length(catalog) != 32 LIMIT 1").fetchone():
            raise PersistenceError("invalid state metadata")
        identity, mac, manifest = db.execute("SELECT identity, mac, catalog FROM metadata").fetchone()
        if not hmac.compare_digest(mac, self._mac(b"metadata", identity, _FORMAT.to_bytes(8, "big"))):
            raise PersistenceError("state authentication failed")
        if db.execute("SELECT count(*) FROM (SELECT 1 FROM records LIMIT 4097)").fetchone()[0] > _MAX_RECORDS:
            raise PersistenceError("state capacity exceeded")
        if db.execute("SELECT 1 FROM records WHERE typeof(namespace) != 'text' OR length(CAST(namespace AS BLOB)) NOT BETWEEN 1 AND 256 OR typeof(record_id) != 'text' OR length(CAST(record_id AS BLOB)) NOT BETWEEN 1 AND 256 OR typeof(version) != 'integer' OR version < 1 OR typeof(payload) != 'blob' OR length(payload) > 16777216 OR typeof(mac) != 'blob' OR length(mac) != 32 LIMIT 1").fetchone():
            raise PersistenceError("invalid state record")
        catalog = {}
        for namespace, record_id, version, payload, mac in db.execute("SELECT namespace, record_id, version, payload, mac FROM records"):
            validate_identifier(namespace)
            validate_identifier(record_id)
            if not hmac.compare_digest(mac, self._row_mac(identity, namespace, record_id, version, payload)):
                raise PersistenceError("state authentication failed")
            catalog[namespace, record_id] = (version, mac)
        if not hmac.compare_digest(manifest, self._catalog_mac(identity, catalog)):
            raise PersistenceError("state authentication failed")
        return identity, catalog

    def transaction(self) -> "_TransactionContext":
        """Create a context yielding a host-only ``StateTransaction``.

        Enter and finalize it on one thread. Returned records remain tentative
        until context exit commits; never perform effects or await inside it.

        A cross-thread exit admitted while active poisons the transaction but
        leaves owner-thread rollback available. Once owner finalization starts,
        new invalidations reject without cancelling commit. The owner must still
        finalize the context; thread abandonment is unsupported.
        """
        return _TransactionContext(self)

    @contextmanager
    def _transaction(self) -> Iterator["StateTransaction"]:
        if not self._lock.acquire(timeout=1):
            raise PersistenceError("state busy")
        tx = None
        try:
            if self._connection is None or self._active is not None:
                raise PersistenceError("state unavailable")
            db = self._connection
            try:
                db.execute("BEGIN IMMEDIATE")
                identity, catalog = self._verify()
                tx = StateTransaction(self, identity, catalog)
                self._active = tx
                yield tx
                if tx._failed:
                    raise PersistenceError("transaction failed")
                db.execute("UPDATE metadata SET catalog=? WHERE singleton=1", (self._catalog_mac(identity, tx._catalog),))
                db.execute("COMMIT")
            except BaseException as error:
                try:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                except sqlite3.Error:
                    db.close()
                    self._connection = None
                    self._key = b""
                if isinstance(error, sqlite3.Error):
                    raise PersistenceError("state transaction failed") from None
                if tx is None and isinstance(error, (ValueError, TypeError, OverflowError)):
                    raise PersistenceError("state verification failed") from None
                raise
        finally:
            try:
                if tx is not None:
                    tx._end()
            finally:
                if tx is not None:
                    self._active = None
                self._lock.release()

    def close(self) -> None:
        if not self._lock.acquire(timeout=1):
            raise PersistenceError("state busy")
        try:
            if self._active is not None:
                raise PersistenceError("transaction active")
            if self._connection is not None:
                try:
                    self._connection.close()
                except sqlite3.Error:
                    raise PersistenceError("state close failed") from None
                finally:
                    self._connection = None
                    self._key = b""
        finally:
            self._lock.release()

    def __enter__(self) -> "SQLiteState":
        if not self._lock.acquire(timeout=1):
            raise PersistenceError("state busy")
        try:
            if self._connection is None:
                raise PersistenceError("state unavailable")
            return self
        finally:
            self._lock.release()

    def __exit__(self, *exc: object) -> None:
        self.close()


class _TransactionContext:
    """Check ownership before resuming the private transaction generator.

    Raising inside that generator on a foreign thread would close it and run
    its finally block, losing the owner's rollback/release path. This explicit
    outer lifecycle rejects misuse without advancing or closing the generator.
    """

    def __init__(self, state: SQLiteState):
        self._context = state._transaction()
        self._owner = None
        self._tx = None
        self._started = False
        self._finished = False

    def __enter__(self) -> "StateTransaction":
        if self._started:
            raise PersistenceError("transaction unavailable")
        self._started = True
        self._owner = threading.current_thread()
        self._tx = self._context.__enter__()
        return self._tx

    def __exit__(self, exc_type, exc, traceback) -> bool:
        if self._tx is None or self._finished:
            raise PersistenceError("transaction unavailable")
        if threading.current_thread() is not self._owner:
            self._tx.invalidate()
            raise PersistenceError("transaction owner required")
        self._tx._begin_finalization()
        try:
            return self._context.__exit__(exc_type, exc, traceback)
        finally:
            self._finished = True


class StateTransaction:
    """Host-only authenticated snapshot held under SQLite's lock until exit.

    Obtain instances only through ``SQLiteState.transaction()``; do not call
    this constructor. Domain operations must invalidate on failure before
    re-raising, so catching their error cannot commit earlier domain writes.
    """

    def __init__(self, state: SQLiteState, identity: bytes, catalog: dict):
        self._state = state
        self._identity = identity
        self._catalog = catalog
        self._thread = threading.current_thread()
        self._lifecycle_lock = threading.Lock()
        self._phase = "active"
        self._failed = False

    @contextmanager
    def _lifecycle(self) -> Iterator[None]:
        # Only lifecycle flags are protected here, never SQLite I/O or callbacks.
        if not self._lifecycle_lock.acquire(timeout=1):
            raise PersistenceError("transaction busy")
        try:
            yield
        finally:
            self._lifecycle_lock.release()

    def _begin_finalization(self) -> None:
        with self._lifecycle():
            if self._phase != "active" or threading.current_thread() is not self._thread:
                raise PersistenceError("transaction unavailable")
            # Linearization boundary: _failed cannot change after this point.
            self._phase = "finalizing"

    def _end(self) -> None:
        with self._lifecycle():
            self._phase = "ended"

    def _poison(self) -> bool:
        with self._lifecycle():
            if self._phase != "active":
                return False
            self._failed = True
            return True

    def invalidate(self) -> None:
        """Irreversibly fail this transaction without rolling back or unlocking.

        Owner calls are idempotent even after a storage failure. Foreign-thread
        calls admitted while active poison and reject; only the owner may
        finalize the context. Normal owner exit then rolls back and raises
        ``PersistenceError``. Calls after the synchronized start of finalization
        reject as unavailable without poisoning or promising cancellation of
        commit. Ended instances likewise reject without affecting later work.
        """
        if not self._poison():
            raise PersistenceError("transaction unavailable")
        if threading.current_thread() is not self._thread:
            raise PersistenceError("transaction owner required")

    def _check(self, namespace: str, record_id: str) -> None:
        with self._lifecycle():
            if self._phase != "active" or self._failed or threading.current_thread() is not self._thread:
                raise PersistenceError("transaction unavailable")
        validate_identifier(namespace)
        validate_identifier(record_id)

    def get(self, namespace: str, record_id: str) -> StoredRecord | None:
        try:
            self._check(namespace, record_id)
            # The catalog was verified under BEGIN IMMEDIATE. No other writer
            # can change this snapshot; local writes maintain it in memory.
            row = self._state._connection.execute("SELECT version, payload FROM records WHERE namespace=? AND record_id=?", (namespace, record_id)).fetchone()
            return None if row is None else StoredRecord(*row)
        except (sqlite3.Error, ValueError, TypeError, OverflowError):
            self._poison()
            raise PersistenceError("state read failed") from None
        except BaseException:
            self._poison()
            raise

    def put(self, namespace: str, record_id: str, payload: bytes, *, expected_version: int | None) -> StoredRecord:
        try:
            self._check(namespace, record_id)
            if expected_version is not None and not _version(expected_version):
                raise PersistenceError("invalid expected version")
            old = self._catalog.get((namespace, record_id))
            if (expected_version is None and old is not None) or (expected_version is not None and (old is None or old[0] != expected_version)):
                raise ConflictError("state version conflict")
            if old is None and len(self._catalog) >= _MAX_RECORDS:
                raise PersistenceError("state capacity exceeded")
            record = StoredRecord(1 if old is None else old[0] + 1, payload)
            mac = self._state._row_mac(self._identity, namespace, record_id, record.version, payload)
            db = self._state._connection
            if old is None:
                db.execute("INSERT INTO records VALUES (?, ?, ?, ?, ?)", (namespace, record_id, record.version, payload, mac))
            else:
                db.execute("UPDATE records SET version=?, payload=?, mac=? WHERE namespace=? AND record_id=?", (record.version, payload, mac, namespace, record_id))
            self._catalog[namespace, record_id] = (record.version, mac)
            return record
        except ConflictError:
            self._poison()
            raise
        except (sqlite3.Error, ValueError, TypeError, OverflowError):
            self._poison()
            raise PersistenceError("state write failed") from None
        except BaseException:
            self._poison()
            raise
