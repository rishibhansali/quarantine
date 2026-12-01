"""Domain failures abort caller-owned transactions without taking over cleanup."""

from concurrent.futures import ThreadPoolExecutor
from queue import Queue
import sqlite3
from threading import Event
from time import monotonic

import pytest

from quarantine_ifc.persistence import PersistenceError, SQLiteState


KEY = b"k" * 32


def test_public_transaction_type_is_yielded_by_state(tmp_path):
    from quarantine_ifc.persistence import StateTransaction

    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with state.transaction() as tx:
            assert isinstance(tx, StateTransaction)
            tx.put("n", "kept", b"committed", expected_version=None)
        with state.transaction() as tx:
            assert tx.get("n", "kept").payload == b"committed"


def test_invalidate_rolls_back_writes_only_at_owner_exit(tmp_path):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with pytest.raises(PersistenceError) as caught:
            with state.transaction() as tx:
                tx.put("n", "discard", b"synthetic-secret", expected_version=None)
                assert tx.invalidate() is None
                # Invalidation must retain SQLite's write lock until owner exit.
                with sqlite3.connect(path, timeout=0) as contender:
                    with pytest.raises(sqlite3.OperationalError):
                        contender.execute("BEGIN IMMEDIATE")
                with pytest.raises(PersistenceError):
                    state.close()
        assert "synthetic-secret" not in str(caught.value)
        assert str(path) not in str(caught.value)
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get("n", "discard") is None


def test_caught_domain_error_invalidates_prior_writes(tmp_path):
    class DomainError(ValueError):
        pass

    def reject_approval(tx):
        try:
            raise DomainError("synthetic-sensitive-domain-detail")
        except DomainError:
            tx.invalidate()
            raise

    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with pytest.raises(PersistenceError) as caught:
            with state.transaction() as tx:
                tx.put("budget", "held", b"reservation", expected_version=None)
                with pytest.raises(DomainError):
                    reject_approval(tx)
        assert "synthetic-sensitive-domain-detail" not in str(caught.value)
        with state.transaction() as tx:
            assert tx.get("budget", "held") is None


def test_repeated_invalidation_rejects_get_and_put(tmp_path):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "discard", b"before", expected_version=None)
                assert tx.invalidate() is None
                assert tx.invalidate() is None
                with pytest.raises(PersistenceError):
                    tx.get("n", "discard")
                with pytest.raises(PersistenceError):
                    tx.put("n", "other", b"after", expected_version=None)
                assert tx.invalidate() is None
        with state.transaction() as tx:
            assert tx.get("n", "discard") is None
            assert tx.get("n", "other") is None


@pytest.mark.parametrize("failed_operation", ["get", "put"])
def test_invalidate_after_storage_failure_is_idempotent(tmp_path, failed_operation):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "discard", b"before", expected_version=None)
                with pytest.raises(PersistenceError):
                    if failed_operation == "get":
                        tx.get("invalid namespace", "a")
                    else:
                        tx.put("n", "discard", b"conflict", expected_version=None)
                assert tx.invalidate() is None
                assert tx.invalidate() is None
        with state.transaction() as tx:
            assert tx.get("n", "discard") is None


def test_foreign_invalidation_poison_preserves_owner_cleanup(tmp_path):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with ThreadPoolExecutor(1) as pool:
            with pytest.raises(PersistenceError):
                with state.transaction() as tx:
                    tx.put("n", "discard", b"synthetic-secret", expected_version=None)
                    for _ in range(2):
                        with pytest.raises(PersistenceError) as caught:
                            pool.submit(tx.invalidate).result(timeout=3)
                        assert "synthetic-secret" not in str(caught.value)
                        assert str(path) not in str(caught.value)
                    # Foreign rejection must poison even when the owner catches it.
                    with pytest.raises(PersistenceError):
                        tx.get("n", "discard")
                    assert tx.invalidate() is None

            def use_after_owner_exit():
                with state.transaction() as fresh:
                    assert fresh.get("n", "discard") is None
                    fresh.put("n", "kept", b"committed", expected_version=None)

            pool.submit(use_after_owner_exit).result(timeout=3)
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get("n", "discard") is None
            assert tx.get("n", "kept").payload == b"committed"


@pytest.mark.parametrize("invalidated", [False, True])
def test_ended_transaction_cannot_invalidate_new_transaction(tmp_path, invalidated):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        if invalidated:
            with pytest.raises(PersistenceError):
                with state.transaction() as ended:
                    ended.invalidate()
        else:
            with state.transaction() as ended:
                pass
        with state.transaction() as fresh:
            fresh.put("n", "kept", b"committed", expected_version=None)
            with pytest.raises(PersistenceError):
                ended.invalidate()
            with ThreadPoolExecutor(1) as pool:
                with pytest.raises(PersistenceError):
                    pool.submit(ended.invalidate).result(timeout=3)
            assert fresh.get("n", "kept").payload == b"committed"
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as fresh:
            assert fresh.get("n", "kept").payload == b"committed"


def _misuse(tx, context, operation):
    """Exercise each public path that can poison an active transaction."""
    try:
        if operation == "invalidate":
            tx.invalidate()
        elif operation == "exit":
            context.__exit__(None, None, None)
        elif operation == "get":
            tx.get("n", "kept")
        else:
            tx.put("n", "other", b"unexpected", expected_version=None)
    except PersistenceError as error:
        return str(error)
    return None


@pytest.mark.parametrize("operation", ["invalidate", "exit", "get", "put"])
def test_foreign_failure_before_finalization_forces_rollback(tmp_path, operation):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with ThreadPoolExecutor(1) as pool:
            with pytest.raises(PersistenceError):
                context = state.transaction()
                with context as tx:
                    tx.put("n", "kept", b"discard", expected_version=None)
                    assert pool.submit(_misuse, tx, context, operation).result(timeout=3)
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get("n", "kept") is None


@pytest.mark.parametrize("operation", ["invalidate", "exit", "get", "put"])
@pytest.mark.parametrize("statement", ["UPDATE metadata", "COMMIT"])
def test_foreign_failure_after_finalization_does_not_poison(tmp_path, operation, statement):
    path = tmp_path / "state"
    reached, release = Event(), Event()
    handles = Queue()
    timeouts = []

    def pause(sql):
        if sql.startswith(statement):
            reached.set()
            if not release.wait(timeout=5):
                timeouts.append(sql)

    with SQLiteState(path, key=KEY, create=True) as state:
        # SQLite tracing pauses real finalization I/O, after its commit decision.
        state._connection.set_trace_callback(pause)

        def owner():
            context = state.transaction()
            with context as tx:
                tx.put("n", "kept", b"committed", expected_version=None)
                handles.put((context, tx))

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(owner)
            try:
                assert reached.wait(timeout=3)
                context, tx = handles.get(timeout=1)
                error = _misuse(tx, context, operation)
                # Observe the failure flag because a late poison previously
                # claimed cancellation even though the row was then committed.
                poisoned = tx._failed
            finally:
                release.set()
                future.result(timeout=3)
                state._connection.set_trace_callback(None)
        assert error is not None
        if operation in ("invalidate", "exit"):
            assert error == "transaction unavailable"
        assert poisoned is False
        assert not timeouts
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get("n", "kept").payload == b"committed"
            assert tx.get("n", "other") is None


def test_owner_invalidation_during_commit_rejects_unavailable(tmp_path):
    attempts = []
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        context = state.transaction()
        with context as tx:
            tx.put("n", "kept", b"committed", expected_version=None)

            def during_commit(sql):
                if sql == "COMMIT":
                    attempts.append(_misuse(tx, context, "invalidate"))

            state._connection.set_trace_callback(during_commit)
        state._connection.set_trace_callback(None)
        assert attempts == ["transaction unavailable"]
        assert tx._failed is False
        with state.transaction() as fresh:
            assert fresh.get("n", "kept").payload == b"committed"


@pytest.mark.parametrize("operation", ["invalidate", "exit", "get", "put"])
def test_reader_delayed_commit_rejects_late_poison(tmp_path, operation):
    path = tmp_path / "state"
    committing = Event()
    handles = Queue()
    with SQLiteState(path, key=KEY, create=True) as state:
        state._connection.set_trace_callback(
            lambda sql: committing.set() if sql == "COMMIT" else None
        )
        # Retain a real SHARED read lock; the writer can modify but cannot commit.
        with sqlite3.connect(path, isolation_level=None) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT count(*) FROM records").fetchone()

            def owner():
                context = state.transaction()
                with context as tx:
                    tx.put("n", "kept", b"committed", expected_version=None)
                    handles.put((context, tx))

            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(owner)
                try:
                    assert committing.wait(timeout=3)
                    # A new reader being denied proves COMMIT reached PENDING,
                    # not merely that its trace callback ran before SQLite I/O.
                    deadline = monotonic() + 0.75
                    with sqlite3.connect(path, timeout=0) as probe:
                        while True:
                            try:
                                probe.execute("SELECT count(*) FROM records").fetchone()
                            except sqlite3.OperationalError as error:
                                assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY
                                break
                            assert monotonic() < deadline, "writer never reached pending commit"
                    assert not future.done()
                    context, tx = handles.get(timeout=1)
                    error = _misuse(tx, context, operation)
                    poisoned = tx._failed
                finally:
                    reader.execute("ROLLBACK")
                    future.result(timeout=3)
                    state._connection.set_trace_callback(None)
                assert error is not None
                if operation in ("invalidate", "exit"):
                    assert error == "transaction unavailable"
                assert poisoned is False
        with state.transaction() as tx:
            assert tx.get("n", "kept").payload == b"committed"
    with SQLiteState(path, key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert tx.get("n", "kept").payload == b"committed"
