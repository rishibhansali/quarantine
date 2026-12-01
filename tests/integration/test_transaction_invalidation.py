"""Domain failures abort caller-owned transactions without taking over cleanup."""

from concurrent.futures import ThreadPoolExecutor
import sqlite3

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
