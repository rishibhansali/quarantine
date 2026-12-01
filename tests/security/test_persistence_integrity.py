"""Offline tampering must fail closed, without pretending to prevent full replay."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from quarantine_ifc.persistence import SQLiteState, StoredRecord, PersistenceError

KEY = b"k" * 32


def seeded(path):
    with SQLiteState(path, key=KEY, create=True) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"original", expected_version=None)
            tx.put("n", "b", b"second", expected_version=None)


@pytest.mark.parametrize("sql", [
    "UPDATE records SET payload=x'00' WHERE record_id='a'",
    "UPDATE records SET mac=zeroblob(32) WHERE record_id='a'",
    "UPDATE records SET version=2 WHERE record_id='a'",
    "UPDATE records SET record_id='c' WHERE record_id='a'",
    "UPDATE records SET namespace='other' WHERE record_id='a'",
    "DELETE FROM records WHERE record_id='a'",
    "UPDATE metadata SET catalog=zeroblob(32)",
    "UPDATE metadata SET identity=zeroblob(32)",
    "UPDATE metadata SET mac=zeroblob(32)",
    "DELETE FROM metadata",
    "PRAGMA user_version=2",
    "PRAGMA application_id=0",
    "CREATE TABLE unknown (a)",
    "CREATE VIEW unknown AS SELECT * FROM records",
    "CREATE TRIGGER unknown AFTER INSERT ON records BEGIN DELETE FROM records; END",
])
def test_offline_tampering_rejected(tmp_path, sql):
    path = tmp_path / "state"
    seeded(path)
    with sqlite3.connect(path) as raw:
        raw.execute(sql)
    with pytest.raises(PersistenceError) as caught:
        SQLiteState(path, key=KEY)
    assert str(path) not in str(caught.value)
    assert "original" not in str(caught.value)


def test_individual_replay_and_transplant_rejected(tmp_path):
    path, other = tmp_path / "state", tmp_path / "other"
    seeded(path)
    seeded(other)
    with sqlite3.connect(path) as raw:
        old = raw.execute("SELECT payload, version, mac FROM records WHERE record_id='a'").fetchone()
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"new", expected_version=1)
    for target in (path, other):
        with sqlite3.connect(target) as raw:
            raw.execute("UPDATE records SET payload=?, version=?, mac=? WHERE record_id='a'", old)
        with pytest.raises(PersistenceError):
            SQLiteState(target, key=KEY)


def test_whole_snapshot_replay_is_outside_integrity_guarantee(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    snapshot = path.read_bytes()
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"new", expected_version=1)
    path.write_bytes(snapshot)
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            assert tx.get("n", "a") == StoredRecord(1, b"original")


@pytest.mark.parametrize("version,payload", [(True, b"x"), (0, b"x"), (2**63, b"x"), (1, bytearray(b"x")), (1, b"x" * (16*1024*1024+1))])
def test_strict_record(version, payload):
    with pytest.raises(PersistenceError):
        StoredRecord(version, payload)


def test_immutable_record():
    record = StoredRecord(1, b"secret")
    with pytest.raises(FrozenInstanceError):
        record.version = 2


@pytest.mark.parametrize("operation", [
    lambda tx: tx.get("bad space", "a"),
    lambda tx: tx.get("n", 1),
    lambda tx: tx.put("n", "bad space", b"x", expected_version=None),
    lambda tx: tx.put("n", "b", bytearray(b"x"), expected_version=None),
    lambda tx: tx.put("n", "b", b"x" * (16*1024*1024+1), expected_version=None),
    lambda tx: tx.put("n", "missing", b"x", expected_version=1),
])
def test_invalid_operation_poisons_transaction(tmp_path, operation):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "a", b"discard", expected_version=None)
                with pytest.raises(PersistenceError):
                    operation(tx)
        with state.transaction() as tx:
            assert tx.get("n", "a") is None


def test_cross_thread_transaction_poison(tmp_path):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "a", b"discard", expected_version=None)
                with ThreadPoolExecutor(1) as pool:
                    with pytest.raises(PersistenceError):
                        pool.submit(tx.get, "n", "a").result(timeout=5)
        with state.transaction() as tx:
            assert tx.get("n", "a") is None


def test_permissions_symlinks_and_special_paths(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    link = tmp_path / "link"
    link.symlink_to(path)
    for candidate in (link, Path(":memory:"), Path("file:state?mode=memory")):
        with pytest.raises(PersistenceError):
            SQLiteState(candidate, key=KEY)
    path.chmod(0o640)
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)
    path.chmod(0o600)
    tmp_path.chmod(0o750)
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)
    assert tmp_path.stat().st_mode & 0o777 == 0o750


def test_lock_timeout_and_recovery(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    with SQLiteState(path, key=KEY) as state, sqlite3.connect(path) as raw:
        raw.execute("BEGIN IMMEDIATE")
        with pytest.raises(PersistenceError):
            with state.transaction():
                pass
        raw.rollback()
        with state.transaction() as tx:
            assert tx.get("n", "a").payload == b"original"


@pytest.mark.parametrize("sql", [
    "UPDATE records SET payload=zeroblob(16777217)",
    "UPDATE records SET mac=zeroblob(1000000)",
    "UPDATE records SET namespace=replace(hex(zeroblob(1000)), '0', 'a')",
    "UPDATE metadata SET catalog=zeroblob(1000000)",
    "UPDATE metadata SET identity=zeroblob(1000000)",
])
def test_oversized_disk_fields_rejected(tmp_path, sql):
    path = tmp_path / "state"
    seeded(path)
    with sqlite3.connect(path) as raw:
        raw.execute(sql)
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)


def test_capacity_and_max_payload(tmp_path):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with state.transaction() as tx:
            for number in range(4096):
                tx.put("n", str(number), b"", expected_version=None)
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "overflow", b"", expected_version=None)
        large = b"x" * (16 * 1024 * 1024)
        with state.transaction() as tx:
            tx.put("n", "0", large, expected_version=1)
        with state.transaction() as tx:
            assert tx.get("n", "0").payload == large


def test_open_instance_revalidates_before_missing_read(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    with SQLiteState(path, key=KEY) as state:
        with sqlite3.connect(path) as raw:
            raw.execute("DELETE FROM records")
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.get("n", "missing")
    with sqlite3.connect(path) as raw:
        assert raw.execute("SELECT count(*) FROM records").fetchone() == (0,)


def test_commit_lock_failure_rolls_back_all_writes(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    with SQLiteState(path, key=KEY) as state, sqlite3.connect(path) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM records").fetchall()
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "a", b"discard", expected_version=1)
                tx.put("n", "c", b"discard", expected_version=None)
        reader.rollback()
        with state.transaction() as tx:
            assert tx.get("n", "a").payload == b"original"
            assert tx.get("n", "c") is None


def test_uninitialized_file_is_not_reset(tmp_path):
    path = tmp_path / "state"
    path.touch(mode=0o600)
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)
    assert path.read_bytes() == b""


def test_unexpected_journal_mode_is_not_silently_migrated(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    with sqlite3.connect(path) as raw:
        assert raw.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)
    with sqlite3.connect(path) as raw:
        assert raw.execute("PRAGMA journal_mode").fetchone() == ("wal",)


def test_capacity_on_disk_is_checked_before_authentication(tmp_path):
    path = tmp_path / "state"
    seeded(path)
    with sqlite3.connect(path) as raw:
        raw.executemany("INSERT INTO records VALUES ('extra', ?, 1, x'', zeroblob(32))", [(str(i),) for i in range(4095)])
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)


def test_max_version_can_be_read_but_not_incremented(tmp_path):
    # Independent protocol fixture: a caller with the key can sign state.
    import hashlib
    import hmac
    def frame(*parts):
        return b"".join(len(part).to_bytes(8, "big") + part for part in parts)
    path = tmp_path / "state"
    SQLiteState(path, key=KEY, create=True).close()
    maximum = (2**63 - 1).to_bytes(8, "big")
    with sqlite3.connect(path) as raw:
        identity = raw.execute("SELECT identity FROM metadata").fetchone()[0]
        mac = hmac.digest(KEY, frame(b"quarantine-state-v1", b"row", identity, b"n", b"a", maximum, b"payload"), "sha256")
        catalog = hmac.digest(KEY, frame(b"quarantine-state-v1", b"catalog", identity, (1).to_bytes(8, "big")) + frame(b"n", b"a", maximum, mac), "sha256")
        raw.execute("INSERT INTO records VALUES ('n', 'a', ?, ?, ?)", (2**63 - 1, b"payload", mac))
        raw.execute("UPDATE metadata SET catalog=?", (catalog,))
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            assert tx.get("n", "a").version == 2**63 - 1
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "a", b"new", expected_version=2**63 - 1)
        with state.transaction() as tx:
            assert tx.get("n", "a").payload == b"payload"
