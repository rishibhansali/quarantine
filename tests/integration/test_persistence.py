"""Real-file transaction, lifetime, and recovery contracts."""
from pathlib import Path
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

import pytest

from quarantine_ifc.persistence import SQLiteState, StoredRecord, PersistenceError

KEY = b"k" * 32


def test_create_reopen_and_atomic_updates(tmp_path):
    path = tmp_path / "state.db"
    with SQLiteState(path, key=KEY, create=True) as state:
        with state.transaction() as tx:
            assert tx.get("runs", "a") is None
            assert tx.put("runs", "a", b"secret", expected_version=None) == StoredRecord(1, b"secret")
            tx.put("runs", "b", b"other", expected_version=None)
        with pytest.raises(RuntimeError):
            with state.transaction() as tx:
                tx.put("runs", "a", b"discard", expected_version=1)
                tx.put("runs", "b", b"discard", expected_version=1)
                raise RuntimeError("abort")
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            assert tx.get("runs", "a") == StoredRecord(1, b"secret")
            assert tx.get("runs", "b") == StoredRecord(1, b"other")
            assert tx.put("runs", "a", b"next", expected_version=1).version == 2
    assert path.stat().st_mode & 0o777 == 0o600
    assert "secret" not in repr(StoredRecord(1, b"secret"))


@pytest.mark.parametrize("expected", [None, 2, True, 0, -1, 2**63])
def test_conflict_poisons_even_when_caught(tmp_path, expected):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"old", expected_version=None)
        with pytest.raises(PersistenceError):
            with state.transaction() as tx:
                tx.put("n", "b", b"discard", expected_version=None)
                with pytest.raises(PersistenceError):
                    tx.put("n", "a", b"discard", expected_version=expected)
        with state.transaction() as tx:
            assert tx.get("n", "b") is None
            assert tx.get("n", "a").payload == b"old"


def test_lifetime_and_nested(tmp_path):
    state = SQLiteState(tmp_path / "state", key=KEY, create=True)
    with state.transaction() as tx:
        with pytest.raises(PersistenceError):
            with state.transaction():
                pass
    with pytest.raises(PersistenceError):
        tx.get("n", "a")
    state.close()
    state.close()
    with pytest.raises(PersistenceError):
        with state.transaction():
            pass


def test_missing_existing_wrong_key(tmp_path):
    path = tmp_path / "state"
    with pytest.raises(PersistenceError):
        SQLiteState(path, key=KEY)
    assert not path.exists()
    SQLiteState(path, key=KEY, create=True).close()
    for kwargs in ({"key": KEY, "create": True}, {"key": b"w" * 32}, {"key": b""}):
        with pytest.raises(PersistenceError):
            SQLiteState(path, **kwargs)


def test_independent_connections_serialize_version_race(tmp_path):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"old", expected_version=None)
    barrier = Barrier(2)
    def update(payload):
        with SQLiteState(path, key=KEY) as state:
            barrier.wait(timeout=10)
            try:
                with state.transaction() as tx:
                    tx.put("n", "a", payload, expected_version=1)
                return True
            except PersistenceError:
                return False
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(update, [b"one", b"two"]))
    assert sorted(results) == [False, True]
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            assert tx.get("n", "a").version == 2


def test_abrupt_exit_and_fresh_process_reopen(tmp_path):
    path = tmp_path / "state"
    with SQLiteState(path, key=KEY, create=True) as state:
        with state.transaction() as tx:
            tx.put("n", "a", b"old", expected_version=None)
    prefix = "from pathlib import Path; from quarantine_ifc.persistence import SQLiteState; import os,sys\ns=SQLiteState(Path(sys.argv[1]),key=b'k'*32)\n"
    crash = prefix + "with s.transaction() as tx:\n tx.put('n','a',b'x'*4194304,expected_version=1)\n os._exit(23)\n"
    assert subprocess.run([sys.executable, "-c", crash, str(path)]).returncode == 23
    check = prefix + "with s.transaction() as tx:\n assert tx.get('n','a').payload == b'old'\n tx.put('n','a',b'committed',expected_version=1)\ns.close()\n"
    subprocess.run([sys.executable, "-c", check, str(path)], check=True)
    with SQLiteState(path, key=KEY) as state:
        with state.transaction() as tx:
            assert tx.get("n", "a") == StoredRecord(2, b"committed")


def test_close_does_not_deadlock_with_transaction_thread(tmp_path):
    state = SQLiteState(tmp_path / "state", key=KEY, create=True)
    active, release = Event(), Event()
    def hold():
        with state.transaction():
            active.set()
            assert release.wait(timeout=5)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(hold)
        assert active.wait(timeout=5)
        try:
            with pytest.raises(PersistenceError):
                state.close()
        finally:
            release.set()
        future.result(timeout=5)
    state.close()


def test_same_instance_concurrent_transactions(tmp_path):
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        barrier = Barrier(2)
        def insert(record_id):
            barrier.wait(timeout=5)
            with state.transaction() as tx:
                tx.put("n", record_id, b"committed", expected_version=None)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(insert, ["a", "b"]))
        with state.transaction() as tx:
            assert tx.get("n", "a").payload == tx.get("n", "b").payload == b"committed"


def test_creation_mode_is_0600_even_under_restrictive_umask(tmp_path):
    script = "from pathlib import Path; import os,sys; from quarantine_ifc.persistence import SQLiteState; os.umask(0o777); p=Path(sys.argv[1]); SQLiteState(p,key=b'k'*32,create=True).close(); assert p.stat().st_mode & 0o777 == 0o600"
    subprocess.run([sys.executable, "-c", script, str(tmp_path / "state")], check=True)
