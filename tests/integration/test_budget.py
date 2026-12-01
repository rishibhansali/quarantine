"""Budget transitions and durability against real, owner-private SQLite files."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import subprocess
import sys
from threading import Barrier

import pytest

from quarantine_ifc.persistence import SQLiteState, PersistenceError, ConflictError

NOW = datetime(2026, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)
KEY = b"k" * 32
HASH = "a" * 64


@pytest.fixture
def world(tmp_path):
    from quarantine_ifc.budgets import BudgetStore, BudgetLimits, BudgetAmount, BudgetError
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        store = BudgetStore()
        with state.transaction() as tx:
            store.create(tx, run_id="run", limits=BudgetLimits(3, 10, 100, 80, 60), now=NOW)
        yield state, store, BudgetAmount, BudgetError


def reserve(world, name="attempt", amount=None, now=NOW, run="run"):
    state, store, Amount, _ = world
    with state.transaction() as tx:
        return store.reserve(tx, run_id=run, reservation_id=name, request_hash=HASH,
                             amount=amount or Amount(1, 40, 30, 20), now=now)


def transition(world, method, **kwargs):
    state, store, _, _ = world
    args = dict(run_id="run", reservation_id="attempt", request_hash=HASH, now=NOW)
    args.update(kwargs)
    with state.transaction() as tx:
        return getattr(store, method)(tx, **args)


def read(world):
    state, store, _, _ = world
    with state.transaction() as tx:
        return store.get(tx, run_id="run")


def test_partial_settlement_and_unused_headroom(world):
    _, _, Amount, _ = world
    row = reserve(world)
    assert row.state == "reserved" and row.version == 1
    assert transition(world, "start").state == "in_flight"
    row = transition(world, "settle", accounted=Amount(1, 10, 5, 2))
    assert row.state == "settled" and row.version == 3
    budget = read(world)
    assert budget.spent == Amount(1, 10, 5, 2)
    assert budget.reserved == Amount(0, 0, 0, 0)
    assert budget.deadline == NOW + timedelta(seconds=10)
    assert budget.version == 4
    reserve(world, "next", Amount(2, 90, 75, 58))
    assert read(world).reserved == Amount(2, 90, 75, 58)


@pytest.mark.parametrize("field", range(4))
def test_each_limit_denies_one_unit_over_and_rolls_back(world, field):
    state, store, Amount, Error = world
    values = [3, 100, 80, 60]
    values[field] += 1
    before = read(world)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"prior", expected_version=None)
            with pytest.raises(Error):
                store.reserve(tx, run_id="run", reservation_id="attempt", request_hash=HASH,
                              amount=Amount(*values), now=NOW)
    assert read(world) == before
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None


@pytest.mark.parametrize("initial,method", [
    ("reserved", "settle"), ("in_flight", "release"), ("in_flight", "start"),
    ("released", "release"), ("released", "start"), ("released", "settle"),
    ("settled", "start"), ("settled", "release"), ("settled", "settle"),
])
def test_illegal_edges_preserve_balances(world, initial, method):
    _, _, Amount, Error = world
    reserve(world)
    if initial in ("in_flight", "settled"):
        transition(world, "start")
    if initial == "released":
        transition(world, "release")
    if initial == "settled":
        transition(world, "settle", accounted=Amount(1, 20, 10, 2))
    before = read(world)
    args = {"accounted": Amount(1, 0, 0, 0)} if method == "settle" else {}
    with pytest.raises(Error):
        transition(world, method, **args)
    assert read(world) == before


@pytest.mark.parametrize("terminal", [None, "release", "settle"])
def test_duplicate_attempt_never_grants_authority(world, terminal):
    _, _, Amount, Error = world
    reserve(world)
    if terminal == "settle":
        transition(world, "start")
        transition(world, "settle", accounted=Amount(1, 0, 0, 0))
    elif terminal:
        transition(world, terminal)
    before = read(world)
    with pytest.raises((Error, ConflictError)):
        reserve(world)
    assert read(world) == before


@pytest.mark.parametrize("values", [(0, 0, 0, 0), (2, 0, 0, 0), (1, 41, 0, 0),
                                    (1, 0, 31, 0), (1, 0, 0, 21)])
def test_settlement_cannot_refund_steps_or_exceed_ceiling(world, values):
    _, _, Amount, Error = world
    reserve(world)
    transition(world, "start")
    before = read(world)
    with pytest.raises(Error):
        transition(world, "settle", accounted=Amount(*values))
    assert read(world) == before


def test_deadline_and_monotonic_clock(world):
    _, _, _, Error = world
    reserve(world)
    with pytest.raises(Error):
        transition(world, "start", now=NOW + timedelta(seconds=10))
    transition(world, "start", now=NOW + timedelta(seconds=9, microseconds=999999))
    with pytest.raises(Error):
        reserve(world, "late", now=NOW + timedelta(seconds=10))
    with pytest.raises(Error):
        transition(world, "settle", accounted=world[2](1, 0, 0, 0), now=NOW)
    transition(world, "settle", accounted=world[2](1, 0, 0, 0), now=NOW + timedelta(seconds=11))
    assert read(world).last_checked_at == NOW + timedelta(seconds=11)


def test_release_after_deadline_and_zero_wall_budget(world):
    from quarantine_ifc.budgets import BudgetLimits
    state, store, _, Error = world
    reserve(world)
    transition(world, "release", now=NOW + timedelta(seconds=20))
    assert read(world).reserved.steps == 0
    with state.transaction() as tx:
        store.create(tx, run_id="zero", limits=BudgetLimits(0, 0, 0, 0, 0), now=NOW)
    with pytest.raises(Error):
        reserve(world, run="zero")


def test_cross_run_same_id_independent_and_wrong_binding_denied(world):
    from quarantine_ifc.budgets import BudgetLimits
    state, store, _, Error = world
    reserve(world)
    with state.transaction() as tx:
        store.create(tx, run_id="other", limits=BudgetLimits(3, 10, 100, 80, 60), now=NOW)
    with pytest.raises(Error):
        transition(world, "start", run_id="other")
    reserve(world, run="other")
    with pytest.raises(Error):
        transition(world, "start", request_hash="b" * 64)
    assert transition(world, "start", run_id="other").run_id == "other"


def test_create_cannot_reset_existing_budget(world):
    state, store, _, _ = world
    original = read(world)
    with pytest.raises(ConflictError):
        with state.transaction() as tx:
            store.create(tx, run_id="run", limits=original.limits, now=NOW)
    assert read(world) == original


def test_independent_connections_race_for_final_allowance(world, tmp_path):
    state, store, Amount, Error = world
    barrier = Barrier(2)
    def attempt(name):
        with SQLiteState(tmp_path / "state", key=KEY) as other:
            barrier.wait(timeout=5)
            try:
                with other.transaction() as tx:
                    store.reserve(tx, run_id="run", reservation_id=name, request_hash=HASH,
                                  amount=Amount(3, 100, 80, 60), now=NOW)
                return True
            except Error:
                return False
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(attempt, ["one", "two"])) == [False, True]
    assert read(world).reserved == Amount(3, 100, 80, 60)


def test_real_file_restart_and_crash_preserve_spent_held_deadline(world, tmp_path):
    state, store, Amount, _ = world
    reserve(world)
    transition(world, "start")
    transition(world, "settle", accounted=Amount(1, 5, 4, 3))
    reserve(world, "unknown")
    transition(world, "start", reservation_id="unknown")
    before = read(world)
    state.close()
    script = (
        "from pathlib import Path; import sys,os\n"
        "from quarantine_ifc.persistence import SQLiteState\n"
        "from quarantine_ifc.budgets import BudgetStore, BudgetAmount\n"
        "from datetime import datetime,timezone\n"
        "s=SQLiteState(Path(sys.argv[1]),key=b'k'*32)\n"
        "with s.transaction() as tx:\n"
        " b=BudgetStore().get(tx,run_id='run')\n"
        " assert b.spent == BudgetAmount(1,5,4,3)\n"
        " assert b.reserved == BudgetAmount(1,40,30,20)\n"
        " BudgetStore().settle(tx,run_id='run',reservation_id='unknown',request_hash='a'*64,"
        "accounted=BudgetAmount(1,0,0,0),now=b.last_checked_at)\n"
        " os._exit(23)\n"
    )
    assert subprocess.run([sys.executable, "-c", script, str(tmp_path / "state")]).returncode == 23
    with SQLiteState(tmp_path / "state", key=KEY) as reopened:
        with reopened.transaction() as tx:
            assert store.get(tx, run_id="run") == before


def test_shared_catalog_capacity_rolls_back_aggregate(world):
    state, _, _, _ = world
    with state.transaction() as tx:
        for i in range(4095):
            tx.put("other", str(i), b"x", expected_version=None)
    before = read(world)
    with pytest.raises(PersistenceError):
        reserve(world)
    assert read(world) == before


def test_reservation_cas_conflict_rolls_back_run_update(world, monkeypatch):
    from quarantine_ifc.persistence import StateTransaction
    reserve(world)
    before = read(world)
    original = StateTransaction.put
    def conflicting(tx, namespace, key, payload, *, expected_version):
        if namespace == "reservations-v1":
            expected_version = 99
        return original(tx, namespace, key, payload, expected_version=expected_version)
    with monkeypatch.context() as patch:
        patch.setattr(StateTransaction, "put", conflicting)
        with pytest.raises(ConflictError):
            transition(world, "start")
    assert read(world) == before
    assert transition(world, "start").version == 2


@pytest.mark.parametrize("remaining", [(1, 0, 0, 0), (1, 20, 0, 0), (1, 0, 15, 0),
                                       (1, 0, 0, 10), (1, 20, 15, 10)])
@pytest.mark.parametrize("method", ["start", "release", "settle"])
def test_active_transitions_allow_legitimate_multi_reservation_residuals(world, remaining, method):
    _, _, Amount, _ = world
    reserve(world)
    reserve(world, "second", amount=Amount(*remaining))
    if method == "settle":
        transition(world, "start")
    args = {"accounted": Amount(1, 40, 30, 20)} if method == "settle" else {}
    result = transition(world, method, **args)
    assert result.state == {"start": "in_flight", "release": "released", "settle": "settled"}[method]
    if method == "start":
        transition(world, "settle", accounted=Amount(1, 40, 30, 20))
    assert read(world).reserved == Amount(*remaining)
    assert transition(world, "start", reservation_id="second").state == "in_flight"
    transition(world, "settle", reservation_id="second", accounted=Amount(*remaining))
    assert read(world).reserved == Amount(0, 0, 0, 0)
