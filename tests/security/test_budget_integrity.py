"""Authenticated bytes still require strict domain validation."""
from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest

from quarantine_ifc.persistence import PersistenceError, StateTransaction
from tests.integration.test_budget import world, reserve, transition, read, NOW, HASH


@pytest.mark.parametrize("bad", [True, False, -1, 2**63, 1.0, None, float("nan"), float("inf"), "1"])
def test_exact_integer_contracts(world, bad):
    from quarantine_ifc.budgets import BudgetLimits
    _, _, Amount, Error = world
    for index in range(4):
        args = [1, 1, 1, 1]
        args[index] = bad
        with pytest.raises(Error):
            Amount(*args)
    for index in range(5):
        args = [1, 1, 1, 1, 1]
        args[index] = bad
        with pytest.raises(Error):
            BudgetLimits(*args)


def test_frozen_slots_normalized_time_and_exact_microseconds(world):
    record = read(world)
    with pytest.raises(FrozenInstanceError):
        record.spent.steps = 9
    assert not hasattr(record, "__dict__")
    assert replace(record, created_at=NOW.astimezone(timezone(timedelta(hours=5)))).created_at == NOW
    state = world[0]
    with state.transaction() as tx:
        payload = json.loads(tx.get("budgets-v1", "run").payload)
        assert payload["created_at"] == 1767225600123456


@pytest.mark.parametrize("bad", [NOW.replace(tzinfo=None), "secret-clock", None])
def test_invalid_times_poison(world, bad):
    state, store, Amount, Error = world
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"secret", expected_version=None)
            with pytest.raises(Error) as exc:
                store.reserve(tx, run_id="run", reservation_id="attempt", request_hash=HASH,
                              amount=Amount(1, 1, 1, 1), now=bad)
            assert "secret" not in str(exc.value)


@pytest.mark.parametrize("kind", ["amount", "limits"])
def test_constructor_bypass_revalidated(world, kind):
    from quarantine_ifc.budgets import BudgetLimits
    state, store, Amount, Error = world
    forged = object.__new__(Amount if kind == "amount" else BudgetLimits)
    for f in fields(forged):
        object.__setattr__(forged, f.name, True)
    with pytest.raises(Error):
        with state.transaction() as tx:
            if kind == "amount":
                store.reserve(tx, run_id="run", reservation_id="attempt", request_hash=HASH,
                              amount=forged, now=NOW)
            else:
                store.create(tx, run_id="other", limits=forged, now=NOW)


@pytest.mark.parametrize("field,value", [("format", True), ("format", 2), ("run_id", "other"),
    ("created_at", True), ("deadline", 1), ("last_checked_at", 1),
    ("spent", {"steps": 4, "input_tokens": 0, "output_tokens": 0, "cost_micro_usd": 0}),
    ("reserved", {"steps": 2**63-1, "input_tokens": 0, "output_tokens": 0, "cost_micro_usd": 0}),
    ("extra", "secret-canary")])
def test_invalid_authenticated_budget_records(world, field, value):
    state, _, _, Error = world
    with state.transaction() as tx:
        old = tx.get("budgets-v1", "run")
        payload = json.loads(old.payload)
        payload[field] = value
        tx.put("budgets-v1", "run", json.dumps(payload).encode(), expected_version=old.version)
    with pytest.raises(Error) as exc:
        read(world)
    assert "secret-canary" not in str(exc.value)


@pytest.mark.parametrize("payload", [b"{}", b"[]", b'{"format":1,"format":1}',
    b'{"canary":NaN}', b'"' + b"x" * 17000 + b'"', b"[" * 2000 + b"]" * 2000,
    b"\xff", b'{"secret-canary":'])
def test_invalid_bounded_json(world, payload):
    state, _, _, Error = world
    with state.transaction() as tx:
        tx.put("budgets-v1", "run", payload, expected_version=1)
    with pytest.raises(Error) as exc:
        read(world)
    assert "secret-canary" not in repr(exc.value)


@pytest.mark.parametrize("field,value", [("run_id", "other"), ("reservation_id", "other"),
    ("request_hash", "B" * 64), ("state", "settled"), ("started_at", 1),
    ("finished_at", 1), ("accounted", {}), ("format", True),
    ("amount", {"steps": 2, "input_tokens": 40, "output_tokens": 30, "cost_micro_usd": 20})])
def test_reservation_binding_and_coherence(world, field, value):
    state, _, _, Error = world
    reserve(world)
    key = hashlib.sha256(b'["run","attempt"]').hexdigest()
    with state.transaction() as tx:
        old = tx.get("reservations-v1", key)
        payload = json.loads(old.payload)
        payload[field] = value
        tx.put("reservations-v1", key, json.dumps(payload).encode(), expected_version=old.version)
    with pytest.raises(Error):
        transition(world, "start")


def test_overflow_deadline_and_total(world):
    from quarantine_ifc.budgets import BudgetLimits
    state, store, Amount, Error = world
    for limits, now in [(BudgetLimits(1, 2**63-1, 1, 1, 1), NOW),
                         (BudgetLimits(1, 1, 1, 1, 1), datetime.max.replace(tzinfo=timezone.utc))]:
        with pytest.raises(Error):
            with state.transaction() as tx:
                store.create(tx, run_id="overflow", limits=limits, now=now)
    with state.transaction() as tx:
        store.create(tx, run_id="big", limits=BudgetLimits(2**63-1, 10, 0, 0, 0), now=NOW)
    reserve(world, run="big", amount=Amount(2**63-1, 0, 0, 0))
    with pytest.raises(Error):
        reserve(world, name="more", run="big", amount=Amount(1, 0, 0, 0))


def test_storage_and_system_errors_survive_invalidation_failure(world, monkeypatch):
    state, store, _, _ = world
    for error in (PersistenceError("storage"), KeyboardInterrupt(), SystemExit(7)):
        with monkeypatch.context() as patch:
            def fail(*args, **kwargs):
                raise error
            def invalidate(tx):
                raise RuntimeError("secondary")
            patch.setattr(StateTransaction, "get", fail)
            patch.setattr(StateTransaction, "invalidate", invalidate)
            with pytest.raises(type(error)) as exc:
                with state.transaction() as tx:
                    store.get(tx, run_id="run")
            assert exc.value is error


@pytest.mark.parametrize("name", ["spent", "reserved"])
def test_aggregate_without_attempts_cannot_hold_or_spend_tokens(world, name):
    state, _, _, Error = world
    with state.transaction() as tx:
        old = tx.get("budgets-v1", "run")
        payload = json.loads(old.payload)
        payload[name]["input_tokens"] = 1
        tx.put("budgets-v1", "run", json.dumps(payload).encode(), expected_version=old.version)
    with pytest.raises(Error):
        read(world)


@pytest.mark.parametrize("method", ["create", "get", "reserve", "start", "release", "settle"])
def test_every_caught_domain_failure_invalidates_prior_writes(world, method):
    state, store, Amount, Error = world
    args = dict(run_id="run", reservation_id="missing", request_hash=HASH, now=NOW)
    if method == "create":
        args = dict(run_id="secret canary", limits=read(world).limits, now=NOW)
    elif method == "get":
        args = dict(run_id="missing")
    elif method == "reserve":
        args["amount"] = Amount(0, 0, 0, 0)
    elif method == "settle":
        args["accounted"] = Amount(1, 0, 0, 0)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"secret canary", expected_version=None)
            with pytest.raises(Error) as exc:
                getattr(store, method)(tx, **args)
            assert "secret" not in str(exc.value)
            with pytest.raises(PersistenceError):
                tx.get("other", "prior")
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None


def test_exact_datetime_and_amount_types(world):
    _, _, Amount, Error = world
    class DateSubclass(datetime):
        pass
    class AmountSubclass(Amount):
        pass
    with pytest.raises(Error):
        reserve(world, now=DateSubclass(2026, 1, 1, tzinfo=timezone.utc))
    with pytest.raises(Error):
        reserve(world, amount=AmountSubclass(1, 0, 0, 0))


def test_repr_omits_run_attempt_and_request_binding(world):
    state, store, Amount, _ = world
    limits = read(world).limits
    with state.transaction() as tx:
        budget = store.create(tx, run_id="secret-canary", limits=limits, now=NOW)
        reservation = store.reserve(tx, run_id="secret-canary", reservation_id="secret-attempt",
                                    request_hash=HASH, amount=Amount(1, 0, 0, 0), now=NOW)
    assert "secret" not in repr(budget) + repr(reservation)
    assert HASH not in repr(reservation)


@pytest.mark.parametrize("clsname", ["BudgetRecord", "ReservationRecord"])
def test_all_record_fields_revalidated_on_construction(world, clsname):
    record = read(world) if clsname == "BudgetRecord" else reserve(world)
    for f in fields(record):
        # None is legal for the three pending reservation fields only.
        bad = "secret canary" if getattr(record, f.name) is None else None
        with pytest.raises(world[3]) as exc:
            replace(record, **{f.name: bad})
        assert "secret" not in str(exc.value)


def test_nested_duplicate_keys_missing_fields_and_envelope_version(world):
    state, _, _, Error = world
    with state.transaction() as tx:
        original = tx.get("budgets-v1", "run").payload
    missing = json.loads(original)
    del missing["limits"]["max_steps"]
    with_version = json.loads(original)
    with_version["version"] = 1
    variants = [original.replace(b'"steps":0', b'"steps":0,"steps":0', 1),
                json.dumps(missing).encode(), json.dumps(with_version).encode()]
    for payload in variants:
        with state.transaction() as tx:
            old = tx.get("budgets-v1", "run")
            tx.put("budgets-v1", "run", payload, expected_version=old.version)
        with pytest.raises(Error):
            read(world)


@pytest.mark.parametrize("dimension", ["input_tokens", "output_tokens", "cost_micro_usd"])
@pytest.mark.parametrize("method", ["start", "release", "settle"])
def test_active_transition_rejects_impossible_residual_and_poisons(world, dimension, method):
    state, store, Amount, Error = world
    reserve(world)
    if method == "settle":
        transition(world, "start")
    key = hashlib.sha256(b'["run","attempt"]').hexdigest()
    with state.transaction() as tx:
        old = tx.get("reservations-v1", key)
        payload = json.loads(old.payload)
        payload["amount"][dimension] //= 2
        corrupted = tx.put("reservations-v1", key, json.dumps(payload).encode(),
                           expected_version=old.version)
        budget_before = tx.get("budgets-v1", "run")
    args = dict(run_id="run", reservation_id="attempt", request_hash=HASH, now=NOW)
    if method == "settle":
        args["accounted"] = Amount(**payload["amount"])
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"must roll back", expected_version=None)
            with pytest.raises(Error):
                getattr(store, method)(tx, **args)
            with pytest.raises(PersistenceError):
                tx.get("other", "prior")
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None
        # Exact bytes and storage versions, including state/timestamps, survive.
        assert tx.get("budgets-v1", "run") == budget_before
        assert tx.get("reservations-v1", key) == corrupted
