from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, asdict, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

from quarantine_ifc.capabilities import CapabilityError, CapabilityScope, CapabilityStore

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SCOPE = dict(subject='host', run_id='run-1', tool='documents', operation='read',
             resource='doc-1', destination=None)


def grant(store, **overrides):
    args = dict(**SCOPE, expires_at=NOW + timedelta(seconds=1), max_uses=1, now=NOW)
    args.update(overrides)
    return store.issue(**args)


def test_matching_allow_and_exhaustion():
    store = CapabilityStore()
    handle = grant(store)
    scope = CapabilityScope(**SCOPE)
    before = store.validate(handle, scope=scope, now=NOW)
    assert before.remaining_uses == 1
    assert before.scope == scope
    assert before.expires_at == NOW + timedelta(seconds=1)
    assert not before.revoked
    assert store.consume(handle, scope=scope, now=NOW).remaining_uses == 0
    assert before.remaining_uses == 1
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=scope, now=NOW)


@pytest.mark.parametrize('field', SCOPE)
def test_each_wrong_scope_denied_without_burning_use(field):
    store = CapabilityStore()
    handle = grant(store)
    scope = CapabilityScope(**SCOPE)
    wrong = replace(scope, **{field: 'other'})
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=wrong, now=NOW)
    assert store.consume(handle, scope=scope, now=NOW).remaining_uses == 0


def test_literal_asterisk_is_not_wildcard():
    store = CapabilityStore()
    handle = grant(store, destination='person', resource='*')
    scope = CapabilityScope(**{**SCOPE, 'destination': 'person', 'resource': '*'})
    with pytest.raises(CapabilityError):
        store.consume(handle, scope=replace(scope, resource='record'), now=NOW)
    assert store.validate(handle, scope=scope, now=NOW).remaining_uses == 1
    assert store.consume(handle, scope=scope, now=NOW).remaining_uses == 0


def test_destination_none_does_not_match_explicit():
    store = CapabilityStore()
    handle = grant(store, destination='person')
    scope = CapabilityScope(**{**SCOPE, 'destination': 'person'})
    with pytest.raises(CapabilityError):
        store.consume(handle, scope=replace(scope, destination=None), now=NOW)
    assert store.consume(handle, scope=scope, now=NOW).remaining_uses == 0


def test_fresh_store_rejects_valid_handle_from_another_store():
    store_a = CapabilityStore()
    handle = grant(store_a)
    scope = CapabilityScope(**SCOPE)
    assert store_a.validate(handle, scope=scope, now=NOW).remaining_uses == 1
    store_b = CapabilityStore()
    for method in (store_b.validate, store_b.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=scope, now=NOW)
    with pytest.raises(CapabilityError):
        store_b.revoke(handle)
    assert store_a.consume(handle, scope=scope, now=NOW).remaining_uses == 0


@pytest.mark.parametrize('offset', [1, 2])
def test_expiry_boundary(offset):
    store = CapabilityStore()
    handle = grant(store)
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=CapabilityScope(**SCOPE), now=NOW + timedelta(seconds=offset))
    assert store.validate(handle, scope=CapabilityScope(**SCOPE), now=NOW).remaining_uses == 1


def test_revocation():
    store = CapabilityStore()
    handle = grant(store)
    assert store.revoke(handle) is None
    assert store.revoke(handle) is None
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=CapabilityScope(**SCOPE), now=NOW)


@pytest.mark.parametrize('value', [True, False, 0, -1, 1.0, '1', None])
def test_strict_max_uses(value):
    with pytest.raises(CapabilityError):
        grant(CapabilityStore(), max_uses=value)


@pytest.mark.parametrize('field', SCOPE)
@pytest.mark.parametrize('value', ['', '   ', 12, True, [], 'x' * 4097])
def test_strict_scope_fields(field, value):
    with pytest.raises(CapabilityError):
        CapabilityScope(**{**SCOPE, field: value})
    with pytest.raises(CapabilityError):
        grant(CapabilityStore(), **{field: value})


@pytest.mark.parametrize('field', ['subject', 'run_id', 'tool', 'operation', 'resource'])
def test_required_scope_identifiers(field):
    with pytest.raises(CapabilityError):
        grant(CapabilityStore(), **{field: None})


@pytest.mark.parametrize('value', [NOW.replace(tzinfo=None), 'today', None])
def test_malformed_dates(value):
    store = CapabilityStore()
    for field in ('now', 'expires_at'):
        with pytest.raises(CapabilityError):
            grant(store, **{field: value})
    handle = grant(store)
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=CapabilityScope(**SCOPE), now=value)


@pytest.mark.parametrize('expiry', [NOW, NOW - timedelta(seconds=1)])
def test_issue_requires_future_expiry(expiry):
    with pytest.raises(CapabilityError):
        grant(CapabilityStore(), expires_at=expiry)


@pytest.mark.parametrize('handle', [None, True, [], '', 'unknown', 'x' * 4097])
def test_unknown_and_malformed_handles(handle):
    store = CapabilityStore()
    for method in (store.validate, store.consume):
        with pytest.raises(CapabilityError):
            method(handle, scope=CapabilityScope(**SCOPE), now=NOW)
    with pytest.raises(CapabilityError):
        store.revoke(handle)


def test_scope_must_be_typed():
    store = CapabilityStore()
    handle = grant(store)
    with pytest.raises(CapabilityError):
        store.consume(handle, scope=SCOPE, now=NOW)
    assert store.validate(handle, scope=CapabilityScope(**SCOPE), now=NOW).remaining_uses == 1


def test_concurrent_last_use():
    store = CapabilityStore()
    handle = grant(store)
    barrier = Barrier(32)

    def consume(_):
        barrier.wait()
        try:
            store.consume(handle, scope=CapabilityScope(**SCOPE), now=NOW)
            return True
        except CapabilityError:
            return False

    with ThreadPoolExecutor(max_workers=32) as pool:
        assert sum(pool.map(consume, range(32))) == 1


def test_snapshot_immutable_and_secrets_absent():
    store = CapabilityStore()
    handle = grant(store, max_uses=2)
    snapshot = store.validate(handle, scope=CapabilityScope(**SCOPE), now=NOW)
    assert len(handle) == 43
    assert handle not in repr(store) + repr(snapshot) + repr(asdict(snapshot))
    with pytest.raises((FrozenInstanceError, AttributeError)):
        snapshot.remaining_uses = 100
    with pytest.raises((FrozenInstanceError, AttributeError)):
        snapshot.scope.subject = 'other'
    store.revoke(handle)
    with pytest.raises(CapabilityError) as exc:
        store.consume(handle, scope=CapabilityScope(**SCOPE), now=NOW)
    assert handle not in str(exc.value) + repr(exc.value)
    with pytest.raises(CapabilityError) as exc:
        store.revoke(handle + 'x')
    assert handle not in str(exc.value) + repr(exc.value)
