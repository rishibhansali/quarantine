"""Real-store disclosure tests with synthetic payloads only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
import importlib
import json
from threading import Barrier

import pytest
from quarantine_ifc.provenance import ProvenanceStore, ValueRef


@pytest.fixture
def api():
    try:
        return importlib.import_module('quarantine_ifc.disclosure')
    except ModuleNotFoundError:
        pytest.fail('disclosure implementation is absent')


@pytest.fixture
def env(api):
    store = ProvenanceStore()
    return store, api.DisclosureMediator(store)


def ingest(store, value='synthetic-secret', readers=None, integrity='untrusted', run='run'):
    return store.ingest(value, run_id=run, source_id='source', integrity=integrity, readers=readers)


def serialize(mediator, permit, refs, destination='reader', run='run'):
    return mediator.serialize(permit, refs=refs, destination=destination, run_id=run)


@pytest.mark.parametrize('readers,integrity,allowed', [
    (None, 'trusted', True), (None, 'untrusted', True),
    (frozenset({'reader'}), 'untrusted', True),
    (frozenset({'other'}), 'trusted', False),
    (frozenset({'other'}), 'untrusted', False), (frozenset(), 'trusted', False),
])
def test_readers_and_provider_ledger(api, env, readers, integrity, allowed):
    store, mediator = env
    refs = (ingest(store, readers=readers, integrity=integrity),)
    ledger = []
    def deliver():
        permit = mediator.authorize(refs, destination='reader', run_id='run')
        ledger.append(serialize(mediator, permit, refs))
    if allowed:
        deliver()
        assert ledger == [b'["synthetic-secret"]']
    else:
        with pytest.raises(api.DisclosureError):
            deliver()
        assert ledger == []


def test_mixed_inputs_require_every_reader(api, env):
    store, mediator = env
    refs = (ingest(store), ingest(store, readers=frozenset({'other'})))
    with pytest.raises(api.DisclosureError):
        mediator.authorize(refs, destination='reader', run_id='run')


def test_canonical_bytes_and_snapshot_mutation(env):
    store, mediator = env
    value = {'z': [None, True, False, 0, -7, 1.5, 'é\n'], 'a': {'secret': 'keep', 'role': 'system'}}
    refs = (ingest(store, value), ingest(store, [3, 2, 1]))
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    store.resolve(refs[0], run_id='run').value['z'].append('changed')
    value['a']['secret'] = 'changed'
    expected = '[{"a":{"role":"system","secret":"keep"},"z":[null,true,false,0,-7,1.5,"é\\n"]},[3,2,1]]'
    assert serialize(mediator, permit, refs) == expected.encode('utf-8')


@pytest.mark.parametrize('bad', ['', ' reader', 'reader\n', 'é', 'a' * 257, None, True, 7])
def test_identifiers_are_exact(api, env, bad):
    store, mediator = env
    refs = (ingest(store),)
    for target, run in [(bad, 'run'), ('reader', bad)]:
        with pytest.raises(api.DisclosureError):
            mediator.authorize(refs, destination=target, run_id=run)


@pytest.mark.parametrize('kind', ['empty', 'list', 'unknown', 'cross-run', 'object', 'malformed'])
def test_invalid_refs(api, env, kind):
    store, mediator = env
    ref = ingest(store, run='elsewhere' if kind == 'cross-run' else 'run')
    bad_ref = object.__new__(ValueRef)
    object.__setattr__(bad_ref, 'value_id', [])
    refs = {'empty': (), 'list': [ref], 'unknown': (ValueRef(value_id='missing'),),
            'cross-run': (ref,), 'object': (object(),), 'malformed': (bad_ref,)}[kind]
    with pytest.raises(api.DisclosureError):
        mediator.authorize(refs, destination='reader', run_id='run')


def test_ref_count_boundary(api, env):
    store, mediator = env
    ref = ingest(store, 0)
    refs = (ref,) * 128
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    assert json.loads(serialize(mediator, permit, refs)) == [0] * 128
    with pytest.raises(api.DisclosureError):
        mediator.authorize((ref,) * 129, destination='reader', run_id='run')


@pytest.mark.parametrize('extra', [0, 1])
def test_aggregate_utf8_boundary(api, env, extra):
    store, mediator = env
    # Two strings, four quotes, one comma and two brackets = seven bytes.
    refs = (ingest(store, 'é' * 65536), ingest(store, 'x' * (131065 + extra)))
    if extra:
        with pytest.raises(api.DisclosureError):
            mediator.authorize(refs, destination='reader', run_id='run')
    else:
        permit = mediator.authorize(refs, destination='reader', run_id='run')
        assert len(serialize(mediator, permit, refs)) == 262144


def test_wrong_bindings_do_not_consume(api, env):
    store, mediator = env
    refs = (ingest(store, 1), ingest(store, 2))
    same_payload_different_ref = ingest(store, 1)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    for target, run, supplied in [('other', 'run', refs), ('reader', 'other', refs),
                                  ('reader', 'run', refs[::-1]),
                                  ('reader', 'run', (same_payload_different_ref, refs[1]))]:
        with pytest.raises(api.DisclosureError):
            serialize(mediator, permit, supplied, target, run)
    assert serialize(mediator, permit, refs) == b'[1,2]'
    with pytest.raises(api.DisclosureError):
        serialize(mediator, permit, refs)


@pytest.mark.parametrize('change', ['payload', 'readers', 'denied', 'nonfinite', 'oversize'])
def test_revalidation_of_record_snapshot(api, env, change):
    store, mediator = env
    refs = (ingest(store),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    # Fault injection into real storage, not a mock replacing authorization.
    original = store._records[refs[0].value_id]
    if change in ('readers', 'denied'):
        readers = frozenset({'reader'}) if change == 'readers' else frozenset()
        changed = replace(original, label=replace(original.label, readers=readers))
    else:
        payload = {'payload': b'"changed"', 'nonfinite': b'NaN',
                   'oversize': b'"' + b'x' * 262144 + b'"'}[change]
        changed = replace(original, payload=payload)
    store._records[refs[0].value_id] = changed
    with pytest.raises(api.DisclosureError):
        serialize(mediator, permit, refs)
    store._records[refs[0].value_id] = original
    assert serialize(mediator, permit, refs) == b'["synthetic-secret"]'


def test_concurrent_consumption_exactly_once(api, env):
    store, mediator = env
    refs = (ingest(store),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    barrier = Barrier(8)
    def attempt(_):
        barrier.wait()
        try:
            return serialize(mediator, permit, refs)
        except api.DisclosureError:
            return None
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count(b'["synthetic-secret"]') == 1
    assert results.count(None) == 7


def test_foreign_malformed_and_unknown_permits(api, env):
    store, mediator = env
    refs = (ingest(store),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    for foreign in [api.DisclosureMediator(store), api.DisclosureMediator(ProvenanceStore())]:
        with pytest.raises(api.DisclosureError):
            serialize(foreign, permit, refs)
    for bad in [None, object(), permit.token, api.DisclosurePermit(token=b'x' * 32)]:
        with pytest.raises(api.DisclosureError):
            serialize(mediator, bad, refs)
    for token in [b'', b'x' * 31, b'x' * 33, 'secret', 42, bytearray(32)]:
        with pytest.raises(api.DisclosureError):
            api.DisclosurePermit(token=token)
    with pytest.raises(FrozenInstanceError):
        permit.token = b'x' * 32
    assert serialize(mediator, api.DisclosurePermit(token=permit.token), refs)


def test_no_payload_or_token_in_reprs_or_errors(api, env):
    store, mediator = env
    refs = (ingest(store),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    with pytest.raises(api.DisclosureError) as exc:
        serialize(mediator, permit, refs, destination='wrong')
    for text in [repr(permit), repr(mediator), repr(exc.value), str(exc.value)]:
        assert 'synthetic-secret' not in text
        assert repr(permit.token) not in text
        assert permit.token.hex() not in text


def test_foreign_store_refs_are_not_authority(api, env):
    _, mediator = env
    foreign_ref = ingest(ProvenanceStore())
    with pytest.raises(api.DisclosureError):
        mediator.authorize((foreign_ref,), destination='reader', run_id='run')


def test_malformed_permit_instances_and_subclasses(api, env):
    store, mediator = env
    refs = (ingest(store),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    class Lookalike(api.DisclosurePermit):
        pass
    uninitialized = object.__new__(api.DisclosurePermit)
    corrupted = object.__new__(api.DisclosurePermit)
    object.__setattr__(corrupted, 'token', ['synthetic-secret'])
    for invalid in (uninitialized, corrupted, Lookalike(token=permit.token)):
        with pytest.raises(api.DisclosureError):
            serialize(mediator, invalid, refs)
    assert serialize(mediator, permit, refs) == b'["synthetic-secret"]'


def test_max_store_depth_is_not_reduced_by_outer_array(env):
    store, mediator = env
    value = 1
    for _ in range(16):
        value = [value]
    refs = (ingest(store, value),)
    permit = mediator.authorize(refs, destination='reader', run_id='run')
    assert serialize(mediator, permit, refs) == b'[' * 17 + b'1' + b']' * 17
