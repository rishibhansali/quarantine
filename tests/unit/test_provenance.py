from dataclasses import FrozenInstanceError

import pytest
from hypothesis import given, strategies as st

from quarantine_ifc.labels import Label
from quarantine_ifc.provenance import (
    MAX_JSON_BYTES, ProducerIdentity, ProvenanceError, ProvenanceStore, ValueRef,
)


def ingest(store, value=None, *, run_id="run", source_id="source", integrity="trusted", readers=None):
    return store.ingest(value, run_id=run_id, source_id=source_id,
                        integrity=integrity, readers=readers)


def test_integrity_join_untrusted_wins():
    assert Label(integrity="trusted").join(Label(integrity="untrusted")).integrity == "untrusted"


def test_reader_join_is_intersection():
    private = Label(integrity="trusted", readers=frozenset({"alice", "bob"}))
    assert private.join(Label(integrity="trusted")).readers == private.readers
    assert private.join(Label(integrity="trusted", readers=frozenset({"bob"}))).readers == frozenset({"bob"})
    assert private.join(Label(integrity="trusted", readers=frozenset())).readers == frozenset()


labels = st.builds(Label, integrity=st.sampled_from(["trusted", "untrusted"]),
    readers=st.one_of(st.none(), st.frozensets(st.sampled_from(["a", "b", "c"]))),
    source_ids=st.frozensets(st.sampled_from(["s1", "s2"])),
    data_dependencies=st.frozensets(st.sampled_from(["v1", "v2"])),
    control_dependencies=st.frozensets(st.sampled_from(["c1", "c2"])))


@given(labels, labels, labels)
def test_join_algebra(a, b, c):
    assert a.join(b) == b.join(a)
    assert a.join(a) == a
    assert a.join(b).join(c) == a.join(b.join(c))


def test_deeply_immutable_labels():
    readers = {"alice"}
    label = Label(integrity="trusted", readers=readers, source_ids={"source"})
    readers.add("bob")
    assert label.readers == frozenset({"alice"})
    assert isinstance(label.source_ids, frozenset)
    with pytest.raises((FrozenInstanceError, AttributeError)):
        label.integrity = "untrusted"


@pytest.mark.parametrize("kwargs", [
    {"integrity": "unknown"}, {"integrity": 1}, {"readers": "alice"},
    {"readers": {""}}, {"source_ids": {None}}, {"data_dependencies": {"bad id"}},
    {"control_dependencies": {"\n"}}, {"readers": {"x" * 257}},
])
def test_unknown_metadata_rejected(kwargs):
    with pytest.raises(ValueError):
        Label(**({"integrity": "trusted"} | kwargs))


def test_unknown_fields_rejected():
    with pytest.raises(TypeError):
        Label(integrity="trusted", trusted=True)
    with pytest.raises(TypeError):
        ValueRef(value_id="opaque", integrity="trusted")


def test_model_output_is_untrusted():
    store = ProvenanceStore()
    ref = ingest(store)
    result = store.derive("model", inputs=(ref,), controls=(), run_id="run", producer=ProducerIdentity.MODEL)
    assert store.resolve(result, run_id="run").label.integrity == "untrusted"


def test_control_ancestry_is_preserved():
    store = ProvenanceStore()
    data = ingest(store, source_id="data")
    control = ingest(store, source_id="control", integrity="untrusted", readers=frozenset({"alice"}))
    first = store.derive(1, inputs=(data,), controls=(control,), run_id="run", producer=ProducerIdentity.TRANSFORM)
    second = store.derive(2, inputs=(first,), controls=(), run_id="run", producer=ProducerIdentity.TRANSFORM)
    label = store.resolve(second, run_id="run").label
    assert label.integrity == "untrusted"
    assert label.readers == frozenset({"alice"})
    assert label.source_ids == frozenset({"data", "control"})
    assert label.data_dependencies == frozenset({data.value_id, first.value_id})
    assert label.control_dependencies == frozenset({control.value_id})
    control_only = store.derive(3, inputs=(), controls=(second,), run_id="run", producer=ProducerIdentity.TRANSFORM)
    final = store.resolve(control_only, run_id="run").label
    assert final.data_dependencies == label.data_dependencies
    assert final.control_dependencies == label.control_dependencies | {second.value_id}


def test_mutation_safety_and_run_binding():
    store = ProvenanceStore()
    value = {"nested": [1, {"a": 2}]}
    ref = ingest(store, value)
    value["nested"][1]["a"] = 3
    resolved = store.resolve(ref, run_id="run")
    assert resolved.value == {"nested": [1, {"a": 2}]}
    assert resolved.run_id == "run" and resolved.value_id == ref.value_id
    resolved.value["nested"].append(4)
    assert store.resolve(ValueRef(value_id=ref.value_id), run_id="run").value == {"nested": [1, {"a": 2}]}
    derived_value = [1]
    derived = store.derive(derived_value, inputs=(ref,), controls=(), run_id="run", producer=ProducerIdentity.TRANSFORM)
    derived_value.append(2)
    assert store.resolve(derived, run_id="run").value == [1]


def test_unknown_provenance_denies():
    store = ProvenanceStore()
    for ref in [ValueRef(value_id="forged"), "forged", {"value_id": "forged"}]:
        with pytest.raises(ProvenanceError):
            store.resolve(ref, run_id="run")
    other = ingest(ProvenanceStore())
    with pytest.raises(ProvenanceError):
        store.resolve(other, run_id="run")


def test_cross_run_reference_denies():
    store = ProvenanceStore()
    ref = ingest(store)
    with pytest.raises(ProvenanceError):
        store.resolve(ref, run_id="other")
    with pytest.raises(ProvenanceError):
        store.derive(None, inputs=(ref,), controls=(), run_id="other", producer=ProducerIdentity.TRANSFORM)


def test_derive_requires_known_ancestry_and_producer():
    store = ProvenanceStore()
    ref = ingest(store)
    for inputs, controls, producer in [
        ((), (), ProducerIdentity.TRANSFORM),
        ((ref,), (), "model"),
        ((ref,), (ValueRef(value_id="forged"),), ProducerIdentity.TRANSFORM),
        ([ref], (), ProducerIdentity.TRANSFORM),
    ]:
        with pytest.raises(ProvenanceError):
            store.derive(None, inputs=inputs, controls=controls, run_id="run", producer=producer)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), {1: "secret"}, (1,), {1}, object(), b"secret", "\ud800"])
def test_invalid_json_rejected_with_sanitized_errors(value):
    with pytest.raises(ProvenanceError) as error:
        ingest(ProvenanceStore(), value)
    assert "secret" not in str(error.value)


def nested(depth):
    value = 0
    for _ in range(depth):
        value = [value]
    return value


def test_json_depth_and_cycles():
    store = ProvenanceStore()
    ingest(store, nested(16))
    for value in [nested(17), nested(10000)]:
        with pytest.raises(ProvenanceError):
            ingest(store, value)
    cycle = []
    cycle.append(cycle)
    with pytest.raises(ProvenanceError):
        ingest(store, cycle)


def test_json_size_is_serialized_utf8_size():
    store = ProvenanceStore()
    ingest(store, "a" * (MAX_JSON_BYTES - 2))
    for value in ["a" * (MAX_JSON_BYTES - 1), "é" * (MAX_JSON_BYTES // 2), [0] * MAX_JSON_BYTES, "\n" * (MAX_JSON_BYTES // 2)]:
        with pytest.raises(ProvenanceError):
            ingest(store, value)


def test_identifiers_are_validated():
    store = ProvenanceStore()
    for bad in [None, "", "bad id", "a\n", 123]:
        with pytest.raises(ValueError):
            ingest(store, run_id=bad)
        with pytest.raises(ValueError):
            ingest(store, source_id=bad)
        with pytest.raises(ValueError):
            ValueRef(value_id=bad)


def test_issued_ids_are_valid_unique_handles():
    store = ProvenanceStore()
    refs = [ingest(store) for _ in range(1000)]
    assert len({ref.value_id for ref in refs}) == len(refs)
    for ref in refs:
        assert store.resolve(ref, run_id="run").value is None


json_scalars = st.one_of(st.none(), st.booleans(), st.integers(min_value=-(2**64), max_value=2**64),
                         st.floats(allow_nan=False, allow_infinity=False),
                         st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=50))
json_values = st.recursive(json_scalars,
    lambda children: st.one_of(st.lists(children, max_size=5),
        st.dictionaries(st.text(alphabet="abc", max_size=5), children, max_size=5)), max_leaves=30)


@given(json_values)
def test_json_round_trip(value):
    store = ProvenanceStore()
    ref = ingest(store, value)
    assert store.resolve(ref, run_id="run").value == value
