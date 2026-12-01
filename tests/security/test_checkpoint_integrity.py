import hmac
import json

import pytest

from quarantine_ifc.checkpoints import CheckpointCodec, CheckpointError
from quarantine_ifc.labels import Label
from quarantine_ifc.provenance import ProducerIdentity, ProvenanceStore, _Record


KEY = b"synthetic-key".ljust(32, b"0")
META = dict(run_id="run", checkpoint_id="checkpoint", sequence=1)
MAGIC = b"QIFC-CHECKPOINT\x00\x00\x01"
DOMAIN = b"quarantine-ifc/checkpoint/v0.1\x00"
HEADER = len(MAGIC) + 32


def signed(body):
    if type(body) is not bytes:
        body = json.dumps(body, ensure_ascii=False, allow_nan=False,
                          sort_keys=True, separators=(",", ":")).encode()
    return MAGIC + hmac.digest(KEY, DOMAIN + MAGIC + body, "sha256") + body


def fixture():
    store = ProvenanceStore()
    source = store.ingest("secret", run_id="run", source_id="source",
                          integrity="untrusted", readers=frozenset({"alice"}))
    child = store.derive("child", inputs=(source,), controls=(), run_id="run",
                         producer=ProducerIdentity.TRANSFORM)
    codec = CheckpointCodec(key=KEY)
    wire = codec.dump(store, **META)
    body = json.loads(wire[HEADER:])
    parent = next(r for r in body["records"] if r["value_id"] == source.value_id)
    descendant = next(r for r in body["records"] if r["value_id"] == child.value_id)
    return codec, wire, body, parent, descendant


@pytest.mark.parametrize("key", [b"", b"x" * 31, b"x" * 33, "x" * 32, bytearray(32), None])
def test_invalid_key(key):
    with pytest.raises(CheckpointError):
        CheckpointCodec(key=key)


@pytest.mark.parametrize("field,value", [("run_id", "other"), ("checkpoint_id", "other"),
    ("sequence", 2), ("sequence", True), ("sequence", 0), ("sequence", 2**63),
    ("sequence", 1.0), ("run_id", "bad id"), ("checkpoint_id", "")])
def test_expected_metadata(field, value):
    codec, wire, *_ = fixture()
    expected = META | {field: value}
    with pytest.raises(CheckpointError):
        codec.load(wire, **expected)


def test_wrong_key_and_each_byte_tamper():
    codec, wire, *_ = fixture()
    with pytest.raises(CheckpointError):
        CheckpointCodec(key=b"z" * 32).load(wire, **META)
    for index in range(len(wire)):
        changed = wire[:index] + bytes([wire[index] ^ 1]) + wire[index + 1:]
        with pytest.raises(CheckpointError):
            codec.load(changed, **META)
    assert KEY.decode() not in repr(codec)
    with pytest.raises(CheckpointError) as error:
        codec.load(b"PRIVATE-REF-AND-PAYLOAD", **META)
    assert "PRIVATE" not in repr(error.value)


@pytest.mark.parametrize("mutation", [
    lambda b, p, c: b.update(extra=True),
    lambda b, p, c: b.update(version="0.2"),
    lambda b, p, c: b.update(sequence=True),
    lambda b, p, c: b.update(sequence=2),
    lambda b, p, c: b.update(run_id="other"),
    lambda b, p, c: b.update(checkpoint_id="other"),
    lambda b, p, c: b["records"].append(p.copy()),
    lambda b, p, c: c.update(extra=True),
    lambda b, p, c: c.update(integrity="trusted"),
    lambda b, p, c: c.update(integrity="invalid"),
    lambda b, p, c: c.update(readers=None),
    lambda b, p, c: c.update(readers=["bob"]),
    lambda b, p, c: c.update(source_ids=[]),
    lambda b, p, c: c.update(data_dependencies=["missing"]),
    lambda b, p, c: c.update(data_dependencies=[c["value_id"]]),
    lambda b, p, c: p.update(control_dependencies=[c["value_id"]]),
    lambda b, p, c: c.update(readers=["alice", "alice"]),
    lambda b, p, c: c.update(source_ids=["bad id"]),
    lambda b, p, c: c.update(source_ids=[str(i) for i in range(1025)]),
    lambda b, p, c: c.update(value="x" * (256 * 1024)),
    lambda b, p, c: c.update(value="\ud800"),
])
def test_authenticated_malformed(mutation):
    codec, _, body, parent, child = fixture()
    mutation(body, parent, child)
    # Escaped encoding also allows deliberately malformed Unicode fixtures.
    raw = json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode()
    with pytest.raises(CheckpointError):
        codec.load(signed(raw), **META)


@pytest.mark.parametrize("raw", [b'{"version":"0.1","version":"0.1"}',
    b'{"value":NaN}', b'{"value":Infinity}', b'{"value":1e999}',
    b"[" * 10000 + b"]" * 10000, b'"\xff"'])
def test_authenticated_invalid_json(raw):
    with pytest.raises(CheckpointError):
        CheckpointCodec(key=KEY).load(signed(raw), **META)


def test_framing_and_authentication_before_parse(monkeypatch):
    codec, wire, *_ = fixture()
    def forbidden(*args, **kwargs):
        pytest.fail("parsed before framing/authentication")
    monkeypatch.setattr(json, "loads", forbidden)
    for bad in [b"", wire[:HEADER], wire[:-1], b"x" * (16 * 1024 * 1024 + 1),
                bytearray(wire), wire + b"x"]:
        with pytest.raises(CheckpointError):
            codec.load(bad, **META)


def test_limits_and_maximum_depth():
    codec = CheckpointCodec(key=KEY)
    store = ProvenanceStore()
    value = 0
    for _ in range(16):
        value = [value]
    ref = store.ingest(value, run_id="run", source_id="source", integrity="trusted", readers=None)
    assert codec.load(codec.dump(store, **META), **META).resolve(ref, run_id="run").value == value
    _, _, body, _, child = fixture()
    child["value"] = [value]
    with pytest.raises(CheckpointError):
        codec.load(signed(body), **META)
    for i in range(1023):
        store.ingest(i, run_id="run", source_id="source", integrity="trusted", readers=None)
    codec.load(codec.dump(store, **META), **META)
    store.ingest(0, run_id="run", source_id="source", integrity="trusted", readers=None)
    with pytest.raises(CheckpointError):
        codec.dump(store, **META)
    body["records"] = [dict(child, value_id=f"v{i}", data_dependencies=[]) for i in range(1025)]
    with pytest.raises(CheckpointError):
        codec.load(signed(body), **META)


def test_export_total_size_and_private_record_validation():
    codec = CheckpointCodec(key=KEY)
    store = ProvenanceStore()
    for i in range(65):
        store.ingest("x" * (256 * 1024 - 2), run_id="run", source_id="source",
                     integrity="trusted", readers=None)
    with pytest.raises(CheckpointError):
        codec.dump(store, **META)
    for label, payload in [
        (Label(integrity="trusted", source_ids=frozenset(str(i) for i in range(1025))), b"0"),
        (Label(integrity="trusted"), b"[" * 17 + b"0" + b"]" * 17),
        (Label(integrity="trusted"), b'"' + b"x" * (256 * 1024) + b'"'),
        (Label(integrity="trusted", data_dependencies=frozenset({"missing"})), b"0"),
    ]:
        store = ProvenanceStore()
        store._records["value"] = _Record("run", label, payload)
        with pytest.raises(CheckpointError):
            codec.dump(store, **META)


@pytest.mark.parametrize("field", ["readers", "source_ids", "data_dependencies", "control_dependencies"])
def test_each_metadata_bound(field):
    codec, _, body, parent, child = fixture()
    child[field] = [f"member{i}" for i in range(1025)]
    with pytest.raises(CheckpointError):
        codec.load(signed(body), **META)
    store = ProvenanceStore()
    label = Label(integrity="trusted", **{field: frozenset(child[field])})
    store._records["value"] = _Record("run", label, b"0")
    with pytest.raises(CheckpointError):
        codec.dump(store, **META)


def test_max_metadata_and_payload_round_trip():
    codec = CheckpointCodec(key=KEY)
    members = frozenset(f"member{i}" for i in range(1024))
    store = ProvenanceStore()
    store._records["value"] = _Record("run", Label(integrity="trusted",
        readers=members, source_ids=members), b'"' + b"x" * (256 * 1024 - 2) + b'"')
    wire = codec.dump(store, **META)
    assert codec.dump(codec.load(wire, **META), **META) == wire


@pytest.mark.parametrize("field", ["data_dependencies", "control_dependencies"])
def test_omitted_transitive_dependency_rejected(field):
    store = ProvenanceStore()
    root = store.ingest(0, run_id="run", source_id="s", integrity="trusted", readers=None)
    kwargs = {"inputs": (root,), "controls": ()} if field == "data_dependencies" else {"inputs": (), "controls": (root,)}
    middle = store.derive(1, run_id="run", producer=ProducerIdentity.TRANSFORM, **kwargs)
    leaf = store.derive(2, inputs=(middle,), controls=(), run_id="run", producer=ProducerIdentity.TRANSFORM)
    codec = CheckpointCodec(key=KEY)
    body = json.loads(codec.dump(store, **META)[HEADER:])
    row = next(row for row in body["records"] if row["value_id"] == leaf.value_id)
    row[field].remove(root.value_id)
    with pytest.raises(CheckpointError):
        codec.load(signed(body), **META)


def test_canonical_order_and_json_types():
    codec = CheckpointCodec(key=KEY)
    a, b = ProvenanceStore(), ProvenanceStore()
    label = Label(integrity="trusted", readers=frozenset({"z", "a"}))
    a._records["b"] = _Record("run", label, b'{"z":1.0,"a":[true,1,-0.0]}')
    a._records["a"] = _Record("run", label, b'"[[[\\\""')
    b._records["a"] = a._records["a"]
    b._records["b"] = _Record("run", label, b'{"a":[true,1,-0.0],"z":1.0}')
    wire = codec.dump(a, **META)
    assert wire == codec.dump(b, **META)
    assert b'"a":[true,1,-0.0]' in wire
    assert codec.dump(codec.load(wire, **META), **META) == wire


@pytest.mark.parametrize("fragment", [b'{"x":1,"x":2}', b'NaN', b'Infinity', b'1e999', b'"\\udfff"'])
def test_bad_payload_json_in_complete_authenticated_body(fragment):
    codec, _, body, _, child = fixture()
    child["value"] = "REPLACE-ME"
    raw = json.dumps(body).encode().replace(b'"REPLACE-ME"', fragment)
    with pytest.raises(CheckpointError):
        codec.load(signed(raw), **META)


@pytest.mark.parametrize("sequence", [1, 2**63 - 1])
def test_sequence_boundaries_and_empty_metadata_binding(sequence):
    codec = CheckpointCodec(key=KEY)
    meta = META | {"sequence": sequence}
    wire = codec.dump(ProvenanceStore(), **meta)
    codec.load(wire, **meta)
    with pytest.raises(CheckpointError):
        codec.load(wire, **(meta | {"checkpoint_id": "another"}))


def test_domain_separation():
    codec, wire, *_ = fixture()
    body = wire[HEADER:]
    for message in (body, MAGIC + body, b"quarantine-ifc/state/v0.1\0" + MAGIC + body):
        forged = MAGIC + hmac.digest(KEY, message, "sha256") + body
        with pytest.raises(CheckpointError):
            codec.load(forged, **META)


def test_maximum_chain_uses_bounded_iterative_graph_validation():
    codec = CheckpointCodec(key=KEY)
    body = dict(version="0.1", **META, records=[])
    for index in range(1024):
        body["records"].append(dict(value_id=f"v{index:04}", value=index,
            integrity="trusted", readers=None, source_ids=["s"],
            data_dependencies=[f"v{j:04}" for j in range(index)], control_dependencies=[]))
    wire = signed(body)
    assert codec.dump(codec.load(wire, **META), **META) == wire


def test_total_wire_limit_includes_framing():
    codec = CheckpointCodec(key=KEY)
    wire = codec.dump(ProvenanceStore(), **META)
    raw = wire[HEADER:] + b" " * (16 * 1024 * 1024 - len(wire))
    boundary = signed(raw)
    assert len(boundary) == 16 * 1024 * 1024
    codec.load(boundary, **META)
    with pytest.raises(CheckpointError):
        codec.load(signed(raw + b" "), **META)


@pytest.mark.parametrize("raw", [b'{"value":"\\ud800"}', b'{"value":1e999}',
                                  b'{"value":NaN}', b"[" * 20 + b"]" * 20])
def test_invalid_tokens_and_depth_rejected_before_recursive_parse(monkeypatch, raw):
    def forbidden(*args, **kwargs):
        pytest.fail("recursive parse reached before token/depth validation")
    monkeypatch.setattr(json, "loads", forbidden)
    with pytest.raises(CheckpointError):
        CheckpointCodec(key=KEY).load(signed(raw), **META)
