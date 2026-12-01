import subprocess
import sys

import pytest

from quarantine_ifc.checkpoints import CheckpointCodec
from quarantine_ifc.provenance import ProducerIdentity, ProvenanceError, ProvenanceStore


KEY = b"synthetic-key".ljust(32, b"0")
META = dict(run_id="run", checkpoint_id="checkpoint", sequence=1)


def test_round_trip_all_labels_and_future_derivation():
    store = ProvenanceStore()
    refs = [store.ingest({"items": [1, True, None, -0.0, "é"]}, run_id="run",
                         source_id=f"source{i}", integrity=integrity, readers=readers)
            for i, (integrity, readers) in enumerate([
                ("trusted", None), ("trusted", frozenset({"alice", "bob"})),
                ("untrusted", None), ("untrusted", frozenset())])]
    middle = store.derive("middle", inputs=(refs[1],), controls=(refs[2],),
                          run_id="run", producer=ProducerIdentity.TRANSFORM)
    end = store.derive("end", inputs=(middle,), controls=(refs[0],),
                       run_id="run", producer=ProducerIdentity.MODEL)
    other = store.ingest("OTHER-RUN-SECRET", run_id="other", source_id="other",
                         integrity="trusted", readers=None)
    codec = CheckpointCodec(key=KEY)
    wire = codec.dump(store, **META)
    assert b"OTHER-RUN-SECRET" not in wire
    assert codec.dump(store, **META) == wire
    restored = codec.load(wire, **META)
    assert restored is not store
    for ref in [*refs, middle, end]:
        assert restored.resolve(ref, run_id="run") == store.resolve(ref, run_id="run")
        with pytest.raises(ProvenanceError):
            restored.resolve(ref, run_id="other")
    with pytest.raises(ProvenanceError):
        restored.resolve(other, run_id="other")
    restored.resolve(refs[0], run_id="run").value["items"].append("mutation")
    assert len(restored.resolve(refs[0], run_id="run").value["items"]) == 5
    future = restored.derive("future", inputs=(end,), controls=(refs[3],),
                             run_id="run", producer=ProducerIdentity.TRANSFORM)
    label = restored.resolve(future, run_id="run").label
    assert label.integrity == "untrusted" and label.readers == frozenset()
    assert {middle.value_id, end.value_id, refs[1].value_id} <= label.data_dependencies
    assert {refs[0].value_id, refs[2].value_id, refs[3].value_id} <= label.control_dependencies
    model = restored.derive("model", inputs=(refs[0],), controls=(),
                            run_id="run", producer=ProducerIdentity.MODEL)
    assert restored.resolve(model, run_id="run").label.integrity == "untrusted"


def test_empty_run():
    codec = CheckpointCodec(key=KEY)
    assert codec.dump(codec.load(codec.dump(ProvenanceStore(), **META), **META), **META) == codec.dump(ProvenanceStore(), **META)


def test_real_file_fresh_process_restart(tmp_path):
    # Synthetic, temporary host key: no live secret is persisted by this test.
    (tmp_path / "key").write_bytes(KEY)
    store = ProvenanceStore()
    ref = store.ingest({"secret": ["synthetic"]}, run_id="run", source_id="source",
                       integrity="untrusted", readers=frozenset({"alice"}))
    (tmp_path / "checkpoint").write_bytes(CheckpointCodec(key=KEY).dump(store, **META))
    program = '''
from pathlib import Path
import sys
from quarantine_ifc.checkpoints import CheckpointCodec
from quarantine_ifc.provenance import ValueRef
root = Path(sys.argv[1])
store = CheckpointCodec(key=(root / "key").read_bytes()).load(
    (root / "checkpoint").read_bytes(), run_id="run", checkpoint_id="checkpoint", sequence=1)
value = store.resolve(ValueRef(value_id=sys.argv[2]), run_id="run")
assert value.value == {"secret": ["synthetic"]}
assert value.label.integrity == "untrusted"
assert value.label.readers == frozenset({"alice"})
assert value.label.source_ids == frozenset({"source"})
'''
    result = subprocess.run([sys.executable, "-c", program, str(tmp_path), ref.value_id],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
