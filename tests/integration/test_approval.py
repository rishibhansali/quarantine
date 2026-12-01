"""Persistent approval lifecycle using real SQLite and synthetic gateway requests."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta, timezone
from hashlib import sha256
import importlib
import json
import subprocess
import sys
from threading import Barrier

import pytest

from quarantine_ifc.capabilities import CapabilityScope
from quarantine_ifc.checkpoints import CheckpointCodec
from quarantine_ifc.persistence import SQLiteState, PersistenceError
from tests.integration.test_gateway import World

KEY = b"k" * 32


def api():
    assert importlib.util.find_spec("quarantine_ifc.approvals") is not None, "approval API is not implemented"
    return importlib.import_module("quarantine_ifc.approvals")


def world_binding(w):
    """Use the actual gateway and capability snapshot, not a copied hash formula."""
    receipt = w.execute()
    assert receipt.decision.request_hash
    snapshot = w.caps.validate(w.handle,
        scope=CapabilityScope("host", "run", "email", "send", "outbox", "person"), now=w.now)
    return api().ApprovalBinding(run_id="run", subject="host", node_id=w.request.node_id,
        tool="email", operation="send", schema_digest=w.schema.schema_digest,
        policy_digest=w.policy.policy_digest, request_hash=receipt.decision.request_hash,
        capability_id=snapshot.capability_id, resource_version="revision-1", destination="adapter",
        arguments=tuple(sorted(w.request.arguments, key=lambda arg: arg.name)))


def create(state, store, binding, now, **kwargs):
    with state.transaction() as tx:
        return store.create(tx, binding=binding, actor="host", now=now, **kwargs)


def decide(state, store, preview, now, **kwargs):
    with state.transaction() as tx:
        return store.decide(tx, preview.approval_id, actor="host",
            request_hash=preview.request_hash, preview_digest=preview.preview_digest,
            approve=kwargs.pop("approve", True), now=now, **kwargs)


@pytest.fixture
def approval_world(tmp_path):
    w = World(approval="required")
    binding = world_binding(w)
    store = api().ApprovalStore(w.store)
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        yield w, binding, store, state


def test_lifecycle_and_exact_named_unicode_gateway_golden(tmp_path):
    w = World(approval="required")
    value = {"z": ["é", "e\u0301", "🐋", 1, 1.5, None, True], "a": "<script>data</script>"}
    w.request = w.change("body", w.ref(value, integrity="untrusted"))
    binding = world_binding(w)
    store = api().ApprovalStore(w.store)
    with SQLiteState(tmp_path / "state", key=KEY, create=True) as state:
        preview = create(state, store, binding, w.now)
        assert preview.request_hash == w.execute().decision.request_hash
        assert preview.preview_digest == sha256(preview.payload).hexdigest()
        wire = json.loads(preview.payload)
        assert wire["arguments"] == {"body": value, "recipient": "person", "resource_id": "outbox"}
        assert wire["binding"]["arguments"] == [
            {"name": arg.name, "ref": arg.ref.value_id} for arg in binding.arguments]
        assert wire["binding"]["destination"] == "adapter"
        assert wire["actor"] == "host" and wire["approval_id"] == preview.approval_id
        assert len(preview.approval_id) == 64
        assert preview.expires_at == w.now + timedelta(seconds=600)
        with state.transaction() as tx:
            checked = store.preview(tx, preview.approval_id, actor="host", now=w.now + timedelta(seconds=1))
        assert checked.payload == preview.payload
        approved = decide(state, store, preview, w.now + timedelta(seconds=2))
        assert approved.state == "approved" and approved.version == 3
        assert approved.last_checked_at == approved.decided_at == w.now + timedelta(seconds=2)
        with state.transaction() as tx:
            consumed = store.consume(tx, preview.approval_id, actor="host", binding=binding,
                                     now=w.now + timedelta(seconds=3))
        assert consumed.state == "consumed" and consumed.version == 4
        assert consumed.consumed_at == consumed.last_checked_at == w.now + timedelta(seconds=3)
    assert not w.effects  # Standalone approvals never enable gateway execution.


def test_real_file_fresh_process_restart_restores_provenance(approval_world, tmp_path):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    wire = CheckpointCodec(key=KEY).dump(w.store, run_id="run", checkpoint_id="cp", sequence=1)
    with state.transaction() as tx:
        tx.put("checkpoints", "cp", wire, expected_version=None)
    state.close()
    script = '''
from datetime import datetime, timezone
from pathlib import Path
import sys
from quarantine_ifc.approvals import ApprovalStore
from quarantine_ifc.checkpoints import CheckpointCodec
from quarantine_ifc.persistence import SQLiteState
with SQLiteState(Path(sys.argv[1]), key=b"k"*32) as state:
    with state.transaction() as tx:
        cp = tx.get("checkpoints", "cp")
        provenance = CheckpointCodec(key=b"k"*32).load(cp.payload, run_id="run", checkpoint_id="cp", sequence=cp.version)
    store = ApprovalStore(provenance)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with state.transaction() as tx:
        preview = store.preview(tx, sys.argv[2], actor="host", now=now)
    with state.transaction() as tx:
        record = store.decide(tx, preview.approval_id, actor="host", request_hash=preview.request_hash, preview_digest=preview.preview_digest, approve=True, now=now)
    with state.transaction() as tx:
        assert store.consume(tx, preview.approval_id, actor="host", binding=record.binding, now=now).state == "consumed"
print("approval restart: restored, approved, consumed")
'''
    result = subprocess.run([sys.executable, "-c", script, str(tmp_path / "state"), preview.approval_id],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert "approval restart: restored, approved, consumed" in result.stdout
    with SQLiteState(tmp_path / "state", key=KEY) as reopened:
        with pytest.raises(api().ApprovalError):
            with reopened.transaction() as tx:
                store.consume(tx, preview.approval_id, actor="host", binding=binding, now=w.now)


def test_independent_connections_race_for_single_consumption(approval_world, tmp_path):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    decide(state, store, preview, w.now)
    barrier = Barrier(2)
    def consume(_):
        with SQLiteState(tmp_path / "state", key=KEY) as connection:
            barrier.wait(timeout=10)
            try:
                with connection.transaction() as tx:
                    store.consume(tx, preview.approval_id, actor="host", binding=binding, now=w.now)
                return True
            except api().ApprovalError:
                return False
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(consume, range(2))) == [False, True]


def test_short_ttl_and_exact_microsecond_timezone_normalization(approval_world):
    w, binding, store, state = approval_world
    now = w.now.replace(microsecond=123457).astimezone(timezone(timedelta(hours=-5)))
    preview = create(state, store, binding, now, expires_at=now + timedelta(microseconds=3))
    record = decide(state, store, preview, now + timedelta(microseconds=1))
    assert record.created_at == now and record.created_at.tzinfo is timezone.utc
    assert record.decided_at.microsecond == 123458
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            store.consume(tx, preview.approval_id, actor="host", binding=binding, now=preview.expires_at)


def test_caught_domain_failure_rolls_back_prior_writes(approval_world):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"must disappear", expected_version=None)
            with pytest.raises(api().ApprovalError):
                store.preview(tx, preview.approval_id, actor="intruder", now=w.now)
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None
    assert decide(state, store, preview, w.now).state == "approved"
