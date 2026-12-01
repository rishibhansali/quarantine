"""Adversarial approval inputs, authenticated malformed rows and rollback."""

from dataclasses import fields, replace
from datetime import datetime, timedelta
from hashlib import sha256
import json

import pytest

from quarantine_ifc.gateway import NamedArgument
from quarantine_ifc.persistence import ConflictError, PersistenceError
from quarantine_ifc.provenance import ProvenanceStore, ValueRef
from tests.integration.test_approval import api, approval_world, create, decide, world_binding
from tests.integration.test_gateway import World


@pytest.mark.parametrize("field,value", [
    ("run_id", "other"), ("subject", "other"), ("node_id", "other"),
    ("tool", "other"), ("operation", "other"), ("schema_digest", "other"),
    ("policy_digest", "a" * 64), ("request_hash", "b" * 64),
    ("capability_id", "c" * 64), ("resource_version", "other"), ("destination", "other"),
])
def test_every_binding_field_must_match_on_consume(approval_world, field, value):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    decide(state, store, preview, w.now)
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            store.consume(tx, preview.approval_id, actor="host", binding=replace(binding, **{field: value}), now=w.now)
    with state.transaction() as tx:
        assert store.consume(tx, preview.approval_id, actor="host", binding=binding, now=w.now).state == "consumed"


def test_same_gateway_hash_different_destination_and_ref_still_denied(approval_world):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    decide(state, store, preview, w.now)
    w.binding = replace(w.binding, destination="another-adapter")
    w.gateway = w.make_gateway()
    assert w.execute().decision.request_hash == binding.request_hash
    w.request = w.change("body", w.ref({"text": "untrusted document"}, integrity="untrusted"))
    changed = world_binding(w)
    assert changed.request_hash == binding.request_hash and changed.arguments != binding.arguments
    for candidate in (replace(binding, destination="another-adapter"), changed):
        with pytest.raises(api().ApprovalError):
            with state.transaction() as tx:
                store.consume(tx, preview.approval_id, actor="host", binding=candidate, now=w.now)


@pytest.mark.parametrize("name", ["body", "recipient", "resource_id"])
def test_denied_control_or_payload_returns_no_preview_or_pending_row(approval_world, name, tmp_path):
    w, binding, store, state = approval_world
    w.request = w.change(name, w.ref("PRIVATE-CANARY", readers=frozenset({"other"})))
    binding = world_binding(w)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"discard", expected_version=None)
            with pytest.raises(api().ApprovalError) as caught:
                store.create(tx, binding=binding, actor="host", now=w.now)
            assert "PRIVATE-CANARY" not in repr(caught.value)
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None
    # Read real DB after rollback, without relying on implementation caches.
    import sqlite3
    with sqlite3.connect(tmp_path / "state") as db:
        assert db.execute("SELECT count(*) FROM records WHERE namespace='approvals-v1'").fetchone()[0] == 0


@pytest.mark.parametrize("change", ["payload", "name-map", "wrong-run", "missing"])
def test_create_checks_payload_mapping_and_ref_provenance(approval_world, change):
    w, binding, store, state = approval_world
    args = list(binding.arguments)
    if change == "payload":
        args[0] = replace(args[0], ref=w.ref("changed"))
    elif change == "name-map":
        args[0], args[1] = replace(args[0], ref=args[1].ref), replace(args[1], ref=args[0].ref)
    else:
        args[0] = replace(args[0], ref=w.ref("other", run="other") if change == "wrong-run" else ValueRef(value_id="missing"))
    with pytest.raises(api().ApprovalError):
        create(state, store, replace(binding, arguments=tuple(args)), w.now)


@pytest.mark.parametrize("method", ["preview", "decide", "consume"])
def test_actor_mismatch_and_unknown_nonce(approval_world, method):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    if method == "consume":
        decide(state, store, preview, w.now)
    extra = {} if method == "preview" else {"binding": binding} if method == "consume" else {
        "request_hash": preview.request_hash, "preview_digest": preview.preview_digest, "approve": True}
    for nonce, actor in ((preview.approval_id, "other"), ("0" * 64, "host")):
        with pytest.raises(api().ApprovalError):
            with state.transaction() as tx:
                getattr(store, method)(tx, nonce, actor=actor, now=w.now, **extra)


@pytest.mark.parametrize("approve", [True, False])
def test_terminal_transitions_never_replay(approval_world, approve):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    record = decide(state, store, preview, w.now, approve=approve)
    assert record.state == ("approved" if approve else "rejected")
    with pytest.raises(api().ApprovalError):
        decide(state, store, preview, w.now)
    if approve:
        with state.transaction() as tx:
            store.consume(tx, preview.approval_id, actor="host", binding=binding, now=w.now)
    for method in ("preview", "consume"):
        with pytest.raises(api().ApprovalError):
            with state.transaction() as tx:
                getattr(store, method)(tx, preview.approval_id, actor="host", now=w.now,
                    **({"binding": binding} if method == "consume" else {}))


@pytest.mark.parametrize("field,value", [("request_hash", "0"*64), ("preview_digest", "0"*64),
                                         ("approve", 1), ("approve", "true")])
def test_decision_requires_exact_digest_and_strict_boolean(approval_world, field, value):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    args = dict(actor="host", request_hash=preview.request_hash, preview_digest=preview.preview_digest,
                approve=True, now=w.now)
    args[field] = value
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            store.decide(tx, preview.approval_id, **args)


@pytest.mark.parametrize("seconds", [0, -1, 600.000001])
def test_ttl_cannot_be_zero_negative_or_extended(approval_world, seconds):
    w, binding, store, state = approval_world
    with pytest.raises(api().ApprovalError):
        create(state, store, binding, w.now, expires_at=w.now + timedelta(seconds=seconds))


@pytest.mark.parametrize("method", ["preview", "decide", "consume"])
@pytest.mark.parametrize("clock", ["expired", "backward", "naive"])
def test_clock_checks_on_every_timed_operation(approval_world, method, clock):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    if method == "consume":
        decide(state, store, preview, w.now)
    now = preview.expires_at if clock == "expired" else w.now - timedelta(microseconds=1) if clock == "backward" else datetime(2026, 1, 1)
    extra = {} if method == "preview" else {"binding": binding} if method == "consume" else {
        "request_hash": preview.request_hash, "preview_digest": preview.preview_digest, "approve": True}
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            getattr(store, method)(tx, preview.approval_id, actor="host", now=now, **extra)


def test_preview_high_water_mark_is_persistent(approval_world):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    with state.transaction() as tx:
        store.preview(tx, preview.approval_id, actor="host", now=w.now + timedelta(seconds=20))
    with pytest.raises(api().ApprovalError):
        decide(state, store, preview, w.now + timedelta(seconds=19))


@pytest.mark.parametrize("field,value", [("arguments", []), ("arguments", ()),
    ("run_id", "private bad id"), ("schema_digest", ""), ("resource_version", None),
    ("capability_id", "bearer-canary"), ("request_hash", "A"*64), ("policy_digest", True)])
def test_forged_dataclass_revalidated_at_entry(approval_world, field, value):
    w, binding, store, state = approval_world
    forged = object.__new__(api().ApprovalBinding)
    for item in fields(binding):
        object.__setattr__(forged, item.name, getattr(binding, item.name))
    object.__setattr__(forged, field, value)
    with pytest.raises(api().ApprovalError) as caught:
        create(state, store, forged, w.now)
    assert "canary" not in repr(caught.value)
    assert "canary" not in repr(forged)


def test_forged_nested_argument_revalidated(approval_world):
    w, binding, store, state = approval_world
    arg = object.__new__(NamedArgument)
    object.__setattr__(arg, "name", "body")
    object.__setattr__(arg, "ref", ValueRef(value_id="valid"))
    object.__setattr__(arg.ref, "value_id", ["mutable"])
    forged = object.__new__(api().ApprovalBinding)
    for item in fields(binding):
        object.__setattr__(forged, item.name, getattr(binding, item.name))
    object.__setattr__(forged, "arguments", (arg,))
    with pytest.raises(api().ApprovalError):
        create(state, store, forged, w.now)


def test_restore_without_provenance_fails_closed(approval_world):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            api().ApprovalStore(ProvenanceStore()).preview(tx, preview.approval_id, actor="host", now=w.now)


@pytest.mark.parametrize("mutation", ["extra", "missing", "duplicate", "bool-format", "bad-state",
    "pending-decision", "approved-no-decision", "consumed-no-time", "consumed-before-decision",
    "checked-before-created", "checked-expired", "expiry-too-long", "float-time", "huge-time", "null-time",
    "bad-id", "wrong-key", "version", "binding-extra", "arg-extra", "arg-duplicate",
    "arg-unsorted", "nonfinite", "overflow-float", "utf8", "surrogate", "deep", "oversize"])
def test_authenticated_malformed_records_fail_closed(approval_world, mutation):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    with state.transaction() as tx:
        row = tx.get("approvals-v1", preview.approval_id)
    raw = row.payload
    record = json.loads(raw)
    if mutation == "extra": record["private-canary"] = "private-canary"
    elif mutation == "missing": del record["actor"]
    elif mutation == "bool-format": record["format"] = True
    elif mutation == "bad-state": record["state"] = "unknown"
    elif mutation == "pending-decision": record["decided_at"] = record["created_at"]
    elif mutation == "approved-no-decision": record["state"] = "approved"
    elif mutation == "consumed-no-time": record.update(state="consumed", decided_at=record["created_at"])
    elif mutation == "consumed-before-decision": record.update(state="consumed", decided_at=record["created_at"]+1, consumed_at=record["created_at"])
    elif mutation == "checked-before-created": record["last_checked_at"] = record["created_at"]-1
    elif mutation == "checked-expired": record["last_checked_at"] = record["expires_at"]
    elif mutation == "expiry-too-long": record["expires_at"] = record["created_at"]+600000001
    elif mutation == "float-time": record["created_at"] = float(record["created_at"])
    elif mutation == "huge-time": record["created_at"] = 10**100
    elif mutation == "null-time": record["created_at"] = None
    elif mutation == "bad-id": record["approval_id"] = "BAD"
    elif mutation == "wrong-key": record["approval_id"] = "f"*64
    elif mutation == "version": record["version"] = 1
    elif mutation == "binding-extra": record["binding"]["x"] = 1
    elif mutation == "arg-extra": record["binding"]["arguments"][0]["x"] = 1
    elif mutation == "arg-duplicate": record["binding"]["arguments"][1] = record["binding"]["arguments"][0]
    elif mutation == "arg-unsorted": record["binding"]["arguments"].reverse()
    elif mutation == "surrogate": record["binding"]["schema_digest"] = "\ud800"
    raw = json.dumps(record, separators=(",", ":")).encode()
    if mutation == "duplicate": raw = b'{"format":1,' + raw[1:]
    elif mutation == "nonfinite": raw = raw.replace(b'"format":1', b'"format":NaN')
    elif mutation == "overflow-float": raw = raw.replace(b'"format":1', b'"format":1e999')
    elif mutation == "utf8": raw = b'\xff'
    elif mutation == "deep": raw = b'['*10000 + b']'*10000
    elif mutation == "oversize": raw = b' '*(1024*1024+1)
    with state.transaction() as tx:
        tx.put("approvals-v1", preview.approval_id, raw, expected_version=row.version)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"discard", expected_version=None)
            with pytest.raises(api().ApprovalError) as caught:
                store.preview(tx, preview.approval_id, actor="host", now=w.now)
            assert "private-canary" not in repr(caught.value)
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None


def test_shared_capacity_failure_rolls_back_prior_write(approval_world):
    w, binding, store, state = approval_world
    with state.transaction() as tx:
        for number in range(4096):
            tx.put("filler", str(number), b"old", expected_version=None)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("filler", "0", b"discard", expected_version=1)
            with pytest.raises(PersistenceError):
                store.create(tx, binding=binding, actor="host", now=w.now)
    with state.transaction() as tx:
        assert tx.get("filler", "0").payload == b"old"


def test_private_content_not_in_repr(approval_world):
    w, binding, store, state = approval_world
    w.request = w.change("body", w.ref("PRIVATE-CANARY", integrity="untrusted"))
    binding = replace(world_binding(w), resource_version="PRIVATE-CANARY")
    preview = create(state, store, binding, w.now)
    record = decide(state, store, preview, w.now)
    assert "PRIVATE-CANARY" in preview.payload.decode()
    for value in (binding, preview, record):
        assert "PRIVATE-CANARY" not in repr(value)


def test_duplicate_generated_nonce_preserves_original_and_storage_error(approval_world, monkeypatch):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    monkeypatch.setattr(api().secrets, "token_hex", lambda _: preview.approval_id)
    with pytest.raises(ConflictError):
        create(state, store, binding, w.now)
    assert decide(state, store, preview, w.now).version == 2


@pytest.mark.parametrize("signal", [KeyboardInterrupt, SystemExit])
def test_caught_baseexception_also_invalidates_without_masking(approval_world, monkeypatch, signal):
    w, binding, store, state = approval_world
    original = signal("private-canary")
    def fail(*args, **kwargs):
        raise original
    monkeypatch.setattr(store._disclosure, "serialize", fail)
    with pytest.raises(PersistenceError):
        with state.transaction() as tx:
            tx.put("other", "prior", b"discard", expected_version=None)
            with pytest.raises(signal) as caught:
                store.create(tx, binding=binding, actor="host", now=w.now)
            assert caught.value is original
    with state.transaction() as tx:
        assert tx.get("other", "prior") is None


def test_secondary_invalidation_failure_does_not_replace_storage_error(approval_world, monkeypatch):
    w, binding, store, state = approval_world
    with state.transaction() as ended:
        pass
    original = PersistenceError("state unavailable")
    def fail(*args):
        raise original
    monkeypatch.setattr(ended, "get", fail)
    with pytest.raises(PersistenceError) as caught:
        store.preview(ended, "0"*64, actor="host", now=w.now)
    assert caught.value is original


def test_reader_recheck_between_authorize_and_serialize(approval_world, monkeypatch):
    w, binding, store, state = approval_world
    original = store._disclosure.authorize
    def authorize_then_restrict(*args, **kwargs):
        permit = original(*args, **kwargs)
        ref = binding.arguments[0].ref
        source = w.store._records[ref.value_id]
        w.store._records[ref.value_id] = replace(source, label=replace(source.label, readers=frozenset({"other"})))
        return permit
    monkeypatch.setattr(store._disclosure, "authorize", authorize_then_restrict)
    with pytest.raises(api().ApprovalError):
        create(state, store, binding, w.now)


@pytest.mark.parametrize("change", ["payload", "readers"])
@pytest.mark.parametrize("method", ["preview", "decide", "consume"])
def test_persisted_refs_rechecked_on_every_operation(approval_world, change, method):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    if method == "consume":
        decide(state, store, preview, w.now)
    # Trusted-store corruption simulates incompatible restoration, not a
    # supported provenance mutation API or a malicious host-Python sandbox.
    ref = binding.arguments[0].ref
    source = w.store._records[ref.value_id]
    changes = {"payload": b'"changed"'} if change == "payload" else {
        "label": replace(source.label, readers=frozenset({"other"}))}
    w.store._records[ref.value_id] = replace(source, **changes)
    extra = {} if method == "preview" else {"binding": binding} if method == "consume" else {
        "request_hash": preview.request_hash, "preview_digest": preview.preview_digest, "approve": True}
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            getattr(store, method)(tx, preview.approval_id, actor="host", now=w.now, **extra)


def test_authenticated_preview_digest_tampering_rejected(approval_world):
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    with state.transaction() as tx:
        row = tx.get("approvals-v1", preview.approval_id)
        data = json.loads(row.payload)
        data["preview_digest"] = "0"*64
        tx.put("approvals-v1", preview.approval_id, json.dumps(data).encode(), expected_version=row.version)
    with pytest.raises(api().ApprovalError):
        with state.transaction() as tx:
            store.preview(tx, preview.approval_id, actor="host", now=w.now)


def test_canonical_argument_byte_limit_boundary(approval_world):
    w, binding, store, state = approval_world
    overhead = len(b'{"body":"","recipient":"person","resource_id":"outbox"}')
    w.request = w.change("body", w.ref("a"*(256*1024-overhead), integrity="untrusted"))
    binding = world_binding(w)  # Real gateway accepts exactly the cap.
    preview = create(state, store, binding, w.now)
    assert len(json.loads(preview.payload)["arguments"]["body"]) == 256*1024-overhead
    w.request = w.change("body", w.ref("a"*(256*1024-overhead+1), integrity="untrusted"))
    assert not w.execute().decision.request_hash  # Real gateway rejects cap+1.
    arguments = {arg.name: w.store.resolve(arg.ref, run_id="run").value for arg in w.request.arguments}
    canonical = json.dumps([binding.run_id, binding.subject, binding.node_id, binding.tool,
        binding.operation, binding.schema_digest, binding.policy_digest, arguments],
        sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    # This deliberately forged matching digest isolates the size check from
    # hash mismatch; the accepted boundary above uses the real gateway golden.
    oversized = replace(binding, arguments=tuple(sorted(w.request.arguments, key=lambda arg: arg.name)),
                        request_hash=sha256(canonical).hexdigest())
    with pytest.raises(api().ApprovalError):
        create(state, store, oversized, w.now)


def test_complete_preview_envelope_bound_can_reject_valid_gateway(approval_world):
    from quarantine_ifc.policy import OperationSchema, Policy, ToolRegistry
    from quarantine_ifc.gateway import GatewayRequest
    w, binding, store, state = approval_world
    names = [str(i).zfill(2) + "x"*4094 for i in range(63)]
    w.schema = OperationSchema(tool="email", operation="send", schema_digest="v"*4096,
        control_fields=frozenset({"resource_id"}), payload_fields=frozenset(names))
    w.policy = Policy.from_yaml('version: "0.1"\ndefault: deny\nrules: []', registry=ToolRegistry(operations=(w.schema,)))
    w.binding = replace(w.binding, schema=w.schema)
    w.gateway = w.make_gateway()
    w.request = GatewayRequest(node_id="n"*4096, tool="email", operation="send", schema_digest=w.schema.schema_digest,
        arguments=tuple(NamedArgument(name=name, ref=w.ref(None)) for name in names)
        + (NamedArgument(name="resource_id", ref=w.ref("outbox")),))
    binding = replace(world_binding(w), resource_version="r"*4096)
    assert binding.request_hash  # Schema-valid, bounded args; policy still denies.
    with pytest.raises(api().ApprovalError):
        create(state, store, binding, w.now)


@pytest.mark.parametrize("now", [datetime(2026, 1, 1), None, "2026-01-01", True])
def test_create_rejects_nonaware_or_nonexact_time(approval_world, now):
    w, binding, store, state = approval_world
    with pytest.raises(api().ApprovalError):
        create(state, store, binding, now)


def test_frozen_output_contracts_and_sanitized_constructor_validation(approval_world):
    from dataclasses import FrozenInstanceError
    w, binding, store, state = approval_world
    preview = create(state, store, binding, w.now)
    record = decide(state, store, preview, w.now)
    for value, name in ((binding, "subject"), (preview, "payload"), (record, "state")):
        with pytest.raises(FrozenInstanceError):
            setattr(value, name, "private-canary")
    for value, changes in ((binding, {"arguments": list(binding.arguments)}),
                           (record, {"format": True}), (record, {"version": True}),
                           (record, {"consumed_at": w.now}), (preview, {"payload": b"forged"})):
        with pytest.raises(api().ApprovalError):
            replace(value, **changes)
