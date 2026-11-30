"""Real synthetic effects exercise the gateway boundary, with no network."""

import asyncio
from dataclasses import replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json
import subprocess
import sys

import pytest

from quarantine_ifc.capabilities import CapabilityScope, CapabilityStore
from quarantine_ifc.gateway import AdapterBinding, ExecutionContext, Gateway, GatewayRequest, NamedArgument
from quarantine_ifc.policy import OperationSchema, Policy, ToolRegistry
from quarantine_ifc.provenance import ProvenanceStore, ValueRef


class World:
    def __init__(self, *, approval="none", uses=8, max_calls=8, readers=None):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.store = ProvenanceStore()
        self.caps = CapabilityStore()
        self.effects = []
        self.audit = []
        self.schema = OperationSchema(tool="email", operation="send", schema_digest="v1",
            control_fields=frozenset({"resource_id", "recipient"}), payload_fields=frozenset({"body"}))
        self.policy = Policy.from_yaml('''version: "0.1"
default: deny
rules:
  - id: send
    effect: allow
    tool: email
    operation: send
    resources: [outbox]
    controls:
      recipients: [person]
    payload:
      allow_untrusted: [body]
    approval: ''' + approval, registry=ToolRegistry(operations=(self.schema,)))
        self.handle = self.caps.issue(subject="host", run_id="run", tool="email", operation="send",
            resource="outbox", destination="person", expires_at=self.now + timedelta(seconds=10),
            max_uses=uses, now=self.now)
        self.context = ExecutionContext(run_id="run", subject="host", capability_handle=self.handle)
        self.binding = AdapterBinding(schema=self.schema, destination="adapter", source_id="email-source",
            source_readers=readers, invoke=self.adapter)
        self.max_calls = max_calls
        self.gateway = self.make_gateway()
        self.request = GatewayRequest(node_id="send-1", tool="email", operation="send", schema_digest="v1",
            arguments=tuple(NamedArgument(name=name, ref=self.ref(value, integrity=integrity))
                for name, value, integrity in (("resource_id", "outbox", "trusted"),
                    ("recipient", "person", "trusted"), ("body", {"text": "untrusted document"}, "untrusted"))))

    async def adapter(self, arguments):
        self.effects.append(arguments)
        return {"sent": True, "labels": "trusted"}

    def make_gateway(self, *, sink=None, bindings=None):
        return Gateway(provenance=self.store, capabilities=self.caps, policy=self.policy,
            bindings=(self.binding,) if bindings is None else bindings, clock=lambda: self.now,
            max_calls=self.max_calls, audit_sink=self.audit.append if sink is None else sink)

    def ref(self, value, *, integrity="trusted", readers=None, run="run", store=None):
        return (store or self.store).ingest(value, run_id=run, source_id="source", integrity=integrity, readers=readers)

    def change(self, name, ref):
        return replace(self.request, arguments=tuple(replace(arg, ref=ref) if arg.name == name else arg for arg in self.request.arguments))

    def execute(self, request=None):
        return asyncio.run(self.gateway.execute(request or self.request, context=self.context))

    def remaining(self):
        return self.caps.validate(self.handle, scope=CapabilityScope("host", "run", "email", "send", "outbox", "person"), now=datetime(2026, 1, 1, tzinfo=timezone.utc)).remaining_uses


def test_untrusted_public_body_executes_and_output_joins_all_lineage():
    w = World(readers=frozenset({"host"}))
    receipt = w.execute()
    assert receipt.status == "completed" and receipt.decision.outcome == "allow"
    assert len(w.effects) == 1 and w.remaining() == 7
    output = w.store.resolve(receipt.output, run_id="run")
    assert output.label.integrity == "untrusted"
    assert output.label.readers == frozenset({"host"})
    assert {"source", "email-source"} <= output.label.source_ids
    assert {a.ref.value_id for a in w.request.arguments if a.name != "body"} <= output.label.control_dependencies
    assert w.request.arguments[2].ref.value_id in output.label.data_dependencies
    assert len(w.audit) == 2
    assert "untrusted document" not in repr(w.audit) and w.handle not in repr(w.context)


@pytest.mark.parametrize("case,reason", [
    ("untrusted", "CONTROL_UNTRUSTED"), ("foreign", "PROVENANCE_MISSING"),
    ("forged", "PROVENANCE_MISSING"), ("cross-run", "PROVENANCE_MISSING"),
    ("absent", "SCHEMA_INVALID"), ("extra", "SCHEMA_INVALID"), ("duplicate", "SCHEMA_INVALID"),
    ("drift", "SCHEMA_INVALID"), ("resource", "CAPABILITY_INVALID"),
    ("recipient", "CAPABILITY_INVALID"), ("adapter-flow", "FLOW_FORBIDDEN"),
    ("recipient-flow", "FLOW_FORBIDDEN"), ("empty", "SCHEMA_INVALID"),
])
def test_denials_never_invoke_adapter_or_spend(case, reason):
    w = World()
    request = w.request
    if case == "untrusted": request = w.change("recipient", w.ref("person", integrity="untrusted"))
    if case == "foreign": request = w.change("body", w.ref("x", store=ProvenanceStore()))
    if case == "forged": request = w.change("body", ValueRef(value_id="v_forged"))
    if case == "cross-run": request = w.change("body", w.ref("x", run="other"))
    if case == "absent": request = replace(request, arguments=request.arguments[:-1])
    if case == "extra": request = replace(request, arguments=request.arguments + (NamedArgument(name="extra", ref=w.ref("x")),))
    if case == "duplicate": request = replace(request, arguments=request.arguments + (request.arguments[0],))
    if case == "drift": request = replace(request, schema_digest="v2")
    if case == "resource": request = w.change("resource_id", w.ref("elsewhere"))
    if case == "recipient": request = w.change("recipient", w.ref("attacker"))
    if case == "adapter-flow": request = w.change("body", w.ref("secret", readers=frozenset({"person"})))
    if case == "recipient-flow": request = w.change("body", w.ref("secret", readers=frozenset({"adapter"})))
    if case == "empty": request = w.change("resource_id", w.ref(""))
    result = w.execute(request)
    assert result.status == "denied" and reason in result.decision.reason_codes
    assert not w.effects and w.remaining() == 8 and len(w.audit) == 1


@pytest.mark.parametrize("case", ["missing", "expired", "revoked", "consumed"])
def test_invalid_capability_has_zero_effects(case):
    w = World(uses=1)
    if case == "missing": w.context = replace(w.context, capability_handle="unknown")
    if case == "expired": w.now += timedelta(seconds=10)
    if case == "revoked": w.caps.revoke(w.handle)
    if case == "consumed": w.caps.consume(w.handle, scope=CapabilityScope("host", "run", "email", "send", "outbox", "person"), now=w.now)
    assert "CAPABILITY_INVALID" in w.execute().decision.reason_codes
    assert not w.effects


def test_approval_and_budget_do_not_spend():
    w = World(approval="required")
    assert w.execute().status == "require_approval"
    assert not w.effects and w.remaining() == 8
    w = World(max_calls=1)
    assert w.execute().status == "completed"
    assert "BUDGET_EXCEEDED" in w.execute().decision.reason_codes
    assert len(w.effects) == 1 and w.remaining() == 7


def test_last_use_race_has_exactly_one_effect():
    w = World(uses=1)
    async def race():
        return await asyncio.gather(*(w.gateway.execute(w.request, context=w.context) for _ in range(16)))
    receipts = asyncio.run(race())
    assert sum(r.status == "completed" for r in receipts) == 1
    assert len(w.effects) == 1


def test_overlapping_requests_respect_single_call_cap():
    """Contenders enter execute while the first adapter awaits host release."""
    w = World(uses=8, max_calls=1)

    async def scenario():
        entered = asyncio.Event()
        release = asyncio.Event()

        async def adapter(arguments):
            entered.set()
            await release.wait()
            w.effects.append(arguments)
            return {"sent": True}

        w.binding = replace(w.binding, invoke=adapter)
        w.gateway = w.make_gateway()
        async with asyncio.timeout(10):  # Watchdog only; Events determine ordering.
            async with asyncio.TaskGroup() as group:
                first = group.create_task(w.gateway.execute(w.request, context=w.context))
                await entered.wait()
                started = [asyncio.Event() for _ in range(7)]

                async def contend(index, ready):
                    ready.set()
                    # No intervening await: the task enters execute before yielding.
                    request = replace(w.request, node_id=f"contender-{index}")
                    return await w.gateway.execute(request, context=w.context)

                contenders = [group.create_task(contend(index, ready))
                              for index, ready in enumerate(started)]
                await asyncio.gather(*(ready.wait() for ready in started))
                assert not first.done() and all(not task.done() for task in contenders)
                assert not w.effects and w.remaining() == 7
                release.set()
            receipts = [first.result(), *(task.result() for task in contenders)]
        assert receipts[0].status == "completed"
        assert all(receipt.status == "denied" and
                   "BUDGET_EXCEEDED" in receipt.decision.reason_codes
                   for receipt in receipts[1:])

    asyncio.run(scenario())
    assert len(w.effects) == 1 and w.remaining() == 7


def test_external_cancellation_after_effect_blocks_same_request_retry():
    """Cancel the running task only after its adapter records an actual effect."""
    w = World(uses=8, max_calls=8)

    async def scenario():
        effect_recorded = asyncio.Event()
        release = asyncio.Event()

        async def adapter(arguments):
            w.effects.append(arguments)
            effect_recorded.set()
            await release.wait()
            return {"sent": True}

        w.binding = replace(w.binding, invoke=adapter)
        w.gateway = w.make_gateway()
        async with asyncio.timeout(10):
            async with asyncio.TaskGroup() as group:
                execution = group.create_task(w.gateway.execute(w.request, context=w.context))
                await effect_recorded.wait()
                assert len(w.effects) == 1 and not execution.done()
                assert execution.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await execution
            assert execution.cancelled()
            assert w.audit[-1].phase == "completion"
            assert w.audit[-1].status == "unknown_effect"
            # Let a wrongly retried adapter finish, exposing a duplicate effect
            # immediately rather than depending on the watchdog to fail the test.
            release.set()
            retry = await w.gateway.execute(w.request, context=w.context)
        assert retry.status == "unknown_effect" and retry.output is None
        assert retry.decision.reason_codes == ("REQUEST_UNCERTAIN",)
        assert retry.decision.request_hash == w.audit[0].decision.request_hash

    asyncio.run(scenario())
    assert len(w.effects) == 1 and w.remaining() == 7


@pytest.mark.parametrize("stage", ["before", "completion"])
def test_audit_failure_cannot_claim_no_effect_after_invocation(stage):
    w = World()
    def audit(record):
        w.audit.append(record)
        if stage == "before" or len(w.audit) == 2:
            raise RuntimeError("secret raw failure")
    w.gateway = w.make_gateway(sink=audit)
    result = w.execute()
    assert result.status == ("denied" if stage == "before" else "unknown_effect")
    assert len(w.effects) == (0 if stage == "before" else 1)
    assert w.remaining() == (8 if stage == "before" else 7)
    assert "secret" not in repr(result)


@pytest.mark.parametrize("change", ["expire", "revoke", "consume"])
def test_capability_rechecked_after_audit(change):
    w = World(uses=1)
    def audit(record):
        w.audit.append(record)
        if len(w.audit) == 1:
            if change == "expire": w.now += timedelta(seconds=10)
            if change == "revoke": w.caps.revoke(w.handle)
            if change == "consume": w.caps.consume(w.handle, scope=CapabilityScope("host", "run", "email", "send", "outbox", "person"), now=w.now)
    w.gateway = w.make_gateway(sink=audit)
    assert "CAPABILITY_INVALID" in w.execute().decision.reason_codes
    assert not w.effects and len(w.audit) == 2


@pytest.mark.parametrize("failure", ["exception", "malformed", "oversized"])
def test_attempted_failure_burns_use_and_blocks_uncertain_retry(failure):
    w = World()
    async def adapter(arguments):
        w.effects.append(arguments)
        if failure == "exception": raise RuntimeError("SECRET")
        return object() if failure == "malformed" else "x" * 262145
    w.binding = replace(w.binding, invoke=adapter)
    w.gateway = w.make_gateway()
    result = w.execute()
    assert result.status == "unknown_effect" and result.output is None
    assert w.execute().status == "unknown_effect"
    assert len(w.effects) == 1 and w.remaining() == 7
    assert "SECRET" not in repr(w.audit)


def test_mutations_cannot_change_frozen_arguments_or_hash():
    w = World()
    payload = {"items": [1, 2]}
    request = w.change("body", w.ref(payload, integrity="untrusted"))
    payload["items"].append(3)
    w.store.resolve(request.arguments[2].ref, run_id="run").value["items"].append(4)
    first = w.execute(request)
    second = w.execute(replace(request, arguments=tuple(reversed(request.arguments))))
    assert first.decision.request_hash == second.decision.request_hash
    assert w.effects[0]["body"] == {"items": [1, 2]}
    with pytest.raises(FrozenInstanceError): request.node_id = "other"


def test_cancellation_is_propagated_and_uncertain_request_cannot_retry():
    w = World()
    async def adapter(arguments):
        w.effects.append(arguments)
        raise asyncio.CancelledError()
    w.binding = replace(w.binding, invoke=adapter)
    w.gateway = w.make_gateway()
    with pytest.raises(asyncio.CancelledError): w.execute()
    assert w.execute().status == "unknown_effect"
    assert len(w.effects) == 1 and w.remaining() == 7


def test_binding_validation_requires_exact_reviewed_control_schema():
    w = World()
    with pytest.raises(ValueError): w.make_gateway(bindings=(w.binding, w.binding))
    drift = w.schema.model_copy(update={"schema_digest": "drift"})
    with pytest.raises(ValueError): w.make_gateway(bindings=(replace(w.binding, schema=drift),))
    for controls, payloads in ((frozenset({"recipient"}), frozenset({"body", "resource_id"})),
                               (frozenset({"resource_id"}), frozenset({"body", "recipient"}))):
        schema = w.schema.model_copy(update={"control_fields": controls, "payload_fields": payloads})
        with pytest.raises(ValueError): replace(w.binding, schema=schema)


@pytest.mark.parametrize("kwargs", [{"max_calls": 0}, {"max_calls": True}, {"audit_sink": None}])
def test_invalid_host_configuration_rejected(kwargs):
    w = World()
    config = dict(provenance=w.store, capabilities=w.caps, policy=w.policy, bindings=(w.binding,),
        clock=lambda: w.now, max_calls=1, audit_sink=w.audit.append)
    config.update(kwargs)
    with pytest.raises(ValueError): Gateway(**config)


def test_audit_failure_overrides_approval_status():
    w = World(approval="required")
    def unavailable(record):
        raise OSError("private failure")
    w.gateway = w.make_gateway(sink=unavailable)
    result = w.execute()
    assert result.status == "denied"
    assert result.decision.reason_codes == ("AUDIT_UNAVAILABLE",)
    assert not w.effects and w.remaining() == 8


def test_output_confidentiality_intersects_argument_readers():
    w = World(readers=frozenset({"host", "adapter"}))
    request = w.change("body", w.ref("private", integrity="untrusted", readers=frozenset({"person", "adapter"})))
    result = w.execute(request)
    assert w.store.resolve(result.output, run_id="run").label.readers == frozenset({"adapter"})


def test_adapter_mutation_does_not_rewrite_canonical_hash_or_source():
    w = World()
    async def adapter(arguments):
        w.effects.append(json.loads(json.dumps(arguments)))
        arguments["body"]["text"] = "adapter mutation"
        return arguments
    w.binding = replace(w.binding, invoke=adapter)
    w.gateway = w.make_gateway()
    first, second = w.execute(), w.execute()
    assert first.decision.request_hash == second.decision.request_hash
    assert w.effects[0] == w.effects[1]
    assert w.store.resolve(w.request.arguments[2].ref, run_id="run").value == {"text": "untrusted document"}


def test_hash_binds_node_and_resolved_payload():
    w = World()
    receipts = [w.execute(), w.execute(replace(w.request, node_id="other")),
                w.execute(w.change("body", w.ref("different", integrity="untrusted")))]
    assert len({r.decision.request_hash for r in receipts}) == 3


def test_offline_example_has_authorized_effect_and_zero_injected_effects():
    result = subprocess.run([sys.executable, "examples/core_boundary.py"], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "authorized effects: 1" in result.stdout
    assert "injected-recipient effects: 0" in result.stdout


@pytest.mark.parametrize("field,value,reason", [
    ("resource_id", "other-outbox", "NO_ALLOW_RULE"),
    ("recipient", "other-person", "CONSTRAINT_FAILED"),
])
def test_capability_does_not_override_policy_scope(field, value, reason):
    w = World()
    handle = w.caps.issue(subject="host", run_id="run", tool="email", operation="send",
        resource=value if field == "resource_id" else "outbox",
        destination=value if field == "recipient" else "person",
        now=w.now, expires_at=w.now + timedelta(seconds=10), max_uses=1)
    w.context = replace(w.context, capability_handle=handle)
    receipt = w.execute(w.change(field, w.ref(value)))
    assert reason in receipt.decision.reason_codes
    assert "CAPABILITY_INVALID" not in receipt.decision.reason_codes
    assert not w.effects


def test_resource_control_cannot_be_untrusted():
    w = World()
    receipt = w.execute(w.change("resource_id", w.ref("outbox", integrity="untrusted")))
    assert "CONTROL_UNTRUSTED" in receipt.decision.reason_codes
    assert not w.effects and w.remaining() == 8


def test_schema_field_drift_rejected_even_with_same_digest():
    w = World()
    drift = w.schema.model_copy(update={"payload_fields": frozenset({"body", "extra"})})
    with pytest.raises(ValueError, match="Invalid gateway configuration"):
        w.make_gateway(bindings=(replace(w.binding, schema=drift),))


@pytest.mark.parametrize("change", ["operation", "tool"])
def test_unknown_operation_or_tool_has_no_effect(change):
    w = World()
    receipt = w.execute(replace(w.request, **{change: "unregistered"}))
    assert receipt.decision.reason_codes == ("SCHEMA_INVALID",)
    assert not w.effects and w.remaining() == 8


def test_operation_without_recipient_uses_none_capability_destination():
    w = World()
    schema = w.schema.model_copy(update={"control_fields": frozenset({"resource_id"})})
    w.policy = Policy.from_yaml('''version: "0.1"
default: deny
rules:
  - id: local
    effect: allow
    tool: email
    operation: send
    resources: [outbox]
    controls: {}
    payload:
      allow_untrusted: [body]
    approval: none
''', registry=ToolRegistry(operations=(schema,)))
    w.binding = replace(w.binding, schema=schema)
    w.gateway = w.make_gateway()
    request = replace(w.request, arguments=tuple(a for a in w.request.arguments if a.name != "recipient"))
    assert "CAPABILITY_INVALID" in w.execute(request).decision.reason_codes
    handle = w.caps.issue(subject="host", run_id="run", tool="email", operation="send",
        resource="outbox", now=w.now, expires_at=w.now + timedelta(seconds=10), max_uses=1)
    w.context = replace(w.context, capability_handle=handle)
    assert w.execute(request).status == "completed"
    assert len(w.effects) == 1 and "recipient" not in w.effects[0]


@pytest.mark.parametrize("constructor", [
    lambda w: replace(w.request, arguments=list(w.request.arguments)),
    lambda w: replace(w.request, approval_valid=True),
    lambda w: replace(w.context, subject=True),
    lambda w: replace(w.binding, destination=""),
    lambda w: replace(w.binding, source_readers={"person"}),
    lambda w: NamedArgument(name="body", ref={"value_id": "v_fake"}),
])
def test_strict_contracts_reject_mutable_or_authorization_inputs(constructor):
    w = World()
    with pytest.raises((ValueError, TypeError)):
        constructor(w)
    assert not w.effects
