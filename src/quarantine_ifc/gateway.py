"""Fail-closed, process-local tool boundary for trusted host registrations.

The lock covers authorization through execution. ``max_calls`` is only a local
tool-call cap, not token, monetary or durable budgeting. Audit durability belongs
to the host; there is no durable exactly-once guarantee or malicious-Python sandbox.
No approval credential is accepted until the approval lifecycle is implemented.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
import inspect
import json
from typing import Literal

from .capabilities import CapabilityScope, CapabilityStore
from .labels import validate_identifier
from .policy import Decision, FieldFact, OperationSchema, Policy, PolicyContext
from .provenance import MAX_JSON_BYTES, JsonValue, ProducerIdentity, ProvenanceStore, ValueRef


def _identifier(value: object) -> None:
    if type(value) is not str or not value.strip() or len(value) > 4096:
        raise ValueError("Invalid gateway identifier")


@dataclass(frozen=True, slots=True, kw_only=True)
class NamedArgument:
    name: str
    ref: ValueRef

    def __post_init__(self):
        _identifier(self.name)
        if type(self.ref) is not ValueRef:
            raise ValueError("Invalid argument reference")
        validate_identifier(self.ref.value_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class GatewayRequest:
    """A proposal with opaque references; no caller-selected labels or authority."""

    node_id: str
    tool: str
    operation: str
    schema_digest: str
    arguments: tuple[NamedArgument, ...]

    def __post_init__(self):
        for value in (self.node_id, self.tool, self.operation, self.schema_digest):
            _identifier(value)
        if type(self.arguments) is not tuple or len(self.arguments) > 128:
            raise ValueError("Invalid gateway arguments")
        for arg in self.arguments:
            if type(arg) is not NamedArgument:
                raise ValueError("Invalid gateway argument")
            arg.__post_init__()


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionContext:
    """Host-only credentials, never passed to models or adapters."""

    run_id: str
    subject: str
    capability_handle: str = field(repr=False)

    def __post_init__(self):
        validate_identifier(self.run_id)
        _identifier(self.subject)
        _identifier(self.capability_handle)


@dataclass(frozen=True, slots=True, kw_only=True)
class AdapterBinding:
    """Reviewed host registration; source labels cannot be chosen by an adapter."""

    schema: OperationSchema
    destination: str
    source_id: str
    source_readers: frozenset[str] | None
    invoke: Callable[[dict[str, JsonValue]], Awaitable[JsonValue]] = field(repr=False)

    def __post_init__(self):
        try:
            OperationSchema.model_validate(self.schema)
            if "resource_id" not in self.schema.control_fields:
                raise ValueError()
            if "recipient" in self.schema.payload_fields:
                raise ValueError()
            _identifier(self.destination)
            validate_identifier(self.source_id)
            if self.source_readers is not None:
                if type(self.source_readers) is not frozenset:
                    raise ValueError()
                for reader in self.source_readers:
                    validate_identifier(reader)
            if not inspect.iscoroutinefunction(self.invoke):
                raise ValueError()
        except Exception:
            raise ValueError("Invalid adapter binding") from None


@dataclass(frozen=True, slots=True)
class Receipt:
    decision: Decision
    status: Literal["denied", "require_approval", "completed", "unknown_effect"]
    output: ValueRef | None = None


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Safe metadata projection: no payloads, credentials or raw exceptions."""

    phase: Literal["decision", "completion"]
    decision: Decision
    status: str


class Gateway:
    """Resolve, freeze, authorize, audit, consume, then invoke exactly once.

    Callables and synchronous audit/clock functions are trusted host code. They
    must not mutate gateway policy or registrations. An uncertain request hash
    cannot be retried on this instance, including after cancellation; recovery
    across processes and semantic duplicates require the future durable runtime.
    """

    def __init__(self, *, provenance: ProvenanceStore, capabilities: CapabilityStore,
                 policy: Policy, bindings: tuple[AdapterBinding, ...],
                 clock: Callable[[], datetime], max_calls: int,
                 audit_sink: Callable[[AuditRecord], None]):
        try:
            if type(provenance) is not ProvenanceStore or type(capabilities) is not CapabilityStore:
                raise ValueError()
            if type(policy) is not Policy:
                raise ValueError()
            policy = Policy.model_validate(policy)
            if type(max_calls) is not int or max_calls <= 0:
                raise ValueError()
            if not callable(clock) or not callable(audit_sink) or inspect.iscoroutinefunction(audit_sink):
                raise ValueError()
            if type(bindings) is not tuple:
                raise ValueError()
            registry = {}
            for binding in bindings:
                if type(binding) is not AdapterBinding:
                    raise ValueError()
                binding.__post_init__()
                schema = binding.schema
                key = (schema.tool, schema.operation)
                if key in registry or policy.registry.resolve(*key) != schema:
                    raise ValueError()
                registry[key] = binding
            # Even unbound registered schemas must obey this gateway's contract.
            for schema in policy.registry.operations:
                if "resource_id" not in schema.control_fields or "recipient" in schema.payload_fields:
                    raise ValueError()
        except Exception:
            raise ValueError("Invalid gateway configuration") from None
        self._store = provenance
        self._capabilities = capabilities
        self._policy = policy
        self._bindings = registry
        self._clock = clock
        self._max_calls = max_calls
        self._calls = 0
        self._audit_sink = audit_sink
        self._lock = asyncio.Lock()
        self._uncertain: set[str] = set()

    def _deny(self, reason: str, request_hash: str = "") -> Decision:
        return Decision(outcome="deny", reason_codes=(reason,), matched_rule_ids=(),
                        policy_digest=self._policy.policy_digest, request_hash=request_hash)

    def _audit(self, decision: Decision, status: str, phase="decision") -> bool:
        try:
            result = self._audit_sink(AuditRecord(phase, decision, status))
            if inspect.isawaitable(result):
                if inspect.iscoroutine(result):
                    result.close()
                return False
            return result is None
        except Exception:
            return False

    def _refuse(self, decision: Decision, *, status="denied") -> Receipt:
        if not self._audit(decision, status):
            decision = self._deny("AUDIT_UNAVAILABLE", decision.request_hash)
            if status != "unknown_effect":
                status = "denied"
        return Receipt(decision, status)

    async def execute(self, request: GatewayRequest, *, context: ExecutionContext) -> Receipt:
        """Only reference-resolved, policy-approved frozen JSON reaches an adapter."""
        async with self._lock:
            request_hash = ""
            try:
                if type(request) is not GatewayRequest or type(context) is not ExecutionContext:
                    raise ValueError()
                request.__post_init__()
                context.__post_init__()
                binding = self._bindings[(request.tool, request.operation)]
                schema = binding.schema
                names = tuple(arg.name for arg in request.arguments)
                if (request.schema_digest != schema.schema_digest or len(set(names)) != len(names)
                        or set(names) != schema.control_fields | schema.payload_fields):
                    raise ValueError()
            except Exception:
                return self._refuse(self._deny("SCHEMA_INVALID"))

            try:
                resolved = {arg.name: self._store.resolve(arg.ref, run_id=context.run_id)
                            for arg in request.arguments}
            except Exception:
                return self._refuse(self._deny("PROVENANCE_MISSING"))

            try:
                arguments = {name: value.value for name, value in resolved.items()}
                resource = arguments["resource_id"]
                recipient = arguments.get("recipient")
                _identifier(resource)
                if "recipient" in arguments:
                    _identifier(recipient)
                # All payloads were bounded on ingestion. Bound the aggregate too.
                frozen = json.dumps(arguments, sort_keys=True, ensure_ascii=True,
                                    allow_nan=False, separators=(",", ":"))
                if len(frozen.encode()) > MAX_JSON_BYTES:
                    raise ValueError()
                scope = CapabilityScope(context.subject, context.run_id, schema.tool,
                                        schema.operation, resource, recipient)
                canonical = json.dumps([context.run_id, context.subject, request.node_id,
                    schema.tool, schema.operation, schema.schema_digest,
                    self._policy.policy_digest, json.loads(frozen)], sort_keys=True,
                    ensure_ascii=True, allow_nan=False, separators=(",", ":"))
                request_hash = sha256(canonical.encode()).hexdigest()
                if request_hash in self._uncertain:
                    return self._refuse(self._deny("REQUEST_UNCERTAIN", request_hash), status="unknown_effect")
                capability_valid = False
                try:
                    self._capabilities.validate(context.capability_handle, scope=scope, now=self._clock())
                    capability_valid = True
                except Exception:
                    pass
                destinations = frozenset({binding.destination} | ({recipient} if recipient is not None else set()))
                decision = self._policy.evaluate(PolicyContext(tool=schema.tool, operation=schema.operation,
                    resource=resource, recipient=recipient, destinations=destinations,
                    schema_digest=schema.schema_digest, request_hash=request_hash,
                    fields=tuple(FieldFact(name=name, integrity=value.label.integrity,
                        readers=value.label.readers) for name, value in resolved.items()),
                    capability_valid=capability_valid, budget_available=self._calls < self._max_calls,
                    approval_valid=False))
            except Exception:
                return self._refuse(self._deny("SCHEMA_INVALID", request_hash))

            if decision.outcome != "allow":
                return self._refuse(decision, status="require_approval" if decision.outcome == "require_approval" else "denied")
            if not self._audit(decision, "authorized"):
                return Receipt(self._deny("AUDIT_UNAVAILABLE", request_hash), "denied")
            try:
                self._capabilities.consume(context.capability_handle, scope=scope, now=self._clock())
            except Exception:
                return self._refuse(self._deny("CAPABILITY_INVALID", request_hash))

            self._calls += 1
            self._uncertain.add(request_hash)
            try:
                # Decode a new copy, so the adapter cannot mutate canonical bytes.
                output = await binding.invoke(json.loads(frozen))
                source = self._store.ingest(output, run_id=context.run_id, source_id=binding.source_id,
                    integrity="untrusted", readers=binding.source_readers)
                output_ref = self._store.derive(output, run_id=context.run_id, producer=ProducerIdentity.ADAPTER,
                    inputs=(source,) + tuple(arg.ref for arg in request.arguments if arg.name in schema.payload_fields),
                    controls=tuple(arg.ref for arg in request.arguments if arg.name in schema.control_fields))
            except BaseException as error:
                # Cancellation must propagate, but the reservation and uncertainty
                # survive it. Never convert an interrupted effect into retryable denial.
                self._audit(decision, "unknown_effect", "completion")
                if not isinstance(error, Exception):
                    raise
                return Receipt(decision, "unknown_effect")
            if not self._audit(decision, "completed", "completion"):
                return Receipt(decision, "unknown_effect")
            self._uncertain.remove(request_hash)
            return Receipt(decision, "completed", output_ref)
