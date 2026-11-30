"""Bounded, single-attempt execution of an untrusted plan proposal.

Host callables are trusted registrations, not a sandbox. The processor receives
only a JSON array of controls (host order), then payloads (declared field order).
No feedback path to a planner exists. Receipts expose references, never values;
final output requires a separate DisclosureMediator authorization.

Run admission is process-local and never evicts IDs. A new instance, crash or
restart loses this protection: this is not durable exactly-once or resumption.
Async processor timeouts require cooperative cancellation; use an isolated
transport to constrain hostile computation. Gateway owns tool-call lifetimes.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import inspect
import math
from threading import Lock
from typing import Literal

from .capabilities import CapabilityScope
from .disclosure import DisclosureMediator
from .gateway import ExecutionContext, Gateway, GatewayRequest, NamedArgument
from .labels import validate_identifier
from .plan import HostSelection, HostValue, MAX_NODES, PlanProposal, validate_plan
from .provenance import JsonValue, ProducerIdentity, ProvenanceStore, ValueRef


class RuntimeExecutionError(RuntimeError):
    """Sanitized host configuration, admission or whole-plan preflight failure."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ProcessorBinding:
    target: str
    destination: str
    process: Callable[[bytes], Awaitable[JsonValue]] = field(repr=False)

    def __post_init__(self):
        try:
            validate_identifier(self.target)
            validate_identifier(self.destination)
            if not (inspect.iscoroutinefunction(self.process) or
                    (callable(self.process) and inspect.iscoroutinefunction(self.process.__call__))):
                raise ValueError()
        except Exception:
            raise RuntimeExecutionError('INVALID_PROCESSOR_BINDING') from None


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeCredential:
    node_id: str
    context: ExecutionContext = field(repr=False)

    def __post_init__(self):
        try:
            validate_identifier(self.node_id)
            if type(self.context) is not ExecutionContext:
                raise ValueError()
            self.context.__post_init__()
        except Exception:
            raise RuntimeExecutionError('INVALID_NODE_CREDENTIAL') from None


type Status = Literal['completed', 'denied', 'require_approval', 'unknown_effect', 'failed']
_STATUSES = frozenset({'completed', 'denied', 'require_approval', 'unknown_effect', 'failed'})


def _metadata(status, reasons):
    if type(status) is not str or status not in _STATUSES:
        raise ValueError()
    if type(reasons) is not tuple or not 1 <= len(reasons) <= 128:
        raise ValueError()
    for reason in reasons:
        validate_identifier(reason)


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeReceipt:
    node_id: str
    status: Status
    reason_codes: tuple[str, ...]
    output: ValueRef | None = None

    def __post_init__(self):
        try:
            validate_identifier(self.node_id)
            _metadata(self.status, self.reason_codes)
            if self.status == 'completed':
                if type(self.output) is not ValueRef:
                    raise ValueError()
                validate_identifier(self.output.value_id)
            elif self.output is not None:
                raise ValueError()
        except Exception:
            raise RuntimeExecutionError('INVALID_NODE_RECEIPT') from None


@dataclass(frozen=True, slots=True, kw_only=True)
class RunReceipt:
    run_id: str
    status: Status
    reason_codes: tuple[str, ...]
    nodes: tuple[NodeReceipt, ...]

    def __post_init__(self):
        try:
            validate_identifier(self.run_id)
            _metadata(self.status, self.reason_codes)
            if type(self.nodes) is not tuple or not 1 <= len(self.nodes) <= MAX_NODES:
                raise ValueError()
            seen = set()
            for index, node in enumerate(self.nodes):
                if type(node) is not NodeReceipt:
                    raise ValueError()
                node.__post_init__()
                if node.node_id in seen or (index < len(self.nodes) - 1 and node.status != 'completed'):
                    raise ValueError()
                seen.add(node.node_id)
            if self.status != self.nodes[-1].status:
                raise ValueError()
        except Exception:
            raise RuntimeExecutionError('INVALID_RUN_RECEIPT') from None


class Runtime:
    """Execute a validated bounded DAG once, stopping on its first failure.

The provenance store, mediator and gateway must share the same host-owned store.
Registrations are frozen on construction; do not mutate boundary internals while
running. Use one event loop, as required by the supplied Gateway. The admission
lock covers only a bounded set update and never spans an await or tool call.
"""

    def __init__(self, *, provenance: ProvenanceStore, disclosure: DisclosureMediator,
                 gateway: Gateway, processors: tuple[ProcessorBinding, ...],
                 timeout_seconds: float = 10, max_runs: int = 128):
        try:
            if (type(provenance) is not ProvenanceStore or type(disclosure) is not DisclosureMediator
                    or type(gateway) is not Gateway):
                raise ValueError()
            # These components currently have no public identity/schema query.
            # Read-only coupling is required to preflight before prefix effects.
            if disclosure._provenance is not provenance or gateway._store is not provenance:
                raise ValueError()
            if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
                    or timeout_seconds <= 0 or type(max_runs) is not int or max_runs <= 0):
                raise ValueError()
            if type(processors) is not tuple or len(processors) > 128:
                raise ValueError()
            registry = {}
            for binding in processors:
                if type(binding) is not ProcessorBinding:
                    raise ValueError()
                binding.__post_init__()
                if binding.target in registry:
                    raise ValueError()
                registry[binding.target] = binding
        except Exception:
            raise RuntimeExecutionError('INVALID_RUNTIME_CONFIGURATION') from None
        self._store = provenance
        self._disclosure = disclosure
        self._gateway = gateway
        self._processors = registry
        self._timeout = timeout_seconds
        self._max_runs = max_runs
        self._attempted: set[str] = set()
        self._admission_lock = Lock()

    def _admit(self, run_id):
        try:
            validate_identifier(run_id)
        except Exception:
            raise RuntimeExecutionError('INVALID_RUN_ID') from None
        with self._admission_lock:
            if run_id in self._attempted:
                raise RuntimeExecutionError('RUN_ALREADY_ATTEMPTED')
            if len(self._attempted) >= self._max_runs:
                raise RuntimeExecutionError('RUN_LIMIT_REACHED')
            self._attempted.add(run_id)

    def _preflight(self, proposal, selections, values, run_id, credentials):
        try:
            plan = validate_plan(proposal, selections=selections, values=values,
                                 store=self._store, run_id=run_id)
            if type(credentials) is not tuple or len(credentials) > MAX_NODES:
                raise ValueError()
            contexts = {}
            for credential in credentials:
                if type(credential) is not NodeCredential:
                    raise ValueError()
                credential.__post_init__()
                if credential.node_id in contexts or credential.context.run_id != run_id:
                    raise ValueError()
                contexts[credential.node_id] = credential.context
            tool_ids = set()
            for node in plan.nodes:
                selection = node.selection
                if node.kind in ('read', 'request_effect'):
                    tool_ids.add(node.id)
                    binding = self._gateway._bindings[(selection.tool, selection.operation)]
                    schema = binding.schema
                    if (selection.schema_digest != schema.schema_digest or
                            frozenset(c.name for c in selection.controls) != schema.control_fields or
                            frozenset(selection.payload_fields) != schema.payload_fields):
                        raise ValueError()
                else:
                    if not (node.inputs or selection.controls):
                        raise ValueError()
                    if node.kind == 'process' and selection.target not in self._processors:
                        raise ValueError()
                    if node.kind == 'transform' and selection.target != 'collect':
                        raise ValueError()
            if contexts.keys() != tool_ids:
                raise ValueError()
            # Validate every credential before even the first read. Execution
            # still revalidates and consumes inside Gateway; this grants nothing.
            for node in plan.nodes:
                if node.id not in tool_ids:
                    continue
                selection = node.selection
                context = contexts[node.id]
                control_values = {c.name: self._store.resolve(c.ref, run_id=run_id).value
                                  for c in selection.controls}
                # Match Gateway's resolved identifier constraints. An absent
                # recipient permits destination=None; a present null does not.
                for name in ('resource_id', 'recipient'):
                    if name == 'recipient' and name not in control_values:
                        continue
                    value = control_values[name]
                    if type(value) is not str or not value.strip() or len(value) > 4096:
                        raise ValueError()
                scope = CapabilityScope(context.subject, run_id, selection.tool, selection.operation,
                    control_values['resource_id'], control_values.get('recipient'))
                self._gateway._capabilities.validate(context.capability_handle,
                    scope=scope, now=self._gateway._clock())
            return plan, contexts
        except Exception:
            raise RuntimeExecutionError('PREFLIGHT_FAILED') from None

    async def run(self, proposal: PlanProposal | dict, *, selections: tuple[HostSelection, ...],
                  values: tuple[HostValue, ...], run_id: str,
                  credentials: tuple[NodeCredential, ...]) -> RunReceipt:
        """Admit even failed attempts; no retry, rollback, replanning or raw output.

        Preflight errors raise sanitized RuntimeExecutionError. Execution failures
        return a sanitized successful-prefix receipt; external cancellation always
        propagates and leaves the run ID consumed.
        """
        self._admit(run_id)
        plan, contexts = self._preflight(proposal, selections, values, run_id, credentials)
        outputs = {}
        receipts = []
        for node in plan.nodes:
            receipt = await self._execute(node, outputs, contexts, run_id)
            receipts.append(receipt)
            if receipt.status != 'completed':
                return RunReceipt(run_id=run_id, status=receipt.status,
                                  reason_codes=receipt.reason_codes, nodes=tuple(receipts))
            outputs[node.id] = receipt.output
        return RunReceipt(run_id=run_id, status='completed', reason_codes=('COMPLETED',), nodes=tuple(receipts))

    async def _execute(self, node, outputs, contexts, run_id):
        def failure(status, *reasons):
            return NodeReceipt(node_id=node.id, status=status, reason_codes=tuple(reasons))

        selection = node.selection
        try:
            sources = {item.name: item.source for item in node.inputs}
            payload = tuple(sources[name] if type(sources[name]) is ValueRef else outputs[sources[name]]
                            for name in selection.payload_fields)
            controls = tuple(control.ref for control in selection.controls)
            # Stable plan execution order, independent of frozenset iteration.
            dependencies = tuple(ref for key, ref in outputs.items() if key in node.dependencies)
            for ref in controls + payload + dependencies:
                self._store.resolve(ref, run_id=run_id)
        except Exception:
            return failure('failed', 'PROVENANCE_MISSING')

        if node.kind in ('read', 'request_effect'):
            try:
                request = GatewayRequest(node_id=node.id, tool=selection.tool, operation=selection.operation,
                    schema_digest=selection.schema_digest, arguments=(
                        tuple(NamedArgument(name=c.name, ref=c.ref) for c in selection.controls) +
                        tuple(NamedArgument(name=name, ref=ref) for name, ref in zip(selection.payload_fields, payload))))
                result = await self._gateway.execute(request, context=contexts[node.id])
                if result.status != 'completed':
                    return failure(result.status, *result.decision.reason_codes)
                output = self._store.derive(self._store.resolve(result.output, run_id=run_id).value,
                    run_id=run_id, producer=ProducerIdentity.TRANSFORM, inputs=(result.output,),
                    controls=controls + dependencies)
            except Exception:
                # An unexpected gateway failure may follow an actual effect.
                return failure('unknown_effect', 'GATEWAY_FAILED')
        else:
            if node.kind == 'process':
                binding = self._processors[selection.target]
                try:
                    exposed = controls + payload
                    permit = self._disclosure.authorize(exposed, destination=binding.destination, run_id=run_id)
                    raw = self._disclosure.serialize(permit, refs=exposed, destination=binding.destination, run_id=run_id)
                except Exception:
                    return failure('denied', 'DISCLOSURE_DENIED')
                try:
                    async with asyncio.timeout(self._timeout):
                        value = await binding.process(raw)
                except TimeoutError:
                    return failure('failed', 'PROCESS_TIMEOUT')
                except Exception:
                    return failure('failed', 'PROCESS_FAILED')
                producer = ProducerIdentity.MODEL
            else:
                value = [self._store.resolve(ref, run_id=run_id).value for ref in payload]
                producer = ProducerIdentity.TRANSFORM
            try:
                output = self._store.derive(value, run_id=run_id, producer=producer,
                    inputs=payload, controls=controls + dependencies)
            except Exception:
                return failure('failed', 'PROCESS_FAILED' if node.kind == 'process' else 'TRANSFORM_FAILED')
        return NodeReceipt(node_id=node.id, status='completed', reason_codes=('COMPLETED',), output=output)
