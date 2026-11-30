"""Bounded proposals and host-owned binding; no execution or model provider.

Host tables and authenticated intent are trusted Python inputs, never model wire
data. This module does not sandbox malicious host Python or grant capabilities.
"""

from dataclasses import dataclass
from functools import partial
from hashlib import sha256
import json
import math
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from .labels import validate_identifier
from .provenance import ProvenanceStore, ValueRef

MAX_PROPOSAL_BYTES = 64 * 1024
MAX_NESTING = 16
MAX_NODES = 32
MAX_FIELDS = 128
MAX_HOST_ENTRIES = 128
Kind = Literal['read', 'process', 'transform', 'request_effect']
_KINDS = ('read', 'process', 'transform', 'request_effect')
Identifier = Annotated[str, BeforeValidator(validate_identifier)]


class PlanError(ValueError):
    """Sanitized fail-closed plan or host-registration error."""


def _tuple(value, *, max_length: int):
    if type(value) not in (tuple, list):
        raise PlanError('invalid collection')
    # Check exact built-in collections before allocating a tuple or validating
    # their members; Field constraints alone run after this before-validator.
    if len(value) > max_length:
        raise PlanError('collection size limit exceeded')
    return tuple(value)


class _Wire(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra='forbid',
                              revalidate_instances='always', hide_input_in_errors=True)


class InputSource(_Wire):
    kind: Literal['value', 'node']
    id: Identifier


class PlanInput(_Wire):
    name: Identifier
    source: InputSource


class ProposalNode(_Wire):
    id: Identifier
    kind: Kind
    selection_id: Identifier
    inputs: Annotated[tuple[PlanInput, ...],
                      BeforeValidator(partial(_tuple, max_length=MAX_FIELDS)),
                      Field(max_length=MAX_FIELDS)]


class PlanProposal(_Wire):
    version: Literal['0.1']
    nodes: Annotated[tuple[ProposalNode, ...],
                     BeforeValidator(partial(_tuple, max_length=MAX_NODES)),
                     Field(min_length=1, max_length=MAX_NODES)]

    @classmethod
    def from_json(cls, raw: str | bytes) -> 'PlanProposal':
        """Reject size/depth before JSON construction; require one strict document."""
        try:
            if type(raw) not in (str, bytes) or len(raw) > MAX_PROPOSAL_BYTES:
                raise PlanError('invalid proposal')
            if type(raw) is bytes:
                raw = raw.decode('utf-8')
            if len(raw.encode('utf-8')) > MAX_PROPOSAL_BYTES:
                raise PlanError('invalid proposal')
            depth = 0
            quoted = escaped = False
            for char in raw:
                if quoted:
                    if escaped:
                        escaped = False
                    elif char == '\\':
                        escaped = True
                    elif char == '"':
                        quoted = False
                elif char == '"':
                    quoted = True
                elif char in '[{':
                    depth += 1
                    if depth > MAX_NESTING:
                        raise PlanError('invalid proposal')
                elif char in ']}':
                    depth -= 1
            return cls.model_validate(json.loads(raw, object_pairs_hook=_unique_object,
                                                parse_constant=_bad_number, parse_float=_finite))
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise PlanError('invalid proposal') from None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PlanError('duplicate JSON key')
        result[key] = value
    return result


def _bad_number(_):
    raise PlanError('invalid JSON number')


def _finite(value):
    result = float(value)
    if not math.isfinite(result):
        raise PlanError('invalid JSON number')
    return result


def _ref(ref):
    if type(ref) is not ValueRef:
        raise PlanError('invalid reference')
    validate_identifier(ref.value_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class HostControl:
    name: str
    ref: ValueRef

    def __post_init__(self):
        validate_identifier(self.name)
        _ref(self.ref)


@dataclass(frozen=True, slots=True, kw_only=True)
class HostSelection:
    selection_id: str
    kind: Kind
    target: str
    tool: str | None = None
    operation: str | None = None
    schema_digest: str | None = None
    controls: tuple[HostControl, ...] = ()
    payload_fields: tuple[str, ...] = ()

    def __post_init__(self):
        validate_identifier(self.selection_id)
        validate_identifier(self.target)
        if type(self.kind) is not str or self.kind not in _KINDS:
            raise PlanError('invalid selection kind')
        if self.kind in ('read', 'request_effect'):
            for item in (self.tool, self.operation, self.schema_digest):
                validate_identifier(item)
            # Tool target is the reviewed operation identifier, never a second
            # independently selectable operation.
            if self.target != self.operation:
                raise PlanError('inconsistent operation')
        elif any(item is not None for item in (self.tool, self.operation, self.schema_digest)):
            raise PlanError('unexpected tool metadata')
        for collection in (self.controls, self.payload_fields):
            if type(collection) is not tuple or len(collection) > MAX_FIELDS:
                raise PlanError('invalid fields')
        names = []
        for control in self.controls:
            if type(control) is not HostControl:
                raise PlanError('invalid control')
            control.__post_init__()
            names.append(control.name)
        names.extend(validate_identifier(name) for name in self.payload_fields)
        if len(names) != len(set(names)) or len(names) > MAX_FIELDS:
            raise PlanError('duplicate or overlapping fields')


@dataclass(frozen=True, slots=True, kw_only=True)
class HostValue:
    selection_id: str
    ref: ValueRef

    def __post_init__(self):
        validate_identifier(self.selection_id)
        _ref(self.ref)


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatedInput:
    name: str
    source: ValueRef | str

    def __post_init__(self):
        validate_identifier(self.name)
        if type(self.source) is str:
            validate_identifier(self.source)
        else:
            _ref(self.source)


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatedNode:
    id: str
    kind: Kind
    selection: HostSelection
    inputs: tuple[ValidatedInput, ...]
    dependencies: frozenset[str]

    def __post_init__(self):
        validate_identifier(self.id)
        if type(self.selection) is not HostSelection:
            raise PlanError('invalid selection')
        self.selection.__post_init__()
        if type(self.kind) is not str or self.kind != self.selection.kind:
            raise PlanError('mismatched kind')
        if type(self.inputs) is not tuple or len(self.inputs) > MAX_FIELDS:
            raise PlanError('invalid inputs')
        for item in self.inputs:
            if type(item) is not ValidatedInput:
                raise PlanError('invalid input')
            item.__post_init__()
        names = tuple(item.name for item in self.inputs)
        if len(names) != len(set(names)) or set(names) != set(self.selection.payload_fields):
            raise PlanError('incorrect payload fields')
        if type(self.dependencies) is not frozenset or len(self.dependencies) > MAX_NODES:
            raise PlanError('invalid dependencies')
        for dependency in self.dependencies:
            validate_identifier(dependency)
        if self.dependencies != frozenset(item.source for item in self.inputs if type(item.source) is str):
            raise PlanError('incorrect dependencies')


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatedPlan:
    version: Literal['0.1']
    run_id: str
    nodes: tuple[ValidatedNode, ...]
    proposal_digest: str

    def __post_init__(self):
        validate_identifier(self.run_id)
        if type(self.version) is not str or self.version != '0.1':
            raise PlanError('invalid version')
        if (type(self.proposal_digest) is not str or len(self.proposal_digest) != 64
                or any(char not in '0123456789abcdef' for char in self.proposal_digest)):
            raise PlanError('invalid digest')
        if type(self.nodes) is not tuple or not 1 <= len(self.nodes) <= MAX_NODES:
            raise PlanError('invalid nodes')
        depths = {}
        for node in self.nodes:
            if type(node) is not ValidatedNode:
                raise PlanError('invalid node')
            node.__post_init__()
            if node.id in depths or not node.dependencies <= depths.keys():
                raise PlanError('invalid dependencies')
            depth = 1 + max((depths[key] for key in node.dependencies), default=0)
            if depth > MAX_NESTING:
                raise PlanError('dependency depth exceeded')
            depths[node.id] = depth


def _table(records, cls):
    if type(records) is not tuple or len(records) > MAX_HOST_ENTRIES:
        raise PlanError('invalid host table')
    result = {}
    for record in records:
        if type(record) is not cls:
            raise PlanError('invalid host record')
        record.__post_init__()
        if record.selection_id in result:
            raise PlanError('duplicate host ID')
        result[record.selection_id] = record
    return result


def validate_plan(proposal: PlanProposal | dict, *, selections: tuple[HostSelection, ...],
                  values: tuple[HostValue, ...], store: ProvenanceStore,
                  run_id: str) -> ValidatedPlan:
    """Bind only supplied host IDs; never relabel model content or execute it.

    Dependencies are direct static node edges. A runtime must carry these edges
    into data/control ancestry; this validator does not produce runtime values.
    The digest is audit evidence, not an authorization token.
    """
    try:
        validate_identifier(run_id)
        # Revalidation traverses nested instances, including model_construct and
        # model_copy results. Strict shape bounds apply before serialization.
        proposal = PlanProposal.model_validate(proposal)
        canonical = json.dumps(proposal.model_dump(mode='json'), sort_keys=True,
                               ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        proposal = PlanProposal.from_json(canonical)
        selection_table = _table(selections, HostSelection)
        value_table = _table(values, HostValue)
        if selection_table.keys() & value_table.keys():
            raise PlanError('overlapping host IDs')
        for selection in selections:
            for control in selection.controls:
                if store.resolve(control.ref, run_id=run_id).label.integrity != 'trusted':
                    raise PlanError('untrusted control')
        for value in values:
            store.resolve(value.ref, run_id=run_id)
        nodes = []
        depths = {}
        for node in proposal.nodes:
            if node.id in depths:
                raise PlanError('duplicate node')
            selection = selection_table.get(node.selection_id)
            if selection is None or node.kind != selection.kind:
                raise PlanError('unknown or mismatched selection')
            names = tuple(item.name for item in node.inputs)
            if len(names) != len(set(names)) or set(names) != set(selection.payload_fields):
                raise PlanError('incorrect payload fields')
            inputs = []
            dependencies = set()
            for item in node.inputs:
                if item.source.kind == 'value':
                    if item.source.id not in value_table:
                        raise PlanError('unknown host value')
                    source = value_table[item.source.id].ref
                else:
                    if item.source.id not in depths:
                        raise PlanError('non-upstream node')
                    source = item.source.id
                    dependencies.add(source)
                inputs.append(ValidatedInput(name=item.name, source=source))
            depth = 1 + max((depths[key] for key in dependencies), default=0)
            if depth > MAX_NESTING:
                raise PlanError('dependency depth exceeded')
            depths[node.id] = depth
            nodes.append(ValidatedNode(id=node.id, kind=node.kind, selection=selection,
                                       inputs=tuple(inputs), dependencies=frozenset(dependencies)))
        return ValidatedPlan(version='0.1', run_id=run_id, nodes=tuple(nodes),
                             proposal_digest=sha256(canonical.encode('utf-8')).hexdigest())
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise PlanError('invalid plan or host binding') from None


def build_planner_payload(intent: str, *, selections: tuple[HostSelection, ...]) -> dict:
    """Project authenticated intent and reviewed schema metadata only.

    The host must separate quoted attachments from authenticated intent. Neither
    source values nor their labels/IDs are inspected, even for trusted controls.
    """
    try:
        if type(intent) is not str or len(intent) > 16 * 1024 or len(intent.encode('utf-8')) > 16 * 1024:
            raise PlanError('invalid intent')
        _table(selections, HostSelection)
        result = {'version': '0.1', 'intent': intent, 'selections': [
            {'selection_id': item.selection_id, 'kind': item.kind, 'target': item.target,
             'tool': item.tool, 'operation': item.operation, 'schema_digest': item.schema_digest,
             'control_fields': [control.name for control in item.controls],
             'payload_fields': list(item.payload_fields)} for item in selections]}
        # Explicit total bound in addition to each field/table bound.
        if len(json.dumps(result, ensure_ascii=False).encode('utf-8')) > MAX_PROPOSAL_BYTES:
            raise PlanError('planner payload too large')
        return result
    except (ValueError, TypeError, UnicodeError):
        raise PlanError('invalid planner input') from None
