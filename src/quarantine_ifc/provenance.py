"""Run-bound provenance owned by the trusted runtime, never by a model.

This in-process store is not a sandbox against malicious host Python. Callers
must record every input and control exposed to a producer. No persistence or
disclosure authorization is provided here.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
import math
import secrets
from typing import Iterator

from .labels import Integrity, Label, validate_identifier

type JsonValue = None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]
MAX_JSON_DEPTH = 16
MAX_JSON_BYTES = 256 * 1024


class ProvenanceError(ValueError):
    """Sanitized failure to establish provenance or bounded JSON."""


class ProducerIdentity(Enum):
    """Host-selected producer category; never accept a model's declaration."""

    USER = "user"
    ADAPTER = "adapter"
    TRANSFORM = "transform"
    MODEL = "model"


@dataclass(frozen=True, slots=True, kw_only=True)
class ValueRef:
    """Opaque handle only; the store record supplies all authority."""

    value_id: str

    def __post_init__(self) -> None:
        validate_identifier(self.value_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class LabeledValue:
    """Resolved snapshot with immutable metadata and a private payload copy."""

    value_id: str
    run_id: str
    label: Label
    value: JsonValue = field(repr=False)

    def __post_init__(self) -> None:
        validate_identifier(self.value_id)
        validate_identifier(self.run_id)
        if type(self.label) is not Label:
            raise ProvenanceError("invalid label")


@dataclass(frozen=True, slots=True)
class _Record:
    run_id: str
    label: Label
    payload: bytes = field(repr=False)


def _json_bytes(value: JsonValue) -> bytes:
    """Iteratively encode; reject depth/size before copying or recursive work.

    Depth counts containers, so a scalar has depth zero. Iterator frames keep
    wide containers from allocating a second unbounded traversal stack.
    """
    output = bytearray()

    def emit(chunk: str) -> None:
        encoded = chunk.encode("utf-8")
        if len(output) + len(encoded) > MAX_JSON_BYTES:
            raise ProvenanceError("JSON size limit exceeded")
        output.extend(encoded)

    def scalar(item: object) -> None:
        kind = type(item)
        if kind is str:
            if len(item) > MAX_JSON_BYTES:
                raise ProvenanceError("JSON size limit exceeded")
        elif kind is float:
            if not math.isfinite(item):
                raise ProvenanceError("invalid JSON number")
        elif kind is int:
            # Bound work before converting arbitrary-precision integers.
            # Python's own decimal conversion bound may reject smaller ints.
            if item.bit_length() > MAX_JSON_BYTES * 4:
                raise ProvenanceError("JSON size limit exceeded")
        elif item is not None and kind is not bool:
            raise ProvenanceError("invalid JSON type")
        emit(json.dumps(item, ensure_ascii=False, allow_nan=False, separators=(",", ":")))

    # Each frame is (iterator, dictionary?, first item?). No recursive traversal.
    stack: list[tuple[Iterator, bool, bool]] = []
    current = value
    try:
        while True:
            if type(current) in (list, dict):
                if len(stack) >= MAX_JSON_DEPTH:
                    raise ProvenanceError("JSON depth limit exceeded")
                is_dict = type(current) is dict
                emit("{" if is_dict else "[")
                stack.append((iter(current.items() if is_dict else current), is_dict, True))
            else:
                scalar(current)
            while stack:
                iterator, is_dict, first = stack[-1]
                try:
                    item = next(iterator)
                except StopIteration:
                    emit("}" if is_dict else "]")
                    stack.pop()
                    continue
                if not first:
                    emit(",")
                stack[-1] = (iterator, is_dict, False)
                if is_dict:
                    key, current = item
                    if type(key) is not str:
                        raise ProvenanceError("invalid JSON key")
                    scalar(key)
                    emit(":")
                else:
                    current = item
                break
            else:
                return bytes(output)
    except ProvenanceError:
        raise
    except (ValueError, TypeError, UnicodeError, RuntimeError, OverflowError):
        raise ProvenanceError("invalid JSON payload") from None


class ProvenanceStore:
    """Host-only ingestion and derivation; labels cannot be supplied on refs."""

    def __init__(self) -> None:
        self._records: dict[str, _Record] = {}

    def _put(self, value: JsonValue, *, run_id: str, label: Label) -> ValueRef:
        payload = _json_bytes(value)
        value_id = "v_" + secrets.token_urlsafe(32)
        while value_id in self._records:
            value_id = "v_" + secrets.token_urlsafe(32)
        self._records[value_id] = _Record(run_id, label, payload)
        return ValueRef(value_id=value_id)

    def ingest(self, value: JsonValue, *, run_id: str, source_id: str,
               integrity: Integrity, readers: frozenset[str] | None) -> ValueRef:
        """Trusted host entry point for sources/constants, not a model API."""
        validate_identifier(run_id)
        validate_identifier(source_id)
        label = Label(integrity=integrity, readers=readers, source_ids=frozenset({source_id}))
        return self._put(value, run_id=run_id, label=label)

    def _record(self, ref: ValueRef, *, run_id: str) -> _Record:
        validate_identifier(run_id)
        if type(ref) is not ValueRef:
            raise ProvenanceError("invalid value reference")
        record = self._records.get(ref.value_id)
        if record is None or record.run_id != run_id:
            raise ProvenanceError("unknown value reference")
        return record

    def resolve(self, ref: ValueRef, *, run_id: str) -> LabeledValue:
        """Resolve only known refs in this run; return a fresh JSON payload."""
        record = self._record(ref, run_id=run_id)
        return LabeledValue(value_id=ref.value_id, run_id=record.run_id,
                            label=record.label, value=json.loads(record.payload))

    def derive(self, value: JsonValue, *, inputs: tuple[ValueRef, ...],
               controls: tuple[ValueRef, ...], run_id: str,
               producer: ProducerIdentity) -> ValueRef:
        """Join all declared data/control ancestry; model outputs are untrusted."""
        validate_identifier(run_id)
        if type(producer) is not ProducerIdentity:
            raise ProvenanceError("invalid producer")
        if type(inputs) is not tuple or type(controls) is not tuple or not (inputs or controls):
            raise ProvenanceError("derivation requires explicit ancestry")
        label = Label(integrity="untrusted" if producer is ProducerIdentity.MODEL else "trusted")
        for refs in (inputs, controls):
            for ref in refs:
                label = label.join(self._record(ref, run_id=run_id).label)
        label = label.join(Label(
            integrity="trusted",
            data_dependencies=frozenset(ref.value_id for ref in inputs),
            control_dependencies=frozenset(ref.value_id for ref in controls),
        ))
        return self._put(value, run_id=run_id, label=label)
