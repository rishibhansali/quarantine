"""Authenticated, bounded provenance snapshots for a trusted host.

This adapter is deliberately coupled to ProvenanceStore._records, _Record and
_json_bytes: provenance has no export/import API. Label construction and join
validation remain authoritative. Hosts must quiesce mutations during dump.
Only provenance is restored, never gateway, capability, approval or runtime state.

Authentication is not encryption. Expected metadata must come from trusted durable
state. Rolling back that state permits replay; this is not an anti-rollback anchor.
The host owns key generation, loading and persistence; no key is written here.
"""

import hmac
import json
import math

from .labels import Label, validate_identifier
from .provenance import MAX_JSON_BYTES, MAX_JSON_DEPTH, ProvenanceStore, _Record, _json_bytes

MAX_WIRE_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 1024
MAX_METADATA_ENTRIES = 1024
_MAGIC = b"QIFC-CHECKPOINT\x00\x00\x01"
_DOMAIN = b"quarantine-ifc/checkpoint/v0.1\x00"
_HEADER_BYTES = len(_MAGIC) + 32
_BODY_BYTES = MAX_WIRE_BYTES - _HEADER_BYTES
_ROOT_FIELDS = {"version", "run_id", "checkpoint_id", "sequence", "records"}
_SETS = ("readers", "source_ids", "data_dependencies", "control_dependencies")
_RECORD_FIELDS = {"value_id", "value", "integrity", *_SETS}


class CheckpointError(ValueError):
    """Sanitized checkpoint rejection; contains no payload, reference or key."""


def _reject() -> None:
    raise CheckpointError("invalid checkpoint")


def _metadata(run_id: str, checkpoint_id: str, sequence: int) -> None:
    validate_identifier(run_id)
    validate_identifier(checkpoint_id)
    if type(sequence) is not int or not 1 <= sequence <= 2**63 - 1:
        _reject()


def _pairs(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _parse(raw: bytes, *, depth_limit: int) -> object:
    # Preflight tokens and nesting BEFORE json.loads recursively builds objects.
    # scanstring decodes just one string, not a container or a recursive tree.
    text = raw.decode("utf-8")
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == '"':
            string, index = json.decoder.scanstring(text, index + 1, True)
            if len(string) > MAX_JSON_BYTES or len(string.encode("utf-8")) > MAX_JSON_BYTES:
                _reject()
            continue
        if char in "[{":
            depth += 1
            if depth > depth_limit:
                _reject()
        elif char in "]}":
            depth -= 1
            if depth < 0:
                _reject()
        elif char not in " \t\r\n:,":
            start = index
            while index < len(text) and text[index] not in ' \t\r\n:,[]{}"':
                index += 1
                if index - start > MAX_JSON_BYTES:
                    _reject()
            token = text[start:index]
            if token not in ("true", "false", "null"):
                if any(marker in token for marker in (".", "e", "E")):
                    if not math.isfinite(float(token)):
                        _reject()
                else:
                    int(token)  # also rejects nonstandard NaN/Infinity tokens
            continue
        index += 1
    if depth:
        _reject()
    def invalid_constant(_value):
        _reject()
    return json.loads(text, object_pairs_hook=_pairs,
                      parse_constant=invalid_constant)


def _id_set(value: object, *, nullable: bool = False) -> frozenset[str] | None:
    if value is None and nullable:
        return None
    if type(value) is not list or len(value) > MAX_METADATA_ENTRIES:
        _reject()
    result = set()
    for item in value:
        validate_identifier(item)
        if item in result:
            _reject()
        result.add(item)
    return frozenset(result)


def _graph(records: dict[str, _Record]) -> None:
    # Kahn traversal: bounded nodes/edges, no recursive graph traversal.
    pending = {}
    children = {value_id: [] for value_id in records}
    for value_id, record in records.items():
        label = record.label
        ancestors = label.data_dependencies | label.control_dependencies
        pending[value_id] = len(ancestors)
        for ancestor in ancestors:
            if ancestor not in records or ancestor == value_id:
                _reject()
            parent = records[ancestor].label
            # Equivalent to label.join(parent) == label, without repeatedly
            # copying/revalidating whole sets for each edge in a dense closure.
            # Labels have already passed the existing Label constructor.
            if ((parent.integrity == "untrusted" and label.integrity != "untrusted")
                    or (parent.readers is not None and
                        (label.readers is None or not label.readers <= parent.readers))
                    or not parent.source_ids <= label.source_ids
                    or not parent.data_dependencies <= label.data_dependencies
                    or not parent.control_dependencies <= label.control_dependencies):
                _reject()
            children[ancestor].append(value_id)
    ready = [value_id for value_id, count in pending.items() if count == 0]
    visited = 0
    while ready:
        value_id = ready.pop()
        visited += 1
        for child in children[value_id]:
            pending[child] -= 1
            if pending[child] == 0:
                ready.append(child)
    if visited != len(records):
        _reject()


def _append_json(output: bytearray, value: object) -> None:
    encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False,
                               sort_keys=True, separators=(",", ":"))
    for chunk in encoder.iterencode(value):
        encoded = chunk.encode("utf-8")
        if len(output) + len(encoded) > _BODY_BYTES:
            _reject()
        output.extend(encoded)


class CheckpointCodec:
    """Host-only codec using an exactly 32-byte secret and HMAC-SHA256.

    Wire: fixed magic/version, 32-byte MAC, canonical UTF-8 JSON body. The MAC
    covers a checkpoint-specific domain, magic and body. All public failures are
    CheckpointError. Neither repr nor exception messages expose secret material.
    """

    __slots__ = ("_key",)

    def __init__(self, *, key: bytes):
        if type(key) is not bytes or len(key) != 32:
            _reject()
        self._key = key

    def _mac(self, body: bytes | bytearray | memoryview) -> bytes:
        mac = hmac.new(self._key, digestmod="sha256")
        mac.update(_DOMAIN)
        mac.update(_MAGIC)
        mac.update(body)
        return mac.digest()

    def dump(self, store: ProvenanceStore, *, run_id: str,
             checkpoint_id: str, sequence: int) -> bytes:
        """Snapshot exactly one quiesced run, preserving every reference ID."""
        try:
            _metadata(run_id, checkpoint_id, sequence)
            if type(store) is not ProvenanceStore:
                _reject()
            records = {}
            for value_id, record in store._records.items():
                if record.run_id != run_id:
                    continue
                if len(records) >= MAX_RECORDS:
                    _reject()
                validate_identifier(value_id)
                if type(record) is not _Record or type(record.label) is not Label:
                    _reject()
                for name in _SETS:
                    members = getattr(record.label, name)
                    if members is not None and len(members) > MAX_METADATA_ENTRIES:
                        _reject()
                if type(record.payload) is not bytes or len(record.payload) > MAX_JSON_BYTES:
                    _reject()
                records[value_id] = record
            _graph(records)
            output = bytearray(b'{"checkpoint_id":')
            _append_json(output, checkpoint_id)
            output.extend(b',"records":[')
            for index, value_id in enumerate(sorted(records)):
                record = records[value_id]
                value = _parse(record.payload, depth_limit=MAX_JSON_DEPTH)
                _json_bytes(value)  # same payload validation as live ingestion
                fields = {"value_id": value_id, "value": value,
                          "integrity": record.label.integrity}
                for name in _SETS:
                    members = getattr(record.label, name)
                    fields[name] = None if members is None else sorted(members)
                # Reconstruct labels through their existing validation contract.
                Label(**{name: _id_set(fields[name], nullable=name == "readers")
                         for name in _SETS}, integrity=fields["integrity"])
                if index:
                    output.extend(b",")
                _append_json(output, fields)
            output.extend(b'],"run_id":')
            _append_json(output, run_id)
            output.extend(b',"sequence":')
            _append_json(output, sequence)
            output.extend(b',"version":"0.1"}')
            if len(output) > _BODY_BYTES:
                _reject()
            return _MAGIC + self._mac(output) + output
        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError,
                RuntimeError, AttributeError):
            raise CheckpointError("invalid checkpoint") from None

    def load(self, payload: bytes, *, run_id: str,
             checkpoint_id: str, sequence: int) -> ProvenanceStore:
        """Authenticate before parsing; expected metadata MUST be host-owned.

        Returns a new store only after full validation. No client-supplied label
        restore entry point is exposed separately from authentication.
        """
        try:
            _metadata(run_id, checkpoint_id, sequence)
            if (type(payload) is not bytes or not _HEADER_BYTES < len(payload) <= MAX_WIRE_BYTES
                    or not payload.startswith(_MAGIC)):
                _reject()
            body = memoryview(payload)[_HEADER_BYTES:]
            if not hmac.compare_digest(payload[len(_MAGIC):_HEADER_BYTES], self._mac(body)):
                _reject()
            # Root object + records array + record object add three containers.
            raw = _parse(bytes(body), depth_limit=MAX_JSON_DEPTH + 3)
            if type(raw) is not dict or raw.keys() != _ROOT_FIELDS:
                _reject()
            _metadata(raw["run_id"], raw["checkpoint_id"], raw["sequence"])
            if (raw["version"] != "0.1" or raw["run_id"] != run_id
                    or raw["checkpoint_id"] != checkpoint_id or raw["sequence"] != sequence):
                _reject()
            rows = raw["records"]
            if type(rows) is not list or len(rows) > MAX_RECORDS:
                _reject()
            records = {}
            for row in rows:
                if type(row) is not dict or row.keys() != _RECORD_FIELDS:
                    _reject()
                value_id = validate_identifier(row["value_id"])
                if value_id in records:
                    _reject()
                label = Label(integrity=row["integrity"], **{
                    name: _id_set(row[name], nullable=name == "readers") for name in _SETS})
                encoded = _json_bytes(row["value"])
                records[value_id] = _Record(run_id, label, encoded)
            _graph(records)
            store = ProvenanceStore()
            store._records = records
            return store
        except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError,
                RuntimeError, AttributeError):
            raise CheckpointError("invalid checkpoint") from None
