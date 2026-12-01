"""Persistent exact-request approvals for a trusted host, not execution authority.

Every operation uses a caller-owned StateTransaction; results are tentative until
commit succeeds. Do not deliver previews, await, or perform effects inside that
transaction. The host authenticates the actor, delivers the checked preview, and
supplies trusted metadata and a clock. No UI, capability restoration, gateway
integration, effect recovery, encryption or whole-database rollback defense is
provided. Terminal rows are retained under the shared 4096-record state cap.
"""

from contextlib import contextmanager
from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
import re
import secrets
from typing import Literal

from .disclosure import DisclosureMediator
from .gateway import NamedArgument
from .labels import validate_identifier
from .persistence import PersistenceError, StateTransaction
from .provenance import MAX_JSON_BYTES, ProvenanceStore, ValueRef

_NAMESPACE = "approvals-v1"
_MAX_RECORD = 1024 * 1024
_MAX_PREVIEW = 512 * 1024
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TTL = timedelta(seconds=600)
_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class ApprovalError(ValueError):
    """Sanitized malformed, missing, expired or unauthorized approval."""


def _reject() -> None:
    raise ApprovalError("approval denied")


@contextmanager
def _validation():
    try:
        yield
    except Exception:
        raise ApprovalError("invalid approval") from None


@contextmanager
def _operation(tx: StateTransaction):
    try:
        if type(tx) is not StateTransaction:
            _reject()
        yield
    except BaseException as error:
        # An ended/foreign transaction may reject invalidation. Never replace
        # the original storage fault or cancellation with that secondary error.
        try:
            tx.invalidate()
        except BaseException:
            pass
        if isinstance(error, PersistenceError) or not isinstance(error, Exception):
            raise
        raise ApprovalError("approval denied") from None


def _hash(value: object) -> None:
    if type(value) is not str or not _HEX.fullmatch(value):
        _reject()


def _token(value: object) -> None:
    # Same character-count bound as gateway identifiers, with valid UTF-8.
    if type(value) is not str or not value.strip() or len(value) > 4096:
        _reject()
    value.encode("utf-8")


def _time(value: object) -> datetime:
    if type(value) is not datetime or value.utcoffset() is None:
        _reject()
    return value.astimezone(timezone.utc)


def _micros(value: datetime) -> int:
    delta = _time(value) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def _from_micros(value: object) -> datetime:
    if type(value) is not int:
        _reject()
    return _EPOCH + timedelta(microseconds=value)


@dataclass(frozen=True, slots=True, repr=False)
class ApprovalBinding:
    """Exact host binding, including all named refs and non-bearer capability ID."""

    run_id: str
    subject: str
    node_id: str
    tool: str
    operation: str
    schema_digest: str
    policy_digest: str
    request_hash: str
    capability_id: str
    resource_version: str
    destination: str
    arguments: tuple[NamedArgument, ...]

    def __post_init__(self) -> None:
        with _validation():
            _binding(self)


def _binding(value: object) -> None:
    if type(value) is not ApprovalBinding:
        _reject()
    for name in ("run_id", "destination"):
        validate_identifier(getattr(value, name))
    for name in ("subject", "node_id", "tool", "operation", "schema_digest", "resource_version"):
        _token(getattr(value, name))
    for name in ("policy_digest", "request_hash", "capability_id"):
        _hash(getattr(value, name))
    if type(value.arguments) is not tuple or not 1 <= len(value.arguments) <= 128:
        _reject()
    previous = None
    for arg in value.arguments:
        if type(arg) is not NamedArgument or type(arg.ref) is not ValueRef:
            _reject()
        _token(arg.name)
        validate_identifier(arg.ref.value_id)
        if previous is not None and arg.name <= previous:
            _reject()
        previous = arg.name


@dataclass(frozen=True, slots=True, repr=False)
class ApprovalRecord:
    """Immutable informational state; version is the enclosing storage CAS version."""

    format: Literal[1]
    approval_id: str
    binding: ApprovalBinding
    actor: str
    created_at: datetime
    expires_at: datetime
    last_checked_at: datetime
    state: Literal["pending", "approved", "rejected", "consumed"]
    preview_digest: str
    decided_at: datetime | None
    consumed_at: datetime | None
    version: int

    def __post_init__(self) -> None:
        with _validation():
            for name in ("created_at", "expires_at", "last_checked_at", "decided_at", "consumed_at"):
                value = getattr(self, name)
                if value is not None:
                    object.__setattr__(self, name, _time(value))
            _record(self)


def _record(value: object) -> None:
    if type(value) is not ApprovalRecord or type(value.format) is not int or value.format != 1:
        _reject()
    _hash(value.approval_id)
    _hash(value.preview_digest)
    _binding(value.binding)
    validate_identifier(value.actor)
    if type(value.version) is not int or not 1 <= value.version <= 2**63 - 1:
        _reject()
    created, expiry, checked = map(_time, (value.created_at, value.expires_at, value.last_checked_at))
    if not timedelta(0) < expiry - created <= _TTL or not created <= checked < expiry:
        _reject()
    if type(value.state) is not str or value.state not in ("pending", "approved", "rejected", "consumed"):
        _reject()
    if value.state == "pending":
        if value.decided_at is not None or value.consumed_at is not None:
            _reject()
    else:
        decided = _time(value.decided_at)
        if not created <= decided <= checked:
            _reject()
        if value.state == "consumed":
            consumed = _time(value.consumed_at)
            if not decided <= consumed == checked:
                _reject()
        elif value.consumed_at is not None or (value.state == "rejected" and decided != checked):
            _reject()


@dataclass(frozen=True, slots=True, repr=False)
class ApprovalPreview:
    """Checked JSON data, never HTML; delivery must wait for successful commit."""

    approval_id: str
    request_hash: str
    preview_digest: str
    expires_at: datetime
    payload: bytes

    def __post_init__(self) -> None:
        with _validation():
            for value in (self.approval_id, self.request_hash, self.preview_digest):
                _hash(value)
            object.__setattr__(self, "expires_at", _time(self.expires_at))
            if type(self.payload) is not bytes or not 0 < len(self.payload) <= _MAX_PREVIEW:
                _reject()
            if sha256(self.payload).hexdigest() != self.preview_digest:
                _reject()


def _binding_json(binding: ApprovalBinding) -> dict:
    _binding(binding)
    return {item.name: ( [{"name": arg.name, "ref": arg.ref.value_id} for arg in binding.arguments]
                         if item.name == "arguments" else getattr(binding, item.name))
            for item in fields(ApprovalBinding)}


def _json(value: object, *, ascii: bool = True) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=ascii,
                      allow_nan=False, separators=(",", ":")).encode("utf-8")


def _encode(record: ApprovalRecord) -> bytes:
    _record(record)
    result = {}
    for item in fields(ApprovalRecord):
        name = item.name
        if name == "version":
            continue
        value = getattr(record, name)
        if name == "binding":
            value = _binding_json(value)
        elif name.endswith("_at") and value is not None:
            value = _micros(value)
        result[name] = value
    raw = _json(result)
    if len(raw) > _MAX_RECORD:
        _reject()
    return raw


def _pairs(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _reject()
    return value


def _parse(raw: bytes) -> object:
    if type(raw) is not bytes or len(raw) > _MAX_RECORD:
        _reject()
    text = raw.decode("utf-8")
    depth = 0
    index = 0
    # Bound nesting BEFORE the recursive JSON decoder. Strings are skipped as
    # tokens, so braces or escaped quotes inside metadata do not count as depth.
    while index < len(text):
        char = text[index]
        if char == '"':
            token, index = json.decoder.scanstring(text, index + 1, True)
            token.encode("utf-8")  # Reject lone surrogate escapes too.
            continue
        if char in "[{":
            depth += 1
            if depth > 8:
                _reject()
        elif char in "]}":
            depth -= 1
            if depth < 0:
                _reject()
        index += 1
    if depth:
        _reject()
    return json.loads(text, object_pairs_hook=_pairs, parse_float=_float,
                      parse_constant=lambda _: _reject())


def _keys(value: object, names: set[str]) -> None:
    if type(value) is not dict or value.keys() != names:
        _reject()


def _decode(raw: bytes, *, approval_id: str, version: int) -> ApprovalRecord:
    data = _parse(raw)
    _keys(data, {item.name for item in fields(ApprovalRecord)} - {"version"})
    binding = data["binding"]
    _keys(binding, {item.name for item in fields(ApprovalBinding)})
    args = binding["arguments"]
    if type(args) is not list or not 1 <= len(args) <= 128:
        _reject()
    for arg in args:
        _keys(arg, {"name", "ref"})
    binding["arguments"] = tuple(NamedArgument(name=arg["name"], ref=ValueRef(value_id=arg["ref"])) for arg in args)
    data["binding"] = ApprovalBinding(**binding)
    for name in ("created_at", "expires_at", "last_checked_at", "decided_at", "consumed_at"):
        if data[name] is not None:
            data[name] = _from_micros(data[name])
    record = ApprovalRecord(**data, version=version)
    if record.approval_id != approval_id:
        _reject()
    return record


class ApprovalStore:
    """Caller-transaction approval state, backed by namespace ``approvals-v1``.

    All failures poison the transaction, including expected denials. Ordinary
    errors become ApprovalError; storage failures and BaseException signals are
    preserved. A host catching constructor errors inside a transaction must
    invalidate it itself. No global cache decides approval state.
    """

    def __init__(self, provenance: ProvenanceStore) -> None:
        with _validation():
            self._disclosure = DisclosureMediator(provenance)

    def _preview(self, binding: ApprovalBinding, *, actor: str, approval_id: str,
                 expires_at: datetime) -> ApprovalPreview:
        _binding(binding)
        refs = tuple(arg.ref for arg in binding.arguments)
        permit = self._disclosure.authorize(refs, destination=actor, run_id=binding.run_id)
        checked = self._disclosure.serialize(permit, refs=refs, destination=actor, run_id=binding.run_id)
        # BOTH canonical hashing and preview use these checked bytes. No second
        # unchecked provenance read can change what the host is shown.
        values = json.loads(checked)
        arguments = dict(zip((arg.name for arg in binding.arguments), values, strict=True))
        _token(arguments["resource_id"])
        if "recipient" in arguments:
            _token(arguments["recipient"])
        canonical_arguments = _json(arguments)
        if len(canonical_arguments) > MAX_JSON_BYTES:
            _reject()
        canonical = _json([binding.run_id, binding.subject, binding.node_id,
                           binding.tool, binding.operation, binding.schema_digest,
                           binding.policy_digest, arguments])
        if sha256(canonical).hexdigest() != binding.request_hash:
            _reject()
        payload = _json({"format": 1, "approval_id": approval_id, "actor": actor,
                         "expires_at": _micros(expires_at), "binding": _binding_json(binding),
                         "arguments": arguments}, ascii=False)
        if len(payload) > _MAX_PREVIEW:
            _reject()
        return ApprovalPreview(approval_id, binding.request_hash, sha256(payload).hexdigest(), expires_at, payload)

    def _load(self, tx: StateTransaction, approval_id: str, *, actor: str,
              now: datetime) -> ApprovalRecord:
        _hash(approval_id)
        validate_identifier(actor)
        row = tx.get(_NAMESPACE, approval_id)
        if row is None:
            _reject()
        record = _decode(row.payload, approval_id=approval_id, version=row.version)
        if record.actor != actor or record.state not in ("pending", "approved"):
            _reject()
        if not record.last_checked_at <= now < record.expires_at:
            _reject()
        return record

    def _reconstruct(self, record: ApprovalRecord) -> ApprovalPreview:
        _record(record)
        preview = self._preview(record.binding, actor=record.actor,
                                approval_id=record.approval_id, expires_at=record.expires_at)
        if preview.preview_digest != record.preview_digest:
            _reject()
        return preview

    def _save(self, tx: StateTransaction, record: ApprovalRecord, *, new: bool = False) -> ApprovalRecord:
        row = tx.put(_NAMESPACE, record.approval_id, _encode(record),
                     expected_version=None if new else record.version)
        return replace(record, version=row.version)

    def create(self, tx: StateTransaction, *, binding: ApprovalBinding, actor: str,
               now: datetime, expires_at: datetime | None = None) -> ApprovalPreview:
        """Create a random pending nonce only after successful checked disclosure."""
        with _operation(tx):
            _binding(binding)
            validate_identifier(actor)
            now = _time(now)
            expiry = now + _TTL if expires_at is None else _time(expires_at)
            if not timedelta(0) < expiry - now <= _TTL:
                _reject()
            approval_id = secrets.token_hex(32)
            preview = self._preview(binding, actor=actor, approval_id=approval_id, expires_at=expiry)
            self._save(tx, ApprovalRecord(1, approval_id, binding, actor, now, expiry, now,
                                         "pending", preview.preview_digest, None, None, 1), new=True)
            return preview

    def preview(self, tx: StateTransaction, approval_id: str, *, actor: str,
                now: datetime) -> ApprovalPreview:
        """Reauthorize every ref and persist the successful clock high-water mark."""
        with _operation(tx):
            now = _time(now)
            record = self._load(tx, approval_id, actor=actor, now=now)
            preview = self._reconstruct(record)
            self._save(tx, replace(record, last_checked_at=now))
            return preview

    def decide(self, tx: StateTransaction, approval_id: str, *, actor: str,
               request_hash: str, preview_digest: str, approve: bool,
               now: datetime) -> ApprovalRecord:
        """Bind authenticated actor, pending nonce and both exact digests once."""
        with _operation(tx):
            _hash(request_hash)
            _hash(preview_digest)
            if type(approve) is not bool:
                _reject()
            now = _time(now)
            record = self._load(tx, approval_id, actor=actor, now=now)
            if (record.state != "pending" or request_hash != record.binding.request_hash
                    or preview_digest != record.preview_digest):
                _reject()
            self._reconstruct(record)
            return self._save(tx, replace(record, state="approved" if approve else "rejected",
                                          decided_at=now, last_checked_at=now))

    def consume(self, tx: StateTransaction, approval_id: str, *, actor: str,
                binding: ApprovalBinding, now: datetime) -> ApprovalRecord:
        """Spend once after exact full-binding, current provenance and reader checks."""
        with _operation(tx):
            _binding(binding)
            now = _time(now)
            record = self._load(tx, approval_id, actor=actor, now=now)
            if record.state != "approved" or record.binding != binding:
                _reject()
            self._reconstruct(record)
            return self._save(tx, replace(record, state="consumed", consumed_at=now, last_checked_at=now))
