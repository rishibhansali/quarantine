"""Trusted-host, process-local reader checks and single-use serialization.

Callers must use this checked serializer before provider input (including all
reused context), final user output, approval previews and telemetry. This
standalone component does not yet integrate those paths or the gateway. Direct
trusted application use of store.resolve is outside this contract.

Returning bytes is the authorization boundary; transport delivery belongs to
the caller and cannot be retried with the same permit. No TTL, persistence,
revocation, redaction, trace logging or containment of arbitrary host Python is
provided. Never give these internal credentials to models/untrusted clients.
"""

from dataclasses import dataclass, field
from hashlib import sha256
import json
import secrets
from threading import RLock

from .labels import validate_identifier
from .provenance import MAX_JSON_BYTES, ProvenanceStore, ValueRef, _json_bytes


class DisclosureError(ValueError):
    """Sanitized malformed, unauthorized or consumed disclosure request."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DisclosurePermit:
    """Opaque 256-bit internal credential; copying its token copies authority."""

    token: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.token) is not bytes or len(self.token) != 32:
            raise DisclosureError("invalid disclosure permit")


@dataclass(frozen=True, slots=True, repr=False)
class _Snapshot:
    run_id: str
    destination: str
    ref_ids: tuple[str, ...]
    readers: tuple[frozenset[str] | None, ...]
    digest: bytes
    payload: bytes


class DisclosureMediator:
    """Authorize and consume against one host-owned provenance store.

    The current internal interface takes explicit run_id, without a gateway
    credential-context dependency. Integrity never grants reader access.
    """

    def __init__(self, provenance: ProvenanceStore) -> None:
        if type(provenance) is not ProvenanceStore:
            raise DisclosureError("invalid provenance store")
        self._provenance = provenance
        self._lock = RLock()
        self._permits: dict[bytes, _Snapshot] = {}

    def _snapshot(self, refs: tuple[ValueRef, ...], *, destination: str,
                  run_id: str) -> _Snapshot:
        try:
            validate_identifier(destination)
            validate_identifier(run_id)
            if type(refs) is not tuple or not 1 <= len(refs) <= 128:
                raise DisclosureError("invalid disclosure request")
            ref_ids = []
            readers = []
            payload = bytearray(b'[')
            for ref in refs:
                if type(ref) is not ValueRef:
                    raise DisclosureError("invalid disclosure request")
                validate_identifier(ref.value_id)
                resolved = self._provenance.resolve(ref, run_id=run_id)
                audience = resolved.label.readers
                if audience is not None and destination not in audience:
                    raise DisclosureError("disclosure denied")
                # Reuse the store's strict JSON type/depth/nonfinite bounds;
                # no custom encoders or arbitrary object serialization.
                _json_bytes(resolved.value)
                encoded = json.dumps(resolved.value, sort_keys=True,
                                     ensure_ascii=False, allow_nan=False,
                                     separators=(',', ':')).encode('utf-8')
                if ref_ids:
                    payload.extend(b',')
                if len(payload) + len(encoded) + 1 > MAX_JSON_BYTES:
                    raise DisclosureError("disclosure denied")
                payload.extend(encoded)
                ref_ids.append(ref.value_id)
                readers.append(audience)
            payload.extend(b']')
            frozen = bytes(payload)
            return _Snapshot(run_id, destination, tuple(ref_ids), tuple(readers),
                             sha256(frozen).digest(), frozen)
        except (ValueError, TypeError, AttributeError, RuntimeError, OverflowError):
            raise DisclosureError("disclosure denied") from None

    def authorize(self, refs: tuple[ValueRef, ...], *, destination: str,
                  run_id: str) -> DisclosurePermit:
        """Freeze 1..128 ordered refs into at most 256 KiB of compact UTF-8 JSON."""
        with self._lock:
            snapshot = self._snapshot(refs, destination=destination, run_id=run_id)
            token = secrets.token_bytes(32)
            key = sha256(token).digest()
            while key in self._permits:
                token = secrets.token_bytes(32)
                key = sha256(token).digest()
            self._permits[key] = snapshot
            return DisclosurePermit(token=token)

    def serialize(self, permit: DisclosurePermit, *, refs: tuple[ValueRef, ...],
                  destination: str, run_id: str) -> bytes:
        """Recheck exact bindings and readers, then atomically consume once.

        Failed checks neither return payload bytes nor consume the credential.
        A separate mediator (even on this store) cannot consume this permit.
        """
        if type(permit) is not DisclosurePermit:
            raise DisclosureError("invalid disclosure permit")
        try:
            token = permit.token
            if type(token) is not bytes or len(token) != 32:
                raise DisclosureError("invalid disclosure permit")
        except AttributeError:
            raise DisclosureError("invalid disclosure permit") from None
        key = sha256(token).digest()
        with self._lock:
            authorized = self._permits.get(key)
            if authorized is None:
                raise DisclosureError("invalid disclosure permit")
            current = self._snapshot(refs, destination=destination, run_id=run_id)
            if current != authorized:
                raise DisclosureError("disclosure denied")
            del self._permits[key]
            return authorized.payload
