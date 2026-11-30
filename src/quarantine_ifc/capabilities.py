"""Process-local capabilities issued by a trusted host, never by a model.

Consumption is atomic only within this store. It does not transact external
side effects or provide durable recovery. There is deliberately no refund API.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import secrets
import threading


class CapabilityError(ValueError):
    """A malformed or unauthorized capability request (no secret in messages)."""


def _identifier(value: object) -> None:
    if type(value) is not str or not value.strip() or len(value) > 4096:
        raise CapabilityError("Invalid scope identifier")


def _timestamp(value: object) -> datetime:
    if type(value) is not datetime:
        raise CapabilityError("Invalid timestamp")
    try:
        if value.utcoffset() is None:
            raise CapabilityError("Timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)
    except Exception:
        raise CapabilityError("Invalid timezone-aware timestamp") from None


@dataclass(frozen=True, slots=True)
class CapabilityScope:
    """Exact identifiers; None is a distinct destination, never a wildcard."""

    subject: str
    run_id: str
    tool: str
    operation: str
    resource: str
    destination: str | None = None

    def __post_init__(self) -> None:
        for value in (self.subject, self.run_id, self.tool, self.operation, self.resource):
            _identifier(value)
        if self.destination is not None:
            _identifier(self.destination)


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    """Informational point-in-time state, never an execution authorization."""

    capability_id: str
    scope: CapabilityScope
    expires_at: datetime
    remaining_uses: int
    revoked: bool


@dataclass(frozen=True, slots=True)
class _Grant:
    scope: CapabilityScope
    expires_at: datetime
    max_uses: int


@dataclass(slots=True)
class _Usage:
    used: int = 0
    revoked: bool = False


class CapabilityStore:
    """Trusted-host authority with hashed handles and lock-protected state.

    Callers supply trusted aware timestamps. Validation does not reserve a use;
    the gateway must consume again at execution and handle effects separately.
    Restart loses all grants, so old handles fail closed in a fresh store.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._grants: dict[str, tuple[_Grant, _Usage]] = {}

    @staticmethod
    def _key(handle: str) -> str:
        if (type(handle) is not str or len(handle) != 43
                or any(c not in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_' for c in handle)):
            raise CapabilityError("Invalid capability")
        return sha256(handle.encode('ascii')).hexdigest()

    def issue(
        self, *, subject: str, run_id: str, tool: str, operation: str,
        resource: str, destination: str | None = None, expires_at: datetime,
        max_uses: int, now: datetime,
    ) -> str:
        """Issue a new handle for one exact scope and a future expiration."""
        scope = CapabilityScope(subject, run_id, tool, operation, resource, destination)
        expires_at, now = _timestamp(expires_at), _timestamp(now)
        if expires_at <= now:
            raise CapabilityError("Expiration must be in the future")
        if type(max_uses) is not int or max_uses <= 0:
            raise CapabilityError("Use limit must be a positive integer")
        grant = _Grant(scope, expires_at, max_uses)
        with self._lock:
            while True:
                handle = secrets.token_urlsafe(32)
                key = self._key(handle)
                if key not in self._grants:
                    self._grants[key] = (grant, _Usage())
                    return handle

    def _checked(
        self, key: str, scope: CapabilityScope, now: datetime,
    ) -> tuple[_Grant, _Usage]:
        # Only called while holding _lock; no user callbacks inside this check.
        entry = self._grants.get(key)
        if entry is None:
            raise CapabilityError("Invalid capability")
        grant, usage = entry
        if (usage.revoked or usage.used >= grant.max_uses
                or now >= grant.expires_at or scope != grant.scope):
            raise CapabilityError("Capability denied")
        return grant, usage

    @staticmethod
    def _snapshot(key: str, grant: _Grant, usage: _Usage) -> CapabilitySnapshot:
        return CapabilitySnapshot(key, grant.scope, grant.expires_at,
                                  grant.max_uses - usage.used, usage.revoked)

    def _access(
        self, handle: str, scope: CapabilityScope, now: datetime, *, consume: bool,
    ) -> CapabilitySnapshot:
        key = self._key(handle)
        if type(scope) is not CapabilityScope:
            raise CapabilityError("Invalid capability scope")
        scope.__post_init__()
        now = _timestamp(now)
        with self._lock:
            grant, usage = self._checked(key, scope, now)
            if consume:
                usage.used += 1
            return self._snapshot(key, grant, usage)

    def validate(
        self, handle: str, *, scope: CapabilityScope, now: datetime,
    ) -> CapabilitySnapshot:
        """Return current state without spending a use, or fail closed."""
        return self._access(handle, scope, now, consume=False)

    def consume(
        self, handle: str, *, scope: CapabilityScope, now: datetime,
    ) -> CapabilitySnapshot:
        """Validate and spend exactly one use atomically; return post-use state."""
        return self._access(handle, scope, now, consume=True)

    def revoke(self, handle: str) -> None:
        """Immediately revoke a known handle; repeated revocation is harmless."""
        key = self._key(handle)
        with self._lock:
            entry = self._grants.get(key)
            if entry is None:
                raise CapabilityError("Invalid capability")
            entry[1].revoked = True
