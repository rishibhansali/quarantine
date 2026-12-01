"""Persistent, host-accounted ceilings; not provider billing or effect execution.

Every store method uses a caller-owned StateTransaction. Returned records are
tentative until commit succeeds; never await or perform effects inside it.
Commit start before I/O. Unknown usage after start retains the complete hold,
including across restart. Terminal reservations remain non-reusable tombstones.
Trusted limits, worst-case amounts and a trustworthy clock are host obligations.
"""
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
import json
import re
from typing import Literal

from .labels import validate_identifier
from .persistence import ConflictError, PersistenceError, StateTransaction

_MAX = 2**63 - 1
_MAX_BYTES = 16 * 1024
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_BUDGETS = "budgets-v1"
_RESERVATIONS = "reservations-v1"


class BudgetError(ValueError):
    """Sanitized domain denial; the containing transaction must roll back."""


def _require(condition: bool) -> None:
    if not condition:
        raise BudgetError("invalid budget operation")


def _integer(value: object, *, minimum: int = 0) -> int:
    _require(type(value) is int and minimum <= value <= _MAX)
    return value


def _time(value: object) -> datetime:
    _require(type(value) is datetime and value.utcoffset() is not None)
    return value.astimezone(timezone.utc)


def _micros(value: datetime) -> int:
    delta = _time(value) - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _from_micros(value: object) -> datetime:
    _require(type(value) is int and -_MAX - 1 <= value <= _MAX)
    return _EPOCH + timedelta(microseconds=value)


def _digest(value: object) -> None:
    _require(type(value) is str and _HASH.fullmatch(value) is not None)


def _validated(method):
    """Constructors expose no untrusted values or underlying error messages."""
    @wraps(method)
    def checked(self):
        try:
            method(self)
        except Exception:
            raise BudgetError("invalid budget record") from None
    return checked


def _typed(value, cls):
    # Reconstruct even frozen dataclasses: object.__new__/__setattr__ bypass them.
    _require(type(value) is cls)
    return cls(**{f.name: getattr(value, f.name) for f in fields(cls)})


@dataclass(frozen=True, slots=True)
class BudgetAmount:
    steps: int
    input_tokens: int
    output_tokens: int
    cost_micro_usd: int

    @_validated
    def __post_init__(self) -> None:
        for f in fields(self):
            _integer(getattr(self, f.name))


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    max_steps: int
    max_wall_seconds: int
    max_input_tokens: int
    max_output_tokens: int
    max_cost_micro_usd: int

    @_validated
    def __post_init__(self) -> None:
        for f in fields(self):
            _integer(getattr(self, f.name))


def _units(amount: BudgetAmount) -> tuple[int, ...]:
    return (amount.steps, amount.input_tokens, amount.output_tokens, amount.cost_micro_usd)


def _ceiling(limits: BudgetLimits) -> BudgetAmount:
    return BudgetAmount(limits.max_steps, limits.max_input_tokens,
                        limits.max_output_tokens, limits.max_cost_micro_usd)


def _within(amount: BudgetAmount, ceiling: BudgetAmount) -> None:
    _require(all(a <= b for a, b in zip(_units(amount), _units(ceiling))))


def _add(a: BudgetAmount, b: BudgetAmount) -> BudgetAmount:
    return BudgetAmount(*(x + y for x, y in zip(_units(a), _units(b))))


def _subtract(a: BudgetAmount, b: BudgetAmount) -> BudgetAmount:
    return BudgetAmount(*(x - y for x, y in zip(_units(a), _units(b))))


def _aggregate(amount: BudgetAmount) -> None:
    # Every held or settled attempt has at least one nonrefundable step.
    _require(amount.steps > 0 or not any(_units(amount)))


def _record_header(record) -> None:
    _require(type(record.format) is int and record.format == 1)
    validate_identifier(record.run_id)
    _integer(record.version, minimum=1)


def _times(record, *names: str) -> None:
    for name in names:
        value = getattr(record, name)
        object.__setattr__(record, name, _time(value))


@dataclass(frozen=True, slots=True)
class BudgetRecord:
    format: Literal[1]
    run_id: str = field(repr=False)
    limits: BudgetLimits
    created_at: datetime
    deadline: datetime
    last_checked_at: datetime
    spent: BudgetAmount
    reserved: BudgetAmount
    version: int

    @_validated
    def __post_init__(self) -> None:
        _record_header(self)
        object.__setattr__(self, "limits", _typed(self.limits, BudgetLimits))
        for name in ("spent", "reserved"):
            amount = _typed(getattr(self, name), BudgetAmount)
            _aggregate(amount)
            object.__setattr__(self, name, amount)
        _times(self, "created_at", "deadline", "last_checked_at")
        _require(self.deadline == self.created_at + timedelta(seconds=self.limits.max_wall_seconds))
        _require(self.last_checked_at >= self.created_at)
        _within(_add(self.spent, self.reserved), _ceiling(self.limits))


@dataclass(frozen=True, slots=True)
class ReservationRecord:
    format: Literal[1]
    reservation_id: str = field(repr=False)
    run_id: str = field(repr=False)
    request_hash: str = field(repr=False)
    amount: BudgetAmount
    state: Literal["reserved", "in_flight", "settled", "released"]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    accounted: BudgetAmount | None
    version: int

    @_validated
    def __post_init__(self) -> None:
        _record_header(self)
        validate_identifier(self.reservation_id)
        _digest(self.request_hash)
        object.__setattr__(self, "amount", _typed(self.amount, BudgetAmount))
        _require(self.amount.steps >= 1)
        _require(type(self.state) is str and self.state in ("reserved", "in_flight", "settled", "released"))
        _times(self, "created_at")
        for name in ("started_at", "finished_at"):
            if getattr(self, name) is not None:
                _times(self, name)
                _require(getattr(self, name) >= self.created_at)
        if self.state in ("in_flight", "settled"):
            _require(self.started_at is not None)
        else:
            _require(self.started_at is None)
        if self.state in ("settled", "released"):
            _require(self.finished_at is not None)
        else:
            _require(self.finished_at is None)
        if self.state == "settled":
            object.__setattr__(self, "accounted", _typed(self.accounted, BudgetAmount))
            _within(self.accounted, self.amount)
            _require(self.accounted.steps == self.amount.steps)
            _require(self.finished_at >= self.started_at)
        else:
            _require(self.accounted is None)


def _domain(method):
    @wraps(method)
    def operation(self, tx: StateTransaction, *args, **kwargs):
        try:
            _require(type(tx) is StateTransaction)
            return method(self, tx, *args, **kwargs)
        except BaseException as error:
            try:
                tx.invalidate()
            except BaseException:
                # Never replace the original storage/cancellation failure.
                pass
            if isinstance(error, PersistenceError) or not isinstance(error, Exception):
                raise
            raise BudgetError("budget operation denied") from None
    return operation


def _key(run_id: str, reservation_id: str) -> str:
    validate_identifier(run_id)
    validate_identifier(reservation_id)
    return hashlib.sha256(json.dumps([run_id, reservation_id], separators=(",", ":"),
                                    ensure_ascii=True).encode("ascii")).hexdigest()


def _pairs(pairs):
    result = {}
    for name, value in pairs:
        _require(name not in result)
        result[name] = value
    return result


def _nonfinite(value):
    raise BudgetError("invalid budget record")


def _json(payload: bytes) -> dict:
    _require(type(payload) is bytes and len(payload) <= _MAX_BYTES)
    # Bound nesting BEFORE recursive JSON decoding, respecting quoted strings.
    depth, quoted, escaped = 0, False, False
    for byte in payload:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            _require(depth <= 4)
        elif byte in (93, 125):
            depth -= 1
            _require(depth >= 0)
    result = json.loads(payload.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_nonfinite)
    _require(type(result) is dict)
    return result


def _shape(data: object, cls, *, stored: bool = False) -> dict:
    names = {f.name for f in fields(cls)} - ({"version"} if stored else set())
    _require(type(data) is dict and data.keys() == names)
    return data


def _decode(stored, cls):
    _require(stored is not None)
    data = _shape(_json(stored.payload), cls, stored=True)
    data["version"] = stored.version
    for name in ("created_at", "deadline", "last_checked_at", "started_at", "finished_at"):
        if name in data and data[name] is not None:
            data[name] = _from_micros(data[name])
    for name in ("amount", "accounted", "spent", "reserved"):
        if name in data and data[name] is not None:
            data[name] = BudgetAmount(**_shape(data[name], BudgetAmount))
    if "limits" in data:
        data["limits"] = BudgetLimits(**_shape(data["limits"], BudgetLimits))
    return cls(**data)


def _encode(record) -> bytes:
    data = {}
    for f in fields(record):
        if f.name == "version":
            continue  # The authenticated storage envelope owns versioning.
        value = getattr(record, f.name)
        if type(value) is datetime:
            value = _micros(value)
        elif type(value) in (BudgetAmount, BudgetLimits):
            value = {item.name: getattr(value, item.name) for item in fields(value)}
        data[f.name] = value
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    _require(len(payload) <= _MAX_BYTES)
    return payload


def _put(tx, namespace, key, record, *, create=False):
    stored = tx.put(namespace, key, _encode(record),
                    expected_version=None if create else record.version)
    return replace(record, version=stored.version)


class BudgetStore:
    """Stateless budget domain service; all balances live in authenticated state.

    Limits have no defaults. Counts/costs are integers in [0, 2**63-1]; each
    reservation consumes at least one step. Times are aware exact datetimes,
    normalized to UTC. get is observational and does not advance the clock.
    A denial poisons tx even if caught. Invalid construction outside a store
    call is the caller's responsibility: invalidate tx if catching it there.
    """

    def _load(self, tx, run_id):
        validate_identifier(run_id)
        record = _decode(tx.get(_BUDGETS, run_id), BudgetRecord)
        _require(record.run_id == run_id)
        return record

    def _timed(self, tx, run_id, now, *, admission=False):
        record = self._load(tx, run_id)
        now = _time(now)
        _require(now >= record.last_checked_at)
        if admission:
            _require(now < record.deadline)
        return replace(record, last_checked_at=now)

    def _reservation(self, tx, budget, reservation_id, request_hash):
        key = _key(budget.run_id, reservation_id)
        _digest(request_hash)
        record = _decode(tx.get(_RESERVATIONS, key), ReservationRecord)
        _require(record.run_id == budget.run_id and record.reservation_id == reservation_id
                 and record.request_hash == request_hash)
        _require(budget.created_at <= record.created_at < budget.deadline)
        for when in (record.created_at, record.started_at, record.finished_at):
            if when is not None:
                _require(when <= budget.last_checked_at)
        if record.started_at is not None:
            _require(record.started_at < budget.deadline)
        _within(record.amount, _ceiling(budget.limits))
        if record.state in ("reserved", "in_flight"):
            # Other held attempts must form a valid aggregate even before start.
            # Subtraction also rejects a reservation exceeding the run's hold.
            _aggregate(_subtract(budget.reserved, record.amount))
        if record.accounted is not None:
            _within(record.accounted, budget.spent)
        return key, record

    @_domain
    def create(self, tx: StateTransaction, *, run_id: str, limits: BudgetLimits,
               now: datetime) -> BudgetRecord:
        """Insert a run once; never reset its balances or absolute deadline."""
        validate_identifier(run_id)
        limits, now = _typed(limits, BudgetLimits), _time(now)
        zero = BudgetAmount(0, 0, 0, 0)
        record = BudgetRecord(1, run_id, limits, now,
                              now + timedelta(seconds=limits.max_wall_seconds), now, zero, zero, 1)
        return _put(tx, _BUDGETS, run_id, record, create=True)

    @_domain
    def get(self, tx: StateTransaction, *, run_id: str) -> BudgetRecord:
        """Observe a fully validated aggregate, without clock updates."""
        return self._load(tx, run_id)

    @_domain
    def reserve(self, tx: StateTransaction, *, run_id: str, reservation_id: str,
                request_hash: str, amount: BudgetAmount, now: datetime) -> ReservationRecord:
        """Hold a known worst-case ceiling atomically with an insert-only attempt."""
        key = _key(run_id, reservation_id)
        _digest(request_hash)
        amount = _typed(amount, BudgetAmount)
        _require(amount.steps >= 1)
        budget = self._timed(tx, run_id, now, admission=True)
        if tx.get(_RESERVATIONS, key) is not None:
            raise ConflictError("reservation already exists")
        updated = replace(budget, reserved=_add(budget.reserved, amount))
        record = ReservationRecord(1, reservation_id, run_id, request_hash, amount,
                                   "reserved", updated.last_checked_at, None, None, None, 1)
        _put(tx, _BUDGETS, run_id, updated)
        return _put(tx, _RESERVATIONS, key, record, create=True)

    def _transition(self, tx, *, run_id, reservation_id, request_hash, now, target, accounted=None):
        # Validate the reservation against the persisted clock, not the new one.
        budget = self._load(tx, run_id)
        key, record = self._reservation(tx, budget, reservation_id, request_hash)
        now = _time(now)
        _require(now >= budget.last_checked_at)
        updated = replace(budget, last_checked_at=now)
        if target == "in_flight":
            _require(now < budget.deadline and record.state == "reserved")
            record = replace(record, state=target, started_at=now)
        elif target == "released":
            _require(record.state == "reserved")
            updated = replace(updated, reserved=_subtract(budget.reserved, record.amount))
            record = replace(record, state=target, finished_at=now)
        else:
            _require(record.state == "in_flight")
            accounted = _typed(accounted, BudgetAmount)
            _within(accounted, record.amount)
            _require(accounted.steps == record.amount.steps)
            updated = replace(updated, reserved=_subtract(budget.reserved, record.amount),
                              spent=_add(budget.spent, accounted))
            record = replace(record, state=target, finished_at=now, accounted=accounted)
        _put(tx, _BUDGETS, run_id, updated)
        return _put(tx, _RESERVATIONS, key, record)

    @_domain
    def start(self, tx: StateTransaction, *, run_id: str, reservation_id: str,
              request_hash: str, now: datetime) -> ReservationRecord:
        """Mark reserved -> in_flight; commit before attempting external I/O."""
        return self._transition(tx, run_id=run_id, reservation_id=reservation_id,
                                request_hash=request_hash, now=now, target="in_flight")

    @_domain
    def release(self, tx: StateTransaction, *, run_id: str, reservation_id: str,
                request_hash: str, now: datetime) -> ReservationRecord:
        """Release only a known unstarted attempt, including after deadline."""
        return self._transition(tx, run_id=run_id, reservation_id=reservation_id,
                                request_hash=request_hash, now=now, target="released")

    @_domain
    def settle(self, tx: StateTransaction, *, run_id: str, reservation_id: str,
               request_hash: str, accounted: BudgetAmount, now: datetime) -> ReservationRecord:
        """Account known usage <= held ceiling, retaining all attempted steps."""
        return self._transition(tx, run_id=run_id, reservation_id=reservation_id,
                                request_hash=request_hash, now=now, target="settled", accounted=accounted)
