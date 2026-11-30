"""Immutable information-flow labels for trusted runtime code."""

from dataclasses import dataclass
import re
from typing import Literal

Integrity = Literal["trusted", "untrusted"]
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,255}\Z", re.ASCII)


def validate_identifier(value: object) -> str:
    """Accept bounded canonical IDs without whitespace or control characters."""
    if type(value) is not str or not _IDENTIFIER.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


def _ids(value: object) -> frozenset[str]:
    if type(value) not in (set, frozenset):
        raise ValueError("invalid identifier set")
    return frozenset(validate_identifier(item) for item in value)


@dataclass(frozen=True, slots=True, kw_only=True)
class Label:
    """None readers means public; an empty reader set means deny all.

    Sets are copied to frozensets. Joining can only reduce integrity/readers
    and increase lineage. These are internal contracts, not wire messages.
    """

    integrity: Integrity
    readers: frozenset[str] | None = None
    source_ids: frozenset[str] = frozenset()
    data_dependencies: frozenset[str] = frozenset()
    control_dependencies: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if type(self.integrity) is not str or self.integrity not in ("trusted", "untrusted"):
            raise ValueError("invalid integrity label")
        if self.readers is not None:
            object.__setattr__(self, "readers", _ids(self.readers))
        for name in ("source_ids", "data_dependencies", "control_dependencies"):
            object.__setattr__(self, name, _ids(getattr(self, name)))

    def join(self, other: "Label") -> "Label":
        if type(other) is not Label:
            raise ValueError("invalid label")
        readers = (other.readers if self.readers is None else self.readers
                   if other.readers is None else self.readers & other.readers)
        return Label(
            integrity="untrusted" if "untrusted" in (self.integrity, other.integrity) else "trusted",
            readers=readers,
            source_ids=self.source_ids | other.source_ids,
            data_dependencies=self.data_dependencies | other.data_dependencies,
            control_dependencies=self.control_dependencies | other.control_dependencies,
        )
