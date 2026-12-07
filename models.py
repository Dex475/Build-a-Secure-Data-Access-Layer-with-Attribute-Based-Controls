"""Core value objects shared by the PDP, the audit log and the data access layer."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping


class Effect(str, Enum):
    PERMIT = "permit"
    DENY = "deny"


@dataclass(frozen=True)
class AccessRequest:
    """One authorization question: may *subject* perform *action* on *resource* in *environment*?"""

    subject: Mapping[str, Any]
    resource: Mapping[str, Any]
    action: str
    environment: Mapping[str, Any]

    def context(self) -> dict[str, Mapping[str, Any]]:
        """Attribute lookup tree used by policy conditions (``subject.department`` etc.)."""
        return {
            "subject": self.subject,
            "resource": self.resource,
            "action": {"name": self.action},
            "environment": self.environment,
        }


@dataclass(frozen=True)
class RowFilter:
    """Row-level restriction: only rows whose *column* value is in *values* may be returned."""

    column: str
    values: tuple[Any, ...]


@dataclass(frozen=True)
class Obligations:
    """Conditions the enforcement point must honour when it receives a PERMIT."""

    mask_tags: frozenset[str] = frozenset()  # columns carrying any of these tags are masked
    row_filters: tuple[RowFilter, ...] = ()  # all filters are ANDed

    def merge(self, other: Obligations) -> Obligations:
        """Combine obligations of several permits, always taking the more restrictive union."""
        return Obligations(self.mask_tags | other.mask_tags, self.row_filters + other.row_filters)


@dataclass(frozen=True)
class TraceEntry:
    policy_id: str
    outcome: str  # "matched" | "not_applicable" | "indeterminate"
    detail: str = ""


@dataclass(frozen=True)
class Decision:
    request_id: str
    effect: Effect
    reason: str
    deciding_policies: tuple[str, ...]
    obligations: Obligations
    trace: tuple[TraceEntry, ...]
    latency_us: int

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.PERMIT
