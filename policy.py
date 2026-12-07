"""Declarative ABAC policies: JSON documents compiled once into fast Python predicates.

Condition grammar
-----------------
leaf:       {"attr": "subject.department", "op": "contains", "ref": "resource.allowed_departments"}
            {"attr": "environment.mfa", "op": "ne", "value": true}
combinators {"all": [...]}, {"any": [...]}, {"not": {...}}

``attr`` / ``ref`` are ``<category>.<name>`` paths into subject / resource / action / environment.
Operators: eq ne lt lte gt gte in not_in contains  (``contains``: attr is a collection holding the operand).
"""
from __future__ import annotations

import hashlib
import json
import operator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .models import Effect, Obligations, RowFilter

Context = Mapping[str, Mapping[str, Any]]
Predicate = Callable[[Context], bool]


class Indeterminate(Exception):
    """A condition could not be evaluated (missing or incomparable attribute)."""


class MissingAttribute(Indeterminate):
    pass


_OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "lte": operator.le,
    "gt": operator.gt,
    "gte": operator.ge,
    "in": lambda actual, expected: actual in expected,
    "not_in": lambda actual, expected: actual not in expected,
    "contains": lambda actual, expected: expected in actual,
}


def _resolve(ctx: Context, path: str) -> Any:
    category, _, name = path.partition(".")
    try:
        return ctx[category][name]
    except KeyError:
        raise MissingAttribute(path) from None


def compile_condition(spec: Mapping[str, Any]) -> Predicate:
    """Compile a condition spec to a closure; structural errors surface at load time, not request time."""
    for key in ("all", "any"):
        if key in spec:
            parts = [compile_condition(s) for s in spec[key]]
            if not parts:
                raise ValueError(f"'{key}' needs at least one condition")
            combine = all if key == "all" else any
            return lambda ctx, parts=parts, combine=combine: combine(p(ctx) for p in parts)
    if "not" in spec:
        inner = compile_condition(spec["not"])
        return lambda ctx: not inner(ctx)

    op_name = spec.get("op")
    if op_name not in _OPERATORS:
        raise ValueError(f"unknown operator {op_name!r}")
    if ("value" in spec) == ("ref" in spec):
        raise ValueError("a leaf condition needs exactly one of 'value' or 'ref'")
    op, attr = _OPERATORS[op_name], spec["attr"]

    def predicate(ctx: Context) -> bool:
        left = _resolve(ctx, attr)
        right = _resolve(ctx, spec["ref"]) if "ref" in spec else spec["value"]
        try:
            return op(left, right)
        except TypeError as exc:
            raise Indeterminate(f"{attr}: incomparable operands ({exc})") from None

    return predicate


def compile_obligations(spec: Mapping[str, Any]) -> Callable[[Context], Obligations]:
    tags = frozenset(spec.get("mask_tags", ()))
    filters = spec.get("row_filters", ())

    def resolve(ctx: Context) -> Obligations:
        resolved = []
        for f in filters:
            values = _resolve(ctx, f["in_ref"])
            if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
                raise Indeterminate(f"{f['in_ref']}: row-filter values must be a list")
            resolved.append(RowFilter(f["column"], tuple(values)))
        return Obligations(tags, tuple(resolved))

    return resolve


@dataclass(frozen=True)
class Policy:
    id: str
    description: str
    effect: Effect
    actions: frozenset[str]  # empty = applies to every action
    condition: Predicate
    obligations: Callable[[Context], Obligations]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Policy:
        return cls(
            id=raw["id"],
            description=raw["description"],
            effect=Effect(raw["effect"]),
            actions=frozenset(raw.get("actions", ())),
            condition=compile_condition(raw["condition"]),
            obligations=compile_obligations(raw.get("obligations", {})),
        )


class PolicySet:
    """Policies indexed by action, with DENY policies ordered first so denials short-circuit early."""

    def __init__(self, policies: list[Policy], version: str):
        ids = [p.id for p in policies]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate policy ids")
        self.version = version
        self._size = len(policies)
        self._default = self._ordered(p for p in policies if not p.actions)
        actions = {a for p in policies for a in p.actions}
        self._by_action = {
            a: self._ordered(p for p in policies if not p.actions or a in p.actions) for a in actions
        }

    @staticmethod
    def _ordered(policies: Iterable[Policy]) -> tuple[Policy, ...]:
        return tuple(sorted(policies, key=lambda p: p.effect is not Effect.DENY))  # stable sort

    def for_action(self, action: str) -> tuple[Policy, ...]:
        return self._by_action.get(action, self._default)

    def __len__(self) -> int:
        return self._size

    def all(self) -> list[Policy]:
        return list({p.id: p for ps in (*self._by_action.values(), self._default) for p in ps}.values())


def load_policies(path: str | Path) -> PolicySet:
    raw = Path(path).read_bytes()
    version = hashlib.sha256(raw).hexdigest()[:12]  # stamped on every audit record
    return PolicySet([Policy.from_dict(p) for p in json.loads(raw)["policies"]], version)
