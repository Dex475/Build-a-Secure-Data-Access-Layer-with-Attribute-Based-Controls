"""Policy Enforcement Point: asks the PDP, then rewrites the query to honour its obligations."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Mapping

from .catalog import Catalog
from .models import AccessRequest, Decision
from .pdp import PolicyDecisionPoint

MASK = "***"
DEFAULT_READ_LIMIT = 100


class AccessDenied(PermissionError):
    def __init__(self, decision: Decision):
        super().__init__(decision.reason)
        self.decision = decision


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...]
    rows: list[tuple[Any, ...]]
    masked_columns: tuple[str, ...]
    decision: Decision


class DataAccessLayer:
    SQL_ACTIONS = ("read", "export")

    def __init__(self, conn: sqlite3.Connection, catalog: Catalog, pdp: PolicyDecisionPoint):
        self.conn, self.catalog, self.pdp = conn, catalog, pdp

    def authorize(self, subject: Mapping[str, Any], table: str, action: str,
                  environment: Mapping[str, Any]) -> Decision:
        request = AccessRequest(subject, self.catalog.resource_attributes(table), action, environment)
        return self.pdp.decide(request)

    def query(self, subject: Mapping[str, Any], table: str, action: str = "read",
              environment: Mapping[str, Any] | None = None, columns: list[str] | None = None,
              limit: int | None = None) -> QueryResult:
        if action not in self.SQL_ACTIONS:
            raise ValueError(f"action {action!r} cannot be executed as a query")
        decision = self.authorize(subject, table, action, environment or {})
        if not decision.allowed:
            raise AccessDenied(decision)

        spec = self.catalog.table(table)
        selected = tuple(columns) if columns else tuple(spec.columns)
        unknown = [c for c in selected if c not in spec.columns]
        if unknown:  # identifiers are interpolated below, so only catalog names are ever allowed
            raise ValueError(f"unknown columns {unknown} for table {table!r}")

        mask_tags = decision.obligations.mask_tags
        masked = tuple(c for c in selected if spec.column_tags(c) & mask_tags)
        select = ", ".join(f"'{MASK}' AS \"{c}\"" if c in masked else f'"{c}"' for c in selected)

        clauses: list[str] = []
        params: list[Any] = []
        for rf in decision.obligations.row_filters:
            if rf.column not in spec.columns:
                raise ValueError(f"row filter column {rf.column!r} missing in {table!r}; failing closed")
            if rf.values:
                clauses.append(f'"{rf.column}" IN ({", ".join("?" * len(rf.values))})')
                params.extend(rf.values)
            else:
                clauses.append("1 = 0")  # empty scope: nothing is visible

        sql = f'SELECT {select} FROM "{table}"'
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY rowid"
        row_cap = limit if limit is not None else (DEFAULT_READ_LIMIT if action == "read" else None)
        if row_cap is not None:
            sql += " LIMIT ?"
            params.append(int(row_cap))

        rows = self.conn.execute(sql, params).fetchall()
        return QueryResult(selected, rows, masked, decision)
