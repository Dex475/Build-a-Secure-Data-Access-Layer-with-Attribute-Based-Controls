"""Data catalog (resource attributes) plus a small in-memory SQLite demo database."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any

CLASSIFICATION_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
PII = frozenset({"pii"})
NO_TAGS: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TableSpec:
    name: str
    tenant_id: str
    classification: str
    allowed_departments: tuple[str, ...]
    columns: dict[str, tuple[str, frozenset[str]]]  # column -> (sqlite type, tags)
    shared_with: tuple[str, ...] = ()
    rows: tuple[tuple[Any, ...], ...] = field(default=(), repr=False)

    def column_tags(self, column: str) -> frozenset[str]:
        return self.columns[column][1]

    def resource_attributes(self) -> dict[str, Any]:
        """The ABAC *resource* attribute set that policies see."""
        return {
            "id": self.name,
            "tenant_id": self.tenant_id,
            "classification": self.classification,
            "sensitivity_level": CLASSIFICATION_LEVELS[self.classification],
            "contains_pii": any(tags & PII for _, tags in self.columns.values()),
            "shared_with": list(self.shared_with),
            "allowed_departments": list(self.allowed_departments),
        }


class Catalog:
    def __init__(self, tables: list[TableSpec]):
        self._tables = {t.name: t for t in tables}
        self._attributes = {t.name: t.resource_attributes() for t in tables}  # computed once

    def table(self, name: str) -> TableSpec:
        try:
            return self._tables[name]
        except KeyError:
            raise LookupError(f"unknown table {name!r}") from None

    def resource_attributes(self, name: str) -> dict[str, Any]:
        self.table(name)
        return dict(self._attributes[name])

    def names(self) -> list[str]:
        return list(self._tables)


def _demo_tables() -> list[TableSpec]:
    return [
        TableSpec(
            "sales_orders", "acme", "internal", ("analytics", "finance"),
            {"order_id": ("INTEGER", NO_TAGS), "region": ("TEXT", NO_TAGS), "product": ("TEXT", NO_TAGS),
             "amount": ("REAL", NO_TAGS), "customer_name": ("TEXT", PII), "customer_email": ("TEXT", PII)},
            rows=((1, "EMEA", "Widget", 1200.0, "Ana Silva", "ana@example.com"),
                  (2, "APAC", "Widget", 800.0, "Ken Ito", "ken@example.com"),
                  (3, "AMER", "Gadget", 2500.0, "Joe Park", "joe@example.com"),
                  (4, "EMEA", "Gadget", 1750.0, "Lea Brandt", "lea@example.com"),
                  (5, "AMER", "Widget", 640.0, "Sam Cole", "sam@example.com"),
                  (6, "APAC", "Gizmo", 990.0, "Mei Lin", "mei@example.com")),
        ),
        TableSpec(
            "customer_profiles", "acme", "confidential", ("finance", "support"),
            {"customer_id": ("INTEGER", NO_TAGS), "region": ("TEXT", NO_TAGS), "segment": ("TEXT", NO_TAGS),
             "customer_name": ("TEXT", PII), "customer_email": ("TEXT", PII), "phone": ("TEXT", PII)},
            rows=((1, "EMEA", "enterprise", "Ana Silva", "ana@example.com", "+34-600-111"),
                  (2, "APAC", "smb", "Ken Ito", "ken@example.com", "+81-90-2222"),
                  (3, "AMER", "enterprise", "Joe Park", "joe@example.com", "+1-555-0133")),
        ),
        TableSpec(
            "hr_salaries", "acme", "restricted", ("hr",),
            {"employee_id": ("INTEGER", NO_TAGS), "region": ("TEXT", NO_TAGS),
             "full_name": ("TEXT", PII), "salary": ("REAL", NO_TAGS)},
            rows=((1, "EMEA", "Ravi Rao", 95000.0), (2, "AMER", "Dana Fox", 105000.0)),
        ),
        TableSpec(
            "sales_summary", "acme", "internal", ("analytics", "finance"),
            {"region": ("TEXT", NO_TAGS), "month": ("TEXT", NO_TAGS), "total_amount": ("REAL", NO_TAGS)},
            shared_with=("partnerco",),
            rows=(("EMEA", "2026-10", 2950.0), ("APAC", "2026-10", 1790.0), ("AMER", "2026-10", 3140.0)),
        ),
        TableSpec(
            "globex_inventory", "globex", "internal", ("operations",),
            {"sku": ("TEXT", NO_TAGS), "region": ("TEXT", NO_TAGS), "units": ("INTEGER", NO_TAGS)},
            rows=(("SKU-1", "EMEA", 120), ("SKU-2", "AMER", 45)),
        ),
    ]


def build_demo_database() -> tuple[sqlite3.Connection, Catalog]:
    """Create the in-memory database; DDL is derived from the catalog so the two cannot drift apart."""
    conn = sqlite3.connect(":memory:")
    tables = _demo_tables()
    for t in tables:
        cols = ", ".join(f'"{c}" {sql_type}' for c, (sql_type, _) in t.columns.items())
        conn.execute(f'CREATE TABLE "{t.name}" ({cols})')
        marks = ", ".join("?" * len(t.columns))
        conn.executemany(f'INSERT INTO "{t.name}" VALUES ({marks})', t.rows)
    conn.commit()
    return conn, Catalog(tables)
