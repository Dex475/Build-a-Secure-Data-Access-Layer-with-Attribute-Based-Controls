"""Demo personas and a scripted scenario matrix used by the CLI and the tests."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .dal import AccessDenied, DataAccessLayer, QueryResult
from .models import Decision

PERSONAS: dict[str, dict[str, Any]] = {
    "alice": {"id": "alice", "tenant_id": "acme", "department": "analytics", "user_type": "employee",
              "clearance_level": 1, "pii_certified": False, "regions": ["EMEA", "APAC"], "status": "active"},
    "bob": {"id": "bob", "tenant_id": "acme", "department": "finance", "user_type": "employee",
            "clearance_level": 2, "pii_certified": True, "regions": ["EMEA", "APAC", "AMER"], "status": "active"},
    "carol": {"id": "carol", "tenant_id": "partnerco", "department": "partner_integration", "user_type": "external",
              "clearance_level": 1, "pii_certified": False, "regions": ["EMEA"], "status": "active",
              "data_sharing_agreement": True},
    "dave": {"id": "dave", "tenant_id": "acme", "department": "analytics", "user_type": "contractor",
             "clearance_level": 1, "pii_certified": False, "regions": ["EMEA"], "status": "suspended"},
    "eve": {"id": "eve", "tenant_id": "globex", "department": "operations", "user_type": "employee",
            "clearance_level": 3, "pii_certified": True, "regions": ["EMEA", "AMER"], "status": "active"},
}

CORP = {"network": "corp", "mfa": True, "hour": 10, "ip": "10.0.4.12"}
HOME_NO_MFA = {"network": "home", "mfa": False, "hour": 10, "ip": "203.0.113.7"}
CORP_3AM = {"network": "corp", "mfa": True, "hour": 3, "ip": "10.0.4.12"}


@dataclass(frozen=True)
class Scenario:
    persona: str
    action: str
    table: str
    expect: str  # "permit" | "deny"
    env: dict[str, Any]
    note: str


SCENARIOS: tuple[Scenario, ...] = (
    Scenario("alice", "read", "sales_orders", "permit", CORP, "analyst: PII masked, only her regions"),
    Scenario("alice", "read", "sales_summary", "permit", CORP, "analyst reads PII-free aggregate"),
    Scenario("alice", "read", "customer_profiles", "deny", CORP, "clearance 1 < confidential (2)"),
    Scenario("alice", "export", "sales_summary", "deny", CORP, "not PII-certified, cannot export"),
    Scenario("alice", "read", "hr_salaries", "deny", CORP, "clearance too low"),
    Scenario("bob", "read", "customer_profiles", "permit", CORP, "certified finance manager sees raw PII"),
    Scenario("bob", "read", "customer_profiles", "deny", HOME_NO_MFA, "same user, no MFA -> denied"),
    Scenario("bob", "export", "sales_orders", "deny", CORP_3AM, "off-hours export blocked"),
    Scenario("bob", "export", "sales_orders", "permit", CORP, "same export during business hours"),
    Scenario("bob", "read", "hr_salaries", "deny", CORP, "clearance 2 < restricted (3)"),
    Scenario("carol", "read", "sales_summary", "permit", CORP, "partner: shared dataset, EMEA rows only"),
    Scenario("carol", "read", "sales_orders", "deny", CORP, "partner: dataset not shared with her tenant"),
    Scenario("carol", "export", "sales_summary", "deny", CORP, "external users cannot export"),
    Scenario("dave", "read", "sales_orders", "deny", CORP, "suspended contractor"),
    Scenario("eve", "read", "sales_summary", "deny", CORP, "other tenant, high clearance doesn't help"),
    Scenario("eve", "read", "globex_inventory", "permit", CORP, "own tenant's data"),
)


def run_scenario(dal: DataAccessLayer, scenario: Scenario) -> tuple[Decision, QueryResult | None]:
    subject = PERSONAS[scenario.persona]
    if scenario.action not in dal.SQL_ACTIONS:
        return dal.authorize(subject, scenario.table, scenario.action, scenario.env), None
    try:
        result = dal.query(subject, scenario.table, scenario.action, scenario.env)
        return result.decision, result
    except AccessDenied as denied:
        return denied.decision, None
