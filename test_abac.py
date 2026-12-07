import copy
import tempfile
import unittest
from pathlib import Path

from abac_dal import AccessDenied, AuditLogger, DataAccessLayer, PolicyDecisionPoint, build_demo_database, load_policies
from abac_dal.scenarios import CORP, HOME_NO_MFA, PERSONAS, SCENARIOS, run_scenario

POLICIES = Path(__file__).resolve().parents[1] / "abac_dal" / "policies.json"


class AbacTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = AuditLogger(Path(self.tmp.name) / "audit.log")
        conn, catalog = build_demo_database()
        self.dal = DataAccessLayer(conn, catalog, PolicyDecisionPoint(load_policies(POLICIES), self.audit))

    def subject(self, name, **overrides):
        return {**copy.deepcopy(PERSONAS[name]), **overrides}


class TestDecisions(AbacTestCase):
    def test_scenario_matrix(self):
        for s in SCENARIOS:
            with self.subTest(f"{s.persona} {s.action} {s.table} ({s.note})"):
                decision, _ = run_scenario(self.dal, s)
                self.assertEqual(decision.effect.value, s.expect, decision.reason)

    def test_masking_and_row_filter_for_analyst(self):
        r = self.dal.query(PERSONAS["alice"], "sales_orders", "read", CORP)
        self.assertEqual(set(r.masked_columns), {"customer_name", "customer_email"})
        self.assertEqual({row[1] for row in r.rows}, {"EMEA", "APAC"})
        self.assertTrue(all(row[4] == "***" and row[5] == "***" for row in r.rows))

    def test_certified_user_sees_raw_pii(self):
        r = self.dal.query(PERSONAS["bob"], "customer_profiles", "read", CORP)
        self.assertEqual(r.masked_columns, ())
        self.assertEqual(r.rows[0][4], "ana@example.com")

    def test_partner_is_scoped_to_her_region(self):
        r = self.dal.query(PERSONAS["carol"], "sales_summary", "read", CORP)
        self.assertEqual([row[0] for row in r.rows], ["EMEA"])

    def test_policy_change_without_code_change_via_attributes(self):
        # Same code path, different attributes -> different outcome (no roles hard-coded).
        promoted = self.subject("alice", pii_certified=True, department="finance", clearance_level=2)
        self.assertTrue(self.dal.authorize(promoted, "customer_profiles", "read", CORP).allowed)

    def test_unknown_action_is_denied(self):
        self.assertFalse(self.dal.authorize(PERSONAS["bob"], "sales_orders", "delete", CORP).allowed)


class TestFailClosed(AbacTestCase):
    def test_missing_environment_attribute_denies(self):
        env = {k: v for k, v in CORP.items() if k != "mfa"}
        d = self.dal.authorize(PERSONAS["bob"], "customer_profiles", "read", env)
        self.assertFalse(d.allowed)
        self.assertIn("failing closed", d.reason)

    def test_missing_subject_status_denies(self):
        subject = {k: v for k, v in PERSONAS["alice"].items() if k != "status"}
        self.assertFalse(self.dal.authorize(subject, "sales_summary", "read", CORP).allowed)

    def test_permit_with_unresolvable_obligation_is_not_applicable(self):
        subject = {k: v for k, v in PERSONAS["alice"].items() if k != "regions"}
        d = self.dal.authorize(subject, "sales_summary", "read", CORP)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "no applicable permit policy (default deny)")

    def test_unknown_column_is_rejected_not_interpolated(self):
        with self.assertRaises(ValueError):
            self.dal.query(PERSONAS["bob"], "sales_orders", "read", CORP, columns=['order_id" FROM x; --'])

    def test_denied_query_raises_with_decision(self):
        with self.assertRaises(AccessDenied) as ctx:
            self.dal.query(PERSONAS["bob"], "customer_profiles", "read", HOME_NO_MFA)
        self.assertEqual(ctx.exception.decision.deciding_policies, ("DENY-PII-WITHOUT-MFA",))


class TestAudit(AbacTestCase):
    def test_every_decision_is_logged_with_context(self):
        for s in SCENARIOS:
            run_scenario(self.dal, s)
        records = self.audit.read()
        self.assertEqual(len(records), len(SCENARIOS))
        first = records[0]
        for key in ("request_id", "decision", "reason", "subject", "resource", "environment",
                    "trace", "policy_version", "latency_us", "ts"):
            self.assertIn(key, first)
        self.assertEqual(first["subject"]["id"], "alice")
        self.assertEqual(self.audit.verify(), (True, None))

    def test_tampering_is_detected(self):
        for s in SCENARIOS[:4]:
            run_scenario(self.dal, s)
        path = self.audit.path
        path.write_text(path.read_text().replace('"decision": "deny"', '"decision": "permit"', 1))
        ok, line = self.audit.verify()
        self.assertFalse(ok)
        self.assertIsNotNone(line)

    def test_chain_survives_logger_restart(self):
        run_scenario(self.dal, SCENARIOS[0])
        reopened = AuditLogger(self.audit.path)
        reopened.log({"decision": "permit", "note": "after restart"})
        self.assertEqual(reopened.verify(), (True, None))


if __name__ == "__main__":
    unittest.main()
