"""Command line demo: ``python -m abac_dal {demo,query,audit,policies,personas}``."""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLogger
from .catalog import build_demo_database
from .dal import AccessDenied, DataAccessLayer
from .pdp import PolicyDecisionPoint
from .policy import load_policies
from .scenarios import PERSONAS, SCENARIOS, run_scenario

DEFAULT_POLICIES = Path(__file__).with_name("policies.json")
_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _paint(text: str, effect: str) -> str:
    if not _COLOR:
        return text
    return f"\033[{'32' if effect == 'permit' else '31'}m{text}\033[0m"


def _table(headers: list[str], rows: list[list[str]], paint_col: int | None = None) -> None:
    widths = [max(len(str(c)) for c in col) for col in zip(headers, *rows)]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        cells = [str(c).ljust(w) for c, w in zip(row, widths)]
        if paint_col is not None:
            cells[paint_col] = _paint(cells[paint_col], row[paint_col].strip().lower())
        print("  ".join(cells))


def _stack(args):
    conn, catalog = build_demo_database()
    pdp = PolicyDecisionPoint(load_policies(args.policies), AuditLogger(args.audit_log))
    return DataAccessLayer(conn, catalog, pdp), pdp


def _print_trace(decision) -> None:
    for t in decision.trace:
        print(f"      {t.outcome:<14} {t.policy_id}  {t.detail}")
    ob = decision.obligations
    if ob.mask_tags or ob.row_filters:
        filters = [f"{f.column} IN {list(f.values)}" for f in ob.row_filters]
        print(f"      obligations: mask_tags={sorted(ob.mask_tags)} row_filters={filters}")


def cmd_demo(args) -> int:
    dal, _ = _stack(args)
    rows, mismatches = [], 0
    outcomes = [(s, *run_scenario(dal, s)) for s in SCENARIOS]
    for i, (s, decision, result) in enumerate(outcomes, start=1):
        ok = decision.effect.value == s.expect
        mismatches += not ok
        env = f"{s.env['network']}/mfa={'Y' if s.env['mfa'] else 'N'}/{s.env['hour']:02d}h"
        detail = (f"{len(result.rows)} rows, masked={list(result.masked_columns) or '-'}"
                  if result else decision.deciding_policies[0] if decision.deciding_policies else "default deny")
        rows.append([str(i), s.persona, s.action, s.table, env, decision.effect.value.upper(), detail,
                     "ok" if ok else "MISMATCH"])
    _table(["#", "User", "Action", "Table", "Environment", "Decision", "Detail", "Check"], rows, paint_col=5)
    if args.verbose:
        for i, (s, decision, result) in enumerate(outcomes, start=1):
            print(f"\n[{i}] {s.persona} {s.action} {s.table}: {s.note}\n    reason: {decision.reason}")
            _print_trace(decision)
            if result:
                print(f"    columns: {list(result.columns)}")
                for row in result.rows[:3]:
                    print(f"      {row}")
    print(f"\n{len(outcomes) - mismatches}/{len(outcomes)} scenarios behaved as expected. "
          f"Audit log: {args.audit_log}")
    return 1 if mismatches else 0


def cmd_query(args) -> int:
    dal, _ = _stack(args)
    subject = PERSONAS.get(args.user)
    if subject is None:
        print(f"unknown user {args.user!r}; choose from {', '.join(PERSONAS)}", file=sys.stderr)
        return 2
    env = {"network": args.network, "mfa": args.mfa, "hour": args.hour, "ip": "127.0.0.1"}
    columns = args.columns.split(",") if args.columns else None
    try:
        if args.action == "write":  # no write path in the demo database: decision only
            decision, result = dal.authorize(subject, args.table, "write", env), None
        else:
            result = dal.query(subject, args.table, args.action, env, columns)
            decision = result.decision
    except AccessDenied as denied:
        decision, result = denied.decision, None
    except (LookupError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{_paint(decision.effect.value.upper(), decision.effect.value)}  {decision.reason}"
          f"  (request {decision.request_id}, {decision.latency_us}us)")
    if args.explain:
        _print_trace(decision)
    if result:
        _table(list(result.columns), [list(map(str, r)) for r in result.rows])
    return 0 if decision.allowed else 1


def cmd_audit(args) -> int:
    log = AuditLogger(args.audit_log)
    for r in log.read(args.tail):
        print(f"{r['ts']}  {r['decision'].upper():<6} {r['subject'].get('id', '?'):<6} {r['action']:<6} "
              f"{r['resource']['id']:<18} {r['reason']}  [{r['request_id']}]")
    if args.verify:
        ok, bad = log.verify()
        print("audit chain: intact" if ok else f"audit chain: TAMPERING DETECTED at line {bad}")
        return 0 if ok else 1
    return 0


def cmd_policies(args) -> int:
    ps = load_policies(args.policies)
    print(f"policy set version {ps.version}, {len(ps)} policies\n")
    _table(["Id", "Effect", "Actions", "Description"],
           [[p.id, p.effect.value, ",".join(sorted(p.actions)) or "*", p.description]
            for p in sorted(ps.all(), key=lambda p: (p.effect.value, p.id))])
    return 0


def cmd_personas(_args) -> int:
    _table(["User", "Tenant", "Department", "Type", "Clearance", "PII cert", "Regions", "Status"],
           [[n, p["tenant_id"], p["department"], p["user_type"], p["clearance_level"], p["pii_certified"],
             ",".join(p["regions"]), p["status"]] for n, p in PERSONAS.items()])
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="abac_dal", description=__doc__)
    parser.add_argument("--policies", default=str(DEFAULT_POLICIES), help="policy JSON file")
    parser.add_argument("--audit-log", default="audit.log", help="audit log path (JSON lines)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("demo", help="run the scripted persona scenarios")
    p.add_argument("-v", "--verbose", action="store_true", help="show policy traces and sample rows")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("query", help="run one ad-hoc access request")
    p.add_argument("--user", required=True)
    p.add_argument("--table", required=True)
    p.add_argument("--action", default="read", choices=["read", "export", "write"])
    p.add_argument("--columns", help="comma separated column list")
    p.add_argument("--network", default="corp", choices=["corp", "home", "public"])
    p.add_argument("--mfa", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--hour", type=int, default=datetime.now(timezone.utc).hour, help="UTC hour of day")
    p.add_argument("--explain", action="store_true", help="print the policy evaluation trace")
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("audit", help="show / verify the audit log")
    p.add_argument("--tail", type=int, default=20)
    p.add_argument("--verify", action="store_true", help="verify the hash chain")
    p.set_defaults(func=cmd_audit)

    sub.add_parser("policies", help="list loaded policies").set_defaults(func=cmd_policies)
    sub.add_parser("personas", help="list demo personas").set_defaults(func=cmd_personas)

    args = parser.parse_args(argv)
    return args.func(args)
