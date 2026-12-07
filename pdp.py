"""Policy Decision Point: deny-overrides combining, default-deny, fail-closed on missing attributes."""
from __future__ import annotations

import time
import uuid

from .audit import AuditLogger
from .models import AccessRequest, Decision, Effect, Obligations, TraceEntry
from .policy import Indeterminate, PolicySet


class PolicyDecisionPoint:
    """Evaluates an :class:`AccessRequest` against a :class:`PolicySet`.

    Combining algorithm
    -------------------
    1. Any applicable DENY policy wins immediately (deny-overrides).
    2. A DENY policy whose condition cannot be evaluated (missing attribute) also denies: fail closed.
    3. Otherwise at least one PERMIT must apply; a PERMIT whose condition or obligations cannot be
       evaluated is simply not applicable.
    4. No applicable PERMIT -> DENY (default deny).
    Obligations of all applicable permits are merged restrictively.
    """

    def __init__(self, policy_set: PolicySet, audit: AuditLogger | None = None):
        self.policy_set = policy_set
        self.audit = audit

    def decide(self, request: AccessRequest) -> Decision:
        started = time.perf_counter_ns()
        ctx = request.context()
        trace: list[TraceEntry] = []
        permits: list[str] = []
        obligations = Obligations()
        denied: tuple[str, str] | None = None  # (policy id, reason)

        for policy in self.policy_set.for_action(request.action):
            try:
                matched = policy.condition(ctx)
            except Indeterminate as exc:
                trace.append(TraceEntry(policy.id, "indeterminate", str(exc)))
                if policy.effect is Effect.DENY:
                    denied = (policy.id, f"{policy.id}: attribute unavailable ({exc}); failing closed")
                    break
                continue
            if not matched:
                trace.append(TraceEntry(policy.id, "not_applicable"))
                continue
            if policy.effect is Effect.DENY:
                trace.append(TraceEntry(policy.id, "matched", policy.description))
                denied = (policy.id, f"{policy.id}: {policy.description}")
                break
            try:
                obligations = obligations.merge(policy.obligations(ctx))
            except Indeterminate as exc:
                trace.append(TraceEntry(policy.id, "indeterminate", f"cannot fulfil obligation: {exc}"))
                continue
            permits.append(policy.id)
            trace.append(TraceEntry(policy.id, "matched", policy.description))

        if denied:
            effect, policies, reason, obligations = Effect.DENY, (denied[0],), denied[1], Obligations()
        elif permits:
            effect, policies, reason = Effect.PERMIT, tuple(permits), f"permitted by {', '.join(permits)}"
        else:
            effect, policies, reason = Effect.DENY, (), "no applicable permit policy (default deny)"
            obligations = Obligations()

        decision = Decision(
            request_id=uuid.uuid4().hex[:12],
            effect=effect,
            reason=reason,
            deciding_policies=policies,
            obligations=obligations,
            trace=tuple(trace),
            latency_us=(time.perf_counter_ns() - started) // 1000,
        )
        self._audit(request, decision)
        return decision

    def _audit(self, request: AccessRequest, decision: Decision) -> None:
        if self.audit is None:
            return
        self.audit.log({
            "request_id": decision.request_id,
            "decision": decision.effect.value,
            "reason": decision.reason,
            "deciding_policies": list(decision.deciding_policies),
            "action": request.action,
            "subject": dict(request.subject),
            "resource": dict(request.resource),
            "environment": dict(request.environment),
            "obligations": {
                "mask_tags": sorted(decision.obligations.mask_tags),
                "row_filters": [{"column": f.column, "values": list(f.values)}
                                for f in decision.obligations.row_filters],
            },
            "trace": [{"policy": t.policy_id, "outcome": t.outcome, "detail": t.detail} for t in decision.trace],
            "policy_version": self.policy_set.version,
            "latency_us": decision.latency_us,
        })
