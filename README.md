# ABAC Data Access Layer

Attribute-based access control for a multi-tenant analytics platform. Standard library only (Python 3.10+).

    python -m abac_dal demo -v                       # 16 persona scenarios with policy traces
    python -m abac_dal personas                      # who the demo users are
    python -m abac_dal policies                      # loaded policies
    python -m abac_dal query --user bob --table customer_profiles --explain
    python -m abac_dal query --user bob --table customer_profiles --no-mfa --network home --explain
    python -m abac_dal audit --tail 10 --verify      # inspect + verify tamper-evident log
    python -m unittest discover -s tests -v

## Architecture
    CLI / caller ──> DataAccessLayer (PEP) ──> PolicyDecisionPoint ──> PolicySet (policies.json)
                         │  rewrites SQL: row filters (WHERE) + column masks      │
                         └── executes on SQLite                   AuditLogger <───┘ (every decision)

* **Attributes** – subject (tenant, department, clearance, PII certification, regions, status),
  resource (tenant, classification, PII flag, shared_with, allowed_departments),
  action (read / export / write), environment (network, MFA, hour).
* **Policies** – declarative JSON, compiled once into closures; no role names appear in code.
* **Combining** – deny-overrides, default deny, fail-closed on missing attributes for DENY policies.
* **Obligations** – PERMITs carry column masking (by data tag) and row filters (from subject attributes).
* **Audit** – JSONL, includes full attribute snapshot, policy trace, policy-set version, latency, SHA-256 hash chain.
