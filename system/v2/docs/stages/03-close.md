# Stage 3 — CLOSE: cut exposure before touching the box

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** human-gated when the management path is also a production path

## Purpose

Reduce the attack surface *before* any work on the asset itself, so the remaining stages happen behind a closed door.

## Inputs

- Exposure list from FIND.
- `MGMT_PORTS` from CONFIG.
- Upstream network controls: firewall policy, security groups, ACLs — **not** the device's own settings.

## Procedure

1. At the upstream firewall / security group, restrict every port in `MGMT_PORTS` to admin networks only.
2. **Never rely on the device's own access settings when the flaw lets an attacker change those settings.** A control the attacker can rewrite is not a control; this is the single most repeated vendor warning in management-plane CVEs.
3. Test reachability of each management port from a non-admin network. The test must fail.
4. Ledger the rule change and the test result per asset.

## Exit criteria

- Every management port is unreachable from non-admin networks, proven by a test, per asset.

## Failure modes

- **Self-inflicted outage:** if admins reach the device through the same path being cut, a human confirms the cut and the alternate admin path first. That is why this stage is human-gated on production paths.
- **Partial cuts:** restricting the console but leaving SSH (or vice versa) open. `MGMT_PORTS` is a set; the stage exits only when the whole set is closed.
