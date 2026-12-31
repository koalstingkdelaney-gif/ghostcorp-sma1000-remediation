# Stage 8 — REPORT: one ledger-complete summary

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** unattended · **Template:** [../../templates/remediation-report.md](../../templates/remediation-report.md)

## Purpose

Close the run with a single summary the operator can act on and an auditor can reconcile against the ledger, line for line.

## Inputs

- The complete `REMEDIATION_LEDGER` for this CVE.

## Procedure

Assemble the report from the ledger only — never from memory or chat:

1. **Exposure:** counts by product/version; trap-version assets called out by name and count.
2. **HUNT outcomes:** verdict counts; COMPROMISED assets listed with their incident-response handoff.
3. **Remediation:** assets patched and verified PASS.
4. **Remainder:** everything NOT VERIFIED or FAIL, each with its named blocker and next action.
5. **Evidence index:** manifest bundle hashes for every COPY/VERIFY package.

**Alert-once semantics:** one report per remediation run, plus one immediate alert per COMPROMISED verdict (sent at HUNT time, not held for the report). An unchanged state is never re-alerted.

## Exit criteria

- The summary is delivered and the ledger is closed for this CVE.
- Report counts reconcile exactly against the ledger; any mismatch is a FAIL for the run itself.

## Failure modes

- **Progress theater:** counts of "assets processed" instead of verdicts. The report leads with what remains unsafe, not with what was done.
- **Backlog dumping:** re-sending old unresolved items as new alerts. Unchanged items appear once, in the remainder section, with their blocker.
