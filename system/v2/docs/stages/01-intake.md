# Stage 1 — INTAKE: establish ground truth

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** unattended (via [../../kev-watch/KEV-WATCH-SPEC.md](../../kev-watch/KEV-WATCH-SPEC.md) + `tools/kev_watch.py`)

## Purpose

Turn a raw vulnerability signal — a CISA KEV addition or a vendor advisory — into a complete, primary-source CONFIG for the pipeline. Nothing downstream is trustworthy if this stage copies a secondary summary.

## Inputs

- KEV catalog entry for `CVE_ID` (seed data: vendor, product, dates, due date, ransomware use).
- The vendor's own advisory page (`VENDOR_ADVISORY_URL`) — the only version table that counts.

## Procedure

1. Pull the KEV entry; record severity, exploitation status (confirmed / suspected / none), `dateAdded`, `dueDate`, and whether forensic triage is required (e.g. BOD 26-04 flags).
2. Open the vendor advisory itself. Copy, verbatim: `AFFECTED_PRODUCT` (models/SKUs), `AFFECTED_VERSIONS`, `FIXED_VERSION`, `TRAP_VERSIONS` (earlier builds that remediate *other* flaws and therefore look patched), `MGMT_PORTS`, and any vendor warnings (e.g. "do not administer the fix over the exposed channel").
3. Cross-check the two sources. If the advisory and the KEV entry disagree on the affected range, **stop and escalate** — do not average them.
4. Ledger one INTAKE entry for the run: sources used, timestamps, every CONFIG field's provenance.

## Exit criteria

- Every CONFIG field is filled from primary sources and ledgered.
- Any disagreement between sources is resolved by the vendor advisory or escalated to `ESCALATION_CONTACT`.

## Failure modes

- **Secondary-source poisoning:** news posts and aggregators have mislabeled the newest *affected* build as the fix. If a version string did not come from the vendor's table, it does not enter CONFIG.
- **Missing trap versions:** if nobody checks for them, FIND will pass over the most dangerous assets in the fleet. A blank `TRAP_VERSIONS` requires an explicit ledger note that the advisory lists none.
