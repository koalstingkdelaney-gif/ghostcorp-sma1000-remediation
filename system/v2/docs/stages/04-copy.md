# Stage 4 — COPY: evidence before remediation

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** unattended · **Tool:** `tools/evidence_pack.py`

## Purpose

Preserve the asset's pre-patch state — full configuration and logs — off-box, integrity-protected, before anything changes it. This export is the baseline for the HUNT triage and the VERIFY diff, and it may be the only copy that ever exists.

## Inputs

- Exposure list; per-asset export mechanism (vendor export function, config backup, API dump).
- `EVIDENCE_DESTINATION` (`vault://evidence-store`).

## Procedure

1. Export the asset's full configuration and available logs.
2. Transfer the export to `EVIDENCE_DESTINATION`, labeled with asset, CVE, and timestamp, marked **pre-patch**.
3. Package it: `python3 tools/evidence_pack.py pack <manifest>.json <export files> --label "<CVE> <asset> pre-patch"` and record the bundle SHA-256 in the ledger.
4. Spot re-read one file from the destination and re-verify the manifest (`evidence_pack.py verify`).

## Exit criteria

- The export exists at the destination, its manifest verifies, and the bundle hash is ledgered.

## Failure modes

- **Patching before COPY is a process violation.** A patch can destroy the evidence of how the box was reached, and no patch removes backdoors already planted. If the evidence store is unwritable, the run halts for that asset — it does not "proceed carefully."
- **Partial exports:** a settings-only export with no logs (or vice versa) is ledgered as partial; HUNT's confidence is capped accordingly.
