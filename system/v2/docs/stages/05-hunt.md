# Stage 5 — HUNT: forensic triage, verdict per asset

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** assisted; verdicts are human-confirmed · **Template:** [../../templates/hunt-checklist.md](../../templates/hunt-checklist.md)

## Purpose

Answer one question per exposed asset: *is there evidence an attacker already used this flaw here?* The vendor fix closes the hole; it does not evict anyone who came through it. This stage is the difference between remediation and redecoration.

## Inputs

- Pre-patch export from COPY (integrity-verified).
- The vendor/CISA indicator list for the CVE.
- Last known-good baseline configuration, if one exists.

## Procedure

Work the hunt checklist against the pre-patch export and, where safe, the live asset:

1. Management-plane requests from non-admin networks (especially pre-CLOSE).
2. Unknown, renamed, or privilege-changed admin accounts.
3. Added or changed SSH keys / API tokens / certificates.
4. Configuration deltas against the last known-good baseline — above all, changes to security settings themselves (the flaw class usually grants config write access).
5. Unexpected scheduled tasks, services, or outbound connections.
6. Log gaps, cleared logs, or clock anomalies around the exposure window.

Issue exactly one verdict per asset: **CLEAN** (no indicators), **SUSPECT** (unexplained anomalies), or **COMPROMISED** (positive indicator of attacker presence). Ledger the verdict with its evidence.

## Exit criteria

- Every exposed asset carries a verdict with evidence.
- **COMPROMISED assets leave this pipeline for incident response.** Patching a compromised box and returning it to service is forbidden. The pipeline hands over the evidence pack and stops touching the asset.
- **SUSPECT assets may not be patched** until anomalies are explained or the asset is reclassified.

## Failure modes

- **Verdict inflation:** deadline pressure pushing SUSPECT → CLEAN. A verdict is evidence-backed or it is SUSPECT; there is no third pressure valve.
- **Live-box-only hunting:** indicators planted in the config are visible in the export; volatile indicators (processes, connections) may need a live look *before* PATCH reboots them away. Order matters: hunt first.
