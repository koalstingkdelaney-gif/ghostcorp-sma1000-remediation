# Stage 7 — VERIFY: prove it, then diff it

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** unattended · **Tool:** `tools/config_diff.py`

## Purpose

Produce evidence — not assurances — that the asset runs the fixed version **and** that its accounts, keys, tokens, and settings are exactly what they should be after a legitimate patch.

## Inputs

- Post-patch export of the asset (same mechanism as COPY).
- Pre-patch export + evidence manifest from COPY.
- `FIXED_VERSION` from CONFIG.

## Procedure

1. **Version proof:** read the running version from the asset itself and compare to `FIXED_VERSION`.
2. **State diff:** run the config diff against the pre-patch export:
   `python3 tools/config_diff.py <before> <after> --explain '<patch-explained patterns>'`
   The diff covers accounts (additions, removals, role changes), SSH keys (additions are CRITICAL), API tokens, and settings (security-relevant keys are HIGH).
3. Classify every delta: explained by the patch itself (e.g. the firmware version string), explained by a known admin action, or **unexplained**.
4. Any unexplained delta **reopens HUNT** for that asset. The asset's status is FAIL until HUNT re-clears it.

## Exit criteria

- Version confirmed on the asset AND diff clean (or every delta explained), per asset, ledgered.
- Status language is exactly **PASS / FAIL / NOT VERIFIED** — never "should be fine," never "looks patched."

## Failure modes

- **Installer-message trust:** "update successful" has shipped trap builds before. Only the on-asset version read counts.
- **Explain-away drift:** `--explain` patterns that are too broad (e.g. explaining all settings changes) quietly disable the stage. Explain patterns are per-CVE, written at INTAKE time, and ledgered.
