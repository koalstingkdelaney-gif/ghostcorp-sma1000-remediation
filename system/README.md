# Universal Zero-Day / KEV Remediation System

A complete, system-agnostic remediation system for actively exploited
vulnerabilities (CISA KEV class): one pipeline that takes a vendor advisory
in at one end and produces a **verified-clean** fleet and a ledger-complete
report at the other.

**The core claim:** a vendor patch closes a hole; it does not evict anyone
who already came through it, preserve the evidence of how they got in, or
prove the box is clean afterward. This system supplies the missing process
around the patch — in an order that is itself the safety model:

**INTAKE → FIND → CLOSE → COPY → HUNT → PATCH → VERIFY → REPORT**

- Exposure is cut *before* evidence is copied.
- Evidence is copied *before* anything is patched (patching first is a
  process violation — it can destroy evidence, and it removes no backdoors).
- A compromised asset is never patch-and-returned; it exits to incident
  response.
- No asset is called fixed until its running version is confirmed **and**
  its post-patch state is diffed against its pre-patch export.

## Layout

| Path | What it is |
|---|---|
| `workflow/WORKFLOW.md` | The master workflow: CONFIG contract, setup, the 8 stages, automation/human gates, guardrails, self-verification tests. |
| `workflow/stages/01–08-*.md` | Per-stage sub-workflows: procedure, exit criteria, failure modes. |
| `tools/config_diff.py` | Runnable differ for two exported snapshots (JSON or text). Flags added/removed accounts, role changes, added SSH keys (CRITICAL), token changes, and security-setting deltas. Exit-code verdicts for the VERIFY stage. Stdlib only. |
| `tools/evidence_pack.py` | Runnable evidence packager: SHA-256 manifest + bundle hash over config/log exports; pack and verify modes for the COPY stage. Stdlib only. |
| `tools/kev_watch.py` | Runnable KEV intake: polls the CISA KEV catalog, dedupes by CVE+dateAdded, emits one CONFIG stub per new entry. Stdlib only. |
| `kev-watch/KEV-WATCH-SPEC.md` | The intake specification: cadence, dedupe/state rules, triage-on-intake, failure modes. |
| `templates/` | Fill-in CONFIG template, asset ledger, hunt checklist, remediation report. |
| `examples/cve-2026-152654/` | The pipeline instantiated for the SonicWall SMA 1000 auth bypass (SNWLID-2026-0024), with synthetic before/after snapshots demonstrating VERIFY catching a planted backdoor on a correctly patched box. |
| `examples/kev-feed-sample.json` | Synthetic 2-entry KEV feed for testing `kev_watch.py` offline. |

All three tools were executed against the shipped examples on 2026-12-31
and produced the outputs documented in
`examples/cve-2026-152654/README.md`.

## Quick start

1. Let `tools/kev_watch.py` watch the KEV catalog (see the spec), or start
   manually from a vendor advisory.
2. Copy `templates/pipeline-config.template.md` for the CVE; fill it from
   the **vendor's own advisory** (never a secondary summary).
3. Run the stages in order, one ledger row per asset per stage.
4. At VERIFY, diff with `tools/config_diff.py`; unexplained deltas reopen
   HUNT. Statuses are exactly PASS / FAIL / NOT VERIFIED.

## Rules baked in

- Defensive only. Nothing here exploits, probes, or connects to any device;
  the tools read exported files and public catalog data.
- Credentials never appear in any file — vault references (`vault://…`)
  only. All example data is synthetic; all template values are placeholders.
- The vendor's signed fix is the only fix. This system complements it; it
  does not replace, repackage, or redistribute it.
- Free to use and redistribute.

## Relationship to the single-CVE kit

The repository root carries a dedicated kit for CVE-2026-152654 (runbook +
one-page hunt checklist) for operators who only need that one fix. This
`system/` directory is the general machine that kit was generalized from —
any CVE, any product, same discipline.
