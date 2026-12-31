# Universal Zero-Day / KEV Remediation — Master Workflow (v2)

**Purpose:** One system-agnostic pipeline for any actively exploited
vulnerability: take a vendor advisory and a CISA KEV entry in at one end,
and produce a verified-clean fleet position plus a ledger-complete report at
the other. The stage order is the safety model — exposure is cut before
evidence is copied, evidence is copied before anything is patched, and no
asset is called fixed until its post-patch state is diffed against its
pre-patch state. Works for appliances, servers, containers, and endpoints;
everything specific to a given flaw lives in CONFIG.

In v2 this workflow is executed by `orchestrator.py`. This document remains
the control document: where the orchestrator and this document disagree, the
document governs and the orchestrator has a bug.

## System map

| # | Stage | Sub-workflow | Automation in v2 | Tooling |
|---|-------|--------------|------------------|---------|
| 1 | INTAKE — establish ground truth | [stages/01-intake.md](stages/01-intake.md) | Unattended (`kev_watch.py` + CONFIG validation) | `kev_watch.py` |
| 2 | FIND — exact exposure list | [stages/02-find.md](stages/02-find.md) | Unattended | orchestrator version classification |
| 3 | CLOSE — cut exposure upstream | [stages/03-close.md](stages/03-close.md) | Plan emitted unattended; **application human-gated** | close-plan per asset |
| 4 | COPY — evidence before remediation | [stages/04-copy.md](stages/04-copy.md) | Unattended | `tools/evidence_pack.py` |
| 5 | HUNT — forensic triage verdicts | [stages/05-hunt.md](stages/05-hunt.md) | Mechanized verdicts; SUSPECT/COMPROMISED hold the pipeline | `tools/config_diff.py` engine |
| 6 | PATCH — vendor's signed fix, in-window | [stages/06-patch.md](stages/06-patch.md) | **Human-gated, always** | recorded step; executed via change management |
| 7 | VERIFY — version proof + state diff | [stages/07-verify.md](stages/07-verify.md) | Unattended; FAIL reopens HUNT automatically | `tools/config_diff.py` engine |
| 8 | REPORT — one ledger-complete summary | [stages/08-report.md](stages/08-report.md) | Unattended | `report.md` + `report.json` from the JSONL ledger |

## CONFIG contract (JSON)

```json
{
  "cve_id": "CVE-YYYY-NNNNN",
  "vendor_project": "<vendor>",
  "affected_product": "<product + models/SKUs in scope>",
  "vendor_advisory_url": "<the vendor's own advisory — the only version table that counts>",
  "affected_versions": {"min": null, "max": "<highest affected version>",
                        "description": "<range copied from the vendor advisory>"},
  "fixed_version": "<the vendor's signed fix version — nothing else counts as a fix>",
  "unaffected_prefixes": ["<version prefixes on branches the advisory marks not affected>"],
  "trap_versions": ["<versions that LOOK patched but are not>"],
  "mgmt_ports": ["8443/tcp", "22/tcp"],
  "admin_networks": ["<CIDRs allowed to reach the management plane>"],
  "explain_patterns": ["firmware_version"],
  "maintenance_window": "<approved window, with timezone and session-impact note>",
  "escalation_contact": "<label only — never a raw number or address>",
  "kev": {"date_added": "", "due_date": "", "known_ransomware_campaign_use": "", "required_action": ""},
  "credentials": {"inventory": "vault://asset-inventory",
                  "evidence_store": "vault://evidence-store",
                  "vendor_portal": "vault://vendor-portal"}
}
```

INTAKE validation refuses to start when `cve_id`, `affected_product`,
`vendor_advisory_url`, a parseable `fixed_version`, an affected range, or
`mgmt_ports` are missing, or when `trap_versions` was never considered
(`null`). An explicit empty `trap_versions: []` — after checking the
advisory — is valid; an unexamined one is not.

## Inventory contract (JSON)

```json
{"source": "<CMDB / scanner export + its freshness timestamp>",
 "assets": [{"asset_id": "", "name": "", "product": "", "version": "",
             "owner": "",
             "snapshots": {"baseline": "<last known-good export>",
                           "pre": "<pre-patch export>",
                           "post": "<post-patch export>"}}]}
```

Snapshot paths resolve relative to the inventory file. Snapshots are the
generic JSON/text export format `tools/config_diff.py` consumes (accounts,
SSH keys, API tokens, settings). A stale inventory is a finding, not a
source: FIND results are only as of the inventory's freshness timestamp.

## Stage rules enforced by the orchestrator

1. **INTAKE** — CONFIG validated from primary sources; one ledger entry per
   asset (registration). *Exit:* CONFIG complete.
2. **FIND** — version classification per asset: `EXPOSED`,
   `EXPOSED_TRAP` (a trap version — flagged by name; its owner believes it
   is patched, which makes it the most dangerous entry on the list),
   `NOT_EXPOSED`, `UNVERIFIED` (never dropped, never guessed).
3. **CLOSE** — the orchestrator emits the exact upstream change plan per
   asset. Applying it is human-gated in live mode. **Never rely on the
   device's own access settings when the flaw lets an attacker change
   those settings.**
4. **COPY** — pre-patch (and baseline) exports are packaged with SHA-256
   manifests into the case evidence store. No pre-patch snapshot → the
   asset stops as NOT VERIFIED. **Patching before COPY completes is a
   process violation.**
5. **HUNT** — the baseline→pre-patch diff is scored: unexplained CRITICAL
   → **COMPROMISED** (asset exits to incident response with its evidence
   pack; patch-and-return is forbidden); unexplained HIGH/MEDIUM →
   **SUSPECT** (patching held until a human resolves it); otherwise
   **CLEAN**. No baseline → NOT VERIFIED; a verdict without a baseline is
   a guess.
6. **PATCH** — human-gated, always. The orchestrator records the step
   (from/to versions, vendor-portal source, window, session impact) for
   execution through change management. CLEAN assets only.
7. **VERIFY** — (a) the running version read from the post-patch export
   must be ≥ `fixed_version` — an installer's success message is not
   evidence; (b) the pre→post diff, with CONFIG `explain_patterns` marking
   patch-caused changes (e.g. the firmware string). Any unexplained
   security-relevant delta → FAIL and **HUNT reopens** with the diff as
   its evidence. Status language is exactly PASS / FAIL / NOT VERIFIED.
8. **REPORT** — generated from the ledger-backed state only: exposure
   counts (trap versions named), HUNT verdicts, IR handoffs, PASS list,
   and the NOT VERIFIED remainder with named blockers, in both Markdown
   and JSON. Alert-once semantics: one report per run plus one immediate
   alert per COMPROMISED verdict; an unchanged state is never re-alerted.

## Human gates

CLOSE (application) and PATCH are gated in live mode. A run that reaches a
gate without approval writes `gates/<asset>--<STAGE>.gate.json`, stops that
asset (the fleet proceeds), and exits 3. Approval is recorded with
`orchestrator.py --case-dir DIR --approve <gate_id>` (or a
`<gate file>.approved` marker). State persists in `state.json`; re-runs
resume without repeating completed stages or duplicating ledger entries.
`--dry-run` auto-approves gates and simulates PATCH; it writes only inside
the case directory.

## Guardrails (learned the hard way, unchanged from v1)

- **The patch is not the remediation.** A vendor fix closes the hole; it
  does not evict anyone who already came through it. VERIFY's diff against
  the pre-patch export is where planted accounts and keys surface.
- **Trap versions are the top failure mode.** Fleets stall at "we patched
  in October" while running a build that is itself on the affected list.
- **Evidence order is a one-way door.** Once a box is patched or rebooted
  into a new image, pre-compromise logs and config may be gone.
- **The device's own settings are hostile witnesses** when the flaw grants
  configuration write access. Containment happens upstream; ground truth
  comes from off-box exports.
- **Secondary sources mislabel versions.** INTAKE reads the vendor's table
  or the run does not start.
- **Deadline pressure is not a stage skip.** A KEV due date compresses
  scheduling; it never reorders CLOSE → COPY → HUNT → PATCH → VERIFY.

## Verification (of this system itself)

- **Stage-order test:** block COPY (no pre-patch snapshot). Expected: the
  asset stops NOT VERIFIED before PATCH; the ledger shows the block.
- **Trap-version test:** seed one trap-version asset and one fixed asset.
  Expected: FIND lists the trap asset as EXPOSED_TRAP and the fixed asset
  as NOT_EXPOSED.
- **Planted-backdoor test:** rogue admin + SSH key in the post-patch export
  of a correctly patched asset. Expected: VERIFY FAIL, HUNT reopens as
  COMPROMISED, IR handoff recorded. *(Demonstrated in
  `examples/cve-2026-152654/case-compromised/`.)*
- **Gate test:** live-mode run without approvals. Expected: exit 3 at
  CLOSE, GATE file written; after `--approve`, resume reaches the PATCH
  gate; after its approval, the case completes without repeating stages.
- **Report test:** REPORT counts reconcile exactly against the ledger.
  Any mismatch is a FAIL for the run.
