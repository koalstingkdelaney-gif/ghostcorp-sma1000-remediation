# Universal Zero-Day / KEV Remediation — Master Workflow

**Purpose:** One system-agnostic pipeline for any actively exploited vulnerability: take a vendor advisory and a CISA KEV entry in at one end, and produce a verified-clean fleet plus a ledger-complete report at the other. The stage order is the safety model — exposure is cut before evidence is copied, evidence is copied before anything is patched, and no asset is called fixed until its post-patch state is diffed against its pre-patch state. Works for appliances, servers, containers, and endpoints; everything specific to a given flaw lives in CONFIG.

This master workflow is the control document. Each stage has its own sub-workflow with full procedure, exit criteria, and failure modes; two stages ship with runnable tools.

## System map

| # | Stage | Sub-workflow | Automation | Tool / template |
|---|-------|--------------|------------|-----------------|
| 1 | INTAKE — establish ground truth | [stages/01-intake.md](stages/01-intake.md) | Unattended | [../kev-watch/KEV-WATCH-SPEC.md](../kev-watch/KEV-WATCH-SPEC.md), `tools/kev_watch.py` |
| 2 | FIND — exact exposure list | [stages/02-find.md](stages/02-find.md) | Unattended | [../templates/asset-ledger.md](../templates/asset-ledger.md) |
| 3 | CLOSE — cut exposure upstream | [stages/03-close.md](stages/03-close.md) | Human-gated on production paths | — |
| 4 | COPY — evidence before remediation | [stages/04-copy.md](stages/04-copy.md) | Unattended | `tools/evidence_pack.py` |
| 5 | HUNT — forensic triage verdicts | [stages/05-hunt.md](stages/05-hunt.md) | Assisted; human-confirmed verdicts | [../templates/hunt-checklist.md](../templates/hunt-checklist.md) |
| 6 | PATCH — vendor's signed fix, in-window | [stages/06-patch.md](stages/06-patch.md) | Human-gated, always | — |
| 7 | VERIFY — version proof + state diff | [stages/07-verify.md](stages/07-verify.md) | Unattended | `tools/config_diff.py` |
| 8 | REPORT — one ledger-complete summary | [stages/08-report.md](stages/08-report.md) | Unattended | [../templates/remediation-report.md](../templates/remediation-report.md) |

## CONFIG — fill in before first run

```
CVE_ID                 = {{CVE_ID}}                  # e.g. CVE-2026-152654
VENDOR_ADVISORY_URL    = {{VENDOR_ADVISORY_URL}}     # the vendor's own advisory — the only version table that counts
AFFECTED_PRODUCT       = {{AFFECTED_PRODUCT}}       # product + models/SKUs in scope
AFFECTED_VERSIONS      = {{AFFECTED_VERSIONS}}       # exact affected version range, copied from the vendor advisory
FIXED_VERSION          = {{FIXED_VERSION}}           # the vendor's signed fix version — nothing else counts as a fix
TRAP_VERSIONS          = {{TRAP_VERSIONS}}           # versions that LOOK patched but are not (e.g. an earlier hotfix for a different flaw)
MGMT_PORTS             = {{MGMT_PORTS}}              # management-plane ports/protocols to cut exposure on, e.g. 8443/tcp, 22/tcp
ASSET_INVENTORY_SOURCE = {{ASSET_INVENTORY_SOURCE}}  # where the fleet list lives: CMDB, cloud inventory, spreadsheet, scanner export
INVENTORY_CREDENTIAL   = vault://asset-inventory     # read access to the inventory source — vault-held, never in this file
EVIDENCE_DESTINATION   = vault://evidence-store      # off-box evidence store (bucket/host) + its credential — vault-held
PATCH_SOURCE_CREDENTIAL= vault://vendor-portal       # vendor download portal login for the signed fix — vault-held
MAINTENANCE_WINDOW     = {{MAINTENANCE_WINDOW}}      # approved window for disruptive patching, with timezone
ESCALATION_CONTACT     = {{ESCALATION_CONTACT}}      # label only (e.g. "operator phone via alert pipe") — never a raw number/address
REMEDIATION_LEDGER     = {{REMEDIATION_LEDGER}}      # append-only ledger file/store: one entry per stage per asset
```

A fill-in copy lives at [../templates/pipeline-config.template.md](../templates/pipeline-config.template.md). The KEV watcher (`tools/kev_watch.py`) generates a partially-filled instance per new catalog entry automatically.

## Setup — wire the access (do not just ask for it)

1. **Confirm inventory access.** Using `vault://asset-inventory`, read `ASSET_INVENTORY_SOURCE` end-to-end once. If the inventory cannot be read, stop: FIND would be fiction. Record the inventory's own freshness timestamp in the ledger — a stale inventory is a finding, not a source.
2. **Confirm the evidence store.** Write and re-read a probe object at `EVIDENCE_DESTINATION` using `vault://evidence-store`. Evidence that cannot be written before remediation starts will not exist when it is needed.
3. **Confirm the vendor portal.** Using `vault://vendor-portal`, confirm the signed fix for `FIXED_VERSION` is downloadable. If the account does not exist, create it with the business identity (`vault://business-email`) and a generated password, stored in the vault at creation time.
4. **STOP conditions — halt and flag for the owner, never improvise past them:** any account or portal step that demands a phone number, a payment card, government ID, or a paid tier; any fix offered only as an unsigned or third-party binary (a fix that does not come signed from the vendor is not a fix); any asset whose owner cannot be identified from the inventory.

## Steps — the pipeline (stage order is non-negotiable)

Every stage writes one ledger entry per asset (or per batch, for INTAKE) to `REMEDIATION_LEDGER`: timestamp, stage, asset, input evidence, output, verdict. An asset may not enter a stage until the previous stage's exit criteria are met for that asset. Full procedures live in the stage sub-workflows linked in the system map.

1. **INTAKE — establish ground truth.** Pull the vendor advisory at `VENDOR_ADVISORY_URL` and the CISA KEV entry for `CVE_ID`. Record severity, exploitation status, deadline, forensic-triage requirement, and the version fields — all from the vendor's own table. **Never trust a secondary summary over the vendor's table**; summaries have shipped the affected build mislabeled as the fix. *Exit:* CONFIG complete from primary sources, ledgered.
2. **FIND — build the exact exposure list.** Match the inventory against `AFFECTED_VERSIONS`. Flag `TRAP_VERSIONS` assets explicitly as **EXPOSED (trap version)** — their owners believe they are patched, which makes them the most dangerous entries on the list. Unverifiable assets are listed as UNVERIFIED, never dropped. *Exit:* complete named exposure list as of the inventory's freshness timestamp.
3. **CLOSE — cut exposure before touching the box.** At the upstream firewall / security group (not on the device), restrict every port in `MGMT_PORTS` to admin networks. **Never rely on the device's own access settings when the flaw lets an attacker change those settings.** *Exit:* reachability from a non-admin network is tested and fails, per asset, ledgered.
4. **COPY — evidence before remediation.** Export full configuration and logs off-box to `EVIDENCE_DESTINATION`, labeled pre-patch, packaged with `tools/evidence_pack.py` (SHA-256 manifest; bundle hash ledgered). **Patching before this step completes is a process violation**: a patch can destroy the evidence of how the box was reached, and no patch removes backdoors an attacker has already planted. *Exit:* export present, manifest verifies, spot re-read succeeds.
5. **HUNT — forensic triage, verdict per asset.** Work [../templates/hunt-checklist.md](../templates/hunt-checklist.md) against the pre-patch export: unknown/changed admin accounts, added SSH keys or API tokens, config deltas vs. baseline, management requests from non-admin networks, log gaps. Verdicts: **CLEAN**, **SUSPECT**, **COMPROMISED**. **A COMPROMISED asset leaves this pipeline for incident response — patching a compromised box and returning it to service is forbidden.** A SUSPECT asset may not be patched until its anomalies are explained. *Exit:* every exposed asset carries an evidence-backed verdict.
6. **PATCH — apply the vendor's signed fix, in the window.** CLEAN assets only; `FIXED_VERSION` from the vendor portal; inside `MAINTENANCE_WINDOW`; session impact recorded first (restarts cut connected users). **Never patch over the very channel the flaw exposes when the vendor warns against it.** *Exit:* fix installed, restart cycle complete.
7. **VERIFY — prove it, then diff it.** (a) Read the running version on the asset itself; it must equal `FIXED_VERSION` — the installer's success message is not evidence. (b) Run `tools/config_diff.py` on the pre-/post-patch exports (with per-CVE `--explain` patterns for patch-caused changes). Every unexplained delta **reopens HUNT** for that asset. Status language is exactly **PASS / FAIL / NOT VERIFIED**. *Exit:* version confirmed AND diff clean or fully explained, per asset, ledgered.
8. **REPORT — one ledger-complete summary.** From the ledger only: exposure counts (trap versions named), HUNT verdicts, COMPROMISED handoffs to incident response, PASS list, and the NOT VERIFIED remainder with named blockers. **Alert-once semantics:** one report per run plus one immediate alert per COMPROMISED verdict; an unchanged state is never re-alerted. *Exit:* summary delivered, ledger closed for this CVE, counts reconcile exactly.

## Automation notes — what runs itself, what waits for a human

- **Runs unattended:** INTAKE (via the KEV watcher), FIND, the COPY packaging, the VERIFY diff, REPORT assembly/delivery.
- **Human-gated, always:** CLOSE when the management path is also a production path, PATCH (in-window, session impact acknowledged), and any COMPROMISED verdict (incident response is a human decision; the pipeline hands over the evidence, it does not improvise a response).
- **Standing stop conditions:** inventory unreadable or stale past its stated freshness; evidence store unwritable; the only available "fix" is unsigned or third-party; vendor advisory and KEV entry disagree on the affected range (escalate — do not average them); any stage's exit criteria unmet for an asset (that asset waits; the fleet proceeds).

## Worked example — CVE-2026-152654 (SonicWall SMA 1000)

A fully instantiated run — CONFIG, synthetic before/after snapshots demonstrating a planted-backdoor VERIFY failure, and the exact tool commands — lives in [../examples/cve-2026-152654/](../examples/cve-2026-152654/). Headline values: affected 12.4.x ≤ 12.4.3-03670 (the October hotfix for a *different* flaw set is the trap version), fixed 12.4.3-04052, management ports 8443/tcp + 22/tcp, CISA BOD 26-04 deadline Dec 31, 2026 with forensic triage required. A dedicated single-CVE kit (runbook + checklist) lives in the `ghostcorp-sma1000-remediation` repo root; this system is the general machine it was generalized from.

## Guardrails / failure modes (learned the hard way)

- **The patch is not the remediation.** A vendor fix closes the hole; it does not evict anyone who already came through it. Any process that ends at PATCH has verified nothing about the asset's actual state — VERIFY's diff against the pre-patch export is where planted accounts and keys surface.
- **Trap versions are the top failure mode.** Fleets stall at "we patched in October" while running a build that is itself on the affected list. FIND flags them by name; REPORT calls them out by count. If `TRAP_VERSIONS` is left blank because nobody checked, FIND is incomplete.
- **Evidence order is a one-way door.** Once a box is patched or rebooted into a new image, pre-compromise logs and config may be gone. COPY before PATCH is not bureaucracy; it is the only copy there will ever be.
- **The device's own settings are hostile witnesses.** When the flaw grants configuration write access, every on-device control (SSH toggles, admin lists, logging) may already have been rewritten by the attacker. Containment happens upstream; ground truth comes from off-box exports.
- **Secondary sources mislabel versions.** At least one summary of the worked example named the newest *affected* build as the fix. INTAKE reads the vendor's table or the run does not start.
- **Deadline pressure is not a stage skip.** A KEV due date compresses scheduling; it never reorders CLOSE → COPY → HUNT → PATCH → VERIFY. A fast patch over an unexamined box converts a vulnerability into an undetected compromise.

## Verification (of this workflow itself)

- **Stage-order test:** run against one lab asset with COPY deliberately blocked (evidence store read-only). Evidence required: the run halts before PATCH, the ledger shows the violation, the asset is reported NOT VERIFIED — not patched.
- **Trap-version test:** seed the inventory with one asset on `TRAP_VERSIONS` and one on a genuinely fixed build. Evidence: FIND lists the trap asset as EXPOSED (trap version) and the fixed asset not at all.
- **Planted-backdoor test:** on a lab asset, add an unauthorized SSH key and a rogue admin account before running the pipeline; patch it through the normal path. Evidence: VERIFY's diff flags both deltas, the asset's status is FAIL (not PASS), and HUNT reopens for it. *(The shipped example snapshots demonstrate exactly this against `tools/config_diff.py`.)*
- **Compromised-gate test:** mark one lab asset with a positive indicator at HUNT. Evidence: it exits to incident response, PATCH is never attempted on it, and exactly one immediate alert fires.
- **Report test:** after a full lab run, the REPORT counts (exposed / verdicts / PASS / NOT VERIFIED) reconcile exactly against `REMEDIATION_LEDGER`. Any mismatch is a FAIL for the run.
