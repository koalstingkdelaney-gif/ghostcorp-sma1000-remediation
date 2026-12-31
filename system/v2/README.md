# Universal Zero-Day / KEV Remediation System — v2

**An automated remediation orchestrator for actively exploited vulnerabilities
(CISA KEV class).** It takes a vendor advisory and an asset inventory in at one
end and produces a **verified-clean fleet position** — per-asset verdicts, an
append-only evidence ledger, and a reconciled report — at the other.

Built for the teams who carry KEV deadlines: **vendor PSIRTs** validating
customer remediation, **federal SOC/IR teams** working Binding Operational
Directive due dates, and **enterprise security teams** who must prove — not
assert — that an exploited vulnerability is actually closed on every asset.

## The problem this solves

A vendor patch closes a hole. It does not:

- preserve the evidence of how the asset was reached (patching and rebooting
  can destroy it),
- evict an attacker who already came through the hole (planted admin
  accounts, SSH keys, and loosened security settings survive patching),
- prove the asset is clean afterward.

Most remediation programs stop at "patch deployed." For KEV-class flaws —
known to be exploited, frequently with configuration-write access — that is
exactly where the risk lives. This system supplies the missing process
around the patch, in an order that is itself the safety model:

**INTAKE → FIND → CLOSE → COPY → HUNT → PATCH → VERIFY → REPORT**

- Exposure is cut at the **upstream** firewall *before* evidence is copied —
  never via the device's own settings, which the flaw may already control.
- Evidence is copied off-box, hashed, and packaged *before* anything is
  patched. Patching before COPY is a process violation.
- A **COMPROMISED** asset is never patch-and-returned; it exits to incident
  response with its evidence pack.
- No asset is called fixed until its running version is confirmed **and**
  its post-patch state is diffed against its pre-patch export. Unexplained
  deltas reopen the hunt.

## What v2 adds over v1

v1 shipped the workflow as documents plus three standalone tools. v2 turns
it into a running system:

| Capability | v1 | v2 |
|---|---|---|
| Pipeline execution | Manual, per runbook | `orchestrator.py` — a resumable state machine that drives a case end-to-end |
| Human gates | Described in prose | Enforced: CLOSE and PATCH stop the run, write a GATE file, and require a recorded approval (`--approve`) before proceeding; exit code 3 while any gate is outstanding |
| Ledger | Markdown template | Append-only **JSONL ledger** written by the orchestrator — one entry per stage per asset, machine-readable for SIEM/SOAR ingestion |
| Report | Hand-filled template | Generated **report.md + report.json** from the ledger-backed case state, with reconciled counts |
| KEV intake | Emits a text CONFIG stub | `kev_watch.py` opens a structured case folder (JSON CONFIG + inventory template) and runs the orchestrator's INTAKE check immediately |
| HUNT verdicts | Analyst-worked checklist | Mechanized from the snapshot diff (CRITICAL → COMPROMISED, HIGH/MEDIUM → SUSPECT), with the checklist retained for analyst confirmation |
| VERIFY | Manual diff invocation | Automatic: version proof + pre/post diff; unexplained deltas reopen HUNT automatically |

## Standards alignment

| Source | How the system implements it |
|---|---|
| **CISA KEV catalog** | Intake source of record for exploited status and due dates (`kev_watch.py` polls the canonical feed; dedupe by CVE + dateAdded). |
| **CISA BOD 26-04** | Due-date handling per case; forensic triage (HUNT) is a mandatory pipeline stage, not an optional follow-up, and evidence collection (COPY) precedes remediation as the directive's guidance requires. |
| **NIST SP 800-61** (incident handling) | HUNT verdicts and the COMPROMISED → incident-response handoff mirror the detection/analysis → containment/eradication/recovery boundary: this system detects and hands off; IR owns the compromised asset from that point. |
| **NIST SP 800-40** (patch management) | PATCH is executed through the operator's change process inside an approved maintenance window, with session impact recorded before the step is taken. |
| **Vendor advisory primacy** | Version truth comes only from the vendor's own advisory table. INTAKE validation refuses to start a case built on secondary summaries — the failure mode that mislabels an affected build as the fix. |

## Deployment model

- **Single-host, zero-dependency.** Python 3 standard library only. No
  agents, no services, no database. Runs on an IR workstation, a SOC jump
  host, or in CI.
- **No network access to assets — ever.** The orchestrator reads exported
  files (inventory + configuration snapshots) and writes only inside the
  case directory. It never connects to, scans, or modifies a device.
- **Integration points are files, deliberately:**
  - *In:* KEV feed JSON (URL or file) → cases; CMDB/scanner inventory export
    (JSON) → FIND; configuration exports (JSON or text) → COPY/HUNT/VERIFY.
  - *Out:* `ledger.jsonl` (stream it into your SIEM), `report.json`
    (ticketing/SOAR), `report.md` (the human record), evidence manifests
    (SHA-256, bundle-hashed) for chain-of-custody.
  - *Change management:* CLOSE emits the exact upstream firewall change
    plan; PATCH records the vendor-fix step. Both are executed through the
    operator's existing change process and approved via the gate mechanism.
- **Credentials are never in any file.** CONFIG carries vault references
  (`vault://…`) only; resolving them is the operator's existing secret
  management concern.
- **Scheduling:** run `kev_watch.py` on your preferred cadence (cron,
  systemd timer, SOAR schedule). It is idempotent; a second run over the
  same catalog emits nothing.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the SOC/IR workflow fit and
[docs/WORKFLOW.md](docs/WORKFLOW.md) for the full control document.

## Quick start

```bash
# 1. Watch the KEV catalog; a case folder is opened per new entry and held
#    at INTAKE until the vendor version table is confirmed.
python3 kev_watch.py --feed <KEV JSON URL or file> --state kev-state.json --out kev-cases

# 2. Run a case (dry-run: gates auto-approved, PATCH simulated).
python3 orchestrator.py --config case/config.json \
    --inventory case/inventory.json --case-dir case/run --dry-run

# 3. Live mode: the run stops at the CLOSE and PATCH gates.
python3 orchestrator.py --config case/config.json \
    --inventory case/inventory.json --case-dir case/run        # exit 3 = gate pending
python3 orchestrator.py --case-dir case/run --approve <gate_id>
python3 orchestrator.py --config case/config.json \
    --inventory case/inventory.json --case-dir case/run        # resumes; finished stages are not repeated
```

Exit codes: `0` case PASS · `1` case complete with FAIL / COMPROMISED /
NOT VERIFIED assets · `2` CONFIG/IO error (INTAKE cannot start) ·
`3` human gate(s) outstanding.

## Worked example

[examples/cve-2026-152654/](examples/cve-2026-152654/) instantiates the
system for the SonicWall SMA 1000 authentication bypass (advisory
SNWLID-2026-0024; KEV-listed, BOD 26-04 due date Dec 31, 2026) with two
fully synthetic cases: one where a planted rogue admin is caught — once at
HUNT, once at VERIFY after a textbook patch — and one clean case that runs
to PASS. All example data is synthetic and lives only under `examples/`.

## Layout

| Path | What it is |
|---|---|
| `orchestrator.py` | The v2 state machine: stages, gates, ledger, reports. Stdlib only. |
| `kev_watch.py` | KEV intake: case creation + immediate INTAKE check. Stdlib only. |
| `tools/config_diff.py` | Snapshot differ (accounts, keys, tokens, security settings) — v1 tool, reused unchanged. |
| `tools/evidence_pack.py` | SHA-256 evidence packager/verifier — v1 tool, reused unchanged. |
| `docs/WORKFLOW.md` | Master workflow: CONFIG contract, stage rules, guardrails, self-tests. |
| `docs/DEPLOYMENT.md` | Deployment model and SOC/IR integration. |
| `docs/stages/` | Per-stage sub-workflows: procedure, exit criteria, failure modes. |
| `templates/` | CONFIG + inventory templates, hunt checklist, report template. |
| `examples/` | Synthetic worked example (the only place example data lives). |

## Security posture and limits

- Defensive only. Nothing here exploits, probes, or connects to any device.
- The vendor's signed fix is the only fix. This system complements it; it
  does not replace, repackage, or redistribute it.
- PATCH *records* the fix step for the operator's change process; it does
  not push firmware. VERIFY judges only what the post-patch export shows.
- HUNT's mechanized verdicts cover configuration-borne indicators (accounts,
  keys, tokens, settings). Volatile indicators (processes, connections, log
  gaps) remain analyst work — the checklist in `templates/` covers them, and
  a SUSPECT verdict holds patching until a human resolves it.
- Free to use and redistribute.
