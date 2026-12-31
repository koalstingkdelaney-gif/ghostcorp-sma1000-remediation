# Deployment and SOC/IR integration

## Where it runs

The system is a pair of Python 3 scripts (standard library only) plus two
reused tools. There is nothing to install, no service to run, and no agent
to deploy to assets. Typical placements:

- **IR workstation / SOC jump host** — the operator runs cases interactively;
  gates are approved at the keyboard.
- **Scheduled intake host** — `kev_watch.py` runs on a timer (cron, systemd,
  or a SOAR schedule) and opens case folders for new KEV entries; analysts
  pick cases up from the shared case root.
- **CI / automation runner** — `--dry-run` cases exercise the full pipeline
  against exported data for tabletop exercises and control testing.

The only network call in the system is `kev_watch.py` fetching the KEV feed
(URL form). Everything else is local file I/O. Point `--feed` at an
internally mirrored copy of the catalog if the host has no egress.

## How it slots into an existing SOC/IR workflow

| Existing function | Hand-off |
|---|---|
| **Threat intel / vuln management** | KEV is already the prioritization source of record. `kev_watch.py` converts each new catalog entry into a tracked case with the due date attached, replacing the spreadsheet-and-ticket scramble at BOD deadlines. |
| **Asset management (CMDB)** | Export the in-scope fleet to the inventory JSON (one-way, read-only). FIND's classifications are only as fresh as this export — record its timestamp in the inventory's `source` field. |
| **Change management** | CLOSE plans and PATCH steps are written as change-ready records (exact rules, target version, window, session impact). The gate mechanism is the approval checkpoint: nothing proceeds on an asset until its gate is approved, and the approval is itself ledgered. |
| **SIEM** | Stream `ledger.jsonl` (one JSON object per stage per asset) into the SIEM as a dedicated source. COMPROMISED and IR_HANDOFF results are the alert-worthy events; the system's alert-once rule means an unchanged case never re-fires. |
| **SOAR / ticketing** | Consume `report.json`: create the remediation ticket from the case, child tickets per NOT VERIFIED asset (each carries its named blocker), and an IR ticket per `ir_handoff: true` asset with the evidence manifest path attached. |
| **Incident response** | A COMPROMISED verdict hands IR a sealed evidence pack (SHA-256 manifest + bundle hash) captured *before* remediation touched the asset — the artifact IR usually wishes existed. From the handoff, the asset is IR's; the pipeline stops touching it (NIST SP 800-61 phase boundary). |
| **Vendor PSIRT** | The report's version evidence (intake version, running version at VERIFY, diff outcome) is exactly the artifact a PSIRT needs to validate that a customer fleet actually remediated — including the trap-version population that "we patched" claims usually hide. |

## Operating cadence

1. `kev_watch.py` on a fixed cadence (hourly to daily, matching your intel
   cycle). New entries open cases and are held at INTAKE.
2. An analyst confirms the vendor version table into `config.json`
   (affected range, fixed version, trap versions) — the one step that must
   never be automated from secondary sources.
3. Inventory export lands in the case folder; the orchestrator runs.
4. Gates are approved through change management; the run resumes.
5. `report.json` closes the loop into ticketing; `report.md` is the record
   attached to the change and, for federal teams, the BOD due-date evidence.

## Data handling

- Case directories contain configuration exports — treat them at the
  sensitivity of the assets they describe. Evidence manifests contain
  hashes, sizes, and paths, never file contents or secrets.
- No file in the system contains a credential. CONFIG carries `vault://`
  references only; snapshot exports should be produced by the operator's
  existing tooling and handled under its rules.
- Retention: keep the case directory (ledger + manifests + reports) for
  the life of the incident record; it is the audit trail that the fleet
  was verified, not merely patched.
