# Stage 6 — PATCH: apply the vendor's signed fix, in the window

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** human-gated, always · **Entry requirement:** HUNT verdict = CLEAN

## Purpose

Close the vulnerability on assets proven (to checklist standard) uncompromised, using only the vendor's signed fix, inside the approved maintenance window.

## Inputs

- `FIXED_VERSION` and the vendor's sanctioned install path (from INTAKE).
- Signed fix obtained via `vault://vendor-portal`.
- `MAINTENANCE_WINDOW`.

## Procedure

1. Confirm the asset's HUNT verdict is CLEAN and the window is open.
2. Record the session impact before starting (firmware restarts cut connected users; announce accordingly).
3. Install `FIXED_VERSION` by the vendor's documented path. **Never patch over the very channel the flaw exposes when the vendor warns against it** — if the advisory says not to administer the fix through the vulnerable interface or tunnel, use the sanctioned alternative.
4. Let the asset complete its full restart cycle.

## Exit criteria

- The asset reports the fix installed and has completed its restart cycle. (The running version is *confirmed* in VERIFY — the installer's success message is not evidence.)

## Failure modes

- **Unsigned or third-party "fixes":** a fix that does not come signed from the vendor is not a fix. Standing stop condition for the whole run.
- **Trap-version relapse:** an install that lands on another affected build (wrong file, partial upgrade). VERIFY catches this; PATCH prevents it by checking the exact target build string before reboot.
- **Window overrun:** if the install cannot complete inside the window, the asset stays behind the CLOSE controls and is reported NOT VERIFIED — the window is never silently extended.
