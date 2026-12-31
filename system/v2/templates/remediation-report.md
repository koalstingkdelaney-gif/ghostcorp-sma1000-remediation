# Remediation Report — {{CVE_ID}}

**Run closed:** {{TIMESTAMP}} · **Ledger:** {{REMEDIATION_LEDGER}} · **Deadline (KEV due date):** {{DUE_DATE}}

## Exposure (from FIND)

- Assets in scope (inventory total): {{N}}
- EXPOSED: {{N}} — of which **trap version**: {{N}} ({{ASSET LIST}})
- UNVERIFIED (version could not be determined): {{N}} ({{ASSET LIST}})

## Hunt outcomes

- CLEAN: {{N}} · SUSPECT: {{N}} · COMPROMISED: {{N}}
- COMPROMISED handoffs to incident response: {{ASSET + IR REFERENCE LIST}}

## Remediation

- Patched to {{FIXED_VERSION}} and VERIFY **PASS**: {{N}} ({{ASSET LIST}})

## Remainder — read this first next run

| Asset | Status | Blocker | Next action |
|---|---|---|---|
| | FAIL / NOT VERIFIED | | |

## Evidence index

| Asset | Stage | Manifest bundle SHA-256 |
|---|---|---|
| | COPY (pre-patch) | |
| | VERIFY (post-patch) | |

## Reconciliation

Report counts were reconciled against the ledger on {{TIMESTAMP}}: **MATCH / MISMATCH** (a mismatch fails the run).
