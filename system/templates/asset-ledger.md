# Asset Ledger — {{CVE_ID}}

Append-only. One row per asset per stage. Never edit a row after writing it;
corrections are new rows referencing the row they supersede.

**Inventory source:** {{ASSET_INVENTORY_SOURCE}} · **Inventory freshness:** {{INVENTORY_TIMESTAMP}} · **Ledger opened:** {{TIMESTAMP}}

| # | Timestamp (UTC) | Asset | Stage | Input evidence | Output / finding | Verdict / status |
|---|-----------------|-------|-------|----------------|------------------|------------------|
| 1 | | | INTAKE | KEV entry + vendor advisory | CONFIG completed (provenance per field) | — |
| 2 | | | FIND | inventory query | running version: | EXPOSED / EXPOSED (trap version) / UNVERIFIED / not affected |
| 3 | | | CLOSE | firewall rule change # | non-admin reachability test: fail (expected) | PASS / FAIL |
| 4 | | | COPY | config + log export | evidence manifest bundle SHA-256: | PASS / FAIL |
| 5 | | | HUNT | hunt checklist ref | indicators found: | CLEAN / SUSPECT / COMPROMISED |
| 6 | | | PATCH | signed fix file + hash | installed build: | done / deferred (window) |
| 7 | | | VERIFY | config_diff report ref | version on asset: ; unexplained deltas: | PASS / FAIL / NOT VERIFIED |
| 8 | | | REPORT | this ledger | summary delivered | closed |

## Rules

- An asset may not enter a stage until the previous stage's row shows its exit criteria met.
- A COMPROMISED verdict ends the asset's rows here; further entries live in the incident-response record, cross-referenced by row number.
- Every hash, rule number, and report reference is copied from the tool output — never typed from memory.
