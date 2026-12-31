# Stage 2 — FIND: build the exact exposure list

> **v2 note:** This stage is executed by `orchestrator.py` (see [../WORKFLOW.md](../WORKFLOW.md)). The procedure below remains the control description; the orchestrator mechanizes it, ledgers every step (JSONL), and enforces the exit criteria and gates described here.


**Parent workflow:** [../WORKFLOW.md](../WORKFLOW.md) · **Automation level:** unattended

## Purpose

Name every asset in the fleet that runs `AFFECTED_PRODUCT` at an affected version. The output is a list of named assets — not an estimate, not a subnet.

## Inputs

- CONFIG from INTAKE.
- `ASSET_INVENTORY_SOURCE` (CMDB, cloud inventory, scanner export, spreadsheet) read via `vault://asset-inventory`.
- [../../templates/asset-ledger.md](../../templates/asset-ledger.md) — one row per candidate asset.

## Procedure

1. Read the inventory end-to-end; record its own freshness timestamp in the ledger. A stale inventory is a finding, not a source.
2. Match each asset's product and running version against `AFFECTED_VERSIONS` using exact version comparison from the vendor's table (beware marketing version vs. build number mismatches — use the form the advisory uses).
3. Flag every asset on a `TRAP_VERSIONS` build explicitly as **EXPOSED (trap version)**.
4. Assets whose version cannot be determined go on the list as **UNVERIFIED** — never silently dropped.

## Exit criteria

- The exposure list is complete against the inventory as of its freshness timestamp.
- Every affected asset is named; every unverifiable asset is named as UNVERIFIED.

## Failure modes

- **Inventory gaps:** assets missing from the CMDB are missing from the list. Cross-check against a second source (scanner export, DHCP/DNS census) when one exists, and ledger the delta.
- **Version-form mismatch:** "12.4.3 with hotfix" vs. a full build string. When in doubt, the asset is UNVERIFIED, not safe.
