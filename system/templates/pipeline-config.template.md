# Pipeline CONFIG — template

Copy this file per CVE, fill every field, and ledger the completed CONFIG at INTAKE.
Credentials are never written here — vault references only.

```
CVE_ID                 = {{CVE_ID}}
VENDOR_ADVISORY_URL    = {{VENDOR_ADVISORY_URL}}     # vendor's own advisory — the only version table that counts
AFFECTED_PRODUCT       = {{AFFECTED_PRODUCT}}       # product + models/SKUs in scope
AFFECTED_VERSIONS      = {{AFFECTED_VERSIONS}}       # exact affected range, copied from the vendor advisory
FIXED_VERSION          = {{FIXED_VERSION}}           # vendor's signed fix version — nothing else counts
TRAP_VERSIONS          = {{TRAP_VERSIONS}}           # builds that look patched but are not (write NONE only if the advisory confirms none)
MGMT_PORTS             = {{MGMT_PORTS}}              # e.g. 8443/tcp, 22/tcp
ASSET_INVENTORY_SOURCE = {{ASSET_INVENTORY_SOURCE}}  # CMDB / cloud inventory / scanner export / spreadsheet
INVENTORY_CREDENTIAL   = vault://asset-inventory
EVIDENCE_DESTINATION   = vault://evidence-store
PATCH_SOURCE_CREDENTIAL= vault://vendor-portal
MAINTENANCE_WINDOW     = {{MAINTENANCE_WINDOW}}      # with timezone
ESCALATION_CONTACT     = {{ESCALATION_CONTACT}}      # label only — never a raw number/address
REMEDIATION_LEDGER     = {{REMEDIATION_LEDGER}}      # append-only ledger location

# Per-CVE VERIFY explain patterns (regexes for config_diff.py --explain):
# deltas the patch itself legitimately causes, e.g. the firmware version string.
EXPLAIN_PATTERNS       = {{EXPLAIN_PATTERNS}}
```
