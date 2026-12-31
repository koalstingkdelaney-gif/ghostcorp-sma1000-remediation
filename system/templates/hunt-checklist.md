# Hunt Checklist — {{CVE_ID}} / {{ASSET}}

Forensic triage for one exposed asset, worked against the **pre-patch export**
(COPY stage) and, where noted, the live asset. Check every item; "not checked"
is a SUSPECT verdict, not a shortcut.

**Asset:** {{ASSET}} · **Product/version:** {{PRODUCT}} / {{VERSION}} · **Exposure window:** {{WINDOW}} · **Analyst:** {{ANALYST}} · **Date (UTC):** {{DATE}}

## 1. Management-plane access

- [ ] Management requests from non-admin networks during the exposure window — list source IPs/times:
- [ ] Successful admin logins from unusual sources, hours, or geographies:
- [ ] Failed-login bursts followed by a success:

## 2. Accounts & privilege

- [ ] Every admin account in the export is known and owned — unknown accounts:
- [ ] No role/privilege changes vs. last known-good baseline — changes:
- [ ] No dormant accounts reactivated during the window:

## 3. Keys, tokens, certificates

- [ ] Every SSH authorized key is accounted for (fingerprint + owner) — unknown keys:
- [ ] Every API token is accounted for — unknown tokens:
- [ ] No new certificates, trust anchors, or identity providers added:

## 4. Configuration integrity

- [ ] Diff vs. last known-good baseline reviewed — deltas:
- [ ] Security settings themselves unchanged (SSH toggles, admin network lists, logging destinations, session timeouts) — changes:
- [ ] Logging was not disabled, redirected, or truncated during the window:

## 5. Persistence & egress (live asset, before PATCH reboots it away)

- [ ] No unexpected scheduled tasks, services, or startup entries:
- [ ] No unexpected outbound connections or DNS lookups:
- [ ] No log gaps or clock anomalies around the window:

## Verdict (exactly one)

- [ ] **CLEAN** — no indicators found; all items checked.
- [ ] **SUSPECT** — anomalies not yet explained (list): → asset may not be patched until resolved.
- [ ] **COMPROMISED** — positive indicator(s): → asset exits the pipeline to incident response; evidence pack handed over; one immediate alert sent.

**Evidence pack manifest bundle SHA-256:** {{BUNDLE_HASH}}
