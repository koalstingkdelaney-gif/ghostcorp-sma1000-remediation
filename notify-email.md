# Notification email — DRAFT ONLY (not sent)

Two versions: same body, separate addressees. Send from GhostCorp's
business identity, one email per addressee.

---

## Version A — SonicWall PSIRT

**To:** SonicWall PSIRT (product security incident response team)
**From:** GhostCorp
**Subject:** Free public remediation kit for CVE-2026-152654 (SMA 1000) — runbook, hunt checklist, post-patch verification

## Version B — CISA

**To:** CISA (vulnerability / KEV coordination)
**From:** GhostCorp
**Subject:** Free public remediation kit for CVE-2026-152654 (SMA 1000) — runbook, hunt checklist, post-patch verification

## Body (both versions)

Hello,

GhostCorp has published a free, public remediation kit for
CVE-2026-152654, the SMA 1000 management-console authentication bypass
covered by SonicWall advisory SNWLID-2026-0024 and listed in CISA's KEV
catalog with a December 31, 2026 federal remediation deadline.

The kit: https://github.com/koalstingkdelaney-gif/ghostcorp-sma1000-remediation

SonicWall's firmware fix (12.4.3-04052) closes the vulnerability, and the
kit does not attempt to replace it. What the kit adds is the ordered
process around the patch, which the patch itself does not cover:

1. Restricting the management interface and SSH at the upstream firewall
   first;
2. Exporting configuration and logs off-box before patching, so evidence
   of prior compromise is preserved;
3. A forensic-triage checklist (aligned with the BOD 26-04 triage
   requirement) covering external management requests, unknown admin
   accounts, SSH key changes, and configuration drift — including a
   warning that the October hotfix 12.4.3-03670 appears patched but
   remains vulnerable;
4. The patch step itself, per the vendor advisory;
5. Post-patch verification: a full diff of accounts, keys, and
   configuration against the pre-patch export, so "patched" also means
   "verified clean."

The kit is defensive only, free to use and redistribute, and is offered
as a public resource for any SMA 1000 administrator working this issue,
including federal IT teams under the KEV deadline. We make no claims for
it beyond what is in the repository, and we welcome corrections from
your team if any detail diverges from the advisory.

Regards,
GhostCorp
ghostcorpnet.com
