# Remediation Runbook — CVE-2026-152654 (SonicWall SMA 1000)

**Order matters.** Do these five steps in sequence. Patching first destroys
evidence and can leave an attacker's access in place under a "fixed"
version number.

Applies to: SMA 1000 models 6210, 7210, 8200v running 12.4.3-03670
(platform-hotfix) or any older 12.4.x build.
Fix: firmware **12.4.3-04052 (platform-hotfix)** or later, from MySonicWall.

---

## Step 1 — CLOSE: cut the exposure at the upstream firewall

Do this first, before touching the appliance.

- [ ] On the firewall **in front of** the appliance, restrict the
      management console (**TCP 8443**) to your administrators' networks
      only.
- [ ] Block **SSH (TCP 22)** at the upstream firewall, or restrict it to
      specific administrator IP addresses.
- [ ] **Do not rely on the appliance's own SSH or access settings.** The
      vulnerability lets an unauthenticated attacker change the
      appliance's security settings — its own controls cannot be trusted
      to keep itself closed.
- [ ] Confirm from an external/untrusted network that 8443 and 22 are no
      longer reachable.

> SonicWall is explicit: network restrictions reduce exposure but do
> **not** remediate the flaw. This step buys you a safe window for the
> rest of the runbook — it is not the fix.

If you cannot do this step and cannot patch today, CISA's standing
guidance for unmitigable KEV flaws applies: take the product out of
service until you can.

## Step 2 — COPY: preserve evidence and state BEFORE patching

Patching and rebooting can remove the very artifacts that show whether
you were compromised. CISA BOD 26-04 guidance: *"Do not alter or
remediate systems prior to evidence/artifact collection when possible."*

- [ ] Export the full appliance **configuration** and save it off-box.
- [ ] Copy off all available **logs** (management/access logs, system
      logs, authentication logs) to a separate system.
- [ ] Record the current firmware version and build number.
- [ ] Snapshot or record the current state of:
  - [ ] Administrator and user accounts
  - [ ] Authorized SSH keys
  - [ ] Realms, communities, and access policies
  - [ ] Network and management-interface settings
- [ ] Store the export somewhere the appliance cannot reach or alter.
      This export is your **baseline** for Step 5.

## Step 3 — HUNT: forensic triage for prior compromise

Work the checklist in `hunt-checklist.md`. In summary, look for:

- [ ] Management-console requests originating from **outside your
      administrator networks** — the single strongest signal for this CVE.
- [ ] **Unknown or recently changed administrator accounts.**
- [ ] **Added, removed, or changed SSH authorized keys.**
- [ ] Configuration changes you cannot tie to a change ticket —
      especially to management access, SSH, realms, or policies.
- [ ] New or modified **local user accounts**.
- [ ] Log gaps, cleared logs, or timestamps that do not line up.

**If you find signs of compromise:** stop treating this as a patch job.
Preserve the appliance state, engage your incident-response process (for
federal agencies: report per BOD 26-04 and your agency's IR plan), and
plan on a rebuild from known-good media with all credentials and keys
rotated — a patch on top of a compromised configuration is not
remediation.

## Step 4 — PATCH: install 12.4.3-04052

- [ ] Download the **12.4.3-04052 platform hotfix** (or later) from
      **MySonicWall**.
- [ ] In the Appliance Management Console, go to
      **System Configuration → Maintenance → System Software Updates**,
      choose the file, and install.
- [ ] ⚠️ **The appliance restarts and every connected session is cut.**
      Schedule a maintenance window.
- [ ] ⚠️ **Do not perform the update over the VPN itself** — you will be
      disconnected mid-process.
- [ ] Confirm the appliance comes back up cleanly before proceeding.

## Step 5 — VERIFY: prove the box is clean, not just current

A version number is not verification. Compare the live appliance against
the baseline you exported in Step 2.

- [ ] Open **Monitoring → System Status** and confirm the firmware reads
      **12.4.3-04052 or later**. (12.4.3-03670 or lower = still
      vulnerable, whatever the update history says.)
- [ ] Re-check **every administrator and user account** against the
      baseline. Investigate every addition, deletion, and change.
- [ ] Re-check **all SSH authorized keys** against the baseline. Any key
      you cannot attribute to a named administrator is removed and
      treated as an incident.
- [ ] Diff the **full configuration** against the pre-patch export.
      Investigate **every delta** — including deltas the patch itself
      should not have made.
- [ ] Confirm the Step 1 firewall restrictions are still in place, then
      decide deliberately which of them stay as permanent hardening
      (management interfaces should not be internet-facing as a steady
      state).
- [ ] If anything in the hunt or the diff is unexplained, escalate to
      incident response before returning the appliance to full trust.
- [ ] Document: who patched, when, the before/after versions, the hunt
      outcome, and every delta found and resolved. Federal agencies:
      retain this record for BOD 26-04 compliance reporting.

---

## Quick reference

| Item | Value |
|---|---|
| CVE | CVE-2026-152654 (CVSS 9.8, CWE-288) |
| Vendor advisory | SNWLID-2026-0024 (Dec 17, 2026) |
| Affected | SMA 1000 6210 / 7210 / 8200v, 12.4.3-03670 and older 12.4.x |
| Trap version | 12.4.3-03670 (October hotfix — looks patched, is not) |
| Fixed version | 12.4.3-04052 (platform-hotfix) or later |
| CISA KEV | Added Dec 28, 2026; federal due date Dec 31, 2026 |
| Extra requirement | Forensic triage under BOD 26-04 |
| Exposure ports | TCP 8443 (management), TCP 22 (SSH) |
