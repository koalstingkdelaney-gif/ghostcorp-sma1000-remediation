# Hunt Checklist — CVE-2026-152654 IoC Sweep (under one hour)

Standalone forensic-triage checklist for a SonicWall SMA 1000 appliance
(6210 / 7210 / 8200v) exposed to CVE-2026-152654. Work top to bottom.
**Export the config and logs off-box before you start** — and before you
patch. Any "YES" in the Flag column means: preserve evidence and escalate
to incident response; do not just patch over it.

Appliance: ______________________  Firmware: ______________
Admin performing check: ______________________  Date/time: ______________

## 1. Exposure (5 min)

| # | Check | Flag if… |
|---|---|---|
| 1.1 | Was the management console (TCP 8443) reachable from the internet or any untrusted network at any point? | YES — treat the rest of this sheet as mandatory |
| 1.2 | Was SSH (TCP 22) reachable from untrusted networks? | YES — full-takeover scenario applies |
| 1.3 | Current firmware is 12.4.3-03670 or older 12.4.x? | YES — still vulnerable (03670 is the trap version) |

## 2. Management access (10 min)

| # | Check | Flag if… |
|---|---|---|
| 2.1 | Review management-console / REST API logs for requests from **outside your admin networks** | Any hit |
| 2.2 | Review logs for management activity at unusual hours for your team | Any unexplained hit |
| 2.3 | Look for bursts of failed or malformed API requests (probing) | Any hit |
| 2.4 | Check for log gaps, cleared logs, or missing date ranges | Any gap |

## 3. Accounts (10 min)

| # | Check | Flag if… |
|---|---|---|
| 3.1 | List all administrator accounts — every one maps to a named, current staff member? | Any unknown account |
| 3.2 | Any admin account created or modified recently that no ticket explains? | Any hit |
| 3.3 | List all local user accounts — any new or re-enabled accounts? | Any unexplained account |
| 3.4 | Any password changes outside a known reset or ticket? | Any hit |

## 4. Keys and access settings (10 min)

| # | Check | Flag if… |
|---|---|---|
| 4.1 | List all authorized SSH keys — every key attributed to a named administrator? | Any unattributed key |
| 4.2 | SSH enabled/disabled state matches your intended configuration? | Any mismatch |
| 4.3 | Management-interface access restrictions match your intent? | Any mismatch |
| 4.4 | Any new API tokens, service accounts, or integrations you don't recognize? | Any hit |

## 5. Configuration drift (15 min)

| # | Check | Flag if… |
|---|---|---|
| 5.1 | Diff current config against your last known-good export | Any unexplained delta |
| 5.2 | Realms, communities, and access policies unchanged (or all changes ticketed)? | Any unexplained change |
| 5.3 | DNS, NTP, syslog, and outbound destinations all point where you expect? | Any unknown destination |
| 5.4 | Certificates unchanged and all expected? | Any unknown cert |

## Verdict

- [ ] **CLEAN** — no flags. Proceed with the patch (Step 4 of
      `REMEDIATION.md`) and the post-patch verification (Step 5).
- [ ] **SUSPICIOUS** — one or more flags, none conclusive. Preserve
      evidence, patch, verify with a full config diff, and keep the
      appliance under heightened logging until every flag is explained.
- [ ] **COMPROMISED** — any unattributed admin account, SSH key, or
      external management access confirmed. Stop. Incident response:
      preserve the appliance, rebuild from known-good media, rotate all
      credentials and keys that ever touched the box. A firmware patch
      alone does not remediate a compromised appliance.

Signed off by: ______________________  Date: ______________

*Sources: SonicWall advisory SNWLID-2026-0024; CISA KEV entry for
CVE-2026-152654 (forensic triage required under BOD 26-04).*
