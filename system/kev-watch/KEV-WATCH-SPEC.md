# KEV-Watch Intake — Specification

**Component of:** the Universal Zero-Day / KEV Remediation system · **Feeds:** Stage 1 (INTAKE) · **Reference implementation:** `../tools/kev_watch.py`

## Purpose

No remediation pipeline can outrun its intake. KEV-watch polls the CISA Known Exploited Vulnerabilities catalog on a fixed cadence and instantiates one pipeline run per genuinely new entry, so a KEV addition becomes a tracked remediation — with its federal due date attached — instead of a headline someone meant to get to.

## Data source

- **Feed:** the canonical KEV catalog JSON, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (the same data mirrored by `cisagov/kev-data`).
- **Fields consumed per entry:** `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`, `cwes`.
- The catalog is *seed* data. It establishes that a CVE is exploited and when remediation is due; it never establishes the affected/fixed version ranges. Those come only from the vendor advisory at INTAKE (see stage 1).

## Polling cadence

- **Default:** every 6 hours. KEV updates on US Eastern business days; a 6-hour cadence bounds worst-case intake latency without hammering a public feed.
- **Eager mode:** hourly for 72 hours after any entry whose `knownRansomwareCampaignUse` is "Known" or whose `dueDate` is ≤ 7 days out — catalog corrections and companion entries cluster after urgent additions.
- Honor feed caching headers; on fetch failure, retry with backoff and alert once after 3 consecutive failures (a blind watcher is itself a finding).

## Deduplication & state

- State file: JSON map of `"<cveID>@<dateAdded>"` → first-seen timestamp, plus `last_run_utc`.
- An entry is **new** iff its key is absent from state. A re-dated or corrected entry (same CVE, new `dateAdded`) re-fires exactly once — corrections change deadlines.
- State writes are atomic (write-temp-then-rename): a crashed watcher must never emit duplicates on restart.

## Instantiation

For each new entry, emit one CONFIG stub (`<CVE_ID>.config.md`) seeded from the KEV fields, with all vendor-dependent fields left as explicit TODO placeholders: `VENDOR_ADVISORY_URL`, `AFFECTED_VERSIONS`, `FIXED_VERSION`, `TRAP_VERSIONS`, `MGMT_PORTS`. A stub is **not** a runnable CONFIG until a human (or a supervised INTAKE run) fills those fields from the vendor's own advisory. The stub carries that warning in its header.

## Triage rules on intake

| Signal | Action |
|---|---|
| `dueDate` ≤ 7 days | Instantiate + immediate operator alert (once) |
| `knownRansomwareCampaignUse` = Known | Instantiate + immediate operator alert (once) |
| Product matches the operator's inventory watchlist | Instantiate + alert (once) |
| Anything else | Instantiate silently; surfaces in the next REPORT cycle |

Alert-once semantics apply throughout: an unchanged entry never re-alerts.

## Failure modes

- **Feed format drift:** validate the top-level shape (`vulnerabilities` list present) before processing; a malformed feed is an error, never an empty result.
- **Silent zero:** "0 new entries" is only meaningful alongside the catalog's own `count`/`dateReleased`; log both every run so a broken poller cannot masquerade as a quiet week.
- **Duplicate storms:** if state is lost, the watcher would re-emit the whole catalog. Guard: if new entries in one run exceed a configurable threshold (default 25), emit stubs but hold alerts and flag the run for human review.

## Verification

- Run the reference implementation twice against `../examples/kev-feed-sample.json`: first run emits one stub per entry; second run emits none. (Verified against the shipped sample.)
- Kill the watcher mid-run; restart; confirm no duplicate stubs and no duplicate alerts.
- Feed the watcher a truncated JSON file; confirm a hard error (exit 2), not a silent zero.
