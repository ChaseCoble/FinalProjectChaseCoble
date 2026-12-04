---
name: threat-intel-triage
description: Use when the user asks to triage, prioritize, or review their exposed vulnerabilities from the Threat Intel Aggregator (e.g. "what should I fix first", "triage my exposures", "what's my risk right now"). Requires the threat-intel-aggregator MCP server to be connected.
---

# Threat Intel Exposure Triage

Produce a prioritized, ordered list of the user's exposed CVEs -- which ones to fix first and why. Never fetch or guess at vulnerability data yourself; every fact in the output must come from an MCP tool call made during this skill's execution.

## Steps

1. Call `check_asset_exposure` to get the full list of CVEs matching the user's registered assets. If it returns no exposures, say so plainly and stop -- there is nothing to triage.
2. Call `list_watchlist` to see which of those CVEs the user is already tracking. An exposure with no corresponding watchlist entry is a bigger gap than one already being watched -- the user has at least some awareness of the watched ones already.
3. For each exposed CVE, call `get_cve_detail` to get its cached CVSS score and KEV due date. Do not call `search_cves` for this -- it returns summaries, not the per-CVE detail needed for prioritization.
4. Sort the exposures using this priority order, highest first:
   1. KEV due date -- already past due, then soonest upcoming. This is CISA's own remediation deadline for actively-exploited vulnerabilities, so it outranks severity score.
   2. Not currently on the watchlist. An exposure nobody is tracking is a bigger blind spot than one already being watched, independent of severity.
   3. CVSS score, descending -- the tiebreaker once due date and watchlist status are equal, and the primary signal only when a CVE has no cached due date or score (say so rather than guessing at a tie).
5. Return the ordered list. For each entry include: CVE ID, the vendor/product it's exposed through, due date, CVSS score (or "not yet scored" if null), whether it's on the watchlist, and a one-line reason it landed where it did in the order.
6. If the user asks to add any of these to their watchlist, use `add_to_watchlist` -- do not add anything without being asked.

## What this skill does not do

- It does not fetch live NVD data itself -- `get_cve_detail` only ever returns what's already cached, by design (the MCP tools never trigger a live NVD fetch). A missing CVSS score means nothing has fetched it yet, not that the CVE is low severity -- say that plainly rather than treating it as a low-priority signal.
- It does not modify anything unless explicitly asked (see step 6).
