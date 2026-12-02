<!--
  Copyright 2026 Exabeam, Inc.
  SPDX-License-Identifier: Apache-2.0
-->

# Worked example — a 515-address advisory swept against a production tenant in 30-day chunks

This is a real run of `intel-sweep` against a live **production** tenant on 2026-11-21 to 2026-11-23, on
CISA **AA26-281A — Chinese Government-linked Cyber Threat Actors Combine Automated and Hands-on Hacking
Tools to Steal Sensitive Data** (published 2026-10-08). It is kept here for three reasons the SafePay
example could not show: the indicator set is large (515 IPv4, 218 domains, 32 MD5, 32 SHA-256, 26 tool
names), the tenant has real volume, and the run produced the **30-day chunk rule**, the **tool-match**
reading and the **stale, shared** reading now in the skill. Entity names, hostnames and the tenant's own
address ranges are masked. Nothing was written to the tenant: 337 read calls, 0 writes.

## 0 — Intake

The advisory page was fetched and read as data. Indicators came from its Appendix A tables: Table 10
domains with first/last-seen, Table 11 IP addresses with first/last-seen, Table 14 "leveraged binaries
and scripts" (hashes and names, undated), Table 15 "potentially dropped files". Fifteen ATT&CK ids as
printed (two parents, thirteen sub-techniques) resolve to eleven parents. Eight CVEs were listed as
out of scope for the sweep: exposure is the scanner's question.

Two things in the source needed a rule. **80 of 218 domains carried a starred last-seen** that the
appendix defines as the WHOIS registry expiration date (2026–2027): a registration claim, not an
observation, so it does not extend the window. **Every IP's last-seen was on or before 2025-06-20**,
most in 2021 to 2024, so only the final five months of the 22-month span this run searched overlap any IP's
validity. Both facts went into the scope line before a search ran.

**Flagged in the source:** nothing read as an instruction to the agent.

## 1 — The window, and what it cost to get wrong

**The window was the run's biggest mistake, and the reason this example exists.** The skill's rule at
the time was "indicator validity intersected with retention". With indicators dated back to 2021 that
meant every day the tenant kept: **2025-02-01 → 2026-11-22, 22 months, 22 chunks × 15 field groups, 330
production BigQuery scans over three hours**, run without the figure ever being said to the analyst.
When it was — *22 months?!* — the rule was withdrawn on the spot and replaced by the one now at the top
of step 3: **a 30-day window by default, 90 when the notice gives a dated reason, anything earlier only
as an analyst-approved window of 30 to 90 days at a stated period, and a flat refusal to search all
retained data or to derive a window from retention or validity.** The behavioural check, begun over the
same 22 months, was stopped by the analyst after its first 90-day window. Nothing below should be read
as a method; the 30-day chunks were the right size for a call, and the wrong number of them.

The first search attempt had already shown the other half of the problem. It followed the rule of the
time — *whole window in one call, slice on timeout* — and sent eight whole-window searches in parallel.
**All eight timed out and the hosted connector then refused every call with `403 mcp_request_blocked`**,
including a one-row probe, until the analyst reconnected it. A 90-day call answered sometimes; 30-day
calls answered every time.

Three more budget rules came out of the same hour:

- **One value-list field per filter.** `hash_sha256:(…32…) OR hash_md5:(…32…)` timed out on a 30-day
  chunk where each list alone answered in seconds.
- **Do not merge lists to save calls.** Two 130-address IP lists joined into one 258-address clause
  timed out; the originals answered.
- **Two calls in flight, not four.** Four at once produced two timeouts; a pair answered every time, 330
  chunk × group calls in a row with two chunk timeouts, both fine on retry alone.

Fifteen field groups per chunk: `web_domain` (two lists), `dns_query` (two), `hash_sha256`,
`hash_md5`, `file_name == "x" OR process_name == "x"` (26 names), and the 515 addresses split four ways
against `dest_ip` and again against `src_ip`. Every call was appended to a ledger as it returned; every
response with rows was written to a file. That discipline paid for itself: after the last chunk the
connector blocked again, and the report was built from the files.

## 2 — What matched, in shape only

The tenant's own rows are not reproduced here. They describe dated, unresolved activity on a production
environment, and the lessons do not need them; the SafePay example carries an end-to-end run with its
rows. What this run adds is three readings the skill did not have, each stated as the shape that forced it.

**Domains: nothing, and the zero is real.** Both `web_domain` and `dns_query` carry values on this
tenant, so a zero on both over the searched span is a negative with scope, not an absence of visibility.

**IP addresses: a handful of matches, every one stale.** Each matched address appeared on the tenant a
year or more *after* the advisory's own last sighting of it, and the regional registry put every one in
commercial hosting that consumer VPN services exit through or in national carrier space. All were inbound,
and every row was denied, undetermined or refused by the application. The shared-infrastructure rule the
SafePay run produced covered addresses whose own rows name a CDN or code host; it did not cover an address
that is simply *old* and *reassigned*. The skill now reads both the same way: **stale, shared — not
attributable**, outside the bands, no "hit".

**Hashes and names: tools from the actor's kit on staff endpoints.** One advisory SHA-256 matched exactly
on an endpoint file-write, and two more of the advisory's tool names appeared by name with other hashes.
An exact hash match on an advisory hash is what band 3 is written for. But every one of these is the public
release of an open-source tool the advisory lists *because the actor uses it*, and so does every web
application tester and penetration tester. The match proves the tool was on that endpoint on that day; it
says nothing about who ran it or why. The skill now carries a heading for this — *tools from the actor's
kit on staff endpoints* — reported with user, host, `activity_type` and dates, outside the bands, and
handed to `soc-investigate` with the first question already written: *does this user have a reason to
run it?*

**One parser finding.** On an NGINX access-log row the client address sat in `dest_ip`, and only the raw
log showed the direction. The taxonomy now says to search NGINX against both fields.

## 3 — Verdicts

The map in `result-normalization.md` classed the firewall denies BLOCKED and the Meraki `1` rows
UNDETERMINED, as it should: the raw `pattern: 1 all` was pulled on two rows and still does not state a
disposition. The HTTP 400 is the application refusing, not a control. None of that decided anything,
because of the dates above.

## 4 — Behaviour, not indicators

The behavioural check ran as alerts by parent technique and was stopped by the analyst after the first
90-day window, which is all the published report uses. Its result is summarised there and is not
repeated here; the pattern it showed is the one the SafePay run also
showed — the broad techniques (Command and Scripting Interpreter, External Remote Services, Drive-by)
return at least 100 alerts per window from generic profiling rules and are not evidence of this actor,
and the narrow ones are where a human looks.

## Report, as handed back

**Impacted?** No evidence that this actor's activity reached the environment. No match is attributable
to the actor. The few addresses that matched did so a year or more after the advisory last saw them, all
in shared or carrier space, all inbound and denied, undetermined or refused. The domains never appeared.
Open-source tools the advisory lists in the actor's kit were found on staff endpoints, one by exact hash:
present, owner's reason unknown, handed to investigation. **Confidence: Medium** — most IP indicators
stopped being observed before the span this run searched, which was itself far wider than the skill now
allows.

**Positioned to detect?** Deferred to the `detection-coverage` run of 2026-11-19 on the same advisory,
linked rather than repeated.

**Terminal action:** none offered. No band-3 entity existed. Separately, and on the analyst's
instruction, the threat-briefing of 2026-11-19 was sent to two roster members from the same tenant:
the first measured send (`recipients: []` returns the roster without sending; a partial name is rejected;
success returns a `messageId`).

## What this run changed

Step 3, rewritten: a 30-day window, 90 with a dated reason, analyst-approved 30-to-90-day windows
beyond that, and a refusal to search all retained data or to reason from retention at all. The query
budget: 30-day calls, one value-list field per filter, two calls in flight, ledger and hit files written
as they arrive because the connector can block after a long run. Step 5: the tool-match and stale-shared readings. The taxonomy: NGINX client
in `dest_ip`. The normalization reference: the raw Meraki row. `threat-briefing` and the tool map: the
measured send path.
