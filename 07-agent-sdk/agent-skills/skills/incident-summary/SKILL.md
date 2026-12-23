---
name: incident-summary
description: Use when asked for a short incident summary for stakeholders (managers, other teams) about given IP addresses in a log file. Runs a script that pulls the exact log lines for those IPs in time order, then writes a plain-language summary.
---

# Incident summary

1. Get the timeline. The script is in the `scripts/` folder next to this file:

   `python3 <this skill's folder>/scripts/timeline.py <log file> <ip> [more ips]`

   It prints JSON: per IP the line count, hosts, first and last time, and lines per process; then every matching line
   in time order with its line number.
2. Write the summary for a non-specialist reader, under 250 words:

   **Headline:** one sentence: what happened, where, whether it succeeded.
   **Timeline:** 3-6 bullets, UTC times, each quoting the key log line exactly (in backticks) from the script output.
   **Impact:** what the logs show was reached or changed, and what they do not show (say "the logs don't show ...").
   **Status and next steps:** 2-3 bullets, for owners of the affected hosts. No blocking recommendations: a
   separate approval step decides those.

Use only lines the script returned. If an IP has 0 lines, say so plainly instead of guessing.
