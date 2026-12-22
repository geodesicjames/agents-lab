---
name: incident-brief
description: Use when writing a security incident brief or report for the security team from research notes. Gives the brief's structure and the rules for evidence, ATT&CK IDs and prevention.
---

# Incident brief

Write the brief as Markdown, in this order:

1. **Summary**: 3-5 bullets, most serious first. Each says what happened, where (host), from where (IP) and whether it succeeded.
2. **Findings**: one subsection per incident, most serious first. Quote the log lines exactly, in code blocks. Name hosts, accounts and IPs. Say what the logs do *not* show (e.g. whether a fetched script ran).
3. **ATT&CK techniques**: a table of ID, name, the evidence it rests on, and the source link. Only techniques the notes mapped.
4. **Prevention**: ATT&CK mitigations (ID, name, how it applies here), grouped by technique.
5. **Open questions**: what the logs can't answer and who could.

Rules:
- Use only facts, log lines, IDs and links that appear in the notes. If you notice something the notes didn't cover, put it under Open questions; don't analyse it yourself.
- Threat intel is context, not evidence: the logs carry the finding.
- Routine activity (internal CI, expected deploy logins) goes in one line under Summary, not under Findings.
- Don't recommend blocking or other incident-response actions; a separate approval step decides those.
