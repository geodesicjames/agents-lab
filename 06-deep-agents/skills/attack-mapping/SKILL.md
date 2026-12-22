---
name: attack-mapping
description: Use when mapping observed attacker activity from logs to MITRE ATT&CK techniques and mitigations. Gives the search, mapping and citation rules that keep the mapping grounded.
---

# ATT&CK mapping

Search:
- Write search_mitre_attack queries as attacker behaviour in ATT&CK terms, not raw log lines, and without protocol names (SSH, HTTP): "adversary logs in with a legitimate account using obtained credentials", not "valid accounts over SSH".
- Search once per distinct behaviour. To check a technique you have in mind, search its ID ("T1078") or exact name.
- For each technique you map, call mitigations_for with its ID.

Mapping:
- Map what the log shows happening, not what it would have achieved. A failed login or a 404 is the attempt itself (password guessing, scanning); map credential access or valid-account use only if the log shows success.
- A compromised account using sudo to run commands as root is T1548.003 (Sudo and Sudo Caching), even without sudoers tampering.
- Map only attacker activity. Legitimate actions (expected logins, routine deploys) are not techniques.
- Downloading a script with curl or wget is T1105 (Ingress Tool Transfer). Don't map its execution unless the log shows it ran.

Citing:
- Write a technique ID only if search_mitre_attack returned it, and a mitigation ID only if mitigations_for returned it, each with its source link. Describe anything else in words, without an ID.
