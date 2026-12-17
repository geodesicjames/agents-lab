# SSH incident runbook (sample)
- Repeated failed logins from one external IP: severity HIGH, block at firewall, no further action if no success.
- Failed logins followed by a SUCCESS from the same IP: treat as compromise. Isolate host, rotate credentials, block the source IP at firewall.
- Any download-and-execute (curl|wget piped or fetched script) after login: escalate to severity HIGH.
