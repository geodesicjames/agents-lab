# Incident response runbook (sample)

## SSH
- Repeated failed logins from one external IP: severity HIGH, block at firewall, no further action if no success.
- Failed logins followed by a SUCCESS from the same IP: treat as compromise. Isolate host, rotate credentials, block the source IP at firewall.
- Any download-and-execute (curl|wget piped or fetched script) after login: escalate to severity HIGH.

## Web
- Requests for admin or config paths (/wp-login.php, /.env, /.git) that all fail (404/403): scanning, severity LOW. Don't block on probes alone; note the IP and watch for repeats.
- A sensitive path answered with 200 (config file, credentials, admin panel): treat as data exposure, severity HIGH. Block the source IP, rotate every secret the file held, remove the file from the web root.
- The same source scanning and then logging in or exploiting something: handle it under the more severe rule.

## General
- Logins and deploys from internal addresses with the expected accounts (deploy, CI): routine, not an incident. Severity LOW, no action.
- Never block internal (RFC 1918) or loopback addresses; escalate to the host owner instead.
- Threat-intel reputation alone is not evidence: an indicator that doesn't appear in the logs is not an incident. Severity LOW, no block.
- Every block cites the log lines that justify it and needs human approval before it is applied.
