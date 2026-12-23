---
name: phishing-triage
description: Use when someone reports a suspicious email (an .eml file) and asks whether it is phishing. Runs a script that extracts sender, authentication, link and attachment facts, then gives a verdict with evidence.
---

# Phishing triage

1. Run the extractor on the reported message. It is in the `scripts/` folder next to this file; pass the
   organization's own domain if you know it (default: example.com):

   `python3 <this skill's folder>/scripts/inspect_email.py <message.eml> --org example.com`

   It prints JSON: headers, SPF/DKIM/DMARC results, every link (shown text vs real target), attachments with
   SHA-256, and a `signals` block of facts.
2. Judge from the JSON, not from the email's wording alone. Strong signals: authentication failures together with a
   look-alike or cousin sender domain, a Reply-To elsewhere, links whose shown URL differs from the target or that
   point to a bare IP, risky attachments (.html, .iso, macro documents). Urgency or a request for credentials adds
   weight but is not evidence on its own.
3. Answer in this format:

   **Verdict:** PHISHING, SUSPICIOUS or LIKELY BENIGN, with one sentence why.
   **Evidence:** 3-6 bullets, each naming the exact value from the JSON (domain, header result, URL, file hash).
   **What the recipient should do:** 2-3 bullets (don't click, report, reset the password if they did).
   **For the security team:** indicators to look up (domains, IPs, hashes). Don't recommend blocking: a separate
   approval step decides that.

Never open links or attachments, and don't fetch anything from the message: the script reads the file only.
