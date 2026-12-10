# Argus
**A hundred eyes on everything you own.**

Argus is a modular, defensive security toolkit. Each module is an "eye". Pure Python, zero dependencies for the CLI.

    pip install -e .            # CLI
    pip install -e ".[web]"     # plus web GUI (argus serve)

| Eye | Commands |
|---|---|
| Mail Eye | `argus mail analyze msg.eml [--json]`: spoofing, auth results, route, links, attachments |
| Hash Eye | `argus hash file/check/baseline/verify/identify` |
| Uptime Eye | `argus uptime check example.com`: status, latency, TLS expiry, security-header grade |
| Net Eye | `argus net scan host [--ports top\|1-1024\|22,80,443]`: polite TCP connect scan, banners, risky-service findings (authorized hosts only) |
| Secret Eye | `argus secrets scan .`: finds API keys, tokens, private keys, hardcoded passwords (redacted output; add `# argus:ignore` to skip a line) |
| Alerts | `argus alert add-webhook URL`, `set-email`, `test`; add `--alert` to any scan to notify on suspicious results |
| Scope Guard | `argus target add example.com`; active eyes refuse unauthorized hosts |
| Audit log | `argus audit verify`: hash-chained, tamper-evident record of every action |

Exit codes: 0 ok, 1 suspicious or changes found, 2 refused or error (script-friendly).
Data lives in `~/.argus` (override with `ARGUS_HOME`).

## Responsible use
Only monitor assets you own or have written permission to test. Argus is detection-only: no exploitation, no payloads.

## Roadmap
Web Eye, Log Eye, git-history secret scanning, Cert/Domain eyes, live SPF/DKIM/DMARC re-verification, GUI pages for every eye, alert routing.
