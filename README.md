# Argus
**A hundred eyes on everything you own.**

Argus is a modular, defensive security toolkit. Each module is an "eye". Pure Python, zero dependencies for the CLI.

    pip install -e .            # CLI
    pip install -e ".[web]"     # plus web GUI (argus serve)
    pip install -e ".[all]"     # everything: DNS, DKIM, vault, zxcvbn passwords

| Eye | Commands |
|---|---|
| Mail Eye | `argus mail analyze msg.eml [--json] [--live]` (`--live` re-evaluates SPF, verifies DKIM, checks DMARC alignment; needs `[dkim]`): spoofing, auth results, route, links, attachments |
| Hash Eye | `argus hash file/check/baseline/verify/identify` |
| Uptime Eye | `argus uptime check example.com`: status, latency, TLS expiry, security-header grade |
| Net Eye | `argus net scan host [--ports top\|1-1024\|22,80,443]`: polite TCP connect scan, banners, risky-service findings (authorized hosts only) |
| Web Eye | `argus web scan https://site`: cookies, CORS, mixed content, third-party scripts, exposed `.env`/`.git` (authorized hosts only) |
| Cert Eye | `argus cert check host`, `argus cert inventory`: expiry, issuer, self-signed |
| Log Eye | `argus logs analyze auth.log`: SSH brute force, password spraying, web scanning |
| Config Eye | `argus config audit sshd_config` (or nginx.conf): hardening checks |
| JWT Eye | `argus jwt inspect TOKEN`: alg none, missing expiry, key-injection headers (never verifies or cracks) |
| Password Eye | `argus password check [--breach]` (hidden prompt), `argus password generate` |
| Scheduler | `argus monitor add uptime https://site --every 5m --alert`, `monitor run [--once]`, `monitor install` (Windows Task Scheduler / cron): alerts on failure and recovery only |
| Domain Eye | `argus domain posture example.com` (SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC; needs `[dns]`), `argus domain typosquat example.com` |
| SSH Key Eye | `argus sshkeys audit ~/.ssh/authorized_keys`: weak RSA, obsolete DSA, duplicates |
| Vault | `argus vault add/get/list/remove`: AES-256-GCM, scrypt key (needs `[vault]`) |
| Secret Eye | `argus secrets scan . [--history]` (history = every git commit): finds API keys, tokens, private keys, hardcoded passwords (redacted output; add `# argus:ignore` to skip a line) |
| Alerts | `argus alert add-webhook URL`, `set-email`, `test`; add `--alert` to any scan to notify on suspicious results |
| Scope Guard | `argus target add example.com`; active eyes refuse unauthorized hosts |
| Audit log | `argus audit verify`: hash-chained, tamper-evident record of every action |

Exit codes: 0 ok, 1 suspicious or changes found, 2 refused or error (script-friendly).
Data lives in `~/.argus` (override with `ARGUS_HOME`).

## Responsible use
Only monitor assets you own or have written permission to test. Argus is detection-only: no exploitation, no payloads.

## Roadmap
subdomain and Certificate Transparency discovery, a Windows service wrapper, Cert/Domain eyes, live SPF/DKIM/DMARC re-verification, GUI pages for every eye, alert routing.

## Development

    pip install -e ".[web]" pytest httpx
    pytest

CI runs the tests on Python 3.10-3.12 for every push.
