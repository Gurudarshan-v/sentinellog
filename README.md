# SentinelLog — Defensive Security Log Analyzer

A standalone, zero-dependency, local-only web dashboard for defensive security monitoring and log triage. It runs strictly on `127.0.0.1` using Python's standard library.

## Capabilities

- **Multi-format log parsing** (with auto-detection):
  - Nginx / Apache Common & Combined access logs
  - Linux `auth.log` / `sshd` / `sudo` syslog entries
  - Structured JSON Lines (JSONL) application logs
- **Configurable defensive detection rules**:
  - `DEF-AUTH-001` — Repeated Failed Logins (Possible Brute-Force)
  - `DEF-AUTH-002` — Success After Repeated Failures
  - `DEF-AUTH-003` — Privilege Escalation / Sudo Failure
  - `DEF-WEB-001` — Request Rate Burst
  - `DEF-WEB-002` — Sensitive Path Probing
  - `DEF-WEB-003` — Path Traversal / Injection Signature
  - `DEF-WEB-004` — High 4xx/5xx Error Ratio
  - `DEF-WEB-005` — Automated / Non-Browser User-Agent Activity
  - `DEF-APP-001` — Application Error / Critical Spike
- **Interactive offline dashboard**:
  - KPI summary cards, SVG event/anomaly timeline, severity & category filters, search
  - Expandable alert cards showing matching raw log lines and recommended defensive remediations
  - Source IP risk summary table and parsed event explorer
  - Export alerts to **CSV** (with formula-injection protection) or full reports to **JSON**
  - Built-in synthetic sample logs under `samples/` (RFC 5737 documentation IPs only)

## Quick Start

Requires Python 3.9+ (no external packages needed).

```powershell
cd C:\Users\gurug\Downloads\stylegenie-ai-latest-code\defensive-log-analyzer
python server.py --port 8080
```

Then open `http://127.0.0.1:8080` in your browser.

## Run Tests

```powershell
python -m unittest discover -s tests -v
```

## Security-by-Design Notes

- Binds strictly to loopback (`127.0.0.1`) so it is not exposed on external networks.
- Sends strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` headers.
- Enforces path traversal protection on static files and a 10 MB upload limit.
- Renders all parsed log data via safe DOM APIs (`textContent`) to prevent XSS from untrusted log lines.
- Neutralizes spreadsheet formula characters when exporting CSV reports.
