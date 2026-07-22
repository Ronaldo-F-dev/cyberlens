# CyberLens

CyberLens is a CLI security scanner for web applications and APIs. It runs a suite of
non-intrusive checks against a target and produces a professional pentest-style report
(PDF, HTML, or JSON) — executive summary, per-finding CVSS/CWE detail with evidence and
remediation, passed controls, and prioritized recommendations.

> **Authorization required.** Only scan targets you own or have explicit, documented
> authorization to test. Unauthorized scanning of third-party systems may be illegal in
> your jurisdiction. The CLI requires you to confirm authorization before it sends a
> single request.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Optional: only needed for the `storage` module (localStorage/sessionStorage/
# mixed-content checks), which requires a real browser.
playwright install chromium
```

## Usage

```bash
cyberlens scan https://example.com --output report.pdf
cyberlens scan https://example.com --format html --output report.html
cyberlens scan https://example.com --format json --output report.json

# Run a subset of modules, skip the interactive confirmation, custom timeout
cyberlens scan https://example.com \
  --modules headers,tls,discovery \
  --confirm-authorized \
  --timeout 15
```

## What it checks

| Module | Checks |
|---|---|
| `recon` | DNS records, resolved IP, server banner |
| `headers` | CSP/HSTS/Permissions-Policy/COOP/COEP/CORP presence, cookie flags, CORS misconfiguration, X-Powered-By, deprecated X-XSS-Protection |
| `tls` | Protocol version, cipher suite, certificate expiry, plaintext-HTTP detection |
| `discovery` | Common sensitive paths (`/docs`, `/swagger`, `/.env`, `/.git/config`, `/admin`, source maps, ...), OpenAPI/Swagger schema parsing, GraphQL introspection, HTTP TRACE method |
| `jwt` | JWT `alg:none` / weak-secret acceptance, auth-endpoint rate-limit probing |
| `secrets` | Known secret patterns (Stripe/AWS/Google keys, PEM keys) leaked in responses, stack traces, internal route leakage in error messages |
| `websocket` | Socket.IO handshake without auth, CORS wildcard, client-script version disclosure |
| `storage` | localStorage/sessionStorage holding tokens or secrets, session cookies readable via `document.cookie`, mixed content — requires `playwright install chromium` |

**Out of scope for this version:** active injection fuzzing (SQLi/NoSQLi/SSTI/XSS
payload testing), IDOR/mass-assignment probing, and business-logic-specific checks.
These need a much heavier active-testing engine and are natural candidates for a future
module; everything above is deliberately passive/structural so it's safe to run broadly
without risking the target's data or availability.

## Architecture

```
src/cyberlens/
├── cli.py                 # Typer entrypoint
├── core/
│   ├── models.py            # Finding / PassedControl / ScanResult (pydantic)
│   ├── cvss.py               # CVSS v3.1 base-score calculator
│   ├── patterns.py            # Shared secret-pattern list
│   ├── http_client.py          # Shared httpx.AsyncClient config
│   └── engine.py                # Orchestrates scanners, stamps scanner names, builds ScanResult
├── scanners/                # One module per check category (see table above)
└── reporting/
    ├── templates/report.html.j2  # Jinja2 report template
    ├── static/report.css          # Print/PDF styling
    └── generator.py                 # Renders PDF/HTML/JSON via WeasyPrint
```

Scanners run in three staged batches so `discovery` can populate found endpoints before
`jwt`/`secrets`/`websocket` target them: `(recon, headers, tls, storage)` →
`(discovery)` → `(jwt, secrets, websocket)`. A scanner that raises is caught by the
engine and recorded as a non-fatal `ScanResult.errors` entry instead of aborting the scan
— this is how a missing Playwright browser install degrades gracefully for `storage`.

## Testing

```bash
pytest -q
```

All HTTP traffic in tests is mocked with `respx` — the suite never makes a real network
call.
