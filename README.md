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

# Optional: needed for the browser-based modules (storage, clickjacking, xss).
# Chromium alone is enough to run them; installing Firefox/WebKit too lets
# them run across all three engines instead of just one (see below).
playwright install chromium firefox webkit
```

### AI executive summary (optional)

The executive summary section of the report can be written by an LLM instead of the
static template paragraph. Set at least one of these environment variables (e.g. in a
local `.env` file — see `.env.example`; never commit real keys):

```bash
OPENROUTER_API_KEY=...          # your own OpenRouter key — tried first
OPENROUTER_API_KEY_1=...        # fallback key 1 (optional)
OPENROUTER_API_KEY_2=...        # fallback key 2 (optional)
VERCEL_AI_GATEWAY_API_KEY=...   # fallback service (optional)
```

Each configured OpenRouter key is tried across three free models
(`poolside/laguna-s-2.1:free`, `poolside/laguna-xs-2.1:free`, `openai/gpt-oss-20b:free`)
before moving to the next key, then to Vercel AI Gateway. If every attempt fails (or no
key is set), the report falls back to the deterministic static summary — a scan never
fails because of this. Disable it entirely with `--no-ai-summary` if you'd rather not
send the target/finding titles to a third-party API.

### Report language

`--language en` (default) or `--language fr` translates the report's structure: cover
page, section titles, methodology table, static executive summary, table headers, and
the running page header/footer (see `core/i18n.py`). When the AI executive summary is
enabled, it's also generated directly in the selected language.

**Scope boundary:** individual finding text (title, description, impact, remediation,
evidence) is written by each scanner in English and is *not* translated — only the
report's surrounding structure and the executive summary are. Fully localizing 15+
scanners' worth of finding text is a much larger, separate effort; contributions welcome.

## Usage

```bash
cyberlens scan https://example.com --output report.pdf
cyberlens scan https://example.com --format html --output report.html
cyberlens scan https://example.com --format json --output report.json

# Report in French instead of English (default)
cyberlens scan https://example.com --language fr --output rapport.pdf

# Run a subset of modules, skip the interactive confirmation, custom timeout
cyberlens scan https://example.com \
  --modules headers,tls,discovery \
  --confirm-authorized \
  --timeout 15

# Opt into active POST-form testing (SQL injection) — a second, distinct
# confirmation is required since this submits real POST requests
cyberlens scan https://example.com --active-forms
```

## What it checks

| Module | Checks |
|---|---|
| `recon` | DNS records, resolved IP, server banner |
| `headers` | CSP/HSTS/Permissions-Policy/COOP/COEP/CORP/X-Content-Type-Options presence, clickjacking protection, cookie flags (HttpOnly/Secure/SameSite), Cache-Control: no-store on session-bearing responses, CORS misconfiguration, X-Powered-By, deprecated X-XSS-Protection |
| `tls` | Protocol version, cipher suite, certificate expiry, plaintext-HTTP detection |
| `discovery` | Common sensitive paths (`/docs`, `/swagger`, `/.env`, `/.git/config`, `/admin`, source maps, ...), OpenAPI/Swagger schema parsing, GraphQL introspection, HTTP TRACE method |
| `jwt` | JWT `alg:none` / weak-secret acceptance, auth-endpoint rate-limit probing |
| `secrets` | Known secret patterns (Stripe/AWS/Google keys, PEM keys) leaked in responses, stack traces, internal route leakage in error messages |
| `websocket` | Socket.IO handshake without auth, CORS wildcard, client-script version disclosure |
| `storage` | localStorage/sessionStorage holding tokens or secrets, session cookies readable via `document.cookie`, mixed content — requires Playwright |
| `crawler` | Follows same-origin links (25 pages max, depth 3) to discover real pages and forms, like a human clicking through the site — feeds `xss` and the endpoint-based scanners instead of relying only on a fixed path list |
| `clickjacking` | Actively embeds the target in a real iframe and confirms whether it renders, instead of only checking header presence — requires Playwright |
| `xss` | Injects a script payload into every discovered GET query parameter / GET form field and confirms **actual execution** in a real browser (not just string reflection) — requires Playwright |
| `sqli` | Error-based (DB error signatures) and boolean-based blind (differential response) SQL injection testing on GET inputs always, POST form fields with `--active-forms` |
| `csrf` | Flags discovered POST forms with no field that looks like an anti-CSRF token — passive, never submits anything |
| `email_security` | SPF record present/not wide-open (`+all`), DMARC present and enforced (not `p=none`), best-effort DKIM check against common selector names |
| `waf` | Detects a WAF/CDN in front of the target via response header/cookie signatures (Cloudflare, Akamai, Sucuri, Imperva, Fastly, ...) plus an active probe (does a malicious-looking request get blocked differently than a benign one?) — informational, not a vulnerability by itself |

**Multi-browser testing.** `storage`/`clickjacking`/`xss` run their checks across every
Playwright engine you have installed (Chromium/Firefox/WebKit), not just one. A protection
that only one engine enforces — e.g. clickjacking blocked in Chromium but not Firefox — is
a real, distinct finding a single-engine scan would miss; results are merged so the same
vulnerability isn't reported once per engine, but a finding confirmed on only *some*
engines is flagged `(Inconsistent Across Browsers)` rather than silently deduplicated
away. Only Chromium is required — engines that aren't installed are skipped.

**Screenshots as evidence.** When a browser-based check confirms a finding (XSS execution,
a successful clickjacking iframe embed), a PNG screenshot is captured and embedded
directly in the PDF/HTML report as visual proof, alongside the usual text evidence.

**Safety boundary — GET is always safe to test, POST requires `--active-forms`.**
GET requests are conventionally side-effect-free per HTTP semantics, so `xss` and `sqli`
always test GET query parameters and GET forms. POST forms found by `crawler` are listed
(method, action, fields) in its summary finding but are **never** submitted unless you
pass `--active-forms` — doing so automatically could trigger real actions (account
changes, payments, deletions) on a live target. Enabling it prints a distinct disclaimer
and requires its own confirmation (or `--confirm-active-forms`), separate from the
general authorization confirmation. Even with `--active-forms` on, `csrf` still never
submits anything — see its module docstring for why a meaningful *active* CSRF PoC needs
an authenticated session this tool doesn't manage.

**Still out of scope:** NoSQLi/SSTI payload testing, IDOR/mass-assignment probing, and
time-based blind SQLi (deliberately skipped — see `sqli.py`'s docstring). Natural
candidates for a future module.

## Architecture

```
src/cyberlens/
├── cli.py                 # Typer entrypoint
├── core/
│   ├── models.py            # Finding / PassedControl / ScanResult (pydantic)
│   ├── cvss.py               # CVSS v3.1 base-score calculator
│   ├── patterns.py            # Shared secret-pattern list
│   ├── candidates.py           # Shared GET/POST testable-input discovery (xss, sqli)
│   ├── browsers.py              # Multi-engine Playwright runner + cross-browser merge (storage, xss, clickjacking)
│   ├── ai_summary.py             # LLM executive-summary generation with provider/model fallback
│   ├── i18n.py                    # Report string translations (en/fr)
│   ├── http_client.py               # Shared httpx.AsyncClient config
│   └── engine.py                # Orchestrates scanners, stamps scanner names, builds ScanResult
├── scanners/                # One module per check category (see table above)
└── reporting/
    ├── templates/report.html.j2  # Jinja2 report template
    ├── static/report.css          # Print/PDF styling
    └── generator.py                 # Renders PDF/HTML/JSON via WeasyPrint
```

Scanners run in three staged batches so `discovery`/`crawler` can populate found
endpoints/pages/forms before the scanners that target them run:
`(recon, headers, tls, storage, clickjacking)` → `(discovery, crawler)` →
`(jwt, secrets, websocket, xss, sqli, csrf)`. A scanner that raises is caught by the
engine and recorded as a non-fatal `ScanResult.errors` entry instead of aborting the scan
— this is how having *no* Playwright browser installed at all degrades gracefully for
`storage`/`clickjacking`/`xss` (any subset of Chromium/Firefox/WebKit being installed is
enough to run them; see `core/browsers.py`).

An engine-level preflight request also runs before any scanner: a TLS certificate
verification failure (hostname mismatch, self-signed, expired chain) becomes a real
Finding instead of causing every scanner's own request to silently fail, and the scan
continues over an unverified connection so other checks still produce real data.

## Testing

```bash
pytest -q
```

All HTTP traffic in tests is mocked with `respx` — the suite never makes a real network
call.
