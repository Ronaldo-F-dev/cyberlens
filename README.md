# CyberLens

CyberLens is a CLI security scanner for web applications and APIs. It runs a suite of
non-intrusive checks against a target and produces a professional pentest-style report
(PDF, HTML, Markdown, JSON, or SARIF) — executive summary, per-finding CVSS/CWE detail
with evidence and remediation, passed controls, and prioritized recommendations.

> **Authorization required.** Only scan targets you own or have explicit, documented
> authorization to test. Unauthorized scanning of third-party systems may be illegal in
> your jurisdiction. The CLI requires you to confirm authorization before it sends a
> single request.

## Install

### Native packages (.deb / .exe / .dmg)

Download the latest `.deb` (Debian/Ubuntu), `.exe` (Windows), or `.dmg` (macOS) from the
[Releases page](../../releases) — no Python required, `cyberlens` runs as a standalone
binary directly from your terminal.

- **Debian/Ubuntu**: `sudo apt install ./cyberlens_<version>_amd64.deb` — installs to
  `/usr/bin/cyberlens`, already on `PATH`.
- **Windows**: run `cyberlens-<version>-setup.exe`; check "Add CyberLens to PATH" when
  prompted (recommended, on by default), or add it manually afterward — the installer
  shows the exact steps either way. Open a **new** terminal, then run `cyberlens --help`.
- **macOS**: open the `.dmg`, run the `.pkg` inside it — installs to
  `/usr/local/bin/cyberlens`, already on `PATH` by default.

After installing, download a browser engine (needed for the storage/clickjacking/xss
scanners and the crawler's JavaScript-rendering support — everything else works without
it):

```bash
cyberlens install-browsers
```

See `packaging/README.md` for how these are built (PyInstaller + per-OS installer
tooling, automated via GitHub Actions on tagged releases).

### Snap (once published)

```bash
sudo snap install cyberlens
cyberlens install-browsers
```

Not published to the Snap Store yet — see `packaging/README.md`'s Snap section for what
that takes and what's actually been tested. Until then, a `.snap` file is attached to
each [Release](../../releases) and can be installed locally with
`sudo snap install --dangerous cyberlens_<version>_amd64.snap`.

### From source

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
static template paragraph. Set at least one of these:

```bash
OPENROUTER_API_KEY=...          # your own OpenRouter key — tried first
OPENROUTER_API_KEY_1=...        # fallback key 1 (optional)
OPENROUTER_API_KEY_2=...        # fallback key 2 (optional)
VERCEL_AI_GATEWAY_API_KEY=...   # fallback service (optional)
```

Two ways to set them, either works:

- **`cyberlens configure`** — interactive: pick a provider, paste the key (hidden input),
  and it's written to `~/.cyberlens/config.env` for you (created with `chmod 600`, since it
  holds a secret). Also scriptable non-interactively: `cyberlens configure --provider
  openrouter --key sk-...` (prefer the interactive prompt on a shared machine — a `--key`
  argument ends up in shell history).
- **`~/.cyberlens/config.env`** by hand — a fixed path, the same regardless of which
  directory you run `cyberlens` from or which package you installed it with
  (deb/exe/dmg/snap/pip). `cyberlens configure` just automates writing to this same file.
- A local `.env` file in the current directory — see `.env.example`; convenient when
  developing from a checkout of this repo, but only picked up when you happen to run
  `cyberlens` from that same directory.

Never commit real keys in either case. A real environment variable (`export
OPENROUTER_API_KEY=...`) always takes precedence over both files.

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
enabled (the default), it's also generated directly in the selected language, and every
finding's title/description/impact/remediation and every passed control's label/detail
are additionally translated in place via one batched LLM call
(`core/ai_summary.py::translate_findings`) using the same OpenRouter/Vercel provider
fallback chain as the executive summary. `evidence`/`affected_endpoint`/`cvss_vector`/
`cwe` are deliberately left untouched — they're raw technical data (HTTP
requests/responses, header names, URLs) that must stay verbatim, not prose to translate.

**Falls back safely.** If no AI provider is configured, every attempt fails, or the model
doesn't return a parseable response, finding text is left in its original English — the
report still generates, just without translated findings for that run. Pass
`--no-ai-summary` to skip both the executive summary and finding translation and always
get the English finding text (with a translated report structure around it).

## Usage

```bash
cyberlens scan https://example.com --output report.pdf
cyberlens scan https://example.com --format html --output report.html
cyberlens scan https://example.com --format json --output report.json
cyberlens scan https://example.com --format md --output report.md

# SARIF, for CI systems that ingest it directly (e.g. GitHub Code Scanning)
cyberlens scan https://example.com --format sarif --output report.sarif --confirm-authorized

# Report in French instead of English (default)
cyberlens scan https://example.com --language fr --output rapport.pdf

# Run a subset of modules, skip the interactive confirmation, custom timeout
cyberlens scan https://example.com \
  --modules headers,tls,discovery \
  --confirm-authorized \
  --timeout 15

# Opt into active POST-form testing (SQL/NoSQL/SSTI/command/LDAP injection) —
# a second, distinct confirmation is required since this submits real POST requests
cyberlens scan https://example.com --active-forms

# Run every module with active-forms testing in one go (equivalent to omitting
# --modules and passing --active-forms) — the active-forms confirmation still applies
cyberlens scan https://example.com --full --confirm-authorized --confirm-active-forms

# Opt into bounded offensive exploitation: for findings already CONFIRMED (currently
# UNION-based SQL injection), go one step further and prove real impact — e.g. extract
# the database's own version banner — instead of only proving the injection point exists.
# Never reads application/customer data. A second, distinct confirmation is required.
cyberlens scan https://example.com --offensive

# Log in first, so the rest of the scan sees an authenticated view instead of an
# anonymous one (pages/forms only visible when logged in, e.g. a "contribute" page
# that shows a login gate to anonymous visitors — see below). Requires a real account
# you control on the target. Password is read from CYBERLENS_AUTH_PASSWORD, or prompted
# for (hidden input) if that's not set — never pass it as a CLI argument.
CYBERLENS_AUTH_PASSWORD=... cyberlens scan https://example.com --auth-username you@example.com

# Or, for a login --auth-username can't script through (SSO, MFA, a CAPTCHA): capture
# an already-authenticated session by logging in yourself, once, in a real browser —
# see "Scanning behind SSO/MFA/a CAPTCHA" below
cyberlens scan https://example.com --session-file session.json

# Throttle every httpx-based scanner's requests — stay under a target's own rate
# limiting instead of tripping it mid-scan (browser-driven scanners are unaffected)
cyberlens scan https://example.com --delay 0.2 --max-concurrency 5

# Diff against a previous JSON report to see what's new/resolved since last time
# (CI regression tracking), and drop a known false positive from this run
cyberlens scan https://example.com --baseline last-scan.json --ignore headers-x-powered-by

# Skip the post-scan re-verification pass (on by default — see below) for a
# slightly faster scan
cyberlens scan https://example.com --no-verify
```

### Finding verification

Every finding whose own detection is a reproducible, deterministic signal — the
boolean-based blind SQL/NoSQL injection checks, `jwt_auth`'s privilege-escalation proof,
`bfla`'s anonymous-access finding, `sqli_auth_bypass`, and `mass_assignment`'s confirmed
(login-proven) finding — is automatically re-probed with a fresh, independent request (or,
for the browser-driven ones, a fresh login attempt) right before the report is written.
Each one ends up marked in the report as **Reproduced** (the same pattern held again),
**Not reproduced** (it didn't — a signal against a false positive, e.g. from a naturally
dynamic page, rather than a real finding), or **Re-probe failed** (the target was
unreachable, or a browser couldn't be launched, during the second check). A finding is
never dropped automatically either way — the verification result is additional evidence
for your own review, not a verdict. Disable with `--no-verify`.

Other "Needs Manual Verification" findings (`bfla`'s authenticated-heuristic case,
`csrf`'s missing-token case, `account_creation`, `mass_assignment`'s response-echo
heuristic case) stay manual by design: what's actually uncertain there is a judgment call
(is this test account legitimately an admin? does this form's action matter enough to need
a token?) that no automated re-probe can settle — or, for `mass_assignment`'s heuristic
case specifically, re-probing it would mean registering a second real account, which this
tool won't do.

### Testing pages/forms that require being logged in

Some pages only show their real content (often including their own form) to a logged-in
user — an anonymous visitor sees a login gate instead, and a scan that doesn't log in
would report the login form's fields as if they belonged to that page.

`--auth-username` (with the password via `CYBERLENS_AUTH_PASSWORD` or an interactive
hidden prompt) makes CyberLens log in once, right after the initial crawl, the same way
`account_creation` registers: by actually filling in and clicking through a real login
form in a browser, not guessing at an HTTP request. On success, the site is re-crawled
authenticated (so gated pages/forms are discovered too), and the resulting session is
shared by everything that runs afterward:

- httpx-based scanners (jwt/secrets/sqli/ssti/...) get it "for free" — the same
  session cookies and/or bearer token (whichever the site actually uses — detected
  automatically) are set directly on the shared HTTP client.
- Every scanner that opens its own browser (crawler's re-crawl, storage, clickjacking,
  xss) applies the same cookies **and** replays the captured `localStorage` into each
  fresh browser context, since a JWT-in-localStorage session (common in SPAs with a
  separate API backend) doesn't survive into a brand new context on its own the way a
  cookie does.

Login failure (wrong credentials, no login form found, CAPTCHA, ...) is non-fatal — the
scan continues unauthenticated, same as if `--auth-username` had never been passed.

### Scanning behind SSO/MFA/a CAPTCHA: `--session-file`

`--auth-username` can only get through a plain username/password form — nothing it can
script its way past a single sign-on redirect, a multi-factor prompt, or a CAPTCHA. For
those, log in once by hand in a real browser and capture the resulting session instead:

```bash
# Opens a real browser window; log in normally (however that needs to work — SSO, MFA,
# whatever), then close the window. The generated Python code it prints is irrelevant
# here, only --save-storage's file matters.
playwright codegen --save-storage=session.json https://example.com

cyberlens scan https://example.com --session-file session.json
```

(equivalently, in your own short Playwright script: `await context.storage_state(path="session.json")`
after logging in by hand in that context). This is a Playwright `storage_state` JSON
file — not a format CyberLens invents — so any tool that can produce one works.

Applied before the very first scan stage (unlike `--auth-username`, which only takes
effect after the initial crawl discovers a login form): the whole scan, including
`discovery`/`crawler` themselves, already sees the authenticated view, and no re-crawl
step is needed. Only the cookies and `localStorage` entries for `TARGET`'s own origin
are applied — a captured session commonly includes entries for a third-party identity
provider's origin too, which no scanner here ever navigates to directly. Cannot be
combined with `--auth-username`. A failure to load the file (missing, malformed, no
usable cookies/localStorage for this target) is non-fatal, same as a failed
`--auth-username` login — the scan continues unauthenticated.

### Debugging "why didn't it find any forms/links on this page"

`cyberlens inspect <url>` renders a URL exactly like the crawler does (headless Chromium,
same wait strategy) and saves the resulting HTML + a full-page screenshot, plus a quick
summary (input/form counts, whether any element has an *open* shadow root — content
inside one is invisible to HTML-based parsing and can only be confirmed manually via
Chrome DevTools for a *closed* shadow root). Also useful for spotting bot-detection that
serves different content to an automated browser than to a human's.

```bash
cyberlens inspect https://example.com/login --output-dir ./debug
```

### Looking up a domain's registrar and owner

`cyberlens whois <domain>` runs a plain WHOIS lookup (no bundled dependency — a minimal
client implemented directly against the WHOIS protocol, RFC 3912) and prints just the
registrar and registrant/owner, instead of the full raw record:

```bash
cyberlens whois example.com
```

No `--confirm-authorized` needed — unlike `scan`, a WHOIS query is a normal, non-intrusive
lookup against a public directory service (the same category as a DNS lookup), not a
probe against the domain's actual application. Best-effort: WHOIS output isn't
standardized across registries, and most gTLD registrations show a redacted/proxied owner
by default since ICANN's 2018 privacy policy — an empty "Owner" usually means that, not a
failed lookup.

The same lookup also runs automatically as part of every `cyberlens scan` (folded into
the `recon` module, so it's included in `--full` too) — registrar/owner show up in the
report's technical info table (as `whois_registrar`/`whois_owner`) and as a passed
control whenever they're found. `cyberlens whois <domain>` remains useful on its own for
a quick one-off lookup without running a whole scan.

### Scanning a local project instead of a live URL

`cyberlens scan-local` runs a separate set of checks directly against a project's source
tree on disk — no target URL, no network traffic to the project itself:

```bash
cyberlens scan-local ./my-project --output report.pdf
cyberlens scan-local ./my-project --modules local_secrets,env_exposure --format json -o report.json
```

See the local-scan module table below. There is no authorization gate for `scan-local`,
since scanning your own local files carries none of the risk `scan` guards against.

### Throttling a scan

`--delay <seconds>` pauses before each request; `--max-concurrency <n>` caps how many
requests through the shared HTTP client may be in flight at once. Both default to
off/unlimited — unchanged behavior unless you opt in. Applies to every httpx-based
scanner (headers/tls/discovery/all the injection scanners/...); scanners that drive
their own Playwright browser (storage, clickjacking, xss, crawler, account_creation)
are unaffected, since their request volume is already bounded by the crawler's fixed
page/depth limits. Useful for staying under a target's own rate limiting instead of
tripping it mid-scan, especially once `waf` has flagged one in front of the target.

### CI regression tracking: `--baseline`, `--ignore`, and SARIF output

Both `scan` and `scan-local` support:

- `--baseline <previous-report.json>` — diffs this run's findings against a prior JSON
  report by `Finding.id` (stable across repeated scans of the same target/project — most
  scanners derive it from the endpoint/parameter tested, not from anything timing- or
  order-dependent). Prints a New/Existing/Resolved summary table, and stamps each
  finding's `baseline_status` ("new"/"existing") in the JSON/SARIF output for scripted
  consumption. Never drops or hides anything on its own — it only annotates.
- `--ignore <finding-id>` (repeatable) — drops specific finding IDs from the results
  before reporting, for an accepted-risk finding or a confirmed false positive you don't
  want resurfacing on every run. Applied before `--baseline`, so an ignored finding
  never counts toward "new" either.
- `--format sarif` — SARIF 2.1.0 output, for CI systems that ingest results directly
  (e.g. GitHub Code Scanning's `upload-sarif` action) instead of a human-facing report.
  `affected_endpoint` (or the target itself) becomes each result's location URI — SARIF
  doesn't require that to be a repository file, and a live network/dependency finding has
  no file/line the way static analysis does.
- `--format md` — a Markdown report: same sections/content as the PDF/HTML report, but
  plain text — readable in a terminal or editor, diffable in version control, postable
  straight into a PR/issue/Slack message, and needs neither WeasyPrint nor a browser to
  view. Any attacker-influenced text (a finding's title, description, a reflected
  parameter name, ...) is HTML-entity-escaped before being written, so a `<script>` tag
  captured verbatim in evidence can't come back to life if the file is later rendered by
  something that supports inline HTML in Markdown (GitHub included) — the one exception
  is `evidence` itself, left byte-for-byte verbatim inside a fenced code block, which
  Markdown always renders as literal text regardless.

### MITRE ATT&CK mapping

Every finding carries an `attack_techniques` list (visible in the PDF/HTML/Markdown
report as a "MITRE ATT&CK" line, and in JSON/SARIF output — SARIF also gets an
`attack:<id>` tag alongside the CWE tag on each rule) mapping it to the MITRE ATT&CK
Enterprise technique(s) (https://attack.mitre.org) closest to how it's actually
exploited in practice: e.g. a confirmed SQL injection is tagged `T1190 - Exploit
Public-Facing Application (Initial Access)`, a dangling-CNAME subdomain takeover is
tagged `T1584.001 - Compromise Infrastructure: Domains (Resource Development)`.

This is an approximation, same as in other scanners that attach ATT&CK tags to their
findings: ATT&CK models post-compromise adversary behavior, not web application
weaknesses, so there's rarely a single "correct" technique for a given finding. A
finding with no reasonably direct equivalent (CSRF, a missing `Cache-Control` header,
certificate expiry, ...) is left unmapped — an empty list — rather than forced into a
technique that doesn't really fit. See `core/attack.py`'s module docstring for the full
mapping table and the reasoning behind each entry.

### Attack path correlation

After verification, the scan runs a short, deterministic correlation pass
(`core/attack_paths.py`) over the final finding list, looking for a small, explicit set
of known high-value combinations — e.g. two or more independently confirmed findings
that each already grant real administrative access on their own (JWT privilege
escalation, BFLA, SQLi auth bypass, mass assignment, GraphQL field-level authz bypass)
get combined into one "Multiple independent paths to administrative access" finding,
a confirmed XSS alongside a missing-HttpOnly-cookie finding gets combined into
"Confirmed XSS can steal the session cookie directly", and an SSRF reaching cloud
instance metadata alongside an independently leaked secret gets combined into "Cloud
credentials exposed through two independent paths". These appear as a dedicated
"Attack Paths" section in the report (and `attack_paths` in the JSON output), always
pointing back at the individual findings that make them up rather than introducing new
ones.

This is deliberately not autonomous multi-step attack planning — no reasoning about
novel combinations, nothing dynamic, no LLM deciding what to try next. It's the same
kind of correlation a human reviewing the raw finding list would make instantly, just
automated so a long report doesn't bury it. CyberLens stays a deterministic tool, not
an agent that decides what to do with a finding once it exists.

### Bounded offensive exploitation (`--offensive`)

Opt-in and off by default. When enabled, a post-scan pass (`core/exploitation.py`) looks
at every already-CONFIRMED finding a handler covers and performs one additional scripted
action to prove real-world impact, rather than only proving the injection point exists.
Currently covers UNION-based SQL injection: reusing the exact column position/count the
scan already confirmed, it extracts the database's own version banner (trying MySQL/
MariaDB, PostgreSQL, SQLite, and Microsoft SQL Server concatenation syntax in turn) and
attaches it as `exploitation_proof` on the finding — shown in the report and in the JSON
output. Read-only: it never touches an application/customer data table, never writes,
modifies, or deletes anything, and only runs against findings already proven exploitable
earlier in the same scan. A failed attempt (wrong engine guess, network error) just
leaves `exploitation_proof` unset — it never changes a finding's severity or verdict.

Same philosophy as attack path correlation above: deterministic and scripted per finding
type, never autonomous decision-making about what to try next. Expect this list of
covered finding types to grow over time; see `core/exploitation.py`'s module docstring
for exactly what each handler does and does not touch.

### Standalone PoC export

A set of Confirmed findings get a `poc_script` attached: a single-file, dependency-free
Python script (standard library only — `urllib`, `http.cookiejar`, or for the two
IP/Host-based checks below, `socket`/`ssl` directly) that replays the exact request(s)
that produced the finding, so anyone can re-verify it without installing CyberLens.
Covered: JWT privilege escalation, BFLA's anonymous-access case, GraphQL field-level
authz bypass, API version-downgrade BOLA, file upload RCE, IDOR's
missing-authentication case, SQLi authentication bypass (a raw form POST), mass
assignment's confirmed privilege escalation (logs in with the account CyberLens
already created during the scan — never registers a second one), `discovery`'s exposed
sensitive paths (Actuator, backup files, ...), `phone_pii_exposure`'s confirmed leak,
hidden vhost discovery, and origin-IP exposure (these last two speak raw HTTP/1.1 over
a `socket`/`ssl`-wrapped connection,
the same technique `core/vhost_probe.py` itself uses, since no stdlib HTTP client lets
you pick a Host header and TLS SNI independently of each other). It shows up under
each covered finding in the PDF/HTML/Markdown report and as `poc_script` in the JSON
output. Every value taken from the scan (URLs, headers, a GraphQL query, form field
names) is embedded via Python's `repr()`, never raw interpolation, since it originates
from the target and is therefore untrusted.

Two things stay deliberately uncovered — see `core/poc_export.py`'s module docstring:
IDOR's sequential-ID finding, since reproducing it needs the real authenticated
session's own cookies/token, and embedding a live credential into a shareable report
is a risk worth avoiding; and the handful of heuristic/"needs manual verification"
findings across these same scanners, which aren't a clean binary exchange to replay.
A login- or form-POST-based script also won't reproduce a bypass whose form is
JS-driven (an SPA submitting via fetch/XHR, not a native form POST) — every such
script says so explicitly and points back at the finding's own `evidence`, which did
use a real browser.

## What it checks

### Live-target modules (`cyberlens scan`)

| Module | Checks |
|---|---|
| `recon` | DNS records, resolved IP, WHOIS registrar/owner, server banner |
| `headers` | CSP/HSTS/Permissions-Policy/COOP/COEP/CORP/X-Content-Type-Options presence, clickjacking protection, cookie flags (HttpOnly/Secure/SameSite), Cache-Control: no-store on session-bearing responses, CORS misconfiguration, X-Powered-By, deprecated X-XSS-Protection |
| `csp_policy` | Content-Security-Policy *content* weaknesses, not just presence: `'unsafe-inline'`/`'unsafe-eval'` in the effective script-src, an overly broad source (`*`, `http:`, `https:`, `data:`), and a nonce value that stays identical across two independent requests (a static/predictable nonce an attacker can just hardcode into injected markup) |
| `tls` | Protocol version, weak cipher suite (best-effort), certificate expiry, plaintext-HTTP detection |
| `discovery` | Common sensitive paths (`/docs`, `/swagger`, `/.env`, `/.git/config`, `/admin`, source maps, dependency lockfiles, Spring Boot Actuator `/env`/`/heapdump`/`/beans`, common database/site backup filenames, ...), directory-listing detection, OpenAPI/Swagger schema parsing, GraphQL introspection, HTTP TRACE method, dangerous HTTP methods (PUT/DELETE/CONNECT) advertised via `OPTIONS`, `robots.txt` internal-path disclosure |
| `graphql_authz` | GraphQL field-level authorization bypass: when introspection is enabled, finds Query fields with a sensitive-looking name (`users`, `orders`, `payments`, an admin-ish name, ...) and queries one completely anonymously (no session at all, its own fresh client) — a field that returns real data rather than a GraphQL authorization error is broken access control at the field level, with the actual retrieved value shown as proof. Only ever queries, never mutates; does nothing if introspection is disabled rather than guess the schema blind |
| `graphql_batching` | GraphQL query-batching abuse: sends an array of 50 harmless `{ __typename }` queries in a single HTTP POST — if the server executes all of them, a per-request rate limiter/WAF can't see how many logical queries (in a real attack, login/OTP/password-reset mutation attempts) actually ran inside one request. Independent of introspection being enabled |
| `dns_hardening` | DNSSEC presence (DNSKEY record), AXFR zone-transfer exposure against each nameserver, common-subdomain enumeration |
| `jwt` | JWT `alg:none` / weak-secret acceptance, RS256-to-HS256 algorithm confusion (the target's own published JWKS public key used as the HMAC secret), auth-endpoint rate-limit probing. When any signing weakness is confirmed, also **forges a token with admin-level claims from it and tests it against admin/management endpoints** — if one grants access anonymously denied, that's a separate, higher-severity finding with concrete before/after proof, not just a forgeable signature |
| `secrets` | Known secret patterns (Stripe/AWS/Google/GitHub/Firebase/Slack) leaked in responses, stack traces, internal route leakage in error messages |
| `phone_pii_exposure` | Phone-number PII exposure: checks JSON API responses (captured backend calls plus crawled pages) for **two or more** distinct phone numbers under an obviously phone-shaped key (`phone`, `mobile`, `telephone`, `contactNumber`, ...) — a list of customer/user records leaking, not a single published support number (a normal "Contact Us" page is never flagged). Values shown in the report are masked, never the raw number |
| `websocket` | Socket.IO handshake without auth, CORS wildcard, client-script version disclosure |
| `storage` | localStorage/sessionStorage holding tokens or secrets, session cookies readable via `document.cookie`, mixed content — requires Playwright |
| `crawler` | Renders each page in a real (headless Chromium) browser (waiting for network to settle, plus a fixed short delay for pure-JS-timer-driven UI changes) and follows same-origin links (25 pages max, depth 3) to discover real pages and forms, like a human clicking through the site — sees JavaScript-rendered content too (React/Vue SPAs), including forms with no `<form>` tag and fields with no `name` attribute at all (id/placeholder/aria-label used instead, marked `inferred` — see the report's Discovered Forms table); also observes real XHR/fetch GET requests each page makes, feeding `idor`; re-crawls automatically after a successful `--auth-username` login, so pages/forms gated behind authentication are discovered too; feeds `xss`/`sri`/`account_creation`/`idor` and the endpoint-based scanners instead of relying only on a fixed path list |
| `clickjacking` | Actively embeds the target in a real iframe and confirms whether it renders, instead of only checking header presence — requires Playwright |
| `xss` | Injects a script payload into every discovered GET query parameter / GET form field and confirms **actual execution** in a real browser (not just string reflection) — requires Playwright |
| `dom_xss` | DOM-based XSS: appends the same script payload to the URL fragment (`location.hash`, never sent to the server) of every crawled page and confirms **actual execution** on initial page load — catches a vulnerable client-side sink (innerHTML/document.write/a hash router) that `xss` structurally cannot see, since nothing about this technique ever touches the HTTP request/response |
| `sqli` | Error-based (DB error signatures) and boolean-based blind (differential response) SQL injection testing on GET inputs always, POST form fields with `--active-forms`; any boolean-blind hit gets a bounded UNION-based confirmation attempt (column-count probing + a marker literal reflected verbatim in the response) that upgrades it to a deterministic finding when it succeeds |
| `sqli_auth_bypass` | Requires `--active-forms`. Submits a discovered login form with classic SQLi payloads (`' OR '1'='1'-- -`, `admin'-- -`, ...) in place of real credentials and confirms whether that actually logs in — real, observed account access, not just "this field looks injectable". A baseline attempt with definitely-wrong credentials must be denied first, so a form that accepts anything doesn't produce a false "bypass" |
| `ssti` | Server-Side Template Injection: arithmetic-evaluation payloads (`{{7*7}}` and Jinja2/Twig/Freemarker/ERB variants) on GET inputs always, POST forms with `--active-forms` |
| `command_injection` | OS command injection via shell metacharacter payloads with detectable output markers, on GET inputs always, POST forms with `--active-forms` (no time-based blind testing — see module docstring) |
| `nosql_injection` | MongoDB-style operator injection (`$ne`, `$gt`, ...) — error-based and boolean-blind, GET inputs always, POST forms with `--active-forms` |
| `ldap_injection` | LDAP filter injection via metacharacter payloads and error-signature detection, GET inputs always, POST forms with `--active-forms` (no boolean-blind testing — too app-specific, see module docstring) |
| `xxe` | XML External Entity injection against endpoints/forms that accept XML, using an out-of-band-safe local-file-read payload |
| `lfi` | Local File Inclusion / path traversal: injects a couple of `../` depth/filter-bypass variants into every discovered GET parameter/form field, confirmed only via the same unmistakable `/etc/passwd` disclosure marker `xxe` uses — GET-only, no `--active-forms` gate |
| `ssrf` | Server-Side Request Forgery: injects the cloud metadata service address (`169.254.169.254`) into GET parameters that look like they accept a URL (by name or by their current value), confirmed only via distinctive real metadata content in the response (near-zero false-positive bar, deliberately no blind/timing heuristic) — GET-only, no `--active-forms` gate |
| `sri` | Missing Subresource Integrity (`integrity` attribute) on externally-hosted `<script>`/`<link rel=stylesheet>` tags, across pages the crawler discovered |
| `csrf` | Flags discovered POST forms with no field that looks like an anti-CSRF token — passive and structural by default. With both `--active-forms` and `--auth-username`, actively resolves the heuristic instead: submits the form once normally, once with a forged foreign Origin/Referer, and confirms the missing token is really exploitable only if both are accepted identically |
| `deserialization` | Insecure deserialization surface detection: looks for known serialized-object signatures — PHP's `O:`/`a:`/`C:` format, Java's binary-serialization magic bytes base64-encoded as `rO0AB...` — in session cookies and crawled page responses. Never attempts to build or run a gadget chain (that needs knowing the exact classes on the target's classpath, unsafe to guess blind); finding the signature at all is the finding, since it means serialized data crosses a trust boundary somewhere in the stack |
| `email_security` | SPF record present/not wide-open (`+all`), DMARC present and enforced (not `p=none`), best-effort DKIM check against common selector names |
| `waf` | Detects a WAF/CDN in front of the target via response header/cookie signatures (Cloudflare, Akamai, Sucuri, Imperva, Fastly, ...) plus an active probe (does a malicious-looking request get blocked differently than a benign one?) — informational, not a vulnerability by itself |
| `vhost_discovery` | Hidden virtual host discovery: resolves the target's IP and probes it with a short list of common internal/dev/staging hostnames (`dev.`, `staging.`, `admin.`, `internal.`, ...) via the Host header and, for HTTPS, the TLS SNI value too — a server that routes by Host/SNI may serve an entirely different, unlinked site on the exact same IP. Compares every candidate against a baseline for a definitely-nonexistent hostname on the same IP, so a catch-all default vhost isn't flagged as every candidate being "found". GET-only, no `--active-forms` gate |
| `origin_ip_discovery` | Origin-IP discovery / WAF-CDN bypass: only runs when `waf` detected a CDN/WAF in front of the target. Looks for the real origin IP among common non-CDN-proxied infrastructure subdomains (`mail.`, `ftp.`, `cpanel.`, `autodiscover.`, `direct.`, `origin.`, ...) and the target's own apex/www counterpart, then confirms a candidate by requesting it directly with the target's own Host header/SNI and comparing the response against the CDN-fronted site's real content — the same content served from a different, non-CDN IP means the WAF is entirely bypassable. No paid external services, only free DNS resolution |
| `infra_exposure` | Common exposed infrastructure/admin services reachable from the target host: Elasticsearch, Kibana, Grafana, Prometheus, RabbitMQ Management, Docker API, Kubernetes Dashboard, MinIO Console, Jenkins (HTTP fingerprinting), plus real default-credential authentication attempts against Redis, MySQL, and PostgreSQL (mysql_native_password / Postgres MD5-or-cleartext handshakes implemented directly, no DB client dependency), plus an MSSQL reachability-only check (TDS PRELOGIN, no login attempt — see module docstring) — a Finding is only raised on confirmed unauthenticated/default-credential access, never merely because a port is open |
| `param_fuzzing` | Boundary/edge-case input validation testing (CWE-20): empty, 5000-char, negative, integer-overflow, null-byte, and unicode/control-character values on every discovered GET parameter/form field, flagging unhandled 5xx errors (especially when a stack trace leaks) that a benign value doesn't trigger — distinct from the injection-specific scanners above, which each target one unsafe sink |
| `account_creation` | Attempts **one** real registration via a discovered signup form (heuristic match), by actually filling fields and clicking the submit control in a real browser (not an HTTP POST guess) — so it works even on JS-driven forms with no `<form>` tag — and flags if it succeeds with no CAPTCHA/bot-protection challenge — requires `--active-forms`; does not log in or explore the app afterward; submitted email always uses the `example.com` domain (RFC 2606, never delivers real mail) |
| `mass_assignment` | Mass assignment at registration: intercepts that same kind of registration request and merges in privilege-looking fields (`role: admin`, `isAdmin: true`, ...) the form itself never exposes, still creating at most one real account. If the server's response echoes one back, that's a heuristic finding; if a login form is also available, logs in with the resulting account's own credentials (on its own throwaway session, never the shared one) and checks whether it can now reach an admin endpoint an anonymous visitor can't — real, observed privilege escalation, confirmed. Requires `--active-forms` |
| `file_upload` | Unrestricted file upload: uploads a `.php` file disguised with an `image/jpeg` Content-Type through a discovered upload form's own file field — the single most common real-world bypass. If the resulting file is found (scraping the post-upload page, or a short list of common `/uploads/`-style path conventions) and fetching it echoes the plain marker it contains rather than the raw PHP source, that's confirmed remote code execution; served but unexecuted is a weaker "unrestricted upload" finding; accepted but unlocatable is heuristic. The payload never does anything beyond echoing a static string — no file read/write, no command execution. Requires `--active-forms` |
| `api_version_bola` | Broken access control via API version downgrade: when a discovered/observed path carries a version segment (`/v2/`, `/api/v1.1/`, ...) and the current version properly denies anonymous access, checks whether an older or unversioned sibling of the same resource is reachable anonymously with real content — an access-control fix shipped to one version left mounted and unfixed on another. Never guesses at a version that was never actually seen |
| `idor` | Broken access control / IDOR testing: for each backend API endpoint observed with a numeric resource-ID (via real XHR/fetch GET requests captured during the authenticated crawl — not the page URLs themselves, which are usually meaningless to test directly for a JS-driven SPA), checks whether substituting a neighboring ID returns a distinct, valid-looking response using the *same* authenticated session (CWE-639), and whether the same endpoint is reachable with no session at all (CWE-306) — requires `--auth-username`; GET-only, so needs no `--active-forms` gate; skips UUID-keyed resources (not guessable/adjacent the way a sequential integer is). When both responses carry extractable PII (a JSON `email`/`username`/`name` field, or an HTML `<title>`/`<h1>`) and it differs between the two, the finding is upgraded to **confirmed** with the two actual values shown side by side — concrete proof these are two different users' records, not just two different byte counts |
| `bfla` | Broken Function Level Authorization: checks whether admin/management-sounding functions (a curated list of common framework conventions, plus admin-looking endpoints the crawler observed being called) return real functional content to an anonymous visitor — confirmed, high severity — or, only with `--auth-username`, to the authenticated test account — heuristic, needs manual verification the account isn't legitimately an admin. Uses the same soft-404-baseline technique as `discovery` so an SPA serving the same 200 shell everywhere doesn't false-positive. A confirmed finding's evidence includes the actual page title/heading retrieved — concrete proof of *what* was accessed, not just that *something* was |
| `open_redirect` | Injects an external canary URL into every discovered GET parameter that looks like it drives a redirect (by name or by its current value); only flags it when the server actually answers with a 3xx redirect pointing at that exact canary host — never merely because the payload is reflected in the body. Also tries a protocol-relative (`//host`) variant that some naive filters miss |
| `host_header_injection` | Sends one extra request to the target with the `Host` header replaced by a canary value, and confirms whether it's trusted and reflected back into the response body or a `Location` header — the classic setup for password-reset-link poisoning |
| `crlf_injection` | Injects an encoded CRLF sequence plus a marker header into every discovered GET parameter, and confirms exploitation only if that marker actually appears as a distinct HTTP response header — evidence the server decoded and spliced it into the raw response (CWE-113 / HTTP response splitting) |
| `subdomain_takeover` | Enumerates common subdomains for a `CNAME` pointing at a well-known third-party host (GitHub Pages, Heroku, AWS S3, Shopify, Fastly, Azure Web Apps); confirms an actual dangling/unclaimed resource by matching each provider's distinctive "nothing registered here" error page, not merely the CNAME's existence |
| `cache_poisoning` | Passive/heuristic, like `csrf`'s default mode: flags the two structural preconditions for web cache poisoning — an unkeyed `X-Forwarded-Host` header reflected into the response, and the response looking cacheable — from a single request. Deliberately does not attempt to actually poison a shared cache (that would risk serving injected content to real visitors); reported as a heuristic finding needing manual confirmation a shared cache sits in front of the response |

### Local-scan modules (`cyberlens scan-local`)

| Module | Checks |
|---|---|
| `local_secrets` | Hardcoded secrets in source files, using the same pattern list as `secrets`/`storage` |
| `env_exposure` | A `.env`-style file present at the project root but not excluded by `.gitignore` |
| `dangerous_js` | `eval()`, `new Function()`, direct `innerHTML` assignment, `dangerouslySetInnerHTML`, `document.write()`, and `child_process.exec()`/`execSync()` usage in JS/TS/JSX/TSX/Vue source |
| `local_sri` | Same missing-SRI check as `sri`, but against local HTML files — no network |
| `dependencies` | Parses `package-lock.json`/`requirements.txt`/`Pipfile.lock`/`composer.lock` and checks each package version against the public [OSV.dev](https://osv.dev) advisory database — the only network traffic any local scanner sends, and only about public package metadata, never your code. Lockfiles always resolve to an exact version; a `requirements.txt` entry with a range (`fastapi>=0.115,<1.0`) or no specifier at all can't be — reported separately as "present but not exactly pinned" rather than silently skipped |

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

**Full endpoint/form listing.** The report's "Discovered Endpoints" section lists every
path/URL `discovery`/`crawler` confirmed reachable and every form `crawler` found (page,
action, method, fields) in full — not a truncated summary — so you can see exactly what
was probed, not just what turned out to be a finding.

**Safety boundary — GET is always safe to test, POST requires `--active-forms`.**
GET requests are conventionally side-effect-free per HTTP semantics, so `xss`, `sqli`,
`ssti`, `command_injection`, `nosql_injection`, `ldap_injection`, `param_fuzzing`, `lfi`,
and `ssrf` always test GET query parameters and GET forms. POST forms found by `crawler` are listed
(method, action, fields) in its summary finding but are **never** submitted unless you
pass `--active-forms` — doing so automatically could trigger real actions (account
changes, payments, deletions) on a live target. Enabling it prints a distinct disclaimer
and requires its own confirmation (or `--confirm-active-forms`), separate from the
general authorization confirmation. `account_creation` is entirely gated behind
`--active-forms` (it has no GET-only mode at all, since registering an account is
inherently a POST) and additionally makes at most one attempt, skipping entirely if the
form is CAPTCHA-protected. `csrf` only submits anything when **both** `--active-forms`
and `--auth-username` are given — a meaningful active CSRF PoC needs a real authenticated
session to forge against, not just permission to send POSTs; with only `--active-forms`
(no login), it stays passive/structural, same as with neither flag.

**Still out of scope:** mass-assignment probing, time-based blind injection
(SQLi/command/LDAP — deliberately skipped as too noisy/slow for an automated scan; see
each module's docstring), and true HTTP request smuggling (proving a TE/CL framing
desync needs raw socket-level control over an HTTP/1.1 connection that httpx's request
model doesn't expose, plus differential timing against the target's *front-end*
infrastructure specifically — a materially different, riskier technique than the
single-request confirmations every other injection scanner here uses). Natural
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
├── scanners/                # One module per live-target check category (see table above)
├── local/                   # `scan-local` mode: filesystem-based context/engine + local scanners
│   ├── base.py                # LocalScanContext/LocalBaseScanner (no httpx target — a file list)
│   ├── engine.py               # Walks the project once, dispatches selected local scanners
│   └── scanners/                 # local_secrets, env_exposure, dangerous_js, local_sri, dependencies
└── reporting/
    ├── templates/report.html.j2  # Jinja2 report template (PDF renders this same HTML via WeasyPrint)
    ├── templates/report.md.j2     # Jinja2 report template for --format md
    ├── static/report.css           # Print/PDF styling
    └── generator.py                  # Renders PDF/HTML/Markdown/JSON/SARIF (target is a URL or a
                                       # local path — the template only ever displays it as text)
```

Scanners run in three staged batches so `discovery`/`crawler` can populate found
endpoints/pages/forms before the scanners that target them run:
`(recon, headers, tls, storage, clickjacking, email_security, waf, infra_exposure, dns_hardening)`
→ `(discovery, crawler)` →
`(jwt, secrets, websocket, xss, sqli, sri, csrf, ssti, command_injection, nosql_injection, ldap_injection, xxe, param_fuzzing, account_creation, idor, bfla, ssrf, lfi)`.
A scanner that raises is caught by the engine and recorded as a non-fatal
`ScanResult.errors` entry instead of aborting the scan — this is how having *no*
Playwright browser installed at all degrades gracefully for `storage`/`clickjacking`/`xss`
(any subset of Chromium/Firefox/WebKit being installed is enough to run them; see
`core/browsers.py`).

`scan-local` uses a separate, single-stage engine (`local/engine.py`): it walks the
project directory once (skipping `.git`/`node_modules`/`venv`/build-output directories),
then runs every selected local scanner concurrently against the resulting file list —
there's no multi-stage dependency chain since local scanners don't discover new files for
each other the way `discovery`/`crawler` feed the live-target scanners.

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
