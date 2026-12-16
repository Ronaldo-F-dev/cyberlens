"""Endpoint discovery: common sensitive paths plus OpenAPI/Swagger spec parsing.

Any endpoints this scanner confirms are fed into `ctx.discovered_endpoints` so
downstream scanners (jwt_auth, secrets, websocket) can target them directly
instead of guessing.

Many SPAs (React/Vue/Next.js) route every unknown path to the same shell page
with HTTP 200 instead of a real 404 ("soft 404"). A naive `status == 200`
check would then flag every sensitive path as "exposed". To avoid that, a
baseline request to a random, definitely-nonexistent path is fetched first;
a sensitive path only counts as genuinely present if its response actually
differs from that baseline (or the baseline itself was a real 404/40x).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from urllib.parse import urljoin

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl, Severity
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

# path -> (severity score, title, description, optional content marker substrings)
# When markers are given, the response body (lowercased) must contain at
# least one of them in addition to passing the soft-404 baseline check —
# extra protection against SPA shells that happen to differ slightly
# between routes without actually serving the sensitive content.
_SENSITIVE_PATHS: list[tuple[str, float, str, str, tuple[str, ...] | None]] = [
    ("/docs", 7.5, "API Documentation Exposed", "Interactive API documentation (Swagger UI/Redoc) is publicly reachable.", ("swagger", "redoc", "openapi")),
    ("/swagger", 7.5, "Swagger Specification Exposed", "The raw Swagger/OpenAPI specification is publicly reachable.", ("swagger", "redoc", "openapi")),
    ("/.env", 9.1, "Environment File Exposed", "A .env file (often containing secrets/credentials) is publicly reachable.", None),
    ("/.git/config", 7.5, "Git Repository Metadata Exposed", "The .git directory is publicly reachable, potentially allowing source code reconstruction.", ("[core]", "repositoryformatversion")),
    ("/admin", 4.3, "Admin Interface Reachable", "An administrative interface path responds without requiring authentication to be discovered.", None),
    ("/health", 2.0, "Health Check Endpoint Exposed", "A /health endpoint is publicly reachable and may leak server state/timing information.", None),
    ("/main.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code.", ('"sources"',)),
    ("/static/js/main.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code.", ('"sources"',)),
    ("/bundle.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code.", ('"sources"',)),
    ("/package-lock.json", 5.3, "Dependency Lockfile Exposed", "package-lock.json is publicly reachable, revealing the exact dependency tree (versions useful for finding known-vulnerable packages).", ('"lockfileversion"',)),
    ("/yarn.lock", 5.3, "Dependency Lockfile Exposed", "yarn.lock is publicly reachable, revealing the exact dependency tree.", ("# yarn lockfile",)),
    ("/composer.lock", 5.3, "Dependency Lockfile Exposed", "composer.lock is publicly reachable, revealing the exact PHP dependency tree.", ('"packages"', '"content-hash"')),
    ("/Pipfile.lock", 5.3, "Dependency Lockfile Exposed", "Pipfile.lock is publicly reachable, revealing the exact Python dependency tree.", ('"_meta"',)),
    ("/uploads/", 4.3, "Directory Listing Enabled", "Directory listing is enabled, exposing the contents of a directory.", ("index of /", "directory listing for", "parent directory")),
    ("/static/", 4.3, "Directory Listing Enabled", "Directory listing is enabled, exposing the contents of a directory.", ("index of /", "directory listing for", "parent directory")),
    ("/backup/", 4.3, "Directory Listing Enabled", "Directory listing is enabled, exposing the contents of a directory.", ("index of /", "directory listing for", "parent directory")),
    ("/files/", 4.3, "Directory Listing Enabled", "Directory listing is enabled, exposing the contents of a directory.", ("index of /", "directory listing for", "parent directory")),
    ("/actuator", 5.3, "Spring Boot Actuator Exposed", "The Spring Boot Actuator endpoint list is publicly reachable, revealing which management endpoints are enabled.", ("_links",)),
    ("/actuator/env", 8.2, "Spring Boot Actuator Environment Exposed", "The Spring Boot Actuator /env endpoint is publicly reachable, potentially leaking environment variables and configuration secrets.", ("propertysources", "activeprofiles")),
    ("/actuator/heapdump", 9.8, "Spring Boot Actuator Heap Dump Exposed", "The Spring Boot Actuator /heapdump endpoint is publicly reachable, allowing a full JVM memory dump download that commonly contains live credentials, session tokens, and other in-memory secrets.", None),
    ("/actuator/beans", 4.3, "Spring Boot Actuator Beans Exposed", "The Spring Boot Actuator /beans endpoint is publicly reachable, revealing the application's internal bean/component structure.", ("beans",)),
    ("/backup.sql", 9.1, "Database Backup File Exposed", "A database backup file is publicly reachable, likely exposing the full contents of the database.", None),
    ("/db.sql", 9.1, "Database Backup File Exposed", "A database backup file is publicly reachable, likely exposing the full contents of the database.", None),
    ("/backup.zip", 8.6, "Site Backup Archive Exposed", "A backup archive is publicly reachable, potentially exposing full source code and configuration.", None),
    ("/www.zip", 8.6, "Site Backup Archive Exposed", "A backup archive is publicly reachable, potentially exposing full source code and configuration.", None),
    ("/backup.tar.gz", 8.6, "Site Backup Archive Exposed", "A backup archive is publicly reachable, potentially exposing full source code and configuration.", None),
]

_OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/api-docs")
# Public: also used by scanners/graphql_authz.py, which probes the same endpoints
# for field-level authorization bypass once introspection reveals the schema.
GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/console")
_INTROSPECTION_QUERY = {"query": "query { __schema { types { name } } }"}
_LENGTH_TOLERANCE_BYTES = 32


class DiscoveryScanner(BaseScanner):
    name = "discovery"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        baseline = await self._fetch_soft_404_baseline(ctx)

        for path, score, title, description, markers in _SENSITIVE_PATHS:
            url = urljoin(ctx.target, path)
            response = await self._probe_genuine_response(ctx.client, url, baseline, markers)
            if response is not None:
                ctx.discovered_endpoints.add(path)
                output.findings.append(
                    Finding(
                        id=f"discovery-exposed-{path.strip('/').replace('/', '-') or 'root'}",
                        title=title,
                        severity=severity_from_score(score),
                        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        cvss_score=score,
                        cwe="CWE-200",
                        description=description,
                        evidence=f"GET {url} returned HTTP 200 with content distinct from the "
                        "site's not-found response.",
                        impact="Exposes internal structure/configuration that helps an attacker "
                        "plan further attacks against the discovered surface.",
                        remediation=f"Restrict or remove public access to {path} in production "
                        "(auth wall, IP allow-list, or delete the route entirely).",
                        affected_endpoint=url,
                        poc_context={"url": url},
                    )
                )

        await self._parse_openapi_spec(ctx, output)
        await self._check_graphql_introspection(ctx, output)
        await self._check_trace_method(ctx, output)
        await self._check_dangerous_methods(ctx, output)
        await self._check_robots_txt(ctx, output)

        if not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No sensitive paths exposed",
                    detail=f"None of {len(_SENSITIVE_PATHS)} commonly sensitive paths were reachable.",
                    scanner=self.name,
                )
            )

        return output

    async def _parse_openapi_spec(self, ctx: ScanContext, output: ScannerOutput) -> None:
        for path in _OPENAPI_PATHS:
            url = urljoin(ctx.target, path)
            try:
                response = await ctx.client.get(url)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            try:
                spec = response.json()
            except json.JSONDecodeError:
                continue
            if "paths" not in spec:
                continue

            endpoints = list(spec.get("paths", {}).keys())
            ctx.discovered_endpoints.update(endpoints)
            ctx.tech_fingerprint["openapi_endpoint_count"] = str(len(endpoints))

            output.findings.append(
                Finding(
                    id="discovery-openapi-full-schema",
                    title="Full API Schema Exposed via OpenAPI Specification",
                    severity=severity_from_score(7.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=7.5,
                    cwe="CWE-200",
                    description=f"The OpenAPI specification at {path} is publicly accessible and "
                    f"documents {len(endpoints)} endpoints, including request/response schemas "
                    "and authentication methods.",
                    evidence=f"GET {url} — HTTP 200, {len(endpoints)} paths documented.",
                    impact="Gives an attacker a complete map of the attack surface, drastically "
                    "easing the development of targeted exploits against every documented endpoint.",
                    remediation="Disable the OpenAPI/Swagger spec route in production, or restrict "
                    "it to authenticated internal users / an IP allow-list.",
                    affected_endpoint=url,
                )
            )
            return

    async def _check_graphql_introspection(self, ctx: ScanContext, output: ScannerOutput) -> None:
        for path in GRAPHQL_PATHS:
            url = urljoin(ctx.target, path)
            try:
                response = await ctx.client.post(url, json=_INTROSPECTION_QUERY)
            except httpx.HTTPError:
                continue
            if response.status_code != 200:
                continue
            try:
                body = response.json()
            except json.JSONDecodeError:
                continue
            types = body.get("data", {}).get("__schema", {}).get("types") if isinstance(body, dict) else None
            if not types:
                continue

            ctx.discovered_endpoints.add(path)
            output.findings.append(
                Finding(
                    id="discovery-graphql-introspection",
                    title="GraphQL Introspection Enabled",
                    severity=severity_from_score(6.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    cvss_score=6.5,
                    cwe="CWE-200",
                    description=f"The GraphQL endpoint at {path} answers introspection queries, "
                    f"revealing {len(types)} schema types.",
                    evidence=f"POST {url} with an introspection query returned "
                    f"{len(types)} schema types.",
                    impact="Exposes the complete GraphQL schema (queries, mutations, field "
                    "names, types), giving an attacker a full map of the API's data model.",
                    remediation="Disable introspection in production (e.g. via the GraphQL "
                    "server's introspection flag), or require authentication for schema access.",
                    affected_endpoint=url,
                )
            )
            return

    async def _fetch_soft_404_baseline(self, ctx: ScanContext) -> dict | None:
        """Fetch a random, definitely-nonexistent path to learn what "not found" looks like.

        Returns None if the baseline request itself fails outright (in which
        case every path is judged on status code alone, same as before).
        """
        probe_path = f"/cyberlens-nonexistent-{uuid.uuid4().hex[:12]}"
        try:
            response = await ctx.client.get(urljoin(ctx.target, probe_path))
        except httpx.HTTPError:
            return None
        return {
            "status_code": response.status_code,
            "length": len(response.content),
            "hash": hashlib.sha256(response.content).hexdigest(),
        }

    async def _probe_genuine_response(
        self,
        client: httpx.AsyncClient,
        url: str,
        baseline: dict | None,
        markers: tuple[str, ...] | None,
    ) -> httpx.Response | None:
        """Return the response if `url` looks genuinely present, else None.

        A path only counts as present if it returns HTTP 200 and — when the
        target's baseline "not found" response is itself also a 200 (a soft
        404/SPA shell) — its body is meaningfully different from that
        baseline. If `markers` are given, at least one must appear in the
        (lowercased) body too.
        """
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None

        if baseline is not None and baseline["status_code"] == 200:
            body_hash = hashlib.sha256(response.content).hexdigest()
            if body_hash == baseline["hash"]:
                return None
            if abs(len(response.content) - baseline["length"]) < _LENGTH_TOLERANCE_BYTES:
                return None

        if markers and not any(marker in response.text.lower() for marker in markers):
            return None

        return response

    async def _check_trace_method(self, ctx: ScanContext, output: ScannerOutput) -> None:
        try:
            response = await ctx.client.request("TRACE", ctx.target)
        except httpx.HTTPError:
            return

        if response.status_code == 200 and "TRACE" in response.text.upper():
            output.findings.append(
                Finding(
                    id="discovery-trace-method-enabled",
                    title="HTTP TRACE Method Enabled",
                    severity=severity_from_score(4.3),
                    cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                    cvss_score=4.3,
                    cwe="CWE-16",
                    description="The server accepts the HTTP TRACE method and echoes the "
                    "request back in the response.",
                    evidence=f"TRACE {ctx.target} -> HTTP {response.status_code}, request echoed "
                    "back in body.",
                    impact="Enables Cross-Site Tracing (XST), which can be combined with other "
                    "vulnerabilities to read HttpOnly cookies or other request headers.",
                    remediation="Disable the TRACE method at the web server/proxy level.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="TRACE method disabled",
                    detail=f"TRACE {ctx.target} did not return an echoed request body.",
                    scanner=self.name,
                )
            )

    async def _check_dangerous_methods(self, ctx: ScanContext, output: ScannerOutput) -> None:
        try:
            response = await ctx.client.request("OPTIONS", ctx.target)
        except httpx.HTTPError:
            return

        allow_header = response.headers.get("allow", "")
        allowed_methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
        dangerous = allowed_methods & {"PUT", "DELETE", "CONNECT"}

        if dangerous:
            score = 5.3
            output.findings.append(
                Finding(
                    id="discovery-dangerous-http-methods",
                    title="Dangerous HTTP Methods Advertised",
                    severity=severity_from_score(score),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cvss_score=score,
                    cwe="CWE-16",
                    description=f"The server advertises support for {', '.join(sorted(dangerous))} "
                    "via the Allow header.",
                    evidence=f"OPTIONS {ctx.target} -> Allow: {allow_header}",
                    impact="If actually enabled (rather than just advertised) on write-capable "
                    "routes, PUT/DELETE can allow unauthorized file upload/modification/deletion, "
                    "and CONNECT can enable proxying through the server.",
                    remediation="Restrict the Allow header / actual method handling to only the "
                    "methods each route genuinely needs; disable PUT/DELETE/CONNECT globally "
                    "unless explicitly required and authenticated.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="No dangerous HTTP methods advertised",
                    detail=f"OPTIONS {ctx.target} -> Allow: {allow_header or '(absent)'}",
                    scanner=self.name,
                )
            )

    async def _check_robots_txt(self, ctx: ScanContext, output: ScannerOutput) -> None:
        url = urljoin(ctx.target, "/robots.txt")
        try:
            response = await ctx.client.get(url)
        except httpx.HTTPError:
            return
        if response.status_code != 200:
            return

        disallowed = [
            line.split(":", 1)[1].strip()
            for line in response.text.splitlines()
            if line.lower().startswith("disallow:") and line.split(":", 1)[1].strip() not in ("", "/")
        ]
        if not disallowed:
            return

        ctx.discovered_endpoints.update(disallowed)
        output.findings.append(
            Finding(
                id="discovery-robots-txt-disclosure",
                title="robots.txt Discloses Internal Paths",
                severity=Severity.INFO,
                description=f"robots.txt lists {len(disallowed)} Disallow entries, which "
                "reveals paths the site owner considers sensitive enough to hide from search "
                "engines (but which are still publicly reachable).",
                evidence=f"GET {url} -> Disallow entries: {', '.join(disallowed[:15])}"
                + (" ..." if len(disallowed) > 15 else ""),
                impact="robots.txt is a convention respected by well-behaved crawlers only — "
                "it provides a ready-made list of paths for an attacker to check first.",
                remediation="Don't rely on robots.txt to hide sensitive paths; enforce real "
                "authentication/authorization on them instead.",
                affected_endpoint=url,
            )
        )
