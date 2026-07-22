"""Endpoint discovery: common sensitive paths plus OpenAPI/Swagger spec parsing.

Any endpoints this scanner confirms are fed into `ctx.discovered_endpoints` so
downstream scanners (jwt_auth, secrets, websocket) can target them directly
instead of guessing.
"""

from __future__ import annotations

import json
from urllib.parse import urljoin

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

# path -> (severity score, title, description)
_SENSITIVE_PATHS: list[tuple[str, float, str, str]] = [
    ("/docs", 7.5, "API Documentation Exposed", "Interactive API documentation (Swagger UI/Redoc) is publicly reachable."),
    ("/swagger", 7.5, "Swagger Specification Exposed", "The raw Swagger/OpenAPI specification is publicly reachable."),
    ("/swagger.json", 7.5, "Swagger Specification Exposed", "The raw Swagger/OpenAPI specification is publicly reachable."),
    ("/openapi.json", 7.5, "OpenAPI Specification Exposed", "The raw OpenAPI specification is publicly reachable."),
    ("/.env", 9.1, "Environment File Exposed", "A .env file (often containing secrets/credentials) is publicly reachable."),
    ("/.git/config", 7.5, "Git Repository Metadata Exposed", "The .git directory is publicly reachable, potentially allowing source code reconstruction."),
    ("/admin", 4.3, "Admin Interface Reachable", "An administrative interface path responds without requiring authentication to be discovered."),
    ("/health", 2.0, "Health Check Endpoint Exposed", "A /health endpoint is publicly reachable and may leak server state/timing information."),
    ("/main.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code."),
    ("/static/js/main.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code."),
    ("/bundle.js.map", 5.3, "JavaScript Source Map Exposed", "A source map file is publicly reachable, allowing reconstruction of original (pre-bundled) source code."),
]

_OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/api-docs")
_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/console")
_INTROSPECTION_QUERY = {"query": "query { __schema { types { name } } }"}


class DiscoveryScanner(BaseScanner):
    name = "discovery"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        for path, score, title, description in _SENSITIVE_PATHS:
            url = urljoin(ctx.target, path)
            reachable = await _is_reachable(ctx.client, url)
            if reachable:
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
                        evidence=f"GET {url} returned HTTP 200.",
                        impact="Exposes internal structure/configuration that helps an attacker "
                        "plan further attacks against the discovered surface.",
                        remediation=f"Restrict or remove public access to {path} in production "
                        "(auth wall, IP allow-list, or delete the route entirely).",
                        affected_endpoint=url,
                    )
                )

        await self._parse_openapi_spec(ctx, output)
        await self._check_graphql_introspection(ctx, output)
        await self._check_trace_method(ctx, output)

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
        for path in _GRAPHQL_PATHS:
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


async def _is_reachable(client: httpx.AsyncClient, url: str) -> bool:
    try:
        response = await client.get(url)
    except httpx.HTTPError:
        return False
    return response.status_code == 200
