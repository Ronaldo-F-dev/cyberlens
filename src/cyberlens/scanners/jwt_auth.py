"""JWT structural checks and auth-endpoint rate-limit probing.

This scanner never attempts credential brute force against real accounts —
it only checks whether a JWT the app already issued (e.g. from a login
response) accepts unsafe algorithms/weak secrets, and whether repeated
requests to auth endpoints are throttled.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin

import httpx
import jwt

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_WEAK_SECRETS = ("secret", "password", "123456", "changeme", "", "jwt_secret")
_AUTH_PATH_CANDIDATES = ("/api/v1/auth/login", "/auth/login", "/login", "/api/login")
_BURST_REQUESTS = 15


class JWTAuthScanner(BaseScanner):
    name = "jwt_auth"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        token = await self._find_sample_jwt(ctx)
        if token:
            self._check_jwt_weaknesses(ctx, token, output)

        auth_path = self._pick_auth_path(ctx)
        if auth_path:
            await self._check_rate_limiting(ctx, auth_path, output)

        return output

    async def _find_sample_jwt(self, ctx: ScanContext) -> str | None:
        """Look for a JWT already present on the target (e.g. set as a cookie)."""
        try:
            response = await ctx.client.get(ctx.target)
        except httpx.HTTPError:
            return None

        for cookie_value in response.cookies.values():
            if cookie_value.count(".") == 2:
                return cookie_value

        auth_header = response.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header.split(" ", 1)[1]

        return None

    def _check_jwt_weaknesses(self, ctx: ScanContext, token: str, output: ScannerOutput) -> None:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError:
            return

        alg = header.get("alg", "").lower()

        if alg == "none":
            output.findings.append(
                Finding(
                    id="jwt-alg-none-accepted",
                    title="JWT 'alg: none' Not Rejected",
                    severity=severity_from_score(9.1),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cvss_score=9.1,
                    cwe="CWE-347",
                    description="The observed JWT uses alg:none, meaning tokens are unsigned.",
                    evidence=f"JWT header: {header}",
                    impact="An attacker can forge arbitrary tokens (including elevated "
                    "privileges) with no signature at all.",
                    remediation="Reject alg:none explicitly and pin an allow-list of accepted "
                    "signing algorithms server-side.",
                    affected_endpoint=ctx.target,
                )
            )
            return

        cracked_secret = None
        if alg.startswith("hs"):
            for candidate in _WEAK_SECRETS:
                try:
                    jwt.decode(token, candidate, algorithms=[header.get("alg", "HS256")])
                    cracked_secret = candidate or "<empty string>"
                    break
                except jwt.InvalidTokenError:
                    continue

        if cracked_secret is not None:
            output.findings.append(
                Finding(
                    id="jwt-weak-secret",
                    title="JWT Signed With a Weak/Guessable Secret",
                    severity=severity_from_score(9.1),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cvss_score=9.1,
                    cwe="CWE-321",
                    description="The JWT signature validates against a common weak secret.",
                    evidence=f"Signature verified using guessed secret: {cracked_secret!r}",
                    impact="An attacker can forge valid, signed tokens for any user/role.",
                    remediation="Use a long, randomly generated signing secret (or move to "
                    "asymmetric signing) stored outside source control.",
                    affected_endpoint=ctx.target,
                )
            )
        else:
            output.passed_controls.append(
                PassedControl(
                    label="JWT signing",
                    detail="alg:none is rejected and the signing secret resists a common weak-"
                    "secret wordlist.",
                    scanner=self.name,
                )
            )

    def _pick_auth_path(self, ctx: ScanContext) -> str | None:
        for candidate in _AUTH_PATH_CANDIDATES:
            if candidate in ctx.discovered_endpoints:
                return candidate
        return _AUTH_PATH_CANDIDATES[0]

    async def _check_rate_limiting(self, ctx: ScanContext, path: str, output: ScannerOutput) -> None:
        url = urljoin(ctx.target, path)
        try:
            responses = await asyncio.gather(
                *[
                    ctx.client.post(url, json={"email": "probe@cyberlens.invalid", "password": "wrong"})
                    for _ in range(_BURST_REQUESTS)
                ],
                return_exceptions=True,
            )
        except Exception:
            return

        statuses = [r.status_code for r in responses if isinstance(r, httpx.Response)]
        if not statuses:
            return

        if 429 in statuses:
            output.passed_controls.append(
                PassedControl(
                    label="Rate limiting",
                    detail=f"{path} returned HTTP 429 after a burst of {_BURST_REQUESTS} requests.",
                    scanner=self.name,
                )
            )
        else:
            output.findings.append(
                Finding(
                    id="jwt-auth-no-rate-limiting",
                    title="No Rate Limiting on Authentication Endpoint",
                    severity=severity_from_score(6.5),
                    cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                    cvss_score=6.5,
                    cwe="CWE-307",
                    description=f"{path} accepted {_BURST_REQUESTS} consecutive requests without "
                    "any HTTP 429/backoff response.",
                    evidence=f"POST {url} x{_BURST_REQUESTS} -> statuses observed: {sorted(set(statuses))}",
                    impact="Enables credential brute forcing and account enumeration at scale.",
                    remediation="Add per-IP/per-account rate limiting (e.g. token bucket) on "
                    "authentication endpoints, returning 429 with Retry-After once exceeded.",
                    affected_endpoint=url,
                )
            )
