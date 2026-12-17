"""GraphQL query-batching abuse: many GraphQL servers accept an array of
query objects in a single HTTP POST body ("batching"), executing each one
server-side and returning an array of results. A rate limiter or WAF that
counts HTTP requests sees exactly one request — it has no visibility into
how many GraphQL queries (or, in a real attack, login/OTP-verification/
password-reset mutation attempts) actually executed inside it. If the
target accepts a very large batch, that's a concrete amplification/
rate-limit-bypass path, independent of whatever mutation shapes exist.

Only ever queries `{ __typename }` — the one field every GraphQL schema
resolves with zero authorization logic and zero side effects — so this
proves batching itself is effectively unbounded without guessing a real
query/mutation shape or touching any real data. GET-only in spirit (no
`--active-forms` gate needed): nothing here mutates state.
"""

from __future__ import annotations

import json

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput
from cyberlens.scanners.discovery import GRAPHQL_PATHS

_TIMEOUT_SECONDS = 10.0
_BATCH_SIZE = 50
_PROBE_QUERY = {"query": "{ __typename }"}


class GraphQLBatchingScanner(BaseScanner):
    name = "graphql_batching"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, follow_redirects=True) as client:
            for path in GRAPHQL_PATHS:
                url = f"{ctx.target.rstrip('/')}{path}"
                if not await self._endpoint_responds(client, url):
                    continue

                executed = await self._executed_batch_size(client, url)
                if executed >= _BATCH_SIZE:
                    output.findings.append(self._finding(url, executed))
                else:
                    output.passed_controls.append(
                        PassedControl(
                            label="GraphQL query batching is limited",
                            detail=f"{url} executed only {executed} of {_BATCH_SIZE} queries "
                            "sent in a single batched request.",
                            scanner=self.name,
                        )
                    )
                return output

        output.passed_controls.append(
            PassedControl(
                label="GraphQL query batching not performed",
                detail=f"None of {', '.join(GRAPHQL_PATHS)} answered a GraphQL query.",
                scanner=self.name,
            )
        )
        return output

    async def _endpoint_responds(self, client: httpx.AsyncClient, url: str) -> bool:
        try:
            response = await client.post(url, json=_PROBE_QUERY)
        except httpx.HTTPError:
            return False
        if response.status_code != 200:
            return False
        try:
            body = response.json()
        except json.JSONDecodeError:
            return False
        return isinstance(body, dict) and (body.get("data") or {}).get("__typename") is not None

    async def _executed_batch_size(self, client: httpx.AsyncClient, url: str) -> int:
        try:
            response = await client.post(url, json=[_PROBE_QUERY] * _BATCH_SIZE)
        except httpx.HTTPError:
            return 0
        if response.status_code != 200:
            return 0
        try:
            body = response.json()
        except json.JSONDecodeError:
            return 0
        if not isinstance(body, list):
            return 0
        return sum(
            1
            for item in body
            if isinstance(item, dict) and (item.get("data") or {}).get("__typename") is not None
        )

    def _finding(self, url: str, executed: int) -> Finding:
        score = 6.5
        return Finding(
            id="graphql-unbounded-query-batching",
            title="GraphQL Query Batching Has No Limit",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            cvss_score=score,
            cwe="CWE-799",
            description=f"{url} executed all {executed} queries sent as a single batched "
            "array in one HTTP POST, with no visible limit on batch size.",
            evidence=f"POST {url} with an array of {_BATCH_SIZE} `{{ __typename }}` queries "
            f"-> {executed} of {_BATCH_SIZE} executed and returned.",
            impact="Any per-request rate limiter or WAF counting HTTP requests cannot see "
            "how many queries actually executed inside one request. A real attacker trades "
            "this harmless field for a login/OTP-verification/password-reset mutation to "
            "attempt hundreds of credential or code guesses per HTTP request, invisible to "
            "request-count-based rate limiting — and a large enough batch of expensive "
            "queries is also a resource-exhaustion vector on its own.",
            remediation="Cap the number of operations accepted in a single batched GraphQL "
            "request (most servers/frameworks expose this as a configuration option), and "
            "rate-limit by operation count rather than HTTP request count on any "
            "authentication-adjacent mutation.",
            affected_endpoint=url,
        )
