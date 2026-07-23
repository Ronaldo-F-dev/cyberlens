"""Detects commonly exposed infrastructure/admin services on the target host:
Elasticsearch, Kibana, Grafana, Prometheus, RabbitMQ Management, Docker API,
Kubernetes Dashboard, MinIO Console, and Jenkins (all fingerprinted over
HTTP on their default ports), plus Redis (which isn't HTTP, checked via a
raw TCP PING).

Probes the target's own hostname on each service's well-known default
port — never a different host — so this stays within the same
authorization boundary as the rest of the scan. A closed/filtered port
just fails to connect and is silently skipped, same as any other
unreachable check in this tool.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput

_PROBE_TIMEOUT = httpx.Timeout(connect=4.0, read=4.0, write=4.0, pool=4.0)
_REDIS_TIMEOUT = 4.0

# (name, port, path, cwe, cvss_score, response_matcher)
_HTTP_SERVICES: list[tuple[str, int, str, str, float, "callable"]] = [
    (
        "Elasticsearch",
        9200,
        "/",
        "CWE-306",
        8.6,
        lambda r: r.status_code == 200 and '"cluster_name"' in r.text,
    ),
    (
        "Kibana",
        5601,
        "/app/kibana",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "kibana" in r.text.lower(),
    ),
    (
        "Grafana",
        3000,
        "/login",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "grafana" in r.text.lower(),
    ),
    (
        "Prometheus",
        9090,
        "/graph",
        "CWE-200",
        5.3,
        lambda r: r.status_code == 200 and "prometheus" in r.text.lower(),
    ),
    (
        "RabbitMQ Management",
        15672,
        "/",
        "CWE-306",
        6.5,
        lambda r: r.status_code == 200 and "rabbitmq" in r.text.lower(),
    ),
    (
        "Docker API",
        2375,
        "/version",
        "CWE-306",
        9.8,
        lambda r: r.status_code == 200 and '"apiversion"' in r.text.lower(),
    ),
    (
        "Kubernetes Dashboard",
        30000,
        "/",
        "CWE-306",
        8.6,
        lambda r: r.status_code == 200 and "kubernetes" in r.text.lower(),
    ),
    (
        "MinIO Console",
        9001,
        "/",
        "CWE-306",
        7.5,
        lambda r: r.status_code == 200 and "minio" in r.text.lower(),
    ),
    (
        "Jenkins",
        8080,
        "/login",
        "CWE-306",
        7.5,
        lambda r: r.status_code == 200
        and ("jenkins" in r.text.lower() or "x-jenkins" in {h.lower() for h in r.headers}),
    ),
]


class InfraExposureScanner(BaseScanner):
    name = "infra_exposure"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()
        parsed = urlparse(ctx.target)
        hostname = parsed.hostname
        scheme = parsed.scheme or "http"
        if not hostname:
            return output

        async with httpx.AsyncClient(
            timeout=_PROBE_TIMEOUT, verify=False, follow_redirects=False
        ) as client:
            results = await asyncio.gather(
                *[
                    self._check_http_service(client, scheme, hostname, name, port, path, cwe, score, matcher)
                    for name, port, path, cwe, score, matcher in _HTTP_SERVICES
                ],
                return_exceptions=True,
            )

        for finding in results:
            if isinstance(finding, Finding):
                output.findings.append(finding)

        redis_finding = await self._check_redis(hostname)
        if redis_finding:
            output.findings.append(redis_finding)

        if not output.findings:
            output.passed_controls.append(
                PassedControl(
                    label="No exposed infrastructure services detected",
                    detail=f"None of {len(_HTTP_SERVICES) + 1} common admin/data-store "
                    "services responded on their default ports.",
                    scanner=self.name,
                )
            )

        return output

    async def _check_http_service(
        self,
        client: httpx.AsyncClient,
        scheme: str,
        hostname: str,
        name: str,
        port: int,
        path: str,
        cwe: str,
        score: float,
        matcher,
    ) -> Finding | None:
        url = f"{scheme}://{hostname}:{port}{path}"
        try:
            response = await client.get(url)
        except httpx.HTTPError:
            return None

        if not matcher(response):
            return None

        return Finding(
            id=f"infra-exposed-{name.lower().replace(' ', '-')}",
            title=f"{name} Exposed on Default Port",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            cvss_score=score,
            cwe=cwe,
            description=f"{name} is reachable on its default port ({port}) without an "
            "authentication wall in front of it.",
            evidence=f"GET {url} -> HTTP {response.status_code}, response matched a "
            f"{name} fingerprint.",
            impact=f"An exposed {name} instance typically allows unauthenticated read "
            "(and often write/admin) access to its data or control plane.",
            remediation=f"Restrict {name} to internal networks only (firewall/VPC "
            "rules), and require authentication in front of it if it must be reachable "
            "externally.",
            affected_endpoint=url,
        )

    async def _check_redis(self, hostname: str) -> Finding | None:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(hostname, 6379), timeout=_REDIS_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            writer.write(b"PING\r\n")
            await writer.drain()
            response = await asyncio.wait_for(reader.read(64), timeout=_REDIS_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        finally:
            writer.close()

        if not response.startswith((b"+PONG", b"-NOAUTH")):
            return None
        if response.startswith(b"-NOAUTH"):
            return None  # auth is actually required — not exposed

        score = 8.6
        return Finding(
            id="infra-exposed-redis",
            title="Redis Exposed on Default Port Without Authentication",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            cvss_score=score,
            cwe="CWE-306",
            description="Redis on port 6379 responds to commands without requiring "
            "authentication.",
            evidence=f"PING sent to {hostname}:6379 -> {response!r}",
            impact="An attacker can read/write all data in Redis, and in many "
            "configurations abuse CONFIG SET to write arbitrary files (a common path "
            "to remote code execution).",
            remediation="Require authentication (requirepass / ACLs) and restrict "
            "network access to Redis to trusted internal hosts only.",
            affected_endpoint=f"{hostname}:6379",
        )
