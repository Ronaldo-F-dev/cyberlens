"""GraphQL field-level authorization bypass: uses the schema introspection
already exposes (see discovery.py's own introspection check) to find Query
fields that look sensitive — `users`, `orders`, `payments`, an admin-ish
name, ... — and queries one of them with a completely anonymous request
(no session, no cookies, this scanner's own fresh client). A field that
returns real data to an anonymous caller, rather than a GraphQL error, is
broken access control at the field level — the GraphQL-native counterpart
to bfla.py's REST-endpoint check, with the same kind of concrete proof
(core/proof_snippet.py extracts an actual value from the response, not
just "a response came back").

Only ever queries — never mutates. GraphQL's own query/mutation
distinction plays the same role HTTP's GET/POST distinction plays
elsewhere in this tool: a query is conventionally read-only, so this
needs no `--active-forms` gate; mutation fields are never touched, no
matter how interesting their names look.

Does nothing if introspection is disabled: this tool won't blindly guess
field/selection-set shapes it can't see, the same restraint idor.py shows
by skipping UUID-keyed resources it has no real signal about.
"""

from __future__ import annotations

import json
import re

import httpx

from cyberlens.core.cvss import severity_from_score
from cyberlens.core.models import Finding, PassedControl
from cyberlens.core.proof_snippet import extract_json_pii
from cyberlens.scanners.base import BaseScanner, ScanContext, ScannerOutput
from cyberlens.scanners.discovery import GRAPHQL_PATHS

_TIMEOUT_SECONDS = 10.0
_MAX_FIELDS_TESTED = 8
_MAX_SUBFIELDS = 5

_SENSITIVE_FIELD_RE = re.compile(
    r"admin|manage|internal|staff|user|account|order|payment|secret|apikey|api_key|"
    r"customer|employee|invoice|subscription",
    re.IGNORECASE,
)

_SCHEMA_QUERY = {
    "query": """
    query {
      __schema {
        queryType { name }
        types {
          name
          kind
          fields {
            name
            type {
              name kind
              ofType {
                name kind
                ofType {
                  name kind
                  ofType { name kind }
                }
              }
            }
          }
        }
      }
    }
    """
}


class GraphQLAuthzScanner(BaseScanner):
    name = "graphql_authz"

    async def run(self, ctx: ScanContext) -> ScannerOutput:
        output = ScannerOutput()

        async with httpx.AsyncClient(timeout=_TIMEOUT_SECONDS, follow_redirects=True) as client:
            for path in GRAPHQL_PATHS:
                url = f"{ctx.target.rstrip('/')}{path}"
                schema = await self._fetch_schema(client, url)
                if schema is None:
                    continue

                candidates = _select_sensitive_fields(schema)
                if not candidates:
                    output.passed_controls.append(
                        PassedControl(
                            label="No sensitive-looking GraphQL query fields to test",
                            detail=f"Introspection on {url} succeeded, but no query field "
                            "name matched a sensitive-data heuristic.",
                            scanner=self.name,
                        )
                    )
                    return output

                for field_name, query in candidates[:_MAX_FIELDS_TESTED]:
                    finding = await self._test_field(client, url, field_name, query)
                    if finding:
                        output.findings.append(finding)

                if not output.findings:
                    output.passed_controls.append(
                        PassedControl(
                            label="No GraphQL field-level authorization bypass confirmed",
                            detail=f"Tested {min(len(candidates), _MAX_FIELDS_TESTED)} "
                            f"sensitive-looking query field(s) on {url} anonymously; none "
                            "returned data without authorization.",
                            scanner=self.name,
                        )
                    )
                return output

        output.passed_controls.append(
            PassedControl(
                label="No GraphQL endpoint with introspection enabled found",
                detail=f"None of {', '.join(GRAPHQL_PATHS)} answered an introspection query.",
                scanner=self.name,
            )
        )
        return output

    async def _fetch_schema(self, client: httpx.AsyncClient, url: str) -> dict | None:
        try:
            response = await client.post(url, json=_SCHEMA_QUERY)
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        try:
            body = response.json()
        except json.JSONDecodeError:
            return None
        schema = body.get("data", {}).get("__schema") if isinstance(body, dict) else None
        if not schema or not schema.get("types"):
            return None
        return schema

    async def _test_field(
        self, client: httpx.AsyncClient, url: str, field_name: str, query: str
    ) -> Finding | None:
        try:
            response = await client.post(url, json={"query": query})
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            return None
        try:
            body = response.json()
        except json.JSONDecodeError:
            return None
        if not isinstance(body, dict):
            return None

        data = body.get("data") or {}
        value = data.get(field_name)
        if value in (None, [], {}):
            return None

        item = value[0] if isinstance(value, list) else value
        snippet = extract_json_pii(json.dumps(item)) if isinstance(item, dict) else None

        return self._finding(url, field_name, query, snippet)

    def _finding(self, url: str, field_name: str, query: str, snippet: str | None) -> Finding:
        score = 8.6 if snippet else 7.5
        evidence = f"POST {url} with `{query.strip()}` (no session/cookies) -> non-empty data returned."
        if snippet:
            evidence += f" Retrieved: {snippet} — concrete proof of real data returned anonymously."
        return Finding(
            id=f"graphql-field-authz-bypass-{field_name.lower()}",
            title=f"GraphQL Field-Level Authorization Bypass ('{field_name}')",
            severity=severity_from_score(score),
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=score,
            cwe="CWE-862",
            description=f"The GraphQL query field `{field_name}` at {url} returned real data "
            "to a completely anonymous request — no session, no cookies, no authentication "
            "header at all.",
            evidence=evidence,
            impact="Data that should require authentication/authorization is reachable by "
            "anyone who can reach the GraphQL endpoint, bypassing whatever access control "
            "the rest of the application enforces elsewhere.",
            remediation="Enforce authorization checks in every resolver, independent of "
            "whether the field is reachable only through a UI that itself enforces login — "
            "GraphQL's single endpoint means every field must defend itself.",
            affected_endpoint=url,
            poc_context={"url": url, "query": query},
        )


def _select_sensitive_fields(schema: dict) -> list[tuple[str, str]]:
    """Returns (field_name, query) for every Query-type field whose name looks
    sensitive and whose return type this scanner can build a safe, minimal
    selection set for (a bare scalar, or an object with at least one scalar
    sub-field) — skipping anything it would have to guess the shape of."""
    types_by_name = {t["name"]: t for t in schema.get("types", []) if t.get("name")}
    query_type_name = (schema.get("queryType") or {}).get("name")
    query_type = types_by_name.get(query_type_name)
    if not query_type:
        return []

    candidates: list[tuple[str, str]] = []
    for field in query_type.get("fields") or []:
        name = field.get("name", "")
        if not _SENSITIVE_FIELD_RE.search(name):
            continue

        return_name, return_kind = _unwrap_type(field.get("type"))
        if return_kind in ("SCALAR", "ENUM"):
            candidates.append((name, f"query {{ {name} }}"))
            continue
        if return_kind == "OBJECT":
            return_type = types_by_name.get(return_name)
            if not return_type:
                continue
            subfields = []
            for subfield in return_type.get("fields") or []:
                _, sub_kind = _unwrap_type(subfield.get("type"))
                if sub_kind in ("SCALAR", "ENUM"):
                    subfields.append(subfield["name"])
                if len(subfields) >= _MAX_SUBFIELDS:
                    break
            if subfields:
                candidates.append((name, f"query {{ {name} {{ {' '.join(subfields)} }} }}"))

    return candidates


def _unwrap_type(type_obj: dict | None) -> tuple[str | None, str | None]:
    """Returns (name, kind) of the innermost named type, unwrapping GraphQL's
    NON_NULL/LIST wrappers (which carry `name: None` and nest via `ofType`)."""
    depth = 0
    while type_obj and type_obj.get("name") is None and depth < 4:
        type_obj = type_obj.get("ofType")
        depth += 1
    if not type_obj:
        return None, None
    return type_obj.get("name"), type_obj.get("kind")
