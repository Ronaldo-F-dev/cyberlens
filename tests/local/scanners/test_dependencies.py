import json

import httpx
import respx

from cyberlens.local.base import LocalScanContext
from cyberlens.local.scanners.dependencies import OSV_BATCH_URL, DependencyScanner


@respx.mock
async def test_vulnerable_npm_dependency_flagged(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        )
    )
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-abcd-1234"}]}]}
        )
    )

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[lockfile], client=client)
        output = await DependencyScanner().run(ctx)

    finding = next(f for f in output.findings if "lodash" in f.id)
    assert "GHSA-abcd-1234" in finding.evidence


@respx.mock
async def test_no_vulnerable_dependencies_yields_passed_control(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests==2.31.0\n")
    respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(200, json={"results": [{}]}))

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[requirements], client=client)
        output = await DependencyScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No known-vulnerable dependencies" for c in output.passed_controls)


async def test_no_manifest_found_yields_passed_control(tmp_path):
    other = tmp_path / "app.py"
    other.write_text("print('hi')\n")

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[other], client=client)
        output = await DependencyScanner().run(ctx)

    assert not output.findings
    assert any(
        c.label == "No recognized dependency manifest found" for c in output.passed_controls
    )


@respx.mock
async def test_pipfile_lock_vulnerable_dependency_flagged(tmp_path):
    pipfile_lock = tmp_path / "Pipfile.lock"
    pipfile_lock.write_text(
        json.dumps({"default": {"django": {"version": "==2.2.0"}}, "develop": {}})
    )
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": [{"id": "PYSEC-2021-9"}]}]})
    )

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[pipfile_lock], client=client)
        output = await DependencyScanner().run(ctx)

    finding = next(f for f in output.findings if "django" in f.id)
    assert "PYSEC-2021-9" in finding.evidence


@respx.mock
async def test_osv_lookup_failure_handled_gracefully(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests==2.31.0\n")
    respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(500))

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[requirements], client=client)
        output = await DependencyScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "OSV.dev lookup skipped" for c in output.passed_controls)


async def test_requirements_txt_with_only_version_ranges_reported_not_missing(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("fastapi>=0.115,<1.0\nuvicorn[standard]>=0.30,<1.0\n")

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[requirements], client=client)
        output = await DependencyScanner().run(ctx)

    assert not output.findings
    assert not any(c.label == "No recognized dependency manifest found" for c in output.passed_controls)
    unpinned_control = next(c for c in output.passed_controls if c.label == "Some dependencies aren't exactly pinned")
    assert "fastapi" in unpinned_control.detail
    assert "uvicorn" in unpinned_control.detail


@respx.mock
async def test_requirements_txt_mixing_exact_pin_and_range(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("requests==2.31.0\nfastapi>=0.115,<1.0\n")
    respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(200, json={"results": [{}]}))

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[requirements], client=client)
        output = await DependencyScanner().run(ctx)

    assert any(c.label == "No known-vulnerable dependencies" for c in output.passed_controls)
    unpinned_control = next(c for c in output.passed_controls if c.label == "Some dependencies aren't exactly pinned")
    assert "fastapi" in unpinned_control.detail
    assert "requests" not in unpinned_control.detail
