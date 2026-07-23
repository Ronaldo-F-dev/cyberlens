import httpx

from cyberlens.local.base import LocalScanContext
from cyberlens.local.scanners.secrets import LocalSecretsScanner


async def test_hardcoded_stripe_key_flagged(tmp_path):
    source = tmp_path / "config.py"
    source.write_text("STRIPE_KEY = 'sk_live_4eC39HqLyjWDarjtT1zdp7dc'\n")

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[source], client=client)
        output = await LocalSecretsScanner().run(ctx)

    finding = next(f for f in output.findings if f.id == "local-secrets-stripe-secret-key")
    assert "config.py" in finding.evidence
    assert "sk_live_4eC39HqLyjWDarjtT1zdp7dc" not in finding.evidence


async def test_no_secrets_yields_passed_control(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("print('hello world')\n")

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[source], client=client)
        output = await LocalSecretsScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No hardcoded secrets found" for c in output.passed_controls)


async def test_binary_extension_skipped(tmp_path):
    source = tmp_path / "logo.png"
    source.write_bytes(b"AKIAIOSFODNN7EXAMPLE")

    async with httpx.AsyncClient() as client:
        ctx = LocalScanContext(root=tmp_path, files=[source], client=client)
        output = await LocalSecretsScanner().run(ctx)

    assert not output.findings
