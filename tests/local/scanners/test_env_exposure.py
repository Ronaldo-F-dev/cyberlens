from cyberlens.local.base import LocalScanContext
from cyberlens.local.scanners.env_exposure import EnvExposureScanner


async def test_env_file_without_gitignore_flagged(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=abc123\n")

    ctx = LocalScanContext(root=tmp_path, files=[env_file])
    output = await EnvExposureScanner().run(ctx)

    assert any(f.id == "local-env-file-not-gitignored" for f in output.findings)


async def test_env_file_gitignored_passes(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=abc123\n")
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text(".env\nnode_modules/\n")

    ctx = LocalScanContext(root=tmp_path, files=[env_file, gitignore])
    output = await EnvExposureScanner().run(ctx)

    assert not output.findings
    assert any(c.label == ".env excluded from version control" for c in output.passed_controls)


async def test_env_file_matched_by_wildcard_gitignore_passes(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=abc123\n")
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text(".env*\n")

    ctx = LocalScanContext(root=tmp_path, files=[env_file, gitignore])
    output = await EnvExposureScanner().run(ctx)

    assert not output.findings


async def test_no_env_file_yields_passed_control(tmp_path):
    other = tmp_path / "app.py"
    other.write_text("print('hi')\n")

    ctx = LocalScanContext(root=tmp_path, files=[other])
    output = await EnvExposureScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No .env file present" for c in output.passed_controls)
