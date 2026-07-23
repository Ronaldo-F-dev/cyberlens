import pytest

from cyberlens.local.engine import run_local_scan


async def test_run_local_scan_walks_project_and_flags_env_file(tmp_path):
    (tmp_path / ".env").write_text("SECRET=abc\n")
    (tmp_path / "app.py").write_text("print('hi')\n")

    result = await run_local_scan(str(tmp_path), modules=["env_exposure"])

    assert result.target == str(tmp_path.resolve())
    assert any(f.id == "local-env-file-not-gitignored" for f in result.findings)


async def test_run_local_scan_skips_ignored_directories(tmp_path):
    node_modules = tmp_path / "node_modules" / "some-pkg"
    node_modules.mkdir(parents=True)
    (node_modules / "index.js").write_text("eval(x)\n")
    (tmp_path / "app.js").write_text("function noop() {}\n")

    result = await run_local_scan(str(tmp_path), modules=["dangerous_js"])

    assert not any(f.id == "local-dangerous-js-eval" for f in result.findings)


async def test_unknown_module_raises():
    with pytest.raises(ValueError):
        await run_local_scan(".", modules=["not-a-real-module"])


async def test_non_directory_path_raises(tmp_path):
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("hi")

    with pytest.raises(ValueError):
        await run_local_scan(str(file_path))
