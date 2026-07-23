from cyberlens.local.base import LocalScanContext
from cyberlens.local.scanners.dangerous_js import DangerousJSScanner


async def test_eval_usage_flagged(tmp_path):
    source = tmp_path / "app.js"
    source.write_text("function run(x) { return eval(x); }\n")

    ctx = LocalScanContext(root=tmp_path, files=[source])
    output = await DangerousJSScanner().run(ctx)

    assert any(f.id == "local-dangerous-js-eval" for f in output.findings)


async def test_inner_html_assignment_flagged(tmp_path):
    source = tmp_path / "app.js"
    source.write_text("el.innerHTML = userInput;\n")

    ctx = LocalScanContext(root=tmp_path, files=[source])
    output = await DangerousJSScanner().run(ctx)

    assert any(f.id == "local-dangerous-js-innerHTML" for f in output.findings)


async def test_regexp_exec_without_child_process_not_flagged(tmp_path):
    source = tmp_path / "app.js"
    source.write_text("const match = /foo/.exec(str);\n")

    ctx = LocalScanContext(root=tmp_path, files=[source])
    output = await DangerousJSScanner().run(ctx)

    assert not any(f.id == "local-dangerous-js-child-process-exec" for f in output.findings)


async def test_child_process_exec_flagged(tmp_path):
    source = tmp_path / "server.js"
    source.write_text(
        "const { exec } = require('child_process');\n"
        "exec(`ls ${userInput}`, cb);\n"
    )

    ctx = LocalScanContext(root=tmp_path, files=[source])
    output = await DangerousJSScanner().run(ctx)

    assert any(f.id == "local-dangerous-js-child-process-exec" for f in output.findings)


async def test_clean_source_yields_passed_control(tmp_path):
    source = tmp_path / "app.js"
    source.write_text("function add(a, b) { return a + b; }\n")

    ctx = LocalScanContext(root=tmp_path, files=[source])
    output = await DangerousJSScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No dangerous JavaScript patterns found" for c in output.passed_controls)
