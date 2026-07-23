import respx
from httpx import Response

from cyberlens.scanners.xxe import XXEScanner
from tests.conftest import make_ctx


async def test_xxe_not_tested_without_active_forms(http_client):
    ctx = make_ctx("https://target.test/", http_client)

    output = await XXEScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "XXE not tested" for c in output.passed_controls)


@respx.mock
async def test_xxe_disclosure_detected(http_client):
    respx.post("https://target.test/").mock(
        return_value=Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin")
    )

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True

    output = await XXEScanner().run(ctx)

    assert any(f.id.startswith("xxe-confirmed-") for f in output.findings)


@respx.mock
async def test_no_xxe_yields_passed_control(http_client):
    respx.post("https://target.test/").mock(return_value=Response(200, text="ok"))

    ctx = make_ctx("https://target.test/", http_client)
    ctx.active_forms = True

    output = await XXEScanner().run(ctx)

    assert not output.findings
    assert any(c.label == "No XXE detected" for c in output.passed_controls)
