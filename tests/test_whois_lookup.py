"""Tests for the minimal WHOIS client. No real network calls: a fake
connector plays back canned per-host responses instead of asyncio.open_connection."""

from cyberlens.core.whois_lookup import lookup_domain


class _FakeWriter:
    def __init__(self):
        self.written = b""

    def write(self, data: bytes) -> None:
        self.written += data

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


class _FakeReader:
    """Doles out data a few bytes at a time regardless of the requested
    size - like a real TCP stream arriving over several packets, and a
    regression check for the bug where a single read() call was assumed
    to return the whole response (it doesn't; only EOF means "done")."""

    def __init__(self, data: bytes, chunk_size: int = 10):
        self._data = data
        self._chunk_size = chunk_size

    async def read(self, _n: int) -> bytes:
        chunk, self._data = self._data[: self._chunk_size], self._data[self._chunk_size :]
        return chunk


def _make_connector(responses: dict[str, bytes]):
    async def connector(host: str, port: int):
        assert port == 43
        return _FakeReader(responses[host]), _FakeWriter()

    return connector


_IANA_COM_REFERRAL = b"whois:        whois.verisign-grs.com\n\ndomain:       COM\n"

_VERISIGN_THIN_RESPONSE = (
    b"Domain Name: EXAMPLE.COM\n"
    b"Registrar WHOIS Server: whois.namecheap.com\n"
    b"Registrar: NameCheap, Inc.\n"
)

_REGISTRAR_FULL_RESPONSE = (
    b"Domain Name: EXAMPLE.COM\n"
    b"Registrar Name: NameCheap, Inc.\n"
    b"Registrant Organization: Acme Corp\n"
    b"Registrant Name: Jane Doe\n"
)


async def test_full_referral_chain_extracts_registrar_and_owner():
    connector = _make_connector(
        {
            "whois.iana.org": _IANA_COM_REFERRAL,
            "whois.verisign-grs.com": _VERISIGN_THIN_RESPONSE,
            "whois.namecheap.com": _REGISTRAR_FULL_RESPONSE,
        }
    )

    summary = await lookup_domain("example.com", connector=connector)

    assert summary.registrar == "NameCheap, Inc."
    assert summary.owner == "Acme Corp"
    assert summary.whois_server == "whois.verisign-grs.com"


async def test_iana_refer_field_variant_also_works():
    # whois.iana.org normally replies with "whois:" (see other tests), but
    # RFC 3912's own convention is "refer:" - some entries may use either.
    connector = _make_connector(
        {
            "whois.iana.org": b"refer:        whois.verisign-grs.com\n",
            "whois.verisign-grs.com": b"Registrar: NameCheap, Inc.\n",
        }
    )

    summary = await lookup_domain("example.com", connector=connector)

    assert summary.registrar == "NameCheap, Inc."


async def test_no_referral_returns_none_fields():
    connector = _make_connector({"whois.iana.org": b"% no referral available for this TLD\n"})

    summary = await lookup_domain("example.zzz", connector=connector)

    assert summary.registrar is None
    assert summary.owner is None
    assert summary.whois_server is None


async def test_thick_registry_with_no_further_referral_parses_directly():
    connector = _make_connector(
        {
            "whois.iana.org": b"whois:        whois.example-registry.test\n",
            "whois.example-registry.test": (
                b"Registrar: Example Registry Direct\n" b"Registrant Organization: Direct Org\n"
            ),
        }
    )

    summary = await lookup_domain("example.test", connector=connector)

    assert summary.registrar == "Example Registry Direct"
    assert summary.owner == "Direct Org"


async def test_redacted_owner_treated_as_missing():
    connector = _make_connector(
        {
            "whois.iana.org": _IANA_COM_REFERRAL,
            "whois.verisign-grs.com": _VERISIGN_THIN_RESPONSE,
            "whois.namecheap.com": (
                b"Registrar Name: NameCheap, Inc.\n" b"Registrant Organization: REDACTED FOR PRIVACY\n"
            ),
        }
    )

    summary = await lookup_domain("example.com", connector=connector)

    assert summary.registrar == "NameCheap, Inc."
    assert summary.owner is None


async def test_domain_is_normalized_before_lookup():
    connector = _make_connector(
        {
            "whois.iana.org": _IANA_COM_REFERRAL,
            "whois.verisign-grs.com": b"Registrar: NameCheap, Inc.\n",
        }
    )

    summary = await lookup_domain("EXAMPLE.COM.", connector=connector)

    assert summary.domain == "example.com"
