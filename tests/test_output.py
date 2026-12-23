from __future__ import annotations

from dnstrace import output
from dnstrace.models import TraceResult


def test_terminal_output_keeps_ipv6_addresses_literal(monkeypatch) -> None:
    addresses = ["2001:1458:d00:3c::100:2f9", "2a03:2880:f00e:a:face:b00c:0:2"]
    monkeypatch.setattr(output.console, "_width", 250)
    result = TraceResult(
        domain="example.com",
        qtype="AAAA",
        transport="udp",
        server="192.0.2.53",
        success=True,
        rcode="NOERROR",
        answers=addresses,
    )

    with output.console.capture() as capture:
        output.render_terminal([result])

    rendered = capture.get()
    for address in addresses:
        assert address in rendered
