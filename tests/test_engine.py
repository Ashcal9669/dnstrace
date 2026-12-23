from __future__ import annotations

import pytest

from dnstrace.engine import TraceEngine
from dnstrace.models import TraceResult
from dnstrace.transports.tcp import TCPTransport
from dnstrace.transports.udp import UDPTransport


@pytest.mark.asyncio
async def test_run_queries_each_transport_with_the_same_domain_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[str, str]] = []

    async def fake_query(self, domain: str, qtype: str) -> TraceResult:
        captured.append((self.name, domain))
        return TraceResult(domain=domain, qtype=qtype, transport=self.name, server="192.0.2.53")

    monkeypatch.setattr(UDPTransport, "query", fake_query)
    monkeypatch.setattr(TCPTransport, "query", fake_query)

    engine = TraceEngine("192.0.2.53")
    await engine.run(["example.com"], ["A"], ["udp", "tcp"])

    assert sorted(captured) == [("tcp", "example.com"), ("udp", "example.com")]


@pytest.mark.asyncio
async def test_run_gives_each_transport_a_distinct_domain_when_fresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[str, str]] = []

    async def fake_query(self, domain: str, qtype: str) -> TraceResult:
        captured.append((self.name, domain))
        return TraceResult(domain=domain, qtype=qtype, transport=self.name, server="192.0.2.53")

    monkeypatch.setattr(UDPTransport, "query", fake_query)
    monkeypatch.setattr(TCPTransport, "query", fake_query)

    engine = TraceEngine("192.0.2.53")
    await engine.run(["dnstrace-abc123-0.example.com"], ["A"], ["udp", "tcp"], fresh=True)

    queried_domains = {domain for _, domain in captured}
    assert queried_domains == {
        "udp.dnstrace-abc123-0.example.com",
        "tcp.dnstrace-abc123-0.example.com",
    }


@pytest.mark.asyncio
async def test_run_independent_gives_each_transport_only_its_own_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[str, str]] = []

    async def fake_query(self, domain: str, qtype: str) -> TraceResult:
        captured.append((self.name, domain))
        return TraceResult(domain=domain, qtype=qtype, transport=self.name, server="192.0.2.53")

    monkeypatch.setattr(UDPTransport, "query", fake_query)
    monkeypatch.setattr(TCPTransport, "query", fake_query)

    engine = TraceEngine("192.0.2.53")
    await engine.run_independent(
        {
            "udp": ["udp-only-a.example.com", "udp-only-b.example.com"],
            "tcp": ["tcp-only.example.com"],
        },
        ["A"],
    )

    assert sorted(captured) == [
        ("tcp", "tcp-only.example.com"),
        ("udp", "udp-only-a.example.com"),
        ("udp", "udp-only-b.example.com"),
    ]


@pytest.mark.asyncio
async def test_run_queries_every_record_type_for_each_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[str, str, str]] = []

    async def fake_query(self, domain: str, qtype: str) -> TraceResult:
        captured.append((self.name, domain, qtype))
        return TraceResult(domain=domain, qtype=qtype, transport=self.name, server="192.0.2.53")

    monkeypatch.setattr(UDPTransport, "query", fake_query)
    monkeypatch.setattr(TCPTransport, "query", fake_query)

    engine = TraceEngine("192.0.2.53")
    await engine.run(["example.com"], ["A", "AAAA"], ["udp", "tcp"])

    assert sorted(captured) == [
        ("tcp", "example.com", "A"),
        ("tcp", "example.com", "AAAA"),
        ("udp", "example.com", "A"),
        ("udp", "example.com", "AAAA"),
    ]


@pytest.mark.asyncio
async def test_run_independent_queries_every_record_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[str, str, str]] = []

    async def fake_query(self, domain: str, qtype: str) -> TraceResult:
        captured.append((self.name, domain, qtype))
        return TraceResult(domain=domain, qtype=qtype, transport=self.name, server="192.0.2.53")

    monkeypatch.setattr(UDPTransport, "query", fake_query)
    monkeypatch.setattr(TCPTransport, "query", fake_query)

    engine = TraceEngine("192.0.2.53")
    await engine.run_independent(
        {"udp": ["a.example.com"], "tcp": ["b.example.com"]},
        ["A", "AAAA"],
    )

    assert sorted(captured) == [
        ("tcp", "b.example.com", "A"),
        ("tcp", "b.example.com", "AAAA"),
        ("udp", "a.example.com", "A"),
        ("udp", "a.example.com", "AAAA"),
    ]
