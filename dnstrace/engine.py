from __future__ import annotations

import asyncio
from collections.abc import Iterable

from dnstrace.models import TraceResult
from dnstrace.transports.base import Transport
from dnstrace.transports.doh import DoHTransport
from dnstrace.transports.doh3 import DoH3Transport
from dnstrace.transports.doq import DoQTransport
from dnstrace.transports.dot import DoTTransport
from dnstrace.transports.tcp import TCPTransport
from dnstrace.transports.udp import UDPTransport

TRANSPORTS: dict[str, type[Transport]] = {
    "udp": UDPTransport,
    "tcp": TCPTransport,
    "dot": DoTTransport,
    "doh": DoHTransport,
    "doq": DoQTransport,
    "doh3": DoH3Transport,
}


class TraceEngine:
    def __init__(
        self,
        server: str,
        timeout: float = 3.0,
        concurrency: int = 20,
        *,
        dot_port: int = 853,
        dot_server_hostname: str | None = None,
        doh_url: str | None = None,
        doq_port: int = 853,
        doq_server_hostname: str | None = None,
        doh3_url: str | None = None,
        doh3_bootstrap_address: str | None = None,
        verify_tls: bool = True,
        doh_get: bool = False,
    ) -> None:
        self.server = server
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.dot_port = dot_port
        self.dot_server_hostname = dot_server_hostname
        self.doh_url = doh_url
        self.doq_port = doq_port
        self.doq_server_hostname = doq_server_hostname
        self.doh3_url = doh3_url
        self.doh3_bootstrap_address = doh3_bootstrap_address
        self.verify_tls = verify_tls
        self.doh_get = doh_get

    def _build_transport(self, name: str) -> Transport:
        if name == "dot":
            return DoTTransport(
                server=self.server,
                port=self.dot_port,
                timeout=self.timeout,
                server_hostname=self.dot_server_hostname,
                verify=self.verify_tls,
            )
        if name == "doh":
            return DoHTransport(
                server=self.server,
                timeout=self.timeout,
                url=self.doh_url,
                verify=self.verify_tls,
                post=not self.doh_get,
            )
        if name == "doq":
            return DoQTransport(
                server=self.server,
                port=self.doq_port,
                timeout=self.timeout,
                server_hostname=self.doq_server_hostname,
                verify=self.verify_tls,
            )
        if name == "doh3":
            return DoH3Transport(
                server=self.server,
                timeout=self.timeout,
                url=self.doh3_url,
                bootstrap_address=self.doh3_bootstrap_address,
                verify=self.verify_tls,
                post=not self.doh_get,
            )
        try:
            cls = TRANSPORTS[name]
        except KeyError as exc:
            supported = ", ".join(sorted(TRANSPORTS))
            raise ValueError(f"unsupported transport: {name}; choose from {supported}") from exc
        return cls(server=self.server, timeout=self.timeout)

    async def _run_one(self, transport: Transport, domain: str, qtype: str) -> TraceResult:
        async with self.semaphore:
            return await transport.query(domain, qtype)

    async def run(
        self,
        domains: Iterable[str],
        qtypes: Iterable[str],
        transport_names: Iterable[str],
        *,
        fresh: bool = False,
    ) -> list[TraceResult]:
        transports = [self._build_transport(name.lower()) for name in transport_names]
        record_types = list(qtypes)
        tasks = [
            self._run_one(transport, f"{transport.name}.{domain}" if fresh else domain, qtype)
            for domain in domains
            for qtype in record_types
            for transport in transports
        ]
        return await asyncio.gather(*tasks)

    async def run_independent(
        self,
        domains_by_transport: dict[str, Iterable[str]],
        qtypes: Iterable[str],
    ) -> list[TraceResult]:
        record_types = list(qtypes)
        tasks = [
            self._run_one(self._build_transport(name.lower()), domain, qtype)
            for name, domains in domains_by_transport.items()
            for domain in domains
            for qtype in record_types
        ]
        return await asyncio.gather(*tasks)
