"""Optional DNS TXT lookup abstraction for Module 05 (strictly disabled by default)."""

from __future__ import annotations

import socket
import struct
from typing import Protocol


class DnsTxtResolver(Protocol):
    """Protocol for optional DNS TXT lookups (SPF, DKIM public key, DMARC policy)."""

    def lookup_txt(self, domain: str) -> list[str]:
        """Return TXT record strings for ``domain``."""


class NullDnsResolver:
    """Default offline resolver that never performs network I/O."""

    def lookup_txt(self, domain: str) -> list[str]:
        return []


def _encode_dns_name(domain: str) -> bytes:
    labels = [part for part in domain.strip(".").split(".") if part]
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii", errors="ignore")[:63]
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    return bytes(encoded)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


class UdpDnsTxtResolver:
    """Minimal stdlib UDP DNS TXT resolver used only when DNS mode is explicitly enabled."""

    def __init__(
        self,
        *,
        nameserver: str = "1.1.1.1",
        port: int = 53,
        timeout: float = 2.0,
    ) -> None:
        self._nameserver = nameserver
        self._port = port
        self._timeout = timeout

    def lookup_txt(self, domain: str) -> list[str]:
        clean = domain.strip().strip(".")
        if not clean:
            return []

        tx_id = 0x5054
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
        question = _encode_dns_name(clean) + struct.pack("!HH", 16, 1)  # QTYPE=TXT, QCLASS=IN
        query = header + question

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self._timeout)
                sock.sendto(query, (self._nameserver, self._port))
                response, _ = sock.recvfrom(4096)
        except OSError:
            return []

        if len(response) < 12:
            return []
        resp_id, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
            "!HHHHHH", response[:12]
        )
        if resp_id != tx_id or ancount == 0:
            return []

        offset = 12
        for _ in range(qdcount):
            offset = _skip_dns_name(response, offset) + 4

        records: list[str] = []
        for _ in range(ancount):
            if offset >= len(response):
                break
            offset = _skip_dns_name(response, offset)
            if offset + 10 > len(response):
                break
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                "!HHIH", response[offset : offset + 10]
            )
            offset += 10
            rdata = response[offset : offset + rdlength]
            offset += rdlength
            if rtype == 16:  # TXT
                chunks: list[str] = []
                idx = 0
                while idx < len(rdata):
                    slen = rdata[idx]
                    idx += 1
                    chunks.append(
                        rdata[idx : idx + slen].decode("utf-8", errors="replace")
                    )
                    idx += slen
                if chunks:
                    records.append("".join(chunks))
        return records
