"""Private-network guard: keep crawls away from loopback, LAN and metadata IPs.

A crawler that follows arbitrary links can be pointed at internal services or
cloud metadata endpoints (SSRF). The guard checks literal IPs and DNS answers
before a request is made. It is skipped automatically when the seed itself is
a private/loopback host (local development and tests), unless ``block_private``
is set explicitly.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Iterable

from .urls import host_of

_METADATA_HOSTS = {
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
}
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def host_is_metadata(host: str) -> bool:
    """True for cloud metadata hostnames and link-local/metadata IP literals."""
    host = (host or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return False
    if host in _METADATA_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(addr.is_link_local or str(addr) == "100.100.100.200")


def host_is_private(host: str) -> bool:
    """True for localhost names, metadata hostnames and private IP literals."""
    host = (host or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(_PRIVATE_SUFFIXES) or host in _METADATA_HOSTS:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return is_private_ip(host)


async def resolves_private(host: str) -> bool:
    """True when *host* is private or resolves to any private address."""
    host = (host or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return False
    if host_is_private(host):
        return True
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except Exception:
        return True
    for info in infos:
        try:
            addr = info[4][0]
        except (IndexError, TypeError):
            continue
        if is_private_ip(str(addr)):
            return True
    return False


def seed_is_private(seeds: Iterable[str]) -> bool:
    for seed in seeds or []:
        if host_is_private(host_of(str(seed))):
            return True
    return False
