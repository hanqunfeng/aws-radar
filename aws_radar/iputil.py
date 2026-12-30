from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class Query:
    raw: str
    network: ipaddress._BaseNetwork
    exact: bool

    @property
    def version(self) -> int:
        return self.network.version

    @property
    def text(self) -> str:
        if self.exact:
            return str(self.network.network_address)
        return str(self.network)


def parse_query(value: str) -> Query:
    text = value.strip()
    if not text:
        raise ValueError("IP 不能为空")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            exact = network.prefixlen == network.max_prefixlen
            return Query(raw=value, network=network, exact=exact)
        address = ipaddress.ip_address(text)
        network = ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=False)
        return Query(raw=value, network=network, exact=True)
    except ValueError as exc:
        raise ValueError(f"无法识别的 IP 或网段: {value}") from exc


def ip_in_query(ip: str, query: Query) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address in query.network


def is_internal_ip(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        return address in ipaddress.ip_network("10.0.0.0/8") or address in ipaddress.ip_network(
            "172.16.0.0/12"
        ) or address in ipaddress.ip_network("192.168.0.0/16") or address.is_loopback or address.is_link_local
    return bool(address.is_private or address.is_loopback or address.is_link_local)
