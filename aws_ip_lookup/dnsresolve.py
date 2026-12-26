from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

Resolver = Callable[[str, str], list[str]]


@dataclass
class DnsResult:
    host: str
    chain: list[str] = field(default_factory=list)
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def names(self) -> list[str]:
        names = [self.host]
        for item in self.chain:
            if item not in names:
                names.append(item)
        return names

    @property
    def ips(self) -> list[str]:
        return [*self.ipv4, *self.ipv6]


def normalize_dns(name: str) -> str:
    return name.strip().rstrip(".").lower()


def system_resolver(name: str, record_type: str) -> list[str]:
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, record_type)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    values: list[str] = []
    for answer in answers:
        text = answer.to_text().strip().rstrip(".")
        if record_type in {"A", "AAAA"}:
            values.append(text)
        else:
            values.append(normalize_dns(text))
    return values


def resolve_dns(host: str, resolver: Resolver | None = None, max_depth: int = 10) -> DnsResult:
    lookup = resolver or system_resolver
    result = DnsResult(host=normalize_dns(host))
    seen: set[str] = set()
    current = result.host

    try:
        for _ in range(max_depth):
            if current in seen:
                result.error = f"DNS 解析出现循环: {current}"
                break
            seen.add(current)
            if current not in result.chain:
                result.chain.append(current)

            cnames = lookup(current, "CNAME")
            if cnames:
                current = normalize_dns(cnames[0])
                continue

            result.ipv4 = lookup(current, "A")
            result.ipv6 = lookup(current, "AAAA")
            if current not in result.chain:
                result.chain.append(current)
            break
        else:
            result.error = "DNS 别名层数过多，已停止继续解析"
    except Exception as exc:  # noqa: BLE001 - DNS failure should be reported, not crash the trace
        result.error = str(exc)

    if not result.ipv4 and not result.ipv6 and not result.error:
        result.error = "没有解析到 A 或 AAAA 记录"
    return result
