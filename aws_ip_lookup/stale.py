from __future__ import annotations

import ipaddress
from pathlib import Path

from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.sg_audit import SecurityGroupFinding, format_audit


def load_allowlist(path: str) -> list[ipaddress._BaseNetwork]:
    networks: list[ipaddress._BaseNetwork] = []
    for line_number, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            networks.append(parse_query(line).network)
        except ValueError as exc:
            raise ValueError(f"白名单第 {line_number} 行无法识别: {line}") from exc
    return networks


def _allowed(cidr: str, allowlist: list[ipaddress._BaseNetwork]) -> bool:
    if not allowlist:
        return False
    address = parse_query(cidr).network.network_address
    return any(address in network for network in allowlist if network.version == address.version)


def stale_host_rules(
    findings: list[SecurityGroupFinding],
    allowlist: list[ipaddress._BaseNetwork] | None = None,
) -> list[SecurityGroupFinding]:
    allowed = allowlist or []
    stale: list[SecurityGroupFinding] = []
    for item in findings:
        if item.matches:
            continue
        try:
            query = parse_query(item.cidr)
        except ValueError:
            continue
        if query.exact and not _allowed(item.cidr, allowed):
            stale.append(item)
    return stale


def format_stale(findings: list[SecurityGroupFinding]) -> str:
    if not findings:
        return "没有发现失效的主机地址规则。安全组里的单个 IP 都能在当前资源清单中找到。\n"
    lines = [
        f"找到 {len(findings)} 条失效的主机地址规则。",
        "这些规则写的是单个 IP，但当前扫描到的账号和区域里，已经没有资源挂着这个地址。",
        "",
        format_audit(findings).rstrip(),
        "",
        "说明: 如果还有账号或区域没扫到，这里可能会把仍然有效的地址也列出来。公司出口 IP、合作方地址如果仍在使用，请放进白名单。",
    ]
    return "\n".join(lines).rstrip() + "\n"
