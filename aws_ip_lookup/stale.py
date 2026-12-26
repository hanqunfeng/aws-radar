from __future__ import annotations

from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.sg_audit import SecurityGroupFinding, format_audit


def stale_host_rules(findings: list[SecurityGroupFinding]) -> list[SecurityGroupFinding]:
    stale: list[SecurityGroupFinding] = []
    for item in findings:
        if item.matches:
            continue
        try:
            query = parse_query(item.cidr)
        except ValueError:
            continue
        if query.exact:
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
        "说明: 如果还有账号或区域没扫到，这里可能会把仍然有效的地址也列出来。办公室网段、合作方地址也会显示为当前账号里找不到对应资源。",
    ]
    return "\n".join(lines).rstrip() + "\n"
