from __future__ import annotations

from typing import Any, Callable
from urllib.parse import urlsplit

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
)
from aws_ip_lookup.dnsresolve import Resolver, resolve_dns
from aws_ip_lookup.frontends import (
    canonical_elb_dns,
    expand_all_listeners,
    find_frontends,
    looks_like_elb_dns,
)
from aws_ip_lookup.models import ScanIssue


def parse_elb_dns_input(value: str) -> str:
    text = value.strip()
    if not text:
        raise ValueError("负载均衡 DNS 不能为空")
    if "://" in text:
        host = urlsplit(text).hostname or ""
    else:
        host = text.split("/")[0]
    host = canonical_elb_dns(host)
    if not looks_like_elb_dns(host):
        raise ValueError(
            "请提供负载均衡器的 DNS 名，例如 my-alb-123.elb.ap-northeast-1.amazonaws.com "
            "或 example.elb.cn-north-1.amazonaws.com.cn。"
            "自定义域名请用 aws-radar trace。"
        )
    return host


def lookup_elb_dns(
    raw: str,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
    resolver: Resolver | None = None,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
) -> dict[str, Any]:
    dns_name = parse_elb_dns_input(raw)
    dns = resolve_dns(dns_name, resolver=resolver)
    frontends, issues = find_frontends(
        targets,
        [dns_name, *dns.names],
        regions=regions,
        workers=workers,
        client_factory_builder=client_factory_builder,
    )
    load_balancers = [
        item
        for item in frontends
        if item.get("kind") in {"application", "network", "gateway", "classic"}
        and canonical_elb_dns(item.get("dns_name", "")) == dns_name
    ]

    target_by_label = {target.label: target for target in targets}
    expanded: list[dict[str, Any]] = []
    for frontend in load_balancers:
        item = dict(frontend)
        factory = (client_factory_builder or default_client_factory)(target_by_label[frontend["account_label"]])
        item["backend"] = expand_all_listeners(factory, frontend)
        expanded.append(item)

    return {
        "dns_name": dns_name,
        "dns": {
            "chain": dns.chain,
            "ipv4": dns.ipv4,
            "ipv6": dns.ipv6,
            "error": dns.error,
        },
        "load_balancers": expanded,
        "issues": [issue.to_dict() for issue in _unique_issues(issues)],
    }


def _unique_issues(issues: list[ScanIssue]) -> list[ScanIssue]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[ScanIssue] = []
    for issue in issues:
        key = (issue.account_label, issue.region, issue.message)
        if key in seen:
            continue
        seen.add(key)
        unique.append(issue)
    return unique


def format_dns_lookup(result: dict[str, Any]) -> str:
    lines = [f"查询: {result['dns_name']}", ""]
    dns = result["dns"]
    lines.append("DNS:")
    if dns.get("ipv4"):
        lines.append("  IPv4: " + ", ".join(dns["ipv4"]))
    if dns.get("ipv6"):
        lines.append("  IPv6: " + ", ".join(dns["ipv6"]))
    if dns.get("error"):
        lines.append(f"  解析说明: {dns['error']}")
        lines.append("  即使公网 DNS 解析失败，仍会按这个名字在账号里查找负载均衡器。")
    lines.append("")

    balancers = result.get("load_balancers") or []
    if not balancers:
        lines.append("在已扫描的账号里，没有找到这个 DNS 名对应的负载均衡器。")
        lines.append("")
    for index, item in enumerate(balancers, start=1):
        lines.extend(
            [
                f"{index}. 账号 {item.get('account_id', '')}（{item.get('account_label', '')}） / 区域 {item.get('region', '')}",
                f"   {item.get('kind')}  {item.get('name')}",
                f"   DNS: {item.get('dns_name', '')}",
            ]
        )
        if item.get("scheme"):
            lines.append(f"   方案: {item['scheme']}")
        if item.get("state"):
            lines.append(f"   状态: {item['state']}")
        if item.get("vpc_id"):
            lines.append(f"   VPC: {item['vpc_id']}")
        zones = item.get("availability_zones") or []
        if zones:
            lines.append("   可用区: " + ", ".join(zones))
        if item.get("security_groups"):
            lines.append("   安全组: " + ", ".join(item["security_groups"]))
        elif item.get("kind") in {"application", "classic", "network"}:
            lines.append("   安全组: 这个负载均衡器当前没有关联安全组")
        for listener in (item.get("backend") or {}).get("listeners") or []:
            lines.append(f"   监听器: {listener.get('listener')}")
            lines.extend(format_listener_backend(listener, indent="     "))
        lines.append("")

    if result.get("issues"):
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in result["issues"][:12]:
            lines.append(f"  - {issue['account_label']} / {issue['region']}: {issue['message']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_listener_backend(listener: dict[str, Any], indent: str = "   ") -> list[str]:
    lines: list[str] = []
    for rule in listener.get("rules") or []:
        conditions = ", ".join(rule.get("conditions") or ["无"])
        actions = ", ".join(rule.get("actions") or [])
        lines.append(f"{indent}规则 {rule.get('priority')}: 条件 {conditions}，动作 {actions}")
        lines.extend(format_rule_targets(rule.get("targets") or [], indent=indent))
    if not listener.get("rules"):
        lines.extend(format_rule_targets(listener.get("targets") or [], indent=indent))
    for note in listener.get("notes") or []:
        lines.append(f"{indent}说明: {note}")
    return lines


def format_rule_targets(targets: list[dict[str, Any]], indent: str = "     ") -> list[str]:
    lines: list[str] = []
    current_group = None
    group_indent = indent + "  "
    target_indent = indent + "    "
    detail_indent = indent + "      "
    for target in targets:
        group = target.get("target_group") or ""
        if group and group != current_group:
            lines.append(f"{group_indent}目标组 {group}")
            current_group = group
        lines.extend(_format_backend_target(target, target_indent, detail_indent))
    return lines


def _format_backend_target(target: dict[str, Any], target_indent: str, detail_indent: str) -> list[str]:
    name = f"（{target['name']}）" if target.get("name") else ""
    if target.get("type") == "instance":
        lines = [f"{target_indent}- 实例 {target.get('id')}{name}"]
        if target.get("instance_type"):
            lines.append(f"{detail_indent}机型: {target['instance_type']}")
        if target.get("state"):
            lines.append(f"{detail_indent}状态: {target['state']}")
        if target.get("private_ip"):
            lines.append(f"{detail_indent}私网 IP: {target['private_ip']}")
        public_line = _format_public_ip(
            target.get("public_ip", ""),
            target.get("public_ip_kind", ""),
            target.get("allocation_id", ""),
            detail_indent,
        )
        if public_line:
            lines.append(public_line)
        if target.get("vpc_id"):
            lines.append(f"{detail_indent}VPC: {target['vpc_id']}")
        if target.get("security_groups"):
            lines.append(f"{detail_indent}安全组: " + ", ".join(target["security_groups"]))
        lines.append(
            f"{detail_indent}端口: {target.get('port') or '-'}  健康状态: {target.get('health') or '-'}"
        )
        return lines

    private_ip = f"  私网 {target['private_ip']}" if target.get("private_ip") else ""
    groups = ""
    if target.get("security_groups"):
        groups = "  安全组 " + ", ".join(target["security_groups"])
    return [
        f"{target_indent}- {target.get('type')} {target.get('id')}{name}"
        f"  端口 {target.get('port')}  健康状态 {target.get('health') or '-'}"
        f"{private_ip}{groups}"
    ]


def _format_public_ip(
    public_ip: str,
    public_ip_kind: str,
    allocation_id: str,
    indent: str,
) -> str:
    if not public_ip:
        return ""
    if public_ip_kind == "elastic":
        detail = "弹性 IP"
        if allocation_id:
            detail += f"，{allocation_id}"
        return f"{indent}公网 IP: {public_ip}（{detail}）"
    if public_ip_kind == "auto":
        return f"{indent}公网 IP: {public_ip}（自动分配的公网 IP）"
    return f"{indent}公网 IP: {public_ip}"
