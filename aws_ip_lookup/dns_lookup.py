from __future__ import annotations

from typing import Any, Callable
from urllib.parse import urlsplit

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
    live_lookup,
)
from aws_ip_lookup.dnsresolve import Resolver, resolve_dns
from aws_ip_lookup.frontends import (
    canonical_elb_dns,
    expand_all_listeners,
    find_frontends,
    looks_like_elb_dns,
)
from aws_ip_lookup.iputil import parse_query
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
            "请提供负载均衡器的 DNS 名，例如 my-alb-123.elb.ap-northeast-1.amazonaws.com。"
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

    ip_matches = []
    for ip in dns.ips:
        inventory = live_lookup(
            parse_query(ip),
            targets,
            regions=regions,
            workers=workers,
            client_factory_builder=client_factory_builder,
        )
        ip_matches.extend(record.to_dict() for record in inventory.records)
        issues.extend(inventory.issues)

    return {
        "dns_name": dns_name,
        "dns": {
            "chain": dns.chain,
            "ipv4": dns.ipv4,
            "ipv6": dns.ipv6,
            "error": dns.error,
        },
        "load_balancers": expanded,
        "ip_matches": ip_matches,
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
                f"{index}. {item.get('kind')}  {item.get('name')}",
                f"   账号 {item.get('account_id', '')}（{item.get('account_label', '')}） / 区域 {item.get('region', '')}",
                f"   DNS: {item.get('dns_name', '')}",
            ]
        )
        if item.get("scheme"):
            lines.append(f"   方案: {item['scheme']}")
        if item.get("vpc_id"):
            lines.append(f"   VPC: {item['vpc_id']}")
        if item.get("security_groups"):
            lines.append("   安全组: " + ", ".join(item["security_groups"]))
        elif item.get("kind") in {"application", "classic", "network"}:
            lines.append("   安全组: 这个负载均衡器当前没有关联安全组")
        for listener in (item.get("backend") or {}).get("listeners") or []:
            lines.append(f"   监听器: {listener.get('listener')}")
            for rule in listener.get("rules") or []:
                conditions = ", ".join(rule.get("conditions") or ["无"])
                actions = ", ".join(rule.get("actions") or [])
                lines.append(f"     规则 {rule.get('priority')}: 条件 {conditions}，动作 {actions}")
            for target in listener.get("selected_targets") or []:
                name = f"（{target['name']}）" if target.get("name") else ""
                private_ip = f"  私网 {target['private_ip']}" if target.get("private_ip") else ""
                groups = ""
                if target.get("security_groups"):
                    groups = "  安全组 " + ", ".join(target["security_groups"])
                lines.append(
                    f"     - {target.get('type')} {target.get('id')}{name}"
                    f"  端口 {target.get('port')}  健康状态 {target.get('health') or '-'}"
                    f"{private_ip}  目标组 {target.get('target_group') or '-'}{groups}"
                )
            for note in listener.get("notes") or []:
                lines.append(f"     说明: {note}")
        lines.append("")

    matches = result.get("ip_matches") or []
    if matches:
        lines.append("解析出的 IP 当前落在这些资源上：")
        for item in matches:
            lines.append(
                f"  - {item['ip']} → 账号 {item.get('account_id', '')}（{item.get('account_label', '')}） / "
                f"{item.get('region', '')}  {item.get('resource_id', '')}"
                + (
                    "  安全组 " + ", ".join(item.get("security_groups") or [])
                    if item.get("security_groups")
                    else ""
                )
            )
        lines.append("")

    if result.get("issues"):
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in result["issues"][:12]:
            lines.append(f"  - {issue['account_label']} / {issue['region']}: {issue['message']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
