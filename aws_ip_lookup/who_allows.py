from __future__ import annotations

import ipaddress
import re
from typing import Any

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    build_inventory,
    default_client_factory,
    list_enabled_regions,
    resolve_account_id,
    search_inventory,
)
from aws_ip_lookup.dns_lookup import lookup_elb_dns
from aws_ip_lookup.frontends import looks_like_elb_dns
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory, ScanIssue
from aws_ip_lookup.sg_audit import _rule_ports

INSTANCE_ID = re.compile(r"^i-[0-9a-z]+$", re.IGNORECASE)


def classify_subject(value: str) -> str:
    text = value.strip()
    if INSTANCE_ID.match(text):
        return "instance"
    if looks_like_elb_dns(text):
        return "elb"
    parse_query(text)
    return "ip"


def who_allows(
    subject: str,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
) -> dict[str, Any]:
    kind = classify_subject(subject)
    inventory = build_inventory(targets, regions=regions, workers=workers)
    ips: set[str] = set()
    group_ids: set[str] = set()
    resources: list[dict[str, Any]] = []

    if kind == "ip":
        query = parse_query(subject)
        matches = search_inventory(inventory, query)
        for record in matches:
            ips.add(record.ip)
            if record.private_ip:
                ips.add(record.private_ip)
            group_ids.update(_group_ids(record.security_groups))
            resources.append(record.to_dict())
        if query.exact:
            ips.add(query.text)
    elif kind == "instance":
        for record in inventory.records:
            if record.instance_id == subject:
                ips.add(record.ip)
                if record.private_ip:
                    ips.add(record.private_ip)
                group_ids.update(_group_ids(record.security_groups))
                resources.append(record.to_dict())
    else:
        traced = lookup_elb_dns(subject, targets, regions=regions, workers=workers)
        for balancer in traced.get("load_balancers") or []:
            resources.append(
                {
                    "kind": balancer.get("kind"),
                    "name": balancer.get("name"),
                    "account_id": balancer.get("account_id"),
                    "account_label": balancer.get("account_label"),
                    "region": balancer.get("region"),
                    "dns_name": balancer.get("dns_name"),
                }
            )
            group_ids.update(balancer.get("security_groups") or [])
        for ip in [*(traced.get("dns") or {}).get("ipv4", []), *(traced.get("dns") or {}).get("ipv6", [])]:
            ips.add(ip)
        inventory.issues.extend(ScanIssue(**item) for item in traced.get("issues") or [])

    rules, issues = _scan_referencing_rules(targets, regions, ips, group_ids)
    issues = [*inventory.issues, *issues]
    return {
        "subject": subject,
        "kind": kind,
        "resources": resources,
        "ips": sorted(ips),
        "security_groups": sorted(group_ids),
        "rules": rules,
        "issues": [issue.to_dict() for issue in issues],
    }


def _group_ids(labels: tuple[str, ...] | list[str]) -> set[str]:
    found = set()
    for label in labels:
        group_id = label.split(" ", 1)[0]
        if group_id:
            found.add(group_id)
    return found


def _scan_referencing_rules(
    targets: list[AccountTarget],
    regions: list[str] | None,
    ips: set[str],
    group_ids: set[str],
) -> tuple[list[dict[str, Any]], list[ScanIssue]]:
    rules: list[dict[str, Any]] = []
    issues: list[ScanIssue] = []
    parsed_ips = []
    for ip in ips:
        try:
            parsed_ips.append(ipaddress.ip_address(ip))
        except ValueError:
            continue

    for target in targets:
        try:
            factory: ClientFactory = default_client_factory(target)
            account_id = target.account_id or resolve_account_id(factory)
            target_regions = regions or list_enabled_regions(factory)
        except Exception as exc:  # noqa: BLE001
            issues.append(ScanIssue(target.label, "-", str(exc)))
            continue
        for region in target_regions:
            try:
                ec2 = factory("ec2", region)
                paginator = ec2.get_paginator("describe_security_groups")
                for page in paginator.paginate():
                    for group in page.get("SecurityGroups", []):
                        rules.extend(
                            _rules_for_group(
                                group,
                                parsed_ips,
                                group_ids,
                                account_id=account_id,
                                account_label=target.label,
                                region=region,
                            )
                        )
            except Exception as exc:  # noqa: BLE001
                issues.append(ScanIssue(target.label, region, str(exc)))
    return rules, issues


def _rules_for_group(
    group: dict[str, Any],
    ips: list[ipaddress._BaseAddress],
    group_ids: set[str],
    *,
    account_id: str,
    account_label: str,
    region: str,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    directions = (
        ("入站", group.get("IpPermissions", [])),
        ("出站", group.get("IpPermissionsEgress", [])),
    )
    for direction, permissions in directions:
        for rule in permissions:
            protocol, from_port, to_port = _rule_ports(rule)
            reasons = _match_reasons(rule, ips, group_ids)
            if not reasons:
                continue
            found.append(
                {
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "group_id": group.get("GroupId", ""),
                    "group_name": group.get("GroupName", ""),
                    "direction": direction,
                    "protocol": protocol,
                    "from_port": from_port,
                    "to_port": to_port,
                    "reasons": reasons,
                }
            )
    return found


def _match_reasons(
    rule: dict[str, Any],
    ips: list[ipaddress._BaseAddress],
    group_ids: set[str],
) -> list[str]:
    reasons: list[str] = []
    for item in rule.get("IpRanges") or []:
        cidr = item.get("CidrIp")
        if cidr and _cidr_hits(cidr, ips):
            reasons.append(f"网段 {cidr}")
    for item in rule.get("Ipv6Ranges") or []:
        cidr = item.get("CidrIpv6")
        if cidr and _cidr_hits(cidr, ips):
            reasons.append(f"网段 {cidr}")
    for item in rule.get("UserIdGroupPairs") or []:
        referenced = item.get("GroupId", "")
        if referenced and referenced in group_ids:
            reasons.append(f"引用安全组 {referenced}")
    return reasons


def _cidr_hits(cidr: str, ips: list[ipaddress._BaseAddress]) -> bool:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return any(ip in network for ip in ips if ip.version == network.version)


def format_who_allows(result: dict[str, Any]) -> str:
    lines = [f"查询: {result['subject']}", ""]
    if result.get("resources"):
        lines.append("对应资源:")
        for item in result["resources"]:
            if item.get("dns_name"):
                lines.append(
                    f"  - {item.get('name')}  账号 {item.get('account_id')}（{item.get('account_label')}） / {item.get('region')}"
                )
            else:
                lines.append(
                    f"  - {item.get('ip')}  账号 {item.get('account_id')}（{item.get('account_label')}） / {item.get('region')}  "
                    f"{item.get('resource_id')}"
                    + (f"  {item.get('instance_id')}" if item.get("instance_id") else "")
                )
        lines.append("")
    if result.get("security_groups"):
        lines.append("资源当前挂着的安全组: " + ", ".join(result["security_groups"]))
        lines.append("")
    rules = result.get("rules") or []
    if not rules:
        lines.append("在已扫描的账号和区域里，没有找到引用这个资源的安全组规则。")
    else:
        lines.append(f"找到 {len(rules)} 条引用它的安全组规则：")
        lines.append("")
        for rule in rules:
            port = rule["protocol"] if rule["protocol"] == "-1" else f"{rule['protocol']} {rule['from_port']}-{rule['to_port']}".strip()
            lines.append(
                f"{rule['account_id']}（{rule['account_label']}） {rule['region']}  "
                f"{rule['group_id']}（{rule['group_name']}）  {rule['direction']}  {port}"
            )
            lines.append("  原因: " + "；".join(rule["reasons"]))
            lines.append("")
    if result.get("issues"):
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in result["issues"][:12]:
            lines.append(f"  - {issue['account_label']} / {issue['region']}: {issue['message']}")
    return "\n".join(lines).rstrip() + "\n"
