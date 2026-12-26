from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aws_ip_lookup.aws_scan import AccountTarget, ClientFactory, default_client_factory, list_enabled_regions, resolve_account_id
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory, IpRecord
from aws_ip_lookup.aws_scan import search_inventory


@dataclass
class SecurityGroupFinding:
    account_label: str
    account_id: str
    region: str
    group_id: str
    group_name: str
    direction: str
    protocol: str
    from_port: str
    to_port: str
    cidr: str
    matches: list[IpRecord]

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_label": self.account_label,
            "account_id": self.account_id,
            "region": self.region,
            "group_id": self.group_id,
            "group_name": self.group_name,
            "direction": self.direction,
            "protocol": self.protocol,
            "from_port": self.from_port,
            "to_port": self.to_port,
            "cidr": self.cidr,
            "matches": [item.to_dict() for item in self.matches],
        }


def _rule_ports(rule: dict[str, Any]) -> tuple[str, str, str]:
    protocol = str(rule.get("IpProtocol", ""))
    from_port = "" if rule.get("FromPort") is None else str(rule.get("FromPort"))
    to_port = "" if rule.get("ToPort") is None else str(rule.get("ToPort"))
    return protocol, from_port, to_port


def audit_security_groups(
    inventory: Inventory,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    client_factory_builder: Any = None,
) -> list[SecurityGroupFinding]:
    findings: list[SecurityGroupFinding] = []
    for target in targets:
        factory: ClientFactory = (client_factory_builder or default_client_factory)(target)
        account_id = target.account_id or resolve_account_id(factory)
        target_regions = regions or list_enabled_regions(factory)
        for region in target_regions:
            ec2 = factory("ec2", region)
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for group in page.get("SecurityGroups", []):
                    findings.extend(
                        _audit_group(
                            group,
                            inventory,
                            account_label=target.label,
                            account_id=account_id,
                            region=region,
                        )
                    )
    return findings


def _audit_group(
    group: dict[str, Any],
    inventory: Inventory,
    *,
    account_label: str,
    account_id: str,
    region: str,
) -> list[SecurityGroupFinding]:
    findings: list[SecurityGroupFinding] = []
    directions = (
        ("入站", group.get("IpPermissions", [])),
        ("出站", group.get("IpPermissionsEgress", [])),
    )
    for direction, rules in directions:
        for rule in rules:
            protocol, from_port, to_port = _rule_ports(rule)
            cidrs = [item.get("CidrIp") for item in rule.get("IpRanges", []) if item.get("CidrIp")]
            cidrs += [item.get("CidrIpv6") for item in rule.get("Ipv6Ranges", []) if item.get("CidrIpv6")]
            for cidr in cidrs:
                if cidr in {"0.0.0.0/0", "::/0"}:
                    continue
                query = parse_query(cidr)
                matches = search_inventory(inventory, query)
                findings.append(
                    SecurityGroupFinding(
                        account_label=account_label,
                        account_id=account_id,
                        region=region,
                        group_id=group.get("GroupId", ""),
                        group_name=group.get("GroupName", ""),
                        direction=direction,
                        protocol=protocol,
                        from_port=from_port,
                        to_port=to_port,
                        cidr=cidr,
                        matches=matches,
                    )
                )
    return findings


def format_audit(findings: list[SecurityGroupFinding], only_unmatched_hosts: bool = False) -> str:
    rows = findings
    if only_unmatched_hosts:
        rows = [
            item
            for item in findings
            if not item.matches and parse_query(item.cidr).exact
        ]
    if not rows:
        return "没有符合条件的安全组规则。\n"

    lines = [f"共 {len(rows)} 条安全组网段规则：", ""]
    for item in rows:
        port = item.protocol if item.protocol == "-1" else f"{item.protocol} {item.from_port}-{item.to_port}".strip()
        lines.append(
            f"{item.account_id}（{item.account_label}） {item.region}  "
            f"{item.group_id}（{item.group_name}）  {item.direction}  {port}  {item.cidr}"
        )
        if item.matches:
            for match in item.matches:
                lines.append(
                    f"  → 属于 {match.account_id} / {match.region}  {match.resource_id}"
                    + (f"  {match.instance_id}" if match.instance_id else "")
                    + (f"  {match.name}" if match.name else "")
                )
        else:
            lines.append("  → 当前清单里没有匹配到你账号下的资源")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
