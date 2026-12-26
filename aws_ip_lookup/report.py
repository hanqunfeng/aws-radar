from __future__ import annotations

from aws_ip_lookup.iputil import Query, is_internal_ip
from aws_ip_lookup.models import Inventory, IpRecord
from aws_ip_lookup.ranges import AwsRangeHint


SCOPE_LABEL = {
    "public": "公网 IPv4",
    "private": "私网 IPv4",
    "ipv6": "IPv6",
}


def format_lookup(
    query: Query,
    matches: list[IpRecord],
    inventory: Inventory | None,
    hints: list[AwsRangeHint],
    range_error: str = "",
    show_ranges: bool = True,
) -> str:
    lines = [f"查询: {query.text}", ""]
    if matches:
        lines.append(f"在你的 AWS 资源中找到 {len(matches)} 处：")
        lines.append("")
        for index, record in enumerate(matches, start=1):
            lines.extend(_format_record(index, record))
            lines.append("")
    else:
        lines.append("在已扫描的账号和区域里，没有找到这个 IP 当前挂在你的资源上。")
        lines.append("")

    if show_ranges and query.exact and not is_internal_ip(query.text):
        lines.extend(_format_hints(hints, range_error))

    if inventory and inventory.issues:
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in inventory.issues:
            lines.append(f"  - {issue.account_label} / {issue.region}: {issue.message}")
        lines.append("")

    if not matches:
        lines.extend(
            [
                "常见原因：",
                "  - 这是已经释放的临时公网 IP，机器停过或重建过",
                "  - 这是其他客户的 AWS 地址，或办公网、合作方、第三方地址",
                "  - 资源在未扫描的账号或区域",
                "  - Global Accelerator、CloudFront 这类任播地址，不会出现在某个区域的网卡上",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def _format_record(index: int, record: IpRecord) -> list[str]:
    account = record.account_id or "未知账号"
    label = f"{account}（{record.account_label}）" if record.account_label else account
    resource = record.resource_id
    if record.instance_id:
        resource = f"{record.resource_id} → 实例 {record.instance_id}"
        if record.name:
            resource += f"（{record.name}）"
    elif record.name:
        resource += f"（{record.name}）"

    lines = [
        f"{index}. 账号 {label} / 区域 {record.region}",
        f"   地址类型: {SCOPE_LABEL.get(record.scope, record.scope)}",
        f"   资源: {resource}",
    ]
    if record.instance_type:
        lines.append(f"   机型: {record.instance_type}")
    if record.scope == "public" and record.public_ip_kind == "elastic":
        allocation = f"（{record.allocation_id}）" if record.allocation_id else ""
        lines.append(f"   公网地址: 弹性 IP{allocation}")
    elif record.scope == "public" and record.public_ip_kind == "auto":
        lines.append("   公网地址: 自动分配的公网 IP")
    if record.private_ip and record.scope != "private":
        lines.append(f"   对应私网 IP: {record.private_ip}")
    if record.interface_type:
        lines.append(f"   接口类型: {record.interface_type}")
    if record.description:
        lines.append(f"   说明: {record.description}")
    if record.vpc_id:
        lines.append(f"   VPC: {record.vpc_id}")
    if record.security_groups:
        lines.append("   安全组: " + ", ".join(record.security_groups))
    if record.resource_type == "eip" and not record.associated:
        lines.append("   状态: 已分配但尚未关联到资源")
    if record.scope == "private":
        lines.append("   注意: 私网 IP 可能在多个 VPC 里重复出现，请同时核对账号、区域和 VPC")
    return lines


def _format_hints(hints: list[AwsRangeHint], range_error: str) -> list[str]:
    lines = ["AWS 公开地址段（这里只表示 Amazon 公布的地址段和区域，账号归属以你账号里的查询结果为准）："]
    if range_error:
        lines.append(f"  未能读取地址段: {range_error}")
    elif not hints:
        lines.append("  这个地址不在当前公布的 AWS 公网地址段里。")
    else:
        for hint in hints[:8]:
            lines.append(
                f"  服务 {hint.service or '-'}，区域 {hint.region or '-'}，网段 {hint.prefix}"
            )
    lines.append("")
    return lines


def format_inventory_summary(inventory: Inventory) -> str:
    public_count = sum(1 for record in inventory.records if record.scope == "public")
    private_count = sum(1 for record in inventory.records if record.scope == "private")
    ipv6_count = sum(1 for record in inventory.records if record.scope == "ipv6")
    lines = [
        f"清单时间: {inventory.generated_at}",
        f"扫描范围: {len(inventory.scanned)} 个账号区域组合",
        f"记录数: {len(inventory.records)}（公网 {public_count}，私网 {private_count}，IPv6 {ipv6_count}）",
    ]
    if inventory.issues:
        lines.append(f"失败项: {len(inventory.issues)}")
        for issue in inventory.issues:
            lines.append(f"  - {issue.account_label} / {issue.region}: {issue.message}")
    return "\n".join(lines) + "\n"
