from __future__ import annotations

from typing import Any


KIND_LABEL = {
    "application": "Application Load Balancer",
    "network": "Network Load Balancer",
    "gateway": "Gateway Load Balancer",
    "classic": "Classic Load Balancer",
    "cloudfront": "CloudFront",
    "globalaccelerator": "Global Accelerator",
    "apigateway": "API Gateway",
    "apigatewayv2": "API Gateway",
}


def format_trace(result: dict[str, Any]) -> str:
    url = result["url"]
    dns = result["dns"]
    lines = [
        f"查询: {url['display']}",
        f"主机: {url['host']}",
        f"路径: {url['path']}",
        "",
        "DNS:",
    ]
    if dns["chain"]:
        lines.append("  " + " → ".join(dns["chain"]))
    if dns["ipv4"]:
        lines.append("  IPv4: " + ", ".join(dns["ipv4"]))
    if dns["ipv6"]:
        lines.append("  IPv6: " + ", ".join(dns["ipv6"]))
    if dns["error"]:
        lines.append(f"  解析说明: {dns['error']}")
    lines.append("")

    frontends = result.get("frontends") or []
    if frontends:
        lines.append(f"在你的 AWS 账号里找到 {len(frontends)} 个入口资源：")
        lines.append("")
        for index, item in enumerate(frontends, start=1):
            lines.extend(_format_frontend(index, item))
            lines.append("")
    else:
        lines.append("在已扫描的账号里，没有找到与这个地址直接对应的负载均衡、CloudFront、API Gateway 或 Global Accelerator。")
        lines.append("")

    matches = result.get("ip_matches") or []
    if matches:
        lines.append("解析出的 IP 当前落在这些资源上：")
        for item in matches:
            label = item.get("account_label") or ""
            lines.append(
                f"  - {item['ip']} → 账号 {item.get('account_id', '')}（{label}） / {item.get('region', '')}  "
                f"{item.get('resource_id', '')}"
                + (f"  {item.get('instance_id')}" if item.get("instance_id") else "")
                + (f"  {item.get('description')}" if item.get("description") else "")
                + (
                    "  安全组 " + ", ".join(item.get("security_groups") or [])
                    if item.get("security_groups")
                    else ""
                )
            )
        lines.append("")
    elif dns["ipv4"] or dns["ipv6"]:
        lines.append("解析出的 IP 没有出现在已扫描账号当前挂载的地址里。")
        lines.append("")

    if result.get("issues"):
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in result["issues"][:12]:
            lines.append(f"  - {issue['account_label']} / {issue['region']}: {issue['message']}")
        lines.append("")

    lines.append("说明: 这是当前 DNS 和账号配置下的对应关系。负载均衡 IP、目标健康状态和 DNS 结果之后都可能变化。")
    return "\n".join(lines).rstrip() + "\n"


def _format_frontend(index: int, item: dict[str, Any]) -> list[str]:
    kind = KIND_LABEL.get(item.get("kind", ""), item.get("kind", ""))
    lines = [
        f"{index}. {kind}",
        f"   账号 {item.get('account_id', '')}（{item.get('account_label', '')}） / 区域 {item.get('region', '')}",
        f"   名称: {item.get('name', '')}",
    ]
    if item.get("dns_name"):
        lines.append(f"   DNS: {item['dns_name']}")
    if item.get("scheme"):
        lines.append(f"   方案: {item['scheme']}")
    if item.get("vpc_id"):
        lines.append(f"   VPC: {item['vpc_id']}")
    if item.get("security_groups"):
        lines.append("   安全组: " + ", ".join(item["security_groups"]))
    elif item.get("kind") in {"application", "network", "classic", "gateway"}:
        lines.append("   安全组: 这个负载均衡器当前没有关联安全组")
    if item.get("matched_by"):
        lines.append(f"   匹配方式: {item['matched_by']}")
    if item.get("aliases"):
        lines.append("   别名: " + ", ".join(item["aliases"]))
    if item.get("origins"):
        lines.append("   源站: " + ", ".join(item["origins"]))
    if item.get("endpoints"):
        lines.append("   端点: " + ", ".join(item["endpoints"]))

    backend = item.get("backend") or {}
    if backend:
        if backend.get("listener"):
            lines.append(f"   监听器: {backend['listener']}")
        if backend.get("uncertain"):
            lines.append("   转发判断: 有规则依赖请求头、方法或来源 IP，下面列出可能命中的后端")
        elif backend.get("used_default"):
            lines.append("   转发判断: 未命中更具体的规则，走默认转发")
        for rule in backend.get("rules") or []:
            lines.append(
                f"   规则 {rule.get('priority')}: 条件 {', '.join(rule.get('conditions') or ['无'])}，动作 {', '.join(rule.get('actions') or [])}"
            )
        targets = backend.get("selected_targets") or []
        if targets:
            lines.append("   后端目标:")
            for target in targets:
                name = f"（{target['name']}）" if target.get("name") else ""
                private_ip = f"  私网 {target['private_ip']}" if target.get("private_ip") else ""
                groups = ""
                if target.get("security_groups"):
                    groups = "  安全组 " + ", ".join(target["security_groups"])
                lines.append(
                    f"     - {target.get('type')} {target.get('id')}{name}"
                    f"  端口 {target.get('port')}  健康状态 {target.get('health') or '-'}{private_ip}"
                    f"  目标组 {target.get('target_group')}{groups}"
                )
        for note in backend.get("notes") or []:
            lines.append(f"   说明: {note}")
    return lines
