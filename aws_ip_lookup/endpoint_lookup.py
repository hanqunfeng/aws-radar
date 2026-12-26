from __future__ import annotations

import sys
from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
    list_enabled_regions,
    resolve_account_id,
)
from aws_ip_lookup.endpoint_input import EndpointTarget, parse_endpoint
from aws_ip_lookup.models import ScanIssue

ClientFactoryBuilder = Callable[[AccountTarget], ClientFactory]


def lookup_endpoint(
    raw: str,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    client_factory_builder: ClientFactoryBuilder | None = None,
) -> dict[str, Any]:
    endpoint = parse_endpoint(raw)
    matches: list[dict[str, Any]] = []
    issues: list[ScanIssue] = []

    for target in targets:
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            account_id = target.account_id or resolve_account_id(factory)
            target_regions = regions or ([endpoint.region_hint] if endpoint.region_hint else list_enabled_regions(factory))
        except (BotoCoreError, ClientError) as exc:
            issues.append(ScanIssue(target.label, "-", str(exc)))
            continue
        for region in target_regions:
            print(f"查找终端节点 {target.label} / {region}", file=sys.stderr)
            try:
                matches.extend(_search_region(factory, endpoint, account_id, target.label, region))
            except (BotoCoreError, ClientError) as exc:
                issues.append(ScanIssue(target.label, region, str(exc)))

    return {
        "input": endpoint.raw,
        "host": endpoint.host,
        "port": endpoint.port,
        "matches": matches,
        "issues": [issue.to_dict() for issue in issues],
    }


def _search_region(
    factory: ClientFactory,
    endpoint: EndpointTarget,
    account_id: str,
    account_label: str,
    region: str,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    found.extend(_search_rds(factory, endpoint, account_id, account_label, region))
    found.extend(_search_elasticache(factory, endpoint, account_id, account_label, region))
    return found


def _host_eq(left: str, right: str) -> bool:
    return left.rstrip(".").lower() == right.rstrip(".").lower()


def _search_rds(
    factory: ClientFactory,
    endpoint: EndpointTarget,
    account_id: str,
    account_label: str,
    region: str,
) -> list[dict[str, Any]]:
    rds = factory("rds", region)
    found: list[dict[str, Any]] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for instance in page.get("DBInstances", []):
            address = ((instance.get("Endpoint") or {}).get("Address")) or ""
            if not _host_eq(address, endpoint.host):
                continue
            found.append(
                {
                    "kind": "rds",
                    "role": "instance",
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "name": instance.get("DBInstanceIdentifier", ""),
                    "engine": instance.get("Engine", ""),
                    "engine_version": instance.get("EngineVersion", ""),
                    "port": (instance.get("Endpoint") or {}).get("Port"),
                    "endpoint": address,
                    "status": instance.get("DBInstanceStatus", ""),
                    "vpc_id": ((instance.get("DBSubnetGroup") or {}).get("VpcId")) or "",
                    "security_groups": _rds_groups(factory, region, instance.get("VpcSecurityGroups")),
                }
            )

    for page in rds.get_paginator("describe_db_clusters").paginate():
        for cluster in page.get("DBClusters", []):
            roles = []
            if _host_eq(cluster.get("Endpoint", ""), endpoint.host):
                roles.append("cluster")
            if _host_eq(cluster.get("ReaderEndpoint", ""), endpoint.host):
                roles.append("reader")
            if not roles:
                continue
            found.append(
                {
                    "kind": "aurora",
                    "role": ",".join(roles),
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "name": cluster.get("DBClusterIdentifier", ""),
                    "engine": cluster.get("Engine", ""),
                    "engine_version": cluster.get("EngineVersion", ""),
                    "port": cluster.get("Port"),
                    "endpoint": endpoint.host,
                    "status": cluster.get("Status", ""),
                    "vpc_id": "",
                    "security_groups": _rds_groups(factory, region, cluster.get("VpcSecurityGroups")),
                }
            )
    return found


def _search_elasticache(
    factory: ClientFactory,
    endpoint: EndpointTarget,
    account_id: str,
    account_label: str,
    region: str,
) -> list[dict[str, Any]]:
    client = factory("elasticache", region)
    found: list[dict[str, Any]] = []
    for page in client.get_paginator("describe_replication_groups").paginate():
        for group in page.get("ReplicationGroups", []):
            role = _replication_role(group, endpoint.host)
            if not role:
                continue
            member_id = next(iter(group.get("MemberClusters") or []), "")
            member = _member_cluster(client, member_id)
            found.append(
                {
                    "kind": "elasticache",
                    "role": role,
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "name": group.get("ReplicationGroupId", ""),
                    "engine": member.get("Engine") or "redis",
                    "engine_version": member.get("EngineVersion", ""),
                    "port": _replication_port(group, endpoint.host) or endpoint.port,
                    "endpoint": endpoint.host,
                    "status": group.get("Status", ""),
                    "vpc_id": "",
                    "security_groups": _cache_groups(factory, region, member.get("SecurityGroups")),
                }
            )

    for page in client.get_paginator("describe_cache_clusters").paginate(ShowCacheNodeInfo=True):
        for cluster in page.get("CacheClusters", []):
            role = ""
            port = None
            configuration = cluster.get("ConfigurationEndpoint") or {}
            if _host_eq(configuration.get("Address", ""), endpoint.host):
                role = "configuration"
                port = configuration.get("Port")
            for node in cluster.get("CacheNodes") or []:
                node_endpoint = node.get("Endpoint") or {}
                if _host_eq(node_endpoint.get("Address", ""), endpoint.host):
                    role = role or "node"
                    port = node_endpoint.get("Port")
            if not role:
                continue
            found.append(
                {
                    "kind": "elasticache",
                    "role": role,
                    "account_id": account_id,
                    "account_label": account_label,
                    "region": region,
                    "name": cluster.get("CacheClusterId", ""),
                    "engine": cluster.get("Engine", ""),
                    "engine_version": cluster.get("EngineVersion", ""),
                    "port": port or endpoint.port,
                    "endpoint": endpoint.host,
                    "status": cluster.get("CacheClusterStatus", ""),
                    "vpc_id": "",
                    "security_groups": _cache_groups(factory, region, cluster.get("SecurityGroups")),
                }
            )
    return _dedupe_matches(found)


def _replication_role(group: dict[str, Any], host: str) -> str:
    configuration = group.get("ConfigurationEndpoint") or {}
    if _host_eq(configuration.get("Address", ""), host):
        return "configuration"
    for node_group in group.get("NodeGroups") or []:
        primary = node_group.get("PrimaryEndpoint") or {}
        reader = node_group.get("ReaderEndpoint") or {}
        if _host_eq(primary.get("Address", ""), host):
            return "primary"
        if _host_eq(reader.get("Address", ""), host):
            return "reader"
        for member in node_group.get("NodeGroupMembers") or []:
            read_endpoint = member.get("ReadEndpoint") or {}
            if _host_eq(read_endpoint.get("Address", ""), host):
                return "node"
    return ""


def _replication_port(group: dict[str, Any], host: str) -> int | None:
    configuration = group.get("ConfigurationEndpoint") or {}
    if _host_eq(configuration.get("Address", ""), host):
        return configuration.get("Port")
    for node_group in group.get("NodeGroups") or []:
        for key in ("PrimaryEndpoint", "ReaderEndpoint"):
            endpoint = node_group.get(key) or {}
            if _host_eq(endpoint.get("Address", ""), host):
                return endpoint.get("Port")
        for member in node_group.get("NodeGroupMembers") or []:
            read_endpoint = member.get("ReadEndpoint") or {}
            if _host_eq(read_endpoint.get("Address", ""), host):
                return read_endpoint.get("Port")
    return None


def _rds_groups(factory: ClientFactory, region: str, groups: list[dict[str, Any]] | None) -> list[str]:
    ids = [item.get("VpcSecurityGroupId", "") for item in groups or [] if item.get("VpcSecurityGroupId")]
    return _group_labels(factory, region, ids)


def _member_cluster(client: Any, cluster_id: str) -> dict[str, Any]:
    if not cluster_id:
        return {}
    try:
        clusters = client.describe_cache_clusters(CacheClusterId=cluster_id).get("CacheClusters", [])
    except (BotoCoreError, ClientError):
        return {}
    return clusters[0] if clusters else {}


def _cache_groups(factory: ClientFactory, region: str, groups: list[dict[str, Any]] | None) -> list[str]:
    ids = [item.get("SecurityGroupId", "") for item in groups or [] if item.get("SecurityGroupId")]
    return _group_labels(factory, region, ids)


def _group_labels(factory: ClientFactory, region: str, group_ids: list[str]) -> list[str]:
    if not group_ids:
        return []
    try:
        described = factory("ec2", region).describe_security_groups(GroupIds=group_ids).get("SecurityGroups", [])
    except (BotoCoreError, ClientError):
        return group_ids
    names = {item.get("GroupId", ""): item.get("GroupName", "") for item in described}
    return [f"{group_id} ({names[group_id]})" if names.get(group_id) else group_id for group_id in group_ids]


def _dedupe_matches(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chosen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in matches:
        key = (item["account_id"], item["region"], item["endpoint"] + item["role"])
        existing = chosen.get(key)
        if existing is None or (not existing.get("security_groups") and item.get("security_groups")):
            chosen[key] = item
    return list(chosen.values())


def format_endpoint(result: dict[str, Any]) -> str:
    lines = [f"查询: {result['input']}", f"主机: {result['host']}"]
    if result.get("port"):
        lines.append(f"端口: {result['port']}")
    lines.append("")
    matches = result.get("matches") or []
    if not matches:
        lines.append("在已扫描的账号和区域里，没有找到这个终端节点对应的 RDS、Aurora 或 ElastiCache。")
    for index, item in enumerate(matches, start=1):
        lines.extend(
            [
                f"{index}. {item['kind']} / {item['role']}",
                f"   账号 {item['account_id']}（{item['account_label']}） / 区域 {item['region']}",
                f"   名称: {item.get('name') or '-'}",
                f"   引擎: {item.get('engine') or '-'}",
                f"   版本: {item.get('engine_version') or '-'}",
                f"   端口: {item.get('port') or '-'}",
                f"   终端节点: {item.get('endpoint') or '-'}",
                f"   状态: {item.get('status') or '-'}",
            ]
        )
        if item.get("vpc_id"):
            lines.append(f"   VPC: {item['vpc_id']}")
        groups = item.get("security_groups") or []
        lines.append("   安全组: " + (", ".join(groups) if groups else "无"))
        lines.append("")
    if result.get("issues"):
        lines.append("扫描过程中有失败项，结果可能不完整：")
        for issue in result["issues"][:12]:
            lines.append(f"  - {issue['account_label']} / {issue['region']}: {issue['message']}")
    return "\n".join(lines).rstrip() + "\n"
