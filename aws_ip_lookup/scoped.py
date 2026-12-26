from __future__ import annotations

from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError

from aws_ip_lookup.aws_scan import AccountTarget, ClientFactory, default_client_factory, resolve_account_id
from aws_ip_lookup.dns_lookup import parse_elb_dns_input
from aws_ip_lookup.frontends import canonical_elb_dns

ClientFactoryBuilder = Callable[[AccountTarget], ClientFactory]


def target_for_profile(profile: str) -> AccountTarget:
    return AccountTarget(label=profile, profile=profile)


def _factory(profile: str, builder: ClientFactoryBuilder | None) -> tuple[ClientFactory, str]:
    target = target_for_profile(profile)
    factory = (builder or default_client_factory)(target)
    return factory, resolve_account_id(factory)


def _name_from_tags(tags: list[dict[str, str]] | None) -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


def _group_labels(groups: list[dict[str, str]] | None) -> list[str]:
    labels = []
    for group in groups or []:
        group_id = group.get("GroupId", "")
        if not group_id:
            continue
        name = group.get("GroupName", "")
        labels.append(f"{group_id} ({name})" if name else group_id)
    return labels


def lookup_instance(
    instance_id: str,
    profile: str,
    region: str,
    client_factory_builder: ClientFactoryBuilder | None = None,
) -> dict[str, Any]:
    factory, account_id = _factory(profile, client_factory_builder)
    ec2 = factory("ec2", region)
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id]).get("Reservations", [])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"InvalidInstanceID.NotFound", "InvalidInstanceID.Malformed"}:
            raise ValueError(f"在 profile {profile} 的区域 {region} 里没有找到实例 {instance_id}") from exc
        raise
    instances = [item for reservation in reservations for item in reservation.get("Instances", [])]
    if not instances:
        raise ValueError(f"在 profile {profile} 的区域 {region} 里没有找到实例 {instance_id}")

    instance = instances[0]
    public_ip = instance.get("PublicIpAddress", "")
    public_kind = ""
    allocation_id = ""
    if public_ip:
        public_kind, allocation_id = _public_ip_kind(ec2, public_ip)

    return {
        "account_id": account_id,
        "profile": profile,
        "region": region,
        "instance_id": instance.get("InstanceId", instance_id),
        "name": _name_from_tags(instance.get("Tags")),
        "state": (instance.get("State") or {}).get("Name", ""),
        "instance_type": instance.get("InstanceType", ""),
        "private_ip": instance.get("PrivateIpAddress", ""),
        "public_ip": public_ip,
        "public_ip_kind": public_kind,
        "allocation_id": allocation_id,
        "vpc_id": instance.get("VpcId", ""),
        "subnet_id": instance.get("SubnetId", ""),
        "security_groups": _group_labels(instance.get("SecurityGroups")),
    }


def _public_ip_kind(ec2: Any, public_ip: str) -> tuple[str, str]:
    try:
        addresses = ec2.describe_addresses(PublicIps=[public_ip]).get("Addresses", [])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"InvalidAddress.NotFound", "InvalidParameterValue"}:
            return "auto", ""
        raise
    if not addresses:
        return "auto", ""
    return "elastic", addresses[0].get("AllocationId", "")


def format_instance(result: dict[str, Any]) -> str:
    title = result["instance_id"]
    if result.get("name"):
        title += f"（{result['name']}）"
    lines = [
        f"实例: {title}",
        f"账号: {result['account_id']}（{result['profile']}）",
        f"区域: {result['region']}",
        f"状态: {result.get('state') or '-'}",
        f"机型: {result.get('instance_type') or '-'}",
        f"内网 IP: {result.get('private_ip') or '-'}",
    ]
    if result.get("public_ip"):
        kind = "弹性 IP" if result.get("public_ip_kind") == "elastic" else "自动分配的公网 IP"
        allocation = f"（{result['allocation_id']}）" if result.get("allocation_id") else ""
        lines.append(f"外网 IP: {result['public_ip']}，{kind}{allocation}")
    else:
        lines.append("外网 IP: 无")
    lines.append(f"VPC: {result.get('vpc_id') or '-'}")
    lines.append(f"子网: {result.get('subnet_id') or '-'}")
    groups = result.get("security_groups") or []
    lines.append("安全组: " + (", ".join(groups) if groups else "无"))
    return "\n".join(lines) + "\n"


def find_security_group_users(
    group_name: str,
    profile: str,
    region: str,
    client_factory_builder: ClientFactoryBuilder | None = None,
) -> dict[str, Any]:
    factory, account_id = _factory(profile, client_factory_builder)
    ec2 = factory("ec2", region)
    groups = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [group_name]}]
    ).get("SecurityGroups", [])
    results = []
    for group in groups:
        group_id = group.get("GroupId", "")
        results.append(
            {
                "group_id": group_id,
                "group_name": group.get("GroupName", group_name),
                "vpc_id": group.get("VpcId", ""),
                "instances": _instances_using_group(ec2, group_id),
                "load_balancers": _load_balancers_using_group(factory, region, group_id),
            }
        )
    return {
        "account_id": account_id,
        "profile": profile,
        "region": region,
        "group_name": group_name,
        "groups": results,
    }


def _instances_using_group(ec2: Any, group_id: str) -> list[dict[str, str]]:
    instances: list[dict[str, str]] = []
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate(Filters=[{"Name": "instance.group-id", "Values": [group_id]}]):
        for reservation in page.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                instances.append(
                    {
                        "instance_id": instance.get("InstanceId", ""),
                        "name": _name_from_tags(instance.get("Tags")),
                        "state": (instance.get("State") or {}).get("Name", ""),
                        "instance_type": instance.get("InstanceType", ""),
                        "private_ip": instance.get("PrivateIpAddress", ""),
                    }
                )
    return instances


def _load_balancers_using_group(factory: ClientFactory, region: str, group_id: str) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    try:
        elbv2 = factory("elbv2", region)
        paginator = elbv2.get_paginator("describe_load_balancers")
        for page in paginator.paginate():
            for balancer in page.get("LoadBalancers", []):
                if group_id in (balancer.get("SecurityGroups") or []):
                    found.append(
                        {
                            "name": balancer.get("LoadBalancerName", ""),
                            "kind": balancer.get("Type", ""),
                            "dns_name": balancer.get("DNSName", ""),
                        }
                    )
    except (BotoCoreError, ClientError):
        pass

    try:
        classic = factory("elb", region).describe_load_balancers().get("LoadBalancerDescriptions", [])
        for balancer in classic:
            if group_id in (balancer.get("SecurityGroups") or []):
                found.append(
                    {
                        "name": balancer.get("LoadBalancerName", ""),
                        "kind": "classic",
                        "dns_name": balancer.get("DNSName", ""),
                    }
                )
    except (BotoCoreError, ClientError):
        pass
    return found


def lookup_load_balancer(
    dns_name: str,
    profile: str,
    region: str,
    client_factory_builder: ClientFactoryBuilder | None = None,
) -> dict[str, Any]:
    wanted = parse_elb_dns_input(dns_name)
    factory, account_id = _factory(profile, client_factory_builder)
    found = _find_load_balancer(factory, region, wanted)
    if found is None:
        raise ValueError(f"在 profile {profile} 的区域 {region} 里没有找到负载均衡器 {wanted}")
    found["account_id"] = account_id
    found["profile"] = profile
    found["region"] = region
    return found


def _find_load_balancer(factory: ClientFactory, region: str, wanted: str) -> dict[str, Any] | None:
    elbv2 = factory("elbv2", region)
    paginator = elbv2.get_paginator("describe_load_balancers")
    for page in paginator.paginate():
        for balancer in page.get("LoadBalancers", []):
            if canonical_elb_dns(balancer.get("DNSName", "")) != wanted:
                continue
            group_ids = list(balancer.get("SecurityGroups") or [])
            listeners = elbv2.describe_listeners(LoadBalancerArn=balancer["LoadBalancerArn"]).get("Listeners", [])
            return {
                "name": balancer.get("LoadBalancerName", ""),
                "kind": balancer.get("Type", ""),
                "dns_name": canonical_elb_dns(balancer.get("DNSName", "")),
                "scheme": balancer.get("Scheme", ""),
                "state": (balancer.get("State") or {}).get("Code", ""),
                "vpc_id": balancer.get("VpcId", ""),
                "availability_zones": [
                    item.get("ZoneName", "") for item in balancer.get("AvailabilityZones") or [] if item.get("ZoneName")
                ],
                "security_groups": _resolve_group_labels(factory, region, group_ids),
                "listeners": [
                    f"{item.get('Protocol', '')}:{item.get('Port', '')}" for item in listeners
                ],
            }

    classic = factory("elb", region).describe_load_balancers().get("LoadBalancerDescriptions", [])
    for balancer in classic:
        if canonical_elb_dns(balancer.get("DNSName", "")) != wanted:
            continue
        return {
            "name": balancer.get("LoadBalancerName", ""),
            "kind": "classic",
            "dns_name": canonical_elb_dns(balancer.get("DNSName", "")),
            "scheme": balancer.get("Scheme", ""),
            "state": "",
            "vpc_id": balancer.get("VPCId", ""),
            "availability_zones": list(balancer.get("AvailabilityZones") or []),
            "security_groups": _resolve_group_labels(factory, region, list(balancer.get("SecurityGroups") or [])),
            "listeners": [
                f"{item.get('Protocol', '')}:{item.get('LoadBalancerPort', '')}"
                for item in balancer.get("ListenerDescriptions") or []
                for item in [item.get("Listener") or {}]
            ],
        }
    return None


def _resolve_group_labels(factory: ClientFactory, region: str, group_ids: list[str]) -> list[str]:
    ids = [item for item in group_ids if item]
    if not ids:
        return []
    try:
        groups = factory("ec2", region).describe_security_groups(GroupIds=ids).get("SecurityGroups", [])
    except (BotoCoreError, ClientError):
        return ids
    names = {item.get("GroupId", ""): item.get("GroupName", "") for item in groups}
    return [f"{group_id} ({names[group_id]})" if names.get(group_id) else group_id for group_id in ids]


def format_load_balancer(result: dict[str, Any]) -> str:
    lines = [
        f"负载均衡: {result.get('name') or '-'}",
        f"账号: {result['account_id']}（{result['profile']}）",
        f"区域: {result['region']}",
        f"类型: {result.get('kind') or '-'}",
        f"DNS: {result.get('dns_name') or '-'}",
        f"方案: {result.get('scheme') or '-'}",
    ]
    if result.get("state"):
        lines.append(f"状态: {result['state']}")
    lines.append(f"VPC: {result.get('vpc_id') or '-'}")
    zones = result.get("availability_zones") or []
    lines.append("可用区: " + (", ".join(zones) if zones else "-"))
    groups = result.get("security_groups") or []
    lines.append("安全组: " + (", ".join(groups) if groups else "无"))
    listeners = result.get("listeners") or []
    lines.append("监听器: " + (", ".join(listeners) if listeners else "无"))
    return "\n".join(lines) + "\n"


def format_security_group_users(result: dict[str, Any]) -> str:
    lines = [
        f"安全组名称: {result['group_name']}",
        f"账号: {result['account_id']}（{result['profile']}）",
        f"区域: {result['region']}",
        "",
    ]
    groups = result.get("groups") or []
    if not groups:
        lines.append("这个区域里没有找到这个名称的安全组。")
        return "\n".join(lines) + "\n"
    if len(groups) > 1:
        lines.append(f"这个区域里有 {len(groups)} 个同名安全组，下面按 VPC 分开列出。")
        lines.append("")
    for group in groups:
        lines.append(f"{group['group_id']}（{group['group_name']}）  VPC {group.get('vpc_id') or '-'}")
        instances = group.get("instances") or []
        load_balancers = group.get("load_balancers") or []
        if not instances and not load_balancers:
            lines.append("  当前没有 EC2 或负载均衡器使用这个安全组")
        for instance in instances:
            name = f"（{instance['name']}）" if instance.get("name") else ""
            lines.append(
                f"  - EC2 {instance['instance_id']}{name}  {instance.get('state') or '-'}  "
                f"{instance.get('instance_type') or '-'}  内网 {instance.get('private_ip') or '-'}"
            )
        for balancer in load_balancers:
            lines.append(
                f"  - 负载均衡 {balancer.get('kind')} {balancer.get('name')}  {balancer.get('dns_name')}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
